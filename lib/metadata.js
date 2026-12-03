import { XMLParser, XMLValidator } from "fast-xml-parser";
import { X509Certificate } from "node:crypto";
import { isIP } from "node:net";

export const MAX_XML_LENGTH = 2 * 1024 * 1024; // 2 MB is far more than any real metadata file

// Tags that can repeat. Listing them makes the parser always return arrays,
// so the code below never has to check "one item or many?".
const REPEATING_TAGS = new Set([
  "EntityDescriptor",
  "IDPSSODescriptor",
  "KeyDescriptor",
  "X509Certificate",
  "SingleSignOnService",
  "SingleLogoutService",
  "NameIDFormat",
  "Attribute",
  "RoleDescriptor",
  "ClaimType",
]);

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: true,
  parseTagValue: false,
  isArray: (tagName) => REPEATING_TAGS.has(tagName),
});

const DAY_MS = 24 * 60 * 60 * 1000;

const KEY_CLAIMS = [
  {
    label: "Email",
    names: ["emailaddress", "email", "mail", "0.9.2342.19200300.100.1.3"],
  },
  {
    label: "Display name",
    names: ["displayname", "2.16.840.1.113730.3.1.241"],
  },
  { label: "Given name", names: ["givenname", "firstname", "2.5.4.42"] },
  { label: "Surname", names: ["surname", "sn", "lastname", "2.5.4.4"] },
  { label: "Name", names: ["name", "cn", "2.5.4.3"] },
  {
    label: "User principal name",
    names: [
      "upn",
      "userprincipalname",
      "eduPersonPrincipalName",
      "1.3.6.1.4.1.5923.1.1.1.6",
    ],
  },
  { label: "Name ID", names: ["nameidentifier", "nameid"] },
  { label: "Object ID", names: ["objectidentifier", "objectid", "oid"] },
  { label: "User ID", names: ["uid", "userid", "0.9.2342.19200300.100.1.1"] },
];

export function parseMetadata(xml) {
  if (typeof xml !== "string" || !xml.trim()) {
    throw new Error("Upload a metadata file or enter a metadata URL.");
  }
  checkForUnsafeContent(xml);

  const validation = XMLValidator.validate(xml);
  if (validation !== true) {
    const { msg, line } = validation.err;
    throw new Error(`The XML is malformed on line ${line}: ${msg}`);
  }

  const doc = parser.parse(xml);
  const entity =
    doc.EntityDescriptor?.[0] ?? doc.EntitiesDescriptor?.EntityDescriptor?.[0];
  if (!entity) {
    throw new Error(
      "No EntityDescriptor found. Check that this file is SAML metadata.",
    );
  }

  const idp = entity.IDPSSODescriptor?.[0];
  if (idp === undefined) {
    throw new Error(
      "No IDPSSODescriptor found. This looks like service provider metadata, not identity provider metadata.",
    );
  }

  const entityId = entity["@_entityID"] ?? null;
  const allSsoUrls = (idp.SingleSignOnService ?? []).map(toEndpoint);
  const allSloUrls = (idp.SingleLogoutService ?? []).map(toEndpoint);
  const nameIdFormats = (idp.NameIDFormat ?? []).map(textOf).filter(Boolean);
  const certificates = readSigningCerts(idp.KeyDescriptor ?? []);
  const attributes = readAttributes(idp, entity);

  const ssoUrls = allSsoUrls.filter((e) => isWebUrl(e.url));
  const sloUrls = allSloUrls.filter((e) => isWebUrl(e.url));
  const skippedUrls =
    allSsoUrls.length + allSloUrls.length - ssoUrls.length - sloUrls.length;

  const warnings = buildWarnings({ entityId, ssoUrls, certificates });
  if (skippedUrls > 0) {
    warnings.unshift(
      `Skipped ${skippedUrls} endpoint${skippedUrls > 1 ? "s" : ""} that weren't valid http or https URLs.`,
    );
  }

  return {
    provider: detectProvider(entityId, ssoUrls[0]?.url),
    entityId,
    ssoUrls,
    sloUrls,
    nameIdFormats,
    attributes,
    certificates,
    warnings,
  };
}

/**
 * Claims / attributes the IdP can send
 */
function readAttributes(idp, entity) {
  const samlAttributes = (idp.Attribute ?? []).map((attr) => ({
    name: attr["@_Name"] ?? "",
    friendlyName: attr["@_FriendlyName"] ?? "",
  }));

  const entraClaims = (entity.RoleDescriptor ?? [])
    .flatMap((role) => role.ClaimTypesOffered?.ClaimType ?? [])
    .map((claim) => ({
      name: claim["@_Uri"] ?? "",
      friendlyName: textOf(claim.DisplayName),
    }));

  const found = [];
  for (const attr of [...samlAttributes, ...entraClaims]) {
    const claim = findKeyClaim(attr);
    // Skip claims we don't show, and repeats (Entra lists its claims more than once).
    if (!claim || found.some((f) => f.name === attr.name)) continue;
    found.push({ label: claim.label, name: attr.name });
  }

  const order = KEY_CLAIMS.map((c) => c.label);
  return found.sort((a, b) => order.indexOf(a.label) - order.indexOf(b.label));
}

function findKeyClaim({ name, friendlyName }) {
  const lastPart = name.split(/[/:]/).pop().toLowerCase();
  const friendly = friendlyName.replace(/[\s_-]/g, "").toLowerCase();
  return KEY_CLAIMS.find((claim) =>
    claim.names.some((n) => [lastPart, friendly].includes(n.toLowerCase())),
  );
}

/**
 * reject inputs
 */
function checkForUnsafeContent(xml) {
  if (xml.length > MAX_XML_LENGTH) {
    throw new Error(
      "The XML is larger than 2 MB. SAML metadata is usually under 50 KB.",
    );
  }
  // DOCTYPE and ENTITY declarations are how XXE and "billion laughs" attacks work.
  if (/<!DOCTYPE|<!ENTITY/i.test(xml)) {
    throw new Error(
      "The XML contains a DOCTYPE or ENTITY declaration. SAML metadata doesn't use these, so it was rejected.",
    );
  }
  if (/<script\b|javascript:/i.test(xml)) {
    throw new Error(
      "The XML contains script content. SAML metadata never does, so it was rejected.",
    );
  }
}

function isWebUrl(value) {
  try {
    return ["http:", "https:"].includes(new URL(value).protocol);
  } catch {
    return false;
  }
}

/**
 * Download metadata from a URL
 */
export async function fetchMetadata(url) {
  let target;
  try {
    target = new URL(url);
  } catch {
    throw new Error("Enter a full URL, starting with https://");
  }
  if (target.protocol !== "https:") {
    throw new Error("The metadata URL has to start with https://");
  }
  // Stop the server from being used to reach machines on its own network.
  if (isPrivateHost(target.hostname)) {
    throw new Error("Local and private network addresses aren't allowed.");
  }

  let response;
  try {
    response = await fetch(target, {
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
  } catch (err) {
    if (err.name === "TimeoutError") {
      throw new Error(
        "The metadata URL took longer than 10 seconds to respond.",
      );
    }
    throw new Error(`Could not reach ${target.host}.`);
  }

  if (!response.ok) {
    throw new Error(`The metadata URL returned HTTP ${response.status}.`);
  }

  const xml = await response.text();
  if (xml.length > MAX_XML_LENGTH) {
    throw new Error("The metadata URL returned more than 2 MB.");
  }
  return xml;
}

function isPrivateHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local")
  )
    return true;

  if (isIP(host) === 4) {
    const [a, b] = host.split(".").map(Number);
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    );
  }
  return isIP(host) === 6;
}

function toEndpoint(node) {
  const binding = node["@_Binding"] ?? "";
  return {
    binding: binding.split(":").pop(),
    url: node["@_Location"] ?? "",
  };
}

function textOf(node) {
  return (typeof node === "string" ? node : (node?.["#text"] ?? "")).trim();
}

function readSigningCerts(keyDescriptors) {
  const base64Certs = keyDescriptors

    .filter((key) => key["@_use"] !== "encryption")
    .flatMap((key) => key.KeyInfo?.X509Data?.X509Certificate ?? [])
    .map((cert) => textOf(cert).replace(/\s+/g, ""))
    .filter((cert) => /^[A-Za-z0-9+/]+={0,2}$/.test(cert));

  return [...new Set(base64Certs)]
    .map(toCertificate)
    .sort((a, b) => (b.daysLeft ?? -Infinity) - (a.daysLeft ?? -Infinity));
}

function toCertificate(base64) {
  const lines = base64.match(/.{1,64}/g).join("\n");
  const pem = `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----\n`;

  try {
    const cert = new X509Certificate(pem);
    const expiresAt = new Date(cert.validTo);
    return {
      pem,
      subject: cert.subject.replace(/\n/g, ", "),
      expiresAt: expiresAt.toISOString(),
      daysLeft: Math.floor((expiresAt - Date.now()) / DAY_MS),
    };
  } catch {
    return { pem, subject: null, expiresAt: null, daysLeft: null };
  }
}

function buildWarnings({ entityId, ssoUrls, certificates }) {
  const warnings = [];

  if (!entityId) warnings.push("The metadata has no entityID.");
  if (ssoUrls.length === 0)
    warnings.push("The metadata has no SingleSignOnService URL.");
  if (certificates.length === 0)
    warnings.push("The metadata has no signing certificate.");
  if (certificates.length > 1) {
    warnings.push(
      `The metadata has ${certificates.length} signing certificates. The one that expires last is listed first.`,
    );
  }

  const unreadable = certificates.filter(
    (cert) => cert.daysLeft === null,
  ).length;
  if (unreadable > 0) {
    warnings.push(
      `${unreadable} certificate${unreadable > 1 ? "s" : ""} couldn't be decoded, so the expiry date is unknown.`,
    );
  }

  for (const cert of certificates) {
    if (cert.daysLeft === null) continue;
    if (cert.daysLeft < 0) {
      warnings.push(`A certificate expired on ${cert.expiresAt.slice(0, 10)}.`);
    } else if (cert.daysLeft <= 30) {
      warnings.push(`A certificate expires in ${cert.daysLeft} days.`);
    }
  }

  return warnings;
}

function detectProvider(entityId = "", ssoUrl = "") {
  const text = `${entityId} ${ssoUrl}`.toLowerCase();
  if (text.includes("microsoftonline") || text.includes("sts.windows.net"))
    return "Microsoft Entra ID";
  if (text.includes("okta")) return "Okta";
  if (text.includes("google.com")) return "Google Workspace";
  if (text.includes("onelogin")) return "OneLogin";
  if (text.includes("ping")) return "Ping Identity";
  if (text.includes("auth0")) return "Auth0";
  return null;
}
