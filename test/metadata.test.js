import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseMetadata, fetchMetadata } from "../lib/metadata.js";

const sample = readFileSync(new URL("../public/sample-metadata.xml", import.meta.url), "utf8");

// Wraps endpoint XML in the minimum metadata the parser needs.
const idpMetadata = (inner) => `
  <EntityDescriptor entityID="https://idp.test">
    <IDPSSODescriptor>${inner}</IDPSSODescriptor>
  </EntityDescriptor>`;

test("reads entity ID, endpoints and NameID formats from the sample", () => {
  const result = parseMetadata(sample);

  assert.equal(result.entityId, "https://idp.example.com/saml/metadata");
  assert.deepEqual(result.ssoUrls, [
    { binding: "HTTP-Redirect", url: "https://idp.example.com/saml/sso" },
    { binding: "HTTP-POST", url: "https://idp.example.com/saml/sso/post" },
  ]);
  assert.deepEqual(result.sloUrls, [
    { binding: "HTTP-Redirect", url: "https://idp.example.com/saml/logout" },
  ]);
  assert.equal(result.nameIdFormats.length, 2);
});

test("keeps only the key identity claims, in a fixed order", () => {
  const { attributes } = parseMetadata(sample);

  // The sample also lists "groups", which is left out.
  assert.deepEqual(
    attributes.map((a) => a.label),
    ["Email", "Given name", "Surname", "Name ID"],
  );
  assert.equal(attributes[0].name, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress");
});

test("recognises claims by OID and friendly name", () => {
  const { attributes } = parseMetadata(
    idpMetadata(`
      <Attribute Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.6" FriendlyName="eduPersonPrincipalName"/>
      <Attribute Name="urn:oid:2.16.840.1.113730.3.1.241"/>
      <Attribute Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.7" FriendlyName="eduPersonEntitlement"/>`),
  );

  assert.deepEqual(attributes.map((a) => a.label), ["Display name", "User principal name"]);
});

test("reads Entra's ClaimTypesOffered and drops repeats", () => {
  const claims = `
    <fed:ClaimTypesOffered xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706">
      <auth:ClaimType xmlns:auth="http://docs.oasis-open.org/wsfed/authorization/200706"
                      Uri="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name">
        <auth:DisplayName>Name</auth:DisplayName>
      </auth:ClaimType>
    </fed:ClaimTypesOffered>`;
  const xml = `
    <EntityDescriptor entityID="https://sts.windows.net/abc/">
      <RoleDescriptor>${claims}</RoleDescriptor>
      <RoleDescriptor>${claims}</RoleDescriptor>
      <IDPSSODescriptor/>
    </EntityDescriptor>`;

  assert.deepEqual(parseMetadata(xml).attributes, [
    { label: "Name", name: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name" },
  ]);
});

test("turns the signing certificate into PEM with an expiry date", () => {
  const [cert] = parseMetadata(sample).certificates;

  assert.match(cert.pem, /^-----BEGIN CERTIFICATE-----\n/);
  assert.match(cert.subject, /CN=idp\.example\.com/);
  assert.ok(cert.daysLeft > 0);
});

test("works without namespace prefixes and skips encryption certs", () => {
  const xml = `
    <EntityDescriptor entityID="http://www.okta.com/abc">
      <IDPSSODescriptor>
        <KeyDescriptor use="encryption"><KeyInfo><X509Data><X509Certificate>AAAA</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
        <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://x.okta.com/sso"/>
      </IDPSSODescriptor>
    </EntityDescriptor>`;
  const result = parseMetadata(xml);

  assert.equal(result.provider, "Okta");
  assert.equal(result.certificates.length, 0);
  assert.ok(result.warnings.includes("The metadata has no signing certificate."));
});

test("explains what's wrong with bad input", () => {
  assert.throws(() => parseMetadata(""), /Upload a metadata file/);
  assert.throws(() => parseMetadata("<EntityDescriptor>"), /malformed/);
  assert.throws(() => parseMetadata("<note>hi</note>"), /No EntityDescriptor/);
  assert.throws(
    () => parseMetadata('<EntityDescriptor entityID="sp"><SPSSODescriptor/></EntityDescriptor>'),
    /service provider metadata/,
  );
});

test("rejects scripts, DOCTYPEs and oversized input", () => {
  assert.throws(() => parseMetadata(idpMetadata("<script>alert(1)</script>")), /script content/);
  assert.throws(
    () => parseMetadata(idpMetadata('<SingleSignOnService Location="javascript:alert(1)"/>')),
    /script content/,
  );
  assert.throws(
    () => parseMetadata('<!DOCTYPE x [<!ENTITY a "b">]>' + idpMetadata("")),
    /DOCTYPE or ENTITY/,
  );
  assert.throws(() => parseMetadata("<a>" + "x".repeat(3 * 1024 * 1024) + "</a>"), /larger than 2 MB/);
});

test("drops endpoints that aren't web URLs and certs that aren't base64", () => {
  const result = parseMetadata(
    idpMetadata(`
      <KeyDescriptor><KeyInfo><X509Data><X509Certificate>not base64!</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
      <SingleSignOnService Location="data:text/html,hi"/>
      <SingleSignOnService Location="https://idp.test/sso"/>`),
  );

  assert.deepEqual(result.ssoUrls.map((e) => e.url), ["https://idp.test/sso"]);
  assert.equal(result.certificates.length, 0);
  assert.match(result.warnings[0], /Skipped 1 endpoint/);
});

test("refuses non-https and private network URLs", async () => {
  await assert.rejects(fetchMetadata("http://idp.test/metadata"), /https/);
  await assert.rejects(fetchMetadata("https://localhost/metadata"), /private network/);
  await assert.rejects(fetchMetadata("https://169.254.169.254/latest"), /private network/);
  await assert.rejects(fetchMetadata("https://192.168.1.10/metadata"), /private network/);
  await assert.rejects(fetchMetadata("not a url"), /full URL/);
});
