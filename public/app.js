import { API_BASE } from "./config.js";

const urlForm = document.querySelector("#url-form");
const urlInput = document.querySelector("#metadata-url");
const xmlViewer = document.querySelector("#metadata-xml");
const fileInput = document.querySelector("#metadata-file");
const fileName = document.querySelector("#file-name");
const sampleButton = document.querySelector("#load-sample");
const errorBox = document.querySelector("#error");
const statusBox = document.querySelector("#status");
const results = document.querySelector("#results");
const emptyState = [...results.children];

const MAX_FILE_BYTES = 2 * 1024 * 1024;

// ---------- Input ----------
// The XML box is read-only. XML only gets in through a file, a URL or the
// sample, and the server checks it before anything is shown as a result.

urlForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const url = urlInput.value.trim();
  if (!url.startsWith("https://")) {
    return showError("The metadata URL has to start with https://");
  }

  fileName.textContent = "No file chosen";
  const data = await callApi("/api/fetch", { url });
  if (!data) {
    xmlViewer.value = "";
    return;
  }
  loadXml(data.xml);
});

fileInput.addEventListener("change", () => {
  readFile(fileInput.files[0]);
  fileInput.value = ""; // lets you pick the same file again
});

// Dropping a file on the XML box works the same as choosing it.
xmlViewer.addEventListener("dragover", (event) => event.preventDefault());
xmlViewer.addEventListener("drop", (event) => {
  event.preventDefault();
  readFile(event.dataTransfer.files[0]);
});

sampleButton.addEventListener("click", async () => {
  const response = await fetch("sample-metadata.xml");
  fileName.textContent = "sample-metadata.xml";
  loadXml(await response.text());
});

async function readFile(file) {
  if (!file) return;
  if (!file.name.toLowerCase().endsWith(".xml")) {
    return showError("Choose a file that ends in .xml.");
  }
  if (file.size > MAX_FILE_BYTES) {
    return showError("That file is larger than 2 MB. SAML metadata is usually under 50 KB.");
  }
  fileName.textContent = file.name;
  loadXml(await file.text());
}

// Show the XML in the viewer, then parse it.
async function loadXml(xml) {
  xmlViewer.value = formatForDisplay(xml);
  xmlViewer.scrollTop = 0;
  const data = await callApi("/api/parse", { xml });
  if (data) renderResults(data);
}

async function callApi(path, body) {
  errorBox.hidden = true;
  results.setAttribute("aria-busy", "true");

  // The free Render server sleeps when idle and takes a while to wake up.
  // If a request is slow, say why instead of looking frozen.
  const slowTimer = setTimeout(() => {
    statusBox.textContent = "Waking up the server. The first request can take up to a minute.";
    statusBox.hidden = false;
  }, 3000);

  try {
    const response = await fetch(API_BASE + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    // If the server sends HTML (an old server, or a route it doesn't know),
    // say so instead of showing a JSON parsing error.
    const data = await response.json().catch(() => null);
    if (!data) {
      throw new Error(`The server sent back a page instead of data (HTTP ${response.status}). Restart it with npm start and try again.`);
    }
    if (!response.ok) throw new Error(data.error);
    return data;
  } catch (err) {
    showError(err.message || "Couldn't reach the server. Is it running?");
    return null;
  } finally {
    clearTimeout(slowTimer);
    statusBox.hidden = true;
    results.removeAttribute("aria-busy");
  }
}

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
  results.replaceChildren(...emptyState); // don't leave stale values next to an error
}

// ---------- Output ----------

function renderResults(data) {
  results.replaceChildren(
    el("h2", { className: "visually-hidden", id: "results-heading" }, "Parsed values"),
    renderSummary(data),
    data.warnings.length ? renderWarnings(data.warnings) : "",
    renderField("Entity ID (issuer)", data.entityId),
    ...data.ssoUrls.map((e) => renderField("Sign-in URL", e.url, e.binding)),
    ...data.sloUrls.map((e) => renderField("Sign-out URL", e.url, e.binding)),
    ...(data.nameIdFormats.length ? [renderNameIds(data.nameIdFormats)] : []),
    renderAttributes(data.attributes),
    ...data.certificates.map(renderCertificate),
  );
}

function renderSummary(data) {
  const text = data.provider
    ? `This looks like ${data.provider} metadata.`
    : "Parsed. Copy the values you need below.";
  const copyAll = el("button", { type: "button", className: "button button-quiet" }, "Copy all as JSON");
  copyAll.addEventListener("click", () => copy(copyAll, JSON.stringify(data, null, 2)));
  return el("div", { className: "summary" }, el("p", {}, text), copyAll);
}

function renderWarnings(warnings) {
  return el(
    "ul",
    { className: "warnings" },
    ...warnings.map((warning) => el("li", {}, warning)),
  );
}

function renderField(label, value, binding) {
  return el(
    "div",
    { className: "field-out" },
    el("div", { className: "label" }, label, binding ? el("span", { className: "binding" }, binding) : ""),
    value ? valueWithCopy(value) : el("p", { className: "missing" }, "Not in the metadata"),
  );
}

function renderNameIds(formats) {
  return el(
    "div",
    { className: "field-out" },
    el("div", { className: "label" }, "NameID formats"),
    el("ul", { className: "plain" }, ...formats.map((f) => el("li", { className: "mono" }, f))),
  );
}

function renderAttributes(attributes) {
  if (attributes.length === 0) {
    return el(
      "div",
      { className: "field-out" },
      el("div", { className: "label" }, "Claims / attributes"),
      el(
        "p",
        { className: "missing" },
        "This metadata doesn't list email, name, UPN or ID claims. Okta and Google usually don't; you set up claims in the IdP's app settings instead.",
      ),
    );
  }

  const rows = attributes.map((attr) => {
    const button = el("button", { type: "button", className: "button" }, "Copy");
    button.addEventListener("click", () => copy(button, attr.name));
    return el(
      "tr",
      {},
      el("td", {}, attr.label),
      el("td", {}, el("code", { className: "mono" }, attr.name)),
      el("td", {}, button),
    );
  });

  return el(
    "div",
    { className: "field-out" },
    el("div", { className: "label" }, "Claims / attributes", el("span", { className: "binding" }, `${attributes.length} listed`)),
    el(
      "table",
      { className: "claims" },
      el(
        "thead",
        {},
        el("tr", {}, el("th", {}, "Name"), el("th", {}, "Claim URI"), el("th", {}, el("span", { className: "visually-hidden" }, "Copy"))),
      ),
      el("tbody", {}, ...rows),
    ),
  );
}

function renderCertificate(cert, index) {
  const state =
    cert.daysLeft === null ? "unknown" : cert.daysLeft < 0 ? "expired" : cert.daysLeft <= 30 ? "soon" : "valid";

  const headline = {
    unknown: "Expiry date unknown",
    expired: `Expired ${formatDate(cert.expiresAt)}`,
    soon: `Expires ${formatDate(cert.expiresAt)}`,
    valid: `Valid until ${formatDate(cert.expiresAt)}`,
  }[state];

  const detail =
    state === "unknown"
      ? "Node couldn't decode this certificate. Check it in your IdP before using it."
      : state === "expired"
        ? `${Math.abs(cert.daysLeft).toLocaleString()} days ago`
        : `${cert.daysLeft.toLocaleString()} days left`;

  const copyButton = el("button", { type: "button", className: "button" }, "Copy PEM");
  copyButton.addEventListener("click", () => copy(copyButton, cert.pem));

  const downloadButton = el("button", { type: "button", className: "button button-quiet" }, "Download .pem");
  downloadButton.addEventListener("click", () => download(`idp-signing-cert-${index + 1}.pem`, cert.pem));

  return el(
    "div",
    { className: `cert cert-${state}` },
    el("div", { className: "label" }, index === 0 ? "Signing certificate" : `Signing certificate ${index + 1}`),
    el("p", { className: "cert-date" }, headline),
    el("p", { className: "cert-detail" }, detail),
    cert.subject ? el("p", { className: "cert-subject mono" }, cert.subject) : "",
    el("details", {}, el("summary", {}, "Show PEM"), el("pre", { className: "mono" }, cert.pem)),
    el("div", { className: "row" }, copyButton, downloadButton),
  );
}

function valueWithCopy(value) {
  const button = el("button", { type: "button", className: "button" }, "Copy");
  button.addEventListener("click", () => copy(button, value));
  return el("div", { className: "value" }, el("code", { className: "mono" }, value), button);
}

// ---------- Helpers ----------

// Small helper that builds elements from plain text nodes, never innerHTML.
// Values from the XML are always shown as plain text, so markup or a
// <script> tag inside them can't run.
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== ""));
  return node;
}

async function copy(button, text) {
  await navigator.clipboard.writeText(text);
  const original = button.textContent;
  button.textContent = "Copied";
  button.classList.add("is-copied");
  setTimeout(() => {
    button.textContent = original;
    button.classList.remove("is-copied");
  }, 1500);
}

function download(filename, text) {
  const link = el("a", {
    href: URL.createObjectURL(new Blob([text], { type: "application/x-pem-file" })),
    download: filename,
  });
  link.click();
  URL.revokeObjectURL(link.href);
}

// Entra and some other IdPs send metadata as one very long line. Put each tag
// on its own indented line so it's readable. This only changes what the viewer
// shows; the server always parses the original XML.
function formatForDisplay(xml) {
  if (xml.trim().includes("\n")) return xml; // already has line breaks

  let depth = 0;
  return xml
    .replace(/>\s*</g, ">\n<")
    .split("\n")
    .map((line) => {
      if (line.startsWith("</")) depth = Math.max(depth - 1, 0);
      const indented = "  ".repeat(depth) + line;
      const opensTag = /^<[^/?!]/.test(line) && !line.endsWith("/>") && !line.includes("</");
      if (opensTag) depth++;
      return indented;
    })
    .join("\n");
}

function formatDate(iso) {
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}
