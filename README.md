# SAML Metadata Parser

Extract the values you need for a SAML SSO connection from an identity provider's metadata XML: entity ID, sign-in and sign-out URLs, NameID formats, key identity claims, and the signing certificate with its expiry date.

**Live demo:** _add Vercel link_ · **API:** _add Render link_

## Why

Setting up SAML SSO with a customer means opening their IdP metadata and copying values out by hand. The XML is verbose, namespaced, and often minified to a single line. One wrong character in a certificate or URL breaks the login. This tool parses the file and gives you each value with a copy button.

It works with Microsoft Entra ID, Okta, Google Workspace, OneLogin, Ping Identity, ADFS, Shibboleth and any other SAML 2.0 IdP.

## Features

- Load metadata by URL or `.xml` file upload
- Extracts entity ID, SSO and SLO endpoints with their bindings, and NameID formats
- Lists key identity claims: email, display name, given name, surname, name, UPN, Name ID, object ID and user ID
- Converts signing certificates to PEM, shows expiry dates, and warns about expired or soon-to-expire certs
- Detects the IdP vendor
- Copy any value, download the cert as `.pem`, or export everything as JSON
- Validates and sanitizes all input (see [Security](#security))

## Tech stack

Node.js 20, Express, `fast-xml-parser`, `express-rate-limit`, vanilla JavaScript and CSS. Tests use Node's built-in test runner. The UI deploys to Vercel and the API to Render.

## Getting started

```bash
git clone https://github.com/ken-deku/sso-automation-toolkit.git
cd sso-automation-toolkit
npm install
npm start
```

Open http://localhost:5001 and click **Try a sample**.

| Command | What it does |
| --- | --- |
| `npm start` | Start the server on port 5001 (or `$PORT`) |
| `npm run dev` | Start with auto-restart on file changes |
| `npm test` | Run the test suite |

## API

### `POST /api/fetch`

Downloads metadata from an IdP URL.

```json
// request
{ "url": "https://login.microsoftonline.com/<tenant>/federationmetadata/2007-06/federationmetadata.xml" }

// response
{ "xml": "<EntityDescriptor ...>" }
```

### `POST /api/parse`

Parses metadata XML.

```json
// request
{ "xml": "<EntityDescriptor ...>" }

// response
{
  "provider": "Okta",
  "entityId": "http://www.okta.com/exk123",
  "ssoUrls": [{ "binding": "HTTP-Redirect", "url": "https://acme.okta.com/app/.../sso/saml" }],
  "sloUrls": [],
  "nameIdFormats": ["urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"],
  "attributes": [{ "label": "Email", "name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress" }],
  "certificates": [
    {
      "pem": "-----BEGIN CERTIFICATE-----\n...",
      "subject": "CN=...",
      "expiresAt": "2029-01-01T00:00:00.000Z",
      "daysLeft": 760
    }
  ],
  "warnings": []
}
```

Both routes return `400` with `{ "error": "..." }` when the input fails validation.

## Project structure

```
server.js                  Express app: security headers, CORS, rate limits, two API routes, static files
lib/metadata.js            Fetching, validation and parsing logic
public/index.html          UI
public/app.js              UI logic: loads XML, calls the API, renders results
public/config.js           API base URL (local vs. deployed)
public/style.css           Styles
public/vercel.json         Security headers for the Vercel deployment
public/sample-metadata.xml Sample IdP metadata with a self-signed cert
test/metadata.test.js      Parser tests
test/server.test.js        API tests (rate limiting)
```

## How parsing works

1. `fast-xml-parser` converts the XML to an object and strips namespace prefixes, so `md:EntityDescriptor` and `EntityDescriptor` parse the same way.
2. The parser reads the entity ID, endpoints and NameID formats from `IDPSSODescriptor`.
3. It collects claims from `<saml:Attribute>` elements and from Entra's `ClaimTypesOffered`, then keeps the ones listed in `KEY_CLAIMS`. Edit that array to show more claims.
4. It wraps each signing certificate in PEM headers and reads the expiry with Node's `crypto.X509Certificate`.

Parsing runs on the server because Node can decode X.509 certificates without extra libraries. The server stores nothing.

## Security

**XML input.** The server rejects:

- payloads over 2 MB
- `<!DOCTYPE>` and `<!ENTITY>` declarations, which blocks XXE and entity-expansion attacks
- `<script>` tags and `javascript:` URLs
- malformed XML, with the line number of the error

It skips endpoints that aren't http(s) URLs and certificates that aren't valid base64, and adds a warning for each.

**URL fetching.** The server accepts HTTPS only, blocks localhost and private IP ranges (`10.x`, `172.16-31.x`, `192.168.x`, `169.254.x`), refuses redirects, and times out after 10 seconds.

**Rate limiting.** Each IP address gets 10 requests per minute to `/api/fetch` and 60 to `/api/parse`. Requests over the limit get `429 Too Many Requests` with a JSON error, and the response headers tell the client when the limit resets. The limits live in memory, so they reset when the server restarts. A distributed attack from many IPs needs a layer in front of the API, such as Cloudflare.

**Browser.** The XML viewer is read-only. The UI renders values as text nodes, never `innerHTML`. A Content-Security-Policy allows only the app's own script. CORS limits API access to the origins in `ALLOWED_ORIGINS`.

**Known gap.** The private-address check inspects the hostname and does not resolve DNS. A public hostname that resolves to a private IP would pass. Add a DNS lookup in `fetchMetadata()` before exposing the fetch route to untrusted users.

## Deployment

**API on Render**

1. Create a Web Service from this repo.
2. Build command: `npm install`. Start command: `npm start`. Plan: Free.
3. Set the environment variable `ALLOWED_ORIGINS` to your Vercel URL, for example `https://sso-automation-toolkit.vercel.app`. Separate multiple origins with commas.

**UI on Vercel**

1. Import this repo.
2. Set Root Directory to `public`. Vercel serves the folder as static files and applies `vercel.json`.

If your Render URL differs from `https://sso-automation-toolkit.onrender.com`, update it in `public/config.js`, `public/vercel.json` and the `connect-src` directive in `server.js`.

Free Render services sleep after 15 minutes without traffic. The first request after that takes up to a minute, and the UI shows a status message while it waits.

## Author

Dek Mohamud · [GitHub](https://github.com/ken-deku)
