# SAML Metadata Parser

Extract the values you need for a SAML SSO connection from an identity provider's metadata XML: entity ID, sign-in and sign-out URLs, NameID formats, key identity claims, and the signing certificate with its expiry date.

**Live demo:** _add Vercel link_ · **API:** _add Render link_

## Why

Setting up SAML SSO with a customer means opening their large and obnoxiously scary IdP metadata and copying values out by hand. The XML is too large, confusing, and often cuts out to a single line. One wrong character in a certificate or URL breaks the login. This tool parses the file and gives you each value with an easy button.

It works with Microsoft Entra ID, Okta, Google Workspace, OneLogin, Ping Identity, ADFS, Shibboleth and any other SAML 2.0 IdP.

## Features

- Load metadata by URL or `.xml` file upload
- Extracts entity ID, SSO and SLO endpoints with their bindings, and NameID formats
- Lists key identity claims: email, display name, given name, surname, name, UPN, Name ID, object ID and user ID
- Converts signing certificates to PEM, shows expiry dates, and warns about expired or soon-to-expire certs
- Detects the IdP vendor
- Copy any value, download the cert as `.pem`, or export everything as JSON
- Validates and sanitizes all input

## Tech stack

Node.js, Express, `fast-xml-parser`, and CSS. Tests use Node's built-in test runner. The UI deploys to Vercel and the API to Render.

## Getting started

```bash
git clone https://github.com/ken-deku/sso-automation-toolkit.git
cd sso-automation-toolkit
npm install
npm start
```

Open http://localhost:5001 and click **Try a sample**.

| Command       | What it does                               |
| ------------- | ------------------------------------------ |
| `npm start`   | Start the server on port 5001 (or `$PORT`) |
| `npm run dev` | Start with auto-restart on file changes    |
| `npm test`    | Run the test suite                         |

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

## How it works

1. `fast-xml-parser` converts the XML to an object and strips namespace prefixes, so `md:EntityDescriptor` and `EntityDescriptor` parse the same way.
2. The parser reads the entity ID, endpoints and NameID formats from `IDPSSODescriptor`.
3. It collects claims from `<saml:Attribute>` elements and from Entra's `ClaimTypesOffered`, then keeps the ones listed in `KEY_CLAIMS`. Edit that array to show more claims.
4. It wraps each signing certificate in PEM headers and reads the expiry with Node's `crypto.X509Certificate`.


<img width="887" height="1146" alt="image" src="https://github.com/user-attachments/assets/ff1902f2-9298-472c-8669-ceb2fcc3a8d8" />
<img width="864" height="196" alt="image" src="https://github.com/user-attachments/assets/59f4eb70-0f65-4df9-b141-7e06c9fa406a" />

## Deployment

**API on Render**

1. Create a Web Service from this repo.
2. Build command: `npm install`. Start command: `npm start`. Plan: Free.
3. Set the environment variable `ALLOWED_ORIGINS` to your Vercel URL, for example `https://sso-automation-toolkit.vercel.app`. Separate multiple origins with commas.

**UI on Vercel**

Free Render services sleep after 15 minutes without traffic. The first request after that takes up to a minute, and the UI shows a status message while it waits.

## Author

Dek Mohamud · [GitHub](https://github.com/ken-deku) [LinkedIn](https://www.linkedin.com/in/dek-m-0a6bb22b8/)