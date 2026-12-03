# SAML metadata parser

Setting up a SAML connection means opening the identity provider's metadata XML and hunting for four values: the entity ID, the sign-in URL, the sign-out URL and the signing certificate. This tool pulls them out for you.

Upload the XML file or give it the metadata URL. The XML you loaded stays on screen, read-only, so you can check it against the results. You get each value with a copy button, the certificate as a PEM file with its expiry date, and a warning when something is missing or about to expire.

It works with metadata from Okta, Microsoft Entra ID, Google Workspace, OneLogin, Ping and any other SAML 2.0 identity provider.

## Run it

You need Node 20 or newer.

```bash
npm install
npm start
```

Open http://localhost:5001 and click **Try a sample** to see it work.

Use `npm run dev` to restart the server when you edit a file, and `npm test` to run the tests.

## How it's built

```
server.js              Express server: serves the page and one API route
lib/metadata.js        Parses the XML and builds the result
public/index.html      The page
public/app.js          Sends input to the API and renders the result
public/style.css       Styles
public/sample-metadata.xml   Sample IdP metadata with a real (self-signed) cert
test/metadata.test.js  Tests, using Node's built-in test runner
```

The page talks to two routes:

- `POST /api/fetch` takes `{ url }` and returns `{ xml }`. The page shows that XML, then parses it.
- `POST /api/parse` takes `{ xml }` and returns the parsed values.

`parseMetadata()` does the work:

1. `fast-xml-parser` turns the XML into an object and strips namespace prefixes, so `md:EntityDescriptor` and `EntityDescriptor` read the same.
2. It reads `entityID`, every `SingleSignOnService` and `SingleLogoutService`, and the `NameIDFormat` list from the `IDPSSODescriptor`.
3. It collects the claims the IdP says it can send, from `<saml:Attribute>` elements (Shibboleth, PingFederate) and Entra's `ClaimTypesOffered` list. It keeps only the ones you map in an SSO connection: email, display name, given name, surname, name, UPN, Name ID, object ID and user ID. It drops everything else, like groups and roles. Okta and Google metadata usually lists none, since you set claims up in the IdP app instead.
4. It takes each signing certificate, wraps it in PEM headers and reads the expiry date with Node's `crypto.X509Certificate`.

The parsing runs on the server because Node can decode certificates out of the box and browsers can't. Nothing gets saved.

Example response:

```json
{
  "provider": "Okta",
  "entityId": "http://www.okta.com/exk123",
  "ssoUrls": [{ "binding": "HTTP-Redirect", "url": "https://acme.okta.com/app/.../sso/saml" }],
  "sloUrls": [],
  "nameIdFormats": ["urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"],
  "attributes": [{ "label": "Email", "name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress" }],
  "certificates": [
    { "pem": "-----BEGIN CERTIFICATE-----\n...", "subject": "CN=...", "expiresAt": "2029-01-01T00:00:00.000Z", "daysLeft": 760 }
  ],
  "warnings": []
}
```

<img width="968" height="1092" alt="image" src="https://github.com/user-attachments/assets/16b092a7-b9e6-4493-bf7b-7020961722c1" />
<img width="960" height="239" alt="image" src="https://github.com/user-attachments/assets/179df077-4f8f-49d6-9dad-a8b6fc440edb" />



## Deploying

The API runs on Render and the page runs on Vercel.

**Render (API):** create a Web Service from this repo with build command `npm install`, start command `npm start` and the Free plan. Under Environment, set `ALLOWED_ORIGINS` to your Vercel URL, for example `https://sso-automation-toolkit.vercel.app`. The server only accepts browser requests from origins on that list.

**Vercel (page):** import the repo and set Root Directory to `public`. Vercel then serves the page as static files and applies the security headers in `public/vercel.json`.

The page finds the API through `public/config.js`. Locally it calls its own server. Everywhere else it calls the Render URL. If Render gives your service a different URL, update it in `config.js`, `vercel.json` and the `connect-src` line in `server.js`.

The free Render server sleeps after a stretch with no traffic, so the first request can take up to a minute. The page shows a "waking up" message while it waits.

## Security

You can't type or paste into the XML box. XML comes in only through a file, a URL or the sample, and the server checks it before showing any results.

The server rejects:

- XML over 2 MB
- any `<!DOCTYPE>` or `<!ENTITY>` declaration, which blocks XXE and entity-expansion ("billion laughs") attacks
- any `<script>` tag or `javascript:` URL
- endpoints that aren't http or https URLs, and certificates that aren't base64 (it skips these and warns you)
- metadata URLs that aren't https, that point at localhost or a private IP (10.x, 172.16-31.x, 192.168.x, 169.254.x), or that redirect

The page never builds HTML from strings. Every value from the XML lands on the page as plain text, so markup inside it can't run. The server also sends a Content-Security-Policy header that only allows the page's own `app.js` to run.

One gap to know about: the private-address check looks at the host name you type. It doesn't resolve DNS, so a public name that points to a private IP would get through. That's fine for running it yourself. For a public deployment, add a DNS lookup check in `fetchMetadata()`.
