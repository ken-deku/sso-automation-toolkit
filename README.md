# SAML Metadata Parser

A lightweight web application that simplifies SAML 2.0 SSO configuration by extracting essential identity provider (IdP) information from metadata XML, eliminating manual extraction and reducing configuration errors.

**Live Demo:** Coming soon | **API:** Coming soon

## Features

- Import metadata via URL or XML file upload.
- Extract Entity ID, SSO/SLO endpoints, bindings, NameID formats, and identity claims.
- Extract signing certificates with expiration warnings.
- Automatically detect identity providers.
- Copy values, download PEM certificates, and export results as JSON.
- Server-side input validation and sanitization.

Supports Microsoft Entra ID, Okta, Google Workspace, OneLogin, ADFS, and other SAML 2.0 identity providers.

## Tech Stack

- **Frontend:** HTML, CSS, JavaScript
- **Backend:** Node.js, Express.js
- **Parsing:** fast-xml-parser, Node.js Crypto
- **Testing:** Node.js Test Runner
- **Deployment:** Vercel, Render

## Getting Started

Requires Node.js 20+ and npm.

```bash
git clone https://github.com/ken-deku/sso-automation-toolkit.git
cd sso-automation-toolkit
npm install
npm start
```

Open `http://localhost:5001` and select **Try a sample** to explore the application.
<img width="887" height="1146" alt="image" src="https://github.com/user-attachments/assets/ff1902f2-9298-472c-8669-ceb2fcc3a8d8" />
<img width="864" height="196" alt="image" src="https://github.com/user-attachments/assets/59f4eb70-0f65-4df9-b141-7e06c9fa406a" />



## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/fetch` | Retrieve metadata from a URL |
| POST | `/api/parse` | Parse XML into structured SAML data |

## Security

Input validation, sanitization, security headers, and CORS configuration. No submitted metadata is persistently stored.

## Author

Dek · [GitHub](https://github.com/ken-deku) [LinkedIn](https://www.linkedin.com/in/dek-m-0a6bb22b8/}
