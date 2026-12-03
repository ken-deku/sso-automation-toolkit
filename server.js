import express from "express";
import cors from "cors";
import { fileURLToPath } from "node:url";
import { parseMetadata, fetchMetadata } from "./lib/metadata.js";

const app = express();
const PORT = process.env.PORT || 5001;

// Sites allowed to call the API from a browser, e.g. your Vercel URL.
// Set ALLOWED_ORIGINS on Render as a comma-separated list:
//   https://sso-automation-toolkit.vercel.app
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ?? "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

app.disable("x-powered-by");

// Browser security headers. The Content-Security-Policy only lets the page run
// our own app.js, so even if a script slipped into the page it wouldn't execute.
app.use((req, res, next) => {
  res.set({
    "Content-Security-Policy": [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' https://fonts.googleapis.com",
      "font-src https://fonts.gstatic.com",
      "connect-src 'self' https://sso-automation-toolkit.onrender.com",
      "object-src 'none'",
      "base-uri 'none'",
      "frame-ancestors 'none'",
    ].join("; "),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  next();
});

app.use("/api", cors({ origin: ALLOWED_ORIGINS, methods: ["POST"] }));
app.use(express.json({ limit: "2mb" }));
app.use(express.static(fileURLToPath(new URL("./public", import.meta.url))));

// Body: { url: "https://..." }  ->  { xml: "<EntityDescriptor ...>" }
app.post("/api/fetch", async (req, res) => {
  try {
    const { url } = req.body ?? {};
    if (typeof url !== "string" || url.length > 2048) {
      return res.status(400).json({ error: "Enter a metadata URL under 2,048 characters." });
    }
    res.json({ xml: await fetchMetadata(url.trim()) });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Body: { xml: "<EntityDescriptor ...>" }  ->  parsed values
app.post("/api/parse", (req, res) => {
  try {
    res.json(parseMetadata(req.body?.xml));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Unknown /api routes get a JSON error instead of Express's HTML 404 page.
app.use("/api", (req, res) => {
  res.status(404).json({ error: "That API route doesn't exist." });
});

// Catches bad JSON and bodies over the 2 MB limit.
app.use((err, req, res, next) => {
  const message = err.type === "entity.too.large" ? "The XML is larger than 2 MB." : "Bad request.";
  res.status(err.status || 500).json({ error: message });
});

app.listen(PORT, () => {
  console.log(`SAML metadata parser running at http://localhost:${PORT}`);
});
