import express from "express";
import cors from "cors";
import { rateLimit } from "express-rate-limit";
import { fileURLToPath } from "node:url";
import { parseMetadata, fetchMetadata } from "./lib/metadata.js";

const app = express();
const PORT = process.env.PORT || 5001;

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ?? "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

app.disable("x-powered-by");

// Render runs behind a proxy. Trust it so rate limits see each visitor's real IP.
app.set("trust proxy", 1);

const fetchLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many URL fetches. Wait a minute and try again." },
});

const parseLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 60,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many requests. Wait a minute and try again." },
});

// The CSP blocks every script except our own app.js.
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

app.post("/api/fetch", fetchLimiter, async (req, res) => {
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

app.post("/api/parse", parseLimiter, (req, res) => {
  try {
    res.json(parseMetadata(req.body?.xml));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.use("/api", (req, res) => {
  res.status(404).json({ error: "That API route doesn't exist." });
});

app.use((err, req, res, next) => {
  const message = err.type === "entity.too.large" ? "The XML is larger than 2 MB." : "Bad request.";
  res.status(err.status || 500).json({ error: message });
});

// Tests start their own server.
if (process.env.NODE_ENV !== "test") {
  app.listen(PORT, () => {
    console.log(`SAML metadata parser running at http://localhost:${PORT}`);
  });
}

export default app;
