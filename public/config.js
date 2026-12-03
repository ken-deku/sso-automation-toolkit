// Where the page sends its API requests.
// - Running locally (npm start): the API is on the same server, so use "".
// - Anywhere else (the Vercel site): use the Render backend.
// If your Render service gets a different URL, change it here and in vercel.json.
const RENDER_URL = "https://sso-automation-toolkit.onrender.com";

const isLocal = ["localhost", "127.0.0.1"].includes(location.hostname);

export const API_BASE = isLocal ? "" : RENDER_URL;
