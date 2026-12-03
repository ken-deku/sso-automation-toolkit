// Local runs call their own server. The deployed page calls Render.
const RENDER_URL = "https://sso-automation-toolkit.onrender.com";

const isLocal = ["localhost", "127.0.0.1"].includes(location.hostname);

export const API_BASE = isLocal ? "" : RENDER_URL;
