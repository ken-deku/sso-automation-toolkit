import { test } from "node:test";
import assert from "node:assert/strict";
// Set before the import so server.js doesn't listen on port 5001.
process.env.NODE_ENV = "test";
const { default: app } = await import("../server.js");

test("blocks an IP after 10 URL fetches in a minute", async (t) => {
  const server = app.listen(0);
  t.after(() => server.close());
  const { port } = server.address();

  // http:// URLs fail validation without a network call, but they still count toward the limit.
  const fetchOnce = () =>
    fetch(`http://127.0.0.1:${port}/api/fetch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "http://idp.test/metadata" }),
    });

  for (let i = 0; i < 10; i++) {
    assert.equal((await fetchOnce()).status, 400);
  }

  const blocked = await fetchOnce();
  assert.equal(blocked.status, 429);
  assert.match((await blocked.json()).error, /Too many URL fetches/);
});
