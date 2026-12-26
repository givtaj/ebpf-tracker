const assert = require("node:assert/strict");
const { once } = require("node:events");
const http = require("node:http");
const path = require("node:path");
const test = require("node:test");
const { beginSource, createServer, createState } = require("../assets/live-trace-matrix.js");

const replayFile = path.join(__dirname, "../demo-library/axum-missing-file.jsonl");
const pause = { method: "POST", body: '{"action":"pause"}' };

async function startViewer(t, host) {
  const state = createState();
  // Slow, so that the replay cannot end before the test has paused it.
  beginSource(state, { replayFile, replaySpeed: 0.01 });
  const server = createServer(state, host).listen(0, "127.0.0.1");
  t.after(() => {
    state.source.stop();
    server.close();
    server.closeAllConnections();
  });
  await once(server, "listening");
  const { port } = server.address();

  // Resolves with the status and the first part of the body, because /events
  // never ends.
  const ask = (route, headers, { method, body } = {}) => new Promise((resolve, reject) => {
    const request = http.request({ host: "127.0.0.1", port, path: route, method, headers }, response => {
      response.once("data", chunk => {
        resolve({ status: response.statusCode, text: String(chunk) });
        response.destroy();
      });
    });
    request.on("error", reject);
    request.end(body);
  });
  return { state, port, ask };
}

test("the viewer answers only requests made to its own address", async t => {
  const { port, ask } = await startViewer(t, "Viewer.lan");

  for (const host of [
    `127.0.0.1:${port}`, `localhost:${port}`, `LOCALHOST:${port}`, `[::1]:${port}`,
    `192.0.2.7:${port}`, `viewer.lan:${port}`,
    "localhost:8080", "localhost" // through a forwarded port
  ]) {
    for (const route of ["/", "/snapshot", "/events"]) {
      assert.equal((await ask(route, { host })).status, 200, `${route} at ${host}`);
    }
    assert.equal((await ask("/control", { host }, pause)).status, 200, `/control at ${host}`);
  }

  for (const host of [
    `other.example:${port}`, `localhost.other.example:${port}`,
    `127.0.0.1.other.example:${port}`, `viewer.lan.other.example:${port}`, "other.example"
  ]) {
    for (const [route, options] of [["/"], ["/snapshot"], ["/events"], ["/control", pause]]) {
      const { status, text } = await ask(route, { host }, options);
      assert.equal(status, 403, `${route} at ${host}`);
      assert.match(text, /^This viewer answers only to its own address/);
    }
  }
});

test("in a browser, only the viewer's own page controls a replay", async t => {
  const { state, port, ask } = await startViewer(t, "127.0.0.1");
  const host = `127.0.0.1:${port}`;

  for (const headers of [
    { "sec-fetch-site": "cross-site" },
    { "sec-fetch-site": "same-site", origin: "http://127.0.0.1:8080" },
    { origin: "http://other.example" },
    { origin: "http://127.0.0.1:8080" },
    { origin: "null" }
  ]) {
    const { status, text } = await ask("/control", { host, ...headers }, pause);
    assert.equal(status, 403, JSON.stringify(headers));
    assert.equal(JSON.parse(text).ok, false);
  }
  assert.equal(state.replay.paused, false);

  for (const headers of [
    { "sec-fetch-site": "same-origin", origin: `http://${host}` },
    { "sec-fetch-site": "same-origin", origin: "https://proxy.example" }, // behind an HTTPS proxy
    { origin: `http://${host}` },
    {} // a script
  ]) {
    const { status } = await ask("/control", { host, ...headers }, pause);
    assert.equal(status, 200, JSON.stringify(headers));
  }
  assert.equal(state.replay.paused, true);
});
