const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { retry, file } = require("../../../site/explorer.js");
const read = name => readFileSync(path.join(__dirname, "../../..", name), "utf8");

test("the public missing-file story uses the bundled trace, including its control", () => {
  const fixture = path.join(__dirname, "../demo-library/axum-missing-file.jsonl");
  const [session, ...events] = readFileSync(fixture, "utf8").trim().split(/\r?\n/).map(JSON.parse);
  assert.deepEqual(file.events.map(e => e.record), events);
  assert.deepEqual(file.events.map(e => e.ms), events.map(e => e.timestamp_unix_ms - session.timestamp_unix_ms));
  assert.deepEqual(file.events.map(e => [e.syscall, e.result]), [
    ["openat", "File opened"], ["openat", "File not found"]
  ]);
  assert.match(file.events[1].explanation, /ENOENT/);
});

test("the retry excerpt preserves both +405 ms calls and leaves inferred addresses out of original JSON", () => {
  const start = 1797161326980;
  assert.deepEqual(retry.events.map(e => [e.ms, e.syscall, e.outcome, e.record.return_value]), [
    [398, "connect", "pending", -115], [399, "write", "success", 179],
    [405, "connect", "pending", -115], [405, "write", "success", 179]
  ]);
  assert.deepEqual(retry.targets.map(i => retry.events[i].record.bytes), [179, 179]);
  for (const { record, target, ms, explanation } of retry.events) {
    assert.equal(record.timestamp_unix_ms, start + ms);
    assert.deepEqual([record.comm, record.pid, record.fd], ["node", 560, 23]);
    assert.equal(target, "127.0.0.1:9090");
    if (record.kind === "write") {
      assert.equal(record.address, undefined);
      assert.match(explanation, /delivery/i);
    } else {
      assert.equal(record.address, target);
      assert.equal(record.errno, 115);
      assert.match(explanation, /EINPROGRESS/);
    }
  }
});

test("site examples need no connection and point to the documented release", () => {
  const html = readFileSync(path.join(__dirname, "../../../site/index.html"), "utf8");
  assert.match(html, /connect-src 'none'/);
  const links = [...html.matchAll(/href="https:\/\/github.com\/givtaj\/ebpf-tracker\/(?:blob|releases\/tag)\/([^"/]+)/g)];
  assert.ok(links.length >= 4);
  for (const link of links) assert.equal(link[1], "v0.2.0-alpha.8");
});

test("the README's promise opens the website and is the package description", () => {
  const promise = "Find out which file a containerized Rust API tried to open and what Linux returned.";
  const html = read("site/index.html");
  assert.ok(read("README.md").includes("\n" + promise + "\n"), "README.md");
  assert.ok(read("Cargo.toml").includes('description = "' + promise + '"'), "Cargo.toml");
  assert.ok(html.includes('<meta name="description" content="' + promise + '">'), "the page's description");
  // The Axum story comes first, and the page shows its lines before any script runs.
  assert.ok(file.question.startsWith(promise), "the first story");
  assert.ok(html.includes(">" + file.title.join("<br><span>") + "</span></h1>"), "the headline");
  assert.ok(html.includes(">" + file.question + "</p>"), "the text below the headline");
  assert.match(html, /value="file" checked/);
});

test("the README and the website's first page say who the tool is for", () => {
  const reader = "For Rust developers whose API runs on the laptop and fails in Docker or CI.";
  assert.ok(read("README.md").includes("\n" + reader + "\n"), "README.md");
  assert.ok(read("site/index.html").includes(">" + reader + "</p>"), "site/index.html");
});
