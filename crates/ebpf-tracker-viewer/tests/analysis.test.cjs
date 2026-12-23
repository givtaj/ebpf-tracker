const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync, readdirSync } = require("node:fs");
const path = require("node:path");
const { analyzeCapture, summarize, parseCapture } = require("../assets/live-trace-matrix.js");

const syscall = (kind, result, fields = {}) => ({
  type: "syscall", timestamp_unix_ms: 1001, pid: 7, comm: "sh", kind,
  return_value: result, errno: Math.max(-result, 0), ...fields
});
const connect = (address, value = -115) => syscall("connect", value, { address, fd: 3 });
const write = (value, fields) => syscall("write", value, { fd: 3, bytes: 42, ...fields });

test("network uses the latest connection per pid and fd, even at equal timestamps", () => {
  const { rows } = analyzeCapture([
    connect("db"), write(10), write(7, { pid: 8 }), connect("notify"), write(179),
    connect("notify"), write(179), connect("db", -111), write(10), write(-9)
  ]);
  const { network, unmatched } = summarize(rows);
  assert.deepEqual(network.map(p => [p.address, p.connects, p.failed, p.pending, p.bytes]), [
    ["db", 2, 1, 1, 10], ["notify", 2, 0, 2, 358]
  ]);
  assert.equal(unmatched, 3);
  assert.equal(rows[1].raw.bytes, 42);
  assert.equal(rows[1].bytes, 10);
  assert.deepEqual(network[1].writes.map(w => w.origin.id), [3, 5]);
});

test("successful opens replace stale socket associations and exec resets the pid", () => {
  const { rows } = analyzeCapture([
    connect("db", 0), write(2), syscall("open_at", 3, { file: "x" }),
    write(11), syscall("execve", -2, { file: "/missing" }), write(8),
    syscall("execve", 0, { file: "/bin/sh" }), write(19)
  ]);
  const summary = summarize(rows);
  assert.equal(summary.network[0].bytes, 2);
  assert.equal(summary.written[0].bytes, 19);
  assert.equal(summary.unmatched, 1);
  assert.equal(summary.failedExecs[0].file, "/missing");
  assert.equal(summary.programs[0].comm, "sh");
  assert.equal(summary.programs[0].starts, 1);
});

test("group all failed opens by directory and program, keeping Git permission errors separate", () => {
  const attempts = Array.from({ length: 43 }, () => syscall("open_at", -2, { comm: "git", file: ".git/config" }));
  attempts.push(syscall("open_at", -13, { comm: "git", file: ".git/config" }));
  attempts.push(syscall("open_at", -2, { comm: "node", file: ".git/config" }));
  const summary = summarize(analyzeCapture(attempts).rows);
  assert.equal(summary.opens.failed, 45);
  assert.deepEqual(summary.failures.map(g => [g.probe, g.rows.length]), [[false, 1], [false, 1], [true, 43]]);
});

test("capture extent includes final metrics, bad lines are counted, missing times stay unknown", () => {
  const input = [
    { type: "session", timestamp_unix_ms: 1000 }, connect("db"),
    { type: "syscall", kind: "write", bytes: 9 },
    { type: "aggregate", metric: "truncated_paths", value: 4, timestamp_unix_ms: 4000 }
  ];
  const { records, skipped } = parseCapture(input.map(JSON.stringify).join("\n") + "\nnull\nbad\n{}\n");
  const capture = analyzeCapture(records);
  assert.equal(skipped, 3);
  assert.equal(capture.duration, 3000);
  assert.equal(capture.metrics.get("truncated_paths"), 4);
  assert.deepEqual(capture.rows.map(r => [r.time, r.status]), [[1, "pending"], [null, "unknown"]]);
});

test("a leading UTF-8 byte-order mark does not cost the first record", () => {
  const { records, skipped } = parseCapture("\uFEFF" + JSON.stringify(connect("db")) + "\n");
  assert.equal(records.length, 1);
  assert.equal(skipped, 0);
});

// Ported from #9 (3e84fff). Only a file named .log gets the mixed-log rule.
test("mixed logs ignore application chatter but report a truncated trace record", () => {
  const before = syscall("open_at", -2, { file: "/data/input.txt" });
  const after = syscall("open_at", 3, { file: "/data/input.txt" });
  const text = [
    "#5 [builder 1/2] RUN cargo build", JSON.stringify(before),
    "application listening on port 8080", "", '{"type":"syscall","kind":"open_at"',
    '{"level":"info","message":"request complete"}', JSON.stringify(after)
  ].join("\n");
  assert.deepEqual(parseCapture(text, null, "capture.log"), { records: [before, after], skipped: 1, firstSkippedLine: 5 });
  assert.deepEqual(parseCapture(text, null, "capture.jsonl"), { records: [before, after], skipped: 4, firstSkippedLine: 1 });
});

test("a .log passes over program output that starts with { but is not JSON", () => {
  const open = syscall("open_at", 3, { file: "/data/input.txt" });
  const text = ["{", '  "level": "info"', "}", "{ ready: true }", JSON.stringify(open)].join("\n");
  assert.deepEqual(parseCapture(text, null, "capture.log"), { records: [open], skipped: 0, firstSkippedLine: null });
});

test("a .log counts valid JSON that names a record type but is not a valid record", () => {
  const text = ['{"type":"syscall","pid":7}', '{"type":"aggregate","metric":"lost_events","value":-1}'].join("\n");
  assert.deepEqual(parseCapture(text, null, "capture.log"), { records: [], skipped: 2, firstSkippedLine: 1 });
});

test("a .log reads a record behind a prefix such as a Compose service name", () => {
  const open = syscall("open_at", 3, { file: "/data/input.txt" });
  const text = ['app-1  | {"level":"info"}', `app-1  | ${JSON.stringify(open)}`].join("\n");
  assert.deepEqual(parseCapture(text, null, "capture.log"), { records: [open], skipped: 0, firstSkippedLine: null });
});

test("all bundled fixtures keep every syscall, including legacy unknowns", () => {
  const directory = path.join(__dirname, "../demo-library");
  for (const name of readdirSync(directory).filter(name => name.endsWith(".jsonl"))) {
    const { records, skipped } = parseCapture(readFileSync(path.join(directory, name), "utf8"));
    const { rows } = analyzeCapture(records);
    assert.equal(skipped, 0);
    assert.equal(rows.length, records.filter(r => r.type === "syscall").length);
    if (name.startsWith("axum")) assert.deepEqual(rows.map(row => row.time), [100, 200]);
    else assert.ok(rows.every(row => row.status === "unknown"));
    assert.deepEqual(summarize(rows).written, []);
  }
});
