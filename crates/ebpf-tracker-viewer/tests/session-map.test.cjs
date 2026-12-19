const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const { analyzeCapture, buildSessionMap, parseCapture } = require("../assets/live-trace-matrix.js");

// Equal timestamps make record order significant when a descriptor is reused.
const call = (kind, result, fields = {}) => ({
  type: "syscall", timestamp_unix_ms: 1000, pid: 81, comm: "worker", kind,
  return_value: result, errno: result < 0 ? -result : 0, ...fields
});
const write = (pid, bytes) => call("write", bytes, { pid, bytes, fd: 3 });
const ids = rows => rows.map(row => row.id);

// For file and network calls, every displayed relationship must drill down to
// exactly the events shared by its endpoints, in capture order, even after folding.
function checkRelationships(map, expected) {
  assert.deepEqual(ids(map.rows), ids(expected));
  const targets = [...map.files, ...map.peers];
  if (map.unmatched) targets.push(map.unmatched);
  for (const partition of [map.programs, targets, map.edges]) {
    const all = partition.flatMap(item => ids(item.rows));
    assert.deepEqual(all.sort((a, b) => a - b), ids(expected));
  }
  for (const { program, target, rows } of map.edges) {
    assert.ok(map.programs.includes(program));
    assert.ok(targets.includes(target));
    assert.ok(rows.length);
    assert.deepEqual(ids(rows), ids(program.rows.filter(row => target.rows.includes(row))));
  }
}

test("programs combine PIDs by command and retain separate edges to a shared path", () => {
  const { rows } = analyzeCapture([
    call("open_at", 3, { file: "shared.txt" }),
    call("open_at", -2, { file: "shared.txt", pid: 82 }),
    call("open_at", 4, { file: "shared.txt", comm: "sh" }),
    call("open_at", 5, { file: "private.txt", comm: "sh" })
  ]);
  const map = buildSessionMap(rows);
  checkRelationships(map, rows);
  assert.equal(map.programs.length, 2);
  assert.deepEqual(ids(map.programs.find(p => p.title === "worker").rows), [0, 1]);
  assert.deepEqual(ids(map.files.find(f => f.title === "shared.txt").rows), [0, 1, 2]);
  assert.equal(map.edges.length, 3);
  assert.deepEqual(ids(buildSessionMap(rows, { query: "OrKe" }).rows), [0, 1]);
  assert.deepEqual(ids(buildSessionMap(rows, { query: "82" }).rows), [1]);
});

test("write filters retain inferred targets after fd reuse, isolated by PID", () => {
  const { rows } = analyzeCapture([
    call("connect", -115, { fd: 3, address: "unix:/run/Primary.sock" }),
    write(81, 11),
    write(82, 20),
    call("connect", 0, { fd: 3, address: "127.0.0.1:8080" }),
    write(81, 31),
    call("open_at", 3, { file: "/work/Report.txt" }),
    write(81, 42)
  ]);
  const map = buildSessionMap(rows, { filter: "writes" });
  checkRelationships(map, [rows[1], rows[2], rows[4], rows[6]]);
  assert.equal(map.edges.length, 4);
  assert.deepEqual(ids(map.unmatched.rows), [2]);
  assert.deepEqual(ids(map.peers.find(p => p.title === "127.0.0.1:8080").rows), [4]);
  assert.deepEqual(ids(map.files[0].rows), [6]);
  for (const [query, index] of [["PRIMARY", 1], ["report.TXT", 6]]) {
    checkRelationships(buildSessionMap(rows, { filter: "writes", query }), [rows[index]]);
  }
});

test("failed filter excludes pending connects, unknown outcomes and successful attempts", () => {
  const { rows } = analyzeCapture([
    call("connect", -115, { fd: 3, address: "127.0.0.1:80" }),
    call("connect", -111, { fd: 4, address: "127.0.0.1:81" }),
    call("open_at", -2, { file: ".git/index", comm: "git" }),
    call("open_at", 3, { file: ".git/index", comm: "git" }),
    { type: "syscall", kind: "open_at", file: ".git/index", comm: "git", pid: 81 }
  ]);
  const map = buildSessionMap(rows, { filter: "failed" });
  checkRelationships(map, [rows[1], rows[2]]);
  assert.equal(map.unmatched, null);
  checkRelationships(buildSessionMap(rows, { query: "no-such-event" }), []);
});

test("collapsed paths preserve every open, its program relationship and searchability", () => {
  const events = [];
  for (let i = 0; i < 160; i++) {
    const file = "/project/deps/module-" + i + ".js";
    events.push(call("open_at", 3, { file }), call("open_at", -2, { file, comm: "sh", pid: 99 }));
  }
  const { rows } = analyzeCapture(events);
  const map = buildSessionMap(rows);
  assert.ok(map.files.some(file => file.items?.length > 1));
  checkRelationships(map, rows);
  for (const file of map.files) {
    assert.deepEqual(ids(file.rows), ids(file.rows).sort((a, b) => a - b));
  }
  const match = buildSessionMap(rows, { query: "MODULE-159.js" });
  checkRelationships(match, rows.slice(-2));
  assert.equal(match.files[0].title, "/project/deps/module-159.js");
});

test("bundled entry-only writes stay unmatched even after a connect and nearby file opens", () => {
  const file = path.join(__dirname, "../demo-library/postcard-generator-node.jsonl");
  const { records } = parseCapture(readFileSync(file, "utf8"));
  const { rows } = analyzeCapture(records);
  const map = buildSessionMap(rows, { filter: "writes" });
  checkRelationships(map, rows.filter(row => row.kind === "write"));
  assert.equal(map.unmatched.rows.length, 2);
  assert.equal(map.files.length, 0);
  assert.equal(map.peers.length, 0);
});
