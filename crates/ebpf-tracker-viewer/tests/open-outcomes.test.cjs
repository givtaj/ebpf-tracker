const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const {
  createState, handleTraceRecord, buildSnapshot, clearTraceState, openOutcome, renderHtml,
  scanReplayLines
} = require("../assets/live-trace-matrix.js");

function open(fields = {}) {
  return { type: "syscall", kind: "open_at", timestamp_unix_ms: 100, pid: 42,
    comm: "axum-fixture", file: "/data/template.txt", ...fields };
}

function record(state, event) {
  handleTraceRecord(event, state, { broadcast: false });
}

test("JSONL scanning counts rejected physical lines and preserves surrounding records", () => {
  const session = { type: "session", timestamp_unix_ms: 99, demo_name: "fixture", product_name: "test" };
  const syscall = open({ return_value: -2, errno: 2 });
  const aggregate = { type: "aggregate", timestamp_unix_ms: 101, metric: "openat", value: 1 };
  const text = [
    "", JSON.stringify(session), "  ", '{"type":"syscall"', "null",
    JSON.stringify(syscall), '{"type":"unexpected"}', JSON.stringify(aggregate)
  ].join("\r\n");
  const records = [];
  const diagnostics = scanReplayLines(text, "capture.jsonl", event => records.push(event));
  assert.deepEqual(records, [session, syscall, aggregate]);
  assert.deepEqual(diagnostics, { rejectedLines: 3, firstRejectedLine: 4 });
});

test("mixed logs ignore application chatter but report a truncated trace record", () => {
  const before = open();
  const after = open({ return_value: 0, errno: 0 });
  const text = [
    "#5 [builder 1/2] RUN cargo build", JSON.stringify(before),
    "application listening on port 8080", "", '{"type":"syscall","kind":"open_at"',
    '{"level":"info","message":"request complete"}', JSON.stringify(after)
  ].join("\n");
  const records = [];
  const diagnostics = scanReplayLines(text, "capture.log", event => records.push(event));
  assert.deepEqual(records, [before, after]);
  assert.deepEqual(diagnostics, { rejectedLines: 1, firstRejectedLine: 5 });
});

test("open results distinguish success, named failure, and unobserved or invalid outcomes", () => {
  const state = createState();
  const known = [
    open({ return_value: -2, errno: 2 }),
    open({ return_value: -13, errno: 13 }),
    open({ return_value: 0, errno: 0 }),
    open({ return_value: 5, errno: 0 })
  ];
  const unknown = [
    open(), open({ return_value: 3 }), open({ errno: 2 }),
    open({ return_value: -2, errno: 0 }), open({ return_value: 3, errno: 2 }),
    open({ return_value: "3", errno: 0 }), open({ return_value: null, errno: null }),
    open({ return_value: 0.5, errno: 0 })
  ];
  [...known, ...unknown].forEach(event => record(state, event));
  const snapshot = buildSnapshot(state);
  assert.deepEqual(snapshot.openOutcomes, { succeeded: 2, failed: 2, unknown: 8 });
  assert.match(snapshot.recentOpenFailures[0].open_outcome.label, /EACCES \(13\): Permission denied/);
  assert.match(snapshot.recentOpenFailures[1].text, /ENOENT \(2\): No such file or directory/);
  assert.match(openOutcome(known[2]).label, /opened \(fd 0\)/);
  for (const event of unknown) assert.equal(openOutcome(event).status, "unknown");
  assert.match(openOutcome(open({ return_value: -122, errno: 122 })).label, /errno 122/);
});

test("failure evidence survives subsequent activity, stays bounded, and resets on rewind", () => {
  const state = createState();
  record(state, open({ return_value: -2, errno: 2, file: "/data/missing-template.txt" }));
  for (let i = 0; i < 250; i++) {
    record(state, { type: "syscall", kind: "write", comm: "axum-fixture", pid: 42, bytes: 4 });
  }
  assert.equal(buildSnapshot(state).recentEvents.some(event => event.kind === "open_at"), false);
  assert.equal(buildSnapshot(state).recentOpenFailures[0].file, "/data/missing-template.txt");
  for (let i = 0; i < 40; i++) {
    record(state, open({ file: `/data/missing-${i}`, return_value: -2, errno: 2 }));
  }
  const snapshot = buildSnapshot(state);
  assert.equal(snapshot.openOutcomes.failed, 41);
  assert.equal(snapshot.recentOpenFailures.length, 32);
  assert.equal(snapshot.recentOpenFailures[0].file, "/data/missing-39");
  clearTraceState(state);
  assert.deepEqual(buildSnapshot(state).openOutcomes, { succeeded: 0, failed: 0, unknown: 0 });
  assert.deepEqual(buildSnapshot(state).recentOpenFailures, []);
});

// Execute the actual inline UI script with a minimal DOM surface. This checks
// the rendered failure evidence and escaping without a browser dependency.
function browser() {
  const elements = new Map();
  const callbacks = new Map();
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      innerHTML: "", textContent: "", value: "1", style: { setProperty() {} },
      classList: { toggle() {} }, addEventListener() {}, setAttribute() {}, removeAttribute() {},
      querySelector() { return null; }, getContext() { return { setTransform() {}, clearRect() {} }; }
    });
    return elements.get(id);
  }
  const context = vm.createContext({
    document: { getElementById: element },
    window: { innerWidth: 1024, innerHeight: 768, devicePixelRatio: 1, addEventListener() {},
      matchMedia() { return { matches: true, addEventListener() {} }; } },
    EventSource: class { addEventListener(name, handler) { callbacks.set(name, handler); } },
    requestAnimationFrame() {}, console
  });
  const script = renderHtml().match(/<script>([\s\S]*?)<\/script>/)[1];
  vm.runInContext(script, context);
  function send(name, payload) {
    callbacks.get(name)({ data: JSON.stringify(payload) });
  }
  return { element, send, show(snapshot) { send("snapshot", snapshot); } };
}

test("the bundled walkthrough leads to the failure and clears its link when rewound", () => {
  const state = createState();
  state.mode = "replay";
  const file = path.join(__dirname, "../demo-library/axum-missing-file.jsonl");
  for (const line of readFileSync(file, "utf8").trim().split(/\r?\n/)) {
    record(state, JSON.parse(line));
  }
  const ui = browser();
  ui.show(buildSnapshot(state));
  assert.equal(ui.element("source-label").textContent, "Saved trace replay");
  assert.equal(ui.element("story-signal").textContent, "1 failed file open");
  assert.equal(ui.element("story-failure-link").hidden, false);
  assert.match(ui.element("open-failures").innerHTML, /fixture-missing-input\.txt/);
  assert.match(ui.element("recent-events").innerHTML, /file-open-control\.txt — opened/);
  clearTraceState(state);
  ui.show(buildSnapshot(state));
  assert.equal(ui.element("story-failure-link").hidden, true);
});

test("partial replay diagnostics stay visible through completion and clear for a clean capture", () => {
  const ui = browser();
  const snapshot = buildSnapshot(createState());
  const partial = { emitted: 1, total: 2, rejectedLines: 1, firstRejectedLine: 5 };
  const progress = ui.element("progress-box");
  ui.show({ ...snapshot, mode: "replay", progress: partial });
  assert.match(progress.textContent, /1\s*\/\s*2/);
  assert.match(progress.textContent, /1 line rejected/i);
  assert.match(progress.textContent, /line 5\b/i);
  ui.send("status", { status: "ended", progress: { ...partial, emitted: 2 } });
  assert.match(progress.textContent, /2\s*\/\s*2/);
  assert.match(progress.textContent, /1 line rejected/i);
  assert.match(progress.textContent, /line 5\b/i);
  ui.show({ ...snapshot, mode: "replay", progress: { emitted: 0, total: 3, rejectedLines: 0 } });
  assert.match(progress.textContent, /0\s*\/\s*3/);
  assert.doesNotMatch(progress.textContent, /rejected|line 5\b/i);
});

test("replay UI shows full path, process, error, legacy unknown count and escaped untrusted text", () => {
  const state = createState();
  const maliciousPath = '/data/<img src=x onerror="alert(1)">.txt';
  record(state, open({ file: maliciousPath, comm: '<script>alert(2)</script>', return_value: -2, errno: 2 }));
  record(state, open({ return_value: 0, errno: 0 }));
  record(state, open());
  const ui = browser();
  ui.show(buildSnapshot(state));
  const failures = ui.element("open-failures").innerHTML;
  assert.match(failures, /ENOENT \(2\): No such file or directory/);
  assert.match(failures, /pid 42/);
  assert.match(failures, /return -2/);
  assert.match(failures, /No such file or directory<br>&lt;script&gt;alert\(2\)&lt;\/script&gt; pid 42/);
  assert.match(failures, /class="open-failure-detail"/);
  assert.match(renderHtml(), /#open-failures \.open-failure-detail\s*\{\s*min-width: 0;\s*overflow-wrap: anywhere;/);
  assert.ok(failures.includes('/data/&lt;img src=x onerror=&quot;alert(1)&quot;&gt;.txt'));
  assert.ok(failures.includes('&lt;script&gt;alert(2)&lt;/script&gt;'));
  assert.equal(failures.includes("<img"), false);
  assert.equal(failures.includes("<script"), false);
  assert.equal(ui.element("open-outcome-summary").textContent, "1 failed · 1 succeeded · 1 outcome unknown");
  assert.match(ui.element("recent-events").innerHTML, /attempt \(outcome unknown\)/);
  clearTraceState(state);
  record(state, open());
  ui.show(buildSnapshot(state));
  assert.equal(ui.element("open-outcome-summary").textContent, "0 failed · 0 succeeded · 1 outcome unknown");
  assert.match(ui.element("open-failures").innerHTML, /unknown outcomes are not counted as successful/);
});

test("session journey never turns a failed or unknown open into a read", () => {
  const ui = browser();
  for (const [fields, expected] of [
    [{ return_value: -2, errno: 2 }, /failed: ENOENT \(2\)/],
    [{ return_value: 7, errno: 0 }, /opened \(fd 7\)/],
    [{}, /attempt: unknown/],
  ]) {
    const state = createState();
    record(state, open({ file: "/data/templates/input.txt", ...fields }));
    ui.show(buildSnapshot(state));
    const journey = ui.element("trace-map").innerHTML;
    assert.match(journey, expected);
    assert.doesNotMatch(journey, /template read|input read|artifact open/);
    assert.match(ui.element("story-signal-detail").textContent, /open attempts/);
  }
  const state = createState();
  record(state, open({ file: "/data/result.html", return_value: -2, errno: 2 }));
  ui.show(buildSnapshot(state));
  assert.match(ui.element("story-outcome-detail").textContent, /creation is not established/);
});

// The VM harness stores SVG as markup. Read a labeled group up to its matching
// closing tag so that nested nodes and labels from adjacent groups stay separate.
function svgGroup(svg, label) {
  let start, depth = 0;
  for (const tag of svg.matchAll(/<g\b[^>]*>|<\/g>/g)) {
    if (start === undefined) {
      if (!tag[0].includes('aria-label="' + label + '"')) continue;
      start = tag.index;
    }
    depth += tag[0] === "</g>" ? -1 : 1;
    if (depth === 0) return svg.slice(start, tag.index + tag[0].length);
  }
  assert.fail("Missing or incomplete SVG group: " + label);
}

test("the session map keeps a worker's activity separate from the primary workload", () => {
  const state = createState();
  record(state, { type: "session", timestamp_unix_ms: 100, demo_name: "traced-api" });
  record(state, { type: "syscall", timestamp_unix_ms: 101, kind: "execve", comm: "traced-api", pid: 7 });
  record(state, open({
    timestamp_unix_ms: 102, comm: "worker", pid: 8, file: "/data/report.html", return_value: -2, errno: 2
  }));
  for (let i = 0; i < 5; i++) {
    record(state, { type: "syscall", timestamp_unix_ms: 103 + i, kind: "connect", comm: "worker", pid: 8, fd: 9 + i });
  }

  const ui = browser();
  ui.show(buildSnapshot(state));
  assert.match(ui.element("focus-box").textContent, /traced-api/);
  assert.equal(ui.element("metric-connect").textContent, "5");
  const failures = ui.element("open-failures").innerHTML;
  assert.match(failures, /\/data\/report\.html/);
  assert.match(failures, /ENOENT \(2\)/);
  assert.match(failures, /worker pid 8/);
  const recent = ui.element("recent-events").innerHTML;
  assert.equal((recent.match(/worker connect fd=/g) || []).length, 5);

  const map = ui.element("trace-map").innerHTML;
  const [relationships, journey] = map.split(/>journey<\/text>/i);
  assert.ok(journey, "expected a chronological journey after the map");
  const center = svgGroup(relationships, "Focused process");
  const peers = svgGroup(relationships, "Other observed processes");
  assert.match(center, /traced-api/);
  assert.match(center, /\bpid\s+7\b/i);
  assert.match(center, /0 open \/ 0 connect \/ 0 write/);
  assert.match(peers, /worker/);
  assert.match(peers, /\bpid\s+8\b/i);
  assert.match(peers, /1 open \/ 5 connect \/ 0 write/);
  assert.doesNotMatch(relationships, /<path\b|>execve<\/text>/, "the capture establishes no primary relationship edges");
  assert.doesNotMatch(relationships.replace(peers, ""), /report\.html|>network<\/text>/);
  assert.match(journey, />execve<\/text>/, "the observed primary exec belongs in the journey");
  assert.match(journey, /failed: ENOENT \(2\)/);
});

test("the session map distinguishes identical names by PID inside its last 24 syscalls", () => {
  const state = createState();
  const base = { type: "syscall", comm: "api", pid: 7 };
  record(state, { type: "session", timestamp_unix_ms: 100, demo_name: "api" });
  record(state, { ...base, timestamp_unix_ms: 101, kind: "connect", fd: 3 });
  for (let i = 0; i < 23; i++) {
    record(state, { ...base, timestamp_unix_ms: 102 + i, kind: "write", bytes: 42 });
  }
  record(state, open({ timestamp_unix_ms: 125, comm: "api", pid: 8, return_value: 4, errno: 0 }));

  const ui = browser();
  ui.show(buildSnapshot(state));
  const map = ui.element("trace-map").innerHTML;
  const center = svgGroup(map, "Focused process");
  const peers = svgGroup(map, "Other observed processes");
  assert.match(center, /\bpid\s+8\b/i);
  assert.match(center, /1 open \/ 0 connect \/ 0 write/);
  assert.match(peers, /\bpid\s+7\b/i);
  assert.match(peers, /0 open \/ 0 connect \/ 23 write/);
  assert.equal(ui.element("metric-connect").textContent, "1", "the aged-out connect still counts in session totals");
});
