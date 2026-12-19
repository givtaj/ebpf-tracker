const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const {
  createState, handleTraceRecord, buildSnapshot, clearTraceState, openOutcome, renderHtml,
  loadLibraryEntry
} = require("../assets/live-trace-matrix.js");

function open(fields = {}) {
  return { type: "syscall", kind: "open_at", timestamp_unix_ms: 100, pid: 42,
    comm: "axum-fixture", file: "/data/template.txt", ...fields };
}

function record(state, event) {
  handleTraceRecord(event, state, { broadcast: false });
}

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

// Exercise the actual inline script. Its replay dataset is stable during seeks,
// while the bounded /snapshot contract follows the cursor (tested above).
function browser(report) {
  const elements = new Map(), callbacks = new Map(), listeners = new Map();
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      innerHTML: "", textContent: "", value: "", style: {}, dataset: {},
      clientWidth: 900, clientHeight: 104, parentElement: {},
      querySelector: key => element(id + " " + key),
      querySelectorAll: () => [], setAttribute() {}, addEventListener() {}, focus() {},
      showModal() { this.open = true; }, close() { this.open = false; }, setPointerCapture() {},
      getContext: () => ({
        scale() {}, fillRect() {}, beginPath() {}, arc() {}, fill() {}, stroke() {},
        moveTo() {}, lineTo() {}, closePath() {}
      })
    });
    return elements.get(id);
  }
  const context = vm.createContext({
    document: { getElementById: element, addEventListener(name, handler) { listeners.set(name, handler); } },
    window: { addEventListener() {} }, location: { hash: "" },
    EventSource: class { addEventListener(name, handler) { callbacks.set(name, handler); } }
  });
  const html = renderHtml(report);
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  vm.runInContext(script, context);
  let generation = 0;
  function selectRow(index) {
    element("rows").onclick({ target: { closest: () => ({ dataset: { row: String(index) } }) } });
  }
  function clickAction(action) {
    return listeners.get("click")({ target: { closest: selector =>
      selector === "[data-action]" ? { dataset: { action } } : null } });
  }
  return { element, html, callbacks, selectRow, clickAction, show(records) {
    const data = { records, mode:"replay", name:"capture", generation:++generation,
      replay:{ supported:true, ended:true, speed:1 }, progress:{ emitted:records.length },
      library:[], skipped:0 };
    callbacks.get("capture")({ data:JSON.stringify(data) });
  } };
}

test("the activity view keeps the whole session and disambiguates writes at one timestamp", async () => {
  const write = (fd, bytes) => ({ type:"syscall", kind:"write", timestamp_unix_ms:505,
    pid:560, comm:"node", fd, bytes, return_value:bytes, errno:0 });
  const ui = browser({ mode:"report", name:"calls", records:[
    { type:"session", timestamp_unix_ms:100 }, write(1,40), write(23,179),
    { type:"aggregate", timestamp_unix_ms:3100, metric:"writes", value:2 }
  ] });
  assert.match(ui.element("time-title").innerHTML, /405 ms/);
  assert.match(ui.element("elapsed").textContent, /3000 ms/);
  assert.equal(ui.element("matches").textContent, 2);
  const plot = ui.element("points");
  const point = { offsetX:896, offsetY:91, pointerId:1 };
  plot.onpointerdown(point);
  plot.onpointerup(point);
  assert.match(ui.element("modal-title").textContent, /2 events at \+405 ms/);
  assert.match(ui.element("body").innerHTML, /40 B/);
  assert.match(ui.element("body").innerHTML, /179 B/);
  await ui.clickAction("event:1");
  assert.match(ui.element("detail").innerHTML, /179 B written/);
  ui.element("fit").onclick();
  assert.match(ui.element("ticks").innerHTML, /3000 ms/);
  assert.equal(ui.element("matches").textContent, 2);
});

test("live reconnect keeps the selected record across JSON copies and window shifts", () => {
  const ui = browser();
  const records = ["first", "next", "selected", "last"].map(file =>
    open({ file: "/data/" + file, return_value: 3, errno: 0 }));
  function capture(records, omitted = 0) {
    ui.callbacks.get("capture")({ data: JSON.stringify({
      mode: "live", name: "capture", generation: 1, records, omitted, library: [], skipped: 0
    }) });
  }
  capture(records.slice(0, 3));
  ui.selectRow(2);
  assert.match(ui.element("detail").innerHTML, /\/data\/selected/);
  capture(records);
  assert.match(ui.element("detail").innerHTML, /\/data\/selected/);
  capture(records.slice(1), 1);
  assert.match(ui.element("detail").innerHTML, /\/data\/selected/);
});

test("connect comparison pairs the retry with its own address", async () => {
  const ui = browser();
  const connect = (port, time) => ({ type: "syscall", kind: "connect", comm: "node", pid: 560,
    fd: 23, timestamp_unix_ms: time, address: "127.0.0.1:" + port, return_value: -115, errno: 115 });
  ui.show([connect(5432, 141), connect(9090, 398), connect(9090, 405)]);
  ui.selectRow(2);
  assert.match(ui.element("detail").innerHTML, /toggle-compare/);
  await ui.clickAction("toggle-compare");
  const detail = ui.element("detail").innerHTML;
  assert.match(detail, /data-action="event:1"/);
  assert.doesNotMatch(detail, /127\.0\.0\.1:5432/);
});

test("file comparisons exclude unrelated opens and unmatched writes by the same PID", () => {
  const ui = browser();
  const write = fd => ({ type: "syscall", kind: "write", comm: "axum-fixture", pid: 42,
    timestamp_unix_ms: 100, fd, bytes: 20, return_value: 20, errno: 0 });
  ui.show([
    open({ file: "/etc/ld.so.cache", return_value: 3, errno: 0 }), write(1),
    open({ file: "/repo/src.js", return_value: 4, errno: 0 }), write(4)
  ]);
  for (const index of [2, 3]) {
    ui.selectRow(index);
    assert.match(ui.element("detail").innerHTML, /\/repo\/src\.js/);
    assert.doesNotMatch(ui.element("detail").innerHTML, /toggle-compare/);
  }
});

test("the walkthrough selects the failed open, shows the control, and clears on source change", () => {
  const file = path.join(__dirname, "../demo-library/axum-missing-file.jsonl");
  const records = readFileSync(file, "utf8").trim().split(/\r?\n/).map(JSON.parse);
  const ui = browser();
  ui.show(records);
  assert.equal(ui.element("status").textContent, "Finished");
  assert.match(ui.element("answers").innerHTML, /Inspect failed file opens/);
  assert.match(ui.element("detail").innerHTML, /fixture-missing-input\.txt/);
  assert.match(ui.element("detail").innerHTML, /Compare with control/);
  assert.match(ui.element("rows").innerHTML, /file-open-control\.txt/);
  ui.show([]);
  assert.doesNotMatch(ui.element("answers").innerHTML, /Inspect failed file opens/);
});

test("replay and a standalone report escape paths and preserve full kernel evidence", () => {
  const file = '/data/<img src=x onerror="alert(1)">.txt';
  const records = [open({ file, comm: "<script>alert(2)</script>", return_value:-2, errno:2 }),
    open({ return_value:0, errno:0 }), open()];
  const replay = browser();
  replay.show(records);
  const report = browser({ records, mode:"report", name:"</script><img src=x>", skipped:0 });
  assert.equal(report.callbacks.size, 0);
  assert.equal(report.html.match(/<\/script>/g).length, 1);
  assert.equal(report.element("transport").hidden, true);
  for (const ui of [replay, report]) {
    const detail = ui.element("detail").innerHTML;
    assert.match(detail, /ENOENT \(2\): No such file or directory/);
    assert.match(detail, /PID<\/dt><dd>42/);
    assert.match(detail, /Return<\/dt><dd>-2/);
    assert.ok(detail.includes('/data/&lt;img src=x onerror=&quot;alert(1)&quot;&gt;.txt'));
    assert.ok(detail.includes("&lt;script&gt;alert(2)&lt;/script&gt;"));
    for (const id of ["detail", "rows", "answers"]) assert.doesNotMatch(ui.element(id).innerHTML, /<img|<script/);
    assert.match(ui.element("answers").innerHTML, /1 succeeded · 1 unknown/);
    assert.match(ui.element("rows").innerHTML, /Unknown/);
  }
});

test("an open result never implies a read or a file creation", () => {
  const ui = browser();
  for (const [fields, expected] of [
    [{ return_value:-2, errno:2 }, /File not found/],
    [{ return_value:7, errno:0 }, /descriptor 7/],
    [{}, /Outcome unknown/]
  ]) {
    ui.show([open({ file:"/data/result.html", ...fields })]);
    assert.match(ui.element("detail").innerHTML, expected);
    assert.doesNotMatch(ui.element("detail").innerHTML, /template read|input read|file created/);
    assert.match(ui.element("answers").innerHTML, /0 with matched writes/);
  }
});


test("a connect shows where it went when the record says so, escaped, and its descriptor otherwise", () => {
  const state = createState();
  const connect = fields => ({ type: "syscall", kind: "connect", timestamp_unix_ms: 100, pid: 42,
    comm: "axum-fixture", fd: 9, ...fields });
  record(state, connect());
  record(state, connect({ address: "127.0.0.1:5432", return_value: -115, errno: 115 }));
  record(state, connect({ address: 'unix:/run/<img src=x onerror="alert(1)">', return_value: 0, errno: 0 }));
  record(state, connect({ address: "", return_value: 0, errno: 0 }));
  record(state, connect({ address: 5432 }));
  const texts = buildSnapshot(state).recentEvents.map(event => event.text).reverse();
  assert.deepEqual(texts, [
    "axum-fixture connect fd=9",
    "axum-fixture connect 127.0.0.1:5432",
    'axum-fixture connect unix:/run/<img src=x onerror="alert(1)">',
    "axum-fixture connect fd=9",
    "axum-fixture connect fd=9"
  ]);
  const ui = browser();
  ui.show(state.records);
  const shown = ui.element("rows").innerHTML;
  assert.ok(shown.includes("127.0.0.1:5432"));
  assert.ok(shown.includes('unix:/run/&lt;img src=x onerror=&quot;alert(1)&quot;&gt;'));
  assert.equal(shown.includes("<img"), false);
});

test("a library replay that vanished is refused and the current replay keeps playing", () => {
  const state = createState();
  state.tracerEnded = true;
  state.library = [{ id: "gone", title: "Gone", replayFile: path.join(__dirname, "missing.jsonl") }];
  let stopped = false;
  state.source = { stop() { stopped = true; } };
  const result = loadLibraryEntry(state, "gone");
  assert.equal(result.ok, false);
  assert.match(result.message, /no longer readable/);
  assert.equal(stopped, false);
});
