const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const {
  beginSource, createState, buildSnapshot, handleTraceRecord
} = require("../assets/live-trace-matrix.js");

test("seeking rewinds outcomes without re-stamping the capture, including after finish", t => {
  const state = createState();
  beginSource(state, {
    replayFile:path.join(__dirname, "../demo-library/axum-missing-file.jsonl"), replaySpeed:1
  });
  t.after(() => state.source.stop());
  const control = (action, value) => assert.ok(state.source.control(action, { value }).ok);
  control("seek", 200);
  assert.equal(buildSnapshot(state).tracerEnded, true);
  assert.equal(buildSnapshot(state).openOutcomes.failed, 1);
  control("seek", 150);
  const paused = buildSnapshot(state);
  assert.equal(paused.openOutcomes.failed, 0);
  assert.equal(paused.recentEvents[0].timestamp_unix_ms, 1774500000100);
  assert.equal(paused.recentEvents[0].since_start_ms, 100);
  assert.equal(paused.replay.paused, true);
  assert.equal(paused.replay.positionMs, 150);
  control("step");
  assert.equal(buildSnapshot(state).recentOpenFailures[0].since_start_ms, 200);
  control("restart");
  control("pause");
  assert.equal(buildSnapshot(state).openOutcomes.failed, 0);
  assert.equal(state.records.length, 3);
  assert.equal(state.replay.paused, true);
  assert.equal(state.source.control("seek", { value:"bad" }).ok, false);
});

test("live history is bounded separately from cumulative counters", () => {
  const state = createState();
  for (let i = 0; i < 20001; i++) {
    handleTraceRecord({ type:"syscall", kind:"open_at", comm:"bash", pid:1,
      timestamp_unix_ms:i, file:"/config" }, state, { broadcast:false });
  }
  assert.equal(state.records.length + state.omitted, 20001);
  assert.ok(state.omitted > 0);
  assert.equal(buildSnapshot(state).openOutcomes.unknown, 20001);
});
