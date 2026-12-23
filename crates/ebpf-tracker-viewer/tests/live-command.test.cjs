const test = require("node:test");
const assert = require("node:assert/strict");
const { parseArgs } = require("../assets/live-trace-matrix.js");

const added = ["--log-enable", "--emit", "jsonl"];

test("the viewer runs the command as it was given", () => {
  const traced = ["rustc", "--emit", "asm", "--emit=mir", "--transport=x", "--log-enable", "--", "--emit", "raw"];
  for (const options of [[], ["--transport", "perf", "--runtime", "rust", "--"]]) {
    const given = [...options, ...traced];
    assert.deepEqual(parseArgs(["--", "/bin/ebpf-tracker", ...given]).command,
      ["/bin/ebpf-tracker", ...added, ...given]);
    assert.deepEqual(parseArgs(["--", ...given]).command.slice(1), [...added, ...given]);
  }
});

test("a demo keeps its name and options", () => {
  for (const program of [[], ["/bin/ebpf-tracker"]]) {
    const given = ["demo", "--transport", "perf", "session-io-demo"];
    assert.deepEqual(parseArgs(["--", ...program, ...given]).command.slice(1),
      ["demo", ...added, "--transport", "perf", "session-io-demo"]);
  }
});
