const test = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");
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

test("Docker gets the dashboard's command as it was typed", async t => {
  const root = path.resolve(__dirname, "../../..");
  const tracker = process.env.EBPF_TRACKER_TEST_BINARY || path.join(root, "target/debug/ebpf-tracker");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "live-command-"));
  // PATH holds nothing but Node and the stand-in for Docker.
  fs.symlinkSync(process.execPath, path.join(dir, "node"));
  fs.symlinkSync(path.join(root, "tests/stand-ins/docker"), path.join(dir, "docker"));
  const typed = ["cargo", "rustc", "--", "--emit", "asm"];
  const cli = spawn(tracker, ["--dashboard", ...typed], {
    cwd: dir, detached: true, stdio: "ignore",
    env: { ...process.env, PATH: dir, EBPF_TRACKER_CACHE_DIR: path.join(dir, "cache") }
  });
  t.after(() => {
    process.kill(-cli.pid, "SIGKILL");
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });

  // The session log holds what the stand-in prints about its run.
  const logs = path.join(dir, "logs");
  const deadline = Date.now() + 15000;
  let run;
  while (!run && Date.now() < deadline) {
    await delay(50);
    const names = fs.existsSync(logs) ? fs.readdirSync(logs) : [];
    const log = names.map(name => fs.readFileSync(path.join(logs, name), "utf8")).join("");
    run = log.match(/^stand-in: (.* run .*)\n/m)?.[1];
  }
  assert.ok(run?.endsWith(" bpftrace " + typed.join(" ")), `Docker was told: ${run}`);
});

test("a demo keeps its name and options", () => {
  for (const program of [[], ["/bin/ebpf-tracker"]]) {
    const given = ["demo", "--transport", "perf", "session-io-demo"];
    assert.deepEqual(parseArgs(["--", ...program, ...given]).command.slice(1),
      ["demo", ...added, "--transport", "perf", "session-io-demo"]);
  }
});
