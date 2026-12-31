const test = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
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

test("a command can have a name that begins with a dash", () => {
  const traced = ["-tool", "--emit", "asm"];
  for (const given of [traced, ["--", ...traced]]) {
    assert.deepEqual(parseArgs(["--", ...given]).command.slice(1), [...added, "--", ...traced]);
  }
});

// Starts the CLI in a process group of its own, with a stand-in for Docker.
function dashboard(t, typed, env = {}) {
  const root = path.resolve(__dirname, "../../..");
  const tracker = process.env.EBPF_TRACKER_TEST_BINARY || path.join(root, "target/debug/ebpf-tracker");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "live-command-"));
  // PATH holds nothing but Node and the stand-in for Docker.
  fs.symlinkSync(process.execPath, path.join(dir, "node"));
  fs.symlinkSync(path.join(root, "tests/stand-ins/docker"), path.join(dir, "docker"));
  const containers = path.join(dir, "containers");
  fs.mkdirSync(containers);
  const cli = spawn(tracker, ["--dashboard", ...typed], {
    cwd: dir, detached: true, stdio: "ignore",
    env: { ...process.env, PATH: dir, EBPF_TRACKER_CACHE_DIR: path.join(dir, "cache"), CONTAINERS: containers, ...env }
  });
  t.after(() => {
    send("SIGKILL", -cli.pid);
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  return { cli, containers, logs: path.join(dir, "logs") };
}

// Returns whether there was a process to send the signal to.
function send(signal, pid) {
  try {
    return process.kill(pid, signal);
  } catch {
    return false;
  }
}

// Waits until the files of a folder have a match.
async function waitFor(pattern, dir) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    const names = fs.existsSync(dir) ? fs.readdirSync(dir) : [];
    const text = names.map(name => fs.readFileSync(path.join(dir, name), "utf8")).join("");
    const found = text.match(pattern);
    if (found) return found[1];
    await delay(50);
  }
}

test("Docker gets the dashboard's command as it was typed", async t => {
  const typed = ["cargo", "rustc", "--", "--emit", "asm"];
  // The session log holds what the stand-in prints about its run.
  const run = await waitFor(/^stand-in: (.* run .*)\n/m, dashboard(t, typed).logs);
  assert.ok(run?.endsWith(" bpftrace " + typed.join(" ")), `Docker was told: ${run}`);
});

for (const [signal, target, name] of [
  ["SIGTERM", 1, "a signal to the CLI alone"],
  ["SIGINT", -1, "Ctrl-C, which a terminal sends to the whole group,"]
]) {
  test(`${name} stops the dashboard's command`, async t => {
    const { cli, containers } = dashboard(t, ["/bin/true"]);
    const command = Number(await waitFor(/^(\d+)\n/, containers));
    assert.ok(send(0, command), "the command should run");
    const ended = once(cli, "exit", { signal: AbortSignal.timeout(15000) });
    send(signal, target * cli.pid);
    assert.equal((await ended)[1], signal);
    assert.equal(send(0, command), false, "the command still ran when the CLI had ended");
  });
}

test("a new dashboard does not reuse one that is still stopping the same command", async t => {
  const old = dashboard(t, ["/bin/true"], { RM_HANGS: "1" });
  assert.ok(await waitFor(/^(\d+)\n/, old.containers), "the command should run");
  send("SIGINT", -old.cli.pid);
  const { containers } = dashboard(t, ["/bin/true"]);
  assert.ok(await waitFor(/^(\d+)\n/, containers), "the command should run again");
});

test("a demo keeps its name and options", () => {
  for (const program of [[], ["/bin/ebpf-tracker"]]) {
    const given = ["demo", "--transport", "perf", "session-io-demo"];
    assert.deepEqual(parseArgs(["--", ...program, ...given]).command.slice(1),
      ["demo", ...added, "--transport", "perf", "session-io-demo"]);
  }
});
