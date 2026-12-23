const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");

const tracker = process.env.EBPF_TRACKER_TEST_BINARY ||
  path.resolve(__dirname, "../../../target/debug/ebpf-tracker");

test("CLI replay distinguishes same-path replacements and repeats partial-file warnings", async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "replay-reuse-"));
  const file = path.join(dir, "saved capture.jsonl");
  const children = new Set();
  function signalViewers(signal) {
    for (const child of children) {
      try {
        process.kill(-child.pid, signal);
      } catch (error) {
        if (error.code !== "ESRCH") throw error;
      }
    }
  }
  t.after(async () => {
    signalViewers("SIGTERM");
    await delay(150);
    signalViewers("SIGKILL");
    fs.rmSync(dir, { recursive: true, force: true });
  });

  // Restrict child commands to the viewer and inert browser openers.
  fs.symlinkSync(process.execPath, path.join(dir, "node"));
  for (const opener of ["open", "xdg-open"]) {
    fs.writeFileSync(path.join(dir, opener), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  }
  const listener = net.createServer();
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  const { port } = listener.address();
  listener.close();
  await once(listener, "close");

  async function replay(env = {}) {
    const child = spawn(tracker, ["replay", file, "--port", String(port), "--interval-ms", "1"], {
      cwd: dir, detached: true, stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, PATH: dir, EBPF_TRACKER_CACHE_DIR: path.join(dir, "cache"), ...env }
    });
    let output = "";
    child.stdout.on("data", chunk => { output += chunk; });
    child.stderr.on("data", chunk => { output += chunk; });
    await once(child, "spawn");
    children.add(child);
    child.once("close", () => children.delete(child));

    const deadline = Date.now() + 15000;
    while (Date.now() < deadline) {
      const url = output.match(/live trace viewer on (http:\/\/127\.0\.0\.1:\d+)/)?.[1];
      if (url) {
        const response = await fetch(url + "/snapshot", { signal: AbortSignal.timeout(2000) });
        const snapshot = await response.json();
        if (snapshot.tracerEnded) return { url, snapshot, output };
      } else if (!children.has(child)) {
        assert.fail("CLI exited before announcing a viewer: " + output);
      }
      await delay(50);
    }
    assert.fail("Timed out waiting for replay: " + output);
  }

  function replace(name) {
    const record = { type: "syscall", kind: "open_at", comm: "worker", pid: 7,
      file: "/data/" + name, return_value: -2, errno: 2, timestamp_unix_ms: 100 };
    fs.writeFileSync(file + ".new", JSON.stringify(record) + '\n{"type":"syscall",');
    fs.utimesSync(file + ".new", 1700000000, 1700000000);
    fs.renameSync(file + ".new", file);
  }

  replace("first");
  const first = await replay();
  assert.equal(first.snapshot.recentOpenFailures[0].file, "/data/first");
  const [otherName] = await once(
    http.get(first.url + "/snapshot", { headers: { host: "other.example" } }), "response");
  assert.equal(otherName.statusCode, 403);
  otherName.resume();
  replace("later"); // Same byte count and modification time, different event.
  const second = await replay();
  assert.notEqual(second.url, first.url);
  const reused = await replay();
  assert.equal(reused.url, second.url);
  for (const { snapshot, output } of [second, reused]) {
    assert.equal(snapshot.recentOpenFailures[0].file, "/data/later");
    assert.equal(snapshot.progress.emitted, 1);
    assert.equal(snapshot.skipped, 1);
    assert.equal(snapshot.firstSkippedLine, 2);
    assert.match(output, /Skipped 1 line that is not a trace record \(first at line 2\)/);
  }

  // A different viewer script (a new release or a local edit) never reuses the old viewer.
  const edited = path.join(dir, "edited-viewer.js");
  fs.writeFileSync(edited, fs.readFileSync(path.join(__dirname, "../assets/live-trace-matrix.js"), "utf8") + "\n// edited\n");
  const fresh = await replay({ EBPF_TRACKER_VIEWER_SCRIPT: edited });
  assert.notEqual(fresh.url, second.url);
  assert.notEqual(fresh.snapshot.viewerSha256, second.snapshot.viewerSha256);
});
