#!/usr/bin/env node

const { createHash } = require("crypto");
const fs = require("fs");
const http = require("http");
const net = require("net");
const path = require("path");
const { spawn } = require("child_process");

const DEFAULT_PORT = 43115;
const DEFAULT_HOST = "127.0.0.1";
const USER_FACING_TARGET = ["ebpf-tracker", "demo", "session-io-demo"];
const REPO_FALLBACK_TARGET = ["./target/debug/ebpf-tracker", "demo", "session-io-demo"];
const MAX_PORT_RETRIES = 16;
// A viewer is reused only when it runs this exact script, so a new release or a
// local edit starts a fresh viewer.
const VIEWER_SHA256 = createHash("sha256").update(fs.readFileSync(__filename)).digest("hex");
const BUNDLED_REPLAYS = [
  {
    id: "bundled:axum-missing-file",
    fileName: "axum-missing-file.jsonl",
    title: "Axum Missing File",
    detail: "Synthetic example · one failed file open and one successful control",
    demoName: "axum-missing-file"
  },
  {
    id: "bundled:session-io-demo",
    fileName: "session-io-demo.jsonl",
    title: "Session IO Demo",
    detail: "Bundled replay · build plus runtime side effects",
    demoName: "session-io-demo"
  },
  {
    id: "bundled:postcard-generator-rust",
    fileName: "postcard-generator-rust.jsonl",
    title: "Postcard Generator Rust",
    detail: "Bundled replay · visible artifact with Rust",
    demoName: "postcard-generator-rust"
  },
  {
    id: "bundled:postcard-generator-node",
    fileName: "postcard-generator-node.jsonl",
    title: "Postcard Generator Node",
    detail: "Bundled replay · visible artifact with Node",
    demoName: "postcard-generator-node"
  }
];

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const state = createState();
  state.library = discoverReplayLibrary();
  state.command = formatSourceLabel(options);
  state.mode = options.replayFile ? "replay" : "live";
  state.status = "starting";

  let capture = options.replayFile ? readReplayCapture(options.replayFile) : null;
  const reused = await findReusableViewer(options, state.command, state.mode, capture?.sha256);
  if (reused) {
    warnAboutSkippedLines(reused.snapshot);
    console.error(`live trace viewer on ${reused.url}`);
    console.error(`reusing existing viewer: ${state.command.join(" ")}`);
    return;
  }

  const server = createServer(state, options.host);

  const announceListening = () => {
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : options.port;
    const url = `http://${options.host}:${port}`;
    state.url = url;
    state.status = "running";
    beginSource(state, options, capture);
    capture = null;
    console.error(`live trace viewer on ${url}`);
    console.error(`${state.mode === "replay" ? "replaying" : "tracing"}: ${state.command.join(" ")}`);
  };

  const listenOnPort = (port, retriesRemaining) => {
    server.once("error", (error) => {
      if (error && error.code === "EADDRINUSE" && retriesRemaining > 0) {
        const nextPort = port + 1;
        console.error(`viewer port ${port} busy, retrying ${nextPort}`);
        listenOnPort(nextPort, retriesRemaining - 1);
        return;
      }

      throw error;
    });

    server.listen(port, options.host);
  };

  // Register once: a listen callback per port retry would start the source again.
  server.once("listening", announceListening);
  listenOnPort(options.port, MAX_PORT_RETRIES);

  const shutdown = (signal) => {
    if (!state.tracerEnded) {
      state.status = "stopping";
      broadcast(state, "status", { status: "stopping", signal });
    }
    if (state.source) {
      state.source.stop(signal);
    }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1000).unref();
  };

  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}

function parseArgs(args) {
  let port = DEFAULT_PORT;
  let host = DEFAULT_HOST;
  let replayFile = null;
  let replaySpeed = 1;
  let replayIntervalMs = null;
  let focusComm = null;
  const command = [];

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--port") {
      port = Number(args[index + 1]);
      index += 1;
      continue;
    }
    if (arg === "--host") {
      host = args[index + 1];
      index += 1;
      continue;
    }
    if (arg === "--replay") {
      replayFile = args[index + 1];
      index += 1;
      continue;
    }
    if (arg === "--speed") {
      replaySpeed = Number(args[index + 1]);
      index += 1;
      continue;
    }
    if (arg === "--interval-ms") {
      replayIntervalMs = Number(args[index + 1]);
      index += 1;
      continue;
    }
    if (arg === "--focus-comm") {
      focusComm = args[index + 1];
      index += 1;
      continue;
    }
    if (arg === "--") {
      command.push(...args.slice(index + 1));
      break;
    }
    command.push(arg);
  }

  if (replayFile) {
    return {
      port,
      host,
      replayFile,
      replaySpeed: Number.isFinite(replaySpeed) && replaySpeed > 0 ? replaySpeed : 1,
      replayIntervalMs:
        Number.isFinite(replayIntervalMs) && replayIntervalMs > 0 ? replayIntervalMs : null,
      focusComm
    };
  }

  const finalCommand = ensureViewerCommand(command);

  return { port, host, command: finalCommand, replayFile: null, focusComm: null, replaySpeed: 1, replayIntervalMs: null };
}

function ensureViewerCommand(command) {
  const finalCommand = command.length ? command.slice() : defaultViewerTarget();

  if (isTrackerBinary(finalCommand[0])) {
    return [finalCommand[0], ...ensureTrackerArgsJsonl(finalCommand.slice(1))];
  }

  if (finalCommand[0] === "demo") {
    return [resolveTrackerBinary(), ...ensureTrackerArgsJsonl(finalCommand)];
  }

  return [resolveTrackerBinary(), ...ensureTrackerArgsJsonl(finalCommand)];
}

function defaultViewerTarget() {
  return [resolveTrackerBinary(), "demo", "session-io-demo"];
}

function resolveTrackerBinary() {
  if (commandExistsOnPath(USER_FACING_TARGET[0])) {
    return USER_FACING_TARGET[0];
  }
  return REPO_FALLBACK_TARGET[0];
}

function commandExistsOnPath(command) {
  const pathValue = process.env.PATH || "";
  const pathEntries = pathValue.split(path.delimiter).filter(Boolean);

  for (const entry of pathEntries) {
    const candidate = path.join(entry, command);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return true;
    } catch {
      // Ignore missing or non-executable candidates.
    }
  }

  return false;
}

function ensureTrackerArgsJsonl(args) {
  if (!args.length) {
    return ["--log-enable", "--emit", "jsonl", "--transport", "bpftrace"];
  }

  const hasTransport = args.some((arg) => arg === "--transport" || arg.startsWith("--transport="));
  const hasLogEnable = args.includes("--log-enable");

  if (args[0] === "demo") {
    return [
      "demo",
      ...(hasLogEnable ? [] : ["--log-enable"]),
      "--emit",
      "jsonl",
      ...(hasTransport ? [] : ["--transport", "bpftrace"]),
      ...stripEmitArgs(args.slice(1))
    ];
  }

  return [
    ...(hasLogEnable ? [] : ["--log-enable"]),
    "--emit",
    "jsonl",
    ...(hasTransport ? [] : ["--transport", "bpftrace"]),
    ...stripEmitArgs(args)
  ];
}

function stripEmitArgs(args) {
  const filtered = [];

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--emit") {
      index += 1;
      continue;
    }
    if (arg.startsWith("--emit=")) {
      continue;
    }
    filtered.push(arg);
  }

  return filtered;
}

function isTrackerBinary(program) {
  if (!program) {
    return false;
  }
  return program === "ebpf-tracker" || program === "./target/debug/ebpf-tracker" || program.endsWith("/ebpf-tracker");
}

function createState() {
  return {
    clients: new Set(),
    recentEvents: [],
    counters: emptyCounters(),
    processCounts: new Map(),
    fileCounts: new Map(),
    openOutcomes: { succeeded: 0, failed: 0, unknown: 0 },
    recentOpenFailures: [],
    writes: [],
    startedAt: null,
    records: [],
    skipped: 0,
    firstSkippedLine: null,
    omitted: 0,
    diagnostics: "",
    captureName: "",
    focusComm: null,
    tracerEnded: false,
    exitCode: null,
    exitSignal: null,
    url: null,
    command: [],
    mode: "live",
    replaySha256: null,
    status: "starting",
    progress: { emitted: 0, total: 0 },
    library: [],
    activeLibraryId: null,
    intelligence: null,
    sourceGeneration: 0,
    replay: {
      supported: false,
      paused: false,
      speed: 1,
      stepSize: 8,
      ended: false
    },
    source: null
  };
}

function defaultReplayState() {
  return {
    supported: false,
    paused: false,
    speed: 1,
    stepSize: 8,
    ended: false
  };
}

function beginSource(state, options, capture = options.replayFile ? readReplayCapture(options.replayFile) : null) {
  const generation = state.sourceGeneration + 1;
  state.sourceGeneration = generation;
  state.source = null;
  state.activeLibraryId = options.libraryId || null;
  state.command = formatSourceLabel(options);
  state.mode = options.replayFile ? "replay" : "live";
  state.replaySha256 = capture?.sha256 ?? null;
  state.status = "running";
  state.tracerEnded = false;
  state.exitCode = null;
  state.exitSignal = null;
  state.progress = { emitted: 0, total: 0 };
  state.replay = defaultReplayState();
  state.records = [];
  state.skipped = state.omitted = 0;
  state.firstSkippedLine = null;
  state.diagnostics = "";
  state.captureName = "Live capture";
  state.focusComm = null;
  clearTraceState(state);

  const source = options.replayFile
    ? startReplay(options, capture, state, generation, (code, signal) => finishSource(state, generation, code, signal))
    : startTracer(options, state, generation, (code, signal) => finishSource(state, generation, code, signal));
  state.source = source;
}

function discoverReplayLibrary() {
  const entries = [];
  const seen = new Set();

  for (const entry of discoverBundledReplayEntries()) {
    if (seen.has(entry.replayFile)) {
      continue;
    }
    seen.add(entry.replayFile);
    entries.push(entry);
  }

  for (const entry of discoverRecordedReplayEntries()) {
    if (seen.has(entry.replayFile)) {
      continue;
    }
    seen.add(entry.replayFile);
    entries.push(entry);
  }

  return entries;
}

function discoverBundledReplayEntries() {
  const roots = bundledReplayRoots();
  const entries = [];

  for (const descriptor of BUNDLED_REPLAYS) {
    for (const root of roots) {
      const replayFile = path.join(root, descriptor.fileName);
      if (!fs.existsSync(replayFile)) {
        continue;
      }
      const summary = summarizeReplayFile(replayFile);
      if (!summary) {
        continue;
      }
      entries.push({
        id: descriptor.id,
        title: descriptor.title,
        detail: descriptor.detail,
        source: "bundled",
        demoName: summary.demoName || descriptor.demoName,
        replayFile,
        totalRecords: summary.totalRecords
      });
      break;
    }
  }

  return entries;
}

function discoverRecordedReplayEntries() {
  const entries = [];

  for (const root of repoRootCandidates()) {
    for (const replayFile of findReplayLogFiles(root)) {
      const summary = summarizeReplayFile(replayFile);
      if (!summary) {
        continue;
      }
      const label = summary.demoName ? humanizeDemoName(summary.demoName) : path.basename(replayFile);
      const relativePath = path.relative(root, replayFile) || path.basename(replayFile);
      const recordLabel = summary.totalRecords === 1 ? "record" : "records";
      entries.push({
        id: `log:${replayFile}`,
        title: label,
        detail: `Recorded log · ${relativePath} · ${summary.totalRecords} ${recordLabel}`,
        source: "recorded",
        demoName: summary.demoName || null,
        replayFile,
        totalRecords: summary.totalRecords
      });
    }
  }

  return entries.sort((left, right) => String(right.replayFile).localeCompare(String(left.replayFile)));
}

function bundledReplayRoots() {
  const roots = new Set();
  roots.add(path.resolve(__dirname, "demo-library")); // Installed viewer cache
  roots.add(path.resolve(__dirname, "..", "demo-library")); // Source checkout

  for (const repoRoot of repoRootCandidates()) {
    roots.add(path.join(repoRoot, "crates", "ebpf-tracker-viewer", "demo-library"));
  }

  return [...roots];
}

function repoRootCandidates() {
  const candidates = new Set();
  const probeRoots = [
    process.cwd(),
    path.resolve(__dirname, "..", "..", ".."),
    path.resolve(__dirname, "..", "..", "..", "..")
  ];

  for (const probeRoot of probeRoots) {
    if (isRepoRoot(probeRoot)) {
      candidates.add(probeRoot);
    }
  }

  return [...candidates];
}

function isRepoRoot(root) {
  try {
    return fs.statSync(path.join(root, "Cargo.toml")).isFile() &&
      fs.statSync(path.join(root, "examples")).isDirectory();
  } catch {
    return false;
  }
}

function findReplayLogFiles(repoRoot) {
  const entries = [];
  const rootLogs = path.join(repoRoot, "logs");
  entries.push(...listLogFiles(rootLogs));

  const examplesDir = path.join(repoRoot, "examples");
  if (!fs.existsSync(examplesDir)) {
    return entries;
  }

  for (const child of fs.readdirSync(examplesDir, { withFileTypes: true })) {
    if (!child.isDirectory()) {
      continue;
    }
    entries.push(...listLogFiles(path.join(examplesDir, child.name, "logs")));
  }

  return entries;
}

function listLogFiles(directory) {
  try {
    return fs.readdirSync(directory)
      .filter((name) => name.endsWith(".log"))
      .map((name) => path.join(directory, name));
  } catch {
    return [];
  }
}

function summarizeReplayFile(replayFile) {
  let totalRecords = 0;
  let demoName = null;

  try {
    const text = fs.readFileSync(replayFile, "utf8");
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      let record;
      try {
        record = JSON.parse(trimmed);
      } catch {
        continue;
      }
      totalRecords += 1;
      if (!demoName && record.type === "session" && record.demo_name) {
        demoName = String(record.demo_name);
      }
    }
  } catch {
    return null;
  }

  if (totalRecords === 0) {
    return null;
  }

  return { totalRecords, demoName };
}

function humanizeDemoName(name) {
  return String(name || "")
    .split(/[-_]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

async function findReusableViewer(options, desiredCommand, desiredMode, replaySha256) {
  for (let offset = 0; offset <= MAX_PORT_RETRIES; offset += 1) {
    const port = options.port + offset;
    const snapshot = await fetchSnapshot(options.host, port);
    if (!snapshot) {
      continue;
    }
    // A replay viewer is reused only for the same bytes, not merely the same path.
    if (snapshot.viewerSha256 === VIEWER_SHA256 &&
        snapshot.mode === desiredMode && sameCommand(snapshot.command, desiredCommand) &&
        (desiredMode !== "replay" || snapshot.replaySha256 === replaySha256)) {
      return { url: `http://${options.host}:${port}`, snapshot };
    }
  }

  return null;
}

function fetchSnapshot(host, port) {
  return new Promise((resolve) => {
    const request = http.get(
      {
        host,
        port,
        path: "/snapshot",
        timeout: 350
      },
      (response) => {
        if (response.statusCode !== 200) {
          response.resume();
          resolve(null);
          return;
        }

        let body = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => {
          body += chunk;
          if (body.length > 256 * 1024) {
            request.destroy();
            resolve(null);
          }
        });
        response.on("end", () => {
          try {
            resolve(JSON.parse(body));
          } catch {
            resolve(null);
          }
        });
      }
    );

    request.on("timeout", () => {
      request.destroy();
      resolve(null);
    });
    request.on("error", () => resolve(null));
  });
}

function sameCommand(left, right) {
  if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) {
    return false;
  }
  return left.every((value, index) => normalizeCommandPart(value, index) === normalizeCommandPart(right[index], index));
}

function normalizeCommandPart(value, index) {
  const text = String(value);
  if (index === 0) {
    return path.basename(text);
  }
  return text;
}

function startTracer(options, state, generation, onEnd) {
  const isActive = () => generation === state.sourceGeneration;
  const [program, ...programArgs] = options.command;
  const interactiveTerminal = Boolean(process.stdin.isTTY);
  const child = spawn(program, programArgs, {
    stdio: ["inherit", "pipe", "pipe"],
    env: interactiveTerminal
      ? { ...process.env, EBPF_TRACKER_INTERACTIVE_PTY: "1" }
      : process.env
  });

  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  let stdoutBuffer = "";
  let stderrBuffer = "";
  child.stdout.on("data", (chunk) => {
    if (!isActive()) {
      return;
    }
    stdoutBuffer += chunk.toString("utf8");
    const lines = stdoutBuffer.split(/\r?\n/);
    stdoutBuffer = lines.pop() || "";
    for (const line of lines) {
      handleTraceLine(line, state);
    }
  });

  child.stderr.on("data", (chunk) => {
    if (!isActive()) {
      return;
    }
    if (interactiveTerminal) {
      process.stderr.write(chunk);
    }
    stderrBuffer += chunk.toString("utf8");
    const lines = stderrBuffer.split(/\r?\n/);
    stderrBuffer = lines.pop() || "";
    for (const line of lines) {
      if (ingestIntelligenceLine(line, state)) {
        continue;
      }
      diagnose(state, line);
    }
  });

  child.on("error", (error) => {
    if (!isActive()) {
      return;
    }
    diagnose(state, error.message);
    onEnd(1, null);
  });

  child.on("close", (code, signal) => {
    if (!isActive()) {
      return;
    }
    if (stdoutBuffer.trim()) {
      handleTraceLine(stdoutBuffer, state);
    }
    if (stderrBuffer.trim()) {
      if (!ingestIntelligenceLine(stderrBuffer, state)) {
        diagnose(state, stderrBuffer);
      }
    }
    onEnd(code, signal);
  });

  return {
    stop(signal) {
      child.kill(signal === "SIGINT" ? "SIGINT" : "SIGTERM");
    },
    control() {
      return {
        ok: false,
        message: "transport controls are only available in replay mode"
      };
    }
  };
}

function startReplay(options, capture, state, generation, onEnd) {
  const { records, skipped, firstSkippedLine } = parseCapture(capture.bytes.toString("utf8"), options.focusComm, options.replayFile);
  state.records = records;
  state.skipped = skipped;
  state.firstSkippedLine = firstSkippedLine;
  warnAboutSkippedLines(state);
  state.captureName = path.basename(options.replayFile);
  state.focusComm = options.focusComm;
  state.progress.total = records.length;
  // Never synthesize event timestamps. A separate, monotone transport clock
  // handles ties, out-of-order lines and optional fixed presentation intervals.
  const offsets = [];
  let start = null;
  let previous = 0;
  for (const record of records) {
    const time = captureTime(record);
    if (time !== null) start = Math.min(start ?? time, time);
  }
  for (const record of records) {
    const time = captureTime(record);
    if (time !== null) previous = Math.max(previous, time - start);
    offsets.push(previous);
  }
  const replay = state.replay = {
    ...defaultReplayState(), supported: true, speed: options.replayIntervalMs ? 1 : options.replaySpeed,
    intervalMs: options.replayIntervalMs, positionMs: 0
  };
  let timer;
  let anchor;
  let index = 0;
  let stopped = false;
  const offset = i => replay.intervalMs ? i * replay.intervalMs : offsets[i];
  const clock = () => replay.intervalMs ? Math.max(index - 1, 0) * replay.intervalMs : replay.positionMs;
  const now = () => (performance.now() - anchor) * replay.speed;
  const publish = () => {
    state.progress.emitted = index;
    replay.ended = index === records.length;
    if (replay.ended) {
      replay.paused = false;
      onEnd(0, null);
    } else {
      state.status = replay.paused ? "paused" : "running";
      broadcast(state, "position", transport(state));
    }
  };

  function advance(target) {
    while (index < target) {
      handleTraceRecord(records[index++], state, { broadcast: false });
    }
    replay.positionMs = offsets[index - 1] ?? 0;
  }

  function tick() {
    if (stopped || generation !== state.sourceGeneration || replay.paused) return;
    const time = now();
    let next = index;
    while (next < records.length && offset(next) <= time) next++;
    advance(next);
    if (!replay.intervalMs && index < records.length) replay.positionMs = Math.max(0, Math.floor(time));
    publish();
    if (!replay.ended) {
      const remaining = (offset(index) - time) / replay.speed;
      timer = setTimeout(tick, Math.min(100, Math.max(16, remaining)));
    }
  }

  function resume() {
    clearTimeout(timer);
    replay.paused = false;
    anchor = performance.now() - clock() / replay.speed;
    tick();
  }

  function seek(target, play = false, positionMs) {
    clearTimeout(timer);
    state.tracerEnded = false;
    state.exitCode = null;
    state.exitSignal = null;
    replay.ended = false;
    if (target < index) {
      clearTraceState(state);
      index = 0;
    }
    advance(target);
    if (positionMs !== undefined) replay.positionMs = positionMs;
    if (play) resume();
    else {
      replay.paused = true;
      publish();
    }
  }

  timer = setTimeout(resume, 100);
  return {
    stop() {
      stopped = true;
      clearTimeout(timer);
    },
    control(action, payload = {}) {
      const value = Number(payload.value);
      const jump = Math.max(1, Math.min(Math.floor(Number(payload.count) || replay.stepSize), 64));
      switch (action) {
        case "play":
          if (replay.ended) seek(0, true);
          else resume();
          break;
        case "pause":
          if (!replay.ended) seek(index, false, replay.positionMs);
          break;
        case "restart": seek(0, true); break;
        case "backward": seek(Math.max(0, index - jump)); break;
        case "step": seek(Math.min(records.length, index + (payload.count ? jump : 1))); break;
        case "seek": {
          if (!Number.isFinite(value)) return { ok: false, message: "Invalid replay time" };
          const time = Math.max(0, Math.min(value, offsets.at(-1) || 0));
          const after = offsets.findIndex(t => t > time);
          seek(after < 0 ? records.length : after, false, time);
          break;
        }
        case "set_speed":
          if (!Number.isFinite(value) || value <= 0) return { ok: false, message: "Invalid replay speed" };
          replay.intervalMs = null;
          replay.speed = value;
          if (!replay.paused && !replay.ended) resume();
          else broadcast(state, "position", transport(state));
          break;
        default: return { ok: false, message: `Unknown control action: ${action}` };
      }
      return { ok: true };
    }
  };
}

function transport(state) {
  return {
    mode: state.mode, status: state.status, progress: state.progress, replay: state.replay,
    tracerEnded: state.tracerEnded, exitCode: state.exitCode, exitSignal: state.exitSignal,
    skipped: state.skipped, firstSkippedLine: state.firstSkippedLine, intelligence: state.intelligence
  };
}

// Send the capture once on connection or source change, then only playhead
// updates or live records. GET /snapshot retains its bounded smoke-test API.
function capturePayload(state) {
  return {
    ...transport(state), records: state.records, name: state.captureName, focusComm: state.focusComm,
    omitted: state.omitted, diagnostics: state.diagnostics, library: buildSnapshot(state).library,
    generation: state.sourceGeneration
  };
}


function finishSource(state, generation, code, signal) {
  if (generation !== state.sourceGeneration || state.tracerEnded) {
    return;
  }
  state.exitCode = code;
  state.exitSignal = signal;
  state.tracerEnded = true;
  state.status = signal ? "stopped" : "exited";
  broadcast(state, "position", transport(state));
}

function readReplayCapture(replayFile) {
  // Hash and play the same bytes even if the path is replaced during viewer discovery.
  const bytes = fs.readFileSync(replayFile);
  return { bytes, sha256: createHash("sha256").update(bytes).digest("hex") };
}

function warnAboutSkippedLines({ skipped, firstSkippedLine }) {
  if (skipped) {
    const lines = skipped === 1 ? "line that is not a trace record" : "lines that are not trace records";
    console.error(`Skipped ${skipped} ${lines} (first at line ${firstSkippedLine})`);
  }
}

function formatSourceLabel(options) {
  if (options.replayFile) {
    const pieces = [
      "replay",
      options.replayLabel || options.replayFile
    ];
    if (options.focusComm) {
      pieces.push(`focus=${options.focusComm}`);
    }
    if (options.replayIntervalMs) {
      pieces.push(`interval=${options.replayIntervalMs}ms`);
    } else {
      pieces.push(`speed=${options.replaySpeed}x`);
    }
    return pieces;
  }
  return options.command.slice();
}

function clearTraceState(state) {
  if (state.mode === "live") {
    state.records = [];
    state.skipped = state.omitted = 0;
    state.diagnostics = "";
  }
  state.recentEvents = [];
  state.counters = emptyCounters();
  state.processCounts = new Map();
  state.fileCounts = new Map();
  state.openOutcomes = { succeeded: 0, failed: 0, unknown: 0 };
  state.recentOpenFailures = [];
  state.writes = [];
  state.startedAt = null;
  state.progress.emitted = 0;
  state.intelligence = null;
}

function emptyCounters() {
  return { open_at: 0, execve: 0, connect: 0, write: 0, other: 0, bytes: 0 };
}

function diagnose(state, line) {
  state.diagnostics = (state.diagnostics + line + "\n").slice(-8192);
  broadcast(state, "diagnostics", state.diagnostics);
}

function handleTraceLine(line, state) {
  const { records, skipped } = parseCapture(line);
  if (skipped) {
    state.skipped++;
    broadcast(state, "position", transport(state));
  }
  if (records.length) handleTraceRecord(records[0], state);
}

const LIVE_LIMIT = 20000;
function handleTraceRecord(event, state, options = {}) {
  if (!isTraceRecord(event)) return;
  state.startedAt ??= captureTime(event);
  if (event.type === "syscall") ingestSyscall(event, state);
  if (state.mode !== "live") return;
  state.records.push(event);
  if (state.records.length > LIVE_LIMIT) {
    state.records.splice(0, 1000);
    state.omitted += 1000;
  }
  if (options.broadcast !== false) broadcast(state, "record", { event, omitted: state.omitted });
}

function ingestSyscall(event, state) {
  const kind = event.kind || "other";
  if (Object.hasOwn(state.counters, kind)) {
    state.counters[kind] += 1;
  } else {
    state.counters.other += 1;
  }

  if (kind === "write") {
    state.counters.bytes += Number(event.bytes || 0);
    state.writes.unshift({
      comm: event.comm || "unknown",
      bytes: Number(event.bytes || 0),
      timestamp_unix_ms: event.timestamp_unix_ms
    });
    state.writes = state.writes.slice(0, 16);
  }

  const comm = event.comm || "unknown";
  state.processCounts.set(comm, (state.processCounts.get(comm) || 0) + 1);

  if (kind === "open_at" && event.file) {
    state.fileCounts.set(event.file, (state.fileCounts.get(event.file) || 0) + 1);
  }

  if (kind === "open_at") {
    const outcome = openOutcome(event);
    state.openOutcomes[outcome.status] += 1;
    if (outcome.status === "failed") {
      // Keep failures visible after they leave the recent-events window. Bound
      // retention independently of ordinary loader and application activity.
      state.recentOpenFailures.unshift(decorateEvent(event, state.startedAt));
      state.recentOpenFailures = state.recentOpenFailures.slice(0, 32);
    }
  }

  state.recentEvents.unshift(decorateEvent(event, state.startedAt));
  state.recentEvents = state.recentEvents.slice(0, 180);
}

function decorateEvent(event, startedAt) {
  const sinceStartMs = captureTime(event) === null ? null : captureTime(event) - startedAt;
  const glyph = glyphForKind(event.kind);
  const text = eventText(event);
  return {
    ...event,
    glyph,
    text,
    ...(event.kind === "open_at" ? { open_outcome: openOutcome(event) } : {}),
    since_start_ms: sinceStartMs
  };
}

function buildSnapshot(state) {
  return {
    counters: state.counters,
    startedAt: state.startedAt,
    skipped: state.skipped,
    firstSkippedLine: state.firstSkippedLine,
    openOutcomes: { ...state.openOutcomes },
    recentOpenFailures: state.recentOpenFailures.slice(),
    recentEvents: state.recentEvents.slice(0, 24),
    topProcesses: [...state.processCounts.entries()]
      .sort((left, right) => right[1] - left[1])
      .slice(0, 8)
      .map(([comm, count]) => ({ comm, count })),
    topFiles: [...state.fileCounts.entries()]
      .filter(([file]) => isInterestingFile(file))
      .sort((left, right) => right[1] - left[1])
      .slice(0, 8)
      .map(([file, count]) => ({ file, count })),
    writes: state.writes.slice(0, 8),
    tracerEnded: state.tracerEnded,
    exitCode: state.exitCode,
    exitSignal: state.exitSignal,
    url: state.url,
    command: state.command,
    mode: state.mode,
    replaySha256: state.replaySha256,
    viewerSha256: VIEWER_SHA256,
    status: state.status,
    progress: state.progress,
    intelligence: state.intelligence,
    library: state.library.map((entry) => ({
      id: entry.id,
      title: entry.title,
      detail: entry.detail,
      source: entry.source,
      demoName: entry.demoName,
      totalRecords: entry.totalRecords
    })),
    activeLibraryId: state.activeLibraryId,
    replay: state.replay
  };
}

function ingestIntelligenceLine(line, state) {
  const status = parseIntelligenceStatusLine(line);
  if (!status) {
    return false;
  }
  state.intelligence = status;
  broadcast(state, "position", transport(state));
  return true;
}

function parseIntelligenceStatusLine(line) {
  const prefix = "intelligence-status ";
  const trimmed = String(line || "").trim();
  if (!trimmed.startsWith(prefix)) {
    return null;
  }
  try {
    return JSON.parse(trimmed.slice(prefix.length));
  } catch {
    return null;
  }
}

function loadLibraryEntry(state, entryId) {
  const entry = state.library.find((candidate) => candidate.id === entryId);
  if (!entry) {
    return { ok: false, message: `unknown library entry: ${entryId}` };
  }

  if (state.mode === "live" && !state.tracerEnded) {
    return { ok: false, message: "Finish live capture before switching traces." };
  }

  let capture;
  try {
    capture = readReplayCapture(entry.replayFile);
  } catch {
    return { ok: false, message: "Selected replay is no longer readable" };
  }

  if (state.source && typeof state.source.stop === "function") {
    state.source.stop("SIGTERM");
  }

  const options = {
    replayFile: entry.replayFile,
    replayLabel: entry.title,
    replaySpeed: 1,
    replayIntervalMs: null,
    focusComm: null,
    libraryId: entry.id
  };

  beginSource(state, options, capture);
  broadcast(state, "capture", capturePayload(state));
  return { ok: true, entryId: entry.id, title: entry.title };
}

// Answers only requests made to this viewer's own address: localhost, an IP
// address or the name given with --host. Any port will do, because a forwarded
// port can have another number.
function createServer(state, host) {
  const ownName = String(host).toLowerCase();
  return http.createServer((req, res) => {
    const name = (req.headers.host || "").toLowerCase().replace(/:\d+$/, "");
    if (name === "localhost" || name === ownName || net.isIP(name.replace(/^\[|\]$/g, ""))) {
      routeRequest(req, res, state);
      return;
    }
    res.writeHead(403, { "content-type": "text/plain; charset=utf-8" });
    res.end("This viewer answers only to its own address: localhost, an IP address or the name given with --host.\n");
  });
}

function routeRequest(req, res, state) {
  if (req.url === "/") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(renderHtml());
    return;
  }

  if (req.url === "/snapshot") {
    respondJson(res, 200, buildSnapshot(state));
    return;
  }

  if (req.url === "/events") {
    res.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive"
    });
    res.write(`event: capture\ndata: ${JSON.stringify(capturePayload(state))}\n\n`);
    state.clients.add(res);
    req.on("close", () => {
      state.clients.delete(res);
    });
    return;
  }

  if (req.url === "/control" && req.method === "POST") {
    // A browser names the page that a request comes from: in Sec-Fetch-Site on
    // this machine or over HTTPS, otherwise in Origin. A script sends neither.
    const { host, origin, "sec-fetch-site": site } = req.headers;
    if (site ? site !== "same-origin" : origin && origin !== `http://${host}`) {
      respondJson(res, 403, { ok: false, message: "only the viewer's own page can control a replay" });
      return;
    }
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString("utf8");
      if (body.length > 32 * 1024) {
        body = body.slice(0, 32 * 1024);
      }
    });
    req.on("end", () => {
      let payload = {};
      if (body.trim()) {
        try {
          payload = JSON.parse(body);
        } catch (error) {
          respondJson(res, 400, {
            ok: false,
            message: `invalid control payload: ${error.message}`
          });
          return;
        }
      }

      const action = String(payload?.action || "");
      if (!action) {
        respondJson(res, 400, { ok: false, message: "missing control action" });
        return;
      }
      if (action === "load_library_entry") {
        const entryId = String(payload.id || "");
        if (!entryId) {
          respondJson(res, 400, { ok: false, message: "missing library entry id" });
          return;
        }
        const result = loadLibraryEntry(state, entryId);
        respondJson(res, result.ok ? 200 : 404, result);
        return;
      }
      if (!state.source || typeof state.source.control !== "function") {
        respondJson(res, 409, { ok: false, message: "control surface unavailable" });
        return;
      }

      const result = state.source.control(action, payload);
      respondJson(res, result.ok ? 200 : 422, result);
    });
    return;
  }

  res.writeHead(404);
  res.end("not found");
}

function broadcast(state, eventName, payload) {
  if (!state.clients.size) return;
  const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const client of state.clients) {
    client.write(data);
  }
}

function respondJson(res, statusCode, payload) {
  res.writeHead(statusCode, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function glyphForKind(kind) {
  switch (kind) {
    case "open_at":
      return "O";
    case "execve":
      return "X";
    case "connect":
      return "C";
    case "write":
      return "W";
    default:
      return "?";
  }
}

function eventText(event) {
  switch (event.kind) {
    case "open_at":
      return `${event.comm || "unknown"} open_at ${shortPath(String(event.file || "unknown"))} — ${openOutcome(event).label}`;
    case "execve":
      return `${event.comm || "unknown"} execve pid=${event.pid || "?"}`;
    case "connect":
      // The in-container agent records where a connect went. Run mode records
      // only the descriptor.
      return `${event.comm || "unknown"} connect ${
        typeof event.address === "string" && event.address ? shortPath(event.address) : `fd=${event.fd ?? "?"}`
      }`;
    case "write":
      return `${event.comm || "unknown"} write ${Number(event.bytes || 0)}B`;
    case "aggregate":
      return `${event.metric}=${event.value}`;
    default:
      return JSON.stringify(event);
  }
}

function openOutcome(event) {
  const result = event.return_value;
  const errno = event.errno;
  // Legacy records and incomplete/inconsistent results cannot establish success.
  if (!Number.isSafeInteger(result) || !Number.isSafeInteger(errno) || errno < 0 ||
      errno !== (result < 0 ? -result : 0)) {
    return { status: "unknown", label: "attempt (outcome unknown)" };
  }
  if (result >= 0) {
    return { status: "succeeded", label: `opened (fd ${result})` };
  }
  const errors = {
    1: ["EPERM", "Operation not permitted"],
    2: ["ENOENT", "No such file or directory"],
    13: ["EACCES", "Permission denied"],
    20: ["ENOTDIR", "Not a directory"],
    24: ["EMFILE", "Too many open files"],
    36: ["ENAMETOOLONG", "File name too long"],
    9: ["EBADF", "Bad file descriptor"],
    17: ["EEXIST", "File exists"],
    28: ["ENOSPC", "No space left on device"],
    32: ["EPIPE", "Broken pipe"],
    101: ["ENETUNREACH", "Network unreachable"],
    110: ["ETIMEDOUT", "Connection timed out"],
    111: ["ECONNREFUSED", "Connection refused"]
  };
  const [name, description] = errors[errno] || [`errno ${errno}`, "File open failed"];
  return { status: "failed", label: `${name} (${errno}): ${description}` };
}

function shortPath(file) {
  if (file.length <= 62) {
    return file;
  }
  return `${file.slice(0, 20)}...${file.slice(-38)}`;
}

function isInterestingFile(file) {
  return !isInfraFilePath(file);
}

function isInfraFilePath(file) {
  const path = String(file || "").toLowerCase();
  return (
    path.startsWith("/usr") ||
    path.startsWith("/lib") ||
    path.startsWith("/etc") ||
    path.startsWith("/proc") ||
    path.startsWith("/sys") ||
    path.startsWith("/dev") ||
    path.startsWith("/var/lib/desktop-containerd") ||
    path.startsWith("/var/lib/containerd") ||
    path.startsWith("/var/run/docker") ||
    path.startsWith("/run/containerd") ||
    path.startsWith("/run/desktop-containerd") ||
    path.includes("/daemon/io.containerd") ||
    path.includes("/cargo-target/") ||
    path.includes("/rustup/toolchains/") ||
    path.includes("/usr/local/cargo") ||
    path.includes("/.cargo/") ||
    path.includes("/tls/") ||
    path.includes("/atomics/") ||
    path.includes(".so") ||
    isNoiseBasename(path)
  );
}

function isNoiseBasename(file) {
  const base = String(file).split("/").pop()?.toLowerCase() || "";
  return (
    base === "ld.so.cache" ||
    base === "locale-archive" ||
    base === "cargo.lock" ||
    base === "rust-toolchain" ||
    base === "rust-toolchain.toml" ||
    /^lib(c|gcc|pthread|m|dl|stdc\+\+)([-._]|$)/.test(base)
  );
}

// Shared by the browser, offline reports and Node tests. Preserve record order:
// a write can follow a connect within the very same millisecond.
// A session .log mixes program output, and maybe application JSON, with the
// records, and a record may follow a prefix such as "app-1  | ". There a line
// is read from its first "{" only if it names a record type, and it is
// skipped only if it is then not a valid record, such as a cut-off record.
function parseCapture(text, focusComm, fileName = "") {
  const mixedLog = /\.log$/i.test(fileName);
  const namesRecordType = /"type"\s*:\s*"(?:session|syscall|aggregate)"/;
  const records = [];
  let skipped = 0;
  let firstSkippedLine = null;
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    let trimmed = line.trim(); // Also drops a leading UTF-8 byte-order mark.
    if (!trimmed || (mixedLog && !namesRecordType.test(trimmed))) continue;
    if (mixedLog) trimmed = trimmed.slice(Math.max(0, trimmed.indexOf("{")));
    let record;
    try {
      record = JSON.parse(trimmed);
    } catch {
      // Counted below. Later records in the file are still read.
    }
    if (!isTraceRecord(record)) {
      skipped++;
      firstSkippedLine ??= index + 1; // Counts from 1, including blank lines.
      continue;
    }
    if (focusComm && record.type === "syscall" && record.comm !== focusComm) continue;
    records.push(record);
  }
  return { records, skipped, firstSkippedLine };
}

function isTraceRecord(record) {
  return record?.type === "session" ||
    (record?.type === "syscall" && typeof record.kind === "string") ||
    (record?.type === "aggregate" && typeof record.metric === "string" &&
      Number.isSafeInteger(record.value) && record.value >= 0);
}

function captureTime(record) {
  const time = record?.timestamp_unix_ms;
  return Number.isSafeInteger(time) && time >= 0 && time <= 8640000000000000 ? time : null;
}

function resultOf(event) {
  const { kind, return_value: value, errno } = event;
  const outcome = openOutcome(event);
  if (outcome.status === "unknown") return { status: "unknown", label: "Outcome unknown" };
  if (kind === "connect" && (errno === 115 || errno === 114)) {
    return { status: "pending", label: errno === 115 ? "EINPROGRESS" : "EALREADY" };
  }
  if (outcome.status === "failed") {
    const label = outcome.label.replace("File open failed", "System call failed");
    return { status: "failed", label };
  }
  const labels = { open_at: `Opened · fd ${value}`, execve: "Started", connect: "Connected", write: `${value} B` };
  return { status: "succeeded", label: Object.hasOwn(labels, kind) ? labels[kind] : `Returned ${value}` };
}

function analyzeCapture(records) {
  const descriptors = new Map();
  const metrics = new Map();
  const rows = [];
  let start = null;
  let end = null;
  for (const record of records) {
    const time = captureTime(record);
    if (time === null) continue;
    start = Math.min(start ?? time, time);
    end = Math.max(end ?? time, time);
  }
  for (const [index, raw] of records.entries()) {
    if (raw.type === "aggregate") metrics.set(raw.metric, raw.value);
    if (raw.type === "session") descriptors.clear();
    if (raw.type !== "syscall") continue;
    const { kind, pid, fd, return_value: value } = raw;
    const file = typeof raw.file === "string" ? raw.file : "";
    const comm = typeof raw.comm === "string" && raw.comm || "unknown";
    const address = typeof raw.address === "string" ? raw.address : "";
    const time = captureTime(raw);
    const row = {
      id: rows.length, index, raw, kind, comm, file, address,
      time: time === null ? null : time - start,
      ...resultOf(raw)
    };
    const hasPid = Number.isSafeInteger(pid) && pid >= 0;
    if (hasPid && !descriptors.has(pid)) descriptors.set(pid, new Map());
    const table = descriptors.get(pid);
    const hasFd = Number.isSafeInteger(fd) && fd >= 0;
    if (kind === "execve" && row.status !== "failed") table?.clear();
    if (kind === "open_at" && row.status === "succeeded") table?.set(value, row);
    if (kind === "connect" && hasFd) {
      table?.delete(fd);
      if (row.status === "succeeded" || row.status === "pending") table?.set(fd, row);
    }
    if (kind === "write") {
      const match = hasFd && table?.get(fd);
      row.origin = match || null;
      row.address = match?.address || "";
      row.file = match?.file || "";
      row.bytes = row.status === "succeeded" ? value : row.status === "failed" ? 0 : null;
    }
    if (kind === "open_at" && row.status === "failed") {
      const dir = file.slice(0, Math.max(0, file.lastIndexOf("/"))) || (file.startsWith("/") ? "/" : ".");
      row.directory = dir;
      row.probe = raw.errno === 2 && comm === "git" && /(^|\/)\.git(\/|$)/.test(file);
    }
    rows.push(row);
  }
  return { rows, start, end, duration: start === null ? 0 : end - start, metrics };
}

// Restrict the event list only after resolving descriptors. Filtering out a
// connect must never change where a subsequent write appears to have gone.
function summarize(rows) {
  const programs = new Map();
  const network = new Map();
  const files = new Map();
  const failures = new Map();
  const counts = new Map();
  const failedExecs = [];
  const opens = { failed: 0, succeeded: 0, unknown: 0 };
  let unmatched = 0;
  function group(map, key, initial) {
    if (!map.has(key)) map.set(key, { rows: [], ...initial });
    return map.get(key);
  }
  for (const row of rows) {
    const { kind, comm, file, status, address, directory, probe } = row;
    counts.set(kind, (counts.get(kind) || 0) + 1);
    const program = group(programs, comm, { comm, starts: 0 });
    program.rows.push(row);
    if (kind === "execve") {
      if (status === "failed") failedExecs.push(row);
      if (status === "succeeded") program.starts++;
    }
    if (kind === "open_at") {
      opens[status]++;
      if (status === "failed") {
        const key = JSON.stringify([probe, comm, directory]);
        group(failures, key, { comm, directory, probe }).rows.push(row);
      }
    }
    if (kind === "connect" || (kind === "write" && row.origin?.kind === "connect")) {
      const peer = group(network, address, {
        address, connects: 0, failed: 0, pending: 0, unknown: 0, bytes: 0, writes: [], first: null, last: null
      });
      peer.rows.push(row);
      if (kind === "connect") {
        peer.connects++;
        if (status !== "succeeded") peer[status]++;
        if (row.time !== null) {
          peer.first = Math.min(peer.first ?? row.time, row.time);
          peer.last = Math.max(peer.last ?? row.time, row.time);
        }
      } else {
        peer.bytes += row.bytes ?? 0;
        peer.writes.push(row);
      }
    } else if (file && (kind === "open_at" || kind === "write")) {
      const entry = group(files, file, { file, bytes: 0, writes: 0, opens: 0 });
      entry.rows.push(row);
      if (kind === "open_at") entry.opens++;
      else if (row.bytes > 0) {
        entry.writes++;
        entry.bytes += row.bytes;
      }
    } else if (kind === "write") {
      unmatched++;
    }
  }
  const byCount = (a, b) => b.rows.length - a.rows.length;
  const written = [...files.values()].filter(item => item.writes)
    .sort((a, b) => Number(/(^|\/)\.git\//.test(a.file)) - Number(/(^|\/)\.git\//.test(b.file)) || b.bytes - a.bytes);
  return {
    counts, opens, failedExecs, unmatched, written,
    files: [...files.values()].sort((a,b) => {
      const system = f => /^\/(etc|usr|lib|proc|dev|sys|opt)\//.test(f.file);
      return Number(system(a)) - Number(system(b)) || byCount(a,b);
    }), programs: [...programs.values()].sort(byCount),
    network: [...network.values()].sort((a, b) => b.connects - a.connects),
    failures: [...failures.values()].sort((a, b) => Number(a.probe) - Number(b.probe) || byCount(a, b))
  };
}



// Project the same resolved rows as the table. An edge always represents
// events shared by its endpoints, never process ancestry or packet delivery.
function buildSessionMap(input, { query = "", filter = "all", pin = null } = {}) {
  const term = query.trim().toLowerCase();
  const rows = input.filter(r =>
    (filter !== "failed" || r.status === "failed") && (filter !== "writes" || r.kind === "write") &&
    (!term || [r.comm, r.raw.pid, r.address, r.file, r.kind === "open_at" ? "openat" : r.kind,
      r.raw.fd == null ? "" : "fd " + r.raw.fd, r.label].some(v => String(v ?? "").toLowerCase().includes(term))));
  const commands = new Map(), paths = new Map(), addresses = new Map(), unknown = [];
  function add(map, name, r) {
    if (!map.has(name)) map.set(name, []);
    map.get(name).push(r);
  }
  for (const r of rows) {
    add(commands, r.comm, r);
    if (r.kind === "connect" || r.origin?.kind === "connect") add(addresses, r.address, r);
    else if (r.file && (r.kind === "open_at" || r.kind === "write")) add(paths, r.file, r);
    else if (r.kind === "write") unknown.push(r);
  }
  function node(type, title, rows, items = null) {
    return { type, title, rows, items, key:JSON.stringify([type, title, Boolean(items)]),
      failed:rows.filter(r => r.status === "failed").length,
      writes:rows.filter(r => r.kind === "write").length,
      bytes:rows.reduce((sum,r) => sum + (r.bytes || 0), 0) };
  }
  const bySize = (a,b) => b.rows.length - a.rows.length;
  const entries = (map, type) => [...map].map(([key, rows]) => node(type, key, rows));
  const group = (title, items) => node(items[0].type, title,
    items.flatMap(item => item.rows).sort((a,b) => a.index - b.index), items);
  function compact(items, max, label) {
    items.sort((a,b) => Number(b.key === pin) - Number(a.key === pin));
    if (items.length <= max) return items;
    // Keep every original item accessible, including when combining folders.
    const rest = items.splice(max-1).flatMap(item => item.items || [item]);
    return [...items, group(label, rest)];
  }
  const programs = compact(entries(commands, "program").sort(bySize), 6, "Other commands");
  const peers = compact(entries(addresses, "peer").sort(bySize), 4, "Other addresses");
  const unmatched = unknown.length ? node("unknown", "Unmatched writes", unknown) : null;
  const allFiles = entries(paths, "file");
  const buckets = new Map(), singles = [];
  for (const file of allFiles) {
    const path = file.title;
    let category;
    if (/(^|\/)\.git(\/|$)/.test(path)) category = ".git";
    else if (/(^|\/)node_modules(\/|$)/.test(path)) category = "node_modules";
    else if (/^\/(lib\d*|etc|usr|proc|opt|sys|dev|var)\//.test(path)) category = "System paths";
    if (allFiles.length <= 6 || !category || file.key === pin) singles.push(file);
    else add(buckets, category, file);
  }
  const ordered = singles.sort((a,b) => Number(b.bytes > 0) - Number(a.bytes > 0) || b.bytes - a.bytes || bySize(a,b));
  const folders = [...buckets].map(([key, items]) =>
    items.length === 1 ? items[0] : group(key, items.sort(bySize)));
  const featured = Math.max(2, 4 - folders.length);
  const files = compact([...ordered.slice(0, featured), ...folders, ...ordered.slice(featured)], 5, "Other files");
  const targets = [...files, ...peers, ...(unmatched ? [unmatched] : [])];
  const nodes = [...programs, ...targets], edges = [];
  const byCommand = new Map();
  for (const program of programs) {
    for (const r of program.rows) byCommand.set(r.comm, program);
  }
  for (const target of targets) {
    const links = new Map();
    for (const row of target.rows) add(links, byCommand.get(row.comm), row);
    for (const [program, rows] of links) {
      const key = JSON.stringify([program.key, target.key]);
      edges.push({ program, target, key, rows, type:"edge", title:program.title + " · " + (target.title || "Unknown address") });
    }
  }
  return { rows, programs, files, peers, unmatched, edges, nodes,
    counts:{ programs:commands.size, files:paths.size, peers:addresses.size } };
}

function icon(name) {
  const paths = {
    map: "M3 9h6v6H3z M15 3h6v6h-6z M15 15h6v6h-6z M9 12h3V6h3 M12 12v6h3",
    terminal: "M4 5l7 7-7 7m9-1h7",
    socket: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M3 12h18 M12 3q-8 9 0 18M12 3q8 9 0 18",
    folder: "M3 6q0-2 2-2h5l2 3h7q2 0 2 2v9q0 2-2 2H5q-2 0-2-2z M3 10h18",
    git: "M6 4v11m0 0a3 3 0 1 1 0 6 3 3 0 1 1 0-6m0 0q11 0 11-6m0 0a3 3 0 1 1 0-6 3 3 0 1 1 0 6",
    layers: "m2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
    path: "M4 12h16 M4 12l4-4M4 12l4 4m12-4-4 4m4-4-4-4",
    plus: "M5 12h14M12 5v14", minus:"M5 12h14",
    remove: "M3 6h18M6 6l1 15h10l1-15M9 6V3h6v3m-5 5v6m4-6v6",
    library: "M4 4v16M9 4v16m5-15 5 15",
    compare: "M4 7h15m-4-4 4 4-4 4m5 6H5m4-4-4 4 4 4",
    program: "M3 4h18v16H3z M7 9l3 3-3 3m6 0h4",
    network: "M5 8v-4h14v4M12 8v5M5 16v-3h14v3M2 16h6v5H2zm14 0h6v5h-6z",
    file: "M5 3h9l5 5v13H5z M14 3v6h5M9 13h6m-6 4h4",
    warn: "M12 3 2 20h20L12 3zm0 6v5m0 3v.2",
    right: "m9 6 6 6-6 6", jump: "M5 12h14m-6-6 6 6-6 6",
    close: "M6 6l12 12M6 18 18 6",
    clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2",
    activity: "M2 12h5l3-9 4 18 3-9h5",
    restart: "M4 10a8 8 0 1 1 2 8M4 4v6h6",
    back: "M6 5v14m12-14L9 12l9 7z", step: "M18 5v14M6 5l9 7-9 7z",
    play: "M6 4v16l13-8z", pause: "M6 5h4v14H6zm8 0h4v14h-4z",
    zoom: "M16 9a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-4 0H6m3-3v6m6 3 6 6",
    search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6",
    copy: "M9 9h11v12H9zM5 16H3V3h11v2",
    ok: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0m-13 0 3 3 5-6",
    failed: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0m-12-3 6 6m0-6-6 6",
    info: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 11v5m0-9v.5",
    code: "M8 6l-6 6 6 6m8-12 6 6-6 6M14 3l-4 18"
  };
  return `<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${paths[name]}"/></svg>`;
}

function renderHtml(report = null) {
  // The Rust launcher embeds just this file. Keep the actual browser functions
  // executable as JavaScript so Node tests and reports use the same code.
  const helpers = [icon, parseCapture, isTraceRecord, captureTime, openOutcome,
    resultOf, analyzeCapture, summarize, buildSessionMap, traceReader].join("\n\n");
  // Parse as JSON (not an object literal) and never let a path close the script.
  const data = JSON.stringify(JSON.stringify(report)).replaceAll("<", "\\u003c");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<title>eBPF Tracker · Trace viewer</title>
<style>
@font-face { font-family: Instrument; font-weight:400 700; font-display:swap; src:url(data:font/woff2;base64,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) format("woff2") }
:root {
  color-scheme:light; --bg:#f6f8fc; --line:#e4e9f1; --edge:#d7deea; --ink:#101d35;
  --muted:#54647d; --soft:#344664; --blue:#174fe4; --hot:#af4007; --wash:#eaf1ff;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font:14px/1.45 Instrument,system-ui,sans-serif; font-variant-numeric:tabular-nums;
  background:var(--bg); color:var(--ink); -webkit-text-size-adjust:100%;
  --rail:clamp(266px,21vw,338px); --gap:clamp(12px,1.35vw,22px);
}
* { box-sizing:border-box; min-width:0 }
[hidden] { display:none!important }
body,h1,h2,h3,p,dl,dd { margin:0 }
body { display:flex; flex-direction:column; height:100dvh; min-height:650px }
svg { flex:none; width:17px; height:17px; stroke:currentColor; stroke-width:1.75; fill:none; stroke-linecap:round; stroke-linejoin:round }
button,input,select { color:inherit; font:inherit; background:none; padding:0; border:0 }
button,select,summary,input[type=range] { cursor:pointer }
button,a,.inline,.row,.tools,.title,.brand,h2,.actions,.search { display:flex; align-items:center; gap:8px }
button,a { justify-content:center; text-decoration:none; font-weight:580; border-radius:6px; min-height:30px }
button:hover { background:#e9effb }
a,.text,.succeeded { color:var(--blue) }
.failed { color:var(--hot) }
.muted,.pending,.unknown,small { color:var(--muted) }
button:disabled,select:disabled { opacity:.5; cursor:default }
button:focus-visible,select:focus-visible,input:focus-visible,a:focus-visible,summary:focus-visible,.search:focus-within { outline:3px solid #4982ff; outline-offset:1px; z-index:1 }
[tabindex="-1"]:focus { outline:none }
.row { justify-content:space-between }
.cut { white-space:nowrap; overflow:hidden; text-overflow:ellipsis }
.sr,.skip:not(:focus) { position:absolute; width:1px; height:1px; overflow:hidden; clip-path:inset(100%) }
.skip:focus { background:white; padding:8px; position:absolute; z-index:8 }
code,pre,time,.grid b,dd { font:13px/1.5 var(--mono); overflow-wrap:anywhere; letter-spacing:-.025em }
h1,h2,h3,.brand { letter-spacing:-.025em; font-weight:650; line-height:1.18 }
h2 { font-size:17px }
h3 { font-size:18px }
p { color:var(--muted); line-height:1.5 }
.icon { width:32px; height:32px; flex:none; color:var(--muted) }
header { display:flex; align-items:center; gap:var(--gap); background:white; border-bottom:1px solid var(--edge); padding-right:var(--gap); flex:none }
.brand b { font-weight:700; margin-right:.06em }
.brand { font-size:22px; font-weight:530; white-space:nowrap; letter-spacing:-.04em; padding-left:24px; width:var(--rail); height:76px; border-right:1px solid var(--edge); flex:none }
.brand svg { stroke:none; width:33px; height:33px; margin-right:3px }
h1 { font-size:19px; text-overflow:ellipsis; overflow:hidden; white-space:nowrap }
#status { font-size:12px; font-weight:630; background:var(--wash); color:#154abd; border-radius:5px; padding:2px 7px; white-space:nowrap }
#metadata { font-size:12px; margin-top:5px; gap:14px }
#metadata span { display:flex; align-items:center; gap:5px }
#metadata svg { width:14px; height:14px }
.tools { margin-left:auto }
.tools button,.pager button,form button { min-height:36px; border:1px solid var(--edge); padding:0 12px; font-size:13px; white-space:nowrap; border-radius:7px }
#library,form button { background:var(--blue); border-color:var(--blue); color:white; box-shadow:0 2px 3px #174fe41a }
#library:hover,form button:hover { background:#0b40bf }
#health { border:0; font-size:12px; margin-right:7px; padding:0 5px }
#health.failed { color:#903807 }
#health svg:first-child { width:24px; height:24px; padding:4px; background:var(--bg); border-radius:50% }
#health.failed svg:first-child { background:#fff0dd }
#health svg:last-child { width:13px }
#notice,#diagnostics { padding:5px 20px; color:var(--hot); background:#fff4ec; border-bottom:1px solid #edd5c7 }
#diagnostics pre { max-height:18vh }
main { flex:1; min-height:560px; display:grid; grid-template-columns:var(--rail) minmax(0,1.85fr) minmax(330px,1fr); grid-template-rows:auto minmax(0,1fr) }
#views { display:none }
#answers { background:#fbfcff; border-right:1px solid var(--edge); grid-row:1/3; overflow:auto }
article { padding:17px 20px; border-bottom:1px solid var(--line) }
.section-link { font:inherit; letter-spacing:inherit; justify-content:start; width:100% }
.section-link svg:first-child { color:var(--blue); width:18px; height:18px }
.section-link svg:last-child { margin-left:auto; color:var(--muted); width:15px }
.count,#matches { font:600 12px/20px Instrument,system-ui; letter-spacing:0; color:#465772; background:#e8edf5; border-radius:5px; padding:0 6px }
.warn .count { background:#ffe9db; color:var(--hot) }
.warn .section-link svg:first-child { color:var(--hot) }
.summary,.foot,.program-path { color:var(--muted); font-size:12.5px }
.summary { margin:1px 0 7px }
article .item small { overflow:hidden; text-overflow:ellipsis }
.item { width:100%; min-height:31px; padding:4px 0; justify-content:space-between; text-align:left; font-size:13px; overflow-wrap:anywhere }
.item b,.item small { font-size:12px; font-weight:600; white-space:nowrap; color:var(--soft) }
.item code { font-size:12.5px }
.processes { display:grid; grid-template-columns:1fr 1fr; gap:5px 14px }
.processes .item { background:linear-gradient(to right,#cddfff var(--share),#e8eef8 var(--share)) bottom / 100% 3px no-repeat; border-radius:0; padding-bottom:6px }
.processes .item:only-child { grid-column:1/-1 }
.processes .item:hover { background-color:var(--wash) }
.program-path { display:block; margin-top:6px }
.foot,.foot a,.text { justify-content:start; gap:5px; overflow-wrap:anywhere; text-align:left; font-size:13px }
.foot { margin-top:5px }
.foot a:hover,.text:hover { text-decoration:underline }
.item.peer { display:block; padding:6px 0; font-size:12px; line-height:1.6; font-weight:470; color:var(--muted) }
.item.peer+.item.peer { border-top:1px dashed var(--edge); padding-top:10px; margin-top:3px }
.item.peer code { color:var(--ink); font-size:13px; font-weight:600 }
.item.peer b { color:var(--blue); font-size:14px }
.item.peer strong { color:var(--soft); font-weight:610 }
.timeline { grid-column:2/4; margin:var(--gap); padding:13px 20px 14px; background:linear-gradient(112deg,#111f3d,#0c172e 75%); color:#f7fbff; border-radius:13px; box-shadow:0 3px 6px #101c3712 }
.time-head { gap:18px }
.time-head small { margin-left:3px; font-size:12px; color:#bcd3f6; font-weight:500; letter-spacing:0 }
.time-head h2 svg { color:#83bcff; width:22px; height:22px }
.legend { display:flex; gap:16px; color:#ced9f3; font-size:12px }
.legend span:first-child::first-letter { color:#80b9ff }
.legend span:nth-child(2)::first-letter { color:#ff9959 }
.timeline button:hover,.timeline select:hover { background:#263c62 }
.timeline button:focus-visible,.timeline select:focus-visible,.timeline input:focus-visible { outline-color:#aacfff }
.time-head button { font-size:12px; color:#daebff; min-height:30px; border-color:#425373; padding:0 10px }
#fit { border:0 }
.chart { display:grid; grid-template-columns:110px 1fr; margin:12px 0 11px; gap:12px }
#lanes { padding-top:21px }
#lanes .item { height:32px; min-height:0; padding-right:6px; color:#e4eeff; font-weight:540 }
#lanes b { color:#a0b6d7; font-weight:500; font-size:12px }
#plot { position:relative; margin:21px 5px 0 0 }
#points,#density,#ticks,#brush,#cursor,#scrub,#extent { position:absolute; inset:0; width:100%; height:100% }
#points { touch-action:pan-y; cursor:crosshair }
#ticks { top:-21px; height:20px; font:11px/1.5 var(--mono); color:#b3c4e0 }
#ticks span { position:absolute; white-space:nowrap; transform:translateX(-50%) }
#ticks span:first-child { transform:none }
#ticks span:last-child:not(:first-child) { transform:translateX(-100%) }
#brush,#cursor,#idle,#selected-point,#tooltip { position:absolute; pointer-events:none }
#brush { background:#569dff38; border-inline:1px solid #90c6ff }
#cursor { background:#e9f3ff; width:1px; opacity:.8 }
#idle { top:40%; transform:translateX(-50%); color:#b2bfda; background:#101e37; font-size:13px; padding:3px 7px; white-space:nowrap }
#selected-point { width:16px; height:16px; border-radius:50%; transform:translate(-50%,-50%); border:2px solid white; box-shadow:0 0 0 5px #84bbff3b,0 0 15px #599eff; z-index:1 }
#selected-point.failed { box-shadow:0 0 0 5px #ff8e4a44,0 0 15px #ff7b32 }
#tooltip { font-size:13px; background:white; color:var(--ink); border:1px solid var(--line); box-shadow:0 5px 18px #09142733; border-radius:7px; padding:9px 12px; width:min(320px,100%); overflow-wrap:anywhere; z-index:3 }
.deck { display:flex; align-items:center; gap:18px; border-top:1px solid #304260; padding-top:11px }
.controls { gap:3px }
.controls button { width:31px; height:32px; color:#e9f2ff }
.controls button:not(:first-child) svg { fill:currentColor }
#play { background:#2760ed; width:34px; height:34px; border-radius:50%; color:white }
#play:hover { background:#154ad7 }
#speed { border:1px solid #415271; padding:4px 5px; margin-left:6px; border-radius:6px; font-size:12px; color-scheme:dark }
.minimap { position:relative; flex:1; height:27px; background:#192b49; border-radius:4px }
#extent { border:1px solid #82bfff; border-radius:4px; background:#3a87ff30 }
#scrub { margin:0; appearance:none; background:none; accent-color:#fff }
#scrub::-webkit-slider-thumb { appearance:none; width:5px; height:26px; border-radius:3px; background:white; box-shadow:0 0 0 2px #102e65 }
#scrub::-moz-range-thumb { width:5px; height:26px; border:0; background:white }
#elapsed { color:#d7e5fb; font:12px var(--mono); letter-spacing:-.025em }
#window { margin-top:8px; color:#c0d2f0; font-size:12px }
#events,#detail { background:#fff; border-top:1px solid var(--edge) }
#events { display:flex; flex-direction:column; overflow:hidden }
.filters,.inspector { height:63px; flex:none; gap:12px }
.filters { padding-inline:var(--gap) }
.segment { background:#eef2f8; padding:3px; border-radius:8px; display:flex; align-items:center }
.segment button { color:var(--muted); font-size:12px; min-height:27px; padding:0 10px }
.segment button[aria-pressed=true] { background:white; box-shadow:0 1px 3px #1e345925; color:var(--blue) }
.segment button[data-result=failed][aria-pressed=true] { color:var(--hot) }
.search { border:1px solid var(--edge); padding:0 9px; height:33px; border-radius:7px; color:var(--muted); font-size:13px; width:34% }
.search input { width:100%; outline:none; color:var(--ink) }
.search input::placeholder { color:var(--muted) }
#scope { background:var(--wash); padding:3px var(--gap); font-size:13px }
#scope span { overflow-wrap:anywhere; max-height:60px; overflow:auto }
#reset { white-space:nowrap; flex:none }
.columns { display:grid; grid-template-columns:74px minmax(78px, .75fr) 78px 2fr 95px; gap:9px; align-items:center; padding:0 var(--gap); text-align:left; font-size:13px; border-radius:0 }
.labels { min-height:35px; border-block:1px solid var(--line); background:var(--bg); font-size:12px; font-weight:580; color:var(--muted) }
.labels select { height:30px; width:100%; margin-left:-4px; font-size:12px }
.labels select:hover { color:var(--blue) }
#rows { flex:1; overflow:auto; position:relative }
button.columns { width:100%; font-weight:500; height:39px; border-bottom:1px solid #ecf0f6 }
button.columns[aria-pressed=true] { background:#e9f1ff; box-shadow:inset 3px 0 var(--blue); color:#0e40b6 }
button.columns:focus-visible { outline-offset:-3px }
.columns code,time { color:var(--soft); font-size:12px }
.columns .inline { font-size:12px; gap:5px; font-weight:580 }
.columns svg { width:15px; height:15px }
.empty { padding:20px }
.pager { padding:5px var(--gap); border-top:1px solid var(--line); font-size:13px }
.pager button { min-height:28px }
#detail { overflow:auto; border-left:1px solid var(--edge); padding:0 var(--gap) 18px; overflow-wrap:anywhere }
.inspector { justify-content:flex-start; border-bottom:1px solid var(--line); margin-bottom:18px; gap:4px }
.inspector span { margin-left:auto; color:var(--muted); font-size:12px; margin-right:6px }
.inspector button { width:28px; min-height:28px; border:1px solid var(--line) }
.inspector button:first-of-type svg,#prev svg { transform:rotate(180deg) }
#detail h3 { font-size:22px; display:flex; align-items:center; gap:8px }
#detail h3 svg { width:21px; height:21px }
#detail time { white-space:nowrap }
.target { margin:9px 0 7px }
.target code { font-size:14px; letter-spacing:-.03em }
.target .icon { width:auto; padding-inline:4px }
#detail p { font-size:13px }
#detail>p:first-child { padding:20px 0 }
.related { border:1px solid #d5e2fb; background:#f4f8ff; padding:11px 13px 10px; border-radius:8px; margin:15px 0 }
.related .row { font-size:12px; color:var(--muted) }
.related strong { color:var(--soft); font-size:13px; font-weight:620 }
.pair { display:flex; align-items:center; gap:7px; margin-top:10px }
.pair>span { flex:1; border-top:1.5px dashed #85a4e0 }
.point { position:relative; flex-direction:column; gap:2px; padding:0 3px }
.point b { color:#174ccf; font-size:14px }
.point span { font-size:12px; color:var(--muted); font-weight:500 }
.point:first-child { align-items:start }
.point:last-child { align-items:end }
.point::after { content:""; position:absolute; width:6px; height:6px; border-radius:50%; top:calc(50% - 5px); background:white; border:2px solid #215beb }
.point:first-child::after { right:-14px }
.point:last-child::after { left:-14px }
.point.here::after { background:#215beb; box-shadow:0 0 0 3px #215beb22 }
dl { display:grid; grid-template-columns:1.2fr 1fr 1fr; gap:11px 7px; margin:16px 0 }
dt { color:var(--muted); font-size:12px; margin-bottom:2px }
.actions { border-top:1px solid var(--line); padding-top:10px; justify-content:space-between; flex-wrap:wrap; gap:4px }
.actions+.row,#detail>h3 { margin-top:18px }
#detail>.item { gap:16px; border-bottom:1px solid var(--line) }
#detail>.item b { white-space:normal; max-width:42% }
#detail .item { padding:9px 0 }
pre { margin:10px 0 0; overflow:auto; background:#101e3a; color:#e4eeff; border-radius:8px; padding:15px; white-space:pre-wrap; font-size:12px }
dialog { background:white; color:var(--ink); width:min(580px,95vw); max-height:88dvh; border:1px solid var(--edge); border-radius:15px; box-shadow:0 24px 80px #07183845; padding:22px 24px }
dialog::backdrop { background:#0b193966; backdrop-filter:blur(3px) }
dialog>.row { position:sticky; top:-22px; background:white; z-index:1; border-bottom:1px solid var(--line); margin:-22px -2px 14px; padding:22px 2px 12px }
dialog h2 { font-size:22px }
dialog h3 { margin:20px 0 8px; overflow-wrap:anywhere }
dialog p { margin:12px 0; overflow-wrap:anywhere }
#dismiss { width:30px }
dialog .item,.grid,.metric { padding:8px 4px; border-bottom:1px solid var(--line); gap:12px }
dialog .item:last-child { border-bottom:0 }
dialog .item b { white-space:normal; flex:none; max-width:48% }
.difference { padding:15px; background:#f3f7ff; border:1px solid #d5e2fb; border-radius:9px; margin-bottom:13px }
.difference h3 { margin:0 0 3px; font-size:23px; color:var(--blue) }
.comparison-bar { display:grid; grid-template-columns:38% 1fr 38px; gap:10px; align-items:center; font-size:13px; margin-top:10px }
.comparison-bar b { text-align:right; font:600 14px var(--mono) }
.track { background:#e1e9fa; height:8px; border-radius:3px }
.track span { display:block; height:100%; background:#6482bd; border-radius:3px }
.comparison-bar:last-child .track span { background:var(--blue) }
dialog summary { font-weight:620; margin:12px 0; color:var(--blue) }
.grid { display:grid; grid-template-columns:2fr 1fr 1fr; overflow-wrap:anywhere }
.grid b { text-align:right }
.changed { background:var(--wash); color:#1145ba }
form label { flex:1 }
form input { padding:8px; border:1px solid var(--edge); width:100%; border-radius:5px; margin-top:6px }
form [role=alert] { color:var(--hot) }
@media (max-width:1260px) {
  :root { --rail:254px; --gap:13px }
  .brand { padding-left:16px }
  article { padding:14px }
  .columns { grid-template-columns:63px 73px 65px 1fr 78px; gap:6px }
  .columns time { font-size:11px }
  .filters { gap:6px }
  .segment button { padding:0 7px }
  .search { width:30% }
  header .tools button:not(#health) span,#metadata span:nth-child(4) { display:none }
  header .tools button:not(#health) { padding:0 9px }
  #health { max-width:215px; white-space:normal; margin:0 }
  .item.peer code { font-size:12px }
}
@media (min-width:1031px) and (max-height:820px) {
  .brand { height:65px }
  article { padding-block:10px }
  .summary { margin-bottom:3px }
  .timeline { margin-block:10px; padding-block:9px }
  #lanes .item { height:27px }
  .chart { margin-block:7px }
  .deck { padding-top:7px }
  .filters,.inspector { height:53px }
  .inspector { margin-bottom:10px }
  .target { margin:4px 0 }
  .related { margin:10px 0 }
  dl { margin:11px 0; gap:6px }
}
@media (max-width:1030px) {
  :root { --rail:auto }
  body { min-height:760px }
  .brand { padding-right:16px; font-size:19px }
  #metadata { gap:10px }
  #metadata span:nth-child(3) { display:none }
  main { display:flex; flex-direction:column }
  .timeline { order:-2; flex:none }
  #views { order:-1; display:flex; background:white; border-top:1px solid var(--edge); flex:none }
  #views button { flex:1; min-height:44px; border-radius:0; color:var(--muted) }
  #views button[aria-pressed=true] { color:var(--blue); box-shadow:inset 0 -3px var(--blue) }
  main:not([data-view=answers]) #answers, main:not([data-view=events]) #events, main:not([data-view=detail]) #detail { display:none }
  #answers,#detail,#events { flex:1; min-height:0; border-inline:none }
  #answers { display:grid; grid-template-columns:1fr 1fr; border-top:1px solid var(--edge); align-content:start }
  article { padding:14px 19px; border-right:1px solid var(--edge) }
  #detail { padding-inline:5% }
  .columns { grid-template-columns:80px .8fr .8fr 2fr 110px }
  .filters,.inspector { height:56px }
  .filters { gap:10px }
}
@media (max-width:825px) {
  .brand { font-size:0; padding:0; gap:0; border:0; height:auto }
  .brand svg { width:28px; height:28px; margin:0 }
  header { padding:12px var(--gap) }
  #metadata span:nth-child(2) { display:none }
  .legend { gap:10px }
  .time-head small { display:none }
  .time-head { gap:10px }
  .timeline { padding:12px }
}
@media (max-width:680px) {
  :root { --gap:12px }
  header { display:grid; grid-template-columns:30px 1fr auto; gap:7px 10px; padding:12px }
  .capture { display:contents }
  .title { gap:6px }
  h1 { font-size:16px }
  #status { font-size:10px; padding-inline:4px }
  .tools { margin:0; gap:5px }
  header .tools { display:contents }
  header .tools button:not(#health) { grid-row:1; grid-column:3; min-height:31px; padding:0 6px; justify-self:end }
  #compare:has(+ #library:not([hidden])) { margin-right:37px }
  #metadata { grid-column:1/4; font-size:11.5px; flex-wrap:wrap; gap:4px 10px }
  #metadata span:nth-child(2),#metadata span:nth-child(3) { display:flex }
  #metadata svg { width:12px }
  #health { grid-column:1/4; justify-self:start; max-width:none; min-height:24px; padding:0; text-align:left }
  #health svg:first-child { height:20px; width:20px; padding:2px }
  .timeline { padding:10px 13px; border-radius:0; margin:0 }
  .legend { display:none }
  .time-head h2 { font-size:15px; gap:5px }
  .time-head button { padding:0 5px; font-size:12px }
  #fit svg { display:none }
  .time-head small { display:block; font-size:10px; margin:0 }
  .chart { grid-template-columns:73px 1fr; gap:8px; margin:6px 0 }
  #lanes .item { height:27px; font-size:12px; padding:0 }
  #lanes b { font-size:11px }
  #ticks { font-size:10px }
  .deck { flex-wrap:wrap; gap:7px; justify-content:space-between; padding-top:8px }
  .minimap { flex:0 0 100%; order:-1; height:22px }
  #elapsed { font-size:11px }
  .controls { gap:2px }
  .controls button { width:29px }
  #speed { margin:0; padding:5px 2px }
  #answers { display:block }
  article { padding:12px 16px; border-inline:0 }
  .item.peer { padding-block:4px }
  .item.peer code { font-size:13px }
  .filters { flex-wrap:wrap; height:auto; padding-block:10px }
  .search { width:100% }
  .search input,form input { font-size:16px }
  .segment button { padding:0 10px }
  .columns { grid-template-columns:64px 1fr 1fr 1.15fr; padding:7px 12px; gap:3px; font-size:12px }
  .columns>:nth-child(4) { grid-column:1/-1; grid-row:2 }
  .labels>:nth-child(4) { display:none }
  button.columns { height:59px }
  .labels { padding-block:2px }
  .inspector { margin-bottom:14px }
  #detail { padding:0 15px 15px }
  #detail h3 { font-size:20px }
  .grid { font-size:12px; gap:6px }
  dialog { padding:15px }
  dialog>.row { top:-15px; margin-top:-15px; padding-top:15px }
  .comparison-bar { grid-template-columns:1fr 36px }
  .comparison-bar .cut { grid-column:1/-1; white-space:normal; overflow-wrap:anywhere }
}
@media (max-width:360px) {
  .time-head h2 svg,#metadata svg,.time-head small { display:none }
  #elapsed { font-size:10px }
  .columns { grid-template-columns:55px 1fr 1fr 1fr }
  .controls button { width:25px }
}
@media (prefers-reduced-motion:reduce) { * { scroll-behavior:auto!important; transition:none!important } }
#hairline { position:absolute; top:0; bottom:0; border-left:1px dashed #85baff; pointer-events:none; z-index:1 }
#hairline time { position:absolute; top:-23px; transform:translateX(-50%); line-height:20px; font-size:11px; color:white; background:#235ade; border-radius:4px; padding:0 6px; white-space:nowrap }
#hairline.failed { border-color:#ffa16e }
#hairline.failed time { color:#391700; background:#ffa16e }
article .item code.cut { font-size:12px }
article .item b { flex-shrink:0 }
.warn .item small { flex-shrink:0; max-width:42% }
#rows button.columns { scroll-margin-block:39px }

/* Session map */
#map-toggle { color:#1648c3; background:#f1f5ff; border-color:#cdddfa }
#map-toggle:hover { background:#e2ecff }
#session-map { display:grid; flex:1; min-height:0; grid-template-columns:minmax(0,1fr) clamp(322px,25.5vw,418px);
  grid-template-rows:auto minmax(0,1fr); position:relative }
.map-toolbar { display:flex; align-items:center; gap:12px; padding:16px 24px; grid-column:1/-1;
  background:white; border-bottom:1px solid var(--edge) }
.map-heading { margin-right:auto }
.map-heading h2 { font-size:23px; letter-spacing:-.04em }
#map-count { font-size:13px; margin-top:3px }
.map-toolbar .search { width:clamp(240px,22vw,350px); height:37px }
.map-toolbar .segment button { font-size:13px; min-height:31px; padding:0 15px }
#map-filters [data-filter=failed][aria-pressed=true] { color:var(--hot) }
#map-reset { height:36px; width:36px; border:1px solid var(--edge); color:var(--soft) }
.map-canvas { position:relative; min-height:0; overflow:hidden; background:#f6f9fe; grid-column:1 }
#session-map:has(#map-dock[hidden]) .map-canvas { grid-column:1/-1 }
#map-viewport { position:absolute; inset:0; overflow:auto; overscroll-behavior:contain; cursor:grab; outline-offset:-3px }
#map-viewport:active { cursor:grabbing }
#map-scene { position:relative; isolation:isolate; user-select:none;
  background:radial-gradient(circle,#c1cfe58c .85px,transparent 1px) 50% 50% / 19px 19px, #fcfdff }
.map-band { position:absolute; top:20px; bottom:67px; transform:translateX(-50%); padding-top:18px;
  border-radius:16px; pointer-events:none; background:#eef4fbe0 }
.map-band.file { background:#e6f3ffdb }
.map-band.program { background:#fff6d8ad }
.map-band.peer { background:#f0ebffbd }
.map-col { display:flex; align-items:center; justify-content:center; text-transform:uppercase;
  font-size:11.5px; font-weight:660; letter-spacing:.095em; gap:8px; color:#263953 }
.map-col b { font-size:11.5px; padding:1px 6px; border-radius:5px; background:#1524450d; letter-spacing:0 }
.map-band.unknown { background:#edf2f9ed; padding-top:11px }
.map-band+.map-band .map-col { white-space:nowrap }
.map-lines { width:100%; height:100%; position:absolute; inset:0; z-index:0; pointer-events:none; stroke:none; fill:none }
#session-map .file { --tone:#2465ed; --tint:#edf4ff }
#session-map .peer { --tone:#6b45db; --tint:#f0ecff }
#session-map .unknown { --tone:#5a6f91; --tint:#edf2f8 }
#session-map .broken { --tone:#bd4608; --tint:#fff0dc }
#session-map .program,#session-map .edge { --tone:#1648ce; --tint:#eaf1ff }
#session-map .ribbon { cursor:pointer; outline:none; stroke:var(--tone); color:var(--tone); stroke-linecap:round;
  opacity:.66; transition:opacity .15s ease }
#session-map .ribbon.linked { opacity:1 }
.ribbon .filaments { stroke-width:1; opacity:.72; pointer-events:stroke }
.ribbon .trunk { stroke-width:1.4; opacity:.82 }
.ribbon .hit { stroke:transparent; stroke-width:20; pointer-events:stroke }
.ribbon circle { fill:white; stroke-width:2 }
#map-scene:has(.map-node:hover,.ribbon:hover) .ribbon:not(.linked) { opacity:.19 }
.map-node.bundle>svg { color:#6c83a5; margin-left:auto; width:15px }
#map-scene .orb.long .node-label strong { font-size:14px; white-space:normal; overflow-wrap:anywhere; max-height:2.5em }
#map-scene .map-node.bundle.program>svg { display:none }
.ribbon.unknown .filaments { display:none }
.ribbon.unknown .trunk { stroke-dasharray:4 4; stroke-width:2 }
.ribbon:focus-visible .trunk,.ribbon:hover .trunk,.ribbon[aria-pressed=true] .trunk { stroke-width:3; stroke-dasharray:6 6; animation:flow 1.4s linear infinite }
.ribbon:focus-visible circle { stroke-width:6 }
@keyframes flow { to { stroke-dashoffset:-24 } }
#map-scene .map-node { display:flex; position:absolute; transform:translate(-50%,-50%); z-index:1; margin:0; cursor:pointer;
  justify-content:flex-start; text-align:left; height:72px; line-height:1.35; color:var(--ink);
  background:white; border-radius:13px; border:1px solid #d5dfef; box-shadow:0 3px 8px #18376a0b,0 1px 2px #18376a0a;
  gap:11px; padding:10px 13px; transition:box-shadow .16s ease,border-color .16s ease }
#map-scene .map-node.bundle { box-shadow:0 3px 0 -1px #e8eefb,0 4px 0 -1px #cfdaee,0 7px 10px #18376a09 }
#map-scene .map-node:hover,#map-scene .map-node.linked { border-color:var(--tone); box-shadow:0 4px 18px #20468212 }
#map-scene .map-node[aria-pressed=true] { border-color:var(--tone);
  box-shadow:0 0 0 1px var(--tone),0 0 0 5px var(--tint),0 6px 21px #1f398616 }
.node-glyph { flex:none; display:grid; place-items:center; width:36px; height:36px; background:var(--tint); color:var(--tone); border-radius:10px }
.node-glyph svg { width:20px; height:20px }
.node-label,.node-label>span { display:block }
.node-label strong { display:block; font-size:15px; letter-spacing:-.02em; font-weight:650 }
.node-label>span { font-size:12px; color:#536582; margin-top:4px; font-weight:490 }
.node-label .failed { white-space:nowrap; font-weight:580 }
#map-scene .peer strong { font:600 13px var(--mono); letter-spacing:-.03em }
#map-scene .map-node.program { border-radius:35px; padding:7px; height:62px; gap:9px }
.program .node-glyph { width:43px; height:43px; border-radius:50%; background:#e8efff; color:var(--tone) }
#map-scene .program.linked:not(.orb) .node-glyph,#map-scene .program:not(.orb):hover .node-glyph { color:white; background:var(--blue) }
.program .node-label { flex:1 }
.program .node-label>span { margin-top:0; white-space:nowrap }
.node-total { margin-right:9px; color:#2b466e; font-weight:600; font-size:13px }
.node-total span { display:none }
#map-scene .map-node.orb { background:none; border:none; height:var(--diameter); border-radius:50%; box-shadow:none;
  flex-direction:column; justify-content:center; text-align:center; color:white; padding:0; gap:2px }
.orb::before,.orb::after { content:""; position:absolute; height:var(--diameter); width:var(--diameter);
  border-radius:50%; top:50%; left:50%; transform:translate(-50%,-50%); z-index:-1 }
.orb::before { background:radial-gradient(ellipse at 38% 8%, #377afa,#144fe6 47%,#1035b6 90%);
  box-shadow:inset 0 1px 4px #ffffff57,0 0 0 5px #f7fbff,0 0 0 6px #9cbafb,0 10px 28px #174fe438 }
.orb::after { border:1px dashed #92aff5; padding:14px }
#map-scene .orb:hover::after,#map-scene .orb[aria-pressed=true]::after { border:2px solid #2359ec }
#map-scene .orb .node-glyph { background:none; color:white; height:28px; width:auto }
.orb .node-glyph svg { width:29px; height:29px; stroke-width:2 }
.orb .node-label { flex:none; width:78% }
.orb .node-label strong { font-size:19px; line-height:1.25 }
.orb .node-label>span { color:#e7edff; font-size:12px; margin-top:2px }
.orb .node-total { position:absolute; top:calc(100% + 24px); margin:0; white-space:nowrap; font-size:14px; color:#183e8a }
.orb .node-total span { display:inline }
.map-footer { position:absolute; bottom:17px; left:22px; right:22px; display:flex; justify-content:space-between; align-items:center;
  gap:14px; pointer-events:none }
#map-hint { display:flex; gap:6px; align-items:center; color:#516584; font-size:12px; background:#f6f9fef0; padding:4px 6px; border-radius:6px }
.magnify { display:flex; background:white; border-radius:9px; box-shadow:0 3px 10px #122e5d0c; border:1px solid var(--edge); padding:3px;
  pointer-events:auto; margin-left:auto }
.magnify button { color:#455674; font-size:12px; padding:0 8px; min-width:31px }
#map-fit { min-width:54px }
.no-map { position:absolute; top:50%; left:50%; transform:translate(-50%,-50%); display:grid; justify-items:center; gap:16px }
.no-map svg { width:30px; height:30px; color:var(--muted) }
.no-map button { color:var(--blue); padding:4px 10px }
#map-dock { min-height:0; display:flex; flex-direction:column; background:white; border-left:1px solid var(--edge);
  overflow:auto; z-index:3; --inset:22px }
.map-summary,.map-list-head,.map-open { flex:none; padding-inline:var(--inset) }
.map-summary { padding-top:21px; padding-bottom:18px; color:white; background:linear-gradient(125deg,#142645,#0c1730); overflow-wrap:anywhere }
.map-summary .selection-label,.map-summary #close-map-dock { color:#a0c9ff }
.map-summary #close-map-dock:hover { background:#294367 }
.map-summary .selection-label.peer { color:#ccbaff }
.map-summary dt { color:#bcd0ed }
.map-density { margin-top:17px }
.map-density svg { width:100%; height:33px; display:block; stroke:none; background:#0b173074 }
.map-density span { color:#b9c9e6; font-size:11px; margin-top:2px }
.selection-label { font-weight:580; color:var(--tone); font-size:13px; margin-bottom:13px }
.selection-label svg { width:19px; height:19px }
.map-summary h3 { font-size:23px; font-weight:650; letter-spacing:-.034em }
.map-summary>code { display:block; color:#c8d7f0; margin-top:6px; font-size:12px }
.map-summary dl { padding:14px 0 0; margin:7px 0 0; grid-template-columns:repeat(3,1fr) }
.map-summary dl div+div { border-left:1px solid #3c5378; padding-left:13px }
.map-summary dd { font:620 18px/1.35 Instrument,system-ui,sans-serif; margin-top:2px }
.map-summary p { margin-top:13px; font-size:13px; color:#c0d2f0 }
#map-pid { color-scheme:dark; width:100%; padding:6px 9px; margin-top:10px; border:1px solid #476188; border-radius:7px; font-size:13px }
.map-list-head { padding-block:17px 9px }
.map-list-head h3 { font-size:16px }
.map-list-head .count { margin-left:3px; vertical-align:1px }
#close-map-dock { display:none }
.map-list { flex:1; min-height:140px; overflow:auto; padding-inline:calc(var(--inset) - 6px); outline-offset:-3px }
.map-list:focus-visible { outline:2px solid var(--blue) }
.map-event,.map-entry { border-bottom:1px solid var(--line) }
.map-event>button,.map-entry { width:100%; justify-content:start; text-align:left; padding:12px 6px; gap:7px }
.map-event>button:hover,.map-entry:hover,.map-event>button[aria-expanded=true] { background:#f0f5ff }
.map-event time { width:62px; flex:none }
.map-event .inline { margin-left:auto; font-size:12px; gap:5px }
.map-event>button svg,.map-entry>svg:last-child { width:15px; height:15px }
.map-event>button>svg,.map-entry>svg:last-child { color:#5f7493 }
.map-event button[aria-expanded=true]>svg { transform:rotate(90deg) }
.map-entry>span,.event-label { display:grid; gap:2px; flex:1 }
.map-entry>span span,.event-label span { font-size:12px; color:var(--muted); font-weight:470 }
.map-entry>svg:first-child { color:var(--blue) }
.event-label b { font-weight:620; font-size:14px }
.map-evidence { padding:11px 9px 10px; display:grid; gap:4px; overflow-wrap:anywhere }
.map-evidence p { font-size:12px }
.map-open { padding-block:15px; border-top:1px solid var(--line) }
.map-open button { width:100%; color:white; background:var(--blue); font-size:14px; height:41px; border-radius:8px }
.map-open button:hover { background:#103cc7 }
@media (max-width:1390px) {
  header .tools button:not(#health):not(#map-toggle) span { display:none }
  #map-dock { --inset:16px }
  .map-node .node-glyph { width:31px; height:31px }
  #map-scene .map-node { padding:8px 10px; gap:8px }
  #map-scene .map-node.program { gap:6px }
  .node-label strong { font-size:14px }
  .node-label>span { font-size:11.5px }
  .node-total { margin-right:4px }
}
@media (max-width:1260px) {
  header .tools button#map-toggle span { display:inline }
  #map-scene .peer strong { font-size:12px }
  #map-scene .map-node.peer { display:flex; padding:8px 9px }
  #map-scene .map-node.peer .node-glyph { display:none }
}
@media (max-width:1100px) {
  #map-scene .map-node:not(.program) .node-glyph { display:none }
  .map-node.program:not(.orb) .node-total { display:none }
}
@media (max-width:980px) {
  #session-map { grid-template-columns:1fr }
  #map-dock { position:absolute; bottom:0; inset-inline:0; max-height:72%; box-shadow:0 -16px 60px #102f632b;
    border-radius:16px 16px 0 0; border-top:1px solid var(--edge); border-left:none }
  #close-map-dock { display:flex }
  .map-density { display:none }
  .selection-label { margin-bottom:0 }
  .map-summary { padding-block:10px }
  .map-summary h3 { font-size:20px; margin-top:4px }
  .map-summary dl { padding-top:3px }
  .map-open { padding-block:9px }
  .map-toolbar { gap:8px; padding:12px 16px }
  .map-toolbar .segment button { padding:0 10px }
  #map-count { font-size:11px }
  .map-toolbar .search { width:29% }
}
@media (max-width:865px) {
  header .tools button#map-toggle span { display:none }
}
@media (max-width:680px) {
  header .tools #map-toggle { margin-right:37px }
  header .tools #map-toggle:has(~ #library:not([hidden])) { margin-right:74px }
  .map-toolbar { display:grid; grid-template-columns:1fr auto auto; padding:10px 12px; gap:8px }
  .map-heading { grid-column:1/3; display:flex; align-items:center; gap:10px }
  .map-heading h2 { font-size:18px }
  #map-count { margin-top:0 }
  #map-reset { grid-column:3; width:29px; height:28px; min-height:27px }
  .map-toolbar .search { grid-column:1/-1; grid-row:2; width:auto; height:34px }
  .map-toolbar .segment { grid-row:3; grid-column:1/-1; padding:2px }
  .map-toolbar .segment button { flex:1; min-height:27px; font-size:12px }
  .map-col { font-size:10px; gap:4px; letter-spacing:.06em }
  .map-col b { font-size:10px }
  .map-band { top:5px; bottom:4px; padding-top:9px; border-radius:11px }
  #map-scene .map-node { height:56px; padding:6px 9px; border-radius:10px }
  #map-scene .map-node.program { height:52px; border-radius:12px; padding:5px; gap:6px }
  #map-scene .map-node.program .node-glyph { height:26px; width:26px }
  #map-scene .map-node.program svg { height:16px; width:16px }
  #map-scene .map-node.orb { height:var(--diameter); gap:0 }
  #map-scene .map-node.orb .node-glyph { width:22px; height:19px }
  .orb .node-label strong { font-size:14px }
  .orb .node-total { font-size:12px }
  .orb::after { padding:10px }
  .node-label>span,.orb .node-label>span { font-size:11px }
  .node-label strong { font-size:13px }
  #map-scene .peer strong { font-size:12px }
  #map-viewport { bottom:43px }
  .map-footer { left:7px; right:8px; bottom:5px; gap:3px }
  #map-scene .map-node.bundle>svg { display:none }
  #map-scene .orb.long .node-label strong { font-size:12px }
  #map-hint { font-size:10px; padding:3px; line-height:1.35; max-width:225px }
  .magnify button { min-height:26px; padding:0 4px }
  #map-fit { min-width:40px }
  #map-dock { max-height:82% }
  .map-list-head { padding-block:9px 5px }
}
@media (max-width:360px) {
  #map-scene .map-node.program:not(.orb) .node-glyph { display:none }
  #map-count { max-width:126px }
}
@media (prefers-reduced-motion:reduce) {
  .ribbon .trunk { animation:none!important }
}
/* Instrument Sans, embedded for offline use.
Copyright 2022 The Instrument Sans Project Authors (https://github.com/Instrument/instrument-sans)

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
https://scripts.sil.org/OFL


-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
*/
</style>
</head>
<body>
<a id="skip" class="skip" href="#events">Skip to events</a>
<header>
  <div class="brand"><svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" fill="none">
  <path d="M5 18h4c7 0 6-11 16-11h5M9 18c7 0 6 11 16 11h5" stroke="#174fe4" stroke-width="4"/>
  <circle cx="5" cy="18" r="5" fill="#12203d"/><circle cx="30" cy="7" r="5" fill="#174fe4"/><circle cx="30" cy="29" r="5" fill="#174fe4"/>
</svg><span><b>eBPF</b> Tracker</span></div>
  <div class="capture"><div class="title"><h1 id="name">Opening trace…</h1><span id="status" role="status"></span></div>
    <div id="metadata" class="inline muted"></div>
  </div>
  <div class="tools">
    <button id="health" hidden></button>
    <button id="map-toggle" title="Session map" aria-label="Session map" aria-controls="session-map" aria-expanded="false">${icon("map")}<span>Session map</span></button>
    <button id="compare" aria-label="Compare captures" title="Compare captures">${icon("compare")}<span>Compare</span></button>
    <button id="library" aria-label="Replay library" title="Replay library" hidden>${icon("library")}<span>Library</span></button>
    <input id="second" type="file" accept=".jsonl,.log,.json,.txt" hidden>
  </div>
</header>
<div id="notice" role="alert" hidden></div>
<details id="diagnostics" hidden><summary>Live diagnostics</summary><pre></pre></details>
<section id="session-map" aria-labelledby="map-title" hidden>
  <div class="map-toolbar">
    <div class="map-heading"><h2 id="map-title">Session map</h2><p id="map-count"></p></div>
    <div class="segment" id="map-filters" role="group" aria-label="Map activity">
      <button data-filter="all" aria-pressed="true">All activity</button>
      <button data-filter="writes" aria-pressed="false">Writes</button>
      <button data-filter="failed" aria-pressed="false">Failures</button>
    </div>
    <label class="search">${icon("search")}<input type="search" id="map-query" aria-label="Search session map" placeholder="Process, PID, path or address…"></label>
    <button id="map-reset" title="Reset map and filters" aria-label="Reset map and filters">${icon("restart")}</button>
  </div>
  <div class="map-canvas">
    <div id="map-viewport" tabindex="0" role="region" aria-label="Session map. Select a process, file, group or connection to inspect its events. Use arrow keys to pan when zoomed.">
      <div id="map-scene"></div>
    </div>
    <div class="map-footer">
      <span id="map-hint">${icon("info")}<span>Select a node or link to see calls. Write targets are inferred by PID and fd.</span></span>
      <div class="magnify">
        <button id="map-minus" aria-label="Zoom out" title="Zoom out">${icon("minus")}</button>
        <button id="map-fit" aria-label="100% · Fit map to view" title="Fit map to view">100%</button>
        <button id="map-plus" aria-label="Zoom in" title="Zoom in">${icon("plus")}</button>
      </div>
    </div>
  </div>
  <aside id="map-dock" tabindex="-1" aria-label="Map selection" hidden></aside>
  <div id="map-status" role="status" class="sr"></div>
</section>
<main id="workspace" data-view="answers">
  <section id="answers" aria-label="Capture overview"></section>
  <section class="timeline" aria-labelledby="time-title">
    <div class="row time-head">
      <h2 id="time-title">${icon("activity")}Timeline</h2>
      <div class="legend"><span>● Success</span><span>◆ Failed</span><span>○ Pending / unknown</span></div>
      <div class="tools">
        <button id="fit">Full session</button>
        <button id="range">Select range</button>
      </div>
    </div>
    <div class="chart">
      <div id="lanes"></div>
      <div id="plot">
        <canvas id="points" aria-label="Session timeline. Use lane buttons to inspect events or Select range to zoom."></canvas>
        <div id="hairline" hidden><time></time></div><div id="selected-point" hidden></div><div id="brush" hidden></div><div id="cursor" hidden></div><span id="idle" hidden></span>
        <div id="ticks"></div>
        <div id="tooltip" hidden></div>
      </div>
    </div>
    <div class="deck">
      <div id="transport" class="inline controls" hidden>
        <button id="restart" title="Restart" aria-label="Restart">${icon("restart")}</button>
        <button id="backward" title="Previous record" aria-label="Previous record">${icon("back")}</button>
        <button id="play" aria-label="Play">${icon("play")}</button>
        <button id="step" title="Step one record" aria-label="Step one record">${icon("step")}</button>
        <select id="speed" aria-label="Replay speed"></select>
      </div>
      <div class="minimap">
        <canvas id="density" aria-label="Event density across the full session"></canvas>
        <div id="extent"></div>
        <input id="scrub" aria-label="Replay position in milliseconds" type="range" min="0" max="1" value="0" hidden>
      </div>
      <span id="elapsed"></span>
    </div>
    <div id="window" hidden></div>
  </section>
  <nav id="views" aria-label="Trace panels">
    <button data-view="answers" aria-pressed="true">Overview</button>
    <button data-view="events" aria-pressed="false">Events</button>
    <button data-view="detail" aria-pressed="false">Inspector</button>
  </nav>
  <section id="events" tabindex="-1" aria-labelledby="events-title">
    <div class="row filters">
      <h2 id="events-title">Events <span id="matches"></span></h2>
      <div class="segment" id="results" role="group" aria-label="Outcome filter">
        <button data-result="" aria-pressed="true">All</button>
        <button data-result="failed">Failed</button>
        <button data-result="succeeded">Successful</button>
      </div>
      <label class="search">${icon("search")}<input type="search" id="query" aria-label="Search events" placeholder="Search…"></label>
    </div>
    <div id="scope" class="row" hidden><span></span><button class="text" id="reset">Clear filters ${icon("close")}</button></div>
    <div class="columns labels"><span>Time</span>
      <select id="process" aria-label="Process focus"></select><select id="kind" aria-label="System call"></select>
      <span>Target</span><span>Result</span></div>
    <div id="rows" role="group" aria-label="Matching events. Use up and down arrows to inspect rows."></div>
    <div class="pager row" hidden><button id="prev">Previous</button><span id="page"></span><button id="next">Next</button></div>
  </section>
  <aside id="detail" tabindex="-1" aria-label="Selected event"></aside>
  <div id="announcement" role="status" class="sr"></div>
  <noscript>Enable JavaScript to inspect the trace locally.</noscript>
</main>
<dialog id="modal" aria-labelledby="modal-title">
  <div class="row"><h2 id="modal-title"></h2><button id="dismiss" aria-label="Close">${icon("close")}</button></div>
  <div id="body"></div>
</dialog>
<script>
${helpers}
traceReader(JSON.parse(${data}));
</script>
</body></html>`;
}


function traceReader(report) {
  "use strict";
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
  const nameOf = kind => kind === "open_at" ? "openat" : kind;
  const plural = (n, name, suffix = "s") => `${n} ${name}${n === 1 ? "" : suffix}`;
  const ms = time => time === null ? "—" : "+" + time + " ms";
  const stamp = time => time === null ? "Time unavailable" : new Date(time).toISOString().replace("T", " ").replace("Z", " UTC");
  const dest = row => row.address || row.file || (row.raw.fd != null ? "fd " + row.raw.fd : "Target unknown");
  const pathEnd = file => {
    if (file.length <= 26) return file;
    const tail = file.slice(-24);
    const slash = tail.indexOf("/");
    return "…" + (slash >= 0 && slash < tail.length - 1 ? tail.slice(slash) : tail);
  };
  const action = (id, label, content, cls = "item", share) => {
    const aria = cls === "icon" ? ` aria-label="${esc(label)}"` : "";
    const style = share === undefined ? "" : ` style="--share:${share}%"`;
    return `<button class="${cls}" data-action="${esc(id)}"${aria}${style} title="${esc(label)}">${content}</button>`;
  };
  const line = (left, right) => `<div class="row metric"><span>${esc(left)}</span><b>${esc(right)}</b></div>`;
  const option = (value, label) => `<option value="${esc(value)}">${esc(label)}</option>`;
  const timeLabel = row => `<time title="${stamp(captureTime(row.raw))}">${ms(row.time)}</time>`;
  const pageSize = 250;
  const healthLabels = [
    ["lost_events", "Lost events"], ["untracked_tasks", "Untracked tasks"],
    ["unparsed_lines", "Unparsed lines"], ["truncated_paths", "Paths at length limit"]
  ];
  let source, trace, summary, selected, subset, range, comparison, modalSummary;
  const isFailureLink = () => ["#failed-file-opens", "#open-failures"].includes(location.hash);
  let outcome = "", page = 0, filtered = [], lanes = [], following = false;
  let modalOffset = 0;
  let jsonOpen = false, comparing = false, scrubbing = false, drag = null;

  // Map filters operate on the full loaded capture and leave the timeline's
  // filters untouched until the reader asks to open a set of events there.
  const scene = $("map-scene"), viewport = $("map-viewport"), dock = $("map-dock");
  const newMapState = () => ({ filter:"all", query:"", pin:null, key:null, zoom:1,
    pid:"", page:0, tab:"items", open:null, sheet:false });
  let firstCapture = true, mapShown = false, mapState = newMapState(), graph, picked;
  let mapDrag, ignoreClick = false;
  const isSmallMap = () => window.innerWidth <= 980;
  const nodeName = node => node.title || "Unknown address";
  const displayName = node => node.type === "file" && !node.items ?
    node.title.split("/").filter(Boolean).at(-1) || node.title : nodeName(node);
  const eventCount = rows => plural(rows.length, "event");
  const commandPids = rows => [...new Set(rows.map(r => r.raw.pid).filter(Number.isSafeInteger))];
  const eventBytes = rows => rows.some(r => r.kind === "write" && r.bytes !== null) ?
    rows.reduce((total, r) => total + (r.bytes || 0), 0) + " B" : "—";

  function mapSymbol(n) {
    if (n.items) return n.title === ".git" ? "git" : n.type === "file" ? "folder" : "layers";
    if (n.type === "program") return ({ __proto__:null, git:"git", cat:"file", rm:"remove", mkdir:"folder" })[n.title] || "terminal";
    return { file:"file", peer:"socket", unknown:"layers", edge:"path" }[n.type];
  }

  function nodeStats(n) {
    if (n.type === "program") {
      const pids = commandPids(n.rows);
      return n.items ? plural(n.items.length, "command") : pids.length === 1 ? "PID " + pids[0] :
        pids.length ? plural(pids.length, "PID") : "PID unknown";
    }
    const parts = [];
    if (n.items) parts.push(plural(n.items.length, n.type === "file" ? "path" : "address", n.type === "file" ? "s" : "es"));
    else if (n.type !== "unknown" && n.rows.length > n.writes) {
      parts.push(plural(n.rows.length - n.writes, n.type === "peer" ? "connect" : "open"));
    }
    if (n.type === "unknown") parts.push(plural(n.writes, "write"));
    if (n.failed) parts.push(`<span class="failed">${n.failed} failed</span>`);
    else if (n.writes) {
      const equal = n.writes === 2 && n.bytes > 0 && n.rows.filter(r => r.bytes === n.bytes / 2).length === 2;
      parts.push(equal ? "2 × " + n.bytes / 2 + " B" : eventBytes(n.rows));
    } else if (n.items) parts.push(eventCount(n.rows));
    return parts.join(" · ");
  }

  // The graph uses real HTML buttons over SVG paths. Positions come from
  // three bounded columns, so even large sessions have readable labels.
  function mapLayout() {
    const { programs, files, peers, unmatched, edges, counts } = graph;
    const right = unmatched ? [...peers, unmatched] : [...peers];
    const compact = viewport.clientWidth < 680;
    const pair = compact || !files.length || !right.length;
    const width = Math.round(viewport.clientWidth * mapState.zoom);
    const tallest = Math.max(pair ? files.length + right.length : Math.max(files.length, right.length), programs.length);
    const height = Math.round(Math.max(viewport.clientHeight, tallest * (compact ? 62 : 83) + (compact ? 88 : 108)) * mapState.zoom);
    const unit = Math.min(1.16, mapState.zoom);
    const pad = (compact ? 12 : Math.min(width * .045, 54)) * unit;
    const side = Math.min((compact ? 185 : 254) * unit, width * (compact ? .455 : pair ? .348 : .232));
    const single = programs.length === 1;
    const center = Math.min((single ? 148 : 174) * unit, width * (compact ? .305 : pair ? .29 : .184));
    const processX = !files.length && !right.length ? width/2 :
      pair ? (compact ? pad + center/2 : width * .24) : width/2;
    const targetX = pair && !compact ? width * .755 : width - pad - side/2;
    const top = compact ? 41 : 78, bottom = compact ? 28 : 77;
    const space = height - top - bottom;
    const columns = [];
    function column(items, x, w, heading, count, step) {
      if (!items.length) return;
      const gap = Math.min(space/items.length, step * mapState.zoom);
      items.forEach((n, i) => {
        n.x = x;
        n.y = top + space/2 + (i-(items.length-1)/2) * gap;
        n.w = w;
        n.round = single && n.type === "program";
        n.radius = n.round ? Math.min(w * .44, 66 * unit) : w/2;
        if (n.round) n.y -= 16;
      });
      const band = w + (compact ? 14 : Math.min(42, width*.047));
      const split = !pair && items === right && peers.length && unmatched && gap >= 120;
      const cut = split ? unmatched.y - gap/2 - 12 : 0;
      const position = `left:${x}px;width:${band}px;`;
      columns.push(`<div class="map-band ${items[0].type}" style="${position}${split ? "bottom:" + (height-cut) + "px" : ""}">
        <div class="map-col">${heading}${count ? `<b>${count}</b>` : ""}</div>
      </div>`);
      if (split) columns.push(`<div class="map-band unknown" style="${position}top:${cut+10}px">
        <div class="map-col">Other I/O</div></div>`);
    }
    function weight(n) {
      const links = edges.filter(e => e.target === n);
      return links.reduce((sum,e) => sum + programs.indexOf(e.program), 0) / links.length;
    }
    const sorted = files.slice().sort((a,b) => weight(a) - weight(b) || Number(!!a.items) - Number(!!b.items));
    column(programs, processX, center, "Processes", counts.programs, compact ? 87 : 124);
    if (pair) {
      const heading = [files.length && "Files", peers.length && "Network"].filter(Boolean).join(" & ") || "Other I/O";
      column([...peers, ...sorted, ...(unmatched ? [unmatched] : [])], targetX, side,
        heading, right.length ? 0 : counts.files, compact ? 84 : 145);
    } else {
      column(sorted, pad + side/2, side, "Files", counts.files, 136);
      column(right, targetX, side, peers.length ? "Network" : "Other I/O", counts.peers, 184);
    }
    return { width, height, headings:columns.join(""), compact };
  }

  function nodeMarkup(n, index) {
    const caption = nodeStats(n);
    const title = nodeName(n);
    const side = n.type === "program" ? "" : n.x > graph.programs[0].x ? "east" : "west";
    const classes = ["map-node", n.type, side, n.round ? "orb" : "", n.items ? "bundle" : "", n.title.length > 10 ? "long" : "",
      n.failed === n.rows.length ? "broken" : ""].join(" ");
    const count = n.type === "program" ? `<span class="node-total">${n.rows.length}<span> events</span></span>` : "";
    const duplicate = n.type === "file" && graph.files.some(f => f !== n && displayName(f) === displayName(n));
    const name = esc(duplicate && n.title.includes("/") ? pathEnd(n.title) : displayName(n));
    const label = esc(title + " · " + eventCount(n.rows));
    return `<button type="button" class="${classes}" data-node="${index}" title="${label}" aria-pressed="${n === picked}"
      style="left:${n.x}px;top:${n.y}px;width:${n.w}px;--diameter:${n.radius*2}px">
      <span class="node-glyph">${icon(mapSymbol(n))}</span>
      <span class="node-label"><strong class="cut">${name}</strong><span>${caption}</span></span>${count}
      ${n.items ? icon("right") : ""}
      ${title !== displayName(n) ? `<span class="sr">${esc(title)}</span>` : ""}
      ${n.type === "program" ? "" : `<span class="sr">${eventCount(n.rows)}</span>`}
    </button>`;
  }

  function ribbon(edge, index, compact) {
    const { program:p, target:t, rows } = edge;
    const dir = p.x < t.x ? 1 : -1;
    const start = p.x + dir*p.radius, end = t.x - dir*t.radius, span = end - start;
    const tone = rows.every(r => r.status === "failed") ? "broken" : t.type;
    const strands = Math.min(compact ? 8 : 19, 3 + Math.floor(Math.log2(1 + rows.length) * 2.45));
    const spread = Math.min(Math.abs(span) * .36, (compact ? 2 : 6) + strands * (compact ? 1.65 : 3.2));
    const path = shift => `M${start},${p.y} C${start + .47*span},${p.y+shift} ${end - .47*span},${t.y-shift*.18} ${end},${t.y}`;
    const strandsD = Array.from({length:strands}, (_, i) => path(spread * (2*i/(strands-1) - 1))).join(" ");
    const label = esc(nodeName(p) + " · " + nodeName(t) + " · " + eventCount(rows));
    return `<g data-edge="${index}" class="ribbon ${tone}" role="button" tabindex="0" aria-label="${label}" aria-pressed="${edge === picked}">
      <title>${label}</title>
      <path d="${strandsD}" class="filaments"/>
      <path d="${path(0)}" class="trunk"/>
      <path d="${path(0)}" class="hit"/>
      <circle cx="${start}" cy="${p.y}" r="4"/><circle cx="${end}" cy="${t.y}" r="4"/>
    </g>`;
  }

  function paintMap() {
    if (!mapShown || !graph || !viewport.clientWidth) return;
    const { width, height, headings, compact } = mapLayout();
    scene.style.width = width + "px";
    scene.style.height = height + "px";
    const old = document.activeElement?.dataset;
    const html = graph.nodes.length ? headings + graph.nodes.map(nodeMarkup).join("") +
      `<svg class="map-lines" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
      ${graph.edges.map((edge,i) => ribbon(edge,i,compact)).join("")}</svg>` :
      `<div class="no-map">${icon("search")}<h3>${trace.rows.length ? "No matching events" : "No recorded calls yet"}</h3>
      ${trace.rows.length ? '<button data-map-reset>Clear filters</button>' : ""}</div>`;
    if (scene.innerHTML !== html) {
      scene.innerHTML = html;
      if (old?.node != null) scene.querySelector(`[data-node="${old.node}"]`)?.focus({preventScroll:true});
      if (old?.edge != null) scene.querySelector(`[data-edge="${old.edge}"]`)?.focus({preventScroll:true});
    }
    $("map-fit").textContent = Math.round(mapState.zoom * 100) + "%";
    $("map-fit").setAttribute("aria-label", $("map-fit").textContent + " · Fit map to view");
    $("map-minus").disabled = mapState.zoom === 1;
    $("map-plus").disabled = mapState.zoom >= 2.5;
    emphasize(picked);
  }

  function emphasize(item) {
    const related = new Set([item]);
    for (const [i,el] of [...scene.querySelectorAll("[data-edge]")].entries()) {
      const edge = graph.edges[i];
      const active = item === edge || item === edge.program || item === edge.target;
      el.classList.toggle("linked", active);
      el.setAttribute("aria-pressed", String(edge === picked));
      if (active) {
        related.add(edge.program);
        related.add(edge.target);
      }
    }
    for (const [i,el] of [...scene.querySelectorAll("[data-node]")].entries()) {
      const n = graph.nodes[i];
      el.classList.toggle("linked", related.has(n));
      el.setAttribute("aria-pressed", String(n === picked));
    }
  }

  function mapRows() {
    if (!picked) return [];
    return mapState.pid ? picked.rows.filter(r => String(r.raw.pid) === mapState.pid) : picked.rows;
  }

  function mapEvent(r) {
    const status = r.status;
    const glyph = status === "succeeded" ? "ok" : status === "failed" ? "failed" : "clock";
    const context = r.comm + (r.raw.pid == null ? "" : " · " + r.raw.pid);
    const target = dest(r);
    const result = status === "failed" ? r.label.split(" (")[0] : status === "pending" ? "Pending" :
      status === "unknown" ? "Unknown" : r.kind === "open_at" ? "fd " + r.raw.return_value : r.label;
    const additional = picked.type === "program" || picked.items || picked.target?.items || picked.type === "unknown" ?
      pathEnd(target) : context + (r.raw.fd != null ? " · fd " + r.raw.fd : "");
    const open = mapState.open === windowStart + r.index;
    return `<div class="map-event"><button data-record="${r.id}" aria-expanded="${open}">
      ${timeLabel(r)}<span class="event-label"><b>${esc(nameOf(r.kind))}</b><span class="cut">${esc(additional)}</span></span>
      <span class="inline ${status}">${icon(glyph)}${esc(result)}</span>${icon("right")}</button>
      ${open ? `<div class="map-evidence">
        <code>${esc(target)}</code><p>${esc(context)} · ${esc(r.label)}</p>
        <p>${stamp(captureTime(r.raw))}</p>
        ${r.origin ? `<p>Matched to ${esc(nameOf(r.origin.kind))} at ${ms(r.origin.time)} on fd ${esc(r.raw.fd)}.</p>` : ""}
        <button data-jump="${r.id}" class="text">Inspect event ${icon("jump")}</button>
      </div>` : ""}</div>`;
  }

  function activityStrip(rows) {
    // Equal-width bins use the same time bounds as the activity timeline.
    const bins = Array.from({length:82}, () => ({count:0}));
    let max = 0;
    for (const r of rows) {
      if (r.time == null) continue;
      const i = Math.min(bins.length-1, Math.floor(r.time * bins.length / (activityEnd || 1)));
      max = Math.max(max, ++bins[i].count);
      if (r.status === "failed") bins[i].failed = true;
    }
    if (!max || !activityEnd) return "";
    const bars = bins.map((bin,i) => {
      if (!bin.count) return "";
      const h = Math.round(6 + Math.sqrt(bin.count/max)*23);
      return `<rect x="${i*4}" y="${30-h}" width="3" height="${h}" rx="1" fill="${bin.failed ? "#ffac74" : "#7abfff"}"/>`;
    });
    return `<div class="map-density"><svg viewBox="0 0 328 32" preserveAspectRatio="none" aria-hidden="true">
      <path d="M0 30H328M0 16H328M0 2H328" stroke="#516386" stroke-dasharray="2 3" stroke-width=".75"/>
      ${bars.join("")}</svg>
      <span class="row"><span>0 ms</span>Event density<span>${activityEnd} ms</span></span></div>`;
  }

  function mapDock() {
    dock.hidden = !picked || isSmallMap() && !mapState.sheet;
    if (dock.hidden) return;
    const { type, items } = picked;
    const rows = mapRows();
    const counts = summarize(rows);
    const pids = commandPids(picked.rows);
    const hasPids = type === "program" && !items && pids.length > 1;
    const first = rows.reduce((a,r) => r.time != null && (!a || r.time < a.time) ? r : a, null);
    const last = rows.reduce((a,r) => r.time != null && (!a || r.time > a.time) ? r : a, null);
    const nWrites = counts.counts.get("write") || 0;
    const nConnects = counts.counts.get("connect") || 0;
    const nOpens = counts.counts.get("open_at") || 0;
    const failures = rows.filter(r => r.status === "failed").length;
    const pending = rows.filter(r => r.status === "pending").length;
    const destType = type === "edge" ? picked.target.type : type;
    const stat = (name, value) => `<div><dt>${name}</dt><dd>${esc(value)}</dd></div>`;
    const category = { program:"Process", peer:"Network address", file:"File", unknown:"Descriptor activity", edge:"Selected link" }[type];
    const label = items ? { program:"Commands", file:"Files", peer:"Addresses" }[type] : category;
    const title = displayName(picked);
    const byItem = items && mapState.tab === "items";
    const list = byItem ? items : rows;
    const limit = 80;
    const pageStart = Math.min(mapState.page, Math.floor(Math.max(0, list.length-1) / limit))*limit;
    const tab = (view, caption, size) => `<button data-section="${view}" aria-pressed="${mapState.tab === view}">${caption} ${size}</button>`;
    const entry = (n, index) => `<button class="map-entry" data-member="${pageStart + index}">${icon(mapSymbol(n))}
      <span><code>${esc(nodeName(n))}</code><span>${nodeStats(n)}</span></span>${icon("right")}</button>`;
    const note = destType === "unknown" ? "No recorded file or address could be matched to these writes." :
      destType === "peer" && pending ? plural(pending, "pending connect") + ". Final connection status unknown." :
      destType === "file" && nWrites ? "Write targets inferred from the last successful open on the same PID and descriptor." :
      type === "program" ? plural(commandPids(rows).length, "recorded PID") + " · " + plural(counts.counts.get("execve") || 0, "execve call") :
      failures ? plural(failures, "failed call") : "";
    const html = `<div class="map-summary">
      <div class="row"><div class="inline selection-label ${destType}">${icon(mapSymbol(picked))}${label}</div>
        <button id="close-map-dock" aria-label="Close selection" class="icon">${icon("close")}</button></div>
      <h3>${esc(title)}</h3>
      ${title !== picked.title && picked.title ? `<code>${esc(picked.title)}</code>` : ""}
      ${hasPids ? `<select id="map-pid" aria-label="Inspect process ID">${option("","All process IDs")}${pids.map(pid => option(pid,"PID "+pid)).join("")}</select>` : ""}
      <dl>
        ${destType === "peer" ? stat("Connects", nConnects) : destType === "program" ? stat("Files", counts.files.length) :
          destType === "file" ? stat("Opens", nOpens) : stat("Processes", counts.programs.length)}
        ${stat("Writes", nWrites)}
        ${destType === "program" ? stat("Connects", nConnects) : stat("Written", eventBytes(rows))}
      </dl>
      ${activityStrip(rows)}
      ${note ? `<p>${esc(note)}</p>` : ""}
      </div>
      <div class="map-list-head row">${items ? `<div class="segment">${tab("items",label,items.length)}${tab("events","Events",rows.length)}</div>` :
        `<h3>Events <span class="count">${rows.length}</span></h3>`}
        ${!items && first ? `<small>${first.time === last.time ? ms(first.time) : `+${first.time} – +${last.time} ms`}</small>` : ""}</div>
      <div class="map-list" tabindex="0" role="region" aria-label="${byItem ? label : "Matching events"}">
        ${list.slice(pageStart,pageStart+limit).map(byItem ? entry : mapEvent).join("")}
        ${list.length > limit ? `<div class="row pager"><button data-offset="-1" ${!pageStart ? "disabled" : ""}>Previous</button>
          ${pageStart+1}–${Math.min(list.length,pageStart+limit)}
          <button data-offset="1" ${pageStart+limit >= list.length ? "disabled" : ""}>Next</button></div>` : ""}
      </div>
      <div class="map-open"><button id="open-map-rows" ${rows.length ? "" : "disabled"}>Open ${eventCount(rows)} in trace ${icon("jump")}</button></div>`;
    const previousList = dock.querySelector(".map-list");
    const scroll = previousList?.scrollTop || 0;
    const old = document.activeElement;
    const restore = old && dock.contains(old);
    if (dock.innerHTML !== html) {
      dock.innerHTML = html;
      if (hasPids) $("map-pid").value = mapState.pid;
      if (previousList) dock.querySelector(".map-list").scrollTop = scroll;
      if (restore) {
        const attr = ["record","section","offset","jump","member"].find(key => old.dataset[key] != null);
        const replacement = old.id ? $(old.id) : attr && dock.querySelector(`[data-${attr}="${old.dataset[attr]}"]`);
        (replacement || dock).focus({preventScroll:true});
      }
    }
  }

  function chooseNode(item, requestFocus = false) {
    picked = item;
    Object.assign(mapState,{ key:item.key, pid:"", page:0, open:null, tab:item.items ? "items" : "events", sheet:isSmallMap() });
    emphasize(item);
    mapDock();
    if (!dock.hidden) {
      dock.querySelector(".map-list").scrollTop = 0;
      dock.scrollTop = 0;
      if (requestFocus || isSmallMap()) dock.focus({preventScroll:true});
    }
    $("map-status").textContent = nodeName(item) + " · " + eventCount(item.rows);
  }

  function refreshMap() {
    graph = buildSessionMap(trace.rows, mapState);
    const items = [...graph.nodes, ...graph.edges];
    const previous = items.find(n => n.key === mapState.key);
    picked = previous || graph.nodes.find(n => n.type !== "program" && n.rows.includes(selected)) ||
      graph.peers[0] || graph.files[0] || graph.programs[0];
    if (!previous) Object.assign(mapState,{ key:picked?.key, pid:"", open:null, page:0, tab:picked?.items ? "items" : "events" });
    if (mapState.pid && !picked?.rows.some(r => String(r.raw.pid) === mapState.pid)) mapState.pid = "";
    const scope = source.omitted ? "Live window · " + source.omitted + " earlier records omitted" :
      source.focusComm ? "CLI focus · " + source.focusComm : "Whole session";
    $("map-count").textContent = scope + " · " + (graph.rows.length === trace.rows.length ? eventCount(graph.rows) :
      graph.rows.length + " of " + eventCount(trace.rows));
    for (const button of $("map-filters").querySelectorAll("button")) {
      button.setAttribute("aria-pressed", String(button.dataset.filter === mapState.filter));
    }
    paintMap();
    mapDock();
  }

  function showMap(open) {
    if (!trace) return;
    mapShown = open;
    $("workspace").hidden = open;
    $("session-map").hidden = !open;
    const title = open ? "Timeline" : "Session map";
    $("map-toggle").title = title;
    $("map-toggle").innerHTML = icon(open ? "activity" : "map") + `<span>${title}</span>`;
    $("map-toggle").setAttribute("aria-expanded", String(open));
    $("map-toggle").setAttribute("aria-label", title);
    if (open) refreshMap();
    else {
      mapState.sheet = false;
      draw();
      switchView($("workspace").dataset.view);
    }
  }

  function toggleMap(open) {
    history.replaceState(null, "", location.pathname + location.search + (open ? "#map" : ""));
    showMap(open);
  }

  function openEvents(row) {
    const rows = mapRows();
    if (!rows.length) return;
    const ids = new Set(rows.map(r => windowStart + r.index));
    reset();
    const description = [nodeName(picked), mapState.pid && "PID " + mapState.pid,
      mapState.query && "“" + mapState.query + "”", mapState.filter !== "all" && mapState.filter].filter(Boolean).join(" · ");
    subset = { label:"Map · " + description, matches:r => ids.has(windowStart + r.index) };
    selected = row || rows[0];
    comparing = jsonOpen = false;
    toggleMap(false);
    table({reveal:true, focus:true});
    if (row) selectEvent(row, true);
    else $("rows").querySelector('[aria-pressed="true"]')?.focus({preventScroll:true});
  }

  function mapZoom(value) {
    const x = (viewport.scrollLeft + viewport.clientWidth/2) / scene.offsetWidth;
    const y = (viewport.scrollTop + viewport.clientHeight/2) / scene.offsetHeight;
    mapState.zoom = Math.max(1, Math.min(2.5, value));
    paintMap();
    viewport.scrollLeft = x * scene.offsetWidth - viewport.clientWidth/2;
    viewport.scrollTop = y * scene.offsetHeight - viewport.clientHeight/2;
  }
  function filterMap() {
    Object.assign(mapState,{ key:null, pin:null, sheet:false, zoom:1 });
    refreshMap();
    viewport.scrollTop = viewport.scrollLeft = 0;
    $("map-status").textContent = $("map-count").textContent;
  }
  $("map-toggle").onclick = () => toggleMap(!mapShown);
  $("map-query").oninput = e => { mapState.query = e.target.value; filterMap(); };
  $("map-filters").onclick = e => {
    const button = e.target.closest("button");
    if (button) { mapState.filter = button.dataset.filter; filterMap(); }
  };
  $("map-reset").onclick = () => {
    mapState = newMapState();
    $("map-query").value = "";
    filterMap();
  };
  $("map-fit").onclick = () => { mapZoom(1); viewport.scrollTop = viewport.scrollLeft = 0; };
  $("map-minus").onclick = () => mapZoom(mapState.zoom - .25);
  $("map-plus").onclick = () => mapZoom(mapState.zoom + .25);
  const targetOf = el => {
    const n = el.closest("[data-node],[data-edge]");
    if (n) return graph.nodes[n.dataset.node] || graph.edges[n.dataset.edge];
  };
  function closeDock() {
    mapState.sheet = false;
    mapDock();
    const current = scene.querySelector('[aria-pressed="true"]');
    (current || viewport).focus({preventScroll:true});
  }
  dock.onchange = e => {
    if (e.target.id !== "map-pid") return;
    Object.assign(mapState, {pid:e.target.value, open:null, page:0});
    mapDock();
    dock.querySelector(".map-list").scrollTop = 0;
  };
  dock.onclick = e => {
    const button = e.target.closest("button");
    if (!button) return;
    const { record, member, offset, section, jump } = button.dataset;
    if (button.id === "open-map-rows") return openEvents();
    if (button.id === "close-map-dock") return closeDock();
    if (jump != null) return openEvents(trace.rows[jump]);
    if (member != null) {
      mapState.key = mapState.pin = picked.items[member].key;
      mapState.pid = "";
      refreshMap();
      chooseNode(picked, true);
      scene.querySelector('[aria-pressed="true"]')?.scrollIntoView({block:"nearest",inline:"nearest"});
      return;
    }
    if (record != null) {
      const absolute = trace.rows[record].index + windowStart;
      mapState.open = mapState.open === absolute ? null : absolute;
      mapDock();
      dock.querySelector(`[data-record="${record}"]`)?.parentElement.scrollIntoView({block:"nearest"});
      return;
    }
    if (section) { mapState.tab = section; mapState.page = 0; }
    if (offset) mapState.page += Number(offset);
    mapDock();
    dock.querySelector(".map-list").scrollTop = 0;
    if (offset) dock.querySelector(".map-list").focus();
  };
  scene.onpointerover = scene.onfocusin = e => {
    const item = targetOf(e.target);
    if (item && !mapDrag) emphasize(item);
  };
  scene.onpointerout = scene.onfocusout = () => emphasize(picked);
  scene.onclick = e => {
    if (ignoreClick && e.detail !== 0) return;
    if (e.target.closest("[data-map-reset]")) return $("map-reset").click();
    const item = targetOf(e.target);
    if (item) chooseNode(item, e.detail === 0);
    else if (isSmallMap()) closeDock();
  };
  $("session-map").onkeydown = e => {
    if (e.key === "Escape" && e.target.tagName !== "INPUT") {
      if (mapState.sheet && isSmallMap()) closeDock();
      else { toggleMap(false); $("map-toggle").focus(); }
    }
    if (e.target.dataset.edge != null && ["Enter"," "].includes(e.key)) {
      e.preventDefault();
      chooseNode(targetOf(e.target), true);
    }
  };
  viewport.onpointerdown = e => {
    ignoreClick = false;
    if (e.button || e.pointerType === "touch" || targetOf(e.target)) return;
    mapDrag = { x:e.clientX, y:e.clientY, left:viewport.scrollLeft, top:viewport.scrollTop };
  };
  viewport.onpointermove = e => {
    if (!mapDrag || !e.buttons) return;
    const dx = mapDrag.x-e.clientX, dy = mapDrag.y-e.clientY;
    if (Math.abs(dx) + Math.abs(dy) < 4) return;
    viewport.setPointerCapture(e.pointerId);
    ignoreClick = true;
    viewport.scrollLeft = mapDrag.left + dx;
    viewport.scrollTop = mapDrag.top + dy;
  };
  viewport.onpointerup = viewport.onpointercancel = () => { mapDrag = null; };
  window.addEventListener("resize", () => {
    if (mapShown) { mapDock(); paintMap(); }
  });
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(paintMap).observe(viewport);


  function setOptions(element, html) {
    const value = element.value;
    if (element.innerHTML !== html) element.innerHTML = html;
    element.value = value;
    if (element.selectedIndex < 0) element.selectedIndex = 0;
  }

  function showHealth() {
    const warnings = [];
    const metrics = trace.metrics;
    for (const [key, label] of healthLabels) {
      if (metrics.has(key) && (metrics.get(key) || key === "lost_events" || key === "unparsed_lines")) {
        const short = { lost_events:"lost", unparsed_lines:"unparsed", truncated_paths:"paths at limit" };
        warnings.push(metrics.get(key) + " " + (short[key] || label.toLowerCase()));
      }
    }
    if (source.skipped) {
      warnings.push(plural(source.skipped, "skipped line") +
        (source.firstSkippedLine ? " (first at line " + source.firstSkippedLine + ")" : ""));
    }
    const missing = healthLabels.some(([key]) => !metrics.has(key));
    const badge = $("health");
    badge.hidden = false;
    const risk = source.skipped || healthLabels.some(([key]) => metrics.get(key));
    badge.className = risk ? "failed" : missing ? "muted" : "succeeded";
    badge.innerHTML = icon(risk ? "warn" : missing ? "info" : "ok") +
      (warnings.join(" · ") || "Health unreported") + (missing && warnings.length ? " · Partial" : "") + icon("right");
    badge.setAttribute("aria-label", "Capture health · " + badge.textContent);
  }

  function healthPanel() {
    const items = healthLabels.map(([key, label]) => line(label, trace.metrics.get(key) ?? "Unreported"));
    modal("Capture health", `<p>Collector totals for the original trace. Missing metrics cannot establish a complete capture.</p>
      ${items.join("")}${line("Lines skipped by this viewer", source.skipped)}
      ${source.firstSkippedLine ? line("First skipped line", source.firstSkippedLine) : ""}
      <p>Paths at the length limit may be incomplete. A name of exactly that length is also counted.</p>
      <h3>Original aggregates</h3><pre>${esc(JSON.stringify(Object.fromEntries(trace.metrics), null, 2))}</pre>`);
  }

  function modal(title, html) {
    modalOffset = windowStart;
    $("modal-title").textContent = title;
    $("body").innerHTML = html;
    if (!$("modal").open) $("modal").showModal();
    $("modal").scrollTop = 0;
  }

  function overview() {
    const { programs, opens, written, failedExecs, failures, network, counts, files } = summary;
    const section = (name, glyph, count, label, content, footer = "") =>
      `<article class="${glyph}"><h2>${action(name, "View all " + name.toLowerCase(),
        icon(glyph) + name + '<span class="count">' + count + '</span>' + icon("right"), "section-link")}</h2>
      <p class="summary">${label}</p>${content}${footer ? '<div class="foot">' + footer + '</div>' : ''}</article>`;
    const link = (id, label) => action(id, label, esc(label) + icon("jump"), "text");
    const execs = counts.get("execve") || 0;
    const starts = programs.reduce((sum, p) => sum + p.starts, 0);
    const pids = programs.length === 1 ? new Set(programs[0].rows.map(r => r.raw.pid)) : null;
    const processList = programs.slice(0, 6).map(({ comm, rows }, i) => action("program:" + i,
      `Focus ${comm} · ${rows.length} events`, `<span class="cut">${esc(comm)}${pids?.size === 1 && rows[0].raw.pid != null ? ' <small> · PID ' + esc(rows[0].raw.pid) + '</small>' : ""}</span><b>${rows.length}</b>`,
      "item", 100 * rows.length / programs[0].rows.length)).join("");
    const paths = new Set(trace.rows.filter(r => r.kind === "execve" && r.status === "succeeded").map(r => r.file));
    const executable = programs.length === 1 && paths.size === 1 && paths.values().next().value;
    const entries = written.length ? written : files;
    const fileList = entries.slice(0, 3).map((entry, i) => action((written.length ? "written:" : "file:") + i, entry.file,
      `<code class="cut">${esc(pathEnd(entry.file))}</code><b>${written.length ? entry.bytes + " B" : plural(entry.opens, "open")}</b>`)).join("");
    const peers = network.slice(0, 2).map((p, i) => {
      const label = p.address || "Address unknown";
      const bytes = p.writes.length === 2 && p.writes[0].bytes === p.writes[1].bytes && p.writes[0].bytes > 0 ?
        "2 × " + p.writes[0].bytes + " B" : p.bytes + " B";
      const times = p.first === p.last ? ms(p.first) : `+${p.first} – +${p.last} ms`;
      return action("peer:" + i, label + " · filter events",
        `<span class="row"><code class="cut">${esc(label)}</code><b title="${p.bytes} bytes total">${bytes}</b></span>
         <span class="row"><strong>${plural(p.connects, "connect")}</strong><span>${times}</span></span>
         <span class="${p.failed ? "failed" : ""}">${p.failed} failed${p.pending ? " · " + p.pending + " pending" : ""}${p.unknown ? " · " + p.unknown + " unknown" : ""}</span>`, "item peer");
    }).join("");
    const probes = failures.filter(g => g.probe).reduce((sum, g) => sum + g.rows.length, 0);
    const otherGroups = failures.filter(g => !g.probe);
    const shown = otherGroups.slice(0, probes ? 2 : 3);
    const groupList = shown.map((g, i) => {
      const label = g.rows.length === 1 ? g.rows[0].file : (g.directory === "/" ? "/" : g.directory + "/");
      return action("group:" + i, g.comm + " · " + label, `<code class="cut">${esc(pathEnd(label))}</code><small>${esc(g.comm)} · ${g.rows.length}</small>`);
    }).join("");
    const programsPanel = section("Programs", "program", programs.length, execs ? `${starts} started · ${failedExecs.length} failed${execs > starts + failedExecs.length ? " · " + (execs - starts - failedExecs.length) + " unknown" : ""}` : "No execve recorded",
      `<div class="processes">${processList}</div>${executable ? '<code class="program-path">' + esc(executable) + '</code>' : ''}`,
      failedExecs.length ? link("exec", "Failed to start · " + pathEnd(failedExecs[0].file)) :
        programs.length > 6 ? link("Programs", "All " + programs.length + " programs") : "");
    const filesPanel = section("Files", "file", files.length,
      `${plural(counts.get("open_at") || 0, "open")} · ${written.length} with matched writes`, fileList,
      written.length > 3 ? link("Files", "All matched writes") : written.length ? "" : counts.has("write") ? "No writes matched to files" : "No writes recorded");
    const networkPanel = section("Network", "network", network.length, network.length ?
      `${plural(counts.get("connect") || 0, "connect")} · Bytes inferred by PID and fd` : "No connect events", peers,
      network.length > 2 ? link("Network", "All " + network.length + " addresses") : "");
    const failuresPanel = section("Failed opens", "warn", opens.failed,
      `${opens.succeeded} succeeded · ${opens.unknown} unknown${shown.length < otherGroups.length ? " · +" + (otherGroups.length-shown.length) + " groups" : ""}`,
      groupList + (probes ? link("probes", plural(probes, "likely Git probe")) : ""),
      opens.failed ? '<a href="#failed-file-opens">Inspect failed file opens ' + icon("jump") + '</a>' : link("opens", "Inspect opens"));
    const panels = network.length > 1 ? networkPanel + programsPanel + filesPanel + failuresPanel :
      programsPanel + filesPanel + failuresPanel + networkPanel;
    if ($("answers").innerHTML !== panels) $("answers").innerHTML = panels;
  }

  function expand(name) {
    modalSummary = summary;
    const { network, programs, written, failures, files, opens, failedExecs, unmatched } = summary;
    const describe = row => `<span>${esc(row.comm)} · PID ${esc(row.raw.pid)}<br><code>${esc(dest(row))}</code></span>
      <span class="${row.status}">${esc(row.label)} · return ${esc(row.raw.return_value ?? "unknown")}</span>`;
    if (name === "Programs") {
      modal(name, (failedExecs.length ? "<h3>Failed attempts</h3>" + failedExecs.map(row =>
        action("event:" + row.id, dest(row), describe(row))).join("") : "") +
        "<h3>Program · recorded PIDs</h3>" + programs.map((p, i) => action("program:" + i, "Focus " + p.comm,
          `<span>${esc(p.comm)}<br><code>${esc([...new Set(p.rows.map(r => r.raw.pid ?? "?"))].join(", "))}</code></span>
          <b>${plural(p.starts, "start")} · ${plural(p.rows.length, "event")}</b>`)).join(""));
    } else if (name === "Files") {
      const list = (items, kind) => items.map((f, i) => action(kind + ":" + i, f.file, `<code>${esc(f.file)}</code>
        <b>${kind === "written" ? plural(f.writes, "write") + " · " + f.bytes + " B" : plural(f.opens, "open")}</b>`)).join("");
      modal(name, `<p>Writes are matched to the last successful open by PID and descriptor. Closes, duplicates and inheritance are unobserved, so destinations are inferred.</p>
        <h3>Matched writes · ${written.length} files</h3>${list(written, "written")}
        ${unmatched ? action("unmatched", "Unmatched writes", `${unmatched} writes without a known destination ${icon("right")}`) : ""}
        <h3>All paths · ${files.length}</h3>${list(files, "file")}`);
    } else if (name === "Network") {
      modal(name, `<p>First and last times refer to connect calls. Pending calls returned before a final result. Bytes are kernel-accepted writes matched by PID and descriptor. Reuse can change the destination, and delivery is unknown.</p>` +
        network.map((p, i) => `<h3>${esc(p.address || "Address unknown")}</h3>
        ${line("Connects", p.connects)}${line("Failed · pending · unknown", [p.failed, p.pending, p.unknown].join(" · "))}
        ${line("First · last", ms(p.first) + " · " + ms(p.last))}
        ${line("Matched writes", p.writes.length + " · " + p.bytes + " B")}
        ${action("peer:" + i, "Inspect address", "Filter events " + icon("right"), "text")}
        ${p.writes.length ? `<details ${p.writes.length <= 5 ? "open" : ""}><summary>Show writes</summary>${p.writes.map(row =>
          action("event:" + row.id, ms(row.time), `${timeLabel(row)} <span>fd ${esc(row.raw.fd)} · ${row.bytes === null ? "Unknown" : row.bytes + " B"}</span>`)).join("")}</details>` : ""}`).join(""));
    } else {
      const groups = probe => failures.map((g, i) => g.probe === probe ? action("group:" + i, g.directory,
        `<span>${esc(g.comm)} · <code>${esc(g.directory)}</code></span><b>${plural(g.rows.length, "failure")} ${icon("right")}</b>`) : "").join("");
      const probes = groups(true);
      modal("Failed file opens", `<p>${opens.failed} failed · ${opens.succeeded} succeeded · ${opens.unknown} outcome unknown</p>
        <p>Each row groups one process name and directory. A missing file can be a routine check.</p>
        ${action("failed", "Show all failed opens", "Show all " + opens.failed + " failures " + icon("jump"), "text")}
        ${groups(false)}${probes ? `<details ${name === "probes" ? "open" : ""}><summary>Likely Git probes</summary>
          <p>Only Git ENOENT results under .git are folded here. Their intent is unknown.</p>${probes}</details>` : ""}`);
    }
  }


  function controlFor(row) {
    const candidates = trace.rows.filter(r => r.kind === row.kind && r.id !== row.id && r.comm === row.comm);
    if (row.kind === "open_at" && row.file === "/data/fixture-missing-input.txt") {
      const control = candidates.find(r => r.raw.pid === row.raw.pid && r.status === "succeeded" && r.file === "/data/file-open-control.txt");
      if (control) return control;
    }
    const same = candidates.filter(r => (row.address && r.address === row.address) || (row.file && r.file === row.file));
    if (row.kind === "write" && row.address) {
      const pair = same.find(r => r.bytes === row.bytes && r.origin !== row.origin && r.raw.pid === row.raw.pid);
      if (pair) return pair;
    }
    const local = same.filter(r => r.raw.pid === row.raw.pid);
    const opposite = r => r.status === (row.status === "failed" ? "succeeded" : "failed");
    return local.find(opposite) || local[0] || same.find(opposite) || same[0];
  }

  function related(row, ref) {
    const pair = row.kind === "write" && row.address && ref && ref.bytes === row.bytes && row.bytes > 0 && ref.origin !== row.origin;
    const other = pair ? ref : row.origin;
    if (!other) return "";
    const events = [row, other].sort((a,b) => a.index - b.index);
    const gap = events.every(e => e.time !== null) ? Math.abs(row.time - other.time) + " ms apart" : "";
    const point = e => action("event:" + e.id, dest(e), `<b>${ms(e.time)}</b>
      <span>${e.kind === "write" && e.bytes !== null ? e.bytes + " B" : nameOf(e.kind)} · fd ${esc(e.raw.fd ?? e.raw.return_value)}</span>`,
      e === row ? "point here" : "point");
    return `<section class="related"><div class="row"><strong>${pair ? "Equal writes to this address" : "Descriptor match"}</strong>${gap}</div>
      <div class="pair">${events.map(point).join('<span></span>')}</div></section>`;
  }

  function detail() {
    markSelection();
    const row = selected;
    const panel = $("detail");
    if (!row) {
      panel.innerHTML = '<p class="muted">Select an event to inspect the kernel result.</p>';
      return;
    }
    const { kind, raw, label, status, comm } = row;
    const ref = controlFor(row);
    const target = dest(row);
    let title = label, note = "Linux returned " + raw.return_value + ".";
    if (status === "unknown") {
      note = "A complete, consistent return value and errno were not recorded.";
      if (kind === "write" && Number.isSafeInteger(raw.bytes)) note += " Recorded size " + raw.bytes + " B. Accepted bytes unknown.";
    } else if (status === "failed") {
      title = raw.errno === 2 ? "File not found" : label.split(": ").at(-1);
      note = `Linux returned ${raw.return_value} · ${label}.`;
    } else if (status === "pending") {
      title = "Connection pending";
      note = `Linux returned ${raw.return_value} (${label}). The final connection result is unknown.`;
    } else if (kind === "open_at") {
      title = "File opened";
      note = `Linux returned descriptor ${raw.return_value}. Reads and file creation are unknown.`;
    } else if (kind === "write") {
      title = `${row.bytes} B written`;
      note = row.origin ? `Destination inferred from ${nameOf(row.origin.kind)} at ${ms(row.origin.time)} on fd ${raw.fd}. Descriptor reuse and delivery are unknown.` :
        "No matching open or connect was recorded for this PID and descriptor.";
    } else if (kind === "execve") {
      title = "Program started";
      note = "Linux loaded the executable. Its exit status is unknown.";
    }
    const field = (key, value) => `<div><dt>${key}</dt><dd>${esc(value ?? "—")}</dd></div>`;
    const compareRow = event => action("event:" + event.id, dest(event), `<span>${timeLabel(event)} · PID ${esc(event.raw.pid)}<br>
      <code>${esc(dest(event))}</code></span><b class="${event.status}">${esc(event.label)}</b>`);
    const controlLabel = kind === "open_at" && row.file === "/data/fixture-missing-input.txt" && ref?.file === "/data/file-open-control.txt" && ref.status === "succeeded" ? "Compare with control" : "Compare events";
    const offset = filtered.indexOf(row);
    const position = offset < 0 ? "" : `${offset + 1} of ${filtered.length}`;
    panel.innerHTML = `<div class="row inspector"><h2>Inspector</h2><span>${position}</span>
      <button data-action="earlier" aria-label="Previous event" ${offset < 1 ? "disabled" : ""}>${icon("right")}</button>
      <button data-action="later" aria-label="Next event" ${offset >= filtered.length-1 ? "disabled" : ""}>${icon("right")}</button></div>
      <div class="row"><h3 class="${status}">${icon(status === "failed" ? "failed" : status === "succeeded" ? "ok" : "info")}${esc(title)}</h3>${timeLabel(row)}</div>
      <div class="target row"><code>${esc(target)}</code>${action("copy", "Copy target", icon("copy"), "icon")}</div>
      <p>${esc(note)}</p>
      ${related(row, ref)}
      <dl>${field("Process", comm)}${field("PID", raw.pid)}${field("Syscall", nameOf(kind))}
      ${field("fd", raw.fd ?? (kind === "open_at" && status === "succeeded" ? raw.return_value : null))}${field("Return", raw.return_value)}${field("Errno", raw.errno)}</dl>
      <div class="actions">
      ${ref ? action("toggle-compare", controlLabel, icon("compare") + (comparing ? "Hide comparison" : controlLabel), "text") : ""}
      ${action("toggle-json", "Original JSON", icon("code") + (jsonOpen ? "Hide JSON" : "Original JSON"), "text")}</div>
      ${ref && comparing ? `<h3>${esc(comm)} · ${esc(nameOf(kind))}</h3>${[ref, row].sort((a,b) => a.index-b.index).map(compareRow).join("")}` : ""}
      ${jsonOpen ? `<div class="row"><h3>Original JSON</h3>${action("copy-json", "Copy JSON", icon("copy") + "Copy", "text")}</div>
      <pre>${esc(JSON.stringify(raw, null, 2))}</pre>` : ""}`;
    for (const [id, open] of [["toggle-compare", comparing], ["toggle-json", jsonOpen]]) {
      panel.querySelector(`[data-action="${id}"]`)?.setAttribute("aria-expanded", String(open));
    }
  }

  function selectEvent(row, move = false) {
    if (selected !== row) {
      comparing = jsonOpen = false;
      $("detail").scrollTop = 0;
    }
    selected = row;
    detail();
    for (const button of $("rows").querySelectorAll("button")) {
      button.tabIndex = Number(button.dataset.row) === row?.id || (!row && !button.previousElementSibling) ? 0 : -1;
      button.setAttribute("aria-pressed", String(Number(button.dataset.row) === row?.id));
    }
    if (move && row) {
      $("announcement").textContent = `${ms(row.time)}, ${nameOf(row.kind)}, ${row.label}, ${dest(row)}`;
      switchView("detail");
      $("detail").focus({ preventScroll: true });
      $("detail").scrollTop = 0;
    }
  }

  function table({ reveal = false, focus = false } = {}) {
    const query = $("query").value.trim().toLowerCase();
    const process = $("process").value, kind = $("kind").value;
    const active = query || outcome || process || kind || subset || range;
    filtered = trace.rows.filter(row => (!subset || subset.matches(row)) &&
      (!process || row.comm === process) && (!kind || row.kind === kind) &&
      (!outcome || row.status === outcome) &&
      (!range || (row.time !== null && row.time >= range[0] && row.time <= range[1])) &&
      (!query || [row.comm, row.raw.pid, row.raw.fd, row.label, dest(row), nameOf(row.kind), row.raw.errno, row.raw.return_value]
        .join(" ").toLowerCase().includes(query)));
    if (!filtered.includes(selected)) {
      selected = following ? filtered.findLast(r => r.index < source.progress.emitted) : filtered[0];
      comparing = jsonOpen = false;
    }
    if (reveal && selected) page = Math.floor(filtered.indexOf(selected) / pageSize);
    if (!comparing && !jsonOpen && reveal) $("detail").scrollTop = 0;
    page = Math.min(page, Math.max(0, Math.ceil(filtered.length / pageSize) - 1));
    const start = page * pageSize;
    const visible = filtered.slice(start, start + pageSize);
    $("matches").textContent = active ? filtered.length + " / " + trace.rows.length : filtered.length;
    $("scope").hidden = !active;
    $("scope").querySelector("span").textContent = [
      subset?.label, process, kind && nameOf(kind), outcome,
      range ? range.map(ms).join(" to ") : "", query && `“${query}”`
    ].filter(Boolean).join(" · ");
    for (const button of $("results").querySelectorAll("button")) {
      button.setAttribute("aria-pressed", String(button.dataset.result === outcome));
    }
    const cells = visible.map((row, i) => {
      const { id, status, comm, label } = row;
      const symbol = status === "succeeded" ? "ok" : status === "failed" ? "failed" : "info";
      const result = status === "failed" ? label.split(" (")[0] : status === "pending" ? "Pending" : status === "unknown" ? "Unknown" : label;
      return `<button class="columns" tabindex="${row === selected || (!selected && !i) ? 0 : -1}" data-row="${id}" aria-pressed="${row === selected}" title="${esc(dest(row) + ' · ' + label)}">
        ${timeLabel(row)}<span class="cut">${esc(comm)}</span><span class="cut">${esc(nameOf(row.kind))}</span>
        <code class="cut">${esc(dest(row))}</code><span class="inline ${status}">${icon(symbol)}<span class="cut">${esc(row.kind === "open_at" && status === "succeeded" ? "fd " + row.raw.return_value : result)}</span></span></button>`;
    }).join("") || '<p class="empty">No events match this view.</p>';
    if ($("rows").innerHTML !== cells) $("rows").innerHTML = cells;
    $("page").textContent = `${start + 1}–${start + visible.length} of ${filtered.length}`;
    $("page").parentElement.hidden = filtered.length <= pageSize;
    $("prev").disabled = page === 0;
    $("next").disabled = start + pageSize >= filtered.length;
    const list = $("rows");
    if (reveal) {
      const current = list.querySelector('[aria-pressed="true"]');
      list.scrollTop = current ? current.offsetTop - current.offsetHeight * 3 : 0;
    }
    detail();
    if (focus) {
      switchView("events");
      $("events").focus({ preventScroll:true });
    }
  }

  function reset() {
    $("query").value = $("kind").value = $("process").value = outcome = "";
    page = 0;
    subset = range = null;
    following = false;
  }

  function inspect(id, index) {
    const data = $("modal").open && modalSummary ? modalSummary : summary;
    if (id === "event" && $("modal").open && modalOffset !== windowStart) {
      modal("Live history changed", "<p>Earlier records left the live window. Reopen the event list to inspect the latest records.</p>");
      return;
    }
    if (id === "event" && filtered.includes(trace.rows[index])) {
      $("modal").close();
      following = false;
      selected = trace.rows[index];
      comparing = jsonOpen = false;
      table({ reveal:true });
      selectEvent(selected, true);
      return;
    }
    $("modal").close();
    const priorRange = range;
    const priorProcess = $("process").value;
    reset();
    if (id !== "failed" && id !== "opens") {
      range = priorRange;
      $("process").value = priorProcess;
    }
    selected = null;
    const { programs, network, files, written, failures } = data;
    if (id === "event") {
      selected = trace.rows[index];
    }
    if (id === "program") $("process").value = programs[index].comm;
    if (id === "lane") $("kind").value = lanes[index];
    if (id === "peer") subset = { matches:r => r.address === network[index].address && (r.kind === "connect" || r.origin?.kind === "connect"), label: network[index].address || "Address unknown" };
    if (id === "file" || id === "written") {
      const file = (id === "file" ? files : written)[index];
      subset = { matches:r => r.file === file.file && ["write","open_at"].includes(r.kind), label: file.file };
      if (id === "written") $("kind").value = "write";
    }
    if (id === "group") {
      const g = failures[index];
      subset = { matches:r => r.comm === g.comm && r.directory === g.directory && r.probe === g.probe, label:g.comm + " · " + g.directory };
    }
    if (id === "exec") subset = { matches:r => r.kind === "execve" && r.status === "failed", label:"Failed starts" };
    if (id === "unmatched") subset = { matches:r => r.kind === "write" && !r.origin, label:"Unmatched writes" };
    if (id === "failed" || id === "opens") $("kind").value = "open_at";
    if (id === "failed") outcome = "failed";
    if (id !== "lane") {
      const compatible = r => (!selected || r === selected) && (!subset || subset.matches(r)) &&
        (!$("kind").value || $("kind").value === r.kind);
      if (id !== "program" && !trace.rows.some(r => compatible(r) && r.comm === priorProcess)) $("process").value = "";
      if (range && !trace.rows.some(r => compatible(r) && (!$("process").value || r.comm === $("process").value) &&
          r.time !== null && r.time >= range[0] && r.time <= range[1])) range = null;
    }
    table({ reveal:true, focus:true });
    if (id === "event" && selected) selectEvent(selected, true);
    draw();
  }

  function compareCaptures() {
    const other = summarize(comparison.trace.rows);
    const first = new Map(summary.network.map(peer => [peer.address, peer]));
    const second = new Map(other.network.map(peer => [peer.address, peer]));
    const addresses = [...new Set([...first.keys(), ...second.keys()])];
    const delta = addr => (second.get(addr)?.connects ?? 0) - (first.get(addr)?.connects ?? 0);
    addresses.sort((a,b) => Math.abs(delta(b)) - Math.abs(delta(a)));
    const biggest = addresses[0];
    const bar = (name, value, max) => `<div class="comparison-bar"><span class="cut" title="${esc(name)}">${esc(name)}</span>
      <span class="track"><span style="width:${value / max * 100}%"></span></span><b>${value}</b></div>`;
    const differences = () => {
      if (!delta(biggest)) return "";
      const left = first.get(biggest)?.connects ?? 0;
      const right = second.get(biggest)?.connects ?? 0;
      const max = Math.max(left, right);
      return `<section class="difference">
        <h3>${Math.abs(right-left)} ${right < left ? "fewer" : "more"} ${Math.abs(right-left) === 1 ? "connect" : "connects"}</h3>
        <code>${esc(biggest || "Address unknown")}</code>
        ${bar(source.name, left, max)}${bar(comparison.name, right, max)}
      </section>`;
    };
    const grid = (key, a, b) => `<div class="grid${typeof a === "number" && a !== b ? " changed" : ""}"><span>${esc(key)}</span><b>${esc(a)}</b><b>${esc(b)}</b></div>`;
    const peers = metric => addresses.map(addr => grid(addr || "Address unknown",
      first.get(addr)?.[metric] ?? 0, second.get(addr)?.[metric] ?? 0)).join("");
    modal("Compare captures", `${differences() || `<p>${esc(source.name)} → ${esc(comparison.name)}</p>`}
      ${comparison.skipped ? `<p>Second file skipped ${comparison.skipped} unreadable lines.</p>` : ""}
      ${addresses.length ? grid("Connect attempts", "Current", "Second") + peers("connects") +
        grid("Matched writes", "Bytes", "Bytes") + peers("bytes") : ""}
      <h3>${source.omitted || source.focusComm ? "Displayed records" : "Whole capture"}</h3>${grid("Events", trace.rows.length, comparison.trace.rows.length)}
      ${grid("Failed opens", summary.opens.failed, other.opens.failed)}
      ${grid("Duration", trace.duration + " ms", comparison.trace.duration + " ms")}
      ${healthLabels.map(([key,label]) => grid(label, trace.metrics.get(key) ?? "—", comparison.trace.metrics.get(key) ?? "—")).join("")}
      <p>Only recorded calls are counted. The second file stays in this browser.</p>
      ${action("replace", "Choose another capture", "Choose another capture", "text")}`);
  }


  const canvas = $("points");
  // Scale the detail lanes to activity when a long idle tail would obscure it.
  // The scrubber represents the full capture. Auto-fitting never filters rows.
  let activityEnd = 0, fullSession = false, windowStart = 0;
  const laneHeight = () => canvas.clientHeight / lanes.length;
  const bounds = () => range || [0, fullSession ? trace.duration : activityEnd];

  function overviewStrip(points, from, to) {
    const strip = $("density");
    const width = strip.clientWidth, height = strip.clientHeight;
    const ratio = window.devicePixelRatio || 1;
    strip.width = width * ratio;
    strip.height = height * ratio;
    const ctx = strip.getContext("2d");
    ctx.scale(ratio, ratio);
    const duration = trace.duration || 1;
    const bins = Array.from({ length: Math.max(1, Math.floor(width / 3)) }, () => ({ count:0 }));
    let max = 1;
    for (const row of points) {
      if (row.time === null) continue;
      const bin = bins[Math.min(bins.length-1, Math.floor(row.time / duration * bins.length))];
      max = Math.max(max, ++bin.count);
      if (row.status === "failed") bin.failed = true;
    }
    bins.forEach((bin, i) => {
      const size = bin.count ? 3 + Math.sqrt(bin.count / max) * (height-5) : 1;
      ctx.fillStyle = bin.failed ? "#ffac74" : bin.count ? "#83caff" : "#59708f";
      ctx.fillRect(i*3, Math.floor((height-size)/2), 2, size);
    });
    const extent = $("extent");
    extent.hidden = !from && to === trace.duration;
    extent.style.left = from / duration * 100 + "%";
    extent.style.width = (to-from) / duration * 100 + "%";
    extent.title = `Showing ${from}–${to} ms of ${trace.duration} ms`;
  }
  const fraction = t => (t - bounds()[0]) / (bounds()[1] - bounds()[0] || 1);
  const xTime = x => Math.round(bounds()[0] + Math.max(0, Math.min(1, x / canvas.clientWidth)) * (bounds()[1] - bounds()[0]));

  function draw() {
    if (!trace) return;
    const { rows, duration } = trace;
    const [from, to] = bounds();
    $("time-title").innerHTML = icon("activity") + "Timeline" +
      (from || to !== duration ? `<small>${from}–${to} ms</small>` : "");
    const counts = new Map();
    const focus = $("process").value;
    const points = rows.filter(r => r.time !== null && r.time >= from && r.time <= to && (!focus || focus === r.comm));
    for (const r of points) counts.set(r.kind, (counts.get(r.kind) || 0) + 1);
    lanes = [...new Set(["execve", "open_at", "connect", "write", ...summary.counts.keys()])];
    const laneButtons = lanes.map((kind, i) => action("lane:" + i, "Inspect " + nameOf(kind),
      `${esc(nameOf(kind))}<b>${counts.get(kind) || 0}</b>`)).join("");
    if ($("lanes").innerHTML !== laneButtons) $("lanes").innerHTML = laneButtons;
    const width = canvas.clientWidth, height = canvas.clientHeight;
    const ratio = window.devicePixelRatio || 1;
    canvas.width = width * ratio;
    canvas.height = height * ratio;
    overviewStrip(rows.filter(r => !focus || r.comm === focus), from, to);
    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);
    const ticks = new Set();
    const divisions = width < 360 ? 2 : width < 660 ? 4 : 8;
    for (let i = 0; i <= divisions; i++) ticks.add(Math.round(from + (to - from) * i / divisions));
    $("ticks").innerHTML = [...ticks].map(t => `<span style="left:${fraction(t)*100}%">${t} ms</span>`).join("");
    ctx.fillStyle = "#354667";
    for (const t of ticks) {
      const x = Math.min(width-1, Math.floor(width * fraction(t)));
      for (let y = 0; y < height; y += 5) ctx.fillRect(x, y, 1, 2);
    }
    ctx.fillStyle = "#2a3c5a";
    for (const i of lanes.keys()) ctx.fillRect(0, Math.floor((i + .5) * laneHeight()), width, 1);
    let last = 0;
    for (const row of points) last = Math.max(last, row.time);
    const idle = $("idle");
    idle.hidden = !points.length || focus || range || width * (1 - fraction(last)) < 285 || last > duration * .6;
    if (!idle.hidden) {
      idle.style.left = (1 + fraction(last)) * 50 + "%";
      idle.textContent = `No syscalls after ${ms(last)}`;
    }
    for (const failures of [false, true]) {
      for (const row of points) {
        if ((row.status === "failed") !== failures) continue;
        const x = Math.max(4, Math.min(width - 4, width * fraction(row.time)));
        const y = Math.floor((lanes.indexOf(row.kind) + .5) * laneHeight());
        ctx.fillStyle = failures ? "#ff9959" : row.kind === "write" ? "#72deff" : "#75aaff";
        ctx.strokeStyle = "#c1d6f7";
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        if (failures) {
          ctx.moveTo(x, y-5); ctx.lineTo(x+5,y); ctx.lineTo(x,y+5); ctx.lineTo(x-5,y); ctx.closePath();
        } else ctx.arc(x, y, 3.6, 0, Math.PI * 2);
        if (failures || row.status === "succeeded") ctx.fill();
        else ctx.stroke();
      }
    }
    $("fit").hidden = !range && activityEnd === duration;
    $("fit").innerHTML = icon("zoom") + (range || !fullSession ? "Full session" : "Fit activity");
    $("range").disabled = !duration;
    $("range").textContent = range ? "Edit range" : "Select range";
    const missing = rows.filter(r => r.time === null).length;
    const notes = [
      focus && "Timeline · " + focus,
      range && "Selected range · " + ms(from) + " to " + ms(to) + " · " + plural(points.length, "event"),
      missing && plural(missing, "event") + " without time",
      source.omitted && "Live window · " + source.omitted + " earlier records omitted",
      source.focusComm && "CLI process filter · " + source.focusComm
    ].filter(Boolean);
    $("window").hidden = !notes.length;
    $("window").textContent = notes.join(" · ");
    markSelection();
    updateCursor();
  }

  function markSelection() {
    const marker = $("selected-point");
    const focus = $("process").value;
    marker.hidden = !selected || selected.time === null || (focus && focus !== selected.comm) ||
      fraction(selected.time) < 0 || fraction(selected.time) > 1;
    const guide = $("hairline");
    guide.hidden = marker.hidden;
    if (marker.hidden) {
      for (const tick of $("ticks").querySelectorAll("span")) tick.style.visibility = "";
      return;
    }
    marker.style.left = Math.max(4, Math.min(canvas.clientWidth - 4, fraction(selected.time) * canvas.clientWidth)) + "px";
    marker.style.top = (Math.floor((lanes.indexOf(selected.kind) + .5) * laneHeight())) + "px";
    marker.className = guide.className = selected.status;
    guide.style.left = marker.style.left;
    const label = guide.querySelector("time");
    label.textContent = ms(selected.time);
    label.style.left = Math.max(34, Math.min(canvas.clientWidth-34, parseFloat(marker.style.left))) - parseFloat(marker.style.left) + "px";
    for (const tick of $("ticks").querySelectorAll("span")) {
      tick.style.visibility = Math.abs(tick.offsetLeft - label.offsetLeft - guide.offsetLeft) < 82 ? "hidden" : "";
    }
  }

  function updateCursor() {
    const t = scrubbing ? Number($("scrub").value) : source.replay?.positionMs ?? 0;
    const position = fraction(t);
    $("cursor").hidden = source.mode !== "replay" || position < 0 || position > 1;
    $("cursor").style.left = position * 100 + "%";
    if (!scrubbing) $("scrub").value = t;
    $("elapsed").textContent = source.mode === "replay" ? `${ms(t)} / ${trace.duration} ms` : `Full session · ${trace.duration} ms`;
  }

  // A single millisecond may contain multiple calls on the same lane.
  function coincident(row) {
    const focus = $("process").value;
    return trace.rows.filter(r => r.kind === row.kind && r.time === row.time && (!focus || focus === r.comm));
  }

  function nearby(x, y) {
    const lane = lanes[Math.floor(y / laneHeight())];
    let best, distance = 9;
    for (const row of trace.rows) {
      if ($("process").value && row.comm !== $("process").value) continue;
      if (row.kind !== lane || row.time === null || fraction(row.time) < 0 || fraction(row.time) > 1) continue;
      const gap = Math.abs(x - fraction(row.time) * canvas.clientWidth);
      if (gap < distance || (gap === distance && row.status === "failed")) {
        best = row;
        distance = gap;
      }
    }
    return best;
  }

  function zoom(from, to) {
    range = to > from ? [from, to] : null;
    page = 0;
    following = false;
    draw();
    table({ reveal:true });
    if (range && source.mode === "replay") send("seek", { value:from });
  }

  canvas.onpointerdown = e => {
    canvas.setPointerCapture(e.pointerId);
    drag = e.offsetX;
    $("tooltip").hidden = true;
  };
  canvas.onpointermove = e => {
    const x = e.offsetX;
    const brush = $("brush"), tip = $("tooltip");
    if (drag !== null) {
      brush.hidden = false;
      brush.style.left = Math.min(drag, x) + "px";
      brush.style.width = Math.abs(drag - x) + "px";
      return;
    }
    const row = nearby(x, e.offsetY);
    tip.hidden = false;
    tip.style.left = Math.max(0, Math.min(x+8, canvas.clientWidth-320)) + "px";
    tip.style.top = e.offsetY+11 + "px";
    const count = row ? coincident(row).length : 0;
    tip.textContent = count > 1 ?
      `${ms(row.time)} · ${count} calls to ${nameOf(row.kind)} · Select to inspect` : row ? `${ms(row.time)} · ${row.comm} · ${nameOf(row.kind)} · ${dest(row)} · ${row.label} · ${stamp(captureTime(row.raw))}` :
      `${ms(xTime(x))} · Drag to zoom`;
  };
  canvas.onpointerleave = () => { $("tooltip").hidden = true; };
  canvas.onpointercancel = () => { drag = null; $("brush").hidden = true; };
  canvas.onpointerup = e => {
    if (drag === null) return;
    const a = drag, x = e.offsetX;
    canvas.onpointercancel();
    if (Math.abs(a-x) > 5) {
      zoom(xTime(Math.min(a,x)), xTime(Math.max(a,x)));
      return;
    }
    const row = nearby(x, e.offsetY);
    following = false;
    if (row) {
      const calls = coincident(row);
      if (calls.length > 1) {
        modal(`${calls.length} events at ${ms(row.time)}`, calls.map(r =>
          action("event:" + r.id, dest(r), `<span>${esc(r.comm)} · PID ${esc(r.raw.pid)} · ${esc(nameOf(r.kind))}
            <br><code>${esc(dest(r))}</code></span><span class="${r.status}">${esc(r.label)}</span>`)
        ).join(""));
        if (source.mode === "replay") send("seek", { value:row.time });
        return;
      }
      if (!filtered.includes(row)) {
        outcome = $("kind").value = $("query").value = "";
        subset = null;
      }
      selected = row;
      table({ reveal:true });
      draw();
      selectEvent(row, true);
    }
    if (source.mode === "replay") send("seek", { value:row?.time ?? xTime(x) });
  };
  $("fit").onclick = () => {
    fullSession = range ? true : !fullSession;
    range = null;
    draw();
    table({ reveal:true });
  };
  $("range").onclick = () => {
    const field = (name, value) => `<label>${name} (ms)<input required type="number" min="0" max="${trace.duration}" value="${value}"></label>`;
    modal("Select range", `<p>Drag on the timeline or enter a range. This filters events and seeks replay to the start.</p>
      <form><div class="row">${field("Start", bounds()[0])}${field("End", bounds()[1])}</div>
      <p role="alert"></p><button>Apply range</button></form>`);
    $("body").querySelector("form").onsubmit = e => {
      e.preventDefault();
      const [a,b] = [...e.target.querySelectorAll("input")].map(el => el.valueAsNumber);
      if (b <= a) {
        e.target.querySelector("p").textContent = "End must be after start.";
        return;
      }
      $("modal").close();
      zoom(a,b);
    };
  };

  function updatePosition(state) {
    Object.assign(source, state);
    const { mode, replay, tracerEnded, exitCode } = source;
    const playing = replay?.supported && !replay.paused && !replay.ended;
    const label = mode === "report" ? "Offline report" : mode === "live" ?
      (tracerEnded ? exitCode === 0 ? "Capture ended" : "Capture stopped" : "Live · connected") :
      playing ? "Playing" : replay.ended ? "Finished" : "Paused";
    if ($("status").textContent !== label) $("status").textContent = label;
    $("library").hidden = mode === "report" || (mode === "live" && !tracerEnded) || !source.library.length;
    $("scrub").hidden = $("transport").hidden = mode !== "replay";
    if (mode === "live") {
      const diag = [source.intelligence && JSON.stringify(source.intelligence, null, 2), source.diagnostics].filter(Boolean).join("\n");
      $("diagnostics").hidden = !diag;
      $("diagnostics").querySelector("pre").textContent = diag;
      showHealth();
    }
    if (mode !== "replay") return;
    $("play").setAttribute("aria-label", playing ? "Pause" : "Play");
    $("play").title = playing ? "Pause" : "Play";
    $("play").innerHTML = icon(playing ? "pause" : "play");
    $("backward").disabled = source.progress.emitted === 0;
    $("step").disabled = replay.ended;
    const speed = $("speed");
    const rate = replay.intervalMs ? "interval" : String(replay.speed);
    if (speed.value !== rate) {
      const rates = new Set([.1, .25, .5, 1, 2, 4, 8, replay.speed]);
      speed.innerHTML = (replay.intervalMs ? option("interval", replay.intervalMs + " ms/record") : "") +
        [...rates].sort((a,b) => a-b).map(r => option(r, r + "×")).join("");
      speed.value = rate;
    }
    updateCursor();
    if (following) {
      const current = filtered.findLast(r => r.index < source.progress.emitted);
      if (selected !== current) {
        const nextPage = Math.floor(filtered.indexOf(current) / pageSize);
        if (current && nextPage !== page) {
          page = nextPage;
          table();
        }
        selectEvent(current);
        const active = $("rows").querySelector('[aria-pressed="true"]');
        if (active) $("rows").scrollTop = active.offsetTop - active.offsetHeight * 2;
      }
    }
  }

  function render(payload, fresh) {
    // Live updates replace rows in batches. Keep keyboard focus on the same
    // action when that action still exists, including during SSE reconnect.
    const active = document.activeElement;
    const restore = !fresh && active?.dataset;
    const activeRow = restore && active.dataset.row;
    const activeAction = restore && active.dataset.action;
    const selectedRecord = selected && selected.index + windowStart;
    const focusedRecord = activeRow && trace?.rows[activeRow]?.index + windowStart;
    windowStart = payload.omitted || 0;
    source = payload;
    trace = analyzeCapture(payload.records);
    summary = summarize(trace.rows);
    const { rows, start, duration } = trace;
    const last = rows.reduce((time, row) => Math.max(time, row.time || 0), 0);
    activityEnd = last && last < duration * .7 ? last : duration;
    $("name").textContent = source.name;
    document.title = source.name + " · eBPF Tracker";
    $("metadata").innerHTML = `<span>${icon("clock")}${stamp(start)}</span>
      <span>${icon("activity")}${start === null ? "Duration unknown" : duration + " ms"}</span><span>${plural(rows.length,"event")}</span>
      <span>${plural(summary.counts.get("write") || 0, "write")}</span>
      ${source.omitted ? '<span class="windowed failed">Live window · ' + source.omitted + ' earlier records omitted</span>' : ""}
      ${source.focusComm ? '<span class="windowed">CLI filter · ' + esc(source.focusComm) + '</span>' : ""}`;
    $("scrub").max = duration;
    $("scrub").disabled = !duration;
    setOptions($("kind"), option("", "Syscall") + [...new Set(["execve", "open_at", "connect", "write", ...summary.counts.keys()])].map(k => option(k, nameOf(k))).join(""));
    const previous = $("process").value;
    const missingProcess = !fresh && previous && !summary.programs.some(p => p.comm === previous);
    setOptions($("process"), option("", "Process") + summary.programs.map(p => option(p.comm, p.comm)).join("") +
      (missingProcess ? option(previous, previous) : ""));
    if (fresh) {
      if ($("modal").open) $("modal").close();
      modalSummary = null;
      reset();
      fullSession = false;
      switchView("answers");
      comparison = null;
      comparing = jsonOpen = false;
      $("diagnostics").hidden = true;
      if (source.initialFocus && summary.programs.some(p => p.comm === source.initialFocus)) $("process").value = source.initialFocus;
      // Lead with a failed start, repeated writes or a matched file write.
      // No request attribution is inferred from proximity or equal lengths.
      const pair = summary.network.find(p => p.connects === 2 && p.writes.length === 2 &&
        p.writes[0].bytes > 0 && p.writes[0].bytes === p.writes[1].bytes && p.writes[0].origin !== p.writes[1].origin);
      selected = rows.find(row => row.kind === "execve" && row.status === "failed") ||
        pair?.writes[0] || summary.written[0]?.rows.find(r => r.kind === "write" && r.bytes > 0) ||
        rows.find(row => row.kind === "open_at" && row.status === "failed" && !row.probe) ||
        rows.find(row => row.status === "failed") || rows[0];
    } else {
      selected = rows.find(r => r.index + windowStart === selectedRecord);
    }
    showHealth();
    overview();
    draw();
    table({ reveal:fresh });
    updatePosition(payload);
    if (fresh && isFailureLink()) inspect("failed");
    if (fresh) {
      mapState = newMapState();
      $("map-query").value = "";
      if (location.hash === "#map" || !firstCapture && mapShown) showMap(true);
    } else if (mapShown) refreshMap();
    firstCapture = false;
    if (restore && !active.isConnected) {
      const restored = rows.find(r => r.index + windowStart === focusedRecord);
      if (restored) $("rows").querySelector(`[data-row="${restored.id}"]`)?.focus({ preventScroll:true });
      if (activeAction) document.querySelector(`[data-action="${activeAction}"]`)?.focus({ preventScroll:true });
    }
  }


  function notify(message) {
    $("notice").textContent = message;
    $("notice").hidden = !message;
  }

  async function send(action, extra = {}) {
    try {
      const response = await fetch("/control", {
        method:"POST", headers:{ "Content-Type":"application/json" },
        body: JSON.stringify({ action, ...extra })
      });
      const result = await response.json();
      if (!result.ok) throw new Error(result.message);
    } catch (error) {
      notify("Control failed · " + error.message);
    }
  }

  for (const id of ["restart", "backward", "play", "step"]) {
    $(id).onclick = () => {
      const { replay } = source;
      const pause = id === "play" && !replay.paused && !replay.ended;
      following = !pause;
      send(pause ? "pause" : id, { count:1 });
    };
  }
  $("speed").onchange = e => send("set_speed", { value:Number(e.target.value) });
  $("scrub").oninput = () => { scrubbing = true; updateCursor(); };
  $("scrub").onchange = e => {
    scrubbing = false;
    following = true;
    send("seek", { value:Number(e.target.value) });
  };
  function switchView(view) {
    $("workspace").dataset.view = view;
    for (const button of $("views").querySelectorAll("button")) {
      button.setAttribute("aria-pressed", String(button.dataset.view === view));
    }
    if (view === "events") {
      const list = $("rows"), active = list.querySelector('[aria-pressed="true"]');
      if (active) list.scrollTop = active.offsetTop - active.offsetHeight * 2;
    }
  }
  $("views").onclick = e => {
    const view = e.target.closest("button")?.dataset.view;
    if (view) switchView(view);
  };
  $("rows").onclick = e => {
    const button = e.target.closest("button");
    if (button) {
      following = false;
      selectEvent(trace.rows[Number(button.dataset.row)], window.innerWidth <= 1030);
      $("announcement").textContent = selected.label + " · " + dest(selected);
    }
  };
  $("rows").onkeydown = e => {
    if (!["ArrowDown","ArrowUp"].includes(e.key)) return;
    const target = e.key === "ArrowDown" ? e.target.nextElementSibling : e.target.previousElementSibling;
    if (target) { e.preventDefault(); target.focus(); following = false; selectEvent(trace.rows[Number(target.dataset.row)]); $("announcement").textContent = selected.label + " · " + dest(selected); }
  };
  function refilter() {
    following = false;
    page = 0;
    selected = null;
    table({ reveal:true });
    $("announcement").textContent = plural(filtered.length, "matching event");
  }
  $("process").onchange = () => { draw(); refilter(); };
  $("kind").onchange = $("query").oninput = refilter;
  $("results").onclick = e => {
    const button = e.target.closest("button");
    if (!button) return;
    outcome = button.dataset.result;
    refilter();
  };
  $("reset").onclick = () => {
    reset();
    draw();
    refilter();
    $("results").querySelector("button").focus();
  };
  $("skip").onclick = e => {
    e.preventDefault();
    if (mapShown) toggleMap(false);
    switchView("events");
    $("results").querySelector("button").focus();
  };
  for (const id of ["prev","next"]) $(id).onclick = () => {
    page += id === "next" ? 1 : -1;
    selected = filtered[page*pageSize];
    table({ reveal:true });
    $("rows").querySelector("button")?.focus();
  };
  $("health").onclick = healthPanel;
  $("dismiss").onclick = () => $("modal").close();
  $("library").onclick = () => {
    modal("Replay library", source.library.map((entry,i) => action("load:" + i, entry.title,
      `<span>${esc(entry.title)}<br><span class="muted">${esc(entry.detail)}</span></span>${icon("right")}`)).join(""));
  };
  $("compare").onclick = () => comparison ? compareCaptures() : $("second").click();
  $("second").onchange = async e => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    const current = source;
    try {
      const { records, skipped } = parseCapture(await file.text(), null, file.name);
      if (current !== source) return;
      if (!records.length) throw new Error("No trace records in this file.");
      comparison = { name:file.name, trace:analyzeCapture(records), skipped };
      compareCaptures();
    } catch (error) {
      modal("Cannot compare captures", `<p>${esc(error.message)}</p>`);
    }
  };
  document.addEventListener("click", async e => {
    if (e.target.closest('a[href="#failed-file-opens"]')) {
      e.preventDefault();
      history.replaceState(null, "", "#failed-file-opens");
      inspect("failed");
      return;
    }
    const button = e.target.closest("[data-action]");
    if (!button) return;
    const [id, index] = button.dataset.action.split(":");
    if (["Programs","Files","Network","Failed opens","probes"].includes(id)) expand(id);
    else if (id === "earlier" || id === "later") {
      const row = filtered[filtered.indexOf(selected) + (id === "later" ? 1 : -1)];
      if (!row) return;
      following = false;
      selected = row;
      comparing = jsonOpen = false;
      table({ reveal:true });
      const button = $("detail").querySelector(`[data-action="${id}"]`);
      (button.disabled ? $("detail").querySelector(".inspector button:enabled") : button)?.focus({ preventScroll:true });
      $("announcement").textContent = row.label + " · " + dest(row);
    }
    else if (id === "replace") $("second").click();
    else if (id === "load") {
      $("modal").close();
      if (location.hash && !mapShown) history.replaceState(null,"",location.pathname);
      send("load_library_entry", { id:source.library[index].id });
    } else if (id === "toggle-compare" || id === "toggle-json") {
      if (id === "toggle-compare") comparing = !comparing;
      else jsonOpen = !jsonOpen;
      detail();
      const toggle = $("detail").querySelector(`[data-action="${id}"]`);
      toggle.focus({ preventScroll:true });
      const expanded = id === "toggle-json" ? jsonOpen : comparing;
      const content = id === "toggle-json" ? $("detail").querySelector("pre") : $("detail").querySelector(".item:last-of-type");
      (expanded ? content : toggle)?.scrollIntoView?.({ block:"nearest" });
    } else if (id === "copy" || id === "copy-json") {
      const value = id === "copy" ? dest(selected) : JSON.stringify(selected.raw, null, 2);
      try {
        await navigator.clipboard.writeText(value);
        $("announcement").textContent = "Copied";
        const original = button.innerHTML;
        button.textContent = "Copied";
        setTimeout(() => { button.innerHTML = original; }, 1400);
      } catch {
        modal("Copy manually", `<pre>${esc(value)}</pre>`);
      }
    } else inspect(id, Number(index));
  });
  window.addEventListener("resize", draw);
  window.addEventListener("hashchange", () => {
    if (!trace) return;
    showMap(location.hash === "#map");
    if (isFailureLink()) inspect("failed");
  });
  if (report) {
    render(report, true);
    return;
  }
  const stream = new EventSource("/events");
  stream.addEventListener("capture", message => {
    notify("");
    const next = JSON.parse(message.data);
    render(next, !source || source.generation !== next.generation);
  });
  stream.addEventListener("position", e => updatePosition(JSON.parse(e.data)));
  stream.addEventListener("diagnostics", e => updatePosition({ diagnostics:JSON.parse(e.data) }));
  let pending;
  stream.addEventListener("record", e => {
    const { event, omitted } = JSON.parse(e.data);
    source.records.push(event);
    if (omitted > source.omitted) source.records.splice(0, omitted - source.omitted);
    source.omitted = omitted;
    pending ??= setTimeout(() => {
      pending = null;
      if (source.mode === "live") render(source, false);
    }, 180);
  });
  stream.addEventListener("error", () => {
    if (source?.mode === "live") $("status").textContent = "Reconnecting";
    notify("Viewer disconnected. Retrying…");
  });
}

module.exports = {
  createState, handleTraceRecord, buildSnapshot, clearTraceState, openOutcome,
  renderHtml, analyzeCapture, summarize, parseCapture, beginSource, buildSessionMap,
  loadLibraryEntry, createServer
};
