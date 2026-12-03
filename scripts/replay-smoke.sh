#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/.." && pwd)"
tracker="${repo_root}/target/debug/ebpf-tracker"
trace_file=""
axum_receipt=""
example=0
require_embedded=0

usage() {
    echo 'Usage: bash scripts/replay-smoke.sh [--tracker <binary>] [--trace <capture.jsonl> [--axum-receipt <file>] | --example] [--require-embedded]'
    echo 'Verify root CLI replay from a temporary directory with Docker blocked.'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tracker|--trace)
      [[ $# -ge 2 ]] || { usage >&2; exit 1; }
      if [[ "$1" == --tracker ]]; then tracker="$2"; else trace_file="$2"; fi
      shift 2
      ;;
    --example) example=1; shift ;;
    --axum-receipt) [[ $# -ge 2 && -n "$2" ]] || { usage >&2; exit 1; }; axum_receipt="$2"; shift 2 ;;
    --require-embedded) require_embedded=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
  esac
done
[[ "${example}" == 0 || -z "${trace_file}" ]] || { usage >&2; exit 1; }
[[ -z "${axum_receipt}" || -n "${trace_file}" ]] || { usage >&2; exit 1; }

command -v node >/dev/null || { echo 'replay-smoke: Node.js is required' >&2; exit 1; }
[[ -x "${tracker}" ]] || { echo "replay-smoke: build the tracker first or supply --tracker: ${tracker}" >&2; exit 1; }

if [[ "${example}" == 0 ]]; then
  node --test "${repo_root}/crates/ebpf-tracker-viewer/tests/open-outcomes.test.cjs"
fi

node - "${repo_root}" "${tracker}" "${trace_file}" "${require_embedded}" "${example}" "${axum_receipt}" <<'NODE'
const assert = require('assert/strict');
const { createHash } = require('node:crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const [repoRoot, trackerArg, traceArg, requireEmbedded, exampleFlag, receiptPath] = process.argv.slice(2);
const example = exampleFlag === '1';
const tracker = path.resolve(trackerArg);
const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'ebpf-tracker-replay-smoke-'));
let child;
let output = '';
let spawnError;

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const snapshot = url => new Promise((resolve, reject) => {
  const request = http.get(`${url}/snapshot`, response => {
    let body = '';
    response.setEncoding('utf8');
    response.on('data', data => { body += data; });
    response.on('end', () => {
      try { resolve(JSON.parse(body)); } catch (error) { reject(error); }
    });
  });
  request.setTimeout(1000, () => request.destroy(new Error('snapshot timed out')));
  request.on('error', reject);
});

async function main() {
  const bin = path.join(temporary, 'bin');
  fs.mkdirSync(bin);
  fs.symlinkSync(process.execPath, path.join(bin, 'node'));
  const dockerMarker = path.join(temporary, 'docker-was-invoked');
  fs.writeFileSync(path.join(bin, 'docker'), '#!/bin/sh\nprintf invoked > "$EBPF_TRACKER_SMOKE_DOCKER_MARKER"\nexit 97\n', {mode: 0o755});
  for (const opener of ['open', 'xdg-open']) {
    fs.writeFileSync(path.join(bin, opener), '#!/bin/sh\nexit 0\n', {mode: 0o755});
  }
  const trace = traceArg ? fs.realpathSync(traceArg) : path.join(temporary, 'trace with spaces.jsonl');
  if (!example && !traceArg) {
    fs.copyFileSync(path.join(repoRoot, 'crates/ebpf-tracker-viewer/demo-library/session-io-demo.jsonl'), trace);
  }

  const listener = net.createServer();
  await new Promise((resolve, reject) => {
    listener.once('error', reject);
    listener.listen(0, '127.0.0.1', resolve);
  });
  const port = listener.address().port;
  await new Promise(resolve => listener.close(resolve));

  const replayArgs = ['replay', example ? '--example' : trace, '--port', String(port), '--interval-ms', '1'];
  if (!example && !traceArg) replayArgs.push('--focus-comm', 'session-io-demo');
  child = spawn(tracker, replayArgs, {
    cwd: temporary,
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {...process.env, PATH: bin, EBPF_TRACKER_CACHE_DIR: path.join(temporary, 'cache'), EBPF_TRACKER_SMOKE_DOCKER_MARKER: dockerMarker},
  });
  child.on('error', error => { spawnError = error; });
  const record = data => { output = (output + data.toString()).slice(-64000); };
  child.stdout.on('data', record);
  child.stderr.on('data', record);

  const deadline = Date.now() + 20000;
  let result, viewerUrl, receipt;
  while (Date.now() < deadline) {
    if (spawnError) throw spawnError;
    if (child.exitCode !== null || child.signalCode !== null) throw new Error('root replay exited before verification');
    const announced = output.match(/live trace viewer on (http:\/\/127\.0\.0\.1:\d+)/);
    if (announced) {
      viewerUrl = announced[1];
      try {
        result = await snapshot(viewerUrl);
        if (result.tracerEnded && result.progress.emitted === result.progress.total) break;
      } catch (_) { /* Retry while the viewer starts. */ }
    }
    await pause(100);
  }
  assert.ok(result, 'viewer did not expose a snapshot within 20 seconds');
  assert.equal(result.mode, 'replay');
  assert.equal(result.tracerEnded, true);
  assert.equal(result.progress.emitted, result.progress.total);
  assert.ok(result.progress.total > 0, 'replay must contain records');
  if (example) {
    assert.deepEqual(result.openOutcomes, { failed: 1, succeeded: 1, unknown: 0 });
    const [failure] = result.recentOpenFailures;
    assert.equal(failure.file, '/data/fixture-missing-input.txt');
    assert.equal(failure.comm, 'axum-worker');
    assert.equal(failure.return_value, -2);
    assert.equal(failure.errno, 2);
    assert.match(failure.text, /ENOENT \(2\)/);
    assert.ok(result.recentEvents.some(event => event.file === '/data/file-open-control.txt' &&
      event.open_outcome.status === 'succeeded'));
    assert.ok(result.library.some(entry => entry.id === 'bundled:axum-missing-file'));
  } else if (traceArg) {
    assert.equal(result.command[1], trace, 'viewer must open the supplied capture path');
    for (const kind of ['open_at', 'connect', 'write']) {
      assert.ok(result.counters[kind] > 0, `saved capture replay must contain ${kind}`);
    }
    const opens = fs.readFileSync(trace, 'utf8').split(/\r?\n/).filter(line => line.trim())
      .map(line => JSON.parse(line)).filter(event => event.type === 'syscall' && event.kind === 'open_at');
    const failures = opens.filter(event => Number.isSafeInteger(event.return_value) &&
      event.return_value < 0 && event.errno === -event.return_value);
    const successes = opens.filter(event => Number.isSafeInteger(event.return_value) &&
      event.return_value >= 0 && event.errno === 0);
    assert.deepEqual(result.openOutcomes, {
      failed: failures.length, succeeded: successes.length,
      unknown: opens.length - failures.length - successes.length,
    }, 'replay must retain file-open outcomes, including legacy unknown results');
    assert.deepEqual(result.recentOpenFailures.map(event => [event.file, event.pid, event.return_value, event.errno]),
      failures.slice(-32).reverse().map(event => [event.file, event.pid, event.return_value, event.errno]),
      'saved failure paths, processes and kernel results must survive replay');
    for (const event of result.recentOpenFailures) {
      assert.equal(event.open_outcome.status, 'failed');
      if (event.errno === 2) assert.match(event.text, /ENOENT \(2\): No such file or directory/);
    }
    const fixtureMissing = failures.filter(event => event.file === '/data/fixture-missing-input.txt');
    if (fixtureMissing.length) {
      assert.equal(result.recentOpenFailures.filter(event => event.file === '/data/fixture-missing-input.txt').length,
        fixtureMissing.length, 'the Axum missing-file failures must remain visible after shutdown');
    }
    if (receiptPath) {
      const missing = result.recentOpenFailures.find(e => e.comm === 'axum-worker' &&
        e.file === '/data/fixture-missing-input.txt' && e.return_value === -2 && e.errno === 2);
      assert.ok(missing, 'replay must identify the worker and its ENOENT result');
      assert.match(missing.text, /ENOENT \(2\)/);
      // The final snapshot only retains the latest 24 events. Inspect earlier
      // replay frames through the same backward control exposed in the viewer.
      let frame = result;
      const isControl = e => e.comm === 'axum-worker' && e.pid === missing.pid &&
        e.file === '/data/file-open-control.txt' && e.open_outcome?.status === 'succeeded' &&
        e.errno === 0 && e.return_value >= 0;
      let control = frame.recentEvents.find(isControl);
      while (!control && frame.progress.emitted > 0) {
        const previous = frame.progress.emitted;
        const response = await fetch(viewerUrl + '/control', {
          method: 'POST', body: JSON.stringify({ action: 'backward', count: 16 }),
          signal: AbortSignal.timeout(2000),
        });
        assert.ok(response.ok && (await response.json()).ok, 'viewer rewind failed');
        frame = await snapshot(viewerUrl);
        assert.equal(frame.progress.emitted, Math.max(0, previous - 16));
        control = frame.recentEvents.find(isControl);
      }
      assert.ok(control, 'replay must show a successful worker control open');
      const row = ({comm, pid, file, return_value, errno}) => ({comm, pid, file, return_value, errno});
      receipt = {
        sha256: createHash('sha256').update(fs.readFileSync(trace)).digest('hex'),
        records: result.progress.total, open_outcomes: result.openOutcomes,
        missing: row(missing), control: row(control),
      };
    }
  } else {
    assert.equal(result.counters.open_at, 2);
    assert.equal(result.counters.connect, 1);
    assert.equal(result.counters.write, 1);
    assert.ok(result.recentEvents.some(event => event.file === 'input/message.txt'));
    assert.ok(result.topProcesses.every(item => item.comm === 'session-io-demo'), 'focus filter must exclude cargo');
    assert.deepEqual(result.openOutcomes, { succeeded: 0, failed: 0, unknown: 2 });
    assert.ok(result.recentEvents.filter(event => event.kind === 'open_at')
      .every(event => event.text.includes('outcome unknown')), 'legacy attempts must not imply success');
  }
  assert.equal(fs.existsSync(dockerMarker), false, 'offline replay must never invoke Docker');
  if (requireEmbedded === '1') {
    const cache = path.join(temporary, 'cache');
    const viewerRoots = fs.readdirSync(cache).filter(name => name.startsWith('viewer-v'));
    assert.equal(viewerRoots.length, 1, 'installed replay must materialize exactly one embedded viewer');
    assert.ok(fs.statSync(path.join(cache, viewerRoots[0], 'live-trace-matrix.js')).isFile());
    if (example) {
      const sample = path.join(cache, viewerRoots[0], 'demo-library', 'axum-missing-file.jsonl');
      assert.equal(result.command[1], fs.realpathSync(sample), 'replay must read its embedded example from the fresh cache');
    }
    console.log('[replay-smoke] verified embedded viewer assets from the installed binary');
  }
  if (receipt) fs.writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + '\n', {flag: 'wx'});
  console.log('[replay-smoke] PASS: root CLI replay, external directory, saved records, no Docker');
}

main().catch(error => {
  console.error(`replay-smoke: ${error.stack || error}\n${output}`);
  process.exitCode = 1;
}).finally(async () => {
  if (child && child.pid) {
    try { process.kill(-child.pid, 'SIGTERM'); } catch (error) { if (error.code !== 'ESRCH') throw error; }
    await pause(150);
    try { process.kill(-child.pid, 'SIGKILL'); } catch (error) { if (error.code !== 'ESRCH') throw error; }
  }
  fs.rmSync(temporary, {recursive: true, force: true});
});
NODE
