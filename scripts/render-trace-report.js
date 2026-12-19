#!/usr/bin/env node

// Generate a self-contained file with the same reader and trace semantics as
// the local dashboard. No server, replay controls or network requests.
const fs = require("node:fs");
const path = require("node:path");
const { renderHtml, parseCapture } = require("../crates/ebpf-tracker-viewer/assets/live-trace-matrix.js");

const [input, output, initialFocus] = process.argv.slice(2);
if (!input || !output || path.resolve(input) === path.resolve(output)) {
  console.error("usage: node scripts/render-trace-report.js <trace.jsonl> <report.html> [focus-comm]");
  process.exit(1);
}
const capture = parseCapture(fs.readFileSync(input, "utf8"), null, input);
if (!capture.records.length) {
  console.error("No trace records found.");
  process.exit(1);
}
const html = renderHtml({ ...capture, mode:"report", name:path.basename(input), initialFocus });
fs.writeFileSync(output, html);
const first = capture.firstSkippedLine ? `, first at line ${capture.firstSkippedLine}` : "";
console.error(`Wrote ${output} with ${capture.records.length} records (${capture.skipped} skipped${first}).`);
