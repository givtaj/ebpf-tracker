# Trace reading review · 14 December 2026

Branch `codex/trace-reading` starts at `2e88cf4`. The review covers local changes. The agent, collector, JSONL contract and release tags are unchanged.

## Findings

1. **Fixed** — Network groups attempts, failures, pending results, matched bytes and first and last connect times by address. The API comparison shows 21 versus 1 database connects and two 179 B writes in each run.
2. **Fixed** — Programs includes all six agent commands and all 16 shell events. Process focus is manual and failed starts retain the attempted path.
3. **Fixed** — Overview, timeline and inspector use the same parsed events. Filters, ranges, pagination, CLI focus and live history windows are labelled.
4. **Fixed** — Failed-open counts come from the capture. Every group can be inspected. The compatibility snapshot keeps its latest 32 failures.
5. **Fixed** — Replay keeps recorded timestamps, shows offsets in milliseconds and exposes UTC time in the header and on hover.
6. **Fixed** — Replay reports Playing, Paused or Finished. Only the live dashboard shows connection state.
7. **Fixed** — Capture identity, time, health, four summaries, timeline and the selected result headline fit in the first 1440 × 900 viewport.
8. **Fixed** — The scrubber spans the session. Lanes initially fit recorded activity. Select a dot to inspect every call there, drag to zoom, or use the range form.
9. **Fixed** — All 43 agent failures remain searchable. Groups fold 30 possible Git ENOENT probes under `.git`, leaving other errors separate.
10. **Fixed** — Health shows loss, parsing issues, path limits, untracked tasks and skipped input. Missing metrics remain unreported.
11. **Fixed** — Session map is a primary view. Select a command, path, address or line, inspect its calls and open them in the timeline. Live mode labels the retained window.
12. **Fixed** — Replay has one speed menu, a scrubber and transport buttons. Diagnostics appear only with live data.
13. **Fixed** — All surfaces use the same fork mark, eBPF Tracker display name, Instrument Sans, blue and orange result cues, and `openat`. Original JSON keeps `open_at`.
14. **Fixed** — The viewer includes the report timeline and counts. The export script embeds that reader so one implementation keeps offline and replay results consistent.
15. **Fixed** — The site adds the four captured retry records, pooling and coding-agent examples, alongside Axum. Its CSP stays intact and release links target alpha.6. The capture guide links to [What is eBPF?](https://ebpf.io/what-is-ebpf/).
16. **Fixed** — At 390 × 844, the timeline stays above Overview, Events and Inspector. Each panel scrolls independently within the screen.

## Interpretation and next fields

A matched write is an inference from capture order, PID and descriptor. It measures bytes accepted by Linux. All real connects in these captures returned EINPROGRESS. The final connection result, remote delivery and HTTP causality remain unknown. Path length limits include exact-length names. The Git probe grouping is a heuristic.

Next, record descriptor lifecycle (close, duplication and inheritance), connection completion, parent PID, executable arguments with redaction, exit status, per-call start and duration, read and accept events, and optional application request IDs. These would support explicit process trees, lifetimes, peer attribution and request correlation. Saved traces and HTML reports contain the original records. Live history keeps at most 20,000 recent records, dropping 1,000 per rollover.

## Verification

- `node --test crates/ebpf-tracker-viewer/tests/` passed 25 tests, including map grouping and drill-down, reconnects, simultaneous events, comparison matching, timestamp preservation, data attribution, HTML escaping and both site stories.
- `cargo test --workspace` passed 150 tests. `cargo build --workspace --locked` passed.
- `bash scripts/replay-smoke.sh` passed with the default fixture, `--example` and `--trace` for each of the three supplied captures.
- `bash scripts/dashboard-smoke.sh --no-open --check` passed its loopback readiness check. With `bash scripts/dashboard-smoke.sh --no-open` the browser verified 9/9 records, keyboard navigation and the replay library before the server was stopped.
- `node scripts/render-trace-report.js <input> <output>` generated standalone reports for all three real captures and all four bundled fixtures with zero skipped records.
- Chrome and Playwright checked all seven replays at 1440 × 900 and 390 × 844, both site stories, all seven standalone reports, keyboard navigation, replay and library controls, timeline brushing, search, JSON copying and comparison. Map checks covered clickable links, PID selection, filtering, zoom, keyboard access, opening events in the timeline and phone details. Layout checks covered nine map widths, eight timeline widths and six site widths from 320 to 1440 px. Axe reported no violations on the tested views.
- A controlled JSONL producer exercised live streaming, stderr, malformed input, persistent filters and EOF. No privileged Linux capture, physical phone, Safari or hosted CI run was performed.

The local `output/playwright/index.html` gallery contains twelve before-and-after pairs and sixteen additional views. The original screenshots were recaptured at `2e88cf4`. Only the synthetic walkthrough image is checked in.
