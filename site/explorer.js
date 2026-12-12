"use strict";

// Exact lines of the alpha.5 public sample. Keep the fixture local under connect-src 'none'.
const sample = `{"type":"session","timestamp_unix_ms":1774500000000,"demo_name":"axum-missing-file","product_name":"ebpf-tracker","product_tagline":"Synthetic Axum missing-file example"}
{"type":"syscall","timestamp_unix_ms":1774500000100,"kind":"open_at","comm":"axum-worker","pid":42,"file":"/data/file-open-control.txt","return_value":3,"errno":0}
{"type":"syscall","timestamp_unix_ms":1774500000200,"kind":"open_at","comm":"axum-worker","pid":42,"file":"/data/fixture-missing-input.txt","return_value":-2,"errno":2}`;
const [session, ...events] = sample.split("\n").map(line => JSON.parse(line));
const byId = id => document.getElementById(id);
const all = selector => document.querySelectorAll(selector);
const stamp = record => "+" + (record.timestamp_unix_ms - session.timestamp_unix_ms) + " ms";
const outcome = record => record.errno === 0 ? "success" : "missing";
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
const filters = all("input[name=filter]");
const playButtons = all("[data-play]");
let model;
let selected = 1;
let filter = "all";
let state = "idle";
let start = 0, elapsed = 0, frame;
const duration = 2400; // Each 100 ms of the sample is stretched to 2.4 s.

function compareLabel() {
  byId("compare").querySelector("span").textContent = !byId("comparison").hidden
    ? "Hide comparison" : selected ? "Compare with control" : "Compare with failure";
}

events.forEach((record, i) => {
  const button = document.createElement("button");
  button.className = outcome(record);
  button.dataset.event = i;
  button.setAttribute("aria-controls", "readout");
  const file = document.createElement("code");
  file.textContent = record.file;
  const result = document.createElement("span");
  result.textContent = stamp(record) + " · " + (i ? "-2 (ENOENT)" : "descriptor 3");
  button.append(file, result);
  byId("pairs").append(button);
});

function setFilter(value) {
  filter = value;
  filters.forEach(input => { input.checked = value === input.value; });
  all(".event").forEach((row, i) => {
    row.hidden = value !== "all" && value !== outcome(events[i]);
  });
  byId("event-count").textContent = (value === "all" ? "2" : "1") + " of 2";
}

function select(index, announce = true) {
  const record = events[index];
  const type = outcome(record);
  selected = index;
  if (filter !== "all" && filter !== type) setFilter("all");
  all("[data-event]").forEach(button => {
    button.setAttribute("aria-pressed", Number(button.dataset.event) === index);
  });
  byId("prev").disabled = index === 0;
  byId("next").disabled = index === events.length - 1;
  byId("readout").className = type;
  byId("stamp").textContent = stamp(record);
  byId("stamp").dateTime = "PT" + (record.timestamp_unix_ms - session.timestamp_unix_ms) / 1000 + "S";
  byId("worker").textContent = record.comm;
  byId("pid").textContent = record.pid;
  byId("filename").textContent = record.file;
  byId("returned").textContent = record.return_value;
  byId("errno").textContent = record.errno;
  byId("record").textContent = JSON.stringify(record, null, 2);
  byId("result").textContent = record.errno ? "File not found" : "File opened";
  byId("explanation").textContent = record.errno
    ? "Linux returned -2 (ENOENT). It couldn’t find the file or a directory in its path."
    : "Linux returned file descriptor 3 for the control file. This tells us it opened, but doesn’t tell us whether the worker read it.";
  compareLabel();
  if (announce) {
    byId("announcement").textContent = byId("event-count").textContent + " events shown. " +
      stamp(record) + ", " + record.file + ". " + byId("explanation").textContent;
  }
  all(".call").forEach((label, i) => label.classList.toggle("active", i === index));
  model?.select(index);
}

function playback(value) {
  state = value;
  document.querySelector(".model").classList.toggle("tracing", value !== "idle");
  const label = {idle: "Replay trace", playing: "Pause trace", paused: "Resume trace"}[value];
  playButtons.forEach(button => {
    button.setAttribute("aria-label", label);
    button.title = label;
    button.querySelector("use").setAttribute("href", value === "playing" ? "#pause" : "#play");
    const text = button.querySelector("span");
    if (text) text.textContent = label;
  });
}
function stop() {
  cancelAnimationFrame(frame);
  elapsed = 0;
  playback("idle");
  model?.frame(null);
}
function tick(now) {
  elapsed = Math.max(0, now - start);
  const position = elapsed / duration;
  if (position >= events.length) {
    if (selected !== events.length - 1) select(events.length - 1);
    stop();
    return;
  }
  const i = Math.floor(position);
  if (i !== selected) select(i);
  if (!reduced.matches) model?.frame(position - i);
  frame = requestAnimationFrame(tick);
}
function pause() {
  cancelAnimationFrame(frame);
  playback("paused");
}
playButtons.forEach(button => button.addEventListener("click", () => {
  if (state === "playing") return pause();
  if (state === "idle") {
    setFilter("all");
    select(0);
  }
  playback("playing");
  start = performance.now() - elapsed;
  frame = requestAnimationFrame(tick);
}));
document.addEventListener("visibilitychange", () => {
  if (document.hidden && state === "playing") pause();
});
reduced.addEventListener("change", () => model?.frame(null));

function choose(index) {
  stop();
  select(index);
}
all("[data-event]").forEach(button => {
  button.disabled = false;
  button.addEventListener("click", () => choose(Number(button.dataset.event)));
});
byId("prev").addEventListener("click", () => choose(selected - 1));
byId("next").addEventListener("click", () => choose(selected + 1));
filters.forEach(input => input.addEventListener("change", () => {
  stop();
  setFilter(input.value);
  select(filter === "all" ? selected : events.findIndex(r => outcome(r) === filter));
}));

function expand(id, open) {
  const button = byId(id);
  const section = byId(button.getAttribute("aria-controls"));
  button.setAttribute("aria-expanded", open);
  section.hidden = !open;
  compareLabel();
  if (open) section.scrollIntoView({block: "nearest"});
}
for (const id of ["compare", "raw"]) {
  byId(id).addEventListener("click", () => {
    if (state === "playing") pause();
    expand(id, byId(id).getAttribute("aria-expanded") !== "true");
  });
}
byId("inspect").addEventListener("click", event => {
  setFilter("missing");
  choose(1);
  if (matchMedia("(max-width: 780px)").matches) {
    event.preventDefault();
    if (location.hash !== "#explorer") history.pushState(null, "", "#explorer");
    byId("readout").focus({preventScroll:true});
    const list = document.querySelector(".list");
    const resultHeight = byId("readout").getBoundingClientRect().bottom - list.getBoundingClientRect().top;
    if (resultHeight + 24 <= window.innerHeight) list.scrollIntoView({block:"start"});
    else byId("readout").scrollIntoView({block:"center"});
  }
});
byId("reset").addEventListener("click", () => {
  setFilter("all");
  choose(1);
  expand("compare", false);
  expand("raw", false);
});

let toastTimer;
all("[data-copy]").forEach(button => button.addEventListener("click", async () => {
  if (state === "playing") pause();
  const target = byId(button.dataset.copy);
  const toast = byId("toast");
  clearTimeout(toastTimer);
  try {
    await navigator.clipboard.writeText(target.textContent);
    toast.textContent = "Copied to clipboard";
  } catch {
    const range = document.createRange();
    range.selectNodeContents(target);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    toast.textContent = "Text selected. Use your device’s Copy command.";
  }
  toastTimer = setTimeout(() => { toast.textContent = ""; }, 2500);
}));

setFilter("all");
select(1, false);
document.body.classList.add("ready");
if (typeof traceModel === "function" && "ResizeObserver" in window) {
  document.body.classList.remove("no-model");
  model = traceModel();
}
if (!model) document.body.classList.add("no-model");
