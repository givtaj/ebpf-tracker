"use strict";

// Keep the two examples local. Only the session header and lines 201, 202,
// 204 and 205 of api-perrequest.jsonl belong to this excerpt. Line 203 is
// an unrelated stdout write. No fields are added to the original records.
const retrySample = `{"type":"session","timestamp_unix_ms":1797161326980,"demo_name":"application","product_name":"ebpf-tracker-agent","product_tagline":"Scoped application syscall capture"}
{"type":"syscall","timestamp_unix_ms":1797161327378,"kind":"connect","comm":"node","pid":560,"fd":23,"return_value":-115,"errno":115,"address":"127.0.0.1:9090"}
{"type":"syscall","timestamp_unix_ms":1797161327379,"kind":"write","comm":"node","pid":560,"bytes":179,"fd":23,"return_value":179,"errno":0}
{"type":"syscall","timestamp_unix_ms":1797161327385,"kind":"connect","comm":"node","pid":560,"fd":23,"return_value":-115,"errno":115,"address":"127.0.0.1:9090"}
{"type":"syscall","timestamp_unix_ms":1797161327385,"kind":"write","comm":"node","pid":560,"bytes":179,"fd":23,"return_value":179,"errno":0}`;
const fileSample = `{"type":"session","timestamp_unix_ms":1774500000000,"demo_name":"axum-missing-file","product_name":"ebpf-tracker","product_tagline":"Synthetic Axum missing-file example"}
{"type":"syscall","timestamp_unix_ms":1774500000100,"kind":"open_at","comm":"axum-worker","pid":42,"file":"/data/file-open-control.txt","return_value":3,"errno":0}
{"type":"syscall","timestamp_unix_ms":1774500000200,"kind":"open_at","comm":"axum-worker","pid":42,"file":"/data/fixture-missing-input.txt","return_value":-2,"errno":2}`;

function excerpt(sample) {
  const [session, ...records] = sample.split("\n").map(line => JSON.parse(line));
  return records.map((record, index) => {
    const ms = record.timestamp_unix_ms - session.timestamp_unix_ms;
    const syscall = record.kind === "open_at" ? "openat" : record.kind;
    const outcome = record.errno === 115 ? "pending" : record.errno ? "missing" : "success";
    const event = { record, index, ms, stamp: "+" + ms + " ms", syscall, outcome };
    if (syscall === "openat") {
      return {
        ...event, lane: index, target: record.file,
        result: record.errno ? "File not found" : "File opened",
        summary: record.errno ? "-2 (ENOENT)" : "descriptor 3",
        explanation: record.errno
          ? "Linux returned -2 (ENOENT). It couldn’t find the file or a directory in its path."
          : "Linux returned file descriptor 3 for the control file. The trace doesn’t say whether the worker read it."
      };
    }
    const lane = Math.floor(index / 2);
    const attempt = lane === 0 ? "First attempt" : "Retry";
    if (syscall === "connect") {
      return {
        ...event, lane, attempt, target: record.address, result: "Connection in progress",
        summary: "EINPROGRESS",
        explanation: "Linux returned -115 (EINPROGRESS) for a nonblocking connection. Its final outcome is unknown."
      };
    }
    const connect = records[index - 1]; // Each write immediately follows its connect in this excerpt.
    return {
      ...event, lane, attempt, target: connect.address, result: record.bytes + " bytes written",
      summary: record.bytes + " B",
      explanation: "Linux accepted " + record.bytes + " bytes on descriptor " + record.fd +
        ". We infer the address from the preceding connect by the same PID on that descriptor. Delivery is unknown."
    };
  });
}

const stories = {
  retry: {
    events: excerpt(retrySample), targets: [1, 3], title: ["One request.", "Two attempts."],
    question: "A Node API writes 179 bytes to the same address twice, 6 ms apart.",
    origin: "Test capture", label: "Network calls",
    context: "In this test, a mock email provider dropped the first reply to POST /notify. The API retried. The trace has no request IDs.",
    timing: "From api-perrequest.jsonl. Playback is slowed down. Times start at capture."
  },
  file: {
    events: excerpt(fileSample), targets: [0, 1], title: ["One worker.", "Two opens."],
    question: "Find out which file a containerized Rust API tried to open and what Linux returned. In this synthetic example, an Axum worker opens a control file, then tries a second path.",
    origin: "Synthetic data", label: "File opens",
    context: "This two-event example ships with the host CLI. Explore it here or replay it offline.",
    timing: "Times are relative to session start. The opens are 100 ms apart. Their durations are unknown. Playback is slowed down."
  }
};

if (typeof module !== "undefined") module.exports = stories;
else mountExplorer();

function mountExplorer() {
  const byId = id => document.getElementById(id);
  const one = selector => document.querySelector(selector);
  const all = selector => document.querySelectorAll(selector);
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const filters = all("input[name=filter]");
  const playButtons = all("[data-play]");
  const switches = all("input[name=story]");
  const duration = 1800; // Even steps in capture order, including events with the same timestamp.
  let model, story, events, selected;
  let filter = "all";
  let state = "idle";
  let start = 0, elapsed = 0, frame;

  function element(tag, value, className = "") {
    const node = document.createElement(tag);
    node.className = className;
    node.textContent = value;
    return node;
  }
  function stamp(node, event) {
    node.textContent = event.stamp;
    node.dateTime = "PT" + event.ms / 1000 + "S";
    node.title = new Date(event.record.timestamp_unix_ms).toISOString();
  }
  function badge(event, label) {
    const node = element("span", "", "outcome");
    const symbol = { missing: "fail", success: "ok", pending: "pending" }[event.outcome];
    node.innerHTML = '<svg aria-hidden="true"><use href="#' + symbol + '"/></svg>';
    node.append(label);
    return node;
  }
  function choice(event, className) {
    const button = element("button", "", className + " " + event.outcome);
    button.dataset.event = event.index;
    button.setAttribute("aria-controls", "readout");
    return button;
  }
  function renderEvents() {
    byId("events").replaceChildren();
    byId("pairs").replaceChildren();
    one(".timeline").replaceChildren();
    for (const event of events) {
      const row = choice(event, event.attempt ? "event network" : "event");
      const time = element("time");
      stamp(time, event);
      const label = event.attempt ? event.syscall + " · " + (event.syscall === "write" ? event.summary : "In progress") : event.result;
      row.append(badge(event, label), time, element("code", event.target));
      if (event.attempt) row.append(element("span", event.attempt, "attempt"));
      byId("events").append(row);

      const point = choice(event, "point");
      point.append(element("span", event.syscall), element("time", event.stamp));
      point.title = (event.attempt ? event.attempt + " · " : "") + event.syscall + " · " + event.stamp;
      point.setAttribute("aria-label", point.title);
      one(".timeline").append(point);

      const pair = choice(event, "pair");
      pair.append(element("code", event.attempt || event.target),
        element("span", event.stamp + " · " + event.summary));
      byId("pairs").append(pair);
    }
    filters.forEach(input => {
      input.parentElement.hidden = input.value !== "all" && !events.some(e => e.outcome === input.value);
    });
  }
  function renderHero() {
    const [first, second] = story.title;
    byId("headline").replaceChildren(first, document.createElement("br"), element("span", second));
    one(".question").textContent = story.question;
    const { comm, pid } = events[0].record;
    one(".process strong").textContent = comm;
    one(".process span").textContent = "PID " + pid;
    byId("caption").textContent = story.context;
  }
  function highlightHero(event) {
    all(".target").forEach((button, lane) => {
      const active = lane === event.lane;
      const e = active ? event : events[story.targets[lane]];
      button.className = "target " + e.outcome;
      button.dataset.event = e.index;
      button.setAttribute("aria-pressed", active);
      stamp(button.querySelector("time"), e);
      button.querySelector(".name").textContent = e.attempt || (lane ? "Missing file" : "Control file");
      const result = e.syscall === "connect" ? "Pending" : e.summary;
      const outcome = badge(e, e.attempt ? result : lane ? "-2" : "fd 3");
      outcome.append(element("span", e.attempt ? e.target : lane ? "ENOENT" : "Opened"));
      button.querySelector(".outcome").replaceWith(outcome);
      const label = all(".call")[lane];
      label.classList.toggle("active", active);
      label.textContent = e.syscall;
    });
  }
  function compareLabel() {
    const event = events[selected];
    const label = event.attempt ? "Compare " + event.syscall + "s" :
      selected ? "Compare with control" : "Compare with failure";
    one("#compare span").textContent = byId("comparison").hidden ? label : "Hide comparison";
  }
  function compare(event) {
    const writing = event.syscall === "write";
    const both = event.attempt ? writing ? "writes" : "connects" : "opens";
    one("#comparison h4").textContent = "Both " + both + " by " + event.record.comm;
    one("#comparison p").textContent = !event.attempt
      ? "The worker got a descriptor for the control file. Linux couldn’t find the second path."
      : writing
        ? "The writes were 6 ms apart. Their sizes match, but the trace doesn’t include payloads or remote replies."
        : "Node made two connection attempts to the same address, 7 ms apart. Both returned EINPROGRESS.";
    all(".pair").forEach((pair, i) => { pair.hidden = events[i].syscall !== event.syscall; });
    compareLabel();
  }
  function setFilter(value) {
    filter = value;
    filters.forEach(input => { input.checked = value === input.value; });
    let count = 0;
    all(".event").forEach((row, i) => {
      row.hidden = value !== "all" && value !== events[i].outcome;
      if (!row.hidden) count++;
    });
    byId("event-count").textContent = count + " of " + events.length;
  }
  function adjacent(direction) {
    for (let i = selected + direction; events[i]; i += direction) {
      if (filter === "all" || events[i].outcome === filter) return i;
    }
  }
  function select(index, announce = true) {
    const event = events[index];
    const record = event.record;
    selected = index;
    if (filter !== "all" && filter !== event.outcome) setFilter("all");
    all("[data-event]").forEach(button => {
      button.setAttribute("aria-pressed", Number(button.dataset.event) === index);
    });
    byId("prev").disabled = adjacent(-1) === undefined;
    byId("next").disabled = adjacent(1) === undefined;
    byId("readout").className = event.outcome;
    stamp(byId("stamp"), event);
    byId("worker").textContent = record.comm;
    byId("pid").textContent = record.pid;
    byId("syscall").textContent = event.syscall;
    byId("descriptor").hidden = record.fd == null;
    byId("fd").textContent = record.fd ?? "";
    byId("filename").textContent = event.target;
    const copy = one('[data-copy="filename"]');
    copy.title = event.attempt ? "Copy address" : "Copy path";
    copy.setAttribute("aria-label", copy.title);
    byId("returned").textContent = record.return_value;
    byId("errno").textContent = record.errno;
    byId("record").textContent = JSON.stringify(record, null, 2);
    one("#readout .label").textContent = event.attempt ? event.attempt + " · Linux result" : "Linux result";
    byId("result").textContent = event.result;
    byId("explanation").textContent = event.explanation;
    compare(event);
    if (announce) {
      byId("announcement").textContent = byId("event-count").textContent + " events shown. " +
        event.stamp + ", " + event.syscall + " " + event.target + ". " + event.result + ". " + event.explanation;
    }
    highlightHero(event);
    model?.select(event.lane, story === stories.retry);
  }
  function playback(value) {
    state = value;
    one(".model").classList.toggle("tracing", value !== "idle");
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
  function inspect() {
    if (location.hash !== "#explorer") history.pushState(null, "", "#explorer");
    byId("readout").focus({preventScroll:true});
    if (one(".instrument").getBoundingClientRect().bottom - byId("explorer").getBoundingClientRect().top <= window.innerHeight) {
      byId("explorer").scrollIntoView();
      return;
    }
    const list = one(".list");
    const resultHeight = byId("readout").getBoundingClientRect().bottom - list.getBoundingClientRect().top;
    if (resultHeight + 24 <= window.innerHeight) list.scrollIntoView({block:"start"});
    else byId("readout").scrollIntoView({block:"center"});
  }
  document.addEventListener("click", e => {
    const button = e.target.closest("[data-event]");
    if (!button) return;
    choose(Number(button.dataset.event));
    if (button.classList.contains("target")) inspect();
    if (button.classList.contains("event") && matchMedia("(max-width: 780px)").matches) {
      byId("result").scrollIntoView({block: "nearest"});
    }
  });
  for (const [id, direction] of [["prev", -1], ["next", 1]]) {
    byId(id).addEventListener("click", () => {
      choose(adjacent(direction));
      if (byId(id).disabled) byId(id === "prev" ? "next" : "prev").focus({preventScroll:true});
    });
  }
  filters.forEach(input => input.addEventListener("change", () => {
    stop();
    setFilter(input.value);
    select(filter === "all" || events[selected].outcome === filter ? selected :
      events.findIndex(e => e.outcome === filter));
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
  function loadStory(key, filter = "all", announce = true) {
    stop();
    switches.forEach(input => { input.checked = input.value === key; });
    story = stories[key];
    events = story.events;
    renderHero();
    renderEvents();
    byId("origin").textContent = story.origin;
    byId("list-title").textContent = story.label;
    document.body.dataset.story = key;
    one(".note").textContent = story.context;
    one(".timing").textContent = story.timing;
    one(".source").hidden = key !== "file";
    setFilter(filter);
    select(events.length - 1, announce);
    expand("compare", false);
    expand("raw", false);
  }
  switches.forEach(input => input.addEventListener("change", () => loadStory(input.value)));
  byId("inspect").addEventListener("click", event => {
    event.preventDefault();
    stop();
    inspect();
  });
  byId("reset").addEventListener("click", () => loadStory(one("input[name=story]:checked").value));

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

  loadStory("file", "all", false);
  document.body.classList.add("ready");
  if (typeof traceModel === "function" && "ResizeObserver" in window) {
    document.body.classList.remove("no-model");
    model = traceModel();
  }
  if (!model) document.body.classList.add("no-model");
}
