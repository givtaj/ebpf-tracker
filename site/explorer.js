"use strict";

// The two syscall records from the alpha.5 axum-missing-file.jsonl fixture.
const sessionStart = 1774500000000;
const records = [
  { type: "syscall", timestamp_unix_ms: 1774500000100, kind: "open_at", comm: "axum-worker", pid: 42, file: "/data/file-open-control.txt", return_value: 3, errno: 0 },
  { type: "syscall", timestamp_unix_ms: 1774500000200, kind: "open_at", comm: "axum-worker", pid: 42, file: "/data/fixture-missing-input.txt", return_value: -2, errno: 2 }
];
const byId = id => document.getElementById(id);
const outcome = record => record.errno === 0 ? "success" : "missing";
const time = record => "+" + (record.timestamp_unix_ms - sessionStart) + " ms";

function showRecord(record) {
  const success = record.errno === 0;
  byId("readout").dataset.outcome = outcome(record);
  byId("time").textContent = time(record);
  byId("result-heading").textContent = success ? "File opened" : "File not found";
  byId("interpretation").textContent = success
    ? "Linux opened the control file and returned file descriptor 3."
    : "Linux returned ENOENT. The requested path could not be found.";
  byId("file-path").textContent = record.file;
  byId("process").textContent = record.comm;
  byId("pid").textContent = record.pid;
  byId("return-value").textContent = record.return_value;
  byId("errno").textContent = success ? "0" : "2 · ENOENT";
  byId("raw-record").textContent = JSON.stringify(record, null, 2);
}

function makeEventButton(record) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "event";
  button.dataset.outcome = outcome(record);
  button.setAttribute("aria-controls", "readout");
  const tag = document.createElement("span");
  tag.className = "event-tag";
  tag.textContent = record.errno === 0 ? "Successful control" : "Missing file";
  const stamp = document.createElement("span");
  stamp.className = "stamp";
  stamp.textContent = time(record);
  const filename = document.createElement("span");
  filename.className = "filename";
  filename.textContent = record.file.split("/").pop();
  button.append(tag, stamp, filename);
  button.addEventListener("click", () => selectRecord(record, true));
  byId("events").append(button);
  return button;
}

const buttons = records.map(makeEventButton);
let selected = records[1];
function selectRecord(record, announce) {
  selected = record;
  buttons.forEach((button, index) => {
    button.setAttribute("aria-pressed", String(records[index] === selected));
  });
  showRecord(record);
  if (announce) {
    byId("announcement").textContent = byId("event-count").textContent + ". " +
      byId("result-heading").textContent + ", " + record.file + ", return value " + record.return_value + ".";
  }
}

function applyFilter(filter, announce) {
  const visible = records.filter(record => filter === "all" || outcome(record) === filter);
  buttons.forEach((button, index) => { button.hidden = !visible.includes(records[index]); });
  byId("event-count").textContent = visible.length + " of " + records.length + " events shown";
  selectRecord(visible.includes(selected) ? selected : visible[0], announce);
}

document.querySelectorAll('input[name="outcome"]').forEach(input => {
  input.addEventListener("change", () => { if (input.checked) applyFilter(input.value, true); });
});
applyFilter(document.querySelector('input[name="outcome"]:checked').value, false);
byId("instrument").hidden = false;
