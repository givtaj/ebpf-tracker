# Website

Static files for the project website. The Axum story uses the synthetic
fixture `crates/ebpf-tracker-viewer/demo-library/axum-missing-file.jsonl`.

## Figures from captures outside this repository

Three examples quote captures that are not checked in. They were added on
14 December 2026 in commit `adbcf79`.

- **Retry story** (`explorer.js`): the session header and lines 201, 202, 204
  and 205 of `api-perrequest.jsonl`, copied unchanged. The header names
  `ebpf-tracker-agent`, the in-container agent, and is timestamped
  13 December 2026, 11:28 UTC. The traced process is `node`, connecting to
  `127.0.0.1:9090`.
- **Database pooling** (`index.html`, 21 against 1 connects to
  `127.0.0.1:5432`): two test runs of the same API, one creating a database
  client per request and one using a pool.
- **Coding agent** (`index.html`, 43 of 290 opens failed, 30 under `.git/`):
  one capture of a simulated coding agent.

The repository does not record which agent release made these captures, what
the API and the simulated agent are (neither is under `examples/`), or when the
pooling and coding agent captures were taken. The retry capture predates the
alpha.6 tag.
