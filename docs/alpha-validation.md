# In-container alpha validation

## Published alpha.8 — 2026-12-29

**Passed, except with the old Node.js that Ubuntu 22.04 installs.** The public
amd64 runtime package passed a native run, and the published Linux and Apple
Silicon host CLIs replayed the bundled example. The
annotated tag `v0.2.0-alpha.8` (`f25c08b663b869903ee12b719e8989ff20d0e481`)
points to `f7a46ddc357cfda9ed550cafae06b6f9c2f0e67a`, the squash merge of
[PR #33](https://github.com/givtaj/ebpf-tracker/pull/33). GitHub published the
prerelease at 17:09:32 UTC.
[Release and downloads](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.8)

The CI on `f7a46dd` and the tag CI passed on the first attempt; jobs that run
only on other refs were skipped. The release workflow ran from 2026-12-28
19:11:37 to 2026-12-29 17:09:42 UTC and took six attempts, because no
GitHub-hosted macOS runner took the two macOS builds at first: the Intel build
ran on the second attempt and the Apple Silicon build on the sixth. Every job
that got a runner passed: strict validation, three CLI builds, both native
runtime-package gates, asset assembly and publication. The runtime-package
gates ran the eight capture cases and the Axum/PostgreSQL acceptance on
Bookworm's bpftrace 0.17, and the assembly job ran
`ebpf-tracker replay --example` from the unpacked Linux archive with a fresh
cache.
[CI on main](https://github.com/givtaj/ebpf-tracker/actions/runs/52306668980) · [Tag CI](https://github.com/givtaj/ebpf-tracker/actions/runs/52365833845) · [Release workflow](https://github.com/givtaj/ebpf-tracker/actions/runs/52365833825)

### Public amd64 package on a native runner

On 2026-12-30 the workflow of the
[catalog example](../examples/axum-catalog/README.md) downloaded the amd64
package from the release on a native amd64 runner, checked its SHA-256,
installed it in a Bookworm image and traced two sessions with it. The first
recorded one successful open of the control file. The second recorded the same
control and one open that failed with `-2` / `ENOENT`. Both saved recordings
passed the offline verification.
[Catalog example run](https://github.com/givtaj/ebpf-tracker/actions/runs/52715135744)

### Fresh public binary checks

On 2026-12-30 the Linux and Apple Silicon host CLIs were downloaded from the
release and ran `ebpf-tracker replay --example` on GitHub-hosted runners, whose
own Node.js was removed first.

| Download | Environment and observed result |
| --- | --- |
| Apple Silicon macOS CLI | **Passed** on macOS 26.7.3 with Node.js 26.15.1, from an empty directory outside any checkout with a new `EBPF_TRACKER_CACHE_DIR`. The viewer's files in that cache match the tag's byte for byte. [Run](https://github.com/givtaj/ebpf-tracker/actions/runs/52734855845/job/163213255868) |
| Linux x86_64 CLI | **Passed** on Ubuntu 26.04 and 24.04 with the Node.js that Ubuntu installs, 22.22.1 and 18.19.1. The page was opened in Chrome, and once more without a network. [Ubuntu 26.04](https://github.com/givtaj/ebpf-tracker/actions/runs/52727963946/job/163189965902) · [Ubuntu 24.04](https://github.com/givtaj/ebpf-tracker/actions/runs/52726868826/job/163186252871) |
| Linux x86_64 CLI | **Failed** on Ubuntu 22.04 with the Node.js that Ubuntu installs, 12.22.9: `SyntaxError: Unexpected token '.'`, exit status 125. It passed there with Node.js 26.15.1. [First run](https://github.com/givtaj/ebpf-tracker/actions/runs/52726868826/job/163186252795) · [Second run](https://github.com/givtaj/ebpf-tracker/actions/runs/52727963946/job/163189966404) |

The viewer needs Node.js 16.9.0 or newer. Nine versions were tried with the
published Linux CLI: 16.8.0 and older failed, 16.9.0 and newer passed.
[Run](https://github.com/givtaj/ebpf-tracker/actions/runs/52728690915/job/163192409237)

On the Mac the browser opener was stubbed, and the viewer's `/snapshot`
response reported **one failed open, one successful open and zero unknown
outcomes**, with no skipped lines. `axum-worker` received `-2` / `ENOENT`
opening `/data/fixture-missing-input.txt`. A request under another host name
got a 403, and a SIGINT to the CLI alone closed the viewer too. The program is
not notarized. The archive was given the quarantine mark that a browser sets,
and the install guide's `xattr` command lifted it from the program.

### Public asset integrity

All six files were downloaded from the release on 2026-12-30. Their sizes and
SHA-256 digests matched GitHub's published metadata, the five binary assets
matched the published `SHA256SUMS`, and `scripts/verify-release-artifacts.sh`
from the tag accepted the three CLI archives. The Intel macOS CLI and the arm64
package were not run from this download. Before publishing, the release
workflow had started that CLI and run the native gate on that package.

| Asset | Bytes | SHA-256 |
| --- | --- | --- |
| `SHA256SUMS` | 591 | `bf9d3f592e169935c7da37f7045e4354f38ac51b5f0836490d2aa339d7bcb6ec` |
| `ebpf-tracker-runtime_0.2.0-alpha.8_amd64.deb` | 349,868 | `7e5aeacaef3c8fe79edb579b79e04cceead1446f84ccec6a569495cca59263a2` |
| `ebpf-tracker-runtime_0.2.0-alpha.8_arm64.deb` | 321,704 | `c51d366f431884f473eb6998ec73332efb3c4530b3de5f50d8542b5206640939` |
| `ebpf-tracker-v0.2.0-alpha.8-aarch64-apple-darwin.tar.gz` | 2,655,922 | `8fc31b4c63d5915075b3c36c94ba9c9bf60dd487df7f0639969fa7103cf3acba` |
| `ebpf-tracker-v0.2.0-alpha.8-x86_64-apple-darwin.tar.gz` | 2,743,178 | `cda1863eae5395699ad7a35035497641d0f4debe7e60b4a5b13cde98ce36ebe5` |
| `ebpf-tracker-v0.2.0-alpha.8-x86_64-unknown-linux-gnu.tar.gz` | 2,889,997 | `27448b3a9d2a7e1915e78ceff5a590ab3cf4f1f910ddae51562fef0e5d7381e4` |

## Published alpha.7 — 2026-12-19

**Passed.** The publicly downloaded Intel macOS host CLI replayed the bundled
Axum example from an empty directory using a fresh viewer cache. The annotated
tag `v0.2.0-alpha.7` (`dda123217ac344e36216d1137ea9f8e289908bea`) points to
`9c127bbcc4d30aa4af001581d910f4c30a2a5381`, the squash merge of
[PR #20](https://github.com/givtaj/ebpf-tracker/pull/20). GitHub published the
prerelease at 17:46:11 UTC.
[Release and downloads](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.7)

The pre-tag CI and catalog example on `9c127bb`, the tag CI and all seven
release jobs passed on the first attempt; jobs that run only on other refs were
skipped. The release workflow ran from 17:36:51 to 17:46:16 UTC: strict
validation, both CLI builds, both native runtime-package gates, asset assembly
and publication. The runtime-package gates ran the eight capture cases and the
Axum/PostgreSQL acceptance on Bookworm's bpftrace 0.17, and the assembly job
ran `ebpf-tracker replay --example` from the unpacked Linux archive with a
fresh cache.
[Pre-tag CI](https://github.com/givtaj/ebpf-tracker/actions/runs/50517396018) · [Catalog example](https://github.com/givtaj/ebpf-tracker/actions/runs/50517396058) · [Tag CI](https://github.com/givtaj/ebpf-tracker/actions/runs/50518287907) · [Release workflow](https://github.com/givtaj/ebpf-tracker/actions/runs/50518287943)

The release text lists the four downloads with their exact architectures: the
Linux x86_64 and Intel macOS host CLIs and the native Linux amd64 and arm64
runtime packages.

### Fresh public binary check

The check ran from 20:30 to 20:32 UTC. The Intel macOS CLI from a fresh
download ran `ebpf-tracker replay --example` under Rosetta on Apple Silicon
macOS 27.2.1 with Node.js 22.20.0. It started in an empty directory outside any
checkout with a new `EBPF_TRACKER_CACHE_DIR`, and the viewer script and example
it wrote to that cache match the tag's files byte for byte. The browser opener
was stubbed and the result was read from the viewer's `/snapshot` response:
**one failed open, one successful open and zero unknown outcomes**, with no
skipped lines. The worker `axum-worker` opened `/data/file-open-control.txt`
successfully and received `-2` / `ENOENT` opening
`/data/fixture-missing-input.txt`. A SIGINT to the Node viewer then closed it.

### Public asset integrity

All five files were downloaded from the release. Their sizes and SHA-256
digests matched GitHub's published metadata, the four binary assets matched the
original `SHA256SUMS`, and `scripts/verify-release-artifacts.sh` from the tag
accepted both CLI archives. The Linux CLI and the two runtime packages were not
run from this download; the release workflow's assembly job checked these same
files before publishing.

| Asset | Bytes | SHA-256 |
| --- | --- | --- |
| `SHA256SUMS` | 469 | `7c83c99135db431d73728c961e92550223aefd38a1beaf23b257626f28e6d349` |
| `ebpf-tracker-runtime_0.2.0-alpha.7_amd64.deb` | 349,832 | `9afebdefb2c45cec97f240c556480f7698f69c9ce308538e9c1311ac38430f47` |
| `ebpf-tracker-runtime_0.2.0-alpha.7_arm64.deb` | 321,764 | `562acfa45ed965b2d0eb417a5da45639590b23952e22a17476f26744558e7509` |
| `ebpf-tracker-v0.2.0-alpha.7-x86_64-apple-darwin.tar.gz` | 2,758,994 | `37843ff05b4508bb618e127022871ab22e4043bfd77403ae7d66f65ecaecbe78` |
| `ebpf-tracker-v0.2.0-alpha.7-x86_64-unknown-linux-gnu.tar.gz` | 2,906,600 | `4fb9607471ede828e0fc3bf79bb69818b68777c8f551a5754e2bb0604ff251e9` |

## Alpha.6 release verification

The [tag workflow](https://github.com/givtaj/ebpf-tracker/actions/workflows/release.yml?query=branch%3Av0.2.0-alpha.6) runs the strict release gate, builds and tests the two native runtime packages, including the eight capture cases and the Axum/PostgreSQL acceptance on Bookworm's bpftrace 0.17, and runs `ebpf-tracker replay --example` from the assembled Linux archive with a fresh cache. Every change it ships passed the same native gates on `main` before the tag. The [release verification record on main](https://github.com/givtaj/ebpf-tracker/blob/main/docs/alpha-validation.md) tracks the subsequent public downloads.

## Published alpha.5 — 2026-12-01

**Passed.** Both publicly downloadable host CLIs replayed the bundled Axum
example from an external directory using a fresh viewer cache. The annotated
tag `v0.2.0-alpha.5` points to `cd35af3ec6789a4997bb7c1648e442c64411a987`.
GitHub published the prerelease at 19:30:56 UTC. [Release and downloads](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.5)

The pre-tag CI, tag CI and all seven release jobs passed. The release included
native Bookworm package acceptance on amd64 and arm64. The assembly job also ran
the embedded example from the unpacked CLI on a native Linux x86_64 runner.
[Pre-tag CI](https://github.com/givtaj/ebpf-tracker/actions/runs/46724629076) · [Tag CI](https://github.com/givtaj/ebpf-tracker/actions/runs/46725357266) · [Release workflow](https://github.com/givtaj/ebpf-tracker/actions/runs/46725357271) · [Installed Linux archive gate](https://github.com/givtaj/ebpf-tracker/actions/runs/46725357271/job/142927349862)

### Fresh public binary checks

| Download | Environment and observed result |
| --- | --- |
| Intel macOS CLI | Ran `ebpf-tracker replay --example` on Apple Silicon macOS 27.2.1 with Node.js 22.20.0. Both the viewer script and example JSONL came from the newly populated cache. Ctrl-C closed the listener. |
| Linux x86_64 CLI | Ran the downloaded binary in an unprivileged x86_64 Bookworm container under emulation on an ARM64 Docker host, with Node.js 22.23.5 and external networking disabled. Only the public archive and verification script were mounted. The CLI loaded its embedded sample from the fresh cache. |

Both binaries reported `0.2.0-alpha.5`. The loopback viewer listed the bundled
example and reported **one failed open, one successful open and zero unknown
outcomes**. The worker `axum-worker` opened `/data/file-open-control.txt`
successfully and received `-2` / `ENOENT` opening
`/data/fixture-missing-input.txt`. Neither replay invoked Docker. Browser
openers were stubbed for these checks and results were read from the viewer's
HTTP response. Both processes ran without a project checkout or a user-supplied trace.

### Public asset integrity

All five files were downloaded anonymously from the release. Their sizes and
SHA-256 digests matched GitHub's published metadata. The four binary assets also
matched the original `SHA256SUMS`. Both archives passed payload inspection and
both Debian packages passed the package metadata, payload and ELF checks.

| Asset | SHA-256 |
| --- | --- |
| `SHA256SUMS` | `a7c4af6749b9c245d2ef2d6c4cbbe39b6362e79773783a0cc602d69c0af0ecaf` |
| `ebpf-tracker-runtime_0.2.0-alpha.5_amd64.deb` | `e549528eaf2e2976a7e152043ccc8fb6a7b247011509c69eefea1dbcb2f7ca95` |
| `ebpf-tracker-runtime_0.2.0-alpha.5_arm64.deb` | `69fa7f0c7c0c988a42dc514adc06be4563d248ef92b83492fad79509a194fe89` |
| `ebpf-tracker-v0.2.0-alpha.5-x86_64-apple-darwin.tar.gz` | `01eb1e2801bf9206270eb56029731b2743455d26b4a87cbd2153684609b6c5ba` |
| `ebpf-tracker-v0.2.0-alpha.5-x86_64-unknown-linux-gnu.tar.gz` | `91b46a012329b2e2241403267bf5726aacc18a4cdcb2f3b4513c676afe248567` |

## Published alpha.4 — 2026-11-28

**PASS:** [v0.2.0-alpha.4](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.4)
is published with native Bookworm amd64/ARM64 runtime packages, Linux x86_64
and Intel macOS host CLI archives, and the original `SHA256SUMS`.

- Source: `8aba95b4856141cb37bef812a3756a7d2e9f7e8e`, merged through
  [PR #5](https://github.com/givtaj/ebpf-tracker/pull/5). Its tree matches the
  reviewed release candidate `72a4b277f010995743af9e157a2c1faef19201ca`.
- Annotated tag object: `323b8f96925d3cbc73100679cbcffb811fcd02e4`.
- [Final PR CI](https://github.com/givtaj/ebpf-tracker/actions/runs/46144362985),
  [merged-main CI](https://github.com/givtaj/ebpf-tracker/actions/runs/46144861278),
  and [tag CI](https://github.com/givtaj/ebpf-tracker/actions/runs/46145207251):
  all applicable jobs PASS on the first attempt.
- [Exact-tag release workflow](https://github.com/givtaj/ebpf-tracker/actions/runs/46145207259):
  all seven jobs PASS on the first attempt. Both native runtime gates used
  Ubuntu 22.04.5 and Linux `6.8.0-1073-azure`, with matching host and Docker
  architectures. Each verified four HTTP 500 responses, four completed
  missing-file opens with return value `-2` / errno `2`, five successful
  control opens, isolation, lifecycle, and actual-capture offline replay.
- The assembled Linux archive passed installation outside the build checkout,
  embedded demo/runtime/viewer checks, real Rust and Node captures, and offline
  replay before publication.
- Published at `2026-11-28T12:38:57Z`; release ID `461549764`.

### Fresh public downloads and acceptance

All five assets were downloaded afresh through anonymous HTTPS. Their digests
matched GitHub's asset metadata, and the four binary digests matched the
unmodified downloaded manifest. Both archives passed the tagged payload
verifier; both Debian packages passed metadata, dependencies, exact payload,
absence of install hooks, and ELF-architecture checks before execution.

The tagged [Docker/CI guide](in-container.md) download/checksum recipe passed
for both architectures, including the copy into `vendor/ebpf-tracker-runtime.deb`.
Both used `sha256sum`; the `shasum` fallback and rejected malformed/missing/
corrupt inputs passed focused recipe checks before publication.

The first fresh local fixture build was **BLOCKED before agent installation**:
the Debian mirror's HTTP endpoint timed out from both the host and Docker.
HTTPS returned 200 from both. A retry used an exported copy of the tagged
synthetic fixture with two local Dockerfile adjustments: copy the Rust builder's
CA bundle into the Bookworm runtime layer, and change Debian mirror URLs from
HTTP to HTTPS. TLS and Debian signature verification remained enabled. The
public runtime package, published source, and repository Dockerfile were
unchanged. The default fixture passed unchanged on both native tagged CI hosts;
the fresh local result below includes this explicit mirror-transport adjustment.

| Gate | Observed result |
| --- | --- |
| Fresh public ARM64 package | Installed into a clean Bookworm runtime layer without Cargo/rustc on native Docker ARM64, Linux `7.0.14-linuxkit`; existing build/dependency caches available |
| HTTP and file outcomes | Four concurrent missing-file requests returned 500; four captured `/data/fixture-missing-input.txt` opens returned `-2` / errno `2`; five `/data/file-open-control.txt` opens succeeded with errno zero |
| Capture | 47 JSONL records, 46 syscall records, 28 completed opens: 4 failed and 24 succeeded; unrelated container noise excluded |
| Application identity | UID/GID 10001, all capabilities zero, NoNewPrivs enabled |
| Shutdown and failures | Graceful exit 0; workload failure 23; missing command 127; invalid privileges/user/existing output 125; forced shutdown 137; SIGINT 0; collector failure 125; owned processes reaped |
| Fresh public CLI | Intel macOS binary reports `0.2.0-alpha.4`; actual-capture and legacy replay PASS with its embedded viewer outside the checkout and Docker invocation blocked; all four viewer tests PASS |
| Cleanup and preservation | Both attempts' fixture containers, networks and volumes absent; lifecycle containers absent; primary tracker HEAD, index, working diff and unrelated task-log edit unchanged |

Roots source, services and databases were not accessed or changed. Only the
isolated synthetic Axum/PostgreSQL fixture was exercised. Failed and successful
receipts, the local mirror adjustment, raw synthetic captures and download
evidence remain local under `output/alpha4-release-20261128/`.

### Public alpha.4 asset digests

| Asset | SHA-256 |
| --- | --- |
| `ebpf-tracker-runtime_0.2.0-alpha.4_amd64.deb` | `a946a98d49146c16ce3b5bd7ed6261e8129b0d19d87c41a9fe757be8c03ebdff` |
| `ebpf-tracker-runtime_0.2.0-alpha.4_arm64.deb` | `cda11292aeec6d255644d87f2d5fe71caa52b792b6a87ceebf51fd0d5a43f47d` |
| `ebpf-tracker-v0.2.0-alpha.4-x86_64-apple-darwin.tar.gz` | `d83b6d86513c1f6547a63042fa45b967f32947dcc234407775fdfe6c01814312` |
| `ebpf-tracker-v0.2.0-alpha.4-x86_64-unknown-linux-gnu.tar.gz` | `2974bc5e224eb732fe476a1a3f56fa95a4fb13cf910af9ec6f2ce50eabc2113e` |
| `SHA256SUMS` | `284e222db2817ca269dc47e394c5a4f983a137e14bbf31af2d5276d836b4149d` |

These checks establish distribution consistency with the exact-tag workflow;
no detached publisher-signature verification is claimed. Fresh local live
acceptance covers ARM64, while amd64 live acceptance comes from native tagged
CI. No ARM64 host CLI archive, production acceptance, independent developer
acceptance or HTTP request-to-syscall attribution is claimed. This post-publication
receipt closes the release gates left pending in the preparation record below.

## Later published-package Roots pilot — 2026-11-28

The [published alpha.4 Roots health pilot](roots-pilot-2026-11-28.md) passed on
the existing development checkout and database, without a checkout copy. Health
returned 200; the scoped capture included 14 successful completed opens, and
shutdown plus fresh public-CLI offline replay passed. All 2,285 recorded file
hashes and Git edits matched; logical database schema/data/ownership/ACL hashes
matched, and the original stopped Roots service state was restored. The receipt
records the external HTTPS mirror adjustment, untouched concurrent Docker
activity, and health-only coverage. Raw traces and database evidence stay local.

## Alpha.4 release preparation — 2026-11-28

The implementation at `d4f3af65b4fe55cd0ff3c707c86f78485dff2002`
passed all five jobs in [PR #5 CI](https://github.com/givtaj/ebpf-tracker/actions/runs/46054321614)
on the first attempt: workspace checks, smoke, strict Linux release validation,
and native Bookworm amd64/ARM64 package acceptance. Both native jobs built and
installed the actual package, exercised the synthetic Axum missing-file scenario,
verified isolation/lifecycle, and replayed the saved capture without Docker.
The [branch push run](https://github.com/givtaj/ebpf-tracker/actions/runs/46054264661)
also passed its applicable checks; its native and strict jobs were intentionally
delegated to the PR run.

Release-facing documentation is prepared for `v0.2.0-alpha.4`. Merged-main CI,
exact-tag validation/publication, and fresh public artifact verification remain
pending until recorded separately. Earlier local-only amd64/CI gaps below are
closed by the PR run for the stated implementation head. Roots and its database
remain outside this release validation.

## Alpha.4 development candidate — 2026-11-25

**PASS for local native ARM64 implementation acceptance; not published.** The
synthetic Axum missing-file scenario records completed file-open results and
shows readable failure evidence in replay. Roots source, services and its
database were not accessed or changed by this work.

| Check | Result |
| --- | --- |
| Workspace | 138 tests PASS; workspace build and formatting PASS |
| Bookworm ARM64 package | Built and installed in a clean runtime image without Cargo/rustc; 14 Linux agent tests PASS |
| Host | Native Docker ARM64, Linux `7.0.14-linuxkit`, Bookworm bpftrace 0.17 |
| Missing-file reproduction | Four concurrent HTTP requests returned the expected 500/ENOENT response; four independent captured opens of `/data/fixture-missing-input.txt` had `return_value: -2`, `errno: 2` |
| Successful control | Five opens of `/data/file-open-control.txt` succeeded with nonnegative return values and zero errno |
| Capture | 50 JSONL records: 49 syscall records, including 29 completed opens (4 failed, 25 succeeded); unrelated container activity excluded |
| Lifecycle | Graceful exit 0; failure 23, missing command 127, denied prerequisites 125, forced shutdown 137, SIGINT 0 and collector failure 125 all verified; owned processes reaped |
| Replay | Source-built alpha.4 CLI replayed the actual saved capture from an external directory with Docker blocked; legacy captures retained unknown outcomes |
| Viewer | Four tests cover outcomes, escaping, bounded retention, reset, journey labels and failure rendering; actual browser display shows full path, ENOENT, process/PID and return value |
| Cleanup | Both fixture runs removed their own containers and Compose networks; no containers remained running, matching the initial state |

Runtime package SHA-256:
`3fff3d080b05a676d4e920eaa3a84a353cbade0ee78602d2c99b08c244589c85`.
The first live run captured the correct outcomes but failed a validator's
assumed Tokio worker name. The example now explicitly names its workers
`axum-worker`; a fresh installed-package run passed. Both receipts are retained
locally under `output/alpha4-validation/`.

The evidence establishes concurrent requests, not distinct overlapping Linux
thread IDs or per-request attribution. The missing-file route only reads
synthetic files; the separate existing exercise uses its disposable PostgreSQL
fixture. No Roots data is used. Native amd64 alpha.4 execution, remote CI,
exact-tag/public-download validation and independent developer acceptance are
**NOT RUN**. Existing native amd64/arm64 CI and release jobs run the strengthened
package and replay gates before publication.

## Published alpha.3 — 2026-11-25

**PASS:** [v0.2.0-alpha.3](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.3)
is a published prerelease with native Bookworm amd64 and ARM64 runtime packages,
Linux x86_64 and Intel macOS host CLI archives, and the original `SHA256SUMS`.
The earlier alpha.2 release remains unchanged.

- Source: `b85756709ef42ea66f7af70cbf2a3c2774182aff`, merged through
  [PR #4](https://github.com/givtaj/ebpf-tracker/pull/4). Its tree matches the
  reviewed candidate `9b1bdd55f64cb1577663e7a1606f2d73b5b3e61f`.
- Annotated tag object: `ca41ac56bde38656053f94c84eed2be8c6126ffe`.
- [PR CI](https://github.com/givtaj/ebpf-tracker/actions/runs/45604813419),
  [non-publishing rehearsal](https://github.com/givtaj/ebpf-tracker/actions/runs/45604832084),
  and [merged main CI](https://github.com/givtaj/ebpf-tracker/actions/runs/45606042337): PASS.
- [Exact-tag release workflow](https://github.com/givtaj/ebpf-tracker/actions/runs/45606627217):
  all seven jobs passed on the first attempt, including publication. Both native
  runtime gates used Linux `6.8.0-1070-azure`, with matching host and Docker
  architectures on `ubuntu-22.04` and `ubuntu-22.04-arm`.
- Published at `2026-11-25T11:49:45Z`; release ID `458041355`.

### Public acquisition and installation

All five assets were downloaded afresh through anonymous HTTPS requests.
Every digest matched GitHub's asset metadata; all four binary digests matched
the unmodified downloaded manifest. Both runtime packages passed the tagged
metadata, dependency, payload, install-hook and ELF-architecture verifier.
Both CLI archives passed the tagged archive-content verifier.

The exact download recipe in the tagged [Docker/CI guide](in-container.md)
passed for both `runtime_arch=amd64` and `runtime_arch=arm64`, including the
copy into `vendor/ebpf-tracker-runtime.deb`. These runs selected `sha256sum`;
the macOS `shasum` fallback passed separate focused recipe checks before
publication. No instruction changes or checksum regeneration were needed.

| Gate | Observed result |
| --- | --- |
| Native amd64 package | Tagged CI: clean Bookworm installation, live Axum/PostgreSQL capture, isolation, application identity, lifecycle and actual-capture replay PASS |
| Native ARM64 package | Same tagged CI gates PASS; fresh public package also installed and exercised locally on Docker Desktop ARM64, Linux `7.0.14-linuxkit` |
| Fresh ARM64 HTTP exercise | Health `{"ok":true}`; expected PostgreSQL answer 42, synthetic marker, file write and descendant completion |
| Fresh ARM64 application identity | UID/GID 10001, all capabilities zero, NoNewPrivs enabled |
| Fresh ARM64 capture | 38 JSONL records, 37 syscall attempts across execve, open_at, write and connect; unrelated container noise excluded |
| Shutdown and failures | Graceful exit 0; workload failure 23; missing command 127; invalid privileges/user/existing output 125; forced shutdown 137; SIGINT 0; collector failure 125; lifecycle processes reaped |
| Fresh downloaded CLI | Intel macOS archive reports `0.2.0-alpha.3`; actual ARM64 capture replay PASS on Apple Silicon macOS 26.0.1 with Node 22.20.0, embedded viewer outside checkout and Docker invocation blocked |
| Cleanup | Fixture containers, labelled network and volumes absent after scoped cleanup |

The local fixture used the unmodified scripts exported from the alpha.3 tag.
The agent and its dependencies were installed into a clean Bookworm runtime
layer; existing build/dependency caches were available. No Roots workload was
used in publication verification. Local receipts are retained under
`output/alpha3-public-verification/` and are not release assets.

### Public asset digests

| Asset | SHA-256 |
| --- | --- |
| `ebpf-tracker-runtime_0.2.0-alpha.3_amd64.deb` | `d029e5017bdc73ceebc5c33e29404a14207aba02e719bfc968aa2030ec02c0c1` |
| `ebpf-tracker-runtime_0.2.0-alpha.3_arm64.deb` | `c902b2027e16383929caed3af31bd78241bf93dd95a964df9d84d399f286603b` |
| `ebpf-tracker-v0.2.0-alpha.3-x86_64-apple-darwin.tar.gz` | `5f8a5223ddb2afa0daf33ea6d8e39eb43c010dc500950fac1b1a77d6577afb01` |
| `ebpf-tracker-v0.2.0-alpha.3-x86_64-unknown-linux-gnu.tar.gz` | `e37b2857b69b8511bb776d3e264f87f03cfca8885b04bc4cd3ddb09a47419526` |
| `SHA256SUMS` | `ca341a8cf367b096f48737a1d752de746353868b627b4bbcc7536b41808ddf60` |

These checks bind the downloaded bytes to the exact-tag workflow's release
assets and its original manifest. They establish distribution consistency;
no detached publisher-signature verification is claimed. The fresh local live
run covers ARM64; amd64 live acceptance is from native tagged CI. There is no
ARM64 host CLI archive, production acceptance or HTTP request attribution.
The earlier Roots pilot remains separately scoped, source-built alpha.2 evidence.

## Later published-package Roots pilot — 2026-11-25

The separately requested [existing Roots development pilot](roots-pilot-2026-11-25.md)
passed with the freshly downloaded ARM64 alpha.3 runtime and public replay CLI.
Read-only health returned HTTP 200; scoped capture, clean shutdown and offline
replay passed. Recorded files and Git edits were unchanged, logical database
schema/data/ownership/ACL hashes matched, and the initial stopped service state
was restored. The linked receipt records the scope and explains the default
bridge recreation caused by Docker Desktop waking from Resource Saver mode.
No checkout copy or Roots source/configuration edits were made.

## Historical alpha.1/alpha.2 validation — 2026-10-28

Both local arm64 and native amd64 runtime packages passed real installation
and capture tests. These results use the synthetic fixture and do not establish
acceptance against Roots. The first section records the earlier arm64 build.

### Package and environment

- Version: `0.2.0-alpha.1` (`0.2.0~alpha.1` in Debian package metadata).
- Package: `ebpf-tracker-runtime_0.2.0~alpha.1_arm64.deb`.
- SHA-256: `f4c9b193fa22900b230461bff85c7efcf22c7423ce54456ea2b479447255c05c`.
- Builder: `rust:1.96-bookworm`; runtime: `debian:bookworm-slim` and bpftrace 0.17.0.
- Docker Desktop Linux arm64 VM, kernel `7.0.14-linuxkit`.
- Installation checked in a clean runtime image without Cargo or rustc.
- Package payload contains the precompiled agent and license, with no install hooks.

### Results

| Check | Observed result |
| --- | --- |
| Workspace tests on macOS | 133 passed |
| Linux agent tests in package builder, including privilege test | 11 passed, none ignored |
| HTTP exercise | Axum route returned the expected PostgreSQL query result and file/descendant markers |
| Application identity | All UIDs/GIDs 10001, supplementary groups cleared, all capability sets zero, NoNewPrivs=1 |
| Real capture | 36 JSONL records, including 35 syscall records across all four kinds |
| Isolation | Concurrent unrelated-container process/file markers absent |
| Logs | Application stdout/stderr retained separately from JSONL |
| Graceful SIGTERM | Shutdown marker retained, exit 0 |
| Application failure | Exit 23 preserved |
| Missing executable | Exit 127 |
| Missing privileges / nonroot collector / existing capture | Exit 125; workload did not start; existing output preserved |
| App ignores TERM | Forced shutdown after its configured one-second grace, exit 137, process reaped |
| SIGINT | Application handler ran, exit 0, process reaped |
| Collector killed | Capture failed with 125, application received TERM and was reaped |
| Offline replay | Actual API capture and original filtered demo replay passed with Docker invocation blocked |

The full fixture was run using `scripts/in-container-smoke.sh`. Local evidence
is retained under `target/in-container-evidence-arm64/`, including HTTP
responses, process status, JSONL, logs, package identity, and lifecycle results.
The package and checksum manifest are under `dist/runtime/`.

Release/version/archive regressions, four command-resolution cases, and eleven
existing bpftrace exit-status cases also passed. The package check caught and
fixed a Bash 3 versus Bash 5 tilde-expansion difference in Debian prerelease
version conversion. Package and fixture builders are pinned to Rust 1.96.

### Native amd64 investigation

Initial native amd64 runs built and installed the package, but the real capture
gate rejected missing application events. Bounded diagnostics showed that
process-tree membership remained correct while syscall callbacks disappeared.
This matches the confirmed Ubuntu 24.04 Azure kernel regression in
[actions/runner-images#15003](https://github.com/actions/runner-images/issues/15003).
The release gates now use the recommended Ubuntu 22.04 runner, and both the
native agent and managed command runtime reject the known-bad
`7.0.0-1017-azure` kernel before starting a workload. Temporary diagnostics were
removed; primary-process startup and fast-exit capture assertions remain.

### Native amd64 acceptance

[CI run 40717437051](https://github.com/givtaj/ebpf-tracker/actions/runs/40717437051)
passed all four jobs on commit `c8db19926e43853447d2949390d8bbeb774e3796`.
The live jobs used Ubuntu 22.04, kernel `6.8.0-1064-azure`, and native amd64
Bookworm containers. The real installed package passed all 13 Linux agent
tests, the Axum/PostgreSQL fixture, and offline replay of its actual capture.

The capture contained 37 JSONL records, including 36 syscall records and all
four kinds. Primary-process exec and startup file/write activity were present,
as were the API route and descendant markers. UID/GID 10001, zero capability
sets, NoNewPrivs, concurrent-noise exclusion, separate logs, graceful exit 0,
exit 23, missing-command/permission/output checks, SIGINT, forced shutdown 137,
and collector-failure 125 all passed. Every lifecycle app was reaped.

The CI candidate package was
`ebpf-tracker-runtime_0.2.0~alpha.1_amd64.deb`, with SHA-256
`9246fee645c223a0aea55d4a7682c94dc90ea9d22aa39930f9b58bcb15a9c1ca`.
The downloaded bytes were checked against that manifest. CI retains the
`runtime-candidate-amd64` and `in-container-alpha-evidence` artifacts.

### Tagged artifact gate

The `v0.2.0-alpha.1` [release run 40719860865](https://github.com/givtaj/ebpf-tracker/actions/runs/40719860865)
passed strict validation, both platform builds, installed runtime acceptance,
and all installed Linux archive checks. That final check traced the Rust and
Node fixtures and replayed embedded viewer assets outside the checkout.
Cleanup then failed on a root-owned synthetic fixture file, so publication was
withheld. The public tag is preserved. Version `0.2.0-alpha.2` carries the
scoped cleanup repair and must pass the entire workflow before publication.
A disposable Bookworm container verified the actual cleanup function with
root-owned output files and an unprivileged caller: success 0, original failure
23, cleanup failure 1, original-plus-cleanup failure 23, SIGINT 130, and SIGTERM
143. Cleanup needs no privilege escalation, and the success message is emitted
only after cleanup completes.

The alpha.2 [non-publishing release run 40723398161](https://github.com/givtaj/ebpf-tracker/actions/runs/40723398161)
then passed every validation, build, runtime, installed-archive, cleanup, and
asset-assembly job. A parallel main run exposed an unrelated fixture race: a
noise marker snapshot was empty between truncation and rewrite. Both noise
writers now publish by atomic rename; 4,000 concurrent read assertions passed
without changing the capture or exclusion requirements. Final main and tag gates passed as recorded below.

### Published release

[v0.2.0-alpha.2](https://github.com/givtaj/ebpf-tracker/releases/tag/v0.2.0-alpha.2)
is published as a GitHub prerelease from annotated tag commit
`b7606456d532cc4f71ba8815a35491a2217d9fee`. Main CI
[40725691152](https://github.com/givtaj/ebpf-tracker/actions/runs/40725691152)
and every job in the tagged
[release run 40726471342](https://github.com/givtaj/ebpf-tracker/actions/runs/40726471342)
passed, including installed-archive cleanup and publication.

All three public binary assets were downloaded afresh and checked against the
published `SHA256SUMS`. Both CLI archives also passed structural verification.
The guide's direct `curl` download URLs and `sha256sum --check --ignore-missing`
command passed. The runtime package digest is
`d107b5a22e698b588db56f8a068a56f834dc6667a074d2ba4255cdafd5afc872`.

GitHub rewrites `~` in uploaded filenames. The runtime public filename is now
`ebpf-tracker-runtime_0.2.0-alpha.2_amd64.deb`; its internal Debian version stays
`0.2.0~alpha.2`. The public asset name and matching checksum entry were repaired
without changing any binary bytes. Future release assembly applies this name
before hashing and upload. The original alpha.1 tag remains unchanged.

### Release status and limits

Publication is separately gated by tagged release validation, clean platform
archive builds, installed-archive acceptance, runtime-package acceptance, and
checksum assembly. The release rebuilds its packages; use the final
[release assets and SHA256SUMS](https://github.com/givtaj/ebpf-tracker/releases)
for installation. A package version or this pre-release evidence alone does
not establish that publication completed.

The fixture uses synthetic data and a separate PostgreSQL 17 container. No
Roots files, service configuration, databases, or running services were used
or changed. This result does not establish real Roots compatibility, HTTP
request attribution, production suitability, private-PID-namespace support,
or a least-privilege Docker configuration.

## Later local Roots pilot — 2026-11-25

The separately authorized [existing-checkout Roots pilot](roots-pilot-2026-11-25.md)
passed with a native ARM64 runtime built from the exact alpha.2 tag. It verified
read-only health HTTP 200, all four scoped syscall kinds, graceful shutdown,
process reaping, offline replay, matching logical database hashes and restoration
of the initial development-service state. This closes the local health-workflow
integration gate for that source-built route. The published alpha.2 runtime is
amd64-only; this historical pilot does not replace the native ARM64 package
gate introduced for alpha.3.

## Alpha.3 release gates

The alpha.3 release pipeline requires separate native amd64 (`ubuntu-22.04`)
and ARM64 (`ubuntu-22.04-arm`) builds. Each installs its actual Bookworm package,
runs the full synthetic Axum/PostgreSQL acceptance and replays that capture
offline. Architecture-specific manifests remain separate until both packages
have passed; assembly verifies their original checksums and emits public
filenames with one combined manifest covering both runtime packages and the
two existing host CLI archives. No emulated live run substitutes for either
native gate. The complete tagged workflow passed; the public acquisition and
installation results are recorded above.
