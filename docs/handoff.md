# Handoff

Items noticed during a cycle and what became of them. Anything still open is
under **Open questions** at the bottom and is a maintainer decision, not a
blocker.

## Resolved in this cycle

### P1 explicit unverified job: mixed-job swarm check, swarm side (2027-01-02)

The trust gate is exercised end to end against a live BitTorrent source. No production code changed.
The new file is `internal/engine/bt/mixed_swarm_oracle_test.go`.

- `TestMixedSwarmBTSourceReachesTrustGate` builds one swarm with both `bt` and `gnutella` declared up
  front. Before any BT block is verified, Gnutella leases nothing and its completion stores nothing.
  Transmission on loopback then seeds a 64 KiB torrent, and the leecher downloads it for real. Each
  piece is fed through the BT adapter. The swarm completes, every block reads `VerifiedBy == "bt"`,
  and Gnutella stays refused afterwards.
- Piece length equals block length, so the adapter's one-to-one mapping holds. Adapter.Complete hands
  the same bytes to every block of a piece, so this is a precondition and the test asserts it.
- Oracle: the host Transmission daemon runs (`TestTransmissionOracle` passes on this host, not
  skipped). qBittorrent is not installed, so that leg is not claimed.
- Mutation: the BT feed loop was disabled. The test went red with `swarm not complete after bt source:
  unverified=[0 1 2 3]`. The file was restored and is green again.
- Gate on this tree: `go build`, `go vet`, `go test -count=1 ./...` and `go test -race -count=1 ./...`
  all pass. Canary `go test -run xxxNONExxx ./...` is clean. `CGO_ENABLED=0 go list -deps ./cmd/sharzad`
  shows no cgo, and `CGO_ENABLED=0 go build ./...` passes. All 196 `.go` files carry the SPDX header.
  `go list -m` prints `github.com/jonathanvanherpe/sharza`.
- ROADMAP bullet not ticked. That is the maintainer's call.

What this does not show, and why:

- **No production job-to-swarm feed exists.** `internal/supervisor/workers.go` only manages processes.
  `internal/jobfeed` feeds Gnutella only, and `eligible` needs a `gnutella://` URI. The `bt` role idles
  in `cmd/sharzad` (`runWorkerRole` default branch). `swarm.New` and `AddNetwork` are called only by
  the engine adapters and tests. So a mixed job never reaches a swarm in production, and I did not
  build a feed. Building one means wiring a BT engine into the job path, which is an architecture
  decision.
- **A mixed job cannot report `verified` under the current rule.** `verificationOf` and `jobsAdd`
  require every URI to be hashed, and a `gnutella://` URI is never hashed. So `magnet:` plus
  `gnutella://` stays `unverified` at the job level, even though the swarm verifies its blocks by
  `bt`. The brief's "flips to verified" and its "do not change verificationOf" cannot both hold. The
  job-level verdict is left as it is. Maintainer decision needed: does a mixed job with a hashed source
  count as verified once its blocks are verified by that source, or must every source be hashed?
- **Gnutella-only job, no BT source.** The job-level `unverified` verdict is covered by
  `TestVerifiedOnlyForHashedSources` and `TestVerificationOfIgnoresStoredFlagWithoutHash`, which pass in
  the full run. At the swarm level a Gnutella-only swarm still trusts its own blocks, which is the
  existing open item below, so that case is not asserted here.

Open questions:

- Does a mixed job (hashed BT source plus `gnutella://`) count as `verified` once the swarm verifies its
  blocks by BT? Today it is `unverified`, by the rule in `verify.go`. This needs a maintainer decision.
- Who owns the job-to-swarm feed? The supervisor has no swarm, and the BT role has no engine in the job
  path. Until that exists, the mixed-job check stays a swarm-level test.
- Ordering: a Gnutella block completed before the BT source is declared is not refused. The test
  declares both networks up front, so it does not reach this case. The open item above still applies.

### P1 job feed: the 30 s stall under gtk-gnutella was the first search running before the handshake (2026-12-31)

`TestGTK_GnutellaJob` took about 74 s for a 64 KiB file. The cause was the race between
`Engine.AddPeer` and the feed's first search. It was not the feed's poll loop, and the
download itself is fast.

Trace, measured before any change. Timestamps are from temporary stderr lines in
`internal/jobfeed/feed.go` and `internal/engine/gnutella/engine.go`, reverted afterwards:

- `22:22:56.746` transfer starts. `AddPeer` returns at once, because it only starts the dial
  goroutine.
- `22:22:56.746` the first `Search` runs with `peers=0`. The search returns no hits and
  `findHit` waits `Interval`.
- `22:22:56.746` the dial connects, one instant after the search. The handshake had not run.
- `22:23:26.754` the second search runs, 30.008 s later, with `peers=1`. That is the
  `DefaultInterval`.
- `22:23:31.758` the search returns its hit after the 5 s `SearchTimeout` window.
- `22:23:31.759`-`31.963` the fetch runs, 0.2 s. The job is `completed`.

So the job itself took about 35 s, of which 30 s was the interval wait the race caused. The
rest of the 74 s is test setup: gtk start, the 5 s library-scan sleep and the daemon build. I did
not break the setup down further. The 30 s was the only feed-side delay.

Why the feed did not catch it: `TestGnutellaJobLeavesQueuedAndReachesEngine` runs with a 100 ms
`Interval`, so the race costs 0.1 s there and is invisible.

The change (`internal/engine/gnutella`): `AddPeer` now returns once the first dial attempt has
finished. The attempt ends when the handshake agrees (`serveConn` signals after `p.connect`), or
when the connect or the handshake fails. The wait is bounded by `addPeerWait` (15 s) and by the
caller's context. The dial loop keeps its retry and backoff unchanged. `startDial`, which configured
peers and webcaches use, is unchanged and does not wait. The feed (`internal/jobfeed`) is unchanged.
`download.go`, the `jobsReport` rules and the unverified logic are unchanged.

Test: `TestGnutellaJobFedAtProductionInterval` (`internal/supervisor/jobfeed_test.go`). It uses the
production `jobfeed.DefaultInterval` and requires the job to complete within half of it. Against the
old code it failed 3 of 3 runs: `stayed "queued"` at the 15 s budget. With the fix it passes at about
0.5 s, under `-race`, 3 runs.

Mutation: HEAD's `engine.go` and `peer.go` were put back. The new test went red (`stayed "queued"`,
15.0 s). My files were restored, and the SHA-256 of both matches the copies taken before the revert.

Oracle: `TestGTK_GnutellaJob` PASSES, not SKIP, against
`~/Projects/sharza-references/gtk-gnutella/src/gtk-gnutella`. Test wall time is 43.4 s, down from
72.6 s and 73.8 s before the change. The job reaches `completed` with `complete == size` (65536),
and the worker log shows the running report and the download from `127.0.0.1:<gtk>`. Regression
under the same env var: `TestGTK_GnutellaOracle`, `TestGTK_GnutellaBrowseOracle` and
`TestGTK_GnutellaPushOracle` all PASS.

Not traced after the fix: the remaining setup time, and the 5 s `SearchTimeout` in the job's own
time. The 5 s is an engine policy and was not changed.

### P1 job lifecycle against gtk-gnutella: gate not passed, pause is still a race (2026-12-30)

The lifecycle oracle is **still red**. `docs/ROADMAP.md` is not ticked and no pass is claimed.
The brief's stop condition applies: the oracle cannot pause mid-transfer deterministically.
There is no skip.

What changed, and why each change is kept:
- **Feed poll knob** (`cmd/sharzad/main.go`, `runJobFeed`): `SHARZA_JOBFEED_INTERVAL` (a Go
  duration) sets `jobfeed.Config.Interval`. Unset keeps the 30 s default. An invalid value is
  logged and ignored. The supervisor passes its environment to the g2 worker, so the test sets
  it with `t.Setenv`. `Config.Interval` is documented as the source of this knob.
- **Throttle** (`oracle_gtkgnutella_job_lifecycle_test.go`): 1024 B/s was replaced by 4096 B/s.
  The 1 KiB/s run confirmed the handoff: gtk replied with a 16 KiB chunk (`Content-Length
  16384`), `Downloader` refused it as `size mismatch`, and the job went `failed` before any
  pause. gtk's `uploads.c` caps a response at `TX_DURATION (20 s) × bw` for follow-up requests,
  but the first request is uncapped at `TX_FIRST_CHUNK` (512 KiB). The throttle needs `bw ≥
  3277 B/s` for a whole-file reply, so 4096 was chosen.
- **Pause reply decode** (test): the pause reply was decoded into `JobView`, but the wire shape
  is `JobReply{job}`. The empty `State` made the oracle fail on the wrong field, not on the
  engine. The assertion is unchanged.

What the runs showed, with the timings measured:
- With the whole-file reply, gtk stalls about 7 s before the first body byte. It then writes the
  whole body in one burst, inside about 200 ms. The file is 0 bytes, then the full size. It does
  not trickle at 4096 B/s. A 512 KiB file at 40 KiB/s showed the same stall and burst.
- So the pause lands at the burst, by chance. Run 3 paused at 64956 of 65536 bytes. The
  feed's `completed` report was then refused (`job is paused`), so the report guard held. The
  oracle still fails, because the assertion requires a partial file that stops mid-transfer.
- `download.go` was **not changed**. The brief allowed the `truncateTo(f, start)` fix only if
  the oracle showed the defect. Pause never hit a cancelled body read with bytes on disk, so the
  oracle did not show it. The defect is still present on the cancel path. It is not confirmed
  by a run.
- Mutation checks were **not run**. The lifecycle test is already red for a reason that does not
  depend on the mutations, so a "goes red" result would show nothing. The brief's mutation
  criterion needs a green baseline first.

Regression, on this tree with `GTK_GNUTELLA_BIN` set (all `--- PASS`, none SKIP):
`TestGTK_GnutellaOracle`, `TestGTK_GnutellaForwardOracle`, `TestGTK_GnutellaPushOracle`,
`TestGTK_GnutellaBrowseOracle`, `TestGTK_GnutellaJob` (73 s, default 30 s poll).

Gate: `go build ./...` ok; `go vet ./...` ok; `go test -race -count=1 ./...` exit 0 across all
packages; `go test -run xxxNONExxx ./...` canary ok; `CGO_ENABLED=0 go build ./...` ok;
`CGO_ENABLED=0 go list -deps ./cmd/sharzad` shows no cgo; SPDX on all 190 `.go` files. The
gofmt list is non-empty, but only in files this slice did not touch.

Next step, a maintainer decision (see Open questions below): gtk's burst delivery means a
pause needs either a gtk behaviour that trickles the body, or a servent that trickles it. The
scripted-servent option (handoff option 3) already covers pause in the feed unit tests.

### P1 explicit unverified job: browser check seeds both kinds of job (2026-12-30)

The UI clause now has its browser evidence with **both** badges on one live page, which the
earlier runs could not show (they had no verifiable job). No file under `internal/`, `cmd/`,
`assets/` or `docs/ROADMAP.md` changed. The new file is `harness/transfers-browser-check.mjs`.

- The script builds `sharzad` and `sharza-ctl` into a scratch dir and starts the daemon with
  `--no-workers` and a temp config and state dir. It seeds one Gnutella-only job
  (`gnutella://127.0.0.1:16399/seed-file-1`) and one BitTorrent magnet job through the control
  socket, then loads the served page in Chrome and reads `#transfers` from the DOM.
- `--no-workers` means no engine runs, so both jobs stay `queued`. The check proves the stored
  verification state reaches the browser, not any transfer. The magnet job still shows `verified`
  without a BitTorrent worker, because `jobsAdd` derives the stored flag from the URI.
- Browser: Playwright (from the opencode-mobile install) on a throwaway headless profile with
  `/usr/bin/google-chrome`. The dedicated Chrome on port 9223 was not running, so the script
  falls back to the throwaway profile and records which one it used. Read-only, localhost only.
- DOM result (12 of 12 checks passed):
  - Gnutella row: `badge unverified` with text `unverified`.
  - Magnet row: `badge verified` with text `verified`, and no unverified class.
  - One note under the table: "unverified this job has no verifiable source (Gnutella has no
    content hash), so its blocks are not trusted as verified."
  - No console or page errors.
- API and CLI agree. `sharza-ctl jobs` and `GET /api/jobs` both report the Gnutella job
  `unverified` and the magnet job `verified`.
- Evidence: `/tmp/opencode/sharza-transfers/transfers-panel.png` (viewed: the amber
  `unverified` badge and the green `verified` badge, with the note below),
  `transfers-full.png`, `browser-check.json`, `cli-jobs.txt`, `api-jobs.json`. The run's
  daemon log and temp config are in `/tmp/opencode/sharza-transfers/run-*`.
- Gate on this tree before the script was added: `go build ./...`, `go vet ./...` and
  `go test -count=1 ./...` all green (18 packages `ok`). The change adds no Go file, so no
  SPDX or cgo change follows from it. The script carries an SPDX header.
- The ROADMAP bullet is not ticked. That is the maintainer's call, and the mixed-job swarm
  check is still open (see the open questions at the end of this file).

### P1 explicit unverified job: Transfers panel screenshot, second run (2026-12-30)

Browser evidence for the UI clause of the P1 unverified-job bullet, run from `main` with no code
change. No file under `internal/` or `cmd/` changed; no schema or stored `verified` change.

- `sharzad` with `worker_roles: ["g2"]`, Gnutella enabled, peer `127.0.0.1:16399` (scripted
  `scripted-seed/0.1` servent, not gtk-gnutella). One job added with
  `sharza-ctl add gnutella://127.0.0.1:16399/seed-file-1`. The CLI printed the unverified note,
  and `/api/jobs` reported `"verification": "unverified"`. Daemon and peer are stopped.
- Browser: headless Chrome via Playwright, throwaway profile, against the live daemon. The
  Transfers row shows the `unverified` badge in the verified column. The one-line note under the
  table reads "unverified this job has no verifiable source (Gnutella has no content hash), so its
  blocks are not trusted as verified." No console errors.
- Evidence: `/tmp/opencode/unverified-run2/transfers-panel-2.png` (panel) and
  `transfers-full-2.png` (page), with `browser-check-2.json`.
- Not run: the **verified** badge side. No hashed BitTorrent or eD2K source was available and no
  BT or ed2k worker was running, so no verified job could be shown in the same run.
- Gate: `go build ./...`, `go vet ./...`, `go test -race -count=1 ./...` (18 packages `ok`, exit 0),
  `go test -run xxxNONExxx` canary, SPDX (189 `.go` files, none missing), `CGO_ENABLED=0 go list
  -deps ./cmd/sharzad` shows no cgo, `CGO_ENABLED=0 go build ./...`. The `TestGTK_*` oracle tests
  **SKIP** because gtk-gnutella is not installed. That is not a pass.
- The ROADMAP bullet is not ticked. That is the maintainer's call.

### P1 job feed: the stored-job path is proven against gtk-gnutella (2026-12-30)

Test-only slice. No file under `internal/` or `cmd/` changed. The new file is
`internal/supervisor/oracle_gtkgnutella_job_test.go`.

`TestGTK_GnutellaJob` runs the product path: a real supervisor over its UDS, a real
`--role=g2` worker running the Gnutella engine and the job feed, and a gtk-gnutella
1.3.2-31 ultrapeer on loopback sharing a 64 KiB file. The job is added over RPC with
`gnutella://127.0.0.1:<gtk>/sharzajob-oracle.bin`, and no peer is configured, so the
feed's `AddPeer` is what reaches gtk. It reports `--- PASS` (not SKIP) in about 74 s.

What the run showed:
- The supervisor listed the job as `queued`, `running`, `completed`.
- The worker log has `job <id>: downloading ... from 127.0.0.1:<gtk>`. The feed writes
  that line only after the `running` report returns nil, so it is the evidence for the
  running report. It also names the QUERYHIT source.
- `complete == size` (65536), the bytes on disk equal the seed, and the job is listed
  `unverified` with `Verified == false`.

Mutation checks, each restored with a SHA-256 comparison:
- `verificationOf` forced to `verified`: the test goes red on `listed job after
  completion ... Verification:verified, want one unverified job`.
- The feed's `completed` report sent as `running`: the test goes red after the 3-minute
  deadline (`stayed [queued running]`). Restored to `completed`.

Gate: `go build ./...`, `go vet ./...`, `go test -race -count=1 ./...` (18 packages `ok`),
`CGO_ENABLED=0 go list -deps ./cmd/sharzad` shows no cgo, and `CGO_ENABLED=0 go build ./...`
ok. The new file carries the SPDX header and is gofmt-clean. Without `GTK_GNUTELLA_BIN`
the test SKIPs with a message that says it is not a pass.

**Evidence level.** The job-to-engine path now has a gtk-gnutella run, one job, one file,
loopback only. It does not cover retry, pause mid-transfer, or a mixed job. **P1 bullet
"full job list, add, pause, resume, remove … against a real engine" is not ticked.**
`docs/ROADMAP.md` was not touched.

### P1 job feed: a stored Gnutella job reaches the engine and downloads (2026-12-30)

Before this cycle nothing connected a stored job to an engine. The supervisor stored jobs and
never handed one to a worker, and the g2 worker started the engine with peers and caches only.
That is why the live run above stayed `queued`. This cycle adds the hand-off.

How it works:
- **Pull, not push.** The supervisor never dials, so the g2 worker reads the job list itself
  (`sharza.jobs.list`) and reports progress back (`sharza.jobs.report`, new). The supervisor
  checks each report and is still the only writer of the store.
- **`internal/jobfeed`** (new). For each queued or running job with a `gnutella://` URI it dials
  the source (`Engine.AddPeer`, new), searches for the file's name, and takes the first hit with
  the exact name and, when the job has one, the job's size. It then runs the existing
  `Downloader.Fetch`. No new wire code.
- **State.** The worker moves a job to `running` when a hit is found, then to `completed` (with
  `complete = size`) or `failed` (with the error). A job with no hit stays `queued` and is
  searched again after `Interval`. A failed job is terminal, so retry means adding it again.
- **Pause and remove.** The feed polls the list. When a job is no longer queued or running it
  cancels that job's transfer. The partial file stays, so resume continues from it.
- **Report rules** (`jobsReport`). A report may only move a queued or running job, and
  `completed` needs `complete == size`. `jobMu` serialises every job read-modify-write, so a late
  `running` report cannot undo a pause.
- **Unverified rule unchanged.** The feed never sets `Verified`. A Gnutella-only job still
  reports `unverified` from `verificationOf`, after it completes too.
- **Cgo and the RPC socket** are unchanged. `CGO_ENABLED=0 go list -deps ./cmd/sharzad` shows no cgo.

Tests:
- `TestGnutellaJobLeavesQueuedAndReachesEngine` (supervisor, `jobfeed_test.go`): a real supervisor
  over RPC, a real engine, the feed on its own socket connection, and a scripted servent that
  answers the QUERY and points the QUERYHIT at an `httptest` file server. The job goes
  `queued` → `completed`, the bytes on disk equal the source, and the job is listed `unverified`.
  It PASSES in about 0.6 s under `-race`.
- `TestPausedGnutellaJobIsNotFed`: a paused job is never searched and stays paused. PASSES.
- `TestWorkerReportRules`: report rules, including the paused case. PASSES.
- `TestAddPeerRefusedBeforeRunAndAfterStop` (engine): the `AddPeer` guard. PASSES.
- `internal/jobfeed/feed_test.go`: source parsing and hit matching. PASSES.

Mutation checks, each restored with a SHA-256 comparison:
- `if true || !eligible(j)` in `poll`: `TestGnutellaJobLeavesQueuedAndReachesEngine` goes red
  (`stayed "queued"` after 30 s, and no query reached the peer).
- `if false && …` in the `jobsReport` state guard: `TestWorkerReportRules` goes red
  (`a report moved a paused job`, `paused job is now "running"`).

Gate on this tree: `go build ./...` ok; `go vet ./...` ok; `go test -race -count=1 ./...` 18
packages `ok`, exit 0; `CGO_ENABLED=0 go build ./...` ok; `CGO_ENABLED=0 go list -deps
./cmd/sharzad` shows no cgo; SPDX on all 187 `.go` files; `gofmt -l` on the touched files is empty.
Oracle: `TestGTK_GnutellaOracle` PASSES against `~/Projects/sharza-references/gtk-gnutella/src/gtk-gnutella`
(in-tree binary, no need for `/tmp/opencode`), in 13 s, with 1234 bytes downloaded.

**Evidence level, stated plainly.** The job→engine path is proven against a scripted servent, not
against gtk-gnutella. The gtk oracle proves the download path it reuses, but no oracle run goes
through a stored job. Running `TestGTK_GnutellaOracle` does not exercise this feed. The
ROADMAP bullet stays unticked, per the brief.

Also re-run in this cycle, same result as the 2026-12-29 entries: `TestGTK_GnutellaBrowseOracle`,
`TestGTK_GnutellaForwardOracle` and `TestGTK_GnutellaPushOracle` PASS. `TestGTK_Gnutella2Oracle`
FAILs with `403 Need a G2 Hub`, and `TestGTK_GnutellaRelayOracle` FAILs with the leaf-check block
(`403 High Outdegree and Dynamic Querying Required`). Both are recorded above and neither file was
touched.

### P1 explicit unverified job: live run of the Transfers panel (2026-12-30)

A live check of the unverified state, not a string match. No file under `internal/`
or `cmd/` changed. Logs and screenshots are in `/tmp/opencode/unverified-run/`, outside
the repo.

What ran:
- `sharzad` built from `main`, one worker (`worker_roles: ["g2"]`), so no BitTorrent or
  eD2K worker. `gnutella_enabled`, with one peer `127.0.0.1:16399`. Web UI on
  `127.0.0.1:16347`. Ports are loopback only.
- The peer was a scripted servent (`servent.py`), not gtk-gnutella. gtk-gnutella is not
  installed on this host (only the source and a `.deb` in `sharza-references`). The
  servent completed the CONNECT/0.6 handshake with the daemon (`connected to ...
  user-agent="scripted-seed/0.1"`). It serves no files and no searches.
- One job added by `sharza-ctl add gnutella://127.0.0.1:16399/seed-file-1`. The CLI printed
  the unverified note.

What it showed:
- `sharza-ctl jobs`: state `queued`, verified `unverified`, `0/0`.
- `GET /api/jobs`: `"verified": false, "verification": "unverified"`. It matches the CLI.
- Browser: the Transfers row shows the `unverified` badge, and the note reads "this job has no
  verifiable source (Gnutella has no content hash), so its blocks are not trusted as verified."
  Screenshot: `transfers-panel.png`. The DOM check is `browser-check.json`. No console
  errors.
- The job stayed `queued` after the handshake. The g2 engine takes only its peer and
  cache settings, not store jobs, so the job is not fed to the swarm. That matches the
  mixed-job open question below; this run does not close it.

Evidence level, stated plainly: this **is a browser run** (headless Chrome driven by Playwright,
in a throwaway profile), against the live daemon. It is **not** a run in the Firefox MCP. The
Firefox MCP could not attach: the running Firefox was started without the Marionette and
remote-debugging flags, and restarting it would have closed the user's browser session. Nothing
was restarted. The served-HTML string test is now backed by a rendered-DOM check. It is still one
Gnutella-only job against a scripted peer, not an oracle run.

Named tests re-run and PASS: `TestShellShowsUnverifiedBadgeAndExplanation`,
`TestJobsEndpointCarriesVerification` (web), and
`TestGnutellaOnlyContributionUnverifiedWhenVerifiableSourceExists` (swarm). The ROADMAP
bullet is not ticked, per the brief.

### P1 explicit unverified job: verified by test and mutation (2026-12-30)

The brief asked for verification, not new code. The three halves already on
`main` (supervisor `verificationOf` and CLI label, swarm trust gate, web
Transfers badge) were run and mutation-checked. No file under `internal/` or
`cmd/` changed.

Named tests, run with `-run 'Unverified|Verification|Verified' -count=1 -v`,
all PASS (none SKIP): `TestGnutellaOnlyContributionUnverifiedWhenVerifiableSourceExists`,
`TestMixedJobGnutellaBlocksNotAcceptedAsVerified` (swarm);
`TestShellShowsUnverifiedBadgeAndExplanation`, `TestJobsEndpointCarriesVerification`,
`TestEventsSnapshotCarriesVerification` (web);
`TestSharzaCtlLabelsUnverifiedJob`, `TestVerificationOfIgnoresStoredFlagWithoutHash`,
`TestJobsListReportsVerification`, `TestVerifiedOnlyForHashedSources` (supervisor).
`cmd/sharza-ctl` has no test files; its CLI label is tested in `internal/supervisor/ctl_test.go`.

Mutation checks, each reverted with a SHA-256 comparison:
- `refused()` in `internal/swarm/swarm.go` forced to `false`: the Gnutella-only swarm test goes red.
- `Swarm.Unverified()` returning an empty slice: the same test fails on `Unverified len = 0, want 3`.
- `verificationOf` forced to `verified`: the CLI, supervisor list and RPC tests, and the web jobs and websocket payload tests go red.
- The served Transfers note text changed: `TestShellShowsUnverifiedBadgeAndExplanation` goes red.

Gate: `go build ./...`, `go vet ./...`, `go test -race -count=1 ./...` (17 packages
`ok`, exit 0), `CGO_ENABLED=0 go build ./...`, and `CGO_ENABLED=0 go list -deps
./cmd/sharzad` shows no cgo. SPDX: all 184 `.go` files carry the header.

Caveats, so the ROADMAP line is not read as more than it is:
- The shell test is a string check on the served HTML. No browser run of the panel was done.
- The swarm gate is wired into the BT, ed2k and Gnutella engine adapters. Whether a live
  job's sources reach the swarm end to end is still open (see Open questions).

### Gnutella2 UDP: deflated payloads are inflated (2026-12-29)

`parseG2UDPFrame` no longer refuses the deflate flag (0x01). On part 1 with the
flag set, the payload must be at least 2 bytes and open with a valid zlib
header (RFC 1950), or the frame is refused before it is acknowledged. The body
is inflated once the message is complete. A single-fragment frame is inflated in
`add` at once. A multi-fragment message is inflated after the reassembler joins
it. So the receive loop gets packet bytes either way. `decodeG2UDPFrame` inflates
its single-fragment body and still refuses fragments. `khl.go` did not need a
change, because the KHL fetch already goes through `add`. Inflation uses
`compress/zlib` (stdlib, cgo-free), with the output capped at 64 KiB by
`io.LimitReader`. A stream that inflates past the cap, is truncated or is
corrupt drops the message. Reassembly bounds, the ACKME order and the
Gnutella 1 decoder are unchanged.

Decisions made here:
- The deflate flag is read on part 1 only, the fragment gtk checks the zlib
  header on. A message is inflated when its part 1 carried the flag, and the
  flag on parts 2..n is ignored.
- The header check accepts any RFC 1950-valid header (method 8, window at most
  32 KiB, no preset dictionary, check value a multiple of 31), not only
  `0x78`. The brief said `0x78 + check`. `TestG2ZlibHeader` pins this.

Tests, in `g2udp_test.go`:
- `TestG2UDPDeliversDeflatedSingleFragment`: a deflated `/PO` and `/KHLA` over
  real UDP are delivered inflated, with the original type and payload.
- `TestG2UDPDropsDeflatedBadInput`: a wrong header, a one-byte body, a bad check
  value, a valid header on a corrupt stream, and an uncompressed body are all
  dropped, with a sentinel after them.
- `TestG2UDPDeflatedBadHeaderNotAcked`: a reliable deflated frame with a wrong
  header gets no ACK.
- `TestG2UDPDropsDeflatedOverBound`: a deflated `/PO` that inflates past 64 KiB
  is dropped, with a sentinel after it. `TestG2InflateBound` pins the edge
  (exactly 64 KiB is accepted, one byte more is refused).
- `TestG2ReassemblyDeflatedMultiFragment` and
  `TestG2UDPReassemblesDeflatedMultiFragment`: a deflated message in three
  fragments, out of order, is joined, inflated and delivered once.
- `TestG2UDPDropsUnsupportedFrames`: the deflate case now uses a body with no
  zlib header. The test is kept, not deleted.
- `TestG2UDPDecodeG2UDPFrameInflates`: the stateless path inflates, and still
  refuses a deflated fragment.

Mutation checks, each restored byte-for-byte afterwards:
- Removing both inflate calls in `add` turns
  `TestG2UDPDeliversDeflatedSingleFragment`,
  `TestG2ReassemblyDeflatedMultiFragment` and
  `TestG2UDPReassemblesDeflatedMultiFragment` red.
- Removing the parse-time header check leaves the drop test green, because
  inflate also rejects those bodies. `TestG2UDPDeflatedBadHeaderNotAcked` turns
  red instead, since without the check the frame would be acknowledged. So the
  ACK test is what pins the refusal order.

**Evidence level: scripted only.** No gtk-gnutella oracle run reaches this path.
gtk never answers KHLR, and it drops Q2 over UDP, so it sends no deflated KHLA
or hit that Sharza could be checked against. **P1 bullet 5 is not ticked.**
`docs/ROADMAP.md` was not touched.

**Oracle run, 2026-12-29** (`GTK_GNUTELLA_BIN` set to the reference binary):
- PASS: `TestGTK_GnutellaBrowseOracle`, `TestGTK_GnutellaForwardOracle`,
  `TestGTK_GnutellaPushOracle`, `TestGTK_GnutellaOracle`.
- FAIL: `TestGTK_Gnutella2Oracle`. Its UDP `/PI` to `/PO` assertions run first
  and did not fail. It fails at the G2 TCP step: `peer refused g2 link: 403 Need
  a G2 Hub`. The earlier entry in this file recorded a PASS on repeated runs,
  so this gtk instance has changed state.
- FAIL: `TestGTK_GnutellaRelayOracle`, blocked as recorded in its entry below.
- Both FAILs also reproduce on a clean worktree of HEAD (`1ca46c2`) with no
  change applied, so neither comes from this change.

### P4 amuled oracle passes on loopback, after two wire fixes and four harness fixes (2026-12-29)

`TestAmuledOracle` runs against a real `amuled` (amule-daemon 1:2.3.3, aMuleD
2.3.3) and **passes**: 60 bytes were downloaded and matched the seed byte for
byte. It is not skipped. Five plain runs and two `-race` runs were green. The
binary was extracted without root under `/tmp/opencode/amule/root` with
`apt-get download` and `dpkg-deb -x`. Its libraries came from the same route
(`libcrypto++8t64`, `libupnp17t64`, `libixml11t64`, `libwxbase3.2-1t64`), and
the run needs `LD_LIBRARY_PATH` pointed at them. Nothing was installed system
wide and nothing was vendored.

Run it with:

```sh
export LD_LIBRARY_PATH=$(find /tmp/opencode/amule/root -name '*.so*' -printf '%h\n' | sort -u | paste -sd:)
AMULED_BIN=/tmp/opencode/amule/root/usr/bin/amuled ~/sdk/go/bin/go test ./internal/engine/ed2k -run TestAmuledOracle -v -count=1
```

**Wire mismatches, all in ed2k, each found by the oracle:**

1. **The C2C `OP_HELLO` had no server IP and port trailer.** The eD2K hello ends
   with 6 bytes of server IP and port. amuled closes the connection on a hello
   that stops after the tag list. `dialPeerConn` now appends six zero bytes, and
   `DecodeHello` accepts exactly that trailer (any other trailing length is still
   rejected). Test: `TestDecodeHelloServerTrailer` (`hello_test.go`).
2. **`OP_REQUESTPARTS` asked for `[offset, offset+1 MiB)` whatever the file
   size.** The comment on `downloadChunkSize` assumed the peer clamps the range.
   amuled does not. It answers `end=60` on a 60-byte file and silently closes the
   connection on `end=184320`. A new optional `Downloader.Size` clamps the range
   and ends the transfer at end of file. Size 0 keeps the old, unbounded
   behaviour. Test: `TestDownloadClampsRangeToFileSize` (a fake peer drops the
   connection on an over-long range, as amuled does).

**Harness assumptions that did not hold for 2.3.3** (`oracle_amuled_test.go`):

3. amuled does not share `IncomingDir` unless `shareddir.dat` lists it. The test
   now writes it, after the config-generation run that rewrites that file.
4. amuled hashes a shared file while it runs, but writes `known.met` only on a
   clean shutdown. The old wait for `known.met` to exceed 5 bytes therefore never
   succeeded and always burned 90 s. The test now starts amuled once, stops it
   with SIGINT, and requires the seed's MD4 to be in `known.met`. Otherwise it
   fails. Then it starts the serving instance. The startup helper `startAmuled`
   and `stopAmuled` replace the inline start.
5. `Options.Servers: []string{amuledAddr}` made Sharza dial amuled as an ed2k
   **server**. The login frame (`0x01`) reads as a hello and corrupts the peer
   session, so the test now passes `Servers: nil`. amuled is a peer here.
6. amuled listens on `0.0.0.0` by default. The test sets `Address` and
   `ECAddress` to `127.0.0.1`, so both listeners are loopback-only (checked with
   `ss -ltn`). `ConnectToED2K=0` and `ConnectToKad=0` were already set.

**Mutation checks.** Each was red, then reverted, and the reverts were checked
with `grep`:

- Clamp disabled: `TestDownloadClampsRangeToFileSize` fails with `EOF`.
- Outbound hello trailer removed: the oracle fails with `download from amuled: EOF`.
- One byte of the seed corrupted after amuled starts serving it: the oracle fails
  with `downloaded bytes do not match seed` at 1.85 s. The failure is the byte
  comparison, not the 180 s context deadline, because amuled answers at once.
  That is a red, not a skip. The brief asked for a failure "at its deadline", so
  this is the closest honest reading.

**Verification run on this tree:** `go build ./...` ok; `CGO_ENABLED=0 go build
./...` ok; `go vet ./...` ok; `go test ./...` ok; `go test -race ./...` ok;
`go list -deps ./cmd/sharzad` has no cgo; SPDX check clean on every `.go` file;
the `-run xxxNONExxx` canary reports real test names. `gofmt -l` still lists the
ed2k package, but the only hunks in touched files were already there at HEAD, and
every line this change added is gofmt-clean.

**Inbound effect of the hello change.** `DecodeHello` is also used on inbound
`OP_HELLO` (`serveraccept.go`, `serverpeer.go`, `servertransfer.go`,
`serverfilerequest.go`). Real clients send the trailer too, so inbound hellos
from them are now accepted where they used to be rejected. Nothing here tests an
inbound real client.

**Evidence level and what it does not cover.** amuled 2.3.3 only, loopback only,
one single-part 60-byte file, no queue ranking (amuled grants the upload slot at
once), no obfuscation, no server login, no Kad. The netns variant
(`TestAmuledNetnsOracle`) was not touched. It needs root and is a human gate.
**P4 is not ticked. `docs/ROADMAP.md` was not touched.**

### Gnutella2 KHL fetch: fragmented KHLA is joined (2026-12-29)

`fetchKHLHosts` (`khl.go`) no longer calls the stateless `decodeG2UDPFrame`. It
feeds each datagram through `parseG2UDPFrame` and a per-exchange
`g2UDPReassembler`, so a KHLA split across datagrams is joined under the same
bounds as the transceiver (10 s, 64 messages, 64 KiB). The single-fragment path
is unchanged: `add` returns a count-1 body at once. `g2udp.go` changed only in
the `decodeG2UDPFrame` doc comment. Its behaviour, including refusing fragments,
is untouched, and a test still covers it.

Test: `TestKHLFetchReassemblesFragmentedKHLA` (`khl_test.go`). A bare UDP socket
answers the KHLR with a three-fragment KHLA, sent as part 3, part 1, part 1
again, part 2. The fetch must return the three hosts in order. Mutation:
refusing `count != 1` in `fetchKHLHosts` returns zero hosts and the test goes
red. The file was restored afterwards.

**Evidence level: scripted only.** gtk-gnutella never answers KHLR (see the
open question below), so no oracle run covers this path. **P1 bullet 5 is not
ticked.** `docs/ROADMAP.md` was not touched.

### Gnutella2 UDP: gtk-gnutella oracle passes, and it exposed two wire mismatches (2026-12-29)

`TestGTK_Gnutella2Oracle` (`oracle_gtkgnutella_g2_test.go`) runs gtk-gnutella
1.3.2-31 in G2 mode (`enable_udp`, `enable_g2`, `max_g2_hubs = 1`,
`stop_host_get = TRUE`, loopback) and reports `--- PASS` on repeated runs. The
leg it proves is a G2 keep-alive round trip over UDP: Sharza sends a bare `/PI`
and gtk answers with a `/PO` from its own port. It is **not** the KHL or
query/hit round trip the brief named; see the open question below for why.

The oracle was red before the fixes, and it found two mismatches with the wire:

1. **G2 UDP is GND-framed, and Sharza sent bare packets.** gtk
   (`src/core/udp.c`, `udp_reliable.h`) wraps each G2 message in an 8-byte
   semi-reliable header: tag `GND`, flags, big-endian sequence number, fragment
   1-based, fragment count. A bare packet is classified as unknown and dropped.
   A raw probe confirmed it: a bare `/PI` got no reply, the same `/PI` in a
   `GND` frame got a `/PO`. `G2UDP` now frames on send and unframes on receive
   (`encodeG2UDPFrame`/`decodeG2UDPFrame`). Only the single-fragment,
   unreliable form is taken. The engine's own KHL fetch (`khl.go`,
   `fetchKHLHosts`) is a second raw G2 UDP path, so it uses the same frame
   helpers. Without that, the KHLR would have been the datagram gtk drops.
2. **A zero-length G2 packet did not decode.** gtk writes its `/PO` as control
   byte `0x08` (length width 0, meaning "zero length, no length field"; gtk
   `src/core/g2/frame.c`). The decoder rejected length width 0. It now accepts
   it. The encoder still writes width 1 with a zero length byte, which gtk also
   accepts, so the encoder is unchanged.

Scripted tests, each mutation-checked:
- `TestG2UDPSendFramesGND`: the bytes Send puts on the wire (tag, flags 0,
  fragment 1/1, distinct sequence numbers). Mutation: send the bare packet
  turns it red, and so does the oracle and `TestEngineDialsKHLEndpointFetchedPeer`.
- `TestG2UDPAcceptsGTKPO`: gtk's exact captured `/PO` datagram is delivered.
- `TestG2UDPDropsUnframedDatagram`: a bare packet is not delivered, with a
  framed sentinel to prove the listener is alive.
- `TestG2UDPDropsUnsupportedFrames`: fragments, deflated, acknowledgments and
  unknown critical flags are refused. Mutation: accepting multi-fragment
  frames (rejecting only count 0 or part 0) turns it red.
- `TestG2PacketDecodesZeroLengthWidth`: gtk's `/PO` bytes, trailing-byte
  rejection, and a zero-width child inside a compound. Mutation: restoring the
  width-0 rejection turns it red, and so does the oracle.

Gnutella 1 is unchanged: the search, browse, push and forward oracles all still
report `--- PASS` on the same tree.

### Gnutella2 UDP reassembly: multi-fragment frames are joined (2026-12-29)

`g2udp.go` now joins multi-fragment GND frames instead of dropping them. The
receive loop calls `parseG2UDPFrame`, which validates the header, and then a
per-transceiver `g2UDPReassembler`, which joins fragments by sender and
sequence number. Single-fragment frames bypass the reassembler and are
unchanged.

Deviation from the brief: the brief asked for `decodeG2UDPFrame` itself to
reassemble. It cannot, because reassembly needs state across datagrams and
that function is stateless. `khl.go` keeps calling `decodeG2UDPFrame`, which
still refuses fragments, so the KHL path is unchanged.

Bounds: a message is discarded 10 s after its first fragment
(`g2UDPReassemblyTimeout`), at most 64 messages are held (the oldest is
evicted), and one message may not exceed 64 KiB of payload. Duplicates are
ignored, and a fragment whose count disagrees with its message is dropped.
A count of 0, or a part of 0 or above the count, is refused. Known limit: a
late duplicate of a fragment, after its message has completed, starts a new
partial. That partial then expires, and it is bounded by the same caps.

Tests: `TestG2ReassemblyInOrder`, `TestG2ReassemblyOutOfOrder`,
`TestG2ReassemblyDuplicateFragment`, `TestG2ReassemblyMissingFragmentExpires`
(inside and past the timeout), `TestG2ReassemblyRejectsBadHeaders`,
`TestG2ReassemblyCountMismatch`, `TestG2ReassemblyKeysBySender`,
`TestG2ReassemblyBounds`, `TestG2UDPReassemblesOutOfOrderFragments` (real UDP,
out of order with a duplicate, delivered once), and `TestG2UDPDropsBadFragmentHeaders`.
Mutation: disabling reassembly (returning "not complete" for count > 1) turns
seven of them red, and the file was restored afterwards.

**Oracle status.** `TestGTK_Gnutella2Oracle` was **not run against gtk-gnutella**
because `gtk-gnutella` is not installed on this host and `GTK_GNUTELLA_BIN` is
unset. It SKIPs. Any PASS is therefore regression evidence only. The oracle
cannot reach a fragmented gtk datagram anyway: gtk drops Q2 over UDP and never
answers KHLR (see the open question below). **P1 bullet 5 is not ticked.**
`docs/ROADMAP.md` was not touched.

### Gnutella2 oracle: what the PI/PO leg does not cover (open)

This is the brief's named legs, each checked against gtk-gnutella 1.3.2-31's
source and left open, not faked:

- **KHL round trip: impossible against this gtk build.** `src/core/g2/node.c`
  has no `KHLR` handler. It only consumes an unsolicited `/KHL`. So gtk never
  answers a KHLR, and Sharza's `fetchKHLHosts` cannot be checked against it.
- **Query/hit round trip: needs a G2 TCP link.** gtk drops a `Q2` that arrives
  over UDP (`g2_node_handle_q2`: "coming from UDP"). A `QH2` needs a G2 TCP
  connection, and Sharza has no G2 TCP handshake or link state. That is a new
  engine piece, not a fix in this slice.
- **Whole-file transfer: blocked by the same missing link.** A G2 hit is the only
  way to name a G2 source, so there is no G2 file to fetch yet. G2 stays a
  whole-file source, and no block mapper is added.
- **Reliable frames are delivered but not acknowledged.** A frame with the
  ACKME flag (0x02) is delivered, but no ACK is sent, so gtk would retransmit it.
  gtk's `/PO` is unreliable, so the oracle does not hit this. The ACK path is a
  separate item.
- **Deflated frames are now inflated; multi-fragment reassembly is built**
  (see "Gnutella2 UDP reassembly" and "Gnutella2 UDP: deflated payloads are
  inflated" above). Acknowledgments (ACKME) are still not sent.
- **`khl.go` fragment reassembly: resolved** (see "Gnutella2 KHL fetch" above).
  `fetchKHLHosts` now joins fragmented KHLA datagrams.
- **`ukhl:` and live G2 population checks**, and the default `gnutella_caches`,
  stay out of scope, as before.
- **P1 bullet 5 is not ticked.** `docs/ROADMAP.md` was not touched. The
  maintainer should decide whether the PI/PO leg meets the bullet, given that the
  KHL and query/hit legs cannot be reached against this gtk build.

### BitTorrent: Transmission oracle passes, download direction (2026-12-29)

`TestTransmissionOracle` (`oracle_transmission_test.go`) ran against
`/usr/bin/transmission-daemon` and reports `--- PASS` (not SKIP), 10 s, also
under `-race` with `-count=2`. A Transmission seeder on loopback serves a
single-file torrent; the Sharza `bt` client downloads it, `VerifyData` passes
and the bytes match. The test was not changed.

Mutation check: the seeder was made to serve corrupt bytes after it had
announced the data (infohash unchanged). The leecher stayed at `bytes=0/27`
and the test went red after the 120 s deadline. The mutation was reverted and
the file is clean against HEAD.

Two things the evidence does not show. Piece hashing is done inside
`anacrolix/torrent`, so there is no hash check in `transfer.go` (the file does
not exist) to break. The oracle also covers only Sharza downloading from
Transmission, not uploading to it. See Open questions.

### Gnutella query forwarding: gtk-gnutella multi-hop oracle runs and passes (2026-12-29)

`TestGTK_GnutellaForwardOracle` (`oracle_gtkgnutella_forward_test.go`) runs a
Sharza leaf, a gtk-gnutella ultrapeer A and a gtk-gnutella ultrapeer B that
holds the file, all on loopback, against gtk-gnutella 1.3.2-31. It reports
`--- PASS` (not SKIP) on four consecutive runs. The QUERY goes Sharza, A, B
and the QUERYHIT comes back B, A, Sharza. The hit names B's port, reaches
Sharza with `hops == 1` (one relay through A), and the 1234-byte download from
B matches the seed.

How it is wired, and why:

- **A dials B through `whitelist`, not a host cache.** gtk's outbound dial loop
  (`hosts.c`) sits entirely behind `!stop_host_get`, and the existing oracles
  set `stop_host_get = TRUE` because Sharza dials them directly. With it TRUE,
  gtk never dials anything, which is why the first run never connected A to B.
  The whitelist dial runs before that gate. So `stop_host_get` stays TRUE and
  no UHC, DHT or cache path can reach the public swarm.
- **The hop count is read on the wire at Sharza's end.** `OnQueryHit` does not
  carry the header, so a loopback tap sits between Sharza and A. It relays bytes
  unchanged and parses the A-to-Sharza stream (inflating it, since gtk compresses
  the leaf link) to read each QUERYHIT header. The hop expectation was written
  down before the run: B answers with hops 0, and A increments it on relay.
- **Keep-alive is needed.** A query that finds nothing draws no reply, so a
  quiet link idles out. The oracle uses a 3 s keep-alive and a 30 s idle timeout.
- **The query is retried for up to 45 s** until a hit from B arrives, because
  the first query can run before A has B's routing table. A retry only ever
  returns a hit from B, so this cannot hide a missing B.

**Mutation check: the oracle does not catch the TTL-decrement mutation.** With
`forwardTTL` returning `ttl` instead of `ttl - 1`, the oracle stays green. The
cause is the topology: Sharza is only the originator here and never forwards a
QUERY or relays a QUERYHIT, so the Sharza-side routing code is not on this path.
The scripted unit tests do catch it, and were confirmed red under the same
mutation (`TestForwardTTLAndHopsArithmetic`, and
`TestQueryForwardedWithTTLDecrementAndHopsIncrement`). `routing.go` was restored.
See the open question below.

### Gnutella query forwarding: PUSH now follows the QUERYHIT's route (2026-12-29)

Query forwarding and the QUERYHIT reverse path were already in the code. The
gaps this slice closed were the ones the chain test could not see:

- **PUSH was never routed.** An inbound PUSH was always delivered to `OnPush`,
  and `FetchViaPush` sent its PUSH to an arbitrary live peer. The routing table
  now also maps a responding servent's GUID to the peer that delivered its
  QUERYHIT (`setServent`/`getServent`, learned in `handleQueryHit` for every hit
  with a non-zero trailer GUID). An inbound PUSH with a live route is forwarded
  to that peer (TTL down by one, hops up by one, refused back to its sender,
  dropped at TTL 1, dropped on a repeated descriptor ID). With no route it is
  delivered to `OnPush` as before. `FetchViaPush` uses the same route, and falls
  back to an arbitrary peer, with a log line, only when the hit has no trailer.
- **The reverse table never evicted.** Reverse and servent routes now carry the
  same two-minute lifetime as the seen set and are swept on every mutation. The
  clock is a field on the table so expiry is tested without sleeping.

Tests, all over real TCP (`forward_test.go`): a scripted querier and a scripted
far peer connect to a real engine; the query is checked on the wire at the far
end (TTL 4, hops 3); a TTL-1 query is answered but not forwarded; a TTL-0 query
is dropped with no reply and no forward; a hit returns C to B to A with TTL and
hops advanced, and a hit under a never-forwarded ID does not reach A; a PUSH
follows the route its servent's hit made, and an unrouted PUSH reaches
`OnPush`. Plus unit tests for the TTL/hops arithmetic, expiry, and zero-GUID
handling.

Mutation checks, each reverted after a red run: `forwardTTL` without the
decrement (`TestForwardTTLAndHopsArithmetic`, forwarding test); `forwardHops`
without the increment (forwarding test); the TTL-0 drop removed from `readLoop`
(`TestQueryAtTTLZeroIsDropped`, `TestPingWithZeroTTLIsDropped`); the reverse
lookup disabled (`TestQueryHitReturnsAlongReverseRoute`); reverse expiry ignored
(`TestRoutingTableExpiresEntries`); the PUSH route lookup disabled and the
servent route never recorded (`TestPushRoutedAlongServentRoute`).

The gtk-gnutella search, browse and push oracles still pass; the push oracle
now takes the route, not the fallback. None of this is multi-hop oracle
evidence. See the open question below.

### Gnutella push: gtk-gnutella oracle passes after two fixes (2026-12-29)

`TestGTK_GnutellaPushOracle` runs against gtk-gnutella 1.3.2-31 and reports
`--- PASS`, not SKIP. The firewalled downloader is simulated on loopback, with
no network namespace. The seeded file's QUERYHIT advertises a loopback port
with nothing listening, so the direct fetch is refused (the log shows it), and
the download can only complete through `FetchViaPush`. The bytes on disk match
the seed. The oracle is red without either fix below, and was red before them.

Two mismatches surfaced and were fixed:

1. **The PUSH carried a zero servent GUID.** `FetchViaPush` sent
   `ServentID: [16]byte{}`, and `DecodeQueryHit` did not read the QUERYHIT
   trailer. A servent treats a PUSH as addressed to itself only when its
   leading 16 bytes equal its own GUID (gtk `core/routing.c`, `guid_eq(
   servent_guid, ...)`), so gtk dropped it. The silence showed up as an accept
   timeout. `QueryHit` now carries `ServentID`, the last 16 bytes after the
   hits (absent, and so zero, for Sharza's own encoder, which writes no
   trailer), and the PUSH uses the GUID of the hit it answers.
2. **The GIV line was not read.** A pushed servent connects back and writes
   `GIV <index>:<guid hex>/<name>` followed by a blank line, then waits for the
   GET. `FetchViaPush` sent its HTTP GET straight onto that connection, and the
   HTTP client parsed `GIV ...` as a status line ("malformed HTTP status code").
   `readGIV` now reads that line byte by byte, so nothing past the blank line is
   consumed, and `checkGIV` requires the index the push asked for and, when the
   QUERYHIT carried one, the matching servent GUID.

Mutation checks (each reverted after the red run):

- `ServentID` set back to zero in `FetchViaPush`: the oracle goes red with
  `push accept: i/o timeout`.
- `readGIV` call removed from the callback path: the oracle goes red with
  `malformed HTTP status code` (the GIV line parsed as a status line).
- Servent GUID comparison removed from `checkGIV`: `TestCheckGIVRejectsWrongServent`
  goes red.
- Trailer read removed from `DecodeQueryHit`: `TestDecodeQueryHitReadsServentIDTrailer`
  goes red.
- GIV terminator changed to one newline: `TestReadGIVLeavesHTTPBytesUnread`
  goes red.

`FetchViaPush` also now logs the direct failure before it pushes, so the
engine log shows which path won. The search and browse oracles still pass
with the shared QUERYHIT decoder change.

### The harness no longer opens PRs for documentation-only cycles

PR #75 changed only `docs/handoff.md` and said so in the handoff itself; the
old `git status --porcelain` check saw any file change as a landing, committed
it, pushed it and opened a PR. That is a review request for a cycle that did
nothing. The harness now computes changed paths from `git diff --name-only HEAD`
plus `git ls-files --others --exclude-standard` and opens a PR only when at
least one changed path is code. Markdown files and anything under `docs/` are
documentation; everything else counts as code. A docs-only cycle records the
reason in state, notifies, and returns before committing.

PR #67 was the opposite failure: it contained real ed2k code, but its title was
the literal "Task Brief /next-task" line because the harness used the first
line of the selector's brief. The builder is now asked to finish with `HARNESS_TITLE`,
`HARNESS_SUMMARY` and `HARNESS_FILES` markers. The harness uses those for the
PR title and "What changed" section, falling back to the brief's named item
and then to the changed code paths. The brief stays in the body as context, and
the verification section is still built only from the harness's own gates.

The pure helpers live in `harness/pr.mjs` with tests in `harness/pr.test.mjs`;
the docs-only rule was mutation-tested by dropping `.md` from the documentation
extension set and watching the test go red. While touching the failure path,
two latent crashes were also fixed: `streamSessionID(stdout)` referenced an
undefined variable in `main()`, and `why` was read before its block-scoped
declaration. Failure notification is now a single path with one session deep
link.

### `go list -deps` reported `runtime/cgo` for a daemon with no cgo

The cgo check was `go list -deps ./cmd/sharzad | grep -E '^(C|runtime/cgo)$'`.
On any host with `CGO_ENABLED=1`, which is the default, that prints
`runtime/cgo`: the standard library's own `net` package has cgo files. It said
nothing about the daemon and would have failed on a pristine checkout.

The check is now `CGO_ENABLED=0 go list -deps`, which prints nothing on a clean
tree, plus a `CGO_ENABLED=0 go build ./...` to prove the cross-compile rather
than just asserting it. Fixed in `.opencode/command/verify.md` and in the
harness gate.

The general lesson is the one the handoff exists to record: a check that fails
for a reason unrelated to the tree is worse than no check, because it teaches
the reader to ignore it.

### `worker_restart_delay` was advertised in config and never read

The field existed, `Validate` did not look at it, and `StartWorkers` used the
`WorkerRestartDelay` constant unconditionally. An operator setting
`worker_restart_delay: 10s` got 2s and no warning.

`StartWorkers` now resolves the setting, `Validate` rejects an unparseable
value at startup rather than at the first worker death, and it rejects zero and
negative values too. That last one is not taste: the default's doc comment says
the delay is what stops a worker failing at startup from spinning the CPU, so
`"0s"` configures precisely the behaviour the default exists to prevent.

### `docs/ARCHITECTURE.md` claimed TOML; the code parses JSON

Corrected to `.json` in the naming table and in the native-Linux principle.
The doc was aspirational and the code never followed. Flagged here because the
same drift will reappear the moment packaging or a CLI starts writing config
files.

### The Go toolchain is not on `PATH` in a non-interactive shell

It is only exported by an interactive `zshrc`. The supervisor tests resolve it
explicitly (`$GO`, `$GOROOT/bin`, `~/sdk/go/bin`, the system paths) before
deciding to skip.

This matters more than it looks. A bare `exec.LookPath("go")` would have made
every process-level test skip, and **a skip reads as a pass in a CI log**. A
suite that silently stops testing because it cannot find the compiler is
indistinguishable from a suite that is green.

### The `sharza-ctl` half of the P0 exit gate is now demonstrated

`internal/supervisor/ctl_test.go` builds `cmd/sharza-ctl` once (mirroring
`buildDaemon`) and runs the real binary against a real supervisor over its UDS.
`TestSharzaCtlAnswersOverUDS` asserts status (pid, role, schema), `-json
status`, add, jobs, pause and resume from stdout and the exit code;
`TestSharzaCtlReportsUnavailableDaemon` asserts the non-zero exit and the
`is sharzad running?` hint when no daemon is there.

The assertions were checked against a deliberate mutation: making the client
dial a bogus socket turned `TestSharzaCtlAnswersOverUDS` red (a dial error,
not a compile error), then was reverted. A CLI test that passes with the socket
path ignored would have been worse than none.

### The Gnutella handshake brief contradicts the published wire format

The task brief for the P1 Gnutella handshake item specified `PUSH 0x03` and a
big-endian 4-byte payload length. Both conflict with the published protocol
(the annotated 0.4 spec at rfc-gnutella.sourceforge.net and the 0.6 RFC
draft): payload types are `0x00 Ping, 0x01 Pong, 0x02 Bye, 0x40 Push, 0x80
Query, 0x81 QueryHit`, and every multi-byte message field is little-endian
("All fields ... are in little-endian byte order unless otherwise specified"),
IPv4 addresses being the exception.

`internal/engine/gnutella` implements the published values: `MsgPush = 0x40`,
length decoded little-endian, PONG payload port little-endian with the IPv4
address big-endian. With the brief's values the engine could not have
connected to any real node, which is this item's whole acceptance gate, so
there was no honest way to follow the brief here: real peers (gtk-gnutella,
LimeWire, Shareaza) speak the spec, not the brief. The brief's
`x-gnutella-network` header extraction is still implemented (case-insensitive,
as `Handshake.Network()`), even though the header appears in neither RFC.

A second, subtler divergence: the 0.6 draft would have PONG replies handled by
the pong-caching scheme (TTL + Hops = 7, and no reply to a PING with TTL 0),
while the brief pins an observable "PONG for each PING with TTL decremented"
and a drop-at-zero rule. The brief's contract is implemented, because it is
what the tests can hold the daemon to on a direct link; it is dead-simple and
correct for the one-hop case the engine actually has, and the drop-at-zero
rule is what stops TTL-minus-one replies from being answered in a loop. The
trade is recorded in `peer.go` and covered by mutation-tested tests (TTL
decrement, GUID echo, and the TTL-0 drop each go red when removed).

### Gnutella bootstrap: GWebCache client, and the caches still alive in 2026

P1's loose end was that a daemon only ever dialed what the operator typed.
`internal/engine/gnutella/webcache.go` now fetches a GWebCache URL and feeds
the addresses into the same per-peer dial goroutine the configured
`gnutella_peers` use, so backoff and retry behaviour are identical whichever
source named the host, and an address named twice (by config and a cache, or
by two caches) gets exactly one loop. Config is `gnutella_caches`, validated
like `gnutella_peers`.

**The 2017-era webcache network is still partially alive.** Verified by
curl on 2026-10-09 (fetch only, no dial — the swarm is near-empty in 2026, so
the dial side is covered by the httptest-backed
`TestEngineDialsCacheFetchedPeer` instead). All four answered with host
lists when the parameterised form was used, and all four were re-checked
with the `Sharza/<version>` User-Agent the client sends:

| URL that works | bare GET | `?client=0.1.0.0+Sharza&get=1&net=gnutella2` |
| --- | --- | --- |
| `http://midian.jayl.de/g2/gwc.php` | XHTML "upgrade your browser" error page | 16 `H|` hosts, `U|` and `I|` lines |
| `http://cache.jayl.de/g2/gwc.php` | same error page | hosts |
| `http://gweb3.4octets.co.uk/gwc.php` | same error page | hosts |
| `http://dkac.trillinux.org/dkac/dkac.php/` | "This is DKAC/Enticing-Enumon" banner | hosts, as lowercase `h|` |

Three findings from that smoke test, all now handled or recorded:

- **The paths matter.** `dkac.trillinux.org` and `gweb3.4octets.co.uk` at
  their roots are a parked page and a 301 respectively; the working paths
  are the ones their `U|` lines advertise. Worse, Go's redirect handling
  follows the 301 to `/gwc.php` *without* re-attaching the query, so
  configuring the root URL of gweb3 silently yields zero hosts. Configure
  the direct path.
- **Line types are not consistently cased.** DKAC serves `h|` where the
  others serve `H|`, so `parseCacheBody` matches the type
  case-insensitively (Shareaza matches `i|` case-insensitively too).
- **`I|` lines are not always three fields.** Beacon Cache sends
  `I|access|period|33`, which Shareaza reads as the access period. The
  parser keeps everything between the first and last pipe as Key
  (`access|period`) and the last field as Value (`33`), so the three-field
  form from the brief parses as written and nothing is lost on the
  four-field one.

Two request shapes exist: the older caches serve the bare list on GET,
while the gweb3/4octets and Beacon families only answer
`?client=<4>+<ver>&get=1&net=<net>`. The client issues each shape exactly
once (no retry loop — retries live in the engine's dial loops) and uses
whichever yields more `H|` lines. The `+` in the client parameter is sent
literally rather than as `%2B`, because those caches split their query
strings naively.

The host filter drops malformed/out-of-range `host:port`, unspecified
addresses (`0.0.0.0`, `::`) and loopback addresses (`127.0.0.1`, `::1`,
`localhost`). `U|` URLs are parsed, and the ones a configured cache lists are
polled one hop deep (see "U| polling" below). `I|` values (e.g.
`AccessPeriod`) are logged and kept but nothing paces on them yet.

### U| polling: one hop, capped, http(s) only

`pollCacheURLs` in `webcache.go` fetches the caches a configured cache
names in `U|` lines, through the same `fetchHosts` and loopback policy as a
configured cache. Its hosts go through the same `startDial`, after the
configured cache's own hosts, so one address still gets one dial loop. The
limits are constants: `maxPollHops = 1` (a polled cache's own `U|` lines are
not followed), `maxPolledCaches = 4` fetches per level, a `visited` set so a
self-listing cache or a mutual pair costs one request each, and only `http` /
`https` URLs. Nothing is polled unless a configured cache returned the URL,
and `gnutella_caches` still defaults to empty. Covered by httptest tests and
by an engine test asserting one connection for a host found only through a
polled cache. Mutation-checked: removing the scheme check turns
`TestPollCacheURLsRejectsNonHTTPScheme` red, and removing the hop guard turns
`TestPollCacheURLsDepthOne` red. A live fetch against
`midian.jayl.de/g2/gwc.php` was not run as part of this slice.

### The live ultrapeers need `Accept-Encoding: deflate`, and the caches answer per network

Dialing the real 2026 swarm (through the GWebCache client above, and
directly) settled two things a scripted peer could not.

**The ultrapeers are gtk-gnutella 1.3.1 (built 2026-03-09), and they refuse
an uncompressed leaf link.** A CONNECT with no `Accept-Encoding` draws `403
Gnet connection not compressed`; adding `Accept-Encoding: deflate` draws
`200 OK` and a zlib-wrapped (RFC 1950) TX stream installed at handshake
completion. `peer.go` now offers `deflate`, and `inflate.go` decodes the
result, sniffing the first two bytes because HTTP's "deflate" is ambiguous
between the zlib wrapper and a bare RFC 1951 stream. Our own TX stays
uncompressed: the offer says what we read, not what we write. The mirror
image is handled too -- a peer that declares `Content-Encoding: deflate` on
the accept path (in its CONNECT or its confirmation; gtk-gnutella honours
both) has its stream inflated from the first message on.

**The live caches answer per network.** `net=gnutella` returns the
gtk-gnutella ultrapeers that complete a handshake; `net=gnutella2` returns
mostly Shielded Shareaza-family leaves that answer `503 Shielded leaf node`
and refuse everything unsolicited. The lists are disjoint, so neither can be
a "winner": both are fetched and merged (`cacheNets`, `mergeCacheResult`).

Verified against a live node on 2026-10-10: `sharzad` completed the 0.6
handshake with `gtk-gnutella/1.3.1-dirty (2026-03-09; ...)` and then decoded
and answered 1606 QUERY messages from its compressed stream over ~2 minutes
with no errors -- the inflate path exercised by real traffic, not a scripted
peer.

A side observation, already known: the per-peer dial loop retries every
`dialBackoff` (5s) forever, and against the tiny live swarm that earned `429
Banned for 5m` from several nodes inside a minute. Graduated backoff is still
open. **Fixed 2026-10-10:** the dial loop now uses exponential backoff
capped at 30s (`dialBackoffMax = 30*time.Second`) and resets on a successful
connection, so retry bursts no longer hammer peers in lockstep as hard.

### A leaf must say it is a leaf: `X-Ultrapeer: False`

Once the gzip issue was gone, the rest of the swarm answered `403 Normal
nodes refused` / `503 No X-Ultrapeer`. gtk-gnutella classifies an incoming
peer that sends neither X-Ultrapeer nor X-Ultrapeer-Needed as a "normal
node" (`nodes.c`, `NODE_A_NO_ULTRA`) and refuses it once its normal-node
slots are full. The outbound CONNECT now sends `X-Ultrapeer: False` and
`X-Ultrapeer-Needed: True` (the BearShare-era equivalent, sent together as
LimeWire leaves do), which is the truthful claim: the engine is a leaf, it
has no routing responsibilities.

Re-run against the live swarm 2026-10-10: **7 of 7 configured
gtk-gnutella 1.3.1 ultrapeers completed the handshake, all `compressed=true`
(gtk-gnutella on Linux x86_64/i686, FreeBSD amd64, Windows x64), no decode
errors.** Remaining refusals are server-side leaf-slot policy, not missing
headers: `503 Not Good Leaf` (gtk-gnutella's leaf evaluation), `503 Shielded
leaf node` (the net=gnutella2 population), `503 Too many leaf connections`,
and one `429 Banned for 5m` from the 5s dial hammering. `Remote-IP` in the
outbound CONNECT was also sending `addr:port`; it now strips the port like
the accept path does. With graduated backoff this should occur much less.

### Gnutella 1 download: the first byte-moving piece of P1

`internal/engine/gnutella/download.go` adds `Downloader`, a per-transfer
HTTP client for the file a QUERYHIT names. It is a plain GET of
`http://<source>:<port>/gnutella/<file index>` with the servent request
headers (`X-Gnutella-Content-Length`, `Accept: */*`, an identifying
`User-Agent`, `Connection: Keep-Alive`, and `Range: bytes=<offset>-` when a
partial file is already on disk), and it is stdlib-only, so no licence event.
`Engine.Downloader(qh, hit)` is the convenience that turns an `OnQueryHit`
callback's arguments into a transfer; the engine carries no job state for it.

Four decisions worth recording, because they are the ones a later slice will
revisit:

- **Source address comes from the QUERYHIT**, not from the connection that
  delivered it. The peer that answered a query need not be the one that can
  serve the file, and the servent convention puts the downloadable address in
  the hit.
- **Resume is detected from the destination file's size**, not from a
  caller-supplied offset: `Fetch(ctx, dir)` reads the hit's sanitised name in
  `dir`, and a smaller existing file is continued from its end. A file larger
  than the hit is refused rather than truncated into a partial.
- **Size is the only integrity check**, which is all Gnutella 1 offers. Every
  declared length (HTTP `Content-Length`, `Content-Range`, the response's
  `X-Gnutella-Content-Length`) and the actual body length are checked against
  the hit's size, and a mismatch is refused. A refused transfer truncates the
  destination back to its starting offset, so the valid prefix a later resume
  would have found is not corrupted by a bad tail.
- **The file name is sanitised** to one path component (separators removed,
  control characters dropped, leading dots trimmed) before it is joined with
  the caller's directory, so a hostile QUERYHIT cannot write outside it.

The whole path is covered by an `httptest` servent over real TCP (full
download and request headers, 206 resume, size-mismatch refusal, name
sanitisation, error statuses). Each assertion was mutation-tested: dropping
the length header, the `Range` header, the `Accept` header, the `Connection`
header, the declared-size check, the body-length check, and the name
sanitiser each turned its guarding test red before being reverted.

### gtk-gnutella oracle: search and download now pass for real

`TestGTK_GnutellaOracle` ran against gtk-gnutella 1.3.2-31 and passed: handshake,
QueryHit, and a 1234-byte download that matched byte for byte. Three things were
wrong, and each one hid the others:

- **The QUERY speed field was 0.** gtk-gnutella's `search_request_get_flags()`
  reads 0 as the ancient query form, and `search_request_preprocess()` drops it
  as `MSG_DROP_ANCIENT_QUERY` with no log line. The fix sets QUERY_F_MARK
  (`QueryFlagMark`, 0x8000). `TestSearchQueryCarriesQueryFlagMark` checks the wire
  form; mutating the speed back to 0 turns it red.
- **Downloads used `/gnutella/<index>`.** gtk-gnutella routes `/gnutella/…` to its
  push-proxy parser (`sockets.c`), which answers 400. The upload server serves
  `/get/<index>/<name>`. The two scripted servents were built around the old path
  and now use the new one.
- **The oracle config could not work.** `shared_dirs_paths` is not a
  `config_gnet` key, `online_mode = 0` disables Gnet, and the default leaf mode
  refuses a leaf peer. The advertised address was also the WAN IP.
  `force_local_ip` pins loopback.

Left open: browse, push, query forwarding and Gnutella2 have no oracle evidence.
They are listed in `docs/ROADMAP.md` under P1.

## Open questions

### P1 job feed: the dial loop is bound to the job, so a resumed job does not redial its source

`feed.transfer` calls `AddPeer(ctx, addr)` with the job's transfer context. When a job is paused or
removed, that context ends, the dial loop exits, and the address stays in `Engine.dialed`. A later
`AddPeer` for the same address is a no-op, so a resumed job would search with no link to its source.
This is read from the code and not confirmed by a test or an oracle run. The fix belongs in the
dial-loop lifetime, which is outside this slice. It needs a maintainer decision on whether a dial
loop should outlive a job. This change does not alter that behaviour.

### P1 job feed: the first search still waits 5 s for hits

`Engine.Search` always waits `SearchTimeout` (5 s) when a peer accepted the query, so every feed
search costs 5 s even when the hit arrives at once. The oracle's remaining job time is mostly this
window. Shortening it changes the engine's search policy, so it is left for the maintainer.

### P1 job lifecycle against gtk-gnutella: pause mid-transfer is blocked (2026-12-30)

The pause, resume and remove oracle (`TestGTK_GnutellaJobLifecycle`,
`oracle_gtkgnutella_job_lifecycle_test.go`) is written but **not green**. It
FAILs when `GTK_GNUTELLA_BIN` is set, so the ROADMAP bullet stays unticked. No
supervisor or feed code was changed.

What the first run showed:
- To pause mid-transfer, the test throttles gtk's HTTP upload with
  `bandwidth_output_limit = TRUE` and `output_bandwidth = 1024`. That is the
  correct gtk key pair (`settings`: `gnet_property.c` props 90 and 129).
- gtk does not send a whole-file response under a throttle. `upload_request_for_shared_file`
  (`uploads.c` ~L5314) caps each response at the largest power of two at or below
  `TX_DURATION (20 s) × bw`, with a 16 KiB floor. At 1 KiB/s it sent a 16384-byte
  200 with `Content-Length 16384`, then `400 Timeout waiting for follow-up`.
- `FetchWithClient` (`download.go` ~L279 in the `200` path) refuses a short
  `Content-Length` as `ErrSizeMismatch`, and truncates the file. The job went
  `failed`. Sharza cannot follow gtk's chunked response, because the downloader
  issues one GET and never a follow-up `Range`.
- A whole-file response needs `bw ≥ 3277 B/s`. Then the 64 KiB file takes about
  20 s, which is inside the feed's 30 s poll (`DefaultInterval`, not configurable
  in the worker). The pause would race the download's end, so it is not
  deterministic.

**Update 2026-12-30 (later run):** options 2 and the throttle are now taken; see the
"gate not passed" entry above. The poll knob is in, and the throttle gives a whole-file
reply. The pause is still not deterministic, because gtk delivers the body in one burst. The
original options follow, unchanged.

Options, none taken, each a maintainer decision:
1. Teach `Downloader` to follow gtk's chunked responses: a follow-up `Range` on the
   same peer until `complete == size`. This is an engine change in
   `internal/engine/gnutella/download.go`, outside the brief's file list.
2. Make the feed poll interval configurable for tests (for example via a
   `jobfeed.Config` field the worker reads from the environment). Then a
   throttled whole-file transfer can be paused within one poll.
3. Pause with a scripted servent instead of gtk-gnutella. That is already covered
   by `TestPausedGnutellaJobIsNotFed` and `TestGnutellaJobLeavesQueuedAndReachesEngine`,
   but it is not a gtk oracle.

A related point, not yet reached in any run: `FetchWithClient` truncates the file
to its start offset on any body read error (`truncateTo(f, start)`). A pause
cancels the body read, so the partial file would be emptied, not kept. The
brief's "partial file remains" assertion expects otherwise. The test asserts that
explicitly (`pause removed the partial file`), so it will catch this once option 1
or 2 lets the run reach the pause.

### P1 unverified job: what the Transfers screenshot does not show (2026-12-30)

Left open, each out of scope for the screenshot slice:

- The verified badge beside the unverified one. It needs a job with a hashed BitTorrent or eD2K
  source, run against a live worker. Neither was available on this host in the run.
- gtk-gnutella is not installed, so the `TestGTK_*` oracle tests still SKIP. The binary and
  `.deb` sit in `~/Projects/sharza-references/`. Installing one is a system change and needs the
  maintainer's approval.
- The pause, resume and remove oracle run against a real engine, and the mixed-job check (the
  "production source feed" point below). These are the next slice.

### Firefox MCP needs a Marionette-enabled Firefox for the live UI check (2026-12-30)

The running snap Firefox has no Marionette listener on 2828, so the Firefox MCP cannot attach to
the default profile. The brief said to use that MCP. Relaunching through
`firefox-mcp-restart.sh` would close the user's browser, so the run used headless Chrome instead
(see the live-run entry above). Decision for the maintainer: whether to relaunch Firefox with the
flags at a time that suits the user, or accept a Chrome/Playwright run as the standing UI check.

### Mixed-job swarm feed and the ROADMAP tick (2026-12-30)

The live run above did not reach the swarm's trust gate; the job stays queued. Still open,
and still out of scope for the unverified-state brief: the production feed of a live
job's sources into the swarm. The maintainer also decides when the ROADMAP bullet is ticked.

### Job feed: what the first hand-off leaves open (2026-12-30)

The feed in `internal/jobfeed` is the first path from a stored job to an engine. It was scoped
to a Gnutella-only, whole-file download, and these are the choices it makes on purpose:

- **No gtk-gnutella oracle run through a job.** The test uses a scripted servent. Next step: a
  job whose URI names the gtk instance, run through the same supervisor and feed, with the same
  assertions. It was not written because the brief fixed the oracle command to the existing test.
- **Source identity is name and size, not the URI host.** The URI host is dialled, but the hit
  that is fetched is whichever peer answers with the exact name and, when set, the job's size.
  Gnutella gives no stronger identity, so the result is unverified. A job with size 0 accepts the
  first exact-name hit.
- **Transient fetch errors are terminal.** Any `Fetch` error, including a dropped connection,
  moves the job to `failed`, and failed cannot be resumed. A retry-with-backoff policy would
  need a new state or a queued return, and that is a maintainer decision.
- **Jobs are not in the swarm.** The feed writes the file to `download_dir` and reports whole-file
  progress. It does not register blocks with the scheduler or the swarm trust gate. The mixed-job
  swarm question above is unchanged.
- **Scheme and network limits.** Only `gnutella://` URIs are fed. `g1://` and `g2://` are not,
  and BitTorrent and eD2K jobs stay `queued` because no worker consumes them yet. G2 has no
  block mapper, and this feed does not use G2 transfers.
- **Pause does not stop a search already in flight.** `Search` waits out `SearchTimeout` (5 s
  by default) and cannot be cancelled. Pausing cancels the fetch, and the next poll stops any
  new search. The in-flight search finishes first.
- **Dialled sources may not be connected yet.** A job searches the peers connected at that
  moment, so it retries every `Interval` (30 s in production) until its source connects. A
  pre-existing gap also remains: a dial loop enters `e.peers` before its handshake, so `Search`
  can write a QUERY ahead of the outbound CONNECT. This window is milliseconds long and was not
  changed here.
- **Re-searches never stop.** A job with no source is searched every `Interval` until it is
  paused, removed or found. That keeps a QUERY on the wire every 30 s per waiting job, which is
  worth a maintainer's look before many jobs are queued at once.

### G2 UDP inflate: what the change leaves out (2026-12-29)

Out of scope for the deflate slice, and still open:
- **ACK for incoming acknowledgments (count 0).** They are still refused, not
  handled.
- **Deflated outbound frames.** Sharza still sends uncompressed, so no peer is
  asked to inflate anything it sends.
- **G2 TCP link, `QH2`, and the query/hit round trip.** None of it exists yet.
- **`ukhl:` live verification and the default `gnutella_caches`.** Unchanged.
- **The KHL oracle.** gtk-gnutella cannot reach it (see the entry above).

Unverified, against real peers:
- Whether gtk sets the deflate flag on only some fragments. The flag is read on
  part 1 only, as gtk checks the zlib header there. This is our reading of
  `core/udp.c`, not checked against a capture.
- Whether any real peer sends a valid zlib header other than `0x78` in its
  first byte. The check accepts any RFC 1950-valid header, which is wider than
  the brief's `0x78`.
- Whether gtk ever sends a deflated KHLA or hit at all. The change is correct
  against the spec and our own tests, and no gtk oracle run has shown it.

### G2 KHL fetch: what the reassembly change does not cover (2026-12-29)

Left out of the KHL reassembly change on purpose: ACKME acknowledgements,
inflating deflated G2 UDP payloads (a deflated KHLA is still dropped), the live
`ukhl:` verification and the default `gnutella_caches`, and query/hit over a G2
TCP link. No gtk-gnutella oracle can check the fragmented KHLA path, because gtk
never answers KHLR, so only the scripted test covers it. The maintainer should
decide whether a scripted-only leg is enough for P1 bullet 5, which stays
unticked.

### Gnutella relay oracle: blocked, not passing (2026-12-29)

P1 item 4 ("query forwarding and horizon routing beyond the direct link") is
**not proven against gtk-gnutella**. `TestGTK_GnutellaRelayOracle`
(`oracle_gtkgnutella_relay_test.go`) is written for the brief's topology, gtk
leaf A, Sharza as the ultrapeer relay, gtk ultrapeer B holding the file, with
a tap on each Sharza link that parses QUERY and QUERYHIT both ways. When
`GTK_GNUTELLA_BIN` is set it FAILS at the attach step, by design, so the gap
stays visible. Do not read it as a pass, and do not weaken it to a skip.

The binary is not on `PATH`, but it is here: `~/Projects/sharza-references/gtk-gnutella/src/gtk-gnutella`
is gtk-gnutella 1.3.2-31 (`--version` confirms). The oracle was run against a
copy extracted with `dpkg-deb -x` into `/tmp/opencode`, so nothing was
installed. The existing `TestGTK_GnutellaForwardOracle` still PASSes on that
binary, so gtk itself is healthy. Three things block the relay leg:

1. **A gtk leaf refuses Sharza as an ultrapeer.** Sharza's 200 reply carries
   no `X-Ultrapeer`, so gtk answers `204 Shielded leaf node (4 peers max)`
   (`nodes.c`, `NODE_A_NO_ULTRA`). Adding `X-Ultrapeer: True` moves the refusal
   on to `403 High Outdegree and Dynamic Querying Required`. gtk's leaf check
   (`nodes.c` around line 7163) accepts an ultrapeer only when it advertises
   `X-Degree` at or above `2 * NODE_LEGACY_DEGREE` **and** `X-Dynamic-Querying`.
   Sharza implements neither. Advertising them without implementing dynamic
   querying would be a false capability claim on the public swarm, so the
   change was not made, and the `X-Ultrapeer` change was reverted too (it does
   nothing for a leaf on its own, and it changes Sharza's public role).
2. **gtk cannot issue a query headlessly.** The oracle's trigger is the local
   shell (`gtk-gnutella --shell`, `search add <query>`). In topless builds
   `gcu_search_gui_new_search` returns FALSE (`src/if/bridge/c2ui.c`, `if
   (!running_topless) ... else return FALSE`), so the shell answers `400 The
   search could not be created`. Only a GUI build under a virtual display could
   originate the query. Neither Xvfb nor a GUI build was set up here.
3. **The ultrapeer variant is a different decision.** With gtk A as an
   ultrapeer, which avoids the leaf-only check, the handshake with Sharza
   completes once Sharza claims `X-Ultrapeer: True` on accept. The trigger in
   (2) still blocks the query, and in one run the Sharza-to-B link idled out
   after 30 s, since B answered Sharza's keep-alives as it would a leaf. That
   variant is a throwaway experiment, not landed, and it needs the public role
   claim in (1) to be approved first.

Maintainer decision needed, one of:

- **(a)** Implement dynamic querying and an advertised outdegree on the
  ultrapeer side, then advertise them. This is a real protocol feature and
  well beyond this slice.
- **(b)** Run the relay oracle with gtk's GUI build under Xvfb, so `search add`
  works, and keep the brief's leaf topology. Still needs (a) for the leaf, so
  it does not unblock on its own.
- **(c)** Accept the ultrapeer variant (gtk A as ultrapeer), which needs the
  `X-Ultrapeer: True` accept claim to be approved as Sharza's public role, plus
  a keep-alive fix for the leaf-claimed link to gtk ultrapeers.

What this cycle did prove, all scripted and mutation-checked, unchanged from
the earlier slice: the TTL decrement, the hops increment and the reverse-route
lookup each turn a scripted test red (`TestForwardTTLAndHopsArithmetic`,
`TestQueryForwardedWithTTLDecrementAndHopsIncrement`,
`TestQueryHitReturnsAlongReverseRoute`). Those tests were re-run after each
mutation and reverted. None of that is gtk evidence for the relay.

Out of scope, and unchanged: Gnutella2, per-peer forwarding caps, pong
caching, persisted routing state, the default `gnutella_caches`, and the
BitTorrent restart assertion.

### BitTorrent restart: teardown log noise, not investigated

`TestTorrentSurvivesRestart` now asserts zero peer-fetched bytes after restart
(via `TorrentStats.ConnStats.BytesReadUsefulData`), and a mutation that deletes
the restored data before restart turns it red. Under `-race` the run prints
`error marking piece complete ... err="... closed"` while clients shut down. It
does not fail the test. Not investigated: whether it is a teardown ordering
issue in the test or a real close-path race in the wrapper.

### BitTorrent oracle: upload direction and the mutation target

- **Upload direction has no oracle.** `TestTransmissionOracle` only makes
  Sharza a leecher. Sharza seeding to Transmission (Transmission as leecher)
  is untested. P3's exit gate says "a differential exchange", which a
  one-direction download may or may not satisfy. Maintainer decision on
  whether to add the reverse direction before ticking the bullet.
- **The brief's mutation target does not exist.** `transfer.go` is not in the
  package. Hash verification lives in `anacrolix/torrent`, and our layer only
  tracks verified pieces in `swarmadapter.go` (`Complete`). The oracle uses
  `New`/`AddTorrent` directly and never touches `swarmadapter.go`, so a
  mutation there would not turn it red. The mutation that was run corrupts
  the seeder's data. A bad-hash acceptance check would need a hook in the
  library, which is outside `internal/engine/bt`.
- **Restart with no re-download is only partly evidenced.**
  `TestTorrentSurvivesRestart` shows a restored torrent is complete and
  verifies from disk. It does not assert that zero bytes were fetched from a
  peer after restart. The oracle runs only one fresh download. The exit gate's
  "no re-download" needs a byte-counter assertion, which is a test change for
  a follow-up.

### Gnutella push: what the oracle does not cover

- **The firewalled peer is simulated.** The advertised port is rewritten to a
  closed loopback port. It does not exercise a real NAT or a QHD push flag. The
  QUERYHIT trailer's push flag (the "busy/firewalled" bit in the common area) is
  not parsed, so `FetchViaPush` still tries the direct address first, even for
  a hit that says it is firewalled. Reading that flag would skip the wasted
  direct attempt; it is a small follow-up, not a correctness gap.
- **The callback address is loopback, so this is not yet a real firewalled
  download.** `FetchViaPush` listens on 127.0.0.1 and advertises 127.0.0.1 in
  the PUSH. A remote servent would connect back to its own loopback, so the
  oracle proves the protocol mechanics but not a push across a network. A
  production push needs the engine's reachable address, and that address
  decision (and the netns test that would exercise it) is not taken here.
- **Sharza as a relay has no gtk-gnutella oracle.** The leaf-to-two-ultrapeers
  run (see the resolved entry above) proves the forward path through real gtk
  servents, but Sharza only originates the query there. Its own relay code
  (TTL decrement and hops increment on a forwarded QUERY, the reverse-path
  QUERYHIT relay) is covered only by the scripted tests in `forward_test.go`,
  which are mutation-checked. The gtk relay oracle now exists but is blocked:
  see "Gnutella relay oracle: blocked, not passing" above for the three
  blockers and the maintainer decision they need.
- **Roadmap bullet for item 4 is for the maintainer.** `docs/ROADMAP.md` was
  not edited. Its P1 item 4 still reads as open, but the gtk-gnutella multi-hop
  oracle now passes. Tick it there, or keep it open for the relay case above.
- **The forward oracle needs gtk's `whitelist`, not a cache.** The whitelist is
  gtk's trusted-host list, so gtk treats the Sharza-facing peer differently from
  a real network peer. That is fine on loopback, but a whitelist-dialled peer is
  not a faithful stand-in for how gtk meets an untrusted peer in the public
  swarm.
- **Routing state is not persisted, and forwarding is not capped.** Reverse,
  servent and seen routes live in memory for `seenTTL` (two minutes) and are
  lost on restart. There is no per-peer forwarding budget, so a busy node relays
  every query it sees. Whether to cap that is a maintainer call.
- **A PUSH's own dedup branch has no test.** `forwardPush` drops a repeated
  descriptor ID, but no test exercises that branch, so it is unverified by
  mutation. The loop-back guard (route pointing at the sender) is also untested.
- **Out of scope, unchanged:** pong caching (a maintainer call), Gnutella2
  (bullet 5), and the default `gnutella_caches`.

### P4 first slice: ed2k framing only

`internal/engine/ed2k` now carries the TCP frame codec (protocol byte, size,
opcode, payload) and the OP_REJECT / OP_SERVERMESSAGE / OP_OFFERFILES opcodes
with their wire structs and encode/decode helpers, plus a FuzzEd2kFrame target.
Deliberately not included in this slice, each its own piece of work: server
connection/login, low-id/high-id handling, Kad bootstrap/routing, obfuscation,
AICH, `.part.met` parsing, range mapping onto the canonical block map, and any
daemon/worker or RPC/store wiring. Tag encoding supports only the normal (non
small-tag) form; small-tag (0x80) variants are not handled yet.

### Download client: decisions left open

- **Resume is implicit.** `Fetch(ctx, dir)` continues whatever partial file
  the sanitised name hits; a caller cannot ask for a specific offset, and two
  hits with the same name in one directory are one file. If a job store ever
  maps hits to explicit paths, an offset/destination parameter is the natural
  extension; a per-transfer offset is deliberately absent here.
- **HTTP/1.1, not the convention's HTTP/1.0.** `net/http` sends HTTP/1.1.
  Real Gnutella servents (gtk-gnutella included) answer both, but that is
  untested here because no oracle client can be installed.
- **No retry and no re-verification of a resumed prefix.** A resume trusts
  the bytes already on disk; only size is checked. A corrupt prefix whose
  length still adds up is accepted, because Gnutella 1 has nothing with which
  to check it.
- **`Connection: Keep-Alive` is a request header, not a kept-alive loop.**
  The transfer closes its body when it finishes and leaves pooling to the
  transport. A pipeline of many transfers to one peer would want one client
  and an explicit idle policy; this slice moves one file per `Fetch` call.
- **The oracle leg of P1's exit gate is still not run.** gtk-gnutella is the
  differential oracle for the exchange leg, but it cannot be installed here
  (no root, no sudo), so the download is proven against the scripted servent
  only. The controlled two-client loop remains the wanted, separately-run
  artifact, exactly as for the handshake item.

### Requester-side search: what the first real `Search` deliberately leaves open

`Engine.Search` is now real (see the query-routing slice): it registers the
QUERY's descriptor ID before writing the frame, collects the QUERYHITs that
echo that ID, waits out `Options.SearchTimeout`, and returns them. Four
decisions from that slice are worth recording before the next one:

- **The collection window always runs to `SearchTimeout`.** A peer that
  answers first does not cut short the peers that have not answered yet, so
  the timeout path returns partial hits and no error by design. A later slice
  that wants latency over completeness (return on first hit, or per-peer
  completion) would change the wait, and the partial-hit test with it.
- **"All-peers-written" means all writes failed.** The brief's
  "wait on timeout or all-peers-written" is implemented as: skip the wait
  entirely when no write succeeded (no peer can answer), otherwise wait the
  full window. A successful write leaves the window open even after every
  write returns, because the response is still in flight.
- **The pending entry's `done` channel has no waiter yet.** `close` signals
  it, but nothing selects on it; the RPC-facing caller that outlives a single
  `Search` call would be the first real waiter.
- **The oracle loop for query routing is skipped, not passed.** gtk-gnutella
  cannot be installed here, so the query/queryhit exchange is proven by the
  two-engine scripted pair over real TCP in `search_test.go`
  (`TestSearchReturnsQueryHitWithMatchingDescriptorID`) plus scripted-peer
  tests for the wrong-ID and timeout paths. Do not read that as oracle
  verification.

Still out of scope from the brief, each its own slice: horizon routing beyond
the leaf-to-two-ultrapeers case (the gtk oracle for that case now passes, see
the resolved entry above), push and browse, wiring
`Search` into the RPC surface (approved 2026-12-26), and the G2 tree codec / UDP
transceiver / KHL family.

### Should the daemon ship default `gnutella_caches`?

The field defaults to empty, so bootstrap only happens when the operator
lists a cache. The four caches above are known alive as of 2026-10-09 and
could be the default (zero-config bootstrap, which is the point of the item),
but defaults that start network traffic are a maintainer decision: they make
a fresh daemon phone home to third-party 2017-era servers on first start,
and someone has to own keeping that list honest as those caches die.

### Loopback filtering vs the engine test seam

`FetchHosts` drops loopback addresses as a policy for untrusted cache
content, but the mandated engine test points a cache at a loopback listener
(and a test may not reach the network). The compromise is the unexported
`Options.cacheAllowLoopback` field: production code never sets it, only the
in-package test does. If that seam is unwelcome, the alternatives are a
test-only accessor or letting the engine dial loopback from caches at all —
the second would weaken the filter for no production gain, since no live
cache has a reason to hand out `127.0.0.1`.

### Bootstrap scope deliberately not taken

Out of scope for this item, each its own piece of work: transitive `U|`
polling beyond one hop (deliberately capped, see above), pacing on the `I|` values, persisting fetched
hosts to the store (a restart re-fetches instead), submitting our own
address to a cache, the UDP host cache (`uhc:`), and G2 discovery via the
KHL / `ukhl:` packets. The `net=gnutella` fetch is now done as well and
merged with `net=gnutella2` (the two live populations are disjoint; see the
resolved entry above).

### The process-level orphan test was vacuous, and is now not

`TestStopLeavesNoOrphanWorkers` asserts that workers are gone after the
supervisor stops, which is the invariant P2's VPN work rests on. It was
untestable as written: the real worker is a leaf, so signalling its pid and
signalling its process group are indistinguishable. Confirmed by mutating
`Stop` to signal single pids and watching the test stay green.

`TestStopLeavesNoOrphanWorkerDescendants` now runs a worker that grows a
grandchild inheriting the worker's process group. Signalling the group clears
both; signalling the pid leaves the grandchild alive holding engine traffic
with no control plane. The mutation test now fails as it should.

The worker now also asserts that the pid the supervisor *reports* is the pid in
the fixture's pidfile. An earlier version of this test started its own copy of
the fake worker to read pids from, and consequently failed against correct code
for the reason that `Stop` had never heard of it.

### The tests build `sharzad` with `go build` per suite, not per test

Deliberate: one `sync.Once` build shared by the package. It is a
test-compilation cost paid once, but it does mean a rebuild is not triggered if
the daemon source changes mid-run.

### No oracle clients yet

No protocol engine exists, so nothing is compared against `amuled`,
`qBittorrent` or `gtk-gnutella`. That becomes a real gap the moment P1 lands,
at which point differential testing against a known-good client should be
part of the exit gate rather than an afterthought. With the 2026-10-07
reorder, P1 is Gnutella/Gnutella2, so gtk-gnutella is the first oracle
needed.

### The gtk-gnutella oracle check for the P1 handshake was **SKIPPED, not passed**

The engine's `gnutella_peers`/`gnutella_listen` config exists so a two-client
loop (sharzad vs gtk-gnutella) is a config change away, but the check itself
did not run: gtk-gnutella is not installed, and this environment has no root
and denies `sudo`, so `apt-get install` cannot happen here. Nothing above
claims oracle verification; the handshake and PING/PONG are verified against
scripted Go peers over real TCP (including the 0.4-refusal path), and the wire
format follows the published spec so the oracle loop should work when a
maintainer runs it on a host with root. Do not read this as a pass. The
engine's behaviour on an unsupported 0.4 CONNECT is a 503 refusal, which is
deliberate: 0.6 backward compatibility was decided out of scope.

**Update 2026-10-10: the oracle was reached over the network, though not as
the scripted two-client loop.** The engine completed a real 0.6 handshake
with a live `gtk-gnutella/1.3.1-dirty (2026-03-09)` ultrapeer and decoded the
QUERY traffic it then sent over the compressed stream (see the resolved entry
above). That is stronger evidence than a scripted peer for the wire format
and the compression negotiation, but it is not the controlled differential
loop this entry describes: it does not exercise a 0.4 refusal from the real
client, and it depends on a third party's uptime rather than a local binary.
The loop remains the wanted artifact.

### PONG replies use "request TTL minus one", not the 0.6 pong-caching policy

See the resolved entry above: the brief's observable contract
(TTL decremented, drop at zero) is what the engine implements, and the tests
pin it. The 0.6 draft's pong-caching scheme (a cached PONG answers any PING
with a matching hash, TTL + Hops = 7) is the maintainer's call to revisit
before anything resembling routing or horizon logic lands. The mutation tests
would then need updating in the same change.

### P3 rate limiting: per-job limiting left as follow-up

`internal/engine/bt` now applies global upload/download rate limits through
`bt.Options` (`UploadRateLimit`/`DownloadRateLimit`, bytes/sec, 0 = unlimited)
onto the anacrolix client config. Per-torrent/per-job limiters are out of
scope: anacrolix exposes none at torrent level, so that is a separate slice
that would need per-torrent wrapping or scheduler-level throttling.

### GTK_GNUTELLA_BIN oracle test landed (P1 exit gate)

`internal/engine/gnutella/oracle_gtkgnutella_test.go` adds `TestGTK_GnutellaOracle`,
env-gated on `GTK_GNUTELLA_BIN`. It skips loudly when the binary is absent or
non-executable. When present it runs a controlled loopback search+download
against a `--topless` gtk-gnutella instance in an isolated `GTK_GNUTELLA_DIR`,
with `max_ultrapeers = 0` so no public swarm is contacted.

Open questions / blockers for a host that has the binary:
- The config_gnet booleans are written as `0`/`FALSE`-style tokens; if
  gtk-gnutella's property parser rejects them the instance may still try to
  bootstrap. Verify `online_mode` parsing on a real binary and adjust tokens if
  needed.
- Library scan timing is assumed (5 s sleep); a slow scan could make the search
  miss the seeded file. The test does not poll for scan completion.
- gtk-gnutella's HTTP serving path and `X-Gnutella-Content-Length` handling are
  assumed to match the servent convention the scripted tests use; a mismatch
  would surface as a Fetch failure rather than a skip.

### P4 AICH verification: first slice landed

`internal/engine/ed2k/aich.go` adds `AICHBlockSize` (180 KiB), `AICHRoot`,
`AICHVerify`, plus leaf-count/depth helpers and aliases. MD4 via
`golang.org/x/crypto/md4` (promoted to a direct dependency; pure Go, no cgo).

Semantics chosen for this slice, to be reconciled with `amuled` in the
differential test later:
- Blocks are zero-padded to `blockSize` before hashing (final short block
  included).
- Odd trailing node in a level is promoted unchanged (not duplicated).
- Empty input yields the zero hash.
- On root mismatch, every block index is reported as suspect, because the
  root alone cannot localize corruption; callers with per-block hashes can
  narrow the set. This is the one most likely to need revisiting.

## Open questions (this cycle)

### P3 restart: no re-download is now asserted, two gaps remain (2026-12-31)

The "restart with no re-download is only partly evidenced" note in the
BitTorrent section above is now resolved. `TestTorrentSurvivesRestart` completes
from disk before the peer is reattached, then asserts zero fetched bytes.
`TestTransmissionRestartNoRedownload` runs the same leg against
`/usr/bin/transmission-daemon`: Sharza leeches to completion, is closed, and is
restarted on the same state dir. Post-restart `ConnStats.BytesReadUsefulData`
is 0, against 35 in the first session. Deleting the restored data before the
restart turns both tests red. The check was reverted and confirmed by SHA-256.

- **"Daemon restart" is a `bt.Client` restart.** Nothing under `cmd/` or
  `internal/` imports `internal/engine/bt` yet, so there is no daemon wiring to
  restart. The test closes the `Client`, builds a new one on the same
  `DataDir`, and reloads via `SaveTorrents`/`LoadTorrents`. When the bt worker
  is wired in, the restart should be re-proven through the real process.
- **A complete torrent dials no peers.** After restart, `ActivePeers` stays 0
  because nothing is wanted. The zero-byte assertion therefore rests on
  "complete from disk before reattach", plus a 1s settle window. A live
  connection is not proven.
- **Duplicated daemon launcher.** `TestTransmissionRestartNoRedownload` copies
  the launch and staging code from `TestTransmissionOracle` rather than sharing
  it. Extract a helper if a third oracle needs it.
- **Teardown log noise** under `-race` is unchanged, as recorded above.

### P1 bullet 5: the G2 TCP leg is refused by gtk as a leaf, and the fix is a handshake change (2026-01-01)

`TestGTK_Gnutella2Oracle` still FAILS, and the cycle stopped without an engine
change. The UDP `/PI` to `/PO` leg passes. The failure is on the TCP leg:
`G2 TCP link to gtk-gnutella on 127.0.0.1:6376: peer refused g2 link: 403 Need a G2 Hub`.

- **Not a gtk config problem.** `nodes.c` (around line 6690) refuses any
  G2 CONNECT whose `X-Hub` is not `True`. It does this on the incoming path too,
  because the check has no incoming guard. Setting `enable_g2`, `max_g2_hubs`,
  `configured_peermode` or `force_local_ip` does not change it.
- **The cause is the header Sharza sends.** `connectG2` (`peer.go`) sends
  `X-Hub: False` with `X-Hub-Needed: True`. gtk's X-Hub parser sets `field = NULL`
  on `False`, so the check fires. Omitting `X-Hub` would also fail.
- **Evidence.** A raw CONNECT to a gtk 1.3.2-31 instance with
  `Accept: application/x-gnutella2` returned `403 Need a G2 Hub` with
  `X-Hub: False`, and `200 OK` with `X-Hub: True`. That diagnostic ran in a
  throwaway config dir under `/tmp/opencode` and did not touch the repo.
- **What it would take.** Sharza would have to advertise G2 hub capability on
  the G2 CONNECT, which is a P1 handshake capability change. That is a
  maintainer decision, the same kind as bullet 4's ultrapeer role. Until it is
  made, the oracle cannot reach its TCP leg.
- **Left as is.** The test was not skipped or weakened, and the G2 handshake,
  `g2link.go`, `g2transfer.go`, `g2udp.go` and `hub.go` are unchanged. The only
  edit is a doc comment in `oracle_gtkgnutella_g2_test.go` that records this
  blocker. Bullet 5 is not ticked.
- **Not run in this cycle.** The sandbox denied shell and external-directory
  access partway through, so `go build`, `go vet`, `go test -race ./...`, the
  four regression oracles, the cgo check, the SPDX check, the UDP mutation and
  `/verify` were not run. The `pkill` cleanup of the throwaway gtk instance on
  port 6377 was also not run, so that process may still be alive. Its dir is
  `/tmp/opencode/g2diag.zpLx`, and it can be killed by hand.

### P1 item 4: the forward oracle cannot make Sharza an ultrapeer without a handshake change (2026-12-31)

The brief for P1 item 4 asked for an ultrapeer-to-ultrapeer topology in
`TestGTK_GnutellaForwardOracle`, so that Sharza forwards a QUERY and relays a
QUERYHIT on the gtk path. That is blocked, and the cycle stopped without a
test or engine change. No code was touched.

- **The engine never declares itself an ultrapeer.** The connect request
  hard-codes `X-Ultrapeer: False` with `X-Ultrapeer-Needed: True`
  (`peer.go`, `connect`). The accept reply sends only `Listen-IP`,
  `Remote-IP` and `User-Agent`, with no `X-Ultrapeer` (`peer.go`, `accept`).
  There is no option that changes either. A test cannot make Sharza send
  `X-Ultrapeer: True` without rewriting the handshake bytes on the wire.
- **A byte-rewriting tap would be a false claim.** The forwarding path does
  not read the ultrapeer flag (it is used only by `UltrapeerLinks`), so a tap
  that forged `X-Ultrapeer: True` would make the oracle go green while Sharza
  advertised a role it does not implement. Rejected for the same reason as
  the X-Degree and X-Dynamic-Querying advertisement in the relay blocker below.
- **Evidence.** `TestGTK_GnutellaRelayOracle` still FAILS at the attach step
  against gtk-gnutella 1.3.2-31 (`inbound 127.0.0.1: client refused connection:
  204 Shielded leaf node (4 peers max)`). gtk's ultrapeer side treats a peer
  as an ultrapeer only when it sends `X-Ultrapeer: True` (`nodes.c`, around
  line 6535). Sharza never sends it, so gtk never classifies Sharza as a peer
  it would route through.
- **What it would take.** A new engine piece: an ultrapeer role option that
  sends `X-Ultrapeer: True` on both paths, accepts and routes leaves, and,
  for gtk leaves, the `X-Degree` and `X-Dynamic-Querying` capabilities that
  gtk requires (`nodes.c`, around line 7163). Those are a P1 capability change,
  not an item-4 fix, so they belong to a maintainer decision.
- **Baseline on the unchanged tree (2026-12-31).** `go build`, `go vet`, and
  `CGO_ENABLED=0 go build` pass, `go list -deps ./cmd/sharzad` prints no cgo,
  and every `.go` file carries the SPDX header. `TestGTK_GnutellaForwardOracle`,
  `TestGTK_GnutellaOracle`, `TestGTK_GnutellaBrowseOracle` and
  `TestGTK_GnutellaPushOracle` all PASS (not SKIP). The mutation check was not
  run, because the oracle was not changed.
- **The ROADMAP item 4 text is still stale.** It says "no gtk-gnutella
  multi-hop oracle run yet". `TestGTK_GnutellaForwardOracle` passes, as this
  file records above. The maintainer decides whether to tick it. The brief
  said not to.
- **The horizon case is already covered in scripted form.**
  `TestQueryAtTTLOneIsAnsweredButNotForwarded` (`forward_test.go`) checks the
  TTL-1 horizon over real TCP. A gtk-side horizon check would need the same
  ultrapeer role, so it waits with the blocker above.

### P1 Gnutella download: pause keeps the partial file (2026-12-31)

Resolved in code. `FetchWithClient` no longer calls `truncateTo` when a body read fails
part-way (cancelled by pause or remove, or a dropped connection). The bytes written so far
are kept, and a later `Fetch` resumes from that offset. `truncateTo` stays on the size-mismatch
paths, where a refused body must not persist. The new `download_pause_test.go` uses a
trickling scripted servent (no gtk) and cancels mid-body. The mutation check puts
`truncateTo` back and the test goes red (`partial file is 0 bytes after cancel`); the
restored file is byte-identical by SHA-256.

Still open, deliberately left alone:
- **The lifecycle oracle is still red.** Its burst-timing problem (gtk writes the whole body in
  one burst after a stall) is unchanged. This fix makes a mid-body pause keep bytes. It does
  not make gtk pause mid-body.
- **Retry or backoff for a failed job** is still a maintainer decision. A body error now
  leaves a resumable prefix, and the feed still calls `fail` on any non-cancel error.
- **`FetchViaPush` shares the 2 s direct-fetch deadline.** A direct body cut by that deadline
  now keeps its bytes, and the push path resumes them with a Range request. That path has no
  test yet.
- **A clean early EOF is still a size mismatch and still truncates.** A peer that closes
  without an error and sends fewer bytes than declared is refused. A closed connection with no
  error is not told apart from a corrupt body.

### P1 job feed: a daemon job takes about 74 s to complete

`TestGTK_GnutellaJob` took 74 s, against about 1 s for the in-process feed test. The
daemon's feed uses `jobfeed.DefaultInterval` (30 s), and `cmd/sharzad` sets no interval
and has no config knob for it. `Engine.AddPeer` also returns before the handshake, so a
search right after it may run before the peer is connected, and then the next search
waits another 30 s. I measured the total but have not traced which of these causes it,
so the cause is not confirmed. A decision is needed on whether the feed should search
after the dial completes, and whether the interval should be configurable.

### P1 job feed: the gtk launcher is duplicated in the supervisor test

`oracle_gtkgnutella_job_test.go` repeats the launch and seed steps of
`TestGTK_GnutellaOracle` (`internal/engine/gnutella`). Those helpers are test-only to
that package, so a `package supervisor` test cannot import them. Moving them into a
shared test-support package would touch `internal/`, which this slice did not do. The
two copies must be kept in step by hand.

### P1 job feed: out of scope for this slice

- The production source-dial trust gate. The feed dials whatever a job's `gnutella://`
  URI names, and no decision has been made on whether a job's sources may reach the
  swarm.
- Retry or backoff after a transient fetch error, and pausing mid-transfer. The oracle
  covers a single uninterrupted transfer only.
- Mixed BT/ed2k jobs, G2 TCP/QH2, the relay oracle (P1 items 4 and 5), and the web UI.

### P4 amuled oracle: the verified download path still asks past end of file

`DownloadVerified` and `FetchVerified` (`downloadverify.go`, `download.go`) use
`PartMet` for verification but do not pass its size into the new `Downloader.Size`
clamp. A verified download from amuled still sends an over-long
`OP_REQUESTPARTS` and gets dropped. The file size is available there through
`PartMet`. Threading it through was left out to keep this change to the single
oracle path. The maintainer should decide whether the verified path needs the
same clamp before the daemon wires it up.

### P4 amuled oracle: where an unverified `Fetch` gets its size

A bare `Downloader.Fetch` has no file size, so it still requests a 1 MiB range.
Against amuled, or any peer that drops an over-long range, that fetch fails. The
size must come from `.part.met`, a search result or a caller. Deciding which is
the job-layer decision. The oracle sets `Size` explicitly.

### P4 amuled oracle: hashing relies on a clean shutdown

amuled writes `known.met` only on clean shutdown, so the oracle's hash step
depends on SIGINT exiting cleanly. If a future amuled changes that, the MD4
persistence check fails loudly. It does not skip. Whether to replace the step
with a `known.met` written by the test is left open.

### P4 amuled oracle: the server dial path is not exercised against amuled

amuled is a peer, so `eng.Run` with `Servers: nil` never logs in to a server. The
login path has no oracle. The server path is covered only by the scripted tests
in `serverconn_test.go`.

### P4 amuled oracle: `LD_LIBRARY_PATH` is set by the caller

The extracted amuled needs its t64 shared libraries on `LD_LIBRARY_PATH`. The test
does not set it, so an operator running the oracle must export it (see the
resolved entry above). Whether the harness should do that is left open.

### P5 cross-network swarm controller (first slice)
Added `internal/swarm` with `Swarm` wrapping `*blockstore.BlockStore` and `*scheduler.Scheduler`, tracking participating networks, with `Lease(network, n)`, `Complete(network, block, data)` (store bytes, mark verified for that network, release lease), `IsComplete`, `Unverified`, `VerifiedCount`, `Block`, constructors and aliases. `scheduler.Scheduler` gained a read-only `BlockMap()` accessor. Out of scope per brief: engine adapters/wiring, daemon/RPC/store/config integration, persistence, real transfers, obfuscation/AICH, Level 2 scheduling, source matching beyond `internal/sourcematch`. Open: production lease duration and expiry trigger convention for the wrapped scheduler (unchanged from prior slice); whether `IsComplete` should default to any-network or a designated primary network once engines wire in.
- P5 canonical block map: `internal/blockmap` added (`DefaultBlockSize = 1<<20`, `BlockMap`, `New`, `BlockCount`, `BlockByteRange`, `SetVerified`, `IsVerified`, `VerifiedCount`, `AllVerified`, `Unverified`, plus aliases). No engine/daemon/RPC/store/config wiring. Empty file is vacuously AllVerified. Out of scope per brief: scheduler/leases, verified store, BT range mapping, source matching, persistence, `.part.met`/AICH integration.

- P5 block scheduler with lease accounting: `internal/scheduler` added (`Scheduler`, `New`, `Acquire`, `AcquireBlock`, `Release`, `IsLeased`, `LeasedCount`, `Available`, `Lease`, plus aliases and `FuzzScheduler`). Thread-safe, wraps `*blockmap.BlockMap`, expiry/timeout handling with reclaimable expired leases, stdlib only, no engine/daemon/RPC/store/config wiring. Lease timeout defaults to 100ms and is overridable via exported vars/methods for testability. Out of scope per brief: verified block store and per-network verification, BT piece range mapping, sample-based source matching, persistence/leases in store, engine or daemon wiring, `.part.met`/AICH integration. Open: lease duration default and expiry trigger convention for production callers; clock injection naming.

- P4 ed2k server-side (incoming) transfer: `internal/engine/ed2k/servertransfer.go` adds `serveTransferConn` mirroring `serverfilerequest.go` + `transferconn.go`: OP_HELLO/OP_HELLOANSWER, OP_FILEREQUEST → OP_FILEREQANSWER/OP_FILENOTFOUND, OP_REQUESTPARTS → OP_SENDINGPART with caller-supplied source bytes sliced by von/bis. Out of scope: queue handling, file I/O, `.part.met`, AICH, obfuscation, daemon/RPC/store/config wiring, range mapping to canonical blocks.

- eDonkey C2C Hello handshake: `OP_HELLO` (0x01) collides with `OP_LOGINREQUEST` (0x01); `OpcodeName` now reports `OP_HELLO` for 0x01. `HelloAnswer` follows Shareaza's published layout and has no leading 0x10 byte (only `Hello` does), per the wire format rather than a literal reading of the brief's "same fields".

- P4 hash-set codecs: `internal/engine/ed2k/hashset.go` adds `OP_HASHSETREQUEST` (0x51) and `OP_HASHSETANSWER` (0x52) plus request/answer structs. Wire format follows Shareaza's EDPacket.h comment (`<HASH 16>` request; `<count u16 LE><HASH[count]>` answer) rather than Shareaza's runtime code, which additionally writes a leading file hash in the answer; the brief's struct spec omits that field, so the codec is count + hashes only. Out of scope: C2C networking, queue scheduling, AICH verification wiring, `.part.met` I/O, obfuscation, I64/compressed-part variants, config/cmd/daemon/RPC/store changes.

- P4 C2C HELLO handshake: `internal/engine/ed2k/peerconn.go` adds `PeerInfo`, `Engine.DialPeer` and a testable `dialPeer` helper that dial with `ed2kDialTimeout`, send `OP_HELLO` built from the engine identity (Kad self ID as user hash, client ID, listen port, empty tag set), read frames until `OP_HELLOANSWER`/`OP_REJECT`, decode via `DecodeHelloAnswer`, and return the peer identity. Out of scope: queue scheduling, REQUESTPARTS/SENDINGPART transfer, file I/O, `.part.met`, AICH wiring, obfuscation, connection pooling/retry, low-id callback/CHANGECLIENTID, daemon/RPC/config/store. `ed2kDialTimeout` changed from const to var to allow short-timeout tests.

- P4 C2C transfer: `internal/engine/ed2k/transferconn.go` adds `Engine.DialTransfer`/`RequestParts` (plus aliases) and a testable `dialTransfer` helper that dials a peer, performs OP_HELLO/OP_HELLOANSWER, sends OP_FILEREQUEST and waits for OP_FILEREQANSWER/OP_FILENOTFOUND, then sends OP_REQUESTPARTS for the requested byte ranges and reads OP_SENDINGPART, returning peer identity, file availability and received data. Ranges are accepted in alias-tolerant form (RequestParts, [3]uint32 pairs, slices). Out of scope: queue handling, OP_QUEUEREQUEST/OP_STARTUPLOAD, file I/O, `.part.met` updates, AICH wiring, obfuscation, connection pooling/retry/backoff, daemon/RPC/store/config wiring. Only one OP_SENDINGPART is read per call.

### P4 ed2k download client (first slice)

Added `internal/engine/ed2k/download.go` with `Downloader`, `Engine.DialDownload`/`Download` and `dialDownload`/`dialDownloadConn` helpers mirroring the transfer/queue helpers. Loops OP_REQUESTPARTS/OP_SENDINGPART into a caller-supplied destination (io.Writer/[]byte/*[]byte), stopping on empty part/EOF. No queue scheduling, file I/O, .part.met, AICH, obfuscation, pooling/retry, or daemon/RPC/store wiring.

### P4 ed2k `.part.met` verification (first slice)

Added `internal/engine/ed2k/partmetverify.go` with `PartMetVerify(data []byte, pm PartMet) (bool, []int)` plus aliases (`VerifyPartMet`, `PartMetCheck`, `CheckPartMet`) and `PartMetPartHash`. Resolves `PartMet` alias fields via `normalized()`; checks non-zero file size against `len(data)`; MD4 (golang.org/x/crypto/md4) per part (final short part, no padding); collects corrupt/missing part indices; non-zero root/file MD4 mismatch marks every part corrupt. Returns `true, nil` on full match. No file I/O, networking, AICH wiring, obfuscation, or daemon/RPC/store/config changes.

To avoid Go redeclaration (same package) with the prior `partverify.go` helpers, the colliding top-level names `VerifyPartMet(pm,...)`, `CheckPartMet(pm,...)`, `PartMetVerify(pm,...)` (and lowercase `verifyPartMet`/`partMetVerify`) were removed from `partverify.go`; their behaviour remains reachable via the non-colliding `PartVerify`/`ValidatePartMet`/etc. aliases, and `partverify_test.go` was updated to call `PartVerify`. The new API keeps the existing `PartVerifyResult`-based helper intact for callers that want the richer result.

- This cycle (brief "Waiting for the harness dry-run to finish", 2026-11-23): the selection produced a non-actionable brief with no concrete scope/files. The pending manual dry-run proposed an ed2k C2C peer-connection slice, but that work is already landed (`internal/engine/ed2k/peerconn.go`, `DialPeer`). No code changes were made; all verify gates pass on the unchanged tree. Out of scope: implementing any new slice from the stale dry-run proposal.

- This cycle (brief "Waiting for the harness dry-run to finish"): the dry-run selection finished and returned WAIT because of the pending, unmerged PR #90 ("Make the Web UI Transfers panel live from existing jobs data"); no next task is independent of it yet. No code changes were made. All verify gates (build, vet, test -race, CGO_ENABLED=0 build, SPDX, module path, canary) pass on the unchanged tree. Out of scope: merging PR #90 (maintainer's call), implementing any further P6 slice until #90 lands, and all "Later, unsequenced" items.

### P4 ed2k server-side incoming connection dispatch (serveraccept.go)

Added `internal/engine/ed2k/serveraccept.go` exposing `ServeAcceptConn`/`HandleAcceptConn`/`AcceptConn` (plus `ServeAccept`/`HandleAccept`/`Accept`, lowercase aliases and IO variants) and `serveAcceptConn`. It performs the OP_HELLO/OP_HELLOANSWER handshake, then dispatches OP_FILEREQUEST to file-request handling (OP_FILEREQANSWER/OP_FILENOTFOUND) and OP_REQUESTPARTS to transfer handling (OP_SENDINGPART with caller-supplied source bytes), granting OP_QUEUEREQUEST with OP_STARTUPLOAD. The listener loop in `internal/engine/ed2k/engine.go` now hands each accepted `net.Conn` to `ServeAcceptConn` in a per-connection goroutine instead of closing it. In-process round trip covered by `serveraccept_test.go`.

Out of scope per brief: obfuscation wiring into the inbound path, file I/O / `.part.met` writing, queue scheduling beyond the existing grant, AICH verification, daemon/RPC/store/config wiring, canonical-block integration, and any P5/swarm changes.

### P5 eDonkey2000 engine adapter (first slice)
Added `internal/engine/ed2k/swarmadapter.go` with `Adapter`/`SwarmAdapter` (plus aliases) wrapping `*ed2k.RangeMap` plus `*swarm.Swarm`/`*scheduler.Scheduler`, translating parts↔canonical blocks, thread-safe verified-part tracking, and `Lease`/`Complete`/`IsComplete` hooks. Default part size 9728000 bytes. Tests in `swarmadapter_test.go`. Out of scope: daemon/RPC/store/config wiring, persistence, real transfers, Level 2 scheduling, `.part.met`/AICH wiring.

### P4 netns-gated amuled oracle test (oracle_amuled_netns_test.go)

Added `internal/engine/ed2k/oracle_amuled_netns_test.go` with `TestAmuledNetnsOracle`, env-gated on `AMULED_BIN` plus root/CAP_SYS_ADMIN and a working `ip netns` (functional probe). It stages the binary, builds an isolated namespace with loopback + veth pair, seeds a file in amuled, runs amuled inside the namespace, and runs a Sharza Engine against it over the veth link, verifying downloaded bytes. No production code changes. End-to-end could not be exercised on this host (no privilege/user namespaces); skip path verified.

### P4 ed2k in-process exchange slice (exchange_test.go)

Added `internal/engine/ed2k/exchange_test.go` with `TestExchangeDataVerifies` and
`TestExchangeDataNotFound`, pairing `ServeTransferConn` (listener) with
`DialDownload` (dialer) over real TCP. To make the two composable,
`serveTransferConn` gained minimal, additive handling: it now answers
`OP_QUEUEREQUEST` with `OP_STARTUPLOAD`, clamps a request's `bis` to the
available source length, returns an empty terminal `OP_SENDINGPART` when the
requested offset is at/past end-of-data, and only returns after the final
chunk (continuing to serve subsequent requests otherwise). No opcode/layout,
block-map, or PartMet semantics changed. Serving-side queue *scheduling*
remains out of scope; only the grant needed for the exchange is emitted.

### P1 Gnutella push: slice landed

Added push-assisted download path in `internal/engine/gnutella`: PUSH codec already existed; `peer.go` now dispatches inbound `MsgPush` to `Options.OnPush`; `engine.go` adds `Engine.FetchViaPush` (direct attempt, then PUSH on a delivering peer connection, accept on a callback listener, transfer over it via `Downloader.FetchWithClient`). Oracle leg (gtk-gnutella) skipped, not passed: no root here.

### P6 human gate: decision posted, cycle stopped

This cycle selected P6 (Desktop GUI and per-job VPN), which is marked `human-gate: true`
in `docs/ROADMAP.md`. Per `/next-task` rule 1, no code was started. The maintainer
decision question (approve P6 and implicitly un-defer P2's VPN work, or decline) was
posted via ntfy to the sharza topic on 2026-11-29. The cycle stops here; the next
runnable item only appears once that decision lands. Out of scope this cycle:
implementing any P6 code, un-deferring P2, and all "Later, unsequenced" items.

### P6 Web UI: Transfers panel live slice

Made the Transfers panel render from the already-fetched `jobs` array (id, name,
state, progress, verified) with an honest empty state, and dropped stale phase
references from the Search and Peers placeholders. Out of scope: Search and Peers
panels beyond honest placeholder text (no search/peer RPC exists yet), new RPC
methods, engine wiring.

### G2 KHL / `ukhl:` endpoints: URI form accepted, config still rejects it

`ParseKHLEndpoint` in `internal/engine/gnutella/khl.go` turns a Shareaza
`ukhl:host[:port]` URI (scheme case-insensitive, port defaulting to 6346) or a
bare host:port into the UDP address the KHLR query goes to. `khlLoop` resolves
every `Options.KHLHosts` entry through it, so the engine accepts the URI form.
The KHL wire parser (`ParseKHLAnswer`), the loopback filter on returned hosts,
and the engine dial path were already in place from earlier cycles.

**Follow-up 2026-12-26: config now accepts the `ukhl:` form.** `gnutella_khl_hosts`
entries in the `ukhl:host[:port]` form are validated by the engine's
`ParseKHLEndpoint` (imported from `internal/config`, which creates no cycle), so
config and the `khlLoop` dial path share one parser. Bare `host:port` entries keep
the peer-list rule, so a portless bare host is still rejected. A `://` URL-shaped
entry such as `http://host:6346` is now rejected by name, because it previously
passed the host:port check and would have been dialled as a mangled host. Side
effect to know: `sharza-ctl` now links the gnutella engine package through config
(stdlib only, still cgo-free).

Left open, each a maintainer or follow-up decision:

- The brief described KHL as "line formats". KHL is a binary G2 packet exchange
  (KHLR request, KHLA answer), not text lines. The tests cover the packet forms
  Shareaza's `DiscoveryServices.cpp` and `G2Packet.h` describe, not a live
  answer. Live verification against a 2026 `ukhl:` endpoint has not been done.
- `U|` URL polling and default KHL endpoints stay out of scope, as before.

### RPC surface changes approved (2026-12-26)

The maintainer approved the RPC change required for job pause, resume and remove
in the web UI and CLI, and lifted the RPC human gate going forward: there are
no external clients depending on the RPC yet. `docs/ROADMAP.md`,
`.opencode/command/next-task.md` and `harness/README.md` were updated so
selection no longer stops at RPC surface changes.

### P1 explicit unverified job state (UI and RPC)

`sharza.jobs.list` now returns a `verification` field per job (`verified` or
`unverified`), derived by `verificationOf` in `internal/supervisor/verify.go`
from the job's sources, not from the stored flag alone. The Transfers table
renders `verified` or an explicit `unverified` in the warn colour, instead of
`yes`/`no`. The stored `verified` field is unchanged. The scheduler does not
read it, so nothing downstream changed.

Left open, each out of scope for this slice:

- ~~`cmd/sharza-ctl` still prints `verified: yes/no`~~ Resolved below, in the
  CLI slice.
- ~~The scheduler does not yet check verification before trusting a Gnutella-only
  job's blocks~~ Resolved in the swarm trust-gate slice below.
- No oracle check. `gtk-gnutella` is not installed on this host, and the
  supervisor state is not a wire-protocol behaviour, so there was nothing for an
  oracle to compare.

### P1 explicit unverified job state: CLI half

`sharza-ctl jobs` now decodes `sharza.jobs.list` as `[]supervisor.JobView` and
prints the supervisor's `verification` value (`verified` or `unverified`) in
the VERIFIED column, instead of `yes`/`no` derived from the stored flag. The
add path's note now reads "this job is unverified, because it has no content
hash to check against". `-json jobs` also gains the `verification` field,
which it previously dropped because it decoded the stored `store.Job`. The RPC
shape and the stored `verified` field are unchanged. Covered by
`TestSharzaCtlLabelsUnverifiedJob`, which runs the real binary against a
Gnutella-only job and a BitTorrent job. A mutation that prints the stored flag
turns it red.

Left open, each out of scope for this slice:

- Web UI: unchanged here, already on `verification`.
- Scheduler gating on Gnutella-only jobs: still not read, per the brief.
- Default `gnutella_caches` and live `ukhl:` verification: maintainer decisions,
  still open.
- ROADMAP's "active item" line still names bootstrap as the active P1 item,
  though bootstrap is largely landed. The maintainer should record which P1
  bullets remain.

### Gnutella browse: gtk-gnutella oracle passes after two fixes (2026-12-26)

`TestGTK_GnutellaBrowseOracle` ran against gtk-gnutella 1.3.2-31 (the binary
that passed the search and download oracle, at `~/Projects/sharza-references/
gtk-gnutella/src/gtk-gnutella`). Both subtests, `BrowseHost` and `Browse`,
report `--- PASS`, not SKIP. Each seeds two files and checks their names and
sizes in the returned list. Each runs `--topless` in an isolated
`GTK_GNUTELLA_DIR`, with `browse_host_enabled = TRUE` (the default is FALSE,
so the instance would refuse every browse), `max_ultrapeers = 0`, and
`force_local_ip` on loopback.

What gtk-gnutella does, read from its source and then confirmed by probe:

- `/gnutella/browse/v1` is answered with **400**. gtk routes `/gnutella/...` to
  its push-proxy parser. **The legacy `/` fallback was exercised**: the probe
  logs the v1 status, and `BrowseHost`'s body came from `/`.
- Browse is served only at the exact request URI `/` (`uploads.c`).
- Browses from one IP are throttled to one per hour (`BROWSING_THRESH`). A
  second `/` browse gets **429 "Cannot Browse Too Often"**, which the oracle
  logs. So each browse runs in a fresh instance.

Two mismatches surfaced and were fixed:

1. **The QUERYHIT codec did not skip extension blocks.** Each hit is index,
   size, a NUL-terminated name, then a NUL-terminated extension block. gtk
   writes a `urn:sha1:...` URN with binary data there for every hit. The decoder
   read the next hit's header as a name, so a multi-hit packet garbled its
   second file. Single-hit packets parsed by accident, which is why the search
   oracle passed. `DecodeQueryHit` now consumes the block and refuses one with no
   terminator. `EncodeQueryHit` writes an empty block as well, so the records
   Sharza sends in answer to queries (`peer.go`) have the same shape. The codec is
   shared, so Search benefits too. Scripted tests:
   `TestDecodeQueryHitSkipsExtensionBlocks`,
   `TestDecodeQueryHitMissingExtensionTerminator`,
   `TestEncodeQueryHitWritesExtensionBlock`. All three were red before the fix.
2. **`BrowseHost` returned a deflate body undecoded.** It sends
   `Accept-Encoding: deflate`, which the existing test pins. gtk then answers
   `Content-Encoding: deflate` with a zlib body. `BrowseHost` returned those
   wire bytes and dropped the header, so its caller had no way to decode them.
   `browseOnce` now inflates a deflate body with the existing `inflateReader`
   (zlib or raw), and the package doc says so. This changes the old "verbatim"
   promise for compressed bodies only. Scripted test
   `TestBrowseHostInflatesDeflateBody` (zlib and raw) was red before the fix.

Mutation checks:

- Size assertion in the oracle set to `+1`: both subtests go red. Reverted.
- Path order swapped to `/` first: **the oracle stays green**, because gtk
  refuses v1 either way and the `/` answer is the same. `TestBrowseHostFallbackToRoot`
  goes red instead. So path order is guarded by the scripted tests, not the
  oracle. Reverted.

Left open, each for the maintainer or a follow-up:

- **Encoder change not checked against gtk as a responder.** The oracle only
  exercises gtk as the answering side for our outbound browse and search. The
  new encoder output (empty extension block after each name) is the spec form,
  but no oracle run has had gtk decode a hit that Sharza answered. A live
  query-answer oracle would close this.
- **Strict extension terminator.** A peer that omits the extension block
  entirely is now refused where it was parsed before. The spec makes the block
  mandatory, and gtk always sends one, but a non-conforming peer would now lose
  its hits.
- **`BrowseHost` mode 0 (`text/xml`) gets 406** from gtk, which treats only
  `*/*`, `text/html` and `text/*` as HTML. No production caller uses mode 0. The
  decision is whether to drop it or send `text/html`. Not changed here, because
  the oracle does not exercise it.
- **Mode 2 (`application/x-gnutella2`) is untested** against gtk. gtk's G2
  browse uses a different body (`bh_download.c` G2 path), so `Browse` would not
  parse it, and nothing here claims otherwise.
- **Config key.** The brief names `shared_dirs_paths`. That is the internal
  name. The `config_gnet` key is `shared_dirs`, as the search oracle already
  records.
- **Library scan wait.** It is a fixed 5 s sleep, as in the search oracle. A
  browse consumes the one-per-hour throttle, so readiness cannot be probed with
  a browse. A slow scan would make the test fail, not skip.
- **Out of scope, unchanged:** push (bullet 3), query forwarding and horizon
  routing (bullet 4), Gnutella2 (bullet 5), default `gnutella_caches`, and live
  `ukhl:` verification.

### P1 explicit unverified job: scheduler trust gate (swarm)

`internal/swarm` now refuses to treat Gnutella blocks as verified once the job
has a verifiable source. A network that can verify blocks (`bt`, `ed2k`,
`ed2k2000`) is tracked. While one is tracked, any other network (Gnutella, G2,
unknown names) is refused in three places. `Lease` returns no blocks.
`Complete` and `MarkVerified` return false, store nothing, and do not touch the
canonical map. A refused `Complete` releases only that network's own lease, so a
verifiable network can still take the block. Verified-by-BitTorrent or
verified-by-ed2k blocks are unaffected. Covered by four new tests in
`swarm_test.go` and a rewritten `TestCrossNetworkWholeFileSourceRefused`. That
test used to assert the opposite, that a Gnutella whole-file source completes a
BT/ed2k job, which the brief forbids. Mutation check: forcing the gate off turns
the four new tests red. Reverted.

The gate uses the swarm's own network list, not `verificationOf`. `verificationOf`
is unexported in `internal/supervisor`, which `swarm` cannot import without
inverting layering. The brief also keeps `verify.go` read-only. Nothing in
production feeds the swarm a job's sources yet, so the swarm learns of a
verifiable source only through `New`, `AddNetwork`, or a BT/ed2k lease or
completion.

Left open, each for a later slice:

- **Job-level source declaration.** The first contact with a BT source (magnet
  hash) can happen after Gnutella has already leased or completed blocks. The
  engine wiring must register the job's verifiable sources up front, decided by
  `verificationOf`, before Gnutella contributes. A shared, exported predicate, or
  the supervisor passing the declared sources in, would remove the duplicated
  "which networks verify" list.
- **Pure Gnutella-only swarm is still trusted.** With no verifiable network the
  gate is off, so `Complete("gnutella", ...)` still verifies every block. The
  gnutella whole-file engine adapter tests (`internal/engine/gnutella`) pin that
  behaviour, and the brief forbids changing that package. The architecture says a
  Gnutella-only job cannot be verified, so this needs a maintainer decision and a
  change to those tests. It is pinned by
  `TestGnutellaOnlySwarmUnchangedWithoutVerifiableSource`.
- **Engine adapter still reports completion.** `gnutella.Adapter.Complete` keeps
  its own `completed` flag and reports success even when the swarm refused the
  blocks. The adapter is out of scope, so its return value is not yet honest in
  a gated job.
- **Direct store access bypasses the gate.** `Swarm.BlockStore` is exported, so
  `BlockStore.MarkVerified` and `PutBlock` skip the swarm check. Nothing in the
  tree does this for Gnutella today.
- **Race window.** The gate reads the network list under the swarm lock at each
  call, so a verifiable network tracked concurrently with a Gnutella completion
  can let that one completion through. The brief's tests are sequential.
- **Pre-existing `gofmt` drift in `swarm.go`.** `NewCoordinator` alignment and a
  missing final newline were already there before this slice, so they were not
  reformatted, to keep the diff scoped.
- No oracle check. This is supervisor and scheduler state, not wire behaviour, so
  there is nothing for amuled, gtk-gnutella or a BitTorrent client to compare.
- Out of scope, unchanged: `verified` stored field (still unread by the
  scheduler), Push oracle (bullet 3), query forwarding and horizon routing
  (bullet 4), G2 beyond KHL (bullet 5), default `gnutella_caches`, live `ukhl:`
  verification, and Level 2 leased scheduling.

### BitTorrent upload oracle: Sharza seeds, Transmission leeches (2026-12-29)

`TestTransmissionUploadOracle` (`oracle_transmission_upload_test.go`) runs
`/usr/bin/transmission-daemon` as a leecher against a Sharza `bt` seeder on
loopback, using a 1 MiB single-file torrent from `transmission-create`. Transmission
has DHT, LPD, PEX, uTP and port mapping off, and RPC on loopback. Sharza dials
Transmission's peer port, because Transmission has no CLI for adding peers.
Completion is read from `transmission-remote -l` (100%), the output bytes are
compared to the seed, and the seeder's `BytesWrittenData` must cover the file.
It reports `--- PASS` in about 11 s, also under `-race` with `-count=2`.

Mutation check: the seeder's file was overwritten with inverted bytes after it
announced. Transmission stayed at `0.00%` and the test failed at its 120 s
deadline. The mutation was reverted and the file is clean against the pre-mutation
copy. No production code changed.

Decisions and open points:
- **Reverse direction counted as the exit gate.** The brief reads "completes a
  differential exchange" as needing both directions. This test covers the upload
  leg. Whether the P3 bullet is ticked is still a maintainer call. `ROADMAP.md`
  was not touched.
- **The download oracle is still gated on `TRANSMISSION_BIN`.** The brief asked
  for an env-free upload test, and that one is hard-coded to `/usr/bin`. The
  download test was not edited, so running `TestTransmissionOracle` needs
  `TRANSMISSION_BIN` set to print PASS rather than SKIP.
- **PEX is turned off through `settings.json`.** Transmission has no CLI flag for
  PEX, so the test writes it into the config dir.
- Out of scope, unchanged: per-job rate limits, restart and no-re-download (see
  `TestTorrentSurvivesRestart`), and any RPC, store or web UI change.
- The tree also holds uncommitted edits under `internal/engine/gnutella/` that
  this item did not make. They were left alone.

### BitTorrent download oracle: env-free, runs by default (2026-12-29)

`TestTransmissionOracle` (`oracle_transmission_test.go`) now defaults to
`/usr/bin/transmission-daemon`, the same binary as the upload oracle. `TRANSMISSION_BIN`
still overrides it. The SKIP for a missing or non-executable binary is kept, and the
assertions are unchanged. It reports `--- PASS` in about 10 s with no env set, also
under `-race -count=2`. Sharza leeches from a loopback Transmission seeder with DHT,
LPD and PEX off.

Mutation check: the seed file was overwritten with different bytes after
`transmission-create` hashed the original. The leecher stayed at `bytes=0/27` and the
test failed at its 120 s deadline (`leecher did not complete: context deadline
exceeded`). The mutation was reverted and the file matches the pre-mutation copy.
No production code changed.

Open questions (out of scope for this slice):
- **Download and upload both have oracle evidence now.** The P3 exit-gate box and
  bullets are still unticked in `ROADMAP.md`. Ticking them is the maintainer's call.
- Per-job and global rate limits, magnet and `.torrent` handling, save/resume and
  recheck, and any RPC, store or web UI change are not covered here.
- P1 bullets 4 (query forwarding oracle) and 5 (G2 oracle) are still open in the
  roadmap while P1's exit gate appears met. Raise with the maintainer separately.
- The uncommitted `internal/engine/gnutella/` edits noted above were left alone.

### P1 explicit unverified job: web UI half (2026-12-30)

The RPC field and its derivation (`verificationOf`, CLI half above) were already
in place, but the web layer never reached the browser. `internal/web` decoded
`sharza.jobs.list` into `[]store.Job`, which drops `verification`, on both
`/api/jobs` and the `/api/events` websocket snapshot. Every job therefore read as
unverified in the UI, including BitTorrent jobs. Both decodes now use
`[]supervisor.JobView`. The stored `verified` field and the derivation are
unchanged; no schema or dependency change.

The Transfers panel renders a `verified` or `unverified` badge per job. When any
job is unverified, a one-line note under the table says no verifiable source
exists and that its blocks are not trusted as verified. The Jobs panel still
shows the plain text label; it is not changed.

Covered by `TestJobsEndpointCarriesVerification`,
`TestEventsSnapshotCarriesVerification` and
`TestShellShowsUnverifiedBadgeAndExplanation` in `internal/web/web_test.go`. The
last is a string check on the served page, since the UI has no JS test harness;
the inline script was syntax-checked with `node --check`, not run in a browser.
Mutation checks: forcing `verificationOf` to `unverified` turns the web and
supervisor list tests red; reverting either `[]supervisor.JobView` decode (HTTP or
websocket) turns the matching payload test red. All reverted.

Left open, each out of scope for this slice:

- No browser run of the Transfers panel. A Firefox or Playwright screenshot
  against a live daemon would confirm the layout; it was not done here.
- The ROADMAP bullet "explicit unverified job state" now has its UI, CLI and
  swarm halves, but the bullet is still listed. The maintainer should tick it
  and say which P1 bullets remain.
- Scheduler gating and `gnutella_caches` / live `ukhl:` verification: unchanged.

### P1 unverified job: what the 2026-12-30 verification leaves open

Out of scope for the verification check, and still open:
- **Production source feed to the swarm.** The trust gate fires only once the swarm
  learns of a verifiable source through `New`, `AddNetwork` or a BT/ed2k lease or
  completion. Confirm that a live mixed job reaches the swarm with its BT or ed2k
  source before the P1 exit gate is claimed.
- **Browser run of the Transfers panel.** The UI check is a string match on the served
  HTML. A Firefox or Playwright screenshot against a live daemon is still needed.
- **ROADMAP tick.** The bullet is annotated, not struck, because of the two items above.
  The maintainer decides when to close it.
- **P1 items 4 and 5** (gtk-gnutella relay oracle, G2 TCP and QH2): blocked on the
  maintainer decisions already recorded above. Not touched here.
- **`gh pr list --state open`** returned no output with exit 0 in this run as well. Treated
  as no open PRs, but the maintainer should confirm.

### P1 explicit unverified job: browser check is not a live engine run (2026-12-30)

Out of scope for the browser-evidence slice, and still open:

- **No live transfer behind either job.** `harness/transfers-browser-check.mjs` runs with no
  workers, so neither seeded job leaves `queued`. It proves the stored verification state
  reaches the Transfers panel. It does not prove a Gnutella job downloads or that a BitTorrent
  job's verification is driven by the engine.
- **Dedicated Chrome on port 9223 was not used.** The brief named it, but it was not running.
  The script tries `SHARZA_CDP_URL` first and falls back to a throwaway headless profile. Run it
  once against the dedicated profile to close that point.
- **Firefox MCP not used.** It cannot attach to the default profile (no Marionette flags), as
  recorded in the earlier entries. The Playwright run stands in for it.
- **Mixed-job swarm check and ROADMAP tick.** Unchanged from the entries above. The maintainer
  decides the tick.
- **`gh pr list --state open`** was not re-checked in this cycle. The brief said the maintainer
  should confirm there are no open PRs before the harness opens a branch.

### P3 per-job rate limits: blocked on anacrolix, not implemented (2026-12-31)

Task brief selected P3 per-job rate limits. No code changed. The vendored
`anacrolix/torrent` v1.61.0 has no per-torrent limiter hook:

- Upload pacing reads `c.t.cl.config.UploadRateLimiter` directly
  (`peerconn.go`, `maximumPeerRequestChunkLength`), so it is client-wide.
- Download throttling wraps the peer reader once in `client.go`
  (`newDownloadRateLimitedReader`) before the handshake, so the torrent is not
  known at that point.
- `Callbacks` (`ReadMessage`, `NewPeer`, `PeerConnAdded`) fire after bytes are
  already read, so they cannot pace the read.
- The only per-torrent controls are on/off toggles
  (`DisallowDataDownload`, `DisallowDataUpload`). They are not rate limits.

A real per-job limiter therefore needs one of: a patched or forked anacrolix
(a dependency change, which the brief rules out), or a rewrite of peer I/O
inside `bt`. Either is a maintainer decision. Per-job limits settable through
RPC or the store would also touch the job schema, which is a human gate.

Open questions:
- Approve a forked or patched anacrolix with a per-torrent limiter hook, or
  accept a coarser scheduler-level approach that only toggles data flow?
- Is a per-job limit a schema field (human gate) or only a daemon-wide default?
- The global limits have no caller outside `bt` (`Options` is not populated
  from config or the supervisor), so the global limit is not reachable from the
  daemon yet either.

### P1 explicit unverified job: browser evidence on the dedicated profile (2027-01-01)

Task brief selected the P1 "explicit unverified job state" browser-evidence step. No
code or harness changed. Evidence:

- `SHARZA_CDP_URL=http://127.0.0.1:9223 node harness/transfers-browser-check.mjs` exited 0
  with all 12 checks passing. The run attached to the dedicated Chrome profile
  (`~/.config/playwright-chrome`), not the throwaway headless fallback, and drove a live
  `sharzad` built from the tree.
- The Gnutella-only job rendered the `unverified` badge with the note "this job has no
  verifiable source (Gnutella has no content hash), so its blocks are not trusted as verified".
  The BitTorrent magnet job rendered `verified` with no unverified badge. The API and
  `sharza-ctl jobs` agreed with the DOM. No console or page errors.
- Screenshot of the Transfers panel: `/tmp/opencode/sharza-transfers/transfers-panel.png`
  (not copied into `docs/`; the maintainer can ask for it to be kept).
- Gates run on this tree: `go build ./...`, `go vet ./...`, `go test -count=1 ./...`,
  `go test -race ./...`, the canary `go test -run xxxNONExxx ./...`,
  `CGO_ENABLED=0 go list -deps ./cmd/sharzad` (no cgo), `CGO_ENABLED=0 go build ./...`,
  `go list -m`, and the SPDX header check. All passed.

Environment gotcha found on the way (not fixed in the harness):

- The dedicated Chrome started with the `AGENTS.md` command hung on every screenshot,
  including a bare `about:blank` page (`Page.captureScreenshot` never returned). It worked
  after a restart with `--ozone-platform=x11 --disable-gpu` added. The `AGENTS.md` launch line
  should carry those flags on this host. The harness itself needed no change.

Left open, each out of scope for this slice:

- **Live engine run.** Workers are off, so neither seeded job leaves `queued`. The run proves
  stored verification state reaches the panel. It does not prove a Gnutella job downloads or
  that a BitTorrent job's verification is driven by the engine.
- **Mixed-job swarm check** ("a live mixed job reaches the swarm's trust gate"). Still needs a
  live BT or ed2k source. Separate slice.
- **ROADMAP tick.** The bullet stays annotated, not ticked. The maintainer decides.
- **P1 items 4 and 5** remain blocked on the maintainer decisions recorded above.

Open questions:

- Keep the `transfers-panel.png` screenshot under `docs/` as evidence, or leave it in `/tmp`?
- The Transfers panel's name column shows the job id, not the magnet `dn=` name or the
  Gnutella path. Cosmetic and outside this brief's scope; flag it if it matters for the exit gate.
- `gh pr list --state open` was not re-checked in this cycle. The maintainer should confirm no
  open PRs before the harness opens a branch.
