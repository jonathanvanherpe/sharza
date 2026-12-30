# Sharza development harness

Runs the agentic build loop: pick the next roadmap item, branch, build it with
an agent, verify independently, and open a branch for review.

**The harness never merges to `main`.** Every cycle ends on an
`agent/<task-id>` branch and opens a pull request against `main` for review.
Merging is the maintainer's job. That is the whole reason this is a harness
and not a bot with write access.

## Usage

```sh
node harness/sharza-dev.mjs --dry-run     # plan only, change nothing
node harness/sharza-dev.mjs --once        # one full cycle
node harness/sharza-dev.mjs --status      # show state and cooldowns
node harness/sharza-dev.mjs --task "..."  # skip selection, use this brief
node harness/sharza-dev.mjs --test-notify # send one real notification
```

State lives in `harness/.state/` and is gitignored.

A cycle that hits a provider limit cools that model for six hours, or for the
reset time the provider gives, and the next cycle uses another free model; see
*Model routing* below.

## One cycle

1. **Select.** A strong model runs `/next-task` and returns a brief. If the
   item is `human-gate`, the agent stops instead of building it.
2. **Branch.** `agent/<date>-<slug>` from `origin/main`, so a cycle never
   builds on an unmerged branch and the MR diff stays reviewable.
3. **Build.** A routed model implements the brief in a fresh session. It is
   told not to commit or push.
4. **Verify.** `go build`, `go vet`, `go test` run **by the harness**, not
   taken from the agent's report. An agent that says it verified something is
   a claim, not evidence.
5. **Commit, push, and open a pull request** only if verification passed and
   code changed. The pull request targets `main`, for the maintainer to review
   and merge.

A cycle that fails verification does not commit. It pushes nothing, leaves the
branch for inspection, and notifies. A cycle that changes only documentation
(`.md`, `.mdx`, `.rst`, or anything under `docs/`) is treated the same way:
writing the handoff is not an implementation, so it does not become a PR.

## Pull requests

After a successful push the harness opens a pull request against `main`
(`github.mjs`). It needs a GitHub token in `GITHUB_TOKEN` (or `GH_TOKEN`) with
`pull_requests: write` and `contents: read` on the repository. Without one the
pull request cannot be created; the cycle still pushes its branch and the
notification falls back to a compare URL a human can open. The token is read
from the environment, which the `sharza-dev.service` unit supplies via
`~/.config/opencode/github.env` (`GITHUB_TOKEN=...`).

The title and description describe what was implemented, not the raw selector
brief. The builder ends with `HARNESS_TITLE`, `HARNESS_SUMMARY` and
`HARNESS_FILES` lines; `pr.mjs` uses them for the PR title and "What changed"
section, falling back to the brief's named item and then to the changed code
paths. The brief remains in the body as context. Verification stays in the
harness's own hands: no agent-written claim about passing checks appears in
the PR description.

### Pending pull requests, conflicts, failing checks, and backoff

Open harness PRs are checked through the GitHub REST API, which costs no model
tokens. Before selecting new work, the harness also maintains the pending queue:

- a PR with `mergeable_state=dirty` is treated as conflicted; the harness
  merges `origin/main` into the PR branch, asks an agent to resolve text
  conflicts if needed, verifies, and pushes the PR branch;
- a PR whose head SHA has a failing/timed-out/action-required check run is
  treated as broken; the harness runs an agent on that PR branch to inspect the
  check logs and fix the cause, verifies, and pushes the fix.

It does this one PR at a time and never merges PRs. Each conflict or failing
check gets **one** fix attempt per PR head commit (`attemptedFixes` in state);
it is not retried every cycle. If that attempt cannot fix the problem, it
notifies and leaves the PR for manual review until a new commit lands.

When the selector says `WAIT` (the next roadmap item conflicts with a
pending PR), the harness records `waitFingerprint` (each pending PR's number and
head commit) and `nextPRCheckAt`. While that fingerprint is unchanged, no
selector runs and no model is called. The selector runs again only when a PR is
opened, merged, closed, or gets a new commit, or when the fallback re-check
(`nextPRCheckAt`, 24 hours) passes.

A selector decision brief (`gateUntil`) follows the same rule: it is not
re-asked while the pending PRs are unchanged, with the same 24-hour fallback.

The selector is allowed to start independent work in parallel. Once it has done
so for a given set of pending PRs, `harness/.state/parallel-lock.json` records
the decision (`parallel-allowed`), the PR numbers, and the task/branch that
established it. While **only the same PRs** remain pending, the lock reuses that
decision and skips the independence check; a PR opening, merging, or closing
invalidates the lock and triggers a fresh check. `--status` prints the deferred
check time and lock contents.

## Model routing

`router.mjs` discovers models at runtime via `opencode models`. Once a week the
harness brings its candidate list up to date (`harness/.state/model-list.json`,
seeded from the curated `TIERS`):

- ids OpenCode no longer lists are removed;
- new OpenCode Go and free OpenCode models are added to the end of each tool
  tier, ahead of Google. Proven models stay first, so a new model is only used
  once everything ahead of it is cooling or unavailable. Google and local models
  are never added automatically.

Changes are logged and recorded in state (`lastModelListChanges`). Nothing needs
a human to act on them. A discovery that returns too few models leaves the list
untouched, so a failed lookup cannot empty it.

A new model has not been checked for tool use. If a cycle crashes on a model
without a limit message, that model is cooled for 30 minutes, so it is not
retried every cycle.

Free comes first. OpenCode Go subscription models count as free, as do the
free OpenCode models. Google is the last fallback.

| tier | tools | candidate order |
| --- | --- | --- |
| `strong` | yes | Go models (Haiku 5.5, DeepSeek, MiMo, GLM, GPT), then `opencode/big-pickle`, then free OpenCode models, then Google |
| `fast` | yes | Go models (MiniMax, LongCat, MiMo, DeepSeek, GLM), then free OpenCode models, then Google |
| `local-weak` | **no** | Ollama models |

Which tier is tried first depends on the brief. `classifyDifficulty()` scores
each brief as `easy` or `normal` with a bias toward `normal`: an `easy` cycle
starts at `fast`, a `normal` one starts at `strong`, and both climb only when
the preferred tier is unreachable. The classifier is deliberately conservative
and can be overridden with `SHARZA_DIFFICULTY=easy|normal`.

`local-weak` is marked tool-free on purpose. The local models are weak at tool
use and will report having edited files they never touched. Handing one an
edit task produces a confident, broken result; it is only ever selected for
work routed with `needsTools: false`, where it is preferred because it is free.

### Limits and cooldowns

When a run fails on a limit, the harness records a cooldown in
`harness/.state/cooldowns.json` and the next cycle routes around it. A limit
(429, rate limit, quota, usage limit) cools the model for the reset time the
provider reports (`retry-after`, `try again in`, `resets in`), or **six hours**
when it reports none. A timeout is not a limit and cools for 30 minutes.

A Go limit cools the whole provider (`opencode-go/*`), because the Go allowance
is shared by every Go model. Any other limit cools only the model that failed.
The harness no longer pauses everything on a limit.

When every tool-capable candidate is cooling, the cycle does not start. It
sleeps until the first cooldown ends, with no model calls, and notifies once.
Routing happens before the branch is created, so a waiting cycle leaves no
empty branch behind. If no candidate is cooling and none is reachable, the
harness notifies urgently and stops, as before.

`--status` shows the cooldowns and any debounce in progress.

## Permissions

The agent runs with `opencode run --auto` from the repository working
directory (V2 uses `cwd` as the project location; do not pass the removed V1
`--dir` flag). `--auto` approves anything *not explicitly denied*. The denials
in `opencode.json` are therefore the real safety boundary, not the flag. They
cover `sudo`, forced pushes, pushes to `main`, `rm -rf` of the repo or home,
`dd`, `mkfs`, piping curl into a shell, and service stop/restart/disable.

Outside that, edits, builds, tests and pushes to `agent/*` branches are all
allowed unattended, because an agent that stops to ask about every file write
is not worth running.

## Stuck-state guards

Two guards keep a branch mishap from turning into a silent, days-long stall:

- Before committing, `sharza-dev.mjs` checks that the checkout is still on the
  cycle's own `agent/*` branch (`checkCycleBranch`). If another command switched
  branches while the agent ran, the cycle refuses to commit, notifies, and
  exits non-zero. The loop's reset cleans up the uncommitted work.
- If `sharza-dev-loop.sh` cannot fast-forward local `main` from `origin/main`,
  it sends one high-priority ntfy alert with the git error and recovery steps,
  then backs off. Repeats with the same error do not re-notify.

**Stop `sharza-dev.service` before doing manual git operations in this repo.**
The loop runs `git checkout -f -q main` and `git clean -fdq` between cycles,
which discards uncommitted edits and untracked files.

## IPv4

`ntfy.mjs` uses `node:http` with an IPv4-pinned DNS lookup rather than
`fetch`. This host has no global IPv6 route, and Node's fetch/undici turns the
resulting IPv6 `ENETUNREACH` into an `AggregateError [ETIMEDOUT]` for the whole
request against a dual-stack host. That silently ate an earlier notification.
Keep the custom lookup if this file is edited.

## Human gates

These stop and ask via ntfy rather than proceeding:

- network namespaces and other privileged code
- new dependencies and any licence change
- SQLite schema migrations

RPC surface changes are allowed: no external clients depend on the RPC yet
(maintainer decision 2026-12-26).

When `/next-task` returns a decision brief (`Result: WAIT`, `Decision needed
from you`) instead of an implementation brief, the harness stops before
branching, notifies with the reason and what to do, and does not ask again
while the pending PRs are unchanged (`gateUntil` and `gateFingerprint` in state,
re-check after 24 hours at the latest). If a cycle
still fails, the notification includes the agent's own explanation of why no
work landed plus a concrete next step (`diagnostics.mjs`), with a deep link to
the session. Ready-for-review notifications link to the pull request when one
exists; pings that need an answer from you link to the session instead.

The SQLite driver (`modernc.org/sqlite`) is currently the open gate. `P0` uses
a dependency-free JSON store so the control plane could be proven without it;
swap in the SQLite implementation behind the same `store.Store` interface once
the dependency is approved.

## Files

- `sharza-dev.mjs` — the cycle
- `sharza-dev.test.mjs` — guards the commit-step branch check
- `loop.test.mjs` — guards the loop's stuck-fast-forward alert
- `router.mjs` — model discovery and routing
- `pr.mjs` — code-change detection and human-readable PR titles/bodies
- `pr.test.mjs` — guards the docs-only rule and the title fallback
- `pending.mjs` — pending-PR fingerprint, WAIT hold and parallel-work lock
- `pending.test.mjs` — guards the WAIT hold, fingerprint and lock invalidation
- `diagnostics.mjs` — decision-brief detection and actionable failure messages
- `diagnostics.test.mjs` — guards the explanation and next-step wording
- `ntfy.mjs` — notifications, IPv4-pinned
- `github.mjs` — opens the pull request, IPv4-pinned
