// SPDX-License-Identifier: GPL-3.0-or-later
//
// sharza-dev.mjs - the agentic development loop.
//
// One cycle:
//   1. Ask a strong model to pick the next roadmap item (/next-task).
//   2. Branch agent/<task-id> from main.
//   3. Run an agent on it in a fresh opencode session.
//   4. Verify with /verify.
//   5. Commit, push, open a pull request only if code changed.
//
// It never merges to main. That is the maintainer's call, and the only thing
// separating this from an agent with commit access to a branch you care about.
//
// Usage:
//   node harness/sharza-dev.mjs --once          run exactly one cycle
//   node harness/sharza-dev.mjs --dry-run       plan only, change nothing
//   node harness/sharza-dev.mjs --status        show state, change nothing
//   node harness/sharza-dev.mjs --task "..."    skip selection, use this
//   node harness/sharza-dev.mjs --test-notify   send one real notification

import { execFile, execFileSync, spawn } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { notify, sleep } from "./ntfy.mjs";
import {
  route,
  reportCooldown,
  cooledDown,
  cooldownEndsAt,
  recordCooldown,
  toolCandidates,
  classifyDifficulty,
  resourceExhaustion,
  discoverModels,
  refreshModelList,
} from "./router.mjs";
import { createPullRequest, parseRemote, compareUrl, resolveGitHubToken, pullRequestState, assignPullRequest, failingChecks } from "./github.mjs";
import {
  changedPaths,
  parseImplementationReport,
  humanReadableTitle,
  buildPrBody,
} from "./pr.mjs";
import {
  RECHECK_MS,
  prSetKey,
  prFingerprint,
  isStillWaiting,
  attemptKey,
  lockMatchesPRs,
  loadParallelLock,
  writeParallelLock,
  clearParallelLock,
} from "./pending.mjs";
import {
  detectDecisionBrief,
  buildFailureMessage,
  buildDecisionMessage,
  notificationLink,
} from "./diagnostics.mjs";

const exec = promisify(execFile);

const MODEL_LIST_CHECK_MS = 7 * 24 * 60 * 60_000;

/** Keep the most recent fix attempts so the state file stays small. */
function capAttempts(attempts) {
  return Object.fromEntries(Object.entries(attempts).slice(-50));
}

/**
 * Once a week, bring the candidate list up to date with what OpenCode reports:
 * drop ids that are gone, add new free and Go models behind the proven ones.
 * Changes are logged and kept in state (`lastModelListChanges`); nothing needs
 * a human to act on them.
 */
async function weeklyModelListCheck(state, dryRun) {
  const last = Date.parse(state.modelListCheckedAt ?? "");
  if (Number.isFinite(last) && Date.now() - last < MODEL_LIST_CHECK_MS) return;

  const discovered = await discoverModels();
  if (discovered.length === 0) return;
  if (dryRun) {
    console.log("model list check is due; a dry run does not update it");
    return;
  }
  const { skipped, added, removed } = refreshModelList(discovered);
  if (skipped) return;
  const changes = { added, removed, at: new Date().toISOString() };
  if (added.length > 0 || removed.length > 0) {
    console.log(
      `model list updated: added ${added.join(", ") || "none"}; ` +
        `removed ${removed.join(", ") || "none"}`,
    );
  }
  saveState({ ...loadState(), modelListCheckedAt: changes.at, lastModelListChanges: changes });
}

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const STATE_DIR = path.join(REPO, "harness", ".state");
const STATE_FILE = path.join(STATE_DIR, "state.json");

/**
 * Locate the Go toolchain.
 *
 * `go` is not on PATH in a non-interactive shell here: the toolchain lives in
 * ~/sdk/go/bin and is only exported by an interactive zshrc. A harness that
 * shells out to a bare `go` fails its own gate for a reason that has nothing
 * to do with the code under test, which is exactly the kind of false failure
 * that trains a human to ignore the gate.
 */
function resolveGo() {
  const home = process.env.HOME ?? "";
  const candidates = [
    process.env.GO,
    process.env.GOROOT ? path.join(process.env.GOROOT, "bin", "go") : null,
    path.join(home, "sdk", "go", "bin", "go"),
    "/usr/local/go/bin/go",
    "/usr/bin/go",
  ].filter(Boolean);

  for (const candidate of candidates) {
    try {
      execFileSync(candidate, ["version"], { stdio: "ignore", timeout: 20_000 });
      return candidate;
    } catch {
      // Keep looking.
    }
  }
  try {
    // Last resort: maybe it is on PATH after all.
    execFileSync("go", ["version"], { stdio: "ignore", timeout: 20_000 });
    return "go";
  } catch {
    return null;
  }
}

const GO = resolveGo();

/**
 * The verify gate. A cycle that fails here does not commit.
 *
 * SPDX and the cgo-free cross-compile are included because both are cheap and
 * both are easy to regress silently: a `require` line looks like a normal
 * edit, and `runtime/cgo` only shows up in a dependency listing nobody reads.
 */
const VERIFY_COMMANDS = GO
  ? [
      { cmd: GO, args: ["build", "./..."], label: "build" },
      { cmd: GO, args: ["vet", "./..."], label: "vet" },
      { cmd: GO, args: ["test", "-race", "./...", "-count=1"], label: "test (race)" },
      {
        cmd: GO,
        args: ["build", "./..."],
        label: "build (CGO_ENABLED=0)",
        env: { CGO_ENABLED: "0" },
      },
      {
        cmd: "sh",
        args: [
          "-c",
          'missing=$(find . -name "*.go" -not -path "./harness/*" -print0 | xargs -0 -I{} ' +
            'head -1 "{}" | grep -L "SPDX-License-Identifier: GPL-3.0-or-later" | head -5); ' +
            'if [ -n "$missing" ]; then echo "missing or wrong SPDX header:"; echo "$missing"; exit 1; fi; ' +
            'echo "all .go files carry the SPDX header"',
        ],
        label: "SPDX headers",
      },
    ]
  : [];

async function resolveFailingPR(pr, { remoteInfo, dryRun }) {
  const headRef = pr.headRef ?? "";
  if (!headRef) {
    console.log(`PR #${pr.number} has failing checks but no head ref; skipping`);
    return null;
  }
  const names = (pr.failedChecks ?? []).map((c) => c.name).join(", ") || "checks";
  console.log(`PR #${pr.number} (${headRef}) has failing checks: ${names}; attempting fix before new work`);
  if (dryRun) {
    console.log(`(dry run: would run an agent on ${headRef} to fix failing checks)`);
    return null;
  }
  if (gitSucceeds(["remote", "get-url", "origin"])) {
    git(["fetch", "--quiet", "origin", headRef]);
  }
  git(["checkout", "-B", `fix-checks-${headRef}`, `origin/${headRef}`]);
  try {
    const before = git(["rev-parse", "HEAD"]);
    const picked = await route({ needsTools: true, difficulty: "normal", exclude: await cooledDown() });
    const run = await runAgent({
      model: picked.available ? picked.model : undefined,
      agent: null,
      sessionTitle: `sharza: fix failing checks PR #${pr.number}`,
      timeoutMs: 900_000,
      prompt:
        `Fix the failing checks on PR #${pr.number} (${headRef}).\n\n` +
        `Failing checks: ${names}\n` +
        `PR: ${pr.url ?? ""}\n\n` +
        `Use gh to inspect the failing check logs for this PR/branch (gh run list/view/logs as needed). ` +
        `Make the smallest correct fix, then run the same verify commands as the harness expects: ` +
        `go build ./..., go vet ./..., go test -race ./... -count=1, CGO_ENABLED=0 go build ./..., and the SPDX header check. ` +
        `Do not commit and do not push. End by explaining what failed and what you changed.`,
    });
    const sid = run.sessionID ?? streamSessionID(run.stdout);
    if (!run.ok) return sid;
    const after = git(["rev-parse", "HEAD"]);
    const changed = git(["status", "--porcelain"]).trim();
    if (!changed && after === before) {
      await notify(`Sharza harness saw failing checks on PR #${pr.number} (${names}) but the agent made no changes. Needs a manual fix.`, {
        title: "Sharza harness",
        priority: "high",
        tags: ["warning"],
        url: pr.url,
      });
      return sid;
    }
    // Verify before pushing.
    for (const c of VERIFY_COMMANDS) {
      execFileSync(c.cmd, c.args, { cwd: REPO, stdio: "ignore", timeout: GIT_TIMEOUT, env: { ...process.env, ...(c.env ?? {}) } });
    }
    git(["add", "-A"]);
    git(["commit", "-q", "-m", `Fix failing checks for PR #${pr.number} (${names})`]);
    git(["push", "-q", "origin", `HEAD:${headRef}`]);
    await notify(`Sharza harness pushed a fix for failing checks on PR #${pr.number} (${names}).`, {
      title: "Sharza harness PR checks fixed",
      priority: "default",
      tags: ["white_check_mark"],
      url: pr.url,
    });
    return sid ?? "pushed";
  } catch (e) {
    await notify(`Sharza harness could not auto-fix failing checks on PR #${pr.number} (${names}): ${e.message ?? e}. Needs a manual fix.`, {
      title: "Sharza harness",
      priority: "high",
      tags: ["warning"],
      url: pr.url,
    });
    return null;
  } finally {
    try { git(["checkout", "-q", "main"]); } catch {}
  }
}

async function resolveConflictingPR(pr, { remoteInfo, dryRun }) {
  const headRef = pr.headRef ?? "";
  if (!headRef) {
    console.log(`PR #${pr.number} conflicts but has no head ref; skipping`);
    return null;
  }
  console.log(`PR #${pr.number} (${headRef}) is merge-conflicted with main; attempting to resolve before new work`);
  if (dryRun) {
    console.log(`(dry run: would merge origin/main into ${headRef} and push)`);
    return null;
  }
  if (gitSucceeds(["remote", "get-url", "origin"])) {
    git(["fetch", "--quiet", "origin", "main"]);
    git(["fetch", "--quiet", "origin", headRef]);
  }
  git(["checkout", "-B", `conflict-fix-${headRef}`, `origin/${headRef}`]);
  let needsCommit = false;
  try {
    execFileSync("git", ["merge", "--no-edit", "--no-ff", "origin/main"], {
      cwd: REPO,
      encoding: "utf8",
      timeout: GIT_TIMEOUT,
      stdio: "pipe",
    });
    // Clean merge: git already created the merge commit (--no-edit).
  } catch (e) {
    const out = `${e.stdout ?? ""}\n${e.stderr ?? ""}`;
    const conflicted = out
      .split("\n")
      .map((l) => l.match(/CONFLICT.* in (.+)$/)?.[1])
      .filter(Boolean);
    const unmerged = gitSucceeds(["diff", "--name-only", "--diff-filter=U"])
      ? git(["diff", "--name-only", "--diff-filter=U"]).split("\n").filter(Boolean)
      : [];
    const files = conflicted.length > 0 ? conflicted : unmerged;
    if (files.length === 0) {
      try { git(["merge", "--abort"]); } catch {}
      console.log(`PR #${pr.number}: merge failed but no conflicted files were reported`);
      return null;
    }
    needsCommit = true;
    const diff = git(["diff", "--unified=5", "--", ...files], { timeout: GIT_TIMEOUT });
    const picked = await route({ needsTools: true, difficulty: "normal", exclude: await cooledDown() });
    const conflictAgent = await runAgent({
      model: picked.available ? picked.model : undefined,
      agent: null,
      sessionTitle: `sharza: resolve merge conflict PR #${pr.number}`,
      timeoutMs: 900_000,
      prompt:
        `Resolve the merge conflict in PR #${pr.number} (${headRef}) against origin/main.\n\n` +
        `Conflicted files: ${files.join(", ")}\n\n` +
        `The conflicted diff is:\n${diff.slice(0, 12000)}\n\n` +
        `Edit the conflicted files to a correct merged result. Keep both sides' intent where possible; ` +
        `prefer the PR's change when it conflicts with unrelated refactors. ` +
        `Do not run tests, do not commit, do not push. End by listing the files you changed.`,
    });
    if (!conflictAgent.ok) {
      try { git(["merge", "--abort"]); } catch {}
      return conflictAgent.sessionID ?? streamSessionID(conflictAgent.stdout);
    }
  }
  // Verify before pushing the resolved merge.
  let verifyOk = true;
  for (const c of VERIFY_COMMANDS) {
    try {
      execFileSync(c.cmd, c.args, { cwd: REPO, stdio: "ignore", timeout: GIT_TIMEOUT, env: { ...process.env, ...(c.env ?? {}) } });
    } catch {
      verifyOk = false;
      break;
    }
  }
  if (!verifyOk) {
    try { git(["merge", "--abort"]); } catch {}
    await notify(`Sharza harness could not auto-resolve merge conflict in PR #${pr.number} (${headRef}): merged result failed verification. Needs a manual fix.`, {
      title: "Sharza harness",
      priority: "high",
      tags: ["warning"],
      url: pr.url,
    });
    return null;
  }
  try {
    git(["add", "-A"]);
    if (needsCommit) git(["commit", "-q", "--no-edit"]);
    git(["push", "-q", "origin", `HEAD:${headRef}`]);
    await notify(`Sharza harness resolved a merge conflict in PR #${pr.number} and pushed ${headRef}.`, {
      title: "Sharza harness PR conflict resolved",
      priority: "default",
      tags: ["white_check_mark"],
      url: pr.url,
    });
    return "pushed";
  } catch (e) {
    await notify(`Sharza harness fixed the merge conflict for PR #${pr.number} locally but could not push ${headRef}: ${e.message ?? e}.`, {
      title: "Sharza harness",
      priority: "high",
      tags: ["warning"],
      url: pr.url,
    });
    return null;
  } finally {
    try { git(["checkout", "-q", "main"]); } catch {}
  }
}

if (!GO) {
  console.error(
    "FATAL: no Go toolchain found. Looked at $GO, $GOROOT/bin, ~/sdk/go/bin, " +
      "/usr/local/go/bin and /usr/bin. Install Go or set $GO.",
  );
  process.exit(1);
}

const GIT_TIMEOUT = 120_000;

function loadState() {
  try {
    return JSON.parse(readFileSync(STATE_FILE, "utf8"));
  } catch {
    return { cycles: 0, lastTask: null, lastResult: null, history: [] };
  }
}

function saveState(state) {
  mkdirSync(STATE_DIR, { recursive: true });
  writeFileSync(STATE_FILE, `${JSON.stringify(state, null, 2)}\n`);
}

function git(args, opts = {}) {
  return execFileSync("git", args, {
    cwd: REPO,
    encoding: "utf8",
    timeout: GIT_TIMEOUT,
    ...opts,
  }).trim();
}

/** Run git, returning whether it succeeded instead of throwing. */
function gitSucceeds(args) {
  try {
    execFileSync("git", args, { cwd: REPO, stdio: "ignore", timeout: GIT_TIMEOUT });
    return true;
  } catch {
    return false;
  }
}

/**
 * Guard the commit step against landing a cycle on the wrong branch.
 *
 * The cycle creates its agent branch up front, but the agent runs for up to
 * two hours. If something switches branches in that window (for example a
 * manual `git checkout main`), committing without checking would put the
 * verified work on main while `git push -u origin <branch>` pushes an
 * untouched ref and PR creation fails with a misleading Validation Failed.
 * Returns null when it is safe to commit, otherwise the reason to refuse.
 */
export function checkCycleBranch(currentBranch, expectedBranch) {
  if (currentBranch !== expectedBranch) {
    return `refusing to commit: expected branch ${expectedBranch}, on ${currentBranch || "(detached HEAD)"}`;
  }
  if (currentBranch === "main") {
    return "refusing to commit: the harness never commits on main";
  }
  return null;
}

function taskId() {
  // Date-based so branches sort chronologically in git log --oneline.
  const d = new Date();
  const stamp = [
    d.getFullYear(),
    String(d.getMonth() + 1).padStart(2, "0"),
    String(d.getDate()).padStart(2, "0"),
  ].join("");
  return `${stamp}-${Math.random().toString(36).slice(2, 7)}`;
}

function slugify(text, max = 40) {
  return (
    text
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, max) || "task"
  );
}

/**
 * Run opencode non-interactively and capture its JSON event stream.
 *
 * --auto auto-approves anything not explicitly denied, so the permission
 * denials in opencode.json are the real safety boundary, not the --auto
 * flag. That is the whole reason the denials there are exhaustive.
 */
function runAgent({ model, agent, prompt, sessionTitle, timeoutMs }) {
  const args = [
    "run",
    "--format", "json",
    "--auto",
    "--title", sessionTitle,
  ];
  if (model) args.push("--model", model);
  if (agent) args.push("--agent", agent);
  args.push(prompt);

  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn("opencode", args, {
      // OpenCode V2 uses the process working directory as the project
      // location; the V1 `--dir` flag is no longer accepted.
      cwd: REPO,
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });

    // An agent that hangs is a failed cycle, not a cycle that never ends.
    const killer = setTimeout(() => {
      stderr += `\n[harness] timed out after ${timeoutMs}ms, killing agent\n`;
      child.kill("SIGKILL");
    }, timeoutMs);

    child.on("error", (err) => {
      clearTimeout(killer);
      resolve({
        ok: false,
        exitCode: null,
        stdout,
        stderr: stderr || err.message,
        sessionID: streamSessionID(stdout),
        durationMs: Date.now() - started,
      });
    });

    child.on("close", (code) => {
      clearTimeout(killer);
      resolve({
        ok: code === 0,
        exitCode: code,
        stdout,
        stderr,
        sessionID: streamSessionID(stdout),
        durationMs: Date.now() - started,
      });
    });
  });
}

/** Extract the assistant's final text from opencode's JSON event stream. */
function lastAssistantText(stdout) {
  let text = "";
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    let ev;
    try {
      ev = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const part = ev.part ?? ev.properties?.part ?? ev;
    if (part?.type === "text" && typeof part.text === "string") {
      text = part.text;
    }
  }
  return text;
}

/**
 * The session id opencode reports on every event of its JSON stream.
 *
 * Every event carries it, including the first `step_start`, which is emitted
 * before the first model call. That matters for the failure paths: the run
 * that could not select a task is exactly the one worth opening from the
 * notification, and it produced no assistant text to find it by. Reading it
 * from the stream costs nothing and avoids a second lookup against the server.
 *
 * Exported for tests; `sharza-dev.mjs` is the only caller in production.
 */
export function streamSessionID(stdout) {
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    let ev;
    try {
      ev = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const id = ev.sessionID ?? ev.properties?.sessionID ?? ev.part?.sessionID;
    if (typeof id === "string" && id.startsWith("ses")) return id;
  }
  return null;
}

/**
 * Deep link into a session in OpenCode Mobile.
 *
 * Same format the job-search harness sends (`opencodemobile://session/<id>` with
 * the project directory as a query parameter); expo-router treats everything
 * after the scheme as the route path, so "session" lands in the host position
 * and the id in the path, routing to the app's session screen. `APP_SCHEME`
 * is overridable for the same reason it is there: so a test or a different
 * client can point somewhere else without editing this file.
 *
 * Returns undefined when the id is unknown, because ntfy would otherwise send
 * a Click that opens the app at nothing.
 */
export function appDeepLink(sessionID) {
  if (!sessionID) return undefined;
  const scheme = process.env.APP_SCHEME ?? "opencodemobile://";
  const id = encodeURIComponent(sessionID);
  const project = encodeURIComponent(REPO);
  return `${scheme}session/${id}?project=${project}`;
}

async function verifyGate() {
  const results = [];
  for (const { cmd, args, label, env } of VERIFY_COMMANDS) {
    try {
      await exec(cmd, args, {
        cwd: REPO,
        timeout: 900_000,
        maxBuffer: 64 * 1024 * 1024,
        ...(env ? { env: { ...process.env, ...env } } : {}),
      });
      results.push({ label, ok: true });
    } catch (err) {
      results.push({
        label,
        ok: false,
        detail: (err.stderr ?? err.message ?? "").toString().slice(0, 4000),
      });
    }
  }
  return results;
}

async function main(argv) {
  const args = new Set(argv.filter((a) => a.startsWith("--")));
  const valueOf = (name) => {
    const hit = argv.find((a) => a.startsWith(`--${name}=`));
    return hit ? hit.slice(name.length + 3) : null;
  };

  let state = loadState();
  const pendingPRs = Array.isArray(state.pendingPRs) ? [...state.pendingPRs] : [];

  if (args.has("--test-notify")) {
    const res = await notify("Sharza harness test notification. Nothing to do.", {
      priority: "low",
      tags: ["white_check_mark"],
    });
    console.log(res.ok ? "notification sent" : `notification failed: ${res.error}`);
    return res.ok ? 0 : 1;
  }

  if (args.has("--status")) {
    console.log(JSON.stringify(state, null, 2));
    const cooldown = await cooledDown();
    if (cooldown.length > 0) console.log(`in cooldown: ${cooldown.join(", ")}`);
    const checkAt = Date.parse(state.nextPRCheckAt ?? "");
    if (Number.isFinite(checkAt) && checkAt > Date.now()) {
      console.log(
        `pending PR check deferred until ${new Date(checkAt).toISOString()} ` +
          `(${Math.round((checkAt - Date.now()) / 60000)}m left)`,
      );
    }
    const lock = loadParallelLock();
    if (lock) {
      console.log(
        `parallel decision lock: ${lock.decision} for PRs #${(lock.pendingPRs ?? []).join(", #")} ` +
          `(recorded ${lock.at})`,
      );
    }
    const gateAt = Date.parse(state.gateUntil ?? "");
    if (Number.isFinite(gateAt) && gateAt > Date.now()) {
      console.log(
        `waiting for a maintainer decision until ${new Date(gateAt).toISOString()} ` +
          `(${Math.round((gateAt - Date.now()) / 60000)}m left)`,
      );
    }
    return 0;
  }

  const dryRun = args.has("--dry-run");
  const forcedTask = valueOf("task");

  await weeklyModelListCheck(state, dryRun);

  const token = resolveGitHubToken();
  let remoteInfo = null;
  if (gitSucceeds(["remote", "get-url", "origin"])) {
    remoteInfo = parseRemote(git(["remote", "get-url", "origin"]));
  }

  // Refresh pending PR state: drop merged/closed ones. This is a GitHub REST
  // call, never a model call, so checking PR status costs no tokens.
  const prKeyBefore = prSetKey(pendingPRs);
  const conflictedPRs = [];
  const failingPRs = [];
  if (remoteInfo && token && pendingPRs.length > 0) {
    const stillOpen = [];
    for (const pr of pendingPRs) {
      const st = await pullRequestState({
        owner: remoteInfo.owner,
        repo: remoteInfo.repo,
        number: pr.number,
        token,
      });
      if (st.merged) {
        // Silently drop merged PRs from pending state; no notification.
      } else if (st.state === "closed") {
        // Silently drop closed PRs from pending state; no notification.
      } else {
        const merged = { ...pr, ...st };
        stillOpen.push(merged);
        if (st.mergeableState === "dirty") conflictedPRs.push(merged);
        else if (merged.headSha) {
          const failed = await failingChecks({ owner: remoteInfo.owner, repo: remoteInfo.repo, ref: merged.headSha, token });
          if (failed && failed.length > 0) failingPRs.push({ ...merged, failedChecks: failed });
        }
      }
    }
    if (stillOpen.length !== pendingPRs.length || conflictedPRs.length > 0 || failingPRs.length > 0) {
      pendingPRs.length = 0;
      pendingPRs.push(...stillOpen);
    }
  }

  // A change in the set of pending PRs invalidates both the backoff and the
  // cached parallel-work lock: a fresh independence decision is required.
  if (prSetKey(pendingPRs) !== prKeyBefore) {
    clearParallelLock();
    state = { ...loadState(), pendingPRs, nextPRCheckAt: null, waitFingerprint: null, gateUntil: null, gateFingerprint: null };
    saveState(state);
    console.log(
      `pending PR set changed (${prKeyBefore || "none"} -> ${prSetKey(pendingPRs) || "none"}); ` +
        "reset wait and cleared parallel lock",
    );
  }

  // Conflicting PRs and failing PR checks are maintenance problems, not work
  // to wait behind. Fix them before selecting new work so the queue stays
  // mergeable. Each PR head gets one fix attempt; a PR that still fails after
  // that waits for a new commit instead of spawning a session every cycle.
  const attemptedFixes = { ...(state.attemptedFixes ?? {}) };
  const freshConflicts = conflictedPRs.filter((pr) => !attemptedFixes[attemptKey(pr, "conflict")]);
  if (freshConflicts.length > 0 && !forcedTask) {
    const pr = freshConflicts[0];
    attemptedFixes[attemptKey(pr, "conflict")] = new Date().toISOString();
    const sid = await resolveConflictingPR(pr, { remoteInfo, dryRun });
    const conflictResult = `conflict on PR #${pr.number}; attempted merge-from-main (${sid ? "session " + sid : "no session"})`;
    saveState({ ...loadState(), lastResult: conflictResult, pendingPRs, nextPRCheckAt: null, gateUntil: null, attemptedFixes: capAttempts(attemptedFixes) });
    return 0;
  }
  const freshFailing = failingPRs.filter((pr) => !attemptedFixes[attemptKey(pr, "failing")]);
  if (freshFailing.length > 0 && !forcedTask) {
    const pr = freshFailing[0];
    attemptedFixes[attemptKey(pr, "failing")] = new Date().toISOString();
    const sid = await resolveFailingPR(pr, { remoteInfo, dryRun });
    const names = (pr.failedChecks ?? []).map((c) => c.name).join(", ") || "checks";
    const result = `failing checks on PR #${pr.number} (${names}); attempted fix (${sid ? "session " + sid : "no session"})`;
    saveState({ ...loadState(), lastResult: result, pendingPRs, nextPRCheckAt: null, gateUntil: null, attemptedFixes: capAttempts(attemptedFixes) });
    return 0;
  }

  // If the selector already found independent work for this exact PR set, the
  // decision is cached in harness/.state/parallel-lock.json and reused without
  // asking the model to re-evaluate the same PRs.
  const parallelLock = loadParallelLock();
  const parallelAllowed = pendingPRs.length > 0 && lockMatchesPRs(parallelLock, pendingPRs);
  if (parallelAllowed) {
    console.log(
      `reusing parallel decision from ${parallelLock.at} for pending PR(s) #${prSetKey(pendingPRs)}`,
    );
  }

  // 1. Select.
  // A WAIT is recorded against the exact PR fingerprint (number and head
  // commit). While that fingerprint is unchanged and the fallback re-check has
  // not passed, no model runs. PR state is refreshed above via the GitHub API
  // with no tokens spent, so a waiting cycle stays token-free, and a new commit
  // or a PR opening or closing is seen on the next cycle.
  const fingerprint = prFingerprint(pendingPRs);
  if (
    pendingPRs.length > 0 &&
    !forcedTask &&
    !parallelAllowed &&
    isStillWaiting({ until: state.nextPRCheckAt, savedFingerprint: state.waitFingerprint, fingerprint })
  ) {
    console.log(
      `pending PR(s) #${prSetKey(pendingPRs)}: unchanged since WAIT; re-check at ` +
        `${state.nextPRCheckAt}; no model calls`,
    );
    return 0;
  }

  // A selector decision brief (human gate / permission needed) pauses the
  // harness without spawning a builder or re-asking while the PRs are unchanged.
  if (
    !forcedTask &&
    isStillWaiting({ until: state.gateUntil, savedFingerprint: state.gateFingerprint, fingerprint })
  ) {
    console.log(
      `waiting for a maintainer decision (unchanged PRs; re-check at ${state.gateUntil}); no model calls`,
    );
    return 0;
  }

  // Pick a model up front so selection uses the same routed model as the
  // build instead of opencode's configured default.
  const initialExclude = await cooledDown();
  const initialRoute = await route({ needsTools: true, difficulty: "normal", exclude: initialExclude });
  const selectionModel = initialRoute.available ? initialRoute.model : undefined;

  const pendingSummary = pendingPRs
    .map((pr) => `- #${pr.number}: ${pr.title ?? pr.task}`)
    .join("\n");
  const selectionPrompt = pendingPRs.length > 0 && !forcedTask && !parallelAllowed
    ? "There are pending pull requests:\n" + pendingSummary +
      "\n\nRun the /next-task command. If the selected item is independent of " +
      "ALL of them (no overlapping files, subsystems, protocol area, and no " +
      "conflict with a pending branch), output only the task brief. Otherwise " +
      "output exactly WAIT and nothing else."
    : "Run the /next-task command and output only the task brief it produces. " +
      "Do not start implementing anything.";

  let task;
  if (forcedTask) {
    task = forcedTask;
  } else {
    const picked = await runAgent({
      model: selectionModel,
      agent: null,
      prompt: selectionPrompt,
      sessionTitle: "sharza: select next task",
      timeoutMs: 900_000,
    });
    task = lastAssistantText(picked.stdout).trim();
    if (!task) {
      // Selection failing is the cheapest possible tell that the plan has no
      // quota left: it is the first model call of the cycle and it produced
      // nothing at all. Spinning the loop through selection every five minutes
      // is what this branch exists to prevent, so an exhausted (or timed-out,
      // which on this host usually means exhausted) selection run pauses the
      // harness instead of notifying and retrying.
      //
      // `silent: true` because getting here means no brief was produced: a
      // re-derivation handed a 15-minute budget that answered nothing is the
      // stall shape, not a slow task.
      const exhausted = !picked.ok
        ? resourceExhaustion({
            stderr: picked.stderr,
            stdout: picked.stdout.slice(-8_000),
            silent: true,
          })
        : null;
      if (exhausted) {
        // Cool the model that ran out and let the next cycle route around it,
        // rather than pausing every model for six hours.
        if (selectionModel) {
          await reportCooldown(selectionModel, { stderr: picked.stderr, stdout: picked.stdout.slice(-8_000) });
        }
        await notify(
          `Sharza harness could not pick a task: ${exhausted}.\n` +
            `Model cooled: ${selectionModel ?? "unknown"} (6h, or the reset time the provider gave). ` +
            "Another model will be tried on the next cycle.",
          { title: "Sharza harness", priority: "high", tags: ["zzz"] },
        );
        console.error(picked.stderr || "no task brief produced");
        return 1;
      }
      // Even when selection didn't exhaust, we still emitted a session ID.
      // Attach a deep link so a tap on the notification opens the exact run.
      const sid = streamSessionID(picked.stdout);
      if (sid) {
        await notify("Sharza harness could not pick a task. Needs a look.", {
          title: "Sharza harness",
          priority: "high",
          tags: ["warning"],
          url: appDeepLink(sid),
        });
      } else {
        await notify("Sharza harness could not pick a task. Needs a look.", {
          title: "Sharza harness",
          priority: "high",
          tags: ["warning"],
        });
      }
      console.error(picked.stderr || "no task brief produced");
      return 1;
    }
    if (task === "WAIT") {
      const until = new Date(Date.now() + RECHECK_MS).toISOString();
      console.log(
        `next task is not independent of pending PR(s); holding until the PRs change ` +
          `or ${until} (no model calls before then)`,
      );
      clearParallelLock();
      saveState({ ...loadState(), pendingPRs, nextPRCheckAt: until, waitFingerprint: fingerprint });
      return 0;
    }
    // A decision brief is an answer for the maintainer, not a task for the
    // builder. Stop here, explain what is needed, and wait before asking again.
    const brief = detectDecisionBrief(task);
    if (brief.kind === "decision") {
      const gateUntil = new Date(Date.now() + RECHECK_MS).toISOString();
      const sid = picked.sessionID ?? streamSessionID(picked.stdout);
      console.log(`\nselector asked for a maintainer decision: ${brief.reason}\n`);
      await notify(
        buildDecisionMessage({
          id: state.cycles + 1,
          reason: brief.reason,
          brief: task,
          waitMinutes: Math.round(RECHECK_MS / 60000),
        }),
        { title: "Sharza harness needs a decision", priority: "high", tags: ["warning"], url: appDeepLink(sid) },
      );
      const fresh = loadState();
      saveState({
        ...fresh,
        cycles: state.cycles + 1,
        lastTask: task,
        lastResult: `paused for maintainer decision: ${brief.reason}`,
        pendingPRs,
        nextPRCheckAt: null,
        gateUntil,
        gateFingerprint: fingerprint,
        history: [
          ...(fresh.history ?? []),
          { at: new Date().toISOString(), branch: null, title: brief.reason, result: "awaiting maintainer decision; no agent started" },
        ].slice(-50),
      });
      return 0;
    }
  }

  const id = taskId();
  const branch = `agent/${id}-${slugify(task.split("\n")[0])}`;
  console.log(`\n=== cycle ${state.cycles + 1}: ${branch} ===\n${task}\n`);

  if (!dryRun) {
    if (pendingPRs.length > 0 && !parallelAllowed) {
      writeParallelLock({ prs: pendingPRs, task, branch });
    }
    if (state.nextPRCheckAt || state.gateUntil) {
      saveState({ ...loadState(), nextPRCheckAt: null, gateUntil: null, waitFingerprint: null, gateFingerprint: null });
    }
  }

  if (dryRun) {
    console.log(`(dry run: would branch ${branch})`);
    return 0;
  }

  // Route first. The brief's difficulty decides which tier is tried: easy work
  // starts cheap, normal work starts strong. Free models come first and Google
  // is the last fallback. A model that hits a limit is cooled (6h, or the reset
  // time the provider gave), so the next cycle routes around it.
  const exclude = await cooledDown();
  const difficulty = classifyDifficulty(task);
  const chosen = await route({ needsTools: true, difficulty, exclude });
  if (!chosen.available) {
    // Every tool-capable model is cooling after a limit: wait for the first
    // one to recover rather than retrying every few minutes. No model calls.
    const endsAt = cooldownEndsAt(toolCandidates());
    if (endsAt && endsAt > Date.now()) {
      const until = new Date(endsAt).toISOString();
      console.log(`all tool-capable models are cooling; waiting until ${until}; no model calls`);
      if (loadState().limitUntil !== until) {
        await notify(
          `All tool-capable models are cooling after usage limits.\n` +
            `The harness waits until ${until}, then retries automatically.`,
          { title: "Sharza harness", priority: "high", tags: ["zzz"] },
        );
      }
      saveState({ ...loadState(), limitUntil: until });
      if (!dryRun) await sleep(endsAt - Date.now());
      return 0;
    }
    await notify(
      `No reachable model with working tool use. ${chosen.reason}`,
      { title: "Sharza harness", priority: "urgent", tags: ["rotating_light"] },
    );
    console.error(chosen.reason);
    return 1;
  }

  // 2. Branch. A cycle must start from current main, or the MR diff grows
  //    without bound.
  //
  //    A missing remote is not an error: the repo may simply be local-only.
  //    Creating one is a maintainer decision, not something the harness
  //    should do behind the user's back, so it degrades to local HEAD and
  //    reports that nothing was pushed.
  const hasRemote = gitSucceeds(["remote", "get-url", "origin"]);
  let base;
  if (hasRemote) {
    git(["fetch", "--quiet", "origin", "main"]);
    base = git(["rev-parse", "origin/main"]);
  } else {
    base = git(["rev-parse", "HEAD"]);
    console.log("no git remote configured; branching from local HEAD");
  }
  git(["checkout", "-B", branch, base]);

  // 3. Run. The routed model was chosen before the branch was created, so a
  //    cycle with no usable model never leaves an empty branch behind.
  console.log(`model: ${chosen.model} (${chosen.tier}, ${difficulty} task) - ${chosen.reason}\n`);

  const run = await runAgent({
    model: chosen.model,
    agent: null,
    prompt:
      `You are implementing one task on the Sharza codebase.\n\n` +
      `TASK BRIEF:\n${task}\n\n` +
      `Rules:\n` +
      `- Follow AGENTS.md and docs/ARCHITECTURE.md.\n` +
      `- Work only within the scope in the brief. Put anything you decide is ` +
      `out of scope in docs/handoff.md under "Open questions".\n` +
      `- Do not commit. Do not push. The harness does that after verification.\n` +
      `- If the brief marks the item human-gate, stop and say so instead of ` +
      `starting it.\n` +
      `- When done, run the /verify command and report honestly which checks ` +
      `passed, which failed, and which you could not run. Do not claim a check ` +
      `passed if you did not run it.\n` +
      `- End with these exact lines, which the harness uses for the pull request ` +
      `title and description:\n` +
      `  HARNESS_TITLE: one short sentence, max 90 chars, describing what you implemented\n` +
      `  HARNESS_SUMMARY: one to three plain sentences describing the change and why\n` +
      `  HARNESS_FILES: comma-separated list of the main code files you changed\n`,
    sessionTitle: `sharza: ${branch}`,
    timeoutMs: 7_200_000,
  });

  // 4. Verify independently. Never trust the agent's own report of its work.
  const verify = await verifyGate();
  const failed = verify.filter((v) => !v.ok);
  console.log(
    "\nverify:\n" +
      verify.map((v) => `  ${v.ok ? "pass" : "FAIL"}  ${v.label}`).join("\n"),
  );

  // A docs-only cycle is not a code change. The agent is told to record
  // decisions in docs/handoff.md, so that file alone is the most common
  // leftover from a cycle that did nothing; it must not become a PR.
  const allChangedFiles = changedPaths(
    git(["diff", "--name-only", "HEAD"]),
    git(["ls-files", "--others", "--exclude-standard"]),
  );
  const haveChanges = allChangedFiles.length > 0;

  const agentText = lastAssistantText(run.stdout).trim();
  const report = parseImplementationReport(agentText);
  // Used by both the failure and success notifications, so declare it outside
  // the failure branch.
  const sid = run.sessionID ?? streamSessionID(run.stdout);
  const title = humanReadableTitle({ report, task, codeFiles: allChangedFiles, id });

  // A crashed agent is not a successful cycle even if its leftover changes
  // happen to compile. A quota failure or a timeout partway through leaves a
  // coherent-looking, incomplete commit: the worst possible outcome, because
  // it passes every automated check while missing the point of the brief.
  const agentFailed = !run.ok;
  const reasons = [];
  let exhausted = null;
  if (agentFailed) {
    reasons.push(
      `agent exited ${run.exitCode ?? "by signal"}${run.stderr ? `: ${run.stderr.trim().split("\n").slice(-3).join(" ")}` : ""}`,
    );

    // Ride the quota, do not just fail against it: if the run died on a 429
    // or equivalent, record the model so the next cycle routes around it. The tail of
    // stdout is included because opencode reports provider errors as JSON
    // events there, not on stderr.
    const cooled = await reportCooldown(chosen.model, {
      stderr: run.stderr,
      stdout: run.stdout.slice(-8_000),
    });
    if (cooled) {
      console.log(`${chosen.model} looks rate-limited; recorded a cooldown`);
      reasons.push(`cooldown recorded for ${chosen.model}`);
    } else {
      // A crash without a limit message: cool the model briefly anyway, so a
      // model that cannot run (for example one not yet checked for tool use)
      // is not retried every cycle.
      recordCooldown(chosen.model, 30 * 60_000, "agent crashed");
      reasons.push(`cooldown recorded for ${chosen.model} (agent crashed)`);
    }

    // Did the run exhaust the plan's allowance? If so pause the whole
    // harness for six hours rather than letting the loop pick another
    // candidate and spend another agent against a depleted quota.
    exhausted = resourceExhaustion({
      stderr: run.stderr,
      stdout: run.stdout.slice(-8_000),
      silent: !lastAssistantText(run.stdout).trim(),
    });
    if (exhausted) reasons.push(`quota exhausted: ${exhausted}`);
  }
  if (failed.length > 0) {
    reasons.push(`verify failed: ${failed.map((f) => f.label).join(", ")}`);
  }
  if (!haveChanges) {
    reasons.push("no file changes were produced");
  }

  if (reasons.length > 0) {
    const why = reasons.join("; ");
    console.log(`\nnot committing: ${why}`);

    // One notification path, whether the agent died, verification failed, or
    // the cycle changed no code. A session deep link is attached when the
    // event stream reported one, so a tap opens the exact run.
    if (sid) console.log(`sessionID=${sid} from stream; attaching OpenCode deep link`);
    // A limit cools only the model that hit it (reportCooldown above), so the
    // next cycle routes to the next free model instead of pausing everything.
    await notify(
      buildFailureMessage({ id, why, agentText, branch }),
      {
        title: "Sharza harness",
        priority: "high",
        tags: ["x"],
        url: sid ? appDeepLink(sid) : undefined,
      },
    );

    // Reload rather than reusing the state read at the top of main: a pause
    // written above must survive this write, and the object here is otherwise
    // the pre-cycle snapshot.
    const fresh = loadState();
    saveState({
      ...fresh,
      cycles: state.cycles + 1,
      lastTask: task,
      lastResult: why,
      pendingPRs,
      nextPRCheckAt: null,
      gateUntil: null,
      history: [
        ...(fresh.history ?? []),
        { at: new Date().toISOString(), branch, title, result: why },
      ].slice(-50),
    });
    return 1;
  }

  // 5. Commit and push. Refuse to commit if the checkout moved off this
  // cycle's branch while the agent ran; the loop's reset cleans up the
  // uncommitted work before trying again.
  const branchMismatch = checkCycleBranch(git(["branch", "--show-current"]), branch);
  if (branchMismatch) {
    console.error(`\n${branchMismatch}`);
    await notify(
      buildFailureMessage({ id, why: branchMismatch, agentText, branch }),
      {
        title: "Sharza harness",
        priority: "high",
        tags: ["x"],
        url: sid ? appDeepLink(sid) : undefined,
      },
    );
    return 1;
  }
  git(["add", "-A"]);
  git([
    "commit",
    "-q",
    "-m",
    `${id}: ${title}`,
    "-m",
    `Automated cycle from the Sharza harness.\n\n` +
      `${report.summary || `Implemented ${title}.`}\n\n` +
      `Verification: ${verify.map((v) => v.label).join(", ")} passed.\n\n` +
      `See docs/handoff.md for what was and was not exercised.`,
  ]);

  let pushed = false;
  if (hasRemote) {
    git(["push", "-q", "-u", "origin", branch]);
    pushed = true;
  }

  // 6. Open a pull request. The harness never merges: a cycle that lands is a
  //    branch plus a PR, and merging is the maintainer's call. Without a
  //    GITHUB_TOKEN the PR cannot be created, so fall back to a compare URL a
  //    human can open.
  let prCreated = false;
  let prUrl = null;
  let prError = null;
  let prNumber = null;
  if (pushed) {
    const remote = parseRemote(git(["remote", "get-url", "origin"]));
    if (!remote) {
      prError = "could not parse the origin remote URL";
    } else if (!token) {
      prError = "no GITHUB_TOKEN (or GH_TOKEN) is set";
    } else {
      const notifyUser = process.env.GITHUB_NOTIFY_USER || remote.owner;
      const pr = await createPullRequest({
        owner: remote.owner,
        repo: remote.repo,
        head: branch,
        base: "main",
        title,
        body: buildPrBody({ task, verify, report, codeFiles: allChangedFiles, title }) + "\n\n@" + notifyUser,
        token,
      });
      if (pr.ok && pr.number) {
        prNumber = pr.number;
        await assignPullRequest({
          owner: remote.owner,
          repo: remote.repo,
          number: pr.number,
          assignees: [notifyUser],
          token,
        });
      }
      if (pr.ok) {
        prCreated = true;
        prUrl = pr.url;
      } else {
        prError = pr.error || `HTTP ${pr.status}`;
      }
    }
    if (!prUrl && remote) prUrl = compareUrl({ owner: remote.owner, repo: remote.repo, head: branch });
  }

  if (pushed && prCreated && prNumber) {
    pendingPRs.push({ number: prNumber, url: prUrl, title, at: new Date().toISOString() });
    clearParallelLock();
  }

  const landed = pushed
    ? prCreated
      ? "pushed, pull request opened"
      : `pushed, no pull request (${prError})`
    : "committed locally (no git remote configured)";
  const state_ = loadState();
  saveState({
    ...state_,
    cycles: state.cycles + 1,
    lastTask: task,
    lastResult: `branch ${branch} ${landed}${prUrl ? ` - ${prUrl}` : ""}`,
    pendingPRs,
    nextPRCheckAt: null,
    gateUntil: null,
    history: [
      ...(state_.history ?? []),
      {
        at: new Date().toISOString(),
        branch,
        title,
        result: prUrl ? `${landed} - ${prUrl}` : landed,
      },
    ].slice(-50),
  });

  await notify(
    `Cycle ${id} ready for review.\nBranch: ${branch}\nImplemented: ${title}\n\n` +
      (pushed
        ? prCreated
          ? `Pull request: ${prUrl}\nReview it, then merge.`
          : `Could not open a PR (${prError}).\nOpen one here: ${prUrl}`
        : "Committed locally only. No git remote is configured, so there is nothing " +
          "to review on a server yet."),
    {
      title: "Sharza harness",
      priority: "default",
      tags: ["rocket"],
      url: notificationLink({ prUrl, sessionID: sid, deepLink: appDeepLink }),
    },
  );

  console.log(`\n${landed} (agent exit ${run.exitCode}, ${run.durationMs}ms)`);
  if (prUrl) console.log(prCreated ? `pull request: ${prUrl}` : `open a pull request: ${prUrl}`);
  console.log("waiting for the maintainer to review and merge; the harness will not merge to main");

  // Back to main so the next cycle starts clean.
  git(["checkout", "-q", "main"]);
  return 0;
}

/**
 * Entry point.
 *
 * Guarded so that importing this module does not start a cycle. An unguarded
 * `main()` at the bottom of the file means `import("./sharza-dev.mjs")` spins
 * up a real agent run with the importing process's argv, which is how you end
 * up debugging a two-hour build that nobody asked for.
 */
const invokedDirectly =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (invokedDirectly) {
  const code = await main(process.argv.slice(2));
  process.exit(code ?? 0);
}
