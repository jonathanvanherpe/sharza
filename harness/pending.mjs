// SPDX-License-Identifier: GPL-3.0-or-later
//
// pending.mjs - debounce and parallel-work lock for pending pull requests.
//
// Checking whether a PR is still open costs one GitHub REST call, not a model
// token. The harness only spends tokens on the independence decision when the
// set of pending PRs (numbers and head commits) differs from the one a WAIT or
// a maintainer-decision gate was recorded against, or when the fallback
// re-check interval has elapsed.
//
// While the same set of PRs stays pending, a cached "independent" decision is
// reused (documented in harness/.state/parallel-lock.json). Any change to the
// set of pending PRs invalidates that lock so the selector re-checks.

import { mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const RECHECK_MS = 24 * 60 * 60_000;
export const PARALLEL_DECISION = "parallel-allowed";

const STATE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".state");
export const LOCK_FILE = path.join(STATE_DIR, "parallel-lock.json");

/** Stable, order-independent identity for a set of pending PR numbers. */
export function prSetKey(prs) {
  return (Array.isArray(prs) ? prs : [])
    .map((pr) => (typeof pr === "number" ? pr : pr?.number))
    .filter((n) => Number.isFinite(n))
    .sort((a, b) => a - b)
    .join(",");
}

/**
 * Identity of the pending PRs as they are now: number and head commit. A WAIT
 * stays valid only while this is unchanged, so a force-push or a new commit on
 * a pending PR is a change that gets a fresh decision.
 */
export function prFingerprint(prs) {
  return (Array.isArray(prs) ? prs : [])
    .filter((pr) => pr && typeof pr === "object" && Number.isFinite(pr.number))
    .map((pr) => `${pr.number}@${pr.headSha ?? ""}`)
    .sort()
    .join(",");
}

/**
 * True while a recorded WAIT or gate still applies: the PRs are unchanged and
 * the fallback re-check time has not passed.
 */
export function isStillWaiting({ until, savedFingerprint, fingerprint, now = Date.now() }) {
  const untilMs = Date.parse(until ?? "");
  return Number.isFinite(untilMs) && untilMs > now && savedFingerprint === fingerprint;
}

/** Key for a conflict or failing-check fix attempt on one PR head. */
export function attemptKey(pr, kind) {
  return `${kind}:${pr.number}@${pr.headSha ?? ""}`;
}

/** A cached independence decision applies only to the exact same PR set. */
export function lockMatchesPRs(lock, prs) {
  if (!lock || lock.decision !== PARALLEL_DECISION) return false;
  const lockKey = prSetKey(lock.pendingPRs);
  return lockKey.length > 0 && lockKey === prSetKey(prs);
}

export function loadParallelLock(file = LOCK_FILE) {
  try {
    const lock = JSON.parse(readFileSync(file, "utf8"));
    return lock && typeof lock === "object" ? lock : null;
  } catch {
    return null;
  }
}

/** Document an LLM decision that the next task is independent of these PRs. */
export function writeParallelLock({ prs, task, branch, file = LOCK_FILE }) {
  const lock = {
    decision: PARALLEL_DECISION,
    pendingPRs: prSetKey(prs).split(",").filter(Boolean).map(Number),
    at: new Date().toISOString(),
    branch: branch ?? null,
    task: task ? task.split("\n")[0].trim() : null,
    note:
      "Cached selector decision: parallel work is independent of these open PRs. " +
      "Reused only while this exact set of PRs remains pending; a PR opening, " +
      "merging or closing invalidates it and triggers a fresh check.",
  };
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(lock, null, 2)}\n`);
  return lock;
}

export function clearParallelLock(file = LOCK_FILE) {
  try {
    unlinkSync(file);
  } catch {
    // Nothing to clear.
  }
}
