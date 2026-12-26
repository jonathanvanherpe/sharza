// SPDX-License-Identifier: GPL-3.0-or-later
//
// pending.mjs - debounce and parallel-work lock for pending pull requests.
//
// Checking whether a PR is still open costs one GitHub REST call, not a model
// token. The harness only spends tokens on the independence decision when it
// has no valid cached decision and the backoff window has elapsed.
//
// While the same set of PRs stays pending, a cached "independent" decision is
// reused (documented in harness/.state/parallel-lock.json). Any change to the
// set of pending PRs invalidates that lock so the selector re-checks.

import { mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const INITIAL_WAIT_MS = 60_000;
export const MAX_WAIT_MS = 7 * 24 * 60 * 60 * 1000; // one week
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

/** Exponential backoff: double each WAIT until the wait reaches one week. */
export function nextWaitMs(currentMs) {
  const base = Number.isFinite(currentMs) && currentMs >= INITIAL_WAIT_MS ? currentMs : INITIAL_WAIT_MS;
  return Math.min(base * 2, MAX_WAIT_MS);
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
