// SPDX-License-Identifier: GPL-3.0-or-later
//
// pending.test.mjs - guards the pending-PR debounce and parallel-work lock:
// waits double up to one week, and a cached independence decision applies
// only to the exact same set of pending PRs.
//
// Run: node --test harness/pending.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import {
  INITIAL_WAIT_MS,
  MAX_WAIT_MS,
  PARALLEL_DECISION,
  prSetKey,
  nextWaitMs,
  lockMatchesPRs,
  loadParallelLock,
  writeParallelLock,
  clearParallelLock,
} from "./pending.mjs";

test("PR set identity is order-independent and accepts numbers or objects", () => {
  assert.equal(prSetKey([{ number: 93 }, { number: 12 }]), "12,93");
  assert.equal(prSetKey([93, 12]), "12,93");
  assert.equal(prSetKey([]), "");
});

test("backoff doubles each WAIT and caps at one week", () => {
  assert.equal(INITIAL_WAIT_MS, 60_000);
  assert.equal(MAX_WAIT_MS, 7 * 24 * 60 * 60 * 1000);
  let wait = INITIAL_WAIT_MS;
  for (let i = 0; i < 20; i++) wait = nextWaitMs(wait);
  assert.equal(wait, MAX_WAIT_MS);
  assert.equal(nextWaitMs(MAX_WAIT_MS), MAX_WAIT_MS);
  assert.equal(nextWaitMs(undefined), INITIAL_WAIT_MS * 2);
});

test("a parallel lock matches only its exact set of pending PRs", () => {
  const lock = { decision: PARALLEL_DECISION, pendingPRs: [93] };
  assert.equal(lockMatchesPRs(lock, [{ number: 93 }]), true);
  assert.equal(lockMatchesPRs(lock, [{ number: 93 }, { number: 94 }]), false);
  assert.equal(lockMatchesPRs(lock, []), false);
  assert.equal(lockMatchesPRs({ decision: "wait", pendingPRs: [93] }, [{ number: 93 }]), false);
  assert.equal(lockMatchesPRs(null, [{ number: 93 }]), false);
});

test("the lock file documents the decision and survives reload", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "sharza-pending-"));
  const file = path.join(dir, "parallel-lock.json");
  try {
    const written = writeParallelLock({
      prs: [{ number: 93 }],
      task: "Add G2 KHL parser\n\nmore detail",
      branch: "agent/20261226-abc-task-brief",
      file,
    });
    const loaded = loadParallelLock(file);
    assert.deepEqual(loaded, written);
    assert.equal(loaded.decision, PARALLEL_DECISION);
    assert.deepEqual(loaded.pendingPRs, [93]);
    assert.equal(loaded.task, "Add G2 KHL parser");
    assert.match(loaded.note, /invalidates/i);

    clearParallelLock(file);
    assert.equal(loadParallelLock(file), null);
    assert.equal(loadParallelLock(path.join(dir, "missing.json")), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
