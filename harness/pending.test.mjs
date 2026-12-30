// SPDX-License-Identifier: GPL-3.0-or-later
//
// pending.test.mjs - guards the pending-PR debounce and parallel-work lock:
// a WAIT holds while the PRs (numbers and head commits) are unchanged, and a
// cached independence decision applies only to the exact same set of PRs.
//
// Run: node --test harness/pending.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import {
  RECHECK_MS,
  PARALLEL_DECISION,
  prSetKey,
  prFingerprint,
  isStillWaiting,
  attemptKey,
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

test("PR fingerprint changes when a pending PR gets a new head commit", () => {
  const before = prFingerprint([{ number: 134, headSha: "aaa" }]);
  assert.equal(prFingerprint([{ number: 134, headSha: "aaa" }]), before);
  assert.notEqual(prFingerprint([{ number: 134, headSha: "bbb" }]), before);
  assert.notEqual(prFingerprint([{ number: 135, headSha: "aaa" }]), before);
  assert.equal(prFingerprint([]), "");
});

test("a recorded WAIT holds only while PRs are unchanged and the re-check has not passed", () => {
  const now = Date.parse("2026-12-31T00:00:00Z");
  const until = new Date(now + RECHECK_MS).toISOString();
  const fp = prFingerprint([{ number: 134, headSha: "aaa" }]);

  assert.equal(RECHECK_MS, 24 * 60 * 60_000);
  assert.equal(isStillWaiting({ until, savedFingerprint: fp, fingerprint: fp, now }), true);
  assert.equal(
    isStillWaiting({ until, savedFingerprint: fp, fingerprint: prFingerprint([{ number: 134, headSha: "bbb" }]), now }),
    false,
  );
  assert.equal(isStillWaiting({ until, savedFingerprint: fp, fingerprint: fp, now: now + RECHECK_MS }), false);
  assert.equal(isStillWaiting({ until: null, savedFingerprint: fp, fingerprint: fp, now }), false);
});

test("the fix-attempt key is per PR head, so a new commit gets one new attempt", () => {
  assert.equal(attemptKey({ number: 9, headSha: "a" }, "failing"), "failing:9@a");
  assert.notEqual(attemptKey({ number: 9, headSha: "a" }, "failing"), attemptKey({ number: 9, headSha: "b" }, "failing"));
  assert.notEqual(attemptKey({ number: 9, headSha: "a" }, "failing"), attemptKey({ number: 9, headSha: "a" }, "conflict"));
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
