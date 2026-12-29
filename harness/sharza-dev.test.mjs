// SPDX-License-Identifier: GPL-3.0-or-later
//
// sharza-dev.test.mjs - guards the commit-step branch check: a cycle must
// never commit its verified work onto main or onto a branch another command
// switched to mid-cycle.
//
// Run: node --test harness/sharza-dev.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";

import { checkCycleBranch } from "./sharza-dev.mjs";

test("commit guard allows the cycle's own agent branch", () => {
  assert.equal(
    checkCycleBranch("agent/20261229-abc12-next-task", "agent/20261229-abc12-next-task"),
    null,
  );
});

test("commit guard refuses a branch switched mid-cycle", () => {
  const reason = checkCycleBranch("main", "agent/20261229-abc12-next-task");
  assert.match(reason, /expected branch agent\/20261229-abc12-next-task, on main/);
});

test("commit guard refuses main even if expected is main, and detached HEAD", () => {
  assert.match(checkCycleBranch("main", "main"), /never commits on main/);
  assert.match(checkCycleBranch("", "agent/20261229-abc12"), /detached HEAD/);
});
