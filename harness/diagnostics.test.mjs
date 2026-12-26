// SPDX-License-Identifier: GPL-3.0-or-later
//
// diagnostics.test.mjs - guards actionable harness failure messages and the
// distinction between a real task brief and a maintainer decision brief.
//
// Run: node --test harness/diagnostics.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  summarizeAgentText,
  detectDecisionBrief,
  needsPermission,
  buildFailureMessage,
  buildDecisionMessage,
  notificationLink,
} from "./diagnostics.mjs";

test("an exact WAIT or a decision brief is distinguished from a task brief", () => {
  assert.equal(detectDecisionBrief("WAIT").kind, "wait");
  const gate =
    "**Task brief: `/next-task`** (selection only, nothing implemented)\n" +
    "**Result: WAIT. The highest-value remaining item is human-gated.**\n" +
    "**Decision needed from you:** approve the RPC change or decline it.\n";
  assert.equal(detectDecisionBrief(gate).kind, "decision");
  assert.match(detectDecisionBrief(gate).reason, /Result: WAIT/);
  assert.equal(detectDecisionBrief("## Maintainer decision required: SQLite migration").kind, "decision");

  const realBrief =
    "## Task Brief: `/next-task`\n\n**Phase and item:** P1 Gnutella KHL.\n" +
    "**What must not change:** do not touch anything human-gated or RPC.\n";
  assert.equal(detectDecisionBrief(realBrief).kind, "task");
});

test("failure messages include the agent's reason and a concrete next step", () => {
  const agentText =
    "**Result: WAIT. The highest-value remaining item is human-gated.**\n" +
    "Decision needed from you: approve the RPC change for job pause/resume/remove.";
  const msg = buildFailureMessage({
    id: "20261226-ln0ao",
    why: "no file changes were produced",
    agentText,
    branch: "agent/20261226-ln0ao",
  });
  assert.match(msg, /no file changes were produced/);
  assert.match(msg, /Why no work landed:.*human-gated/s);
  assert.match(msg, /What to do: Needs your decision\/permission/);
  assert.match(msg, /docs\/ROADMAP\.md/);
});

test("a verify failure points at the failing checks", () => {
  const msg = buildFailureMessage({
    id: "20261226-abc",
    why: "verify failed: test (race)",
    agentText: "I updated the codec.",
    branch: "agent/20261226-abc",
  });
  assert.match(msg, /verify failed: test \(race\)/);
  assert.match(msg, /Why no work landed: I updated the codec\./);
  assert.match(msg, /What to do: Fix the failing check/);
});

test("decision notifications explain why no agent ran", () => {
  const msg = buildDecisionMessage({
    id: "20261226-ln0ao",
    reason: "Result: WAIT. The highest-value remaining item is human-gated.",
    brief: "Decision needed from you: approve the RPC change.",
    waitMinutes: 60,
  });
  assert.match(msg, /No agent was started/);
  assert.match(msg, /Decision needed:.*approve the RPC change/i);
  assert.match(msg, /Next check: in 60 min/);

  const longBrief =
    "- **Stale item:** " + "x".repeat(1200) + "\n\n" +
    "**Decision needed from you:** approve the RPC change for job pause/resume/remove.";
  assert.match(
    buildDecisionMessage({ id: 1, reason: "Result: WAIT", brief: longBrief, waitMinutes: 60 }),
    /Decision needed: \*\*Decision needed from you:\*\* approve the RPC change/,
  );
  assert.equal(needsPermission(msg), true);
});

test("a ready-for-review notification links to the PR, not the session", () => {
  const deepLink = (id) => `opencodemobile://session/${id}`;
  assert.equal(
    notificationLink({
      prUrl: "https://github.com/jonathanvanherpe/sharza/pull/98",
      sessionID: "ses_abc",
      deepLink,
    }),
    "https://github.com/jonathanvanherpe/sharza/pull/98",
  );
  assert.equal(notificationLink({ prUrl: null, sessionID: "ses_abc", deepLink }), "opencodemobile://session/ses_abc");
  assert.equal(notificationLink({ prUrl: null, sessionID: null, deepLink }), undefined);
});

test("long model output is bounded for ntfy", () => {
  const summary = summarizeAgentText("x".repeat(5000), 100);
  assert.equal(summary.length, 103);
  assert.ok(summary.endsWith("..."));
});
