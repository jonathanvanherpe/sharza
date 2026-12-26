// SPDX-License-Identifier: GPL-3.0-or-later
//
// diagnostics.mjs - turn harness stalls into actionable explanations.
//
// The selector normally returns a task brief, but sometimes returns a decision
// brief ("Result: WAIT", "Decision needed from you") when a human gate or an
// unapproved change blocks the next item. That is not a task to hand to a
// builder agent; it is a question for the maintainer. This module recognises
// those briefs and writes failure notifications that say *why* the agent did
// no work and *what to do* about it.

/** Review notifications link to the PR when there is one, else the session. */
export function notificationLink({ prUrl, sessionID, deepLink }) {
  if (prUrl) return prUrl;
  return sessionID && deepLink ? deepLink(sessionID) : undefined;
}

/** Collapse a model's answer into a short, readable explanation. */
export function summarizeAgentText(text, maxChars = 1200) {
  const clean = String(text ?? "")
    .replace(/\r\n/g, "\n")
    .replace(/[ \t]+\n/g, "\n")
    .trim();
  if (!clean) return "";
  return clean.length > maxChars ? `${clean.slice(0, maxChars).trimEnd()}...` : clean;
}

/**
 * Classify what the selector returned.
 *
 * Anchored on line-start markers so an ordinary task brief that merely mentions
 * "human gate" in its scope or caveats is never misread as a decision brief.
 *
 * @returns {{kind: "wait"|"decision"|"task", reason?: string}}
 */
export function detectDecisionBrief(text) {
  const s = String(text ?? "");
  if (/^\s*WAIT\s*$/i.test(s)) {
    return { kind: "wait", reason: "next task conflicts with a pending pull request" };
  }
  const marker = s.match(
    /^\s*(?:\*\*|#{0,3}\s*)?(?:Result:\s*WAIT|Decision needed(?: from you)?|Maintainer decision (?:needed|required|requested))\b[^\n]*/im,
  );
  if (!marker) return { kind: "task" };
  return { kind: "decision", reason: marker[0].replace(/[*_#]/g, "").trim() };
}

/** True when the agent or selector says it needs the maintainer's approval. */
export function needsPermission(text) {
  return /human[- ]gate|decision needed|needs? (?:your |the )?(?:maintainer )?(?:approval|permission|decision)|awaiting (?:a )?(?:maintainer |your )?(?:approval|decision)|approval required|permission required|waiting for (?:the )?maintainer/i.test(
    String(text ?? ""),
  );
}

/** A notification that states the cause and the concrete next step. */
export function buildFailureMessage({ id, why, agentText, branch }) {
  const explanation = summarizeAgentText(agentText);
  let action;
  if (needsPermission(agentText)) {
    action =
      "Needs your decision/permission before work can proceed. Tap to read the " +
      "agent's explanation, then update docs/ROADMAP.md or tell the harness how to proceed.";
  } else if (why.includes("verify failed")) {
    action = "Fix the failing check(s) listed above on the branch before the next cycle retries.";
  } else if (why.includes("agent exited")) {
    action =
      "Open the session to see why the agent stopped (crash, timeout, or quota); " +
      "check harness/.state/cooldowns.json.";
  } else {
    action = "Open the session to see why no files were changed.";
  }
  return (
    `Cycle ${id} did not land.\n${why}\n` +
    `Why no work landed: ${explanation || "the agent did not explain why it made no changes."}\n` +
    `What to do: ${action}\nBranch: ${branch}`
  );
}

/** Prefer the "Decision needed" paragraph over the start of a long brief. */
function extractDecisionAsk(brief) {
  const s = String(brief ?? "");
  const ask = s.match(/^[*_#\s]*Decision needed(?: from you)?:?[^\n]*[\s\S]*/im);
  return ask ? summarizeAgentText(ask[0], 700) : summarizeAgentText(s, 700);
}

/** A notification for a selector decision brief that stopped a cycle early. */
export function buildDecisionMessage({ id, reason, brief, waitMinutes }) {
  return (
    `Cycle ${id} paused: the selector asked for a decision instead of an implementation task.\n` +
    `Reason: ${reason}\n` +
    `Decision needed: ${extractDecisionAsk(brief)}\n` +
    `What to do: Approve or decline the change in docs/ROADMAP.md, or tell the harness ` +
    `how to proceed. No agent was started.\n` +
    `Next check: in ${waitMinutes} min (or restart the harness once you have decided).`
  );
}
