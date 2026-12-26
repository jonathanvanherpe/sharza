---
description: Pick the next actionable item from docs/ROADMAP.md and state it as a concrete, bounded task. Use at the start of a build cycle or when you need to know what to work on.
---

Read `docs/ROADMAP.md`, `docs/ARCHITECTURE.md` and `AGENTS.md`. Then choose the
single next item to work on.

Selection rules, in order:

0. **Skip deferred items.** If an item (or an entire phase) is marked
   `deferred: true`, treat it as out of scope for selection: do not pick it,
   do not post an ntfy question about it, and do not stop. Move on to the next
   actionable item. Deferred items are a maintainer decision to revisit later,
   not a gate waiting on an answer.
1. **Respect `human-gate`.** If the highest-value remaining item is marked
   `human-gate: true` (and not `deferred: true`), do not start it. Post a
   question via ntfy describing the decision needed, and stop. The categories
   behind a human gate are privileged/netns code, new dependencies, licence
   changes, and schema migrations. RPC surface changes are allowed: no clients
   depend on the RPC yet (maintainer decision 2026-12-26).
2. **Finish before you start.** If an earlier phase's exit gate has unmet
   criteria, continue that phase. Do not open a new phase with an old one
   half-closed; the phases are ordered by verifiability for a reason.
3. **Prefer the smallest item that moves a phase's exit gate.** Not the most
   interesting item, the smallest one that produces evidence.
4. **Avoid pending work.** If open pull requests exist, do not pick an item that touches the same files or subsystem as one of them, or that would conflict with a pending branch. Choose a disjoint item or output `WAIT`.

Then output:

- **Phase and item**, by its ROADMAP name.
- **Why this one now**, in one sentence.
- **Scope**, as a concrete list of files to create or change. Be specific.
  "Implement ed2k framing" is not a scope; "create
  `internal/engine/ed2k/framing.go` with opcodes OP_REJECT, OP_SERVERMESSAGE,
  OP_OFFERFILES and their wire structs, plus a fuzz target" is.
- **How to verify**, as the exact commands plus the specific evidence that
  counts as passing. For protocol work, name the oracle client.
- **What must not change**, naming the invariants at risk from
  `docs/ARCHITECTURE.md`.
- **Out of scope**, to stop the work expanding sideways.

Keep it under a page. This output is the entire brief for the rest of the
cycle, so vagueness here becomes wasted effort later.