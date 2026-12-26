// SPDX-License-Identifier: GPL-3.0-or-later
//
// router.mjs - choose a model for a cycle, and notice when one is out of quota.
//
// Design constraints, in priority order:
//
//  1. Never hardcode a spending ceiling. The maintainer's stated policy is to
//     ride whatever quota a provider offers and resume after backoff, so a
//     cap here would be both unwanted and impossible to keep accurate.
//  2. Discover, do not assume. Model ids and quota endpoints differ per
//     provider and change; probing at runtime beats a stale list.
//  3. Degrade honestly. A local model that cannot reliably call tools must not
//     be handed tool-using work just because it is free.

import { execFile } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const exec = promisify(execFile);

/**
 * Capability tiers, best first. Go subscription models are deliberately
 * preferred: easy work starts with Go's temporary free models, while normal
 * work starts with the tested Haiku model and then moves to low-cost Go
 * flash models with larger included-usage allowances. Non-Go providers are
 * fallbacks, not accidental first choices.
 *
 * `tools: true` is a hard requirement for anything that edits code, because an
 * agent that cannot call a tool cannot build or verify anything.
 */
export const TIERS = [
  {
    name: "strong",
    tools: true,
    candidates: [
      // Free first: OpenCode Go subscription models count as free, then the
      // free OpenCode models, then Google as the last fallback. Refreshed from
      // `opencode models`; refreshModelList() keeps them current each week.
      "opencode-go/claude-haiku-5-5",
      "opencode-go/deepseek-v4.1-flash",
      "opencode-go/mimo-v2.6-flash",
      "opencode-go/glm-5.3-flash",
      "opencode-go/gpt-6-luna",
      "opencode-go/mimo-v2.6-pro",
      "opencode-go/deepseek-v4-pro",
      "opencode/big-pickle",
      "opencode/deepseek-v4.1-flash-free",
      "google/gemini-3.6-flash",
      "google/gemini-3.1-pro-preview",
    ],
  },
  {
    // The low-cost tool-capable tier, free models first. Google is the last fallback.
    name: "fast",
    tools: true,
    candidates: [
      "opencode-go/minimax-m3.1-flash",
      "opencode-go/longcat-2.5",
      "opencode-go/mimo-v2.6-flash",
      "opencode-go/deepseek-v4.1-flash",
      "opencode-go/deepseek-v4.1-flash-fast",
      "opencode-go/glm-5.3-flash",
      "opencode/mimo-v2.6-flash-free",
      "opencode/nemotron-3.5-lightning-free",
      "opencode/deepseek-v4.1-flash-free",
      "opencode/big-pickle",
      "google/gemini-3.5-flash-lite",
      "google/gemini-2.5-flash-lite",
    ],
  },
  {
    // Local models, listed for tool-free work only. The maintainer's finding
    // is that these are weak at tool use: they will happily claim to have
    // edited a file that does not exist. Handing one an edit task produces a
    // confident, broken result, which is worse than no result.
    name: "local-weak",
    tools: false,
    candidates: [
      "ollama/qwen3:14b",
      "ollama/qwen2.5-coder:7b",
      "ollama/gemma4:e4b",
      "ollama/deepseek-r1:8b",
    ],
  },
];

/**
 * List the models the local opencode installation can actually reach.
 *
 * @returns {Promise<Array<{provider: string, id: string, full: string}>>}
 */
export async function discoverModels() {
  try {
    const { stdout } = await exec("opencode", ["models"], {
      maxBuffer: 8 * 1024 * 1024,
      timeout: 30_000,
    });
    return stdout
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((full) => {
        const slash = full.indexOf("/");
        return {
          full,
          provider: slash > 0 ? full.slice(0, slash) : "",
          id: slash > 0 ? full.slice(slash + 1) : full,
        };
      });
  } catch (err) {
    return [];
  }
}

/**
 * Tier preference order by task difficulty.
 *
 * Normal work starts at the strongest tier. Easy work starts at the cheapest
 * tool-capable tier and only climbs if that is unreachable, because spending
 * the expensive model on work that does not need it is the thing this router
 * exists to avoid. local-weak is last in both orders: it is never a fallback
 * for tool-using work, only the preferred home for explicitly tool-free work.
 */
const ORDER_BY_DIFFICULTY = {
  normal: ["strong", "fast", "local-weak"],
  easy: ["fast", "strong", "local-weak"],
};

/**
 * Classify a brief as "easy" or "normal".
 *
 * Deliberately a bias-toward-hard heuristic. A task wrongly called "normal"
 * costs a little more than it had to; a task wrongly called "easy" is handed
 * to a weaker model and produces a cycle that fails the verify gate. Those are
 * not symmetric, so "normal" is the default and "easy" has to be argued for by
 * the brief itself. An explicit escape hatch overrides the heuristic:
 *
 *   SHARZA_DIFFICULTY=easy|normal
 *
 * @param {string} brief
 * @returns {"easy"|"normal"}
 */
export function classifyDifficulty(brief) {
  const override = process.env.SHARZA_DIFFICULTY;
  if (override === "easy" || override === "normal") return override;

  const text = String(brief ?? "");
  if (!text.trim()) return "normal";

  // Gate-marked work, or anything naming a subsystem the harness has been told
  // to treat carefully, is not easy by definition.
  const HARD = [
    /\bhuman[- ]gate\b/i,
    /\bmigration\b/i,
    /\bschema\b/i,
    /\brefactor\b/i,
    /\bconcurren/i,
    /\bdeadlock\b/i,
    /\brace\b/i,
    /\bprotocol\b/i,
    /\bnetns\b/i,
    /\b(vpn|vopono|iptables|nftables)\b/i,
    /\bdependenc/i,
    /\bgo\.mod\b/i,
    /\bengine\//i,
    /\brpc\b/i,
    /\binterface\b/i,
    /\bsupervisor\b/i,
    /\bsecurity\b/i,
  ];
  if (HARD.some((re) => re.test(text))) return "normal";
  if (text.length > 2500) return "normal";
  const scopeItems = (text.match(/^\s*\d+\.\s/gm) ?? []).length;
  if (scopeItems > 2) return "normal";

  return "easy";
}

/**
 * Pick a model for a cycle.
 *
 * @param {{needsTools?: boolean, difficulty?: "easy"|"normal", prefer?: string, exclude?: string[]}} [req]
 * @returns {Promise<{model: string|null, tier: string|null, difficulty: string, reason: string, available: boolean}>}
 */
export async function route(req = {}) {
  const needsTools = req.needsTools !== false;
  const difficulty = req.difficulty === "easy" ? "easy" : "normal";
  const available = new Set((await discoverModels()).map((m) => m.full));
  const exclude = new Set(req.exclude ?? []);
  const learned = loadLearnedList();

  // An explicit pin (SHARZA_MODEL) wins over tier routing, so the harness can
  // be told to use one specific model without editing the candidate lists.
  // It is still subject to cooldowns and to discovery: a cooled or unreachable
  // pin falls through to the normal tier order below.
  const pinned = process.env.SHARZA_MODEL;
  if (pinned && !exclude.has(pinned) && (available.size === 0 || available.has(pinned))) {
    return {
      model: pinned,
      tier: "pinned",
      difficulty,
      reason: `${pinned} pinned via SHARZA_MODEL`,
      available: true,
    };
  }

  let order = ORDER_BY_DIFFICULTY[difficulty];
  if (req.prefer) {
    order = [req.prefer, ...order.filter((name) => name !== req.prefer)];
  }
  // Explicitly tool-free work gets the free local tier first: it is the
  // cheapest option and the one thing those models are trusted with.
  if (!needsTools) {
    order = ["local-weak", ...order.filter((name) => name !== "local-weak")];
  }

  for (const name of order) {
    const tier = TIERS.find((t) => t.name === name);
    if (!tier) continue;
    if (needsTools && !tier.tools) continue;
    for (const candidate of candidatesFor(tier, learned)) {
      if (isExcluded(candidate, exclude)) continue;
      if (available.size > 0 && !available.has(candidate)) continue;
      return {
        model: candidate,
        tier: tier.name,
        difficulty,
        reason:
          available.size === 0
            ? `model discovery unavailable; using configured candidate ${candidate}`
            : `${candidate} is reachable and ${tier.tools ? "supports tools" : "is tool-free by policy"} (${difficulty} task)`,
        available: true,
      };
    }
  }

  return {
    model: null,
    tier: null,
    difficulty,
    reason: needsTools
      ? "no reachable model with working tool use; refusing to start a cycle that cannot build"
      : "no reachable model",
    available: false,
  };
}

/** Lowercased haystack of everything a failed run left behind. */
function failureSignals(err = {}) {
  return [err.body, err.message, err.stderr, err.stdout]
    .filter((s) => typeof s === "string" && s.length > 0)
    .join("\n")
    .toLowerCase();
}

/**
 * How long the whole harness stops after the plan's allowance runs out.
 *
 * Six hours, because the allowance is not something a retry replenishes. The
 * Go allowance meters on rolling/weekly/monthly windows, so a cycle started
 * five minutes after the wall appears spends a run rediscovering it, and a
 * service loop that retries forever produces a stream of agents that all fail
 * the same way. Sleeping is the honest response: nothing is lost by waiting,
 * and everything spent on retries is wasted.
 */
export const RESOURCE_PAUSE_MS = 6 * 3_600_000;

/**
 * Detect exhaustion of the OpenCode allowance, which routing cannot fix.
 *
 * This is deliberately narrower than the quota check in `reportCooldown`. A
 * 429 is a per-model allowance and the documented policy is to ride it by
 * picking the next candidate. Exhausting the plan is different: every
 * candidate draws on the same allowance, so walking the tier list spends an
 * agent per candidate to learn the same thing.
 *
 * The strings are the ones this opencode build actually emits, taken from
 * `~/.local/share/opencode/log/opencode.log` and the binary's own error text:
 * `AI.Error: Go usage limit exceeded`, `usage limit reached`, `RESOURCE_EXHAUSTED`,
 * plus the Console budget wording. Matching them is guessing at an
 * implementation detail, so the set is kept broad and the behaviour is a
 * pause, which is recoverable, rather than a permanent downgrade.
 *
 * `err.silent` means the run produced no assistant text at all. That matters
 * for the watchdog case: a run that answered for two hours and was killed at
 * the limit is slow, not out of quota and keeps the ordinary cooldown path,
 * while one killed after answering nothing is the shape of a rejected request
 * being retried. On this host the later is usually the allowance.
 *
 * @param {{status?: number, body?: string, message?: string, stderr?: string, stdout?: string, silent?: boolean}} err
 * @returns {string|null} a short human-readable reason, or null when this is
 *   not an exhaustion failure
 */
export function resourceExhaustion(err = {}) {
  const signals = failureSignals(err);
  if (!signals) return null;

  if (signals.includes("go usage limit exceeded")) return "the OpenCode Go usage limit was exceeded";
  if (signals.includes("usage limit reached") || signals.includes("usage limit")) {
    return "the provider reported a usage limit";
  }
  if (signals.includes("resource_exhausted") || signals.includes("resourceexhausted")) {
    return "the provider reported resource exhaustion";
  }
  if (/\bquota exceeded\b/.test(signals) || signals.includes("exceeded your current quota")) {
    return "the provider reported an exceeded quota";
  }
  if (signals.includes("insufficient quota") || signals.includes("insufficient balance")) {
    return "the account has insufficient quota";
  }
  if (signals.includes("limit exhausted") || signals.includes("budget exceeded")) {
    return "the allowance is exhausted";
  }
  if (signals.includes("is out of credits") || signals.includes("package has expired")) {
    return "the workspace is out of credits";
  }
  if (err.silent && signals.includes("[harness] timed out")) {
    return "the run timed out without producing any answer";
  }
  return null;
}

/**
 * Report a rate-limit or quota failure for a model, so the next cycle can
 * prefer something else.
 *
 * Returns true when a cooldown was recorded and false when the failure did not
 * look quota-shaped. The caller uses the return value so "did we act on this"
 * is decided once, here, rather than guessed again at the call site.
 *
 * A limit cools the model for the reset time the provider reports, or six hours
 * when it reports none. A timeout cools it for 30 minutes, since it is not a
 * limit but may still mean the model is struggling.
 *
 * @param {string} model
 * @param {{status?: number, body?: string, message?: string, stderr?: string, stdout?: string}} err
 * @returns {Promise<boolean>}
 */
export async function reportCooldown(model, err = {}) {
  const signals = failureSignals(err);
  const exhausted = resourceExhaustion(err);

  const quotaish =
    exhausted !== null ||
    err.status === 429 ||
    err.status === 503 ||
    signals.includes("rate limit") ||
    signals.includes("ratelimit") ||
    signals.includes("quota") ||
    signals.includes("resource_exhausted") ||
    signals.includes("resourceexhausted") ||
    signals.includes("overloaded") ||
    signals.includes("too many requests") ||
    signals.includes("timed out") ||
    signals.includes("timeout") ||
    /\b429\b/.test(signals);

  if (!quotaish) return false;

  // A limit cools the model for the reset time OpenCode reports, or six hours
  // when it reports none. A timeout is not a limit, so it gets a short cooldown.
  const timedOut = !exhausted && (signals.includes("timed out") || signals.includes("timeout"));
  const cooldownMs = timedOut ? 30 * 60_000 : (resetHintMs(signals) ?? RESOURCE_PAUSE_MS);
  // Go's allowance is shared by every opencode-go model, so a Go limit cools
  // the whole provider. Anything else cools just the model that failed.
  const key = exhausted && goScope(signals) ? "opencode-go/*" : model;
  recordCooldown(key, cooldownMs, exhausted ?? (timedOut ? "timeout" : "rate limit"));
  return true;
}

/**
 * Write one cooldown entry. Used for provider limits, and for an agent that
 * crashed without a limit message, so a model that cannot run is not retried
 * every cycle.
 *
 * @param {string} key model id or `provider/*`
 * @param {number} ms how long to cool it
 * @param {string} reason
 */
export function recordCooldown(key, ms, reason) {
  const path = new URL("./.state/cooldowns.json", import.meta.url);
  mkdirSync(new URL("./.state/", import.meta.url), { recursive: true });
  let state = {};
  try {
    state = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    state = {};
  }
  state[key] = { until: Date.now() + ms, at: new Date().toISOString(), reason };
  writeFileSync(path, JSON.stringify(state, null, 2));
}

/** Whether a failure is about the shared OpenCode Go allowance. */
function goScope(signals) {
  return signals.includes("opencode go") || signals.includes("go usage limit");
}

/**
 * Read a reset time from a provider's limit message, if it gives one.
 *
 * Understands `retry-after: <seconds>`, `try again in <n> <unit>` and
 * `resets in <n> <unit>`. Returns null when the message has no such hint, so
 * the caller falls back to the default. Capped at seven days as a sanity bound.
 *
 * @param {string} signals lowercased failure text
 * @returns {number|null}
 */
export function resetHintMs(signals = "") {
  const text = String(signals).toLowerCase();
  const retryAfter = text.match(/retry-after\W{0,3}(\d+)/);
  if (retryAfter) return clampMs(Number(retryAfter[1]) * 1000);
  const unit = {
    second: 1_000, seconds: 1_000, sec: 1_000, s: 1_000,
    minute: 60_000, minutes: 60_000, min: 60_000, m: 60_000,
    hour: 3_600_000, hours: 3_600_000, hr: 3_600_000, h: 3_600_000,
    day: 86_400_000, days: 86_400_000, d: 86_400_000,
  };
  const relative = text.match(/(?:try again in|resets? in|retry in|available in)\s+(\d+(?:\.\d+)?)\s*(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d)\b/);
  if (relative) return clampMs(Number(relative[1]) * unit[relative[2]]);
  return null;
}

function clampMs(ms) {
  return Math.min(Math.max(ms, 1_000), 7 * 86_400_000);
}

/** Whether a candidate is excluded by a model id or a provider-wide cooldown. */
function isExcluded(candidate, exclude) {
  if (exclude.has(candidate)) return true;
  const provider = candidate.slice(0, candidate.indexOf("/"));
  return exclude.has(`${provider}/*`);
}

/**
 * Return models currently in cooldown.
 *
 * @returns {Promise<string[]>}
 */
export async function cooledDown() {
  return Object.keys(activeCooldowns());
}

/** Cooldown entries that have not expired yet, keyed by model or `provider/*`. */
function activeCooldowns() {
  const path = new URL("./.state/cooldowns.json", import.meta.url);
  try {
    const state = JSON.parse(readFileSync(path, "utf8"));
    const now = Date.now();
    return Object.fromEntries(Object.entries(state).filter(([, v]) => (v.until ?? 0) > now));
  } catch {
    return {};
  }
}

/**
 * When the first active cooldown among these candidates expires, so the
 * harness can wait for it instead of retrying every few minutes.
 *
 * @param {string[]} candidates model ids to consider (tool-capable tiers)
 * @returns {number|null} epoch milliseconds, or null when nothing is cooling
 */
export function cooldownEndsAt(candidates = []) {
  const active = activeCooldowns();
  const ends = candidates
    .map((c) => {
      const provider = c.slice(0, c.indexOf("/"));
      return [active[c], active[`${provider}/*`]].filter(Boolean).map((e) => e.until);
    })
    .flat();
  return ends.length > 0 ? Math.min(...ends) : null;
}

/** Every tool-capable candidate, in preference order. */
export function toolCandidates(learned = loadLearnedList()) {
  return TIERS.filter((t) => t.tools).flatMap((t) => candidatesFor(t, learned));
}

const MODEL_LIST_FILE = new URL("./.state/model-list.json", import.meta.url);

/** Fewer live models than this means discovery failed, so the list is left alone. */
const MIN_LIVE_MODELS = 10;

/**
 * The learned candidate list written by refreshModelList(), or null before the
 * first refresh. The curated TIERS are the starting point; this is what the
 * weekly check has since kept current.
 */
export function loadLearnedList(file = MODEL_LIST_FILE) {
  try {
    const learned = JSON.parse(readFileSync(file, "utf8"));
    return learned && typeof learned === "object" ? learned : null;
  } catch {
    return null;
  }
}

/** Candidate ids for a tier: the learned list when there is one, else the curated list. */
export function candidatesFor(tier, learned = loadLearnedList()) {
  const list = learned?.[tier.name];
  return Array.isArray(list) ? list : tier.candidates;
}

const isFreeOrGo = (id) =>
  id.startsWith("opencode-go/") || (id.startsWith("opencode/") && /free|big-pickle/.test(id));

/**
 * Bring the tool-tier lists in line with what OpenCode reports.
 *
 * Ids that OpenCode no longer lists are removed. New OpenCode Go and free
 * OpenCode models are added to the end of each tool tier, ahead of Google, so
 * models already proven in a cycle are still tried first. A new model is only
 * used once everything ahead of it is cooling or unavailable. Nothing is added
 * for Google or local models.
 *
 * Skipped when discovery returns too few models, so a failed lookup cannot
 * wipe the list.
 *
 * @param {Array<{full: string}>} discovered output of discoverModels()
 * @param {{file?: URL|string}} [opts]
 * @returns {{skipped: boolean, added: string[], removed: string[]}}
 */
export function refreshModelList(discovered = [], { file = MODEL_LIST_FILE } = {}) {
  const live = new Set(discovered.map((m) => m.full));
  if (live.size < MIN_LIVE_MODELS) return { skipped: true, added: [], removed: [] };

  const learned = loadLearnedList(file) ?? {};
  const toolTiers = TIERS.filter((t) => t.tools);
  const removed = new Set();
  const known = new Set();
  const next = {};
  for (const tier of toolTiers) {
    const current = candidatesFor(tier, learned);
    current.forEach((id) => known.add(id));
    next[tier.name] = current.filter((id) => {
      if (live.has(id)) return true;
      removed.add(id);
      return false;
    });
  }

  const added = [...live].filter((id) => !known.has(id) && isFreeOrGo(id)).sort();
  for (const tier of toolTiers) {
    const list = next[tier.name];
    const google = list.findIndex((id) => id.startsWith("google/"));
    list.splice(google < 0 ? list.length : google, 0, ...added);
  }

  const filePath = file instanceof URL ? fileURLToPath(file) : file;
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(
    file,
    `${JSON.stringify({ checkedAt: new Date().toISOString(), ...next, lastChanges: { added, removed: [...removed] } }, null, 2)}\n`,
  );
  return { skipped: false, added, removed: [...removed].sort() };
}
