// SPDX-License-Identifier: GPL-3.0-or-later
//
// loop.test.mjs - the daemon loop must alert once, with an actionable message,
// when local main diverges from origin/main instead of retrying silently for
// days.
//
// Run: node --test harness/loop.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const LOOP = path.join(
  process.env.HOME ?? "/home/jonne",
  ".config/opencode/bin/sharza-dev-loop.sh",
);

function run(args, cwd, env = {}) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: "pipe",
    env: { ...process.env, ...env },
  }).trim();
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

test("stuck fast-forward sends one actionable alert, not a ping per retry", async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "sharza-loop-"));
  const remote = path.join(dir, "remote.git");
  const repo = path.join(dir, "repo");
  const other = path.join(dir, "other");

  const notifications = [];
  const sink = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      try {
        notifications.push(JSON.parse(body));
      } catch {
        notifications.push({ raw: body });
      }
      res.writeHead(200);
      res.end("ok");
    });
  });
  await new Promise((resolve) => sink.listen(0, "127.0.0.1", resolve));
  const port = sink.address().port;

  t.after(() => {
    sink.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const env = {
    GIT_AUTHOR_NAME: "Test",
    GIT_AUTHOR_EMAIL: "test@example.com",
    GIT_COMMITTER_NAME: "Test",
    GIT_COMMITTER_EMAIL: "test@example.com",
  };
  run(["init", "--bare", "-q", "-b", "main", remote], dir);
  run(["clone", "-q", remote, repo], dir, env);
  writeFileSync(path.join(repo, "base.txt"), "base\n");
  run(["add", "-A"], repo);
  run(["commit", "-q", "-m", "base"], repo, env);
  run(["push", "-q", "-u", "origin", "main"], repo, env);

  // Advance origin/main from another clone so local main cannot fast-forward.
  run(["clone", "-q", remote, other], dir, env);
  writeFileSync(path.join(other, "remote.txt"), "remote\n");
  run(["add", "-A"], other);
  run(["commit", "-q", "-m", "remote"], other, env);
  run(["push", "-q", "origin", "main"], other, env);

  // A local commit on main, as happens when a cycle commits on main after an
  // external checkout. ntfy.mjs must be tracked or git clean removes it.
  mkdirSync(path.join(repo, "harness"));
  copyFileSync(path.join(REPO, "harness/ntfy.mjs"), path.join(repo, "harness/ntfy.mjs"));
  writeFileSync(path.join(repo, "local.txt"), "local\n");
  run(["add", "-A"], repo);
  run(["commit", "-q", "-m", "stranded local commit"], repo, env);

  const child = spawn(LOOP, [], {
    env: {
      ...process.env,
      ...env,
      SHARZA_REPO: repo,
      NODE: process.execPath,
      SHARZA_FAIL_INTERVAL: "1",
      NTFY_URL: `http://127.0.0.1:${port}`,
      NTFY_TOPIC: "test",
    },
    stdio: "ignore",
  });
  t.after(() => child.kill("SIGTERM"));

  // 1s retry interval: wait for the first alert, then several more retries.
  for (let i = 0; i < 40 && notifications.length === 0; i++) await sleep(100);
  await sleep(2500);
  child.kill("SIGTERM");
  await new Promise((resolve) => child.once("exit", resolve));

  assert.equal(notifications.length, 1, "one alert despite repeated retries");
  const n = notifications[0];
  assert.equal(n.title, "Sharza harness stuck");
  assert.equal(n.priority, 4);
  assert.match(n.message, /no cycles are running/);
  assert.match(n.message, /Stop sharza-dev\.service/);
  assert.match(n.message, /reset local main to origin\/main/);
});
