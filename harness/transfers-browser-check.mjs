// SPDX-License-Identifier: GPL-3.0-or-later
//
// Live browser check of the Transfers panel's verification state.
//
// It builds sharzad and sharza-ctl into a scratch dir, starts the daemon
// against a temp config and state dir (no workers, so no network peers), seeds
// one Gnutella-only job and one BitTorrent magnet job through the control
// socket, then drives the served page in Chrome and reads the rendered DOM.
//
// Pass condition: the Gnutella-only job shows an "unverified" badge and the
// explanatory note; the BitTorrent job shows "verified" and no unverified
// badge. Screenshots and a JSON report are written to
// /tmp/opencode/sharza-transfers/.
//
// Playwright and Chrome run out of tree, here, never in the daemon. The daemon
// stays cgo-free. Set PLAYWRIGHT_MODULE to override the Playwright location.
//
//   node harness/transfers-browser-check.mjs
import { spawn, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..');
const OUT = '/tmp/opencode/sharza-transfers';
const GO = process.env.SHARZA_GO || path.join(os.homedir(), 'sdk/go/bin/go');
const PLAYWRIGHT =
  process.env.PLAYWRIGHT_MODULE ||
  '/home/jonne/Projects/opencode-mobile/node_modules/playwright';
const CDP_URL = process.env.SHARZA_CDP_URL || 'http://127.0.0.1:9223';
const CHROME = process.env.SHARZA_CHROME || '/usr/bin/google-chrome';

const GNUTELLA_URI = 'gnutella://127.0.0.1:16399/seed-file-1';
const MAGNET_URI =
  'magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=sharza-bt-check';

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', ...opts });
  if (r.status !== 0) {
    throw new Error(`${cmd} ${args.join(' ')} exited ${r.status}: ${r.stderr || r.stdout}`);
  }
  return r;
}

async function waitFor(fn, what, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      last = e;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`timed out waiting for ${what}${last ? `: ${last.message}` : ''}`);
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  // Short path on purpose: a unix socket path is limited to ~108 bytes.
  const work = fs.mkdtempSync(path.join(OUT, 'run-'));
  const stateDir = path.join(work, 'state');
  const bin = path.join(work, 'bin');
  fs.mkdirSync(bin, { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });

  const sharzad = path.join(bin, 'sharzad');
  const sharzaCtl = path.join(bin, 'sharza-ctl');
  run(GO, ['build', '-o', sharzad, './cmd/sharzad'], { cwd: repo });
  run(GO, ['build', '-o', sharzaCtl, './cmd/sharza-ctl'], { cwd: repo });

  const webPort = await freePort();
  const gnutellaPort = await freePort();
  const cfgPath = path.join(work, 'sharza.json');
  fs.writeFileSync(
    cfgPath,
    JSON.stringify(
      {
        state_dir: stateDir,
        socket_path: path.join(stateDir, 'sharzad.sock'),
        web_listen: `127.0.0.1:${webPort}`,
        download_dir: path.join(stateDir, 'downloads'),
        worker_roles: [],
        gnutella_enabled: false,
        gnutella_listen: `127.0.0.1:${gnutellaPort}`,
        gnutella_peers: [],
        gnutella_caches: [],
        gnutella_khl_hosts: [],
        ed2k_servers: [],
      },
      null,
      2,
    ),
  );
  const base = `http://127.0.0.1:${webPort}`;

  const daemonLog = fs.openSync(path.join(work, 'sharzad.log'), 'w');
  const daemon = spawn(sharzad, ['--config', cfgPath, '--no-workers'], {
    stdio: ['ignore', daemonLog, daemonLog],
  });
  let daemonExited = false;
  daemon.on('exit', () => (daemonExited = true));

  let browser;
  let profile;
  try {
    await waitFor(async () => {
      if (daemonExited) throw new Error('sharzad exited during startup');
      const r = await fetch(`${base}/api/jobs`);
      return r.ok;
    }, 'sharzad web /api/jobs');
    check('daemon serves /api/jobs', true, base);

    // Seed through the control socket, the same path a user takes.
    const ctl = (...args) =>
      run(sharzaCtl, ['-config', cfgPath, ...args]).stdout;
    const addGnu = ctl('add', GNUTELLA_URI);
    const addBt = ctl('add', MAGNET_URI);
    fs.writeFileSync(path.join(work, 'add-gnutella.txt'), addGnu);
    fs.writeFileSync(path.join(work, 'add-magnet.txt'), addBt);

    const jobsText = ctl('jobs');
    fs.writeFileSync(path.join(OUT, 'cli-jobs.txt'), jobsText);
    const apiJobs = await (await fetch(`${base}/api/jobs`)).json();
    fs.writeFileSync(path.join(OUT, 'api-jobs.json'), JSON.stringify(apiJobs, null, 2));

    const gnuJob = apiJobs.find((j) => j.uris?.includes(GNUTELLA_URI));
    const btJob = apiJobs.find((j) => j.uris?.includes(MAGNET_URI));
    check('gnutella job stored once', Boolean(gnuJob), gnuJob?.id);
    check('magnet job stored once', Boolean(btJob), btJob?.id);
    check(
      'API reports gnutella job unverified',
      gnuJob?.verification === 'unverified',
      String(gnuJob?.verification),
    );
    check(
      'API reports magnet job verified',
      btJob?.verification === 'verified',
      String(btJob?.verification),
    );

    // Browser: prefer the dedicated Chrome on 9223, fall back to a throwaway
    // headless profile so the check runs when that Chrome is not open.
    const { chromium } = createRequire(import.meta.url)(PLAYWRIGHT);
    let page;
    let browserMode;
    try {
      browser = await chromium.connectOverCDP(CDP_URL, { timeout: 3000 });
      const ctx = browser.contexts()[0] || (await browser.newContext());
      page = await ctx.newPage();
      browserMode = `cdp ${CDP_URL}`;
    } catch {
      profile = fs.mkdtempSync(path.join(os.tmpdir(), 'sharza-chrome-'));
      const ctx = await chromium.launchPersistentContext(profile, {
        executablePath: CHROME,
        headless: true,
        viewport: { width: 1280, height: 900 },
        args: ['--no-first-run', '--no-default-browser-check'],
      });
      browser = ctx;
      page = ctx.pages()[0] || (await ctx.newPage());
      browserMode = `throwaway headless profile (${CHROME})`;
    }
    check('browser attached', true, browserMode);

    const consoleMsgs = [];
    page.on('console', (m) => {
      if (m.type() === 'error' || m.type() === 'warning') consoleMsgs.push(`[${m.type()}] ${m.text()}`);
    });
    page.on('pageerror', (e) => consoleMsgs.push(`[pageerror] ${e.message}`));

    await page.goto(`${base}/`, { waitUntil: 'load' });
    await page.waitForFunction(
      () => document.querySelectorAll('#transfers table tbody tr').length >= 2,
      null,
      { timeout: 15000 },
    );
    await page.waitForTimeout(1000);

    const rows = await page.$$eval('#transfers tbody tr', (trs) =>
      trs.map((tr) => {
        const cells = Array.from(tr.cells).map((c) => c.innerText.trim());
        const badge = tr.querySelector('.badge');
        return {
          id: cells[0],
          state: cells[2],
          verified: cells[4],
          badgeClass: badge ? badge.className : null,
          badgeText: badge ? badge.textContent.trim() : null,
        };
      }),
    );
    const noteEls = await page.$$eval('#transfers .note', (els) =>
      els.map((e) => e.innerText.trim()),
    );

    const gnuRow = rows.find((r) => r.id === gnuJob?.id);
    const btRow = rows.find((r) => r.id === btJob?.id);

    check(
      'gnutella row shows unverified badge',
      gnuRow?.badgeText === 'unverified' && gnuRow.badgeClass.includes('unverified'),
      `${gnuRow?.badgeClass} :: ${gnuRow?.badgeText}`,
    );
    check(
      'magnet row shows verified badge',
      btRow?.badgeText === 'verified' && btRow.badgeClass.includes('verified') &&
        !btRow.badgeClass.includes('unverified'),
      `${btRow?.badgeClass} :: ${btRow?.badgeText}`,
    );
    check('one explanatory note under the table', noteEls.length === 1, `${noteEls.length} note(s)`);
    const note = noteEls[0] || '';
    check(
      'note explains the missing verifiable source',
      note.includes('no verifiable source') && note.includes('Gnutella has no content hash') &&
        note.includes('not trusted as verified'),
      note,
    );
    check('no console errors or page errors', consoleMsgs.length === 0, consoleMsgs.join(' | ') || 'none');

    const panel = await page.$('#transfers');
    await page.screenshot({ path: path.join(OUT, 'transfers-full.png'), fullPage: true });
    if (panel) await panel.screenshot({ path: path.join(OUT, 'transfers-panel.png') });
    check('screenshots saved', fs.existsSync(path.join(OUT, 'transfers-panel.png')), path.join(OUT, 'transfers-panel.png'));

    const report = {
      when: new Date().toISOString(),
      browser: browserMode,
      url: `${base}/`,
      rows,
      note,
      consoleMsgs,
      cliJobs: jobsText,
      apiJobs,
      screenshots: [path.join(OUT, 'transfers-panel.png'), path.join(OUT, 'transfers-full.png')],
      checks: results,
      passed: results.every((r) => r.ok),
    };
    fs.writeFileSync(path.join(OUT, 'browser-check.json'), JSON.stringify(report, null, 2));
    console.log(`\nworkdir: ${work}`);
  } finally {
    if (browser) await browser.close().catch(() => {});
    if (!daemonExited) {
      daemon.kill('SIGTERM');
      await waitFor(async () => daemonExited, 'sharzad to exit', 10000).catch(() => {
        daemon.kill('SIGKILL');
      });
    }
    fs.closeSync(daemonLog);
    if (profile) fs.rmSync(profile, { recursive: true, force: true });
  }
}

main()
  .then(() => {
    const failed = results.filter((r) => !r.ok);
    console.log(failed.length ? `\n${failed.length} check(s) FAILED` : `\nall ${results.length} checks PASSED`);
    process.exit(failed.length ? 1 : 0);
  })
  .catch((e) => {
    console.error('TRANSFERS BROWSER CHECK ERROR:', e && e.stack ? e.stack : e);
    process.exit(2);
  });
