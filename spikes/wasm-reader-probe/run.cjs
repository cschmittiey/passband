#!/usr/bin/env node
// Browser evidence for spikes/wasm-reader-probe (#89).
//
// Serves the built probe, drives it in a real Chromium, and asserts the claims
// `docs/browser-storage.md` makes:
//
//   1. FTS5 exists in this SQLite build.
//   2. The cache's real schema applies, and its real search statement
//      (`snippet` + `bm25`) returns ranked hits.
//   3. A savepoint, an `optional()` miss, and an outbox enqueue all behave.
//   4. The database persists: a *second page load* sees the same rows, the same
//      FTS index, and the same outbox queue.
//
// Exits non-zero on any failed assertion, so it is usable as a gate.
//
// Usage: node run.cjs <web-dir> [--chromium <path>]
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const DEFAULTS = {
  // Playwright's browser revision changes between releases; the harness takes an
  // explicit path so it does not depend on `npx playwright install` matching.
  chromium: process.env.PASSBAND_CHROMIUM || '',
  playwright: process.env.PASSBAND_PLAYWRIGHT || 'playwright',
};

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json',
};

function parseArgs(argv) {
  const args = { webDir: argv[2] };
  for (let i = 3; i < argv.length; i += 1) {
    if (argv[i] === '--chromium') args.chromium = argv[i + 1];
    if (argv[i] === '--playwright') args.playwright = argv[i + 1];
  }
  return args;
}

// A minimal static server. The COOP/COEP headers make this a cross-origin
// isolated secure context, which OPFS requires.
function serve(root) {
  const server = http.createServer((request, response) => {
    let pathname = decodeURIComponent(request.url.split('?')[0]);
    if (pathname === '/') pathname = '/index.html';
    const file = path.join(root, pathname);
    if (!file.startsWith(root) || !fs.existsSync(file)) {
      response.writeHead(404);
      response.end('not found');
      return;
    }
    response.writeHead(200, {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cache-Control': 'no-store',
    });
    response.end(fs.readFileSync(file));
  });
  return server;
}

// Loads one phase in the page and returns what the worker reported.
async function runPhase(page, origin, phase) {
  await page.goto(`${origin}/index.html?phase=${phase}`, { waitUntil: 'load' });
  await page.waitForFunction('window.__done === true', null, { timeout: 60_000 });
  const state = await page.evaluate(() => ({
    result: window.__result,
    error: window.__error,
  }));
  if (state.error) throw new Error(`${phase} phase failed: ${state.error}`);
  return JSON.parse(state.result);
}

function assert(condition, message, checks) {
  checks.push({ ok: Boolean(condition), message });
}

(async () => {
  const args = parseArgs(process.argv);
  if (!args.webDir) throw new Error('usage: node run.cjs <web-dir> [--chromium <path>]');

  const { chromium } = require(DEFAULTS.playwright);
  const webDir = path.resolve(args.webDir);
  const server = serve(webDir);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;

  // A persistent profile is what makes the second navigation share OPFS with
  // the first, the way a returning visitor would.
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'passband-wasm-probe-'));
  const launchOptions = {
    args: ['--no-sandbox'],
    // Keep the context isolated from any installed browser extensions.
    ignoreHTTPSErrors: false,
  };
  if (args.chromium || DEFAULTS.chromium) {
    launchOptions.executablePath = args.chromium || DEFAULTS.chromium;
  }

  const context = await chromium.launchPersistentContext(profile, launchOptions);
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(String(error)));
  page.on('console', (message) => {
    if (message.type() === 'error') pageErrors.push(message.text());
  });

  const checks = [];
  try {
    const written = await runPhase(page, origin, 'write');
    const reopened = await runPhase(page, origin, 'read');

    assert(written.fts5, 'SQLite is built with ENABLE_FTS5', checks);
    assert(
      written.journal_mode === 'delete',
      `journal_mode degrades to "delete" under the OPFS VFS (got "${written.journal_mode}")`,
      checks,
    );
    assert(written.nodes === 3, `3 nodes ingested (got ${written.nodes})`, checks);
    assert(
      written.search_hits === 2,
      `FTS5 MATCH 'quick' ranked 2 hits (got ${written.search_hits})`,
      checks,
    );
    assert(
      written.search.every((hit) => hit.includes('<b>quick</b>')),
      'each hit carries a snippet with <b> around the term',
      checks,
    );
    assert(written.savepoint_deleted === 1, 'savepoint deleted 1 row', checks);
    assert(written.optional_miss_is_none, 'optional() miss returns None, not an error', checks);
    assert(written.outbox_queued, 'outbox enqueue reported a new row', checks);
    assert(written.outbox_len === 1, `outbox holds 1 draft (got ${written.outbox_len})`, checks);

    // The persistence claim, measured across a real navigation.
    assert(
      reopened.nodes === 3,
      `reopened database still holds 3 nodes (got ${reopened.nodes})`,
      checks,
    );
    assert(
      reopened.fts_rows === written.fts_rows,
      `reopened FTS index unchanged (${written.fts_rows} rows)`,
      checks,
    );
    assert(
      reopened.outbox_len === 1,
      `reopened outbox still holds the draft (got ${reopened.outbox_len})`,
      checks,
    );
    assert(
      JSON.stringify(reopened.search) === JSON.stringify(written.search),
      'reopened search returns identical ranked hits',
      checks,
    );
    assert(
      reopened.notes.some((note) => note.includes('topic_id_cbor_roundtrip=') &&
        !note.includes('MISMATCH') && !note.includes('error')),
      'a real passband-dag topic id round-trips through passband-proto CBOR on wasm',
      checks,
    );

    const report = {
      write: written,
      reopened,
      checks,
      pageErrors,
      passed: checks.every((check) => check.ok) && pageErrors.length === 0,
    };
    console.log(JSON.stringify(report, null, 2));

    for (const check of checks) {
      if (!check.ok) console.error(`FAIL ${check.message}`);
    }
    if (pageErrors.length) console.error(`FAIL page errors: ${JSON.stringify(pageErrors)}`);

    await context.close();
    server.close();
    fs.rmSync(profile, { recursive: true, force: true });
    process.exit(report.passed ? 0 : 1);
  } catch (error) {
    console.error(`FAIL ${error.message}`);
    await context.close();
    server.close();
    fs.rmSync(profile, { recursive: true, force: true });
    process.exit(1);
  }
})();
