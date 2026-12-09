#!/usr/bin/env node
// Browser evidence for spikes/wasm-reader-probe (#89).
//
// Serves the built probe, drives it in a real Chromium, and asserts the claims
// `docs/browser-storage.md` makes:
//
//   1. FTS5 exists in this SQLite build.
//   2. The cache's schema subset applies (`spaces`, `nodes`, `outbox`,
//      `nodes_fts`), and its real search statement (`snippet` + `bm25`) returns
//      ranked hits.
//   3. A *released* savepoint's writes survive; a *rolled-back* one's do not.
//      An `optional()` miss returns None. The outbox ignores a duplicate nonce
//      and drains in `ord` order.
//   4. The database persists: a *second page load* sees the same rows, the same
//      FTS index, the same outbox queue, and the released payload.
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
    assert(
      written.nodes_ingested === 3 && written.fts_after_ingest === 3,
      `3 nodes + 3 FTS rows ingested (got ${written.nodes_ingested}/${written.fts_after_ingest})`,
      checks,
    );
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

    // Savepoints: rusqlite's `Savepoint` drops with ROLLBACK, so the old probe
    // was observing a rollback and calling it a release. Now each branch is
    // asserted by the row's presence, and both effects are re-checked after the
    // page reload below.
    assert(written.savepoint_commit_released, 'savepoint().commit() released its insert', checks);
    assert(
      written.nodes_after_release === 4,
      `released savepoint left 4 nodes (got ${written.nodes_after_release})`,
      checks,
    );
    assert(
      written.fts_after_release === 4,
      `released savepoint left 4 FTS rows (got ${written.fts_after_release})`,
      checks,
    );
    assert(
      written.savepoint_rollback_deleted === 1,
      `savepoint error branch deleted 1 FTS row (got ${written.savepoint_rollback_deleted})`,
      checks,
    );
    assert(
      written.fts_inside_rolled_back_savepoint === 3,
      `inside the savepoint the delete was visible (got ${written.fts_inside_rolled_back_savepoint})`,
      checks,
    );
    assert(
      written.fts_after_rollback === 4,
      `ROLLBACK TO ... RELEASE restored the row: 4 FTS rows (got ${written.fts_after_rollback})`,
      checks,
    );
    assert(
      written.released_payload === '090909',
      `RELEASE kept the savepoint's UPDATE (payload ${written.released_payload})`,
      checks,
    );

    assert(written.optional_miss_is_none, 'optional() miss returns None, not an error', checks);

    // Outbox: one row, a duplicate nonce ignored, then a second nonce.
    assert(written.outbox_queued, 'first outbox enqueue inserted a row', checks);
    assert(
      written.outbox_duplicate_ignored,
      're-enqueuing the same client_nonce was an INSERT OR IGNORE no-op',
      checks,
    );
    assert(written.outbox_second_queued, 'a different nonce inserted a second row', checks);
    assert(written.outbox_len === 2, `outbox holds 2 drafts (got ${written.outbox_len})`, checks);
    assert(
      Array.isArray(written.outbox_order) && written.outbox_order.length === 2,
      `ORDER BY ord returned 2 rows (got ${JSON.stringify(written.outbox_order)})`,
      checks,
    );
    // `ord` is 1 then 3, not 1 then 2: with AUTOINCREMENT, the *ignored*
    // duplicate attempt still reserves a sequence value. So what is asserted is
    // the property the queue actually depends on — `ord` strictly increases in
    // enqueue order — not consecutive ids.
    const ordNumbers = written.outbox_order.map((row) => Number(row.split(':')[0]));
    assert(
      ordNumbers.length === 2 &&
        ordNumbers[0] < ordNumbers[1] &&
        written.outbox_order[0].endsWith('abababababababababababababababab') &&
        written.outbox_order[1].endsWith('cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd'),
      `outbox drains in enqueue order with strictly increasing ord: ${JSON.stringify(written.outbox_order)}`,
      checks,
    );

    // The persistence claim, measured across a real navigation.
    assert(
      reopened.nodes === 4,
      `reopened database still holds the released-savepoint node (got ${reopened.nodes} nodes)`,
      checks,
    );
    assert(
      reopened.fts_rows === 4,
      `reopened FTS index still holds 4 rows, rollback restored the fifth (got ${reopened.fts_rows})`,
      checks,
    );
    assert(
      reopened.released_payload === '090909',
      `reopened node kept the RELEASEd payload (got ${reopened.released_payload})`,
      checks,
    );
    assert(
      reopened.outbox_len === 2,
      `reopened outbox still holds both drafts (got ${reopened.outbox_len})`,
      checks,
    );
    assert(
      JSON.stringify(reopened.outbox_order) === JSON.stringify(written.outbox_order),
      `reopened outbox keeps the same ord order: ${JSON.stringify(reopened.outbox_order)}`,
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
