#!/usr/bin/env node
// Chromium harness for the browser reader (#89, #14).
//
// Serves `browser/tests/page/` over a cross-origin-isolated secure context,
// drives real Chromium (Playwright persistent profile so OPFS survives a
// reload) through the wasm reader artifacts, and asserts what the docs claim:
//
//   1. OPFS installs in a dedicated worker; `journal_mode` honestly reports
//      `delete` (not WAL) and FTS5 is present.
//   2. The sealed Tier 1 fixture (500 posts, 3 topics, 1 purged, 1 cross-topic
//      merge) is ingested through the real `SpaceCache`; ownership yields 390
//      placed / 110 unplaced (the #88 merge-anchor gap: 1 split + 109
//      unreachable), and the defects are reported, never guessed away.
//   3. After a real page reload, the read-only artifact (`pkg/`) serves the
//      board in all four sorts, a thread's causal ancestors (capped at 64),
//      replies, the purged state, and FTS5 ranked search from OPFS.
//   4. The timeline (`Core::timeline`) survives the reload in causal order
//      with both merge parents before the merge.
//   5. Outbox order and idempotence survive a reload (`INSERT OR IGNORE`).
//   6. `atomically()` rolls back a failed batch (node and cursor) and commits
//      a retry; both survive the reload.
//   7. Non-public / unknown / malformed Space ids are refused identically.
//   8. A pool too small for the database surfaces a persistence error instead
//      of swallowing it.
//   9. The default reader artifact exports only the read-only surface, and the
//      gzipped release wasm stays within #14's 1.5 MiB budget.
//
// Exits non-zero on any failed assertion, so it is usable as a CI gate.
//
// Usage: node browser/tests/run.mjs [--chromium <path>] [--playwright <module>]

import fs from 'node:fs';
import http from 'node:http';
import module from 'node:module';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PAGE_DIR = path.join(HERE, 'page');
const REPO = path.resolve(HERE, '..', '..');
const FIXTURE = path.join(PAGE_DIR, 'fixture.json');

const BUDGET_BYTES = 1.5 * 1024 * 1024; // #14's gzipped WASM payload budget.
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json',
  '.wasm': 'application/wasm',
};

// Expectations measured against the sealed fixture natively through the same
// `SpaceCache` (docs/browser-storage.md records the procedure).
const EXPECT = {
  nodes: 500,
  namingOps: 3,
  placed: 390,
  unplaced: 110,
  defects: { unreachable: 109, split_without_merge_home: 1, duplicate_origin: 0, dangling_annotation: 0 },
  ftsRows: 499,
  first: '5e3ab570bbe7fb63ad3fd3026b43c94ef502587de210a0b0cf380189896fff1e',
  last: 'd8af0c42817ac896e55aae8864a82093155c52a4da939fa8468acae7663f9141',
  merge: '831964a31296d667f0ae7000fedac74c931ee335c187a968fec6ed2ebc4f90e5',
  purged: 'f6efb867069569bdfec3acb6c53fe8cbcad007dc137dcae1fb5c0f5a2f5848e2',
  root0: '5e3ab570bbe7fb63ad3fd3026b43c94ef502587de210a0b0cf380189896fff1e',
  topics: [
    // TopicId::to_hex() is the raw 16-byte hex (no UUID hyphens).
    { slug: 'general', topic: '019a0000000070008000000000000000', gap_count: 57, last_authored_ms: 1700000000171, leaves: ['8bcc6209fb16e15873e7fe32b087b38f4eba76bf14557e6c2985cff262abbb85'] },
    { slug: 'q-and-a', topic: '019a0000000070008000000000000001', gap_count: 166, last_authored_ms: 1700000020002, leaves: ['d8af0c42817ac896e55aae8864a82093155c52a4da939fa8468acae7663f9141'] },
    { slug: 'release-notes', topic: '019a0000000070008000000000000002', gap_count: 164, last_authored_ms: 1700000000497, leaves: ['5b8992ab545678facbdc76d838386a332713b9e08f6dbed177717c3e222a36f1'] },
  ],
  sorts: {
    new: {
      head: [
        'd8af0c42817ac896e55aae8864a82093155c52a4da939fa8468acae7663f9141',
        '5b8992ab545678facbdc76d838386a332713b9e08f6dbed177717c3e222a36f1',
        '3cf89d556a27a6c0a19cab9db5198cbedff6fc2abec80ae65234fab9e6fed7a9',
        'c8626efbe35c7ab7d3757631a34cc30f32dd3d7b54fa3c02b9d9b10bd8dd6a54',
        '3308267eb54be21157c9d99e8ef90570b1cafd99c798c13463a3490d5155c586',
      ],
      last: '5e3ab570bbe7fb63ad3fd3026b43c94ef502587de210a0b0cf380189896fff1e',
      count: 390,
    },
    top: {
      head: [
        'e78e5e18f776109e5b408628b6e43ac5aa143a32baa06e43349d9bca2091a6f9',
        '3cf89d556a27a6c0a19cab9db5198cbedff6fc2abec80ae65234fab9e6fed7a9',
        'c8626efbe35c7ab7d3757631a34cc30f32dd3d7b54fa3c02b9d9b10bd8dd6a54',
        '3308267eb54be21157c9d99e8ef90570b1cafd99c798c13463a3490d5155c586',
        '7b8846f8b1015f39e51ea32c163860172c47f1fac0b458464d7b2a8d805423df',
      ],
      last: '5b8992ab545678facbdc76d838386a332713b9e08f6dbed177717c3e222a36f1',
      count: 390,
    },
    unanswered: {
      head: [
        'd8af0c42817ac896e55aae8864a82093155c52a4da939fa8468acae7663f9141',
        '5b8992ab545678facbdc76d838386a332713b9e08f6dbed177717c3e222a36f1',
      ],
      last: '5b8992ab545678facbdc76d838386a332713b9e08f6dbed177717c3e222a36f1',
      count: 2,
    },
    hot: {
      head: [
        'd8af0c42817ac896e55aae8864a82093155c52a4da939fa8468acae7663f9141',
        '3cf89d556a27a6c0a19cab9db5198cbedff6fc2abec80ae65234fab9e6fed7a9',
        '3308267eb54be21157c9d99e8ef90570b1cafd99c798c13463a3490d5155c586',
        '2539016cb9563ba7ea2e2f9c625e4ff8580126411b4c0036c38477059012533b',
        '2f7cb4283cf5c9ecd34c83ed2bba0692cbbacac94131aca9e8ed1c7566d4305d',
      ],
      last: '5e3ab570bbe7fb63ad3fd3026b43c94ef502587de210a0b0cf380189896fff1e',
      count: 390,
    },
  },
  timelineMergeIndex: 173,
  timelineMergeParents: [
    '8bcc6209fb16e15873e7fe32b087b38f4eba76bf14557e6c2985cff262abbb85',
    'e78e5e18f776109e5b408628b6e43ac5aa143a32baa06e43349d9bca2091a6f9',
  ],
};

function parseArgs(argv) {
  const args = {};
  for (let i = 2; i < argv.length; i += 1) {
    if (argv[i] === '--chromium') args.chromium = argv[++i];
    if (argv[i] === '--playwright') args.playwright = argv[++i];
  }
  return args;
}

function resolvePlaywright(explicit) {
  const candidates = [
    explicit,
    process.env.PASSBAND_PLAYWRIGHT,
    'playwright',
    path.join(os.homedir(), 'git', 'web', 'node_modules', 'playwright'),
    path.join(os.homedir(), '.hermes', 'hermes-agent', 'node_modules', 'playwright'),
    path.join(os.homedir(), '.hermes', 'hermes-agent', 'node_modules', '.pnpm', 'playwright@1.65.0', 'node_modules', 'playwright'),
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      return module.createRequire(import.meta.url)(candidate);
    } catch {
      // try the next candidate
    }
  }
  throw new Error(`playwright not found; tried:\n  ${candidates.join('\n  ')}`);
}

function resolveChromium(playwright, explicit) {
  if (explicit) return explicit;
  if (process.env.PASSBAND_CHROMIUM) return process.env.PASSBAND_CHROMIUM;
  // Match the chromium revision this Playwright expects under the default
  // browser cache, so a machine with several cached revisions uses the right
  // one. Falls back to any cached revision, then to Playwright's default.
  const defaultCache =
    process.platform === 'darwin'
      ? path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright')
      : path.join(os.homedir(), '.cache', 'ms-playwright');
  const cache = process.env.PLAYWRIGHT_BROWSERS_PATH || defaultCache;
  let revision = null;
  try {
    const data = JSON.parse(
      fs.readFileSync(path.join(requirePlaywrightCorePath(), 'browsers.json'), 'utf8'),
    );
    const entry = data.browsers.find((b) => b.name === 'chromium-headless-shell');
    if (entry) revision = entry.revision;
  } catch {
    // fall through to scanning cached revisions
  }
  const arches = [
    'chrome-headless-shell-mac-arm64',
    'chrome-headless-shell-mac-x64',
    'chrome-headless-shell-linux64',
    'chrome-headless-shell-linux-arm64',
  ];
  const revisions = revision ? [revision] : [];
  revisions.push('1255', '1254', '1228', '1223');
  for (const rev of revisions) {
    for (const arch of arches) {
      const candidate = path.join(cache, `chromium_headless_shell-${rev}`, arch, 'chrome-headless-shell');
      if (fs.existsSync(candidate)) return candidate;
    }
    for (const dir of [`chromium-${rev}`]) {
      for (const arch of ['chrome-mac-arm64', 'chrome-mac-x64']) {
        const candidate = path.join(cache, dir, arch, 'Chromium.app/Contents/MacOS/Chromium');
        if (fs.existsSync(candidate)) return candidate;
      }
      const linuxCandidate = path.join(cache, dir, 'chrome-linux', 'chrome');
      if (fs.existsSync(linuxCandidate)) return linuxCandidate;
    }
  }
  return undefined;
}

function requirePlaywrightCorePath() {
  const candidates = [
    path.join(os.homedir(), 'git', 'web', 'node_modules', 'playwright-core'),
  ];
  try {
    const pnpmRoot = path.join(os.homedir(), '.hermes', 'hermes-agent', 'node_modules', '.pnpm');
    for (const name of fs.readdirSync(pnpmRoot)) {
      if (name.startsWith('playwright-core@')) {
        candidates.push(path.join(pnpmRoot, name, 'node_modules', 'playwright-core'));
      }
    }
  } catch {
    // ignore: no pnpm tree
  }
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, 'browsers.json'))) return candidate;
  }
  throw new Error('playwright-core browsers.json not found');
}

function serve(root) {
  const server = http.createServer((request, response) => {
    let pathname = decodeURIComponent(request.url.split('?')[0]);
    if (pathname === '/') pathname = '/index.html';
    const file = path.resolve(root, `.${pathname}`);
    if (!file.startsWith(root) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      response.writeHead(404);
      response.end('not found');
      return;
    }
    response.writeHead(200, {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': 'no-store',
    });
    response.end(fs.readFileSync(file));
  });
  return server;
}

class Checks {
  constructor() {
    this.items = [];
  }

  assert(ok, message) {
    this.items.push({ ok: Boolean(ok), message });
    if (!ok) console.error(`  FAIL ${message}`);
  }

  equal(actual, expected, message) {
    const same = JSON.stringify(actual) === JSON.stringify(expected);
    this.assert(same, same ? message : `${message} (got ${JSON.stringify(actual)}, want ${JSON.stringify(expected)})`);
  }

  get passed() {
    return this.items.every((item) => item.ok);
  }
}

async function main() {
  const args = parseArgs(process.argv);
  if (!fs.existsSync(FIXTURE)) {
    throw new Error(`missing ${FIXTURE}; run: node browser/tests/prepare-fixture.mjs crates/passband-hub/testdata/tier1 browser/tests/page/fixture.json`);
  }
  for (const dir of ['pkg', 'test-pkg']) {
    if (!fs.existsSync(path.join(PAGE_DIR, dir, 'passband_browser.js'))) {
      throw new Error(`missing ${dir}/passband_browser.js; run: bash browser/scripts/build.sh`);
    }
  }
  const fixture = JSON.parse(fs.readFileSync(FIXTURE, 'utf8'));

  const playwright = resolvePlaywright(args.playwright);
  const chromiumPath = resolveChromium(playwright, args.chromium);
  console.log(`using chromium: ${chromiumPath || '(playwright default)'}`);

  const server = serve(PAGE_DIR);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'passband-browser-test-'));

  const launchOptions = { args: ['--no-sandbox'] };
  if (chromiumPath) launchOptions.executablePath = chromiumPath;
  const context = await playwright.chromium.launchPersistentContext(profile, launchOptions);
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(String(error)));
  page.on('console', (message) => {
    if (message.type() === 'error') pageErrors.push(message.text());
  });

  const checks = new Checks();
  const reports = {};

  async function phase(phaseName, options = {}) {
    const params = new URLSearchParams({
      artifact: options.artifact || 'test',
      phase: phaseName,
      db: options.db || 'pb89.db',
      pool: options.pool || '.pb89-pool',
      capacity: String(options.capacity ?? 32),
    });
    for (const [key, value] of Object.entries(options.payload || {})) {
      if (value !== undefined && value !== null) params.set(key, String(value));
    }
    const before = pageErrors.length;
    await page.goto(`${origin}/index.html?${params.toString()}`, { waitUntil: 'load' });
    await page.waitForFunction('window.__done === true', null, { timeout: 120_000 });
    const state = await page.evaluate(() => ({ result: window.__result, error: window.__error }));
    const newErrors = pageErrors.slice(before);
    if (newErrors.length) {
      throw new Error(`${phaseName}: page errors: ${JSON.stringify(newErrors)}`);
    }
    return state;
  }

  async function json(phaseName, options = {}) {
    const state = await phase(phaseName, options);
    if (state.error) throw new Error(`${phaseName} failed: ${state.error}`);
    return JSON.parse(state.result);
  }

  try {
    // ---- 1. Honest journal mode + FTS5 ------------------------------------
    const journal = await json('test.journal', { artifact: 'test' });
    reports.journal = journal;
    checks.assert(journal.fts5 === true, 'SQLite in wasm has ENABLE_FTS5');
    checks.assert(
      journal.journal_mode === 'delete',
      `journal_mode reports the OPFS truth "delete", not WAL (got ${JSON.stringify(journal.journal_mode)})`,
    );
    checks.assert(
      journal.pragma_attempt === 'delete',
      `a WAL pragma attempt on the OPFS VFS answers "delete" (got ${JSON.stringify(journal.pragma_attempt)})`,
    );

    // ---- 2. Ingest the sealed Tier 1 fixture through the real cache ------
    const ingest = await json('test.ingest_all', { artifact: 'test' });
    reports.ingest = ingest;
    checks.equal(ingest.nodes, EXPECT.nodes, 'ingested 500 fixture nodes through SpaceCache::ingest_node');
    checks.equal(ingest.naming_ops, EXPECT.namingOps, 'applied 3 signed CreateTopic naming ops');
    checks.equal(ingest.timeline, EXPECT.nodes, 'linear_stream returns 500 nodes');
    checks.equal(ingest.placed, EXPECT.placed, 'ownership placed 390 nodes');
    checks.equal(ingest.unplaced, EXPECT.unplaced, '110 nodes are unplaced (#88 merge-anchor gap)');
    checks.equal(ingest.defects, 110, '110 ownership defects reported, not guessed away');
    checks.equal(ingest.fts_rows, EXPECT.ftsRows, 'FTS index holds 499 bodies (purged body absent)');
    checks.equal(ingest.purged_in_timeline, 1, 'the purged node stays in the stream header-only');

    // ---- 3. The read-only default artifact, after a reload ---------------
    // Every phase below is a fresh page load (new worker), so each read is
    // from OPFS as a reloaded visitor would see it.
    const surface = await phase('surface', { artifact: 'reader' });
    checks.assert(!surface.error, `default reader module loads (${surface.error || 'ok'})`);
    const exported = JSON.parse(surface.result);
    reports.reader_exports = exported;
    checks.assert(
      exported.every((name) => !name.startsWith('test_')),
      `default reader exports no test hooks: ${JSON.stringify(exported)}`,
    );
    checks.equal(
      exported.filter((name) => name !== 'default').sort(),
      ['Reader', 'get_thread', 'initSync', 'install_opfs', 'list_board_posts', 'open_space', 'search'],
      'default reader exports exactly Reader + the #14 free functions + initSync',
    );

    for (const [sort, expected] of Object.entries(EXPECT.sorts)) {
      const board = await json('read.board', { artifact: 'reader', payload: { sort } });
      reports[`board_${sort}`] = {
        count: board.posts.length,
        head: board.posts.slice(0, 5).map((post) => post.node_id),
      };
      checks.equal(board.sort, sort, `board sort echoes ${sort}`);
      checks.equal(board.posts.length, expected.count, `board ${sort} has ${expected.count} placed posts`);
      checks.equal(
        board.posts.slice(0, 5).map((post) => post.node_id),
        expected.head,
        `board ${sort} first 5 rows`,
      );
      checks.equal(board.posts[board.posts.length - 1].node_id, expected.last, `board ${sort} last row`);
      checks.equal(
        board.counts.placed,
        EXPECT.placed,
        `board ${sort} reports placed=${EXPECT.placed}`,
      );
      checks.equal(
        board.counts.defects,
        EXPECT.defects,
        `board ${sort} reports the #88 defect split honestly`,
      );
      if (sort === 'new') {
        checks.equal(
          board.topics.map((topic) => ({
            slug: topic.slug,
            topic: topic.topic,
            gap_count: topic.rhythm.gap_count,
            last_authored_ms: topic.rhythm.last_authored_ms,
            leaves: topic.leaves,
          })),
          EXPECT.topics,
          'board topic index matches the artifact (slugs, leaves, raw rhythm)',
        );
        checks.assert(
          board.topics.every((topic) => topic.default_lens === 'board'),
          'topics carry the artifact default_lens "board"',
        );
        const purgedRow = board.posts.find((post) => post.node_id === EXPECT.purged);
        checks.assert(
          purgedRow && purgedRow.payload_state === 'purged' && purgedRow.title === null && purgedRow.body_preview === null,
          'purged entry is present in the feed with payload_state "purged" and no body',
        );
        const mergeRow = board.posts.find((post) => post.node_id === EXPECT.merge);
        checks.assert(mergeRow === undefined, 'the unplaced merge is not rendered with a guessed topic');
        const rootRow = board.posts.find((post) => post.node_id === EXPECT.root0);
        checks.assert(
          rootRow && rootRow.reply_count === 1 && rootRow.title === 'general opener',
          'a placed row carries its decoded title and local reply count',
        );
      }
    }

    // ---- 4. Thread reads: ancestors, replies, purged, merge --------------
    const threadRoot = await json('read.thread', { artifact: 'reader', payload: { node: EXPECT.root0 } });
    reports.thread_root = {
      ancestors: threadRoot.ancestors.length,
      replies: threadRoot.replies.count,
      root: threadRoot.root.node_id,
    };
    checks.equal(threadRoot.root.node_id, EXPECT.root0, 'root0 thread names the root');
    checks.assert(threadRoot.root.placed === true && threadRoot.root.home_topic === EXPECT.topics[0].topic, 'root0 is placed in general');
    checks.equal(threadRoot.ancestors.length, 0, 'root0 has no ancestors');
    checks.equal(threadRoot.replies.count, 57, 'root0 has 57 placed descendants');
    checks.equal(
      threadRoot.replies.entries[0].node_id,
      '8bcc6209fb16e15873e7fe32b087b38f4eba76bf14557e6c2985cff262abbb85',
      'root0 replies are newest-first',
    );
    checks.equal(
      threadRoot.replies.entries[threadRoot.replies.entries.length - 1].node_id,
      'bf803b7a932c6b551aa38583ccbc057e4a1895b91bc619726bf6ae1830bb34c3',
      'root0 oldest placed reply is last',
    );

    const threadPurged = await json('read.thread', { artifact: 'reader', payload: { node: EXPECT.purged } });
    reports.thread_purged = {
      ancestors: threadPurged.ancestors.length,
      replies: threadPurged.replies.count,
      payload_state: threadPurged.root.payload_state,
    };
    checks.equal(threadPurged.root.payload_state, 'purged', 'purged node thread reports payload_state "purged"');
    checks.assert(threadPurged.root.placed === true, 'purged node keeps its position (placed)');
    checks.equal(threadPurged.ancestors.length, 29, 'purged node has 29 ancestors in causal order');
    checks.equal(
      threadPurged.ancestors[0].node_id,
      '04c70329c4027a173a362fd40b797c6e7ca913596833ff9fb506aa82ee4311b5',
      'purged ancestors start at the earliest parent',
    );
    checks.equal(
      threadPurged.ancestors[28].node_id,
      'e925d9cb80853ac3965e0e90b2a75951b6150091a225255498775f91f5139f0d',
      'purged ancestors end at its immediate parent',
    );
    checks.equal(threadPurged.replies.count, 137, 'purged node has 137 placed replies');
    checks.equal(threadPurged.replies.entries[0].node_id, EXPECT.last, 'purged replies newest-first');

    const threadMerge = await json('read.thread', { artifact: 'reader', payload: { node: EXPECT.merge } });
    reports.thread_merge = {
      ancestors: threadMerge.ancestors.length,
      replies: threadMerge.replies.count,
      root: threadMerge.root,
    };
    checks.assert(threadMerge.root.placed === false && threadMerge.root.home_topic === null, 'unplaced merge reports placed=false, home=null');
    checks.assert(threadMerge.root.entry === null, 'unplaced merge gets no synthesised entry');
    checks.equal(threadMerge.ancestors.length, 64, 'merge ancestor chain is capped at MAX_THREAD_DEPTH (64)');
    checks.equal(
      threadMerge.ancestors[0].node_id,
      '3f6f57743469e4fb44b3c80c65cdb2df54a144d10daa4b4cd48be17595e7a156',
      'capped merge chain keeps the nearest ancestors from the front',
    );
    checks.equal(
      threadMerge.ancestors[63].node_id,
      'e78e5e18f776109e5b408628b6e43ac5aa143a32baa06e43349d9bca2091a6f9',
      'capped merge chain ends at its immediate parent',
    );
    checks.equal(threadMerge.replies.count, 0, 'unplaced merge has no placed replies');

    const threadRotation = await json('read.thread', { artifact: 'reader', payload: { node: EXPECT.last } });
    checks.assert(threadRotation.root.placed === true, 'the post after rotation is placed in q-and-a');
    checks.equal(threadRotation.ancestors.length, 64, 'rotation ancestor chain is capped at 64 of 166');
    checks.equal(
      threadRotation.ancestors[0].node_id,
      '5f2d192994cf4791ca2a89e0c648989efee8696dd2eb6b8131e3ba06d2d5d832',
      'rotation chain head is the 64th-nearest ancestor',
    );
    checks.equal(
      threadRotation.ancestors[63].node_id,
      '3cf89d556a27a6c0a19cab9db5198cbedff6fc2abec80ae65234fab9e6fed7a9',
      'rotation chain tail is its immediate parent',
    );
    checks.equal(threadRotation.replies.count, 0, 'rotation post has no replies');

    // ---- 5. FTS5 ranked search after reload -------------------------------
    const searchMerging = await json('read.search', { artifact: 'reader', payload: { q: 'Merging' } });
    reports.search_merging = searchMerging;
    checks.equal(searchMerging.length, 1, "search 'Merging' returns exactly the merge post");
    checks.equal(searchMerging[0].node_id, EXPECT.merge, "search 'Merging' hit id");
    checks.assert(
      searchMerging[0].snippet.includes('<b>Merging</b>') &&
        searchMerging[0].snippet.includes('two topics'),
      "search 'Merging' carries the FTS5 snippet with <b> highlighting",
    );
    checks.assert(searchMerging[0].rank < 0, 'bm25 rank is present and negative (lower is better)');
    checks.equal(searchMerging[0].title, 'Merging two topics', 'search hit decodes the post title');

    const searchArithmetic = await json('read.search', { artifact: 'reader', payload: { q: 'arithmetic' } });
    reports.search_arithmetic = { count: searchArithmetic.length, first: searchArithmetic[0]?.node_id };
    checks.equal(searchArithmetic.length, 50, "search 'arithmetic' is capped at 50 hits");
    checks.assert(
      searchArithmetic.every(
        (hit) => hit.snippet.includes('<b>arithmetic</b>') && typeof hit.rank === 'number' && hit.rank <= 0,
      ),
      'every arithmetic hit has snippet highlighting and a bm25 rank',
    );

    const searchOpener = await json('read.search', { artifact: 'reader', payload: { q: 'opener' } });
    checks.equal(
      [...searchOpener.map((hit) => hit.node_id)].sort(),
      [
        '04c70329c4027a173a362fd40b797c6e7ca913596833ff9fb506aa82ee4311b5',
        '5e3ab570bbe7fb63ad3fd3026b43c94ef502587de210a0b0cf380189896fff1e',
        '99cc4f20f0848279d31e3a8ffd54771d2ed9ae1d9d8b88e72c0b260446001e2e',
      ],
      "search 'opener' returns the three topic openers",
    );

    const searchIdentical = await json('read.search', { artifact: 'reader', payload: { q: 'identical' } });
    checks.equal(
      searchIdentical.map((hit) => hit.node_id),
      ['17031b9f74edc93804e15bedd81ad3f9616c954094d76a012a1a8271df6408e9'],
      "search 'identical' finds only the body-bearing post, not the purged one",
    );

    const badSearch = await phase('read.search', { artifact: 'reader', payload: { q: '"unclosed' } });
    checks.assert(
      Boolean(badSearch.error) && badSearch.error.toLowerCase().includes('unterminated string'),
      `malformed FTS5 query surfaces an error instead of empty results (${badSearch.error})`,
    );

    // ---- 6. Core::timeline in causal order after reload -------------------
    const timeline = await json('test.timeline', { artifact: 'test' });
    reports.timeline = { length: timeline.length, first: timeline[0]?.node_id, last: timeline[timeline.length - 1]?.node_id };
    checks.equal(timeline.length, 500, 'Core::timeline returns all 500 confirmed entries');
    checks.equal(timeline[0].node_id, EXPECT.first, 'timeline starts at stream_order[0]');
    checks.equal(timeline[499].node_id, EXPECT.last, 'timeline ends at the rotating post');
    checks.assert(timeline.every((row) => row.status === 'confirmed'), 'all timeline rows are confirmed');
    checks.equal(
      timeline[EXPECT.timelineMergeIndex].node_id,
      EXPECT.merge,
      'timeline places the merge at its causal index',
    );
    checks.equal(
      [timeline[171].node_id, timeline[172].node_id],
      EXPECT.timelineMergeParents,
      'both merge parents precede the merge in the timeline',
    );
    const timelinePurged = timeline.find((row) => row.node_id === EXPECT.purged);
    checks.assert(
      timelinePurged && timelinePurged.payload_state === 'purged' && timelinePurged.status === 'confirmed',
      'purged entry stays in the timeline as confirmed with payload_state purged',
    );
    checks.equal(timeline[EXPECT.timelineMergeIndex].parent_count, 2, 'merge row reports two parents');

    // ---- 7. Outbox order + idempotence across a reload --------------------
    const outboxWrite = await json('test.outbox', { artifact: 'test' });
    reports.outbox_write = outboxWrite;
    checks.equal(outboxWrite.first_queued, true, 'first enqueue inserted');
    checks.equal(outboxWrite.duplicate_queued, false, 'duplicate nonce enqueue was ignored');
    checks.equal(outboxWrite.second_queued, true, 'second nonce enqueued');
    checks.equal(outboxWrite.outbox_len, 2, 'outbox holds exactly 2 drafts');
    checks.equal(
      outboxWrite.rows.map((row) => row.nonce),
      ['ab'.repeat(16), 'cd'.repeat(16)],
      'outbox drains in enqueue order',
    );
    const outboxRead = await json('test.outbox_read', { artifact: 'test' });
    reports.outbox_read = outboxRead;
    checks.equal(outboxRead.length, 2, 'outbox survives the page reload');
    checks.equal(
      outboxRead.map((row) => [row.nonce, row.authored_at_ms, row.attempts, row.body]),
      [
        ['ab'.repeat(16), 1000, 0, 'queued offline A'],
        ['cd'.repeat(16), 2000, 0, 'queued offline B'],
      ],
      'reloaded outbox keeps order, authored times and decoded bodies',
    );

    // ---- 8. Rollback + commit in a 499-node database ----------------------
    const rollbackIngest = await json('test.ingest_first499', {
      artifact: 'test',
      db: 'rollback.db',
      pool: '.pb89-pool-rollback',
    });
    reports.rollback_ingest = rollbackIngest;
    checks.equal(rollbackIngest.nodes, 499, '499-node database ingested');
    checks.equal(rollbackIngest.timeline, 499, '499-node database timeline length');
    checks.equal(rollbackIngest.placed, 389, '499-node database placed count');
    checks.equal(rollbackIngest.fts_rows, 498, '499-node database FTS rows (purged body absent)');
    const rollback = await json('test.rollback', {
      artifact: 'test',
      db: 'rollback.db',
      pool: '.pb89-pool-rollback',
    });
    reports.rollback = rollback;
    checks.assert(rollback.forced_error.includes('forced rollback probe'), 'forced batch returned its error');
    checks.equal(rollback.node_present_after_rollback, false, 'rolled-back node is absent');
    checks.equal(rollback.timeline_after_rollback, 499, 'timeline is 499 after rollback');
    checks.equal(rollback.cursor_after_rollback, null, 'cursor set inside the rolled-back batch is absent');
    checks.equal(rollback.retry_committed, true, 'retried atomically() batch committed');
    checks.equal(rollback.node_present_after_commit, true, 'committed node is present');
    checks.equal(rollback.timeline_after_commit, 500, 'timeline is 500 after commit');
    checks.equal(rollback.cursor_after_commit, { epoch: 7, seq: 42 }, 'committed cursor is durable');

    const cursorAfterReload = await json('test.cursor', {
      artifact: 'test',
      db: 'rollback.db',
      pool: '.pb89-pool-rollback',
    });
    checks.equal(cursorAfterReload, { epoch: 7, seq: 42 }, 'cursor survives a reload');
    const rollbackTimeline = await json('test.timeline', {
      artifact: 'test',
      db: 'rollback.db',
      pool: '.pb89-pool-rollback',
    });
    checks.equal(rollbackTimeline.length, 500, '500-row timeline survives the reload');
    checks.equal(rollbackTimeline[499].node_id, EXPECT.last, 'reloaded timeline ends at the 500th post');
    const rollbackBoard = await json('read.board', {
      artifact: 'reader',
      db: 'rollback.db',
      pool: '.pb89-pool-rollback',
      payload: { sort: 'new' },
    });
    checks.equal(rollbackBoard.posts.length, 390, 'reloaded board sees 390 placed posts');

    // ---- 9. Fail-closed open: unlisted, e2ee, unknown, malformed ----------
    const closedIngest = await json('test.ingest_unlisted', {
      artifact: 'test',
      db: 'closed.db',
      pool: '.pb89-pool-closed',
    });
    reports.closed_ingest = closedIngest;
    checks.equal(closedIngest.nodes, 4, 'unlisted fixture ingested (4 nodes)');
    await json('test.register', {
      artifact: 'test',
      db: 'closed.db',
      pool: '.pb89-pool-closed',
      payload: { space: fixture.e2ee_space, visibility: 0 },
    });
    const openUnlisted = await json('read.open', {
      artifact: 'reader',
      db: 'closed.db',
      pool: '.pb89-pool-closed',
      payload: { space: fixture.unlisted_space },
    });
    const openE2ee = await json('read.open', {
      artifact: 'reader',
      db: 'closed.db',
      pool: '.pb89-pool-closed',
      payload: { space: fixture.e2ee_space },
    });
    const openUnknown = await json('read.open', {
      artifact: 'reader',
      db: 'closed.db',
      pool: '.pb89-pool-closed',
      payload: { space: 'ee'.repeat(32) },
    });
    const openMalformed = await json('read.open', {
      artifact: 'reader',
      db: 'closed.db',
      pool: '.pb89-pool-closed',
      payload: { space: 'not-a-space-id' },
    });
    reports.fail_closed = { openUnlisted, openE2ee, openUnknown, openMalformed };
    for (const [label, result] of [
      ['unlisted', openUnlisted],
      ['e2ee', openE2ee],
      ['unknown', openUnknown],
      ['malformed', openMalformed],
    ]) {
      checks.equal(result.opened, false, `${label} Space refused by open_space`);
    }
    checks.assert(
      new Set([
        openUnlisted.error,
        openE2ee.error,
        openUnknown.error,
        openMalformed.error,
      ]).size === 1,
      `all four refusals are identical: ${JSON.stringify(openUnlisted.error)}`,
    );

    // ---- 10. Persistence failure is surfaced, not swallowed --------------
    const failSmall = await json('fail.ingest', {
      artifact: 'test',
      db: 'small.db',
      pool: '.pb89-pool-small',
      capacity: 1,
    });
    reports.persistence_failure = failSmall;
    checks.assert(
      failSmall.failed === true && typeof failSmall.error === 'string' && failSmall.error.length > 0,
      `a pool too small for the database surfaces a persistence error: ${JSON.stringify(failSmall.error)}`,
    );

    // ---- 11. Bundle size against #14's budget ----------------------------
    const wasmPath = path.join(PAGE_DIR, 'pkg', 'passband_browser_bg.wasm');
    const raw = fs.statSync(wasmPath).size;
    const gz = zlib.gzipSync(fs.readFileSync(wasmPath), { level: 9 }).length;
    reports.bundle = { raw, raw_mib: +(raw / 1048576).toFixed(3), gzip9: gz, gzip9_mib: +(gz / 1048576).toFixed(3), budget: BUDGET_BYTES };
    checks.assert(
      gz <= BUDGET_BYTES,
      `reader wasm gzipped ${gz} B (${(gz / 1048576).toFixed(2)} MiB) fits #14's 1.5 MiB budget`,
    );

    const report = { checks, reports, passed: checks.passed };
    console.log(JSON.stringify(report, null, 2));
    console.log(`\n${checks.items.filter((c) => c.ok).length}/${checks.items.length} checks passed`);
    await context.close();
    server.close();
    fs.rmSync(profile, { recursive: true, force: true });
    process.exit(checks.passed ? 0 : 1);
  } catch (error) {
    console.error(`FAIL ${error.stack || error}`);
    console.error(JSON.stringify(reports, null, 2));
    await context.close().catch(() => {});
    server.close();
    fs.rmSync(profile, { recursive: true, force: true });
    process.exit(1);
  }
}

main();
