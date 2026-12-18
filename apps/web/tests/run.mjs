// SPDX-License-Identifier: AGPL-3.0-only
// Playwright observes the shipped page. Only the local reverse proxy adds
// compression; it never decodes, constructs, or substitutes Tier 1 CBOR.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { createInterface } from 'node:readline';
import { gzipSync } from 'node:zlib';

const { chromium } = createRequire(import.meta.url)(process.env.PASSBAND_PLAYWRIGHT || 'playwright');
const fixtureExe = process.argv[2];
assert(fixtureExe && process.env.TIER1_DATABASE_URL, 'pass the fixture executable and fresh TIER1_DATABASE_URL');
const rr = (name) => new URL(`../${name}`, import.meta.url);
const files = new Map(await Promise.all([
  ['/reader.css', 'text/css'], ['/reader.mjs', 'text/javascript'],
  ['/pkg/passband_web.js', 'text/javascript'], ['/pkg/passband_web_bg.wasm', 'application/wasm'],
  ['/index.html', 'text/html'],
].map(async ([path, type]) => [path, { type, body: gzipSync(await readFile(rr(path.slice(1))), { level: 9 }) }])));
const hub = spawn(fixtureExe, [], { stdio: ['pipe', 'pipe', 'inherit'] });
const output = createInterface({ input: hub.stdout });
const measurements = [];
const browserErrors = [];
const proxyErrors = [];
let phase = 'starting';
let holdLabels;
let proxy;
let browser;

try {
  const fixture = await Promise.race([
    once(output, 'line').then(([line]) => JSON.parse(line)),
    once(hub, 'exit').then(([code]) => { throw new Error(`Fixture exited before ready: ${code}`); }),
  ]);
  assert.match(fixture.origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.equal(fixture.postCount, 500);
  const boardPath = `/s/${fixture.space}/board`;
  const isRoute = /^\/(?:s\/[a-f0-9]{64}\/(?:board|t\/[a-f0-9]{32})|n\/[a-f0-9]{64})$/;
  proxy = createServer((req, res) => {
    const activePhase = phase;
    async function serve() {
      const path = req.url;
      const api = path.startsWith('/v1/');
      const send = (status, headers, body = Buffer.alloc(0), fetched = false) => {
        measurements.push({ phase: activePhase, path, status, bytes: body.length, api, fetched });
        res.writeHead(status, { ...headers, 'content-length': body.length });
        res.end(body);
      };
      assert.equal(req.method, 'GET', 'the reader must not use a write method');
      if (api) {
        assert(!req.headers.cookie && !req.headers.authorization, 'guest requests omit credentials');
        if (activePhase === 'preload') return send(503, { 'cache-control': 'no-store' });
        if (path.includes('/labels?after=') && holdLabels) await holdLabels;
        const url = new URL(path, fixture.origin);
        assert.equal(url.origin, fixture.origin);
        const headers = req.headers['if-none-match'] ? { 'if-none-match': req.headers['if-none-match'] } : {};
        const reply = await fetch(url, { headers, redirect: 'error' });
        const forwarded = Object.fromEntries(['cache-control', 'content-type', 'etag']
          .map((key) => [key, reply.headers.get(key)]).filter(([, value]) => value !== null));
        const bytes = Buffer.from(await reply.arrayBuffer());
        const body = bytes.length ? gzipSync(bytes, { level: 9 }) : bytes;
        if (body.length) forwarded['content-encoding'] = 'gzip';
        return send(reply.status, forwarded, body, true);
      }
      const file = files.get(isRoute.test(path) ? '/index.html' : path);
      if (!file) return send(404, { 'cache-control': 'no-store' });
      send(200, { 'content-type': file.type, 'content-encoding': 'gzip', 'cache-control': 'public, max-age=3600' }, file.body);
    }
    serve().catch((error) => { proxyErrors.push(error); res.destroy(); });
  });
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  const origin = `http://127.0.0.1:${proxy.address().port}`;
  browser = await chromium.launch();
  const open = async (context) => {
    const page = await context.newPage();
    page.on('pageerror', (error) => browserErrors.push(error));
    return page;
  };
  const wait = (page, state = 'ready') => page.locator(`#posts[data-state="${state}"]`).waitFor({ timeout: 30000 });
  const withContext = async (fn) => {
    const context = await browser.newContext({ viewport: { width: 390, height: 780 } });
    try { return await fn(context); } finally { await context.close(); }
  };
  const report = (name, result) => {
    const rows = measurements.filter((r) => r.phase === name && r.status === 200);
    const bodyBytes = (predicate) => rows.filter(predicate).reduce((n, r) => n + r.bytes, 0);
    const stats = { case: name, ...result, apiRequests: rows.filter((r) => r.api).length,
      staticNetworkBytes: bodyBytes((r) => !r.api), apiNetworkBytes: bodyBytes((r) => r.api),
      evidenceNetworkBytes: bodyBytes((r) => r.path.startsWith('/v1/keylogs/')) };
    console.log(JSON.stringify(stats));
    return stats;
  };

  // r[verify req-rdr-01+3] r[verify req-rdr-10]
  // Both measurements get fresh browser contexts. Preload in the warm case
  // may hit our interposer, but NO /v1 response from the Hub can be cached.
  const benchmark = (kind) => withContext(async (context) => {
    if (kind === 'warm-assets') {
      phase = 'preload';
      const preloader = await open(context);
      await preloader.goto(origin + boardPath);
      await wait(preloader, 'error');
      assert(measurements.some((r) => r.phase === 'preload' && r.path === '/pkg/passband_web_bg.wasm'));
      assert(!measurements.some((r) => r.phase === 'preload' && r.fetched));
      await preloader.close();
    }
    phase = kind;
    const page = await open(context);
    const network = await context.newCDPSession(page);
    await network.send('Network.enable');
    await network.send('Network.emulateNetworkConditions', {
      offline: false, latency: 0, downloadThroughput: 125000, uploadThroughput: 125000,
      connectionType: 'cellular3g',
    });
    await page.addInitScript(() => {
      const performanceLog = { firstMs: null, completeMs: null, shifts: [] };
      globalThis.readerPerformance = performanceLog;
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) if (!entry.hadRecentInput) performanceLog.shifts.push(entry.value);
      }).observe({ type: 'layout-shift', buffered: true });
      function frame() {
        const feed = document.querySelector('#posts');
        const posts = feed?.querySelectorAll(':scope > article');
        if (performanceLog.firstMs === null && posts?.length >= 2
            && posts[0].getBoundingClientRect().top < innerHeight
            && posts[posts.length - 1].getBoundingClientRect().bottom >= innerHeight) {
          performanceLog.firstMs = performance.now();
          performanceLog.firstPosts = posts.length;
          performanceLog.firstRows = Array.from(posts, (post) => [post.dataset.node, post.dataset.moderation]);
        }
        if (feed?.dataset.state === 'ready') performanceLog.completeMs = performance.now();
        else if (feed?.dataset.state !== 'error') requestAnimationFrame(frame);
      }
      requestAnimationFrame(frame);
    });
    await page.goto(origin + boardPath, { waitUntil: 'domcontentloaded' });
    await page.locator('#posts[data-state]').waitFor({ timeout: 30000 });
    assert.equal(await page.locator('#posts').getAttribute('data-state'), 'ready', await page.locator('#status').textContent());
    await page.waitForFunction(() => globalThis.readerPerformance.completeMs !== null);
    const visible = await page.locator('article').evaluateAll((posts) => posts.map((p) => [p.dataset.node, p.dataset.moderation]));
    assert.equal(new Map(visible).size, visible.length);
    const expected = Object.fromEntries(Object.entries(fixture.moderation).filter(([, mode]) => mode !== 'hide'));
    assert.deepEqual(Object.fromEntries(visible), expected, 'each verified post has the sealed fixture moderation outcome');
    assert.equal(await page.locator('#posts').getAttribute('data-verified'), String(fixture.postCount));
    assert.equal(await page.locator('#posts').getAttribute('data-policy'), 'true');
    const schemes = await page.locator('#posts').getAttribute('data-label-schemes');
    assert.equal(schemes, `${fixture.labelSchemes.ed25519},${fixture.labelSchemes.hybrid}`);
    // Allow delivery of the final layout-shift entries without measuring an
    // arbitrary sleep as part of hydration.
    const timing = await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => {
      requestAnimationFrame(() => resolve(globalThis.readerPerformance));
    })));
    const { firstRows, ...displayTiming } = timing;
    assert(firstRows?.length > 0, 'a real first viewport was painted');
    for (const [id, mode] of firstRows) assert.equal(mode, fixture.moderation[id]);
    const stats = report(kind, { ...displayTiming, visible: visible.length, verified: fixture.postCount,
      labelSchemes: fixture.labelSchemes, cls: timing.shifts.reduce((a, b) => a + b, 0) });
    assert(stats.firstMs !== null && stats.completeMs >= stats.firstMs, 'measure a real verified viewport, then all posts');
    assert.equal(stats.cls, 0, 'no layout shift through hydration');
    assert.equal(stats.apiRequests, 50);
    assert.equal(measurements.filter((r) => r.phase === kind && r.status === 200 && r.path.includes('/board?')).length, 10);
    assert.equal(measurements.filter((r) => r.phase === kind && r.status === 200 && r.path.startsWith('/v1/keylogs/')).length, 38);
    if (kind === 'warm-assets') {
      assert.equal(stats.staticNetworkBytes, 0, 'only the app assets are in the browser cache');
      assert(stats.firstMs < 1500, `verified, moderated viewport took ${stats.firstMs}ms`);
    } else {
      assert(stats.staticNetworkBytes >= files.get('/pkg/passband_web_bg.wasm').body.length, 'first-ever nav downloads the WASM');
    }
    if (kind === 'cold') {
      phase = 'interactive';
      // r[verify req-rdr-06+3] r[verify req-rdr-08]
      for (const mode of ['blur', 'collapse']) {
        const [id] = visible.find(([, value]) => value === mode);
        const post = page.locator(`[data-node="${id}"]`);
        assert.equal(await post.getAttribute('data-moderation'), mode);
        assert.equal(await post.locator('h2').count(), 0, 'no title in a wrapped card before reveal');
        const button = post.locator('button');
        await button.click();
        assert.equal(await button.getAttribute('aria-expanded'), 'true');
        assert(await post.locator('h2').isVisible());
        await button.click();
        assert.equal(await post.locator('h2').count(), 0);
      }
      assert.equal(await page.locator('#topics a').count(), fixture.topicCount);
      assert(await page.locator('article .rhythm').count());
      assert(await page.locator('article .tags').count());
      assert.match(await page.locator('article .byline').first().innerText(), /Signed by.*(?:reply|replies)/s);
      const title = await page.locator('article h2').first().textContent();
      await page.locator('#query').fill(title);
      assert.match(await page.locator('#status').textContent(), /matches in loaded posts/);
      assert(await page.locator('article').count() < visible.length);
      await page.locator('#query').fill('');
      // r[verify req-rdr-09] Change the test database after the cold benchmark;
      // the existing browser view must pick up a genuine signed label delta.
      const target = page.locator(`[data-node="${fixture.refreshTarget}"]`);
      assert.equal(await target.locator('.label-details').getByText(fixture.refreshLabel, { exact: true }).count(), 0);
      const ack = once(output, 'line', { signal: AbortSignal.timeout(10000) });
      hub.stdin.end('refresh\n');
      assert.deepEqual(JSON.parse((await ack)[0]), { refreshed: true });
      const refresh = page.waitForResponse((r) => r.url().includes('/labels?after='));
      await page.locator('#sort').selectOption('top');
      assert.match((await refresh).url(), /labels\?after=[1-9]\d*$/);
      await target.locator('.label-details').getByText(fixture.refreshLabel, { exact: true }).waitFor();
      let release;
      holdLabels = new Promise((resolve) => { release = resolve; });
      try {
        const reading = page.waitForRequest((r) => r.url().includes('/labels?after='));
        await page.locator('#sort').selectOption('new');
        await reading;
        // Search stays useful while evidence is in flight, and the last sort
        // chosen in that window wins without waiting for an interval tick.
        await page.locator('#query').fill(title);
        assert(await page.locator('article').count() > 0, 'search retains the committed snapshot during a refresh');
        await page.locator('#sort').selectOption('unanswered');
        await page.locator('#query').fill('');
      } finally {
        holdLabels = undefined;
        release();
      }
      await page.waitForFunction(() => [...document.querySelectorAll('article .byline')].every((p) => p.textContent.includes('0 replies')));
      assert(await page.locator('article').count());
      const topic = await page.locator('#topics a').first().getAttribute('href');
      await page.goto(origin + topic);
      await wait(page);
      assert.equal(await page.locator('h1').textContent(), 'Public topic');
      assert(await page.locator('article').count() > 0);
    }
  });

  await benchmark('warm-assets');
  await benchmark('cold');
  phase = 'permalinks';
  await withContext(async (context) => {
    const page = await open(context);
    // r[verify req-rdr-04] Ancestors precede descendants even when one ancestor
    // (the merge) is hidden; neither branch is replaced by a synthetic root.
    await page.goto(`${origin}/n/${fixture.mergeChild}`);
    await wait(page);
    const rows = await page.locator('article').evaluateAll((posts) => posts.map((p) => ({
      id: p.dataset.node, parents: p.dataset.parents.split(' ').filter(Boolean),
    })));
    const orders = new Map(rows.map((row, i) => [row.id, i]));
    assert.equal(orders.size, rows.length);
    const target = orders.get(fixture.mergeChild);
    assert(target > 0, 'permalink includes its preceding causal history');
    for (const parent of fixture.mergeParents) assert(orders.get(parent) < target, 'both branches occur before the reply');
    for (const [i, row] of rows.entries()) {
      for (const id of row.parents) if (orders.has(id)) assert(orders.get(id) < i);
    }
    assert(!orders.has(fixture.merge), 'hide is honored in ancestors');
    await page.goto(`${origin}/n/${fixture.merge}`);
    await wait(page);
    assert.equal(await page.locator(`[data-node="${fixture.merge}"]`).count(), 0);
    assert.match(await page.locator('#status').textContent(), /linked post is hidden/);
    await page.goto(`${origin}/n/${fixture.purged}`);
    await wait(page);
    assert.equal(await page.locator('#posts').getAttribute('data-policy'), 'true');
    assert.match(await page.locator('#status').textContent(), /linked post is hidden/);
    assert.equal(await page.locator('.target').count(), 0, 'a purged post still observes its verified Hide');
    // r[verify req-rdr-05+2] A purge with no Hide keeps its causal row and
    // moderation badge without leaking or replacing its removed body.
    await page.goto(`${origin}/n/${fixture.refreshTarget}`);
    await wait(page);
    assert.match(await page.locator('.target').innerText(), /Payload removed/);
    assert.equal(await page.locator('.target .post-body, .target h2').count(), 0);
    assert(await page.locator('.target .label-details').getByText(fixture.refreshLabel, { exact: true }).isVisible());
    // r[verify req-rdr-07] Identical guest shell behavior for all non-public cases.
    for (const path of [`/s/${fixture.unlisted}/board`, `/s/${fixture.encrypted}/board`,
      `/s/${'0'.repeat(64)}/board`, `/n/${fixture.unlistedNode}`, `/n/${'0'.repeat(64)}`]) {
      await page.goto(origin + path);
      await wait(page, 'error');
      assert.equal(await page.locator('#status').textContent(), 'No public page at this link.');
      assert.equal(await page.locator('article').count(), 0);
    }
  });
  assert.deepEqual(browserErrors, []);
  assert.deepEqual(proxyErrors, []);
  console.log('Chromium verified board, topic, moderation, search/sort, guest visibility, and causal permalinks.');
} finally {
  if (browser) await browser.close();
  if (proxy) proxy.close();
  output.close();
  hub.kill();
}
