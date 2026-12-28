// Dedicated worker for the #89 Chromium harness.
//
// OPFS sync-access handles require a dedicated worker in a secure context, so
// every phase runs here: `install_opfs(poolDir, capacity)` first, then the
// requested phase over the real `SpaceCache` loaded from OPFS. The page relays
// the result; this worker orchestrates calls into the wasm module only.
//
// Phases (see run.mjs for the assertions each one feeds):
//   test.journal         report journal_mode / FTS5 / foreign_keys
//   test.ingest_all      ingest the sealed Tier 1 fixture into `db`
//   test.ingest_first499 ingest the first 499 nodes + naming ops (rollback db)
//   test.rollback        atomically rollback then commit the 500th post
//   test.outbox          enqueue two drafts with a duplicate attempt
//   test.outbox_read     read the outbox back (reload check)
//   test.timeline        Core::timeline rows
//   test.cursor          stored sync cursor
//   read.board           default reader artifact: list_board_posts(sort)
//   read.thread          default reader artifact: get_thread(node)
//   read.search          default reader artifact: search(q)
//   read.open            default reader artifact: open_space (or its refusal)
//   fail.ingest          ingest a fixture into a pool too small for it

let modulePromise = null;

async function loadModule(pkgPath) {
  if (!modulePromise) {
    modulePromise = import(pkgPath).then(async (mod) => {
      await mod.default();
      return mod;
    });
  }
  return modulePromise;
}

let fixturePromise = null;

async function loadFixture() {
  if (!fixturePromise) {
    fixturePromise = fetch(new URL('./fixture.json', self.location.href)).then((response) => {
      if (!response.ok) throw new Error(`fixture.json: ${response.status}`);
      return response.json();
    });
  }
  return fixturePromise;
}

function requireTestHook(mod, name) {
  if (typeof mod[name] !== 'function') {
    throw new Error(
      `test hook ${name} is not exported by this artifact — is it the test-ingest build?`,
    );
  }
  return mod[name];
}

self.onmessage = async (event) => {
  const { artifact, phase, db, poolDir, capacity, payload } = event.data;
  try {
    const mod = await loadModule(artifact);
    const result = await runPhase(mod, phase, db, poolDir, capacity, payload || {});
    self.postMessage({ result });
  } catch (error) {
    self.postMessage({ error: String((error && error.message) || error) });
  }
};

async function runPhase(mod, phase, db, poolDir, capacity, payload) {
  // One explicit pool directory and slot count per run, isolated from the
  // default `.opfs-sahpool` and from other databases.
  await mod.install_opfs(poolDir, capacity || 16);

  switch (phase) {
    case 'surface':
      // The module namespace's own export list — what wasm-bindgen actually
      // shipped, independent of the .d.ts file.
      return JSON.stringify(Object.keys(mod).sort());

    case 'test.journal':
      return requireTestHook(mod, 'test_journal_mode')(db);

    case 'test.ingest_all': {
      const fixture = await loadFixture();
      return requireTestHook(mod, 'test_ingest_fixture')(
        db,
        fixture.space,
        2,
        JSON.stringify(fixture.records),
        JSON.stringify(fixture.keylogs),
        JSON.stringify(fixture.authority || { governance: [], records: [] }),
      );
    }

    case 'test.ingest_unlisted': {
      const fixture = await loadFixture();
      return requireTestHook(mod, 'test_ingest_fixture')(
        db,
        fixture.unlisted_space,
        1,
        JSON.stringify(fixture.unlisted_records),
        JSON.stringify(fixture.keylogs),
        JSON.stringify({ governance: [], records: [] }),
      );
    }

    case 'test.ingest_first499': {
      const fixture = await loadFixture();
      const kept = new Set(fixture.stream_order.slice(0, 499));
      const records = fixture.records.filter(
        (record) => record.kind !== 'node' || kept.has(record.node_id),
      );
      return requireTestHook(mod, 'test_ingest_fixture')(
        db,
        fixture.space,
        2,
        JSON.stringify(records),
        JSON.stringify(fixture.keylogs),
        JSON.stringify(fixture.authority || { governance: [], records: [] }),
      );
    }

    case 'test.rollback': {
      const fixture = await loadFixture();
      const lastId = fixture.stream_order[499];
      const last = fixture.records.find(
        (record) => record.kind === 'node' && record.node_id === lastId,
      );
      if (!last) throw new Error(`fixture has no record for ${lastId}`);
      return requireTestHook(mod, 'test_atomically_rollback')(
        db,
        fixture.space,
        last.cbor,
        payload.epoch ?? 7,
        payload.seq ?? 42,
      );
    }

    case 'test.outbox': {
      const fixture = await loadFixture();
      return requireTestHook(mod, 'test_outbox_enqueue')(
        db,
        fixture.space,
        payload.author || '55'.repeat(32),
        payload.nonceA || 'ab'.repeat(16),
        payload.nonceB || 'cd'.repeat(16),
      );
    }

    case 'test.outbox_read':
      return requireTestHook(mod, 'test_outbox')(db);

    case 'test.timeline': {
      const fixture = await loadFixture();
      return requireTestHook(mod, 'test_core_timeline')(db, fixture.space);
    }

    case 'test.cursor': {
      const fixture = await loadFixture();
      return requireTestHook(mod, 'test_cursor')(db, fixture.space);
    }

    case 'read.board': {
      const fixture = await loadFixture();
      const reader = mod.open_space(db, payload.space || fixture.space);
      try {
        return reader.list_board_posts(payload.sort || 'new');
      } finally {
        reader.free();
      }
    }

    case 'read.thread': {
      const fixture = await loadFixture();
      const reader = mod.open_space(db, payload.space || fixture.space);
      try {
        // The #14 contract names are free functions; call those so the
        // harness exercises the documented shape, not a wrapper.
        return mod.get_thread(reader, payload.node);
      } finally {
        reader.free();
      }
    }

    case 'read.search': {
      const fixture = await loadFixture();
      const reader = mod.open_space(db, payload.space || fixture.space);
      try {
        return mod.search(reader, payload.q);
      } finally {
        reader.free();
      }
    }

    case 'read.open': {
      try {
        const reader = mod.open_space(db, payload.space);
        reader.free();
        return JSON.stringify({ opened: true });
      } catch (error) {
        return JSON.stringify({ opened: false, error: String((error && error.message) || error) });
      }
    }

    case 'test.register': {
      requireTestHook(mod, 'test_register_space')(db, payload.space, payload.visibility);
      return JSON.stringify({ registered: true });
    }

    case 'fail.ingest': {
      // Persistence-failure probe: a pool too small to give the database its
      // journal slot. The error must surface, never be swallowed.
      const fixture = await loadFixture();
      try {
        const report = requireTestHook(mod, 'test_ingest_fixture')(
          db,
          fixture.space,
          2,
          JSON.stringify(fixture.records),
          JSON.stringify(fixture.keylogs),
          JSON.stringify(fixture.authority || { governance: [], records: [] }),
        );
        return JSON.stringify({ failed: false, report: JSON.parse(report) });
      } catch (error) {
        return JSON.stringify({ failed: true, error: String((error && error.message) || error) });
      }
    }

    default:
      throw new Error(`unknown phase ${phase}`);
  }
}
