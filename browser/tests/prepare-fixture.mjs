#!/usr/bin/env node
// Prepares the browser test fixture from the sealed Tier 1 fixture (#89, #106).
//
// Reads `crates/passband-hub/testdata/tier1/` (the committed, sealed artifact
// `REQ-RDR-10` pins) and emits one JSON document for the Chromium harness:
//
//   * `space`: the public Space id (derived from the genesis anchor; the
//     artifact's recorded value is checked against `points/merge` reading
//     style — this script trusts the committed `space_id.hex` and the harness
//     verifies the cache's derived partition against the same artifact).
//   * `records`: every `space_public` node in stream order (hex canonical
//     `WireNode` CBOR), with `purge: true` on the node the Hub purges
//     (`points/purged`) so the cache stores it header-only, exactly as a
//     Tier 1 reader receives it (`REQ-RDR-05`); then the three `CreateTopic`
//     naming ops.
//   * `points`: merge / purged / pre_rotation node ids for assertions.
//   * `unlisted_space` / `e2ee_space`: ids for fail-closed open checks.
//
// Usage: node prepare-fixture.mjs <tier1-dir> <out.json>
'use strict';

import fs from 'node:fs';
import path from 'node:path';

function main() {
  const [, , tier1Dir, outPath] = process.argv;
  if (!tier1Dir || !outPath) {
    console.error('usage: node prepare-fixture.mjs <tier1-dir> <out.json>');
    process.exit(2);
  }
  const publicDir = path.join(tier1Dir, 'space_public');
  const space = fs.readFileSync(path.join(publicDir, 'space_id.hex'), 'utf8').trim();
  const order = fs
    .readFileSync(path.join(publicDir, 'stream_order'), 'utf8')
    .split(/\s+/)
    .filter(Boolean);
  const purgedId = fs.readFileSync(path.join(tier1Dir, 'points', 'purged'), 'utf8').trim();
  const mergeId = fs.readFileSync(path.join(tier1Dir, 'points', 'merge'), 'utf8').trim();
  const preRotationId = fs
    .readFileSync(path.join(tier1Dir, 'points', 'pre_rotation'), 'utf8')
    .trim();
  const topics = fs
    .readFileSync(path.join(tier1Dir, 'points', 'topics'), 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const records = [];
  for (const id of order) {
    const cbor = fs.readFileSync(path.join(publicDir, `${id}.cbor`)).toString('hex');
    records.push({ kind: 'node', cbor, purge: id === purgedId, node_id: id });
  }
  const namingDir = path.join(publicDir, 'naming');
  const naming = fs
    .readdirSync(namingDir)
    .filter((name) => name.endsWith('.cbor'))
    .sort();
  for (const name of naming) {
    const cbor = fs.readFileSync(path.join(namingDir, name)).toString('hex');
    records.push({ kind: 'naming_op', cbor, op_id: name.replace(/\.cbor$/, '') });
  }

  // The unlisted Space's nodes, for the fail-closed open check: the cache
  // holds them with `UnlistedAuthGated` visibility and a reader must refuse
  // the Space exactly as it refuses an unknown one (REQ-RDR-07).
  const unlistedDir = path.join(tier1Dir, 'space_unlisted');
  const unlistedOrder = fs
    .readFileSync(path.join(unlistedDir, 'stream_order'), 'utf8')
    .split(/\s+/)
    .filter(Boolean);
  const unlistedRecords = unlistedOrder.map((id) => ({
    kind: 'node',
    cbor: fs.readFileSync(path.join(unlistedDir, `${id}.cbor`)).toString('hex'),
    purge: false,
    node_id: id,
  }));

  // Every author's key log at its head: verified intake (#191) needs the chain
  // to check each node's device before the cache stores it. The Tier 1 guest
  // has no ordered stream, so its verifier uses RFC 002 §2.5.4's evidence-free
  // fallback (`RuleOneOnly`) for the one author with a revoked device.
  const keylogs = [];
  const authorsDir = path.join(tier1Dir, 'authors');
  for (const principal of fs.readdirSync(authorsDir).sort()) {
    for (const name of ['keylog.cbor', 'keylog-after-rotation.cbor']) {
      const keylogPath = path.join(authorsDir, principal, name);
      if (!fs.existsSync(keylogPath)) continue;
      keylogs.push({ principal, cbor: fs.readFileSync(keylogPath).toString('hex') });
    }
  }

  // The Space's governance chain and the steward's signed authority records
  // (#191 review round 1): a reader checks every naming op's capability grant,
  // so the chain (genesis + head, each with its approvals) and the grants
  // travel beside the page. Without them a naming op is rightly refused.
  const readPolicyDir = (prefix) => {
    const dir = path.join(tier1Dir, prefix);
    const count = parseInt(fs.readFileSync(path.join(dir, 'approvals'), 'utf8').trim(), 10);
    const approvals = [];
    for (let i = 0; i < count; i++) {
      approvals.push(fs.readFileSync(path.join(dir, `record-${String(i).padStart(2, '0')}.cbor`)).toString('hex'));
    }
    return { wire: fs.readFileSync(path.join(dir, 'governance.cbor')).toString('hex'), approvals };
  };
  const readGrants = (name) => {
    const dir = path.join(tier1Dir, name);
    const count = Number(fs.readFileSync(path.join(dir, 'count'), 'utf8'));
    return Array.from({ length: count }, (_, i) =>
      fs.readFileSync(path.join(dir, `record-${String(i).padStart(2, '0')}.cbor`)).toString('hex'));
  };
  const authority = {
    governance: [readPolicyDir('policy_genesis'), readPolicyDir('policy_signed')],
    records: readGrants('policy_grants'),
  };

  const doc = {
    space,
    keylogs,
    authority,
    records,
    unlisted_records: unlistedRecords,
    unlisted_authority: {
      governance: [readPolicyDir('unlisted_genesis')],
      records: readGrants('unlisted_grants'),
    },
    points: {
      posts: order.length,
      merge: mergeId,
      purged: purgedId,
      pre_rotation: preRotationId,
      topics,
      first: order[0],
      last: order[order.length - 1],
    },
    unlisted_space: fs
      .readFileSync(path.join(tier1Dir, 'space_unlisted', 'space_id.hex'), 'utf8')
      .trim(),
    e2ee_space: fs
      .readFileSync(path.join(tier1Dir, 'space_e2ee', 'space_id.hex'), 'utf8')
      .trim(),
    // Record names by stream index, for the rollback's 499-node database.
    stream_order: order,
  };

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(doc));
  console.log(
    `fixture: ${records.length} records (${order.length} nodes, ${naming.length} naming ops), ` +
      `purged=${purgedId.slice(0, 12)}…, space=${space.slice(0, 12)}… -> ${outPath}`,
  );
}

main();