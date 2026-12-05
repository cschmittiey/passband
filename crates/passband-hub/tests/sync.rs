// SPDX-License-Identifier: AGPL-3.0-only

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{
    FixtureVerifier, key, message, message_with, post_root, sign_op, store, submit, topic,
};
use ed25519_consensus::SigningKey;
use passband_hub::StreamCursor;
use passband_hub::store::HubStore;
use passband_hub::sync::{
    FrontierExchange, HealRejection, NodeAdmission, SyncDirective, accept_heal_push, frontier_diff,
    plan_sync,
};
use passband_proto::{
    Capability, Frame, HealPush, NamingOpKind, NodeId, RefusalCode, SpaceId, SpaceVisibility,
    WireNode, canonical_cbor, node_id,
};
use sqlx::PgPool;

const SPACE: SpaceId = SpaceId([0x51; 32]);

/// Client-side model: every signed object it holds, by content ID, plus the
/// order it applied stream frames in.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Client {
    nodes: BTreeMap<NodeId, Vec<u8>>,
    ops: BTreeMap<[u8; 32], Vec<u8>>,
    log: Vec<Vec<u8>>,
}

impl Client {
    fn apply(&mut self, frame: &Frame) {
        match frame {
            Frame::Node(wire) => {
                self.nodes
                    .insert(node_id(&wire.envelope), canonical_cbor(wire));
            },
            Frame::NamingOp(op) => {
                self.ops.insert(*op.op_id, canonical_cbor(op));
            },
            other => panic!("unexpected stream frame {other:?}"),
        }
        self.log.push(canonical_cbor(frame));
    }

    fn leaves(&self) -> Vec<NodeId> {
        let parents: BTreeSet<NodeId> = self
            .nodes
            .values()
            .flat_map(|bytes| {
                passband_proto::decode_wire_node(bytes)
                    .unwrap()
                    .envelope
                    .parents
            })
            .collect();
        self.nodes
            .keys()
            .filter(|id| !parents.contains(id))
            .copied()
            .collect()
    }
}

/// Writes a root topic plus `count - 1` messages with branches and merges.
/// Returns every written object as the frame a live subscriber receives, in
/// write (= stream) order.
async fn write_history(store: &HubStore, count: u32) -> Vec<Frame> {
    let root = message(SPACE, 0, vec![], "root");
    let create = post_root(store, SPACE, &root, topic(1), "general").await;
    let mut written = vec![Frame::Node(root.clone()), Frame::NamingOp(create)];
    let mut ids = vec![node_id(&root.envelope)];
    for n in 1..count {
        let i = ids.len();
        let parents = match n % 7 {
            // Branch off an older node.
            3 if i > 3 => vec![ids[i - 3]],
            // Merge two heads.
            5 if i > 2 => vec![ids[i - 1], ids[i - 2]],
            _ => vec![ids[i - 1]],
        };
        let wire = message(SPACE, n, parents, &format!("message {n}"));
        submit(store, SPACE, &wire).await.unwrap();
        ids.push(node_id(&wire.envelope));
        written.push(Frame::Node(wire));
    }
    written
}

fn online(written: &[Frame]) -> Client {
    let mut client = Client::default();
    for frame in written {
        client.apply(frame);
    }
    client
}

async fn heal_from_frontier(store: &HubStore, client: &mut Client) -> StreamCursor {
    let exchange = FrontierExchange {
        client_leaves: client.leaves().into_iter().map(|l| (topic(1), l)).collect(),
    };
    let reply = frontier_diff(store, SPACE, &exchange).await.unwrap();
    assert!(
        reply.missing_from_hub.is_empty(),
        "hub holds every client leaf"
    );
    for id in reply.missing_from_client {
        let (space, wire) = store.wire_node(id).await.unwrap().unwrap();
        assert_eq!(space, SPACE);
        client.apply(&Frame::Node(wire));
    }
    for op in reply.naming_ops {
        client.apply(&Frame::NamingOp(op));
    }
    reply.current
}

// r[related req-syn-02] Proves the Hub delivers byte-identical signed inputs
// on all three paths; replaying them into topic state is the client's (M1-10).
#[sqlx::test(migrations = false)]
async fn reconnect_after_500_events_reconstructs_byte_identical_state(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 77)
        .await
        .unwrap();
    // Stream seqs: root = 1, CreateTopic = 2, messages from 3.
    let written = write_history(&store, 549).await;
    assert_eq!(store.space_cursor(SPACE).await.unwrap().seq, 550);
    let n = 50;
    let continuous = online(&written);
    let at_disconnect = online(&written[..n]);

    // Inside DELTA_WINDOW: exactly the 500 missed frames, in order.
    let mut offline = at_disconnect.clone();
    let directive = plan_sync(&store, SPACE, StreamCursor::new(77, n as u64), 5_000)
        .await
        .unwrap();
    let SyncDirective::Deltas { frames, current } = directive else {
        panic!("expected deltas, got {directive:?}");
    };
    assert_eq!(frames.len(), 500);
    assert_eq!(current, StreamCursor::new(77, 550));
    for frame in &frames {
        offline.apply(frame);
    }
    assert_eq!(
        offline, continuous,
        "delta path is byte-identical, same order"
    );
    assert_eq!(
        plan_sync(&store, SPACE, current, 5_000).await.unwrap(),
        SyncDirective::UpToDate
    );

    // Gap beyond DELTA_WINDOW: frontier diff instead of a seq replay. This
    // client dropped right after the root, before the CreateTopic, so the
    // naming log must arrive through the frontier reply.
    let mut offline = online(&written[..1]);
    assert!(offline.ops.is_empty());
    let directive = plan_sync(&store, SPACE, StreamCursor::new(77, 1), 100)
        .await
        .unwrap();
    assert_eq!(
        directive,
        SyncDirective::FrontierDiff {
            current: StreamCursor::new(77, 550)
        }
    );
    heal_from_frontier(&store, &mut offline).await;
    assert_eq!(offline.nodes, continuous.nodes);
    assert_eq!(offline.ops, continuous.ops);

    // Epoch change (failover/reset): even a 1-event gap takes the frontier path.
    store.reset_epoch(SPACE, 78).await.unwrap();
    let mut offline = online(&written[..written.len() - 1]);
    let directive = plan_sync(&store, SPACE, StreamCursor::new(77, 549), 5_000)
        .await
        .unwrap();
    assert!(matches!(directive, SyncDirective::FrontierDiff { current } if current.epoch == 78));
    let resumed = heal_from_frontier(&store, &mut offline).await;
    assert_eq!(offline.nodes, continuous.nodes);
    assert_eq!(offline.ops, continuous.ops);
    assert_eq!(resumed, StreamCursor::new(78, 550));
    assert_eq!(
        plan_sync(&store, SPACE, resumed, 5_000).await.unwrap(),
        SyncDirective::UpToDate
    );
}

#[sqlx::test(migrations = false)]
async fn frontier_diff_reports_client_leaves_the_hub_lacks(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let a = message(SPACE, 1, vec![], "a");
    submit(&store, SPACE, &a).await.unwrap();
    let a_id = node_id(&a.envelope);
    let tail = message(SPACE, 2, vec![a_id], "written to the deposed hub");
    let tail_id = node_id(&tail.envelope);
    let reply = frontier_diff(
        &store,
        SPACE,
        &FrontierExchange {
            client_leaves: vec![(topic(1), tail_id)],
        },
    )
    .await
    .unwrap();
    assert_eq!(reply.missing_from_hub, vec![tail_id]);
    // The hub cannot place an unknown leaf, so it offers everything it has.
    assert_eq!(reply.missing_from_client, vec![a_id]);
}

/// Stands in for live-write admission: refuses exactly the listed nodes.
struct DenyNodes(BTreeSet<NodeId>);

impl NodeAdmission for DenyNodes {
    fn admit(&self, _space: SpaceId, node: &WireNode) -> Result<(), RefusalCode> {
        if self.0.contains(&node_id(&node.envelope)) {
            return Err(RefusalCode::PermissionDenied {
                capability: Capability::Post,
            });
        }
        Ok(())
    }
}

async fn snapshot(
    pool: &PgPool,
) -> (
    Vec<(Vec<u8>, Vec<u8>, Option<Vec<u8>>)>,
    Vec<(Vec<u8>, Vec<u8>, i16)>,
) {
    let nodes = sqlx::query_as(
        "SELECT node_id, envelope_cbor, payload_cbor FROM dag_nodes ORDER BY node_id",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let edges =
        sqlx::query_as("SELECT child_id, parent_id, ord FROM dag_edges ORDER BY child_id, ord")
            .fetch_all(pool)
            .await
            .unwrap();
    (nodes, edges)
}

async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM dag_nodes), (SELECT count(*) FROM space_events)")
        .fetch_one(pool)
        .await
        .unwrap()
}

// r[related req-syn-10] Layer 1 only: the Layer 2 partition half is not met.
#[sqlx::test(migrations = false)]
async fn heal_push_merges_partial_caches_and_rejects_forgeries_per_object(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let mut nodes: Vec<WireNode> = Vec::new();
    for n in 0..40u32 {
        let parents = match n {
            0 => vec![],
            n if n % 6 == 0 => vec![
                node_id(&nodes[n as usize - 1].envelope),
                node_id(&nodes[n as usize - 3].envelope),
            ],
            n => vec![node_id(&nodes[n as usize - 1].envelope)],
        };
        let wire = message(SPACE, n, parents, &format!("node {n}"));
        submit(&store, SPACE, &wire).await.unwrap();
        nodes.push(wire);
    }
    let before = snapshot(&pool).await;

    // Total wipeout of the Hub's copy of the Space.
    for table in ["space_events", "dag_edges", "dag_nodes", "spaces"] {
        // `table` comes from the fixed literal list above.
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
            .execute(&pool)
            .await
            .unwrap();
    }
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 2)
        .await
        .unwrap();
    assert_eq!(counts(&pool).await, (0, 0));

    let forger = SigningKey::from([9; 32]);
    let forged = message_with(
        SPACE,
        900,
        vec![node_id(&nodes[5].envelope)],
        "forged",
        &forger,
    );
    // Correctly signed, but the live-write policy refuses it (e.g. no grant).
    let unauthorized = message(SPACE, 901, vec![node_id(&nodes[5].envelope)], "no grant");
    let unauthorized_id = node_id(&unauthorized.envelope);
    let policy = DenyNodes([unauthorized_id].into());
    let mut tampered = nodes[30].clone();
    tampered.payload.as_mut().unwrap()[10] ^= 1;
    let valid_op = sign_op(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "renamed".into(),
        },
        &key(),
    );
    let mut forged_op = valid_op.clone();
    forged_op.signature = sign_op(SPACE, forged_op.op.clone(), &forger).signature;

    let cache = |range: std::ops::Range<usize>, rev: bool| {
        let mut v: Vec<WireNode> = nodes[range].to_vec();
        if rev {
            v.reverse();
        }
        v
    };
    // Three overlapping partial caches. Cache 3 also carries a tampered copy
    // of node 30 and a forged node, and is uploaded first, before its
    // ancestors exist.
    let mut cache3 = cache(25..40, true);
    cache3.insert(3, tampered.clone());
    cache3.push(forged.clone());
    cache3.push(unauthorized.clone());
    let push3 = HealPush {
        nodes: cache3,
        naming_ops: vec![forged_op.clone(), valid_op.clone()],
    };
    let first = accept_heal_push(&store, SPACE, &FixtureVerifier, &policy, &push3)
        .await
        .unwrap();
    assert!(
        first.accepted.is_empty(),
        "nothing in cache 3 has its ancestors yet"
    );
    let tampered_id = node_id(&tampered.envelope);
    assert!(
        first
            .rejected
            .contains(&(tampered_id, HealRejection::Tampered))
    );
    assert_eq!(
        first.rejected_naming_ops,
        vec![(*forged_op.op_id, HealRejection::Forged)]
    );
    assert_eq!(first.deferred_naming_ops, vec![*valid_op.op_id]);
    // Every object got exactly one verdict.
    assert_eq!(first.rejected.len(), push3.nodes.len());

    // Cache 1 leads with a forged-signature copy of node 12. Node IDs do not
    // cover signature bytes, so it has the genuine node's ID; it must be
    // rejected without shadowing the genuine copy later in the same push.
    let mut shadow = nodes[12].clone();
    shadow.envelope.signature = passband_proto::Signature::Ed25519(
        forger
            .sign(
                &[
                    b"passband:v1:node".as_slice(),
                    node_id(&shadow.envelope).as_bytes(),
                ]
                .concat(),
            )
            .to_bytes(),
    );
    assert_eq!(node_id(&shadow.envelope), node_id(&nodes[12].envelope));
    let mut cache1 = vec![shadow];
    cache1.extend(cache(0..20, true));
    let ack1 = accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &policy,
        &HealPush {
            nodes: cache1,
            naming_ops: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(ack1.accepted.len(), 20);
    assert_eq!(
        ack1.rejected,
        vec![(node_id(&nodes[12].envelope), HealRejection::Forged)]
    );
    let ack2 = accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &policy,
        &HealPush {
            nodes: cache(10..35, false),
            naming_ops: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(ack2.accepted.len(), 25, "overlap is accepted idempotently");
    assert!(ack2.rejected.is_empty());
    // Retry cache 3 now that its ancestors are present.
    let retry = accept_heal_push(&store, SPACE, &FixtureVerifier, &policy, &push3)
        .await
        .unwrap();
    let forged_id = node_id(&forged.envelope);
    assert_eq!(
        retry
            .rejected
            .iter()
            .map(|(id, r)| (*id, r.clone()))
            .collect::<BTreeMap<_, _>>(),
        [
            (tampered_id, HealRejection::Tampered),
            (forged_id, HealRejection::Forged),
            (
                unauthorized_id,
                HealRejection::Refused(RefusalCode::PermissionDenied {
                    capability: Capability::Post
                })
            ),
        ]
        .into()
    );
    assert_eq!(retry.accepted.len(), 15);

    assert_eq!(
        snapshot(&pool).await,
        before,
        "identical DAG after reseeding"
    );
    let settled = counts(&pool).await;
    assert_eq!(settled, (40, 40));

    // Uploading the same caches again changes nothing.
    for push in [&push3] {
        accept_heal_push(&store, SPACE, &FixtureVerifier, &policy, push)
            .await
            .unwrap();
    }
    accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &policy,
        &HealPush {
            nodes: nodes.clone(),
            naming_ops: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(counts(&pool).await, settled);
    assert_eq!(snapshot(&pool).await, before);
}
