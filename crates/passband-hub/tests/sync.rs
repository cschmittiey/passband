// SPDX-License-Identifier: AGPL-3.0-only

//! Delta sync, frontier diff, and `HealPush`/seeding against PostgreSQL
//! (RFC 003 §1.4, §2.3; `REQ-SYN-02`, `REQ-SYN-10`).
//!
//! The seeding tests compare a reconstructed Hub against the Hub that produced
//! the history: the DAG *and* the single-home partition. Byte equality of the
//! nodes is necessary but not sufficient — a resurrection that restored every
//! message into one topic would pass a node count and fail the requirement.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{
    AUTHOR, Authors, DEVICE_SEQ, FixtureDevices, FixtureVerifier, STRANGER, T0, author_book,
    capability_grant, counts, dag_snapshot, edit_of, key, layer2_snapshot, message, message_as,
    message_with, post_root, redact_of, replayed, sign_op, sign_op_after, sign_op_as,
    sign_op_as_after, store, stranger_key, submit, submit_post, topic, wipe_space,
};
use ed25519_consensus::SigningKey;
use passband_hub::StreamCursor;
use passband_hub::agents::GrantBook;
use passband_hub::seed::{GrantAdmission, HubMode, ImportRejection, NoBlobs, accept_import};
use passband_hub::store::{HubStore, VerifiedNamingOp};
use passband_hub::sync::{
    FrontierExchange, HealRejection, NodeAdmission, SyncDirective, accept_heal_push, frontier_diff,
    plan_sync,
};
use passband_proto::{
    Capability, Frame, HealPush, ImportSeed, NamingOpKind, NodeId, RefusalCode, SignedNamingOp,
    SignedRecord, SpaceId, SpaceVisibility, TopicId, WireNode, canonical_cbor, node_id,
};
use sqlx::PgPool;

const SPACE: SpaceId = common::SYNC_SPACE;

/// The fixture steward whose governance genesis derives [`SPACE`].
fn sync_steward() -> common::seed::Identity {
    common::seed::Identity::new(0x99)
}

/// An authorship index with nothing in it, for admissions that do not need the
/// `Edit`/`Redact` rule. A `const` rather than a temporary, because
/// `GrantAdmission` borrows it for the whole write.
static EMPTY_AUTHORS: &Authors = &Authors(BTreeMap::new());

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

    fn wire_nodes(&self) -> Vec<WireNode> {
        self.nodes
            .values()
            .map(|bytes| passband_proto::decode_wire_node(bytes).unwrap())
            .collect()
    }

    fn naming_ops(&self) -> Vec<passband_proto::SignedNamingOp> {
        self.ops
            .values()
            .map(|bytes| passband_proto::canonical_decode(bytes).unwrap())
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
        // Through the live Post path, so the Hub's Layer 2 is the engine's
        // derivation and the partition comparison below means something.
        submit_post(store, SPACE, &wire).await.unwrap();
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

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn heal_push_merges_partial_caches_and_rejects_forgeries_per_object(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let book = author_book();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);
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
    let before = dag_snapshot(&pool).await;

    // Total wipeout of the Hub's copy of the Space.
    wipe_space(&pool).await;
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
    // Correctly signed by a certified principal, but that principal holds no
    // capability grant.
    let unauthorized = message_as(
        SPACE,
        901,
        vec![node_id(&nodes[5].envelope)],
        "no grant",
        STRANGER,
    );
    let unauthorized_id = node_id(&unauthorized.envelope);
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
    // Same op bytes, signed by a key that is not the actor's certified device.
    let mut forged_op = valid_op.clone();
    forged_op.signature =
        sign_op_as(SPACE, forged_op.op.clone(), AUTHOR, &stranger_key()).signature;

    let cache = |range: std::ops::Range<usize>, rev: bool| {
        let mut v: Vec<WireNode> = nodes[range].to_vec();
        if rev {
            v.reverse();
        }
        v
    };
    // Three overlapping partial caches. Cache 3 also carries a tampered copy of
    // node 30, a forged node and an unauthorized one, and is uploaded first,
    // before its ancestors exist.
    let mut cache3 = cache(25..40, true);
    cache3.insert(3, tampered.clone());
    cache3.push(forged.clone());
    cache3.push(unauthorized.clone());
    let push3 = HealPush {
        nodes: cache3,
        naming_ops: vec![forged_op.clone(), valid_op.clone()],
    };
    let first = accept_heal_push(&store, SPACE, &FixtureVerifier, &admission, &push3)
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
    assert_eq!(
        first
            .naming_ops
            .iter()
            .map(|op| *op.record().op_id)
            .collect::<Vec<_>>(),
        vec![*valid_op.op_id],
        "the genuine Rename verified and the forged copy did not shadow it"
    );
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
        &admission,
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
        &admission,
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
    let retry = accept_heal_push(&store, SPACE, &FixtureVerifier, &admission, &push3)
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
        dag_snapshot(&pool).await,
        before,
        "identical DAG after reseeding"
    );
    let settled = counts(&pool).await;
    assert_eq!(settled, (40, 40));

    // Uploading the same caches again changes nothing.
    accept_heal_push(&store, SPACE, &FixtureVerifier, &admission, &push3)
        .await
        .unwrap();
    accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &admission,
        &HealPush {
            nodes: nodes.clone(),
            naming_ops: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(counts(&pool).await, settled);
    assert_eq!(dag_snapshot(&pool).await, before);
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn heal_push_applies_layer_2_and_a_forged_op_cannot_change_the_partition(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let book = author_book();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);

    // A root topic with a chain and a branch, so a carve has something to take.
    let root = message(SPACE, 0, vec![], "root");
    let create = post_root(&store, SPACE, &root, topic(1), "general").await;
    let a = node_id(&root.envelope);
    let b = message(SPACE, 1, vec![a], "b");
    submit_post(&store, SPACE, &b).await.unwrap();
    let b_id = node_id(&b.envelope);
    let c = message(SPACE, 2, vec![b_id], "c");
    submit_post(&store, SPACE, &c).await.unwrap();
    let d = message(SPACE, 3, vec![a], "branch");
    submit_post(&store, SPACE, &d).await.unwrap();
    let d_id = node_id(&d.envelope);

    // A carve (Name `d` into its own topic) and a Rename of the first topic.
    // Chained the way a client chains them: the carve follows the CreateTopic,
    // the Rename follows the carve.
    let name = sign_op_after(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(2),
            tops: vec![d_id],
            slug: "branch".into(),
            default_lens: passband_proto::LensKind::Stream,
        },
        &key(),
        Some(*create.op_id),
    );
    let rename = sign_op_after(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "renamed".into(),
        },
        &key(),
        Some(*name.op_id),
    );
    // Apply the carve and the rename to the live Hub first, through the same
    // seeder a recovering Hub uses, so "before" is a Hub that really performed
    // them rather than one that only held the signed bytes.
    let applied = store
        .seed_naming(
            SPACE,
            &[
                VerifiedNamingOp::verified(&name, &FixtureVerifier).unwrap(),
                VerifiedNamingOp::verified(&rename, &FixtureVerifier).unwrap(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(applied.appended.len(), 2);
    let before_partition = layer2_snapshot(&pool).await;
    let before_dag = dag_snapshot(&pool).await;
    // The state the allowance check is about: the Hub that really performed the
    // carve and the rename, before the wipe destroyed its rows.
    let before_state = store.space_state(SPACE).await.unwrap();

    // Wipe and reseed through a HealPush: nodes plus the naming log. The forged
    // ops name real topics, so only the signature (and the capability) stops
    // them.
    wipe_space(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 2)
        .await
        .unwrap();
    let forged_rename = sign_op_as_after(
        SPACE,
        rename.op.clone(),
        AUTHOR,
        &stranger_key(),
        rename.prev_op_id.map(|prev| *prev),
    );
    let forged_name = sign_op_as_after(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(2),
            slug: "stolen".into(),
        },
        STRANGER,
        &stranger_key(),
        Some(*name.op_id),
    );
    let all_nodes = vec![root, b, c, d];
    let ack = accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &admission,
        &HealPush {
            nodes: all_nodes,
            naming_ops: vec![
                forged_rename.clone(),
                forged_name.clone(),
                create.clone(),
                name.clone(),
                rename.clone(),
            ],
        },
    )
    .await
    .unwrap();
    assert_eq!(ack.accepted.len(), 4);
    let mut rejected: Vec<([u8; 32], HealRejection)> = ack.rejected_naming_ops.clone();
    rejected.sort_by_key(|entry| entry.0);
    // The first forgery is signed by a key that is not `AUTHOR`'s certified
    // device, so it is `Forged`. The second is a genuine `STRANGER` signature, so
    // it verifies and is then refused for the capability it lacks — the two
    // verdicts are different on purpose.
    let mut want = vec![
        (*forged_rename.op_id, HealRejection::Forged),
        (
            *forged_name.op_id,
            HealRejection::Refused(RefusalCode::PermissionDenied {
                capability: Capability::RenameTopic,
            }),
        ),
    ];
    want.sort_by_key(|entry| entry.0);
    assert_eq!(rejected, want);
    assert_eq!(ack.naming_ops.len(), 3);

    // A seeding write set may not dissolve a topic no `Unname` named: the log
    // above has only a CreateTopic, a Name and a Rename, so a diff that dropped
    // topic(1) is exactly what the allowance check exists to refuse.
    {
        let delete = sign_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: topic(9),
                root: a,
                slug: "elsewhere".into(),
                default_lens: passband_proto::LensKind::Stream,
            },
            &key(),
        );
        let before = before_state.clone();
        let mut after = before.clone();
        after.topics.remove(&topic(2));
        after.topics.insert(
            topic(9),
            passband_proto::Topic {
                topic_id: topic(9),
                slug: "elsewhere".into(),
                default_lens: passband_proto::LensKind::Stream,
                original_origin: a,
                origins: [a].into(),
                leaves: [a].into(),
            },
        );
        let refs = passband_hub::store::RefChanges::diff(&before, &after);
        let allowance = passband_hub::store::Layer2Allowance::from_op(&delete);
        assert!(
            allowance
                .assert_justified(&refs, &before.topics.keys().copied().collect())
                .is_err(),
            "a seeded diff may not dissolve a topic with no signed Unname"
        );
    }

    // Applying the verified log must reproduce the pre-wipeout partition.
    let seeded = store.seed_naming(SPACE, &ack.naming_ops).await.unwrap();
    assert_eq!(seeded.appended.len(), 3);
    assert!(seeded.refs_written);
    assert_eq!(dag_snapshot(&pool).await, before_dag, "identical DAG");
    assert_eq!(
        layer2_snapshot(&pool).await,
        before_partition,
        "identical single-home partition: the forged Rename did not touch the slug"
    );
    let state = replayed(&pool, SPACE).await;
    assert_eq!(
        state.topics.get(&topic(1)).map(|t| t.slug.as_str()),
        Some("renamed")
    );
    assert_eq!(
        state.topics.get(&topic(2)).map(|t| t.slug.as_str()),
        Some("branch")
    );

    // Re-uploading the same log changes nothing, not even the cursor.
    let cursor = store.space_cursor(SPACE).await.unwrap();
    let again = store.seed_naming(SPACE, &ack.naming_ops).await.unwrap();
    assert!(again.appended.is_empty());
    assert!(!again.refs_written);
    assert_eq!(store.space_cursor(SPACE).await.unwrap(), cursor);
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn seed_naming_accepts_a_move_that_consumes_its_carved_source(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();

    // `general` holds `a <- b <- c`.
    let root = message(SPACE, 0, vec![], "root");
    let create = post_root(&store, SPACE, &root, topic(1), "general").await;
    let a = node_id(&root.envelope);
    let b = message(SPACE, 1, vec![a], "b");
    submit_post(&store, SPACE, &b).await.unwrap();
    let b_id = node_id(&b.envelope);
    let c = message(SPACE, 2, vec![b_id], "c");
    submit_post(&store, SPACE, &c).await.unwrap();
    let c_id = node_id(&c.envelope);

    // A second top-level topic for the run to move into, so the carve's source
    // topic is consumed rather than restored: carve-then-move-back is lossless and
    // would leave an empty diff, which proves nothing about a deletion.
    let other_root = message(SPACE, 10, vec![], "other root");
    post_root(&store, SPACE, &other_root, topic(3), "elsewhere").await;

    // Carve `b <- c` into its own topic, then move the whole run into `elsewhere`.
    // The move takes the carved topic's last run, so it consumes that topic; a
    // seeded log has to accept the deletion for the same reason a live write does,
    // or a Hub resurrected from a client cache would refuse its own history.
    let carve = sign_op_after(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(2),
            tops: vec![b_id],
            slug: "tangent".into(),
            default_lens: passband_proto::LensKind::Stream,
        },
        &key(),
        Some(*create.op_id),
    );
    let move_away = sign_op_after(
        SPACE,
        NamingOpKind::Move {
            tops: vec![b_id],
            dest_topic: topic(3),
        },
        &key(),
        Some(*carve.op_id),
    );
    let seeded = store
        .seed_naming(
            SPACE,
            &[
                VerifiedNamingOp::verified(&carve, &FixtureVerifier).unwrap(),
                VerifiedNamingOp::verified(&move_away, &FixtureVerifier).unwrap(),
            ],
        )
        .await
        .expect("a consuming Move is part of a seedable log");
    assert_eq!(seeded.appended.len(), 2);
    assert!(
        seeded.refs_written,
        "the move consumed a topic and extended another, so Layer 2 changed"
    );

    let state = store.space_state(SPACE).await.unwrap();
    assert!(
        !state.topics.contains_key(&topic(2)),
        "the carved source was consumed by the move and stays consumed after seeding"
    );
    let ownership = passband_dag::ownership::resolve(&state);
    assert_eq!(
        ownership.home_of(&b_id),
        Some(topic(3)),
        "the run landed in the destination topic"
    );
    assert_eq!(ownership.home_of(&c_id), Some(topic(3)));
    assert_eq!(
        state.topics.keys().copied().collect::<Vec<_>>(),
        vec![topic(1), topic(3)],
        "only the two top-level topics remain"
    );
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn three_partial_client_caches_reconstruct_the_original_hub(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let written = write_history(&store, 60).await;
    let original_partition = layer2_snapshot(&pool).await;
    let original_dag = dag_snapshot(&pool).await;

    // Three clients that were online at different times. Each holds an
    // ancestor-closed prefix — a client cannot verify a node whose parent it
    // never received (RFC 001 §2.5 rule 3) — and the prefixes overlap, which is
    // what makes the union the whole history. The middle one lost one node's
    // body (a header-only copy, what a delta stream sends for a purged payload)
    // and the first one still holds it.
    let mut caches: Vec<Client> = vec![
        online(&written[..25]),
        online(&written[..45]),
        online(&written),
    ];
    let header_only: NodeId = caches[1].nodes.keys().next().copied().expect("non-empty");
    let mut wire = passband_proto::decode_wire_node(&caches[1].nodes[&header_only]).unwrap();
    assert!(wire.payload.is_some(), "the fixture copy has a body first");
    wire.payload = None;
    caches[1].nodes.insert(header_only, canonical_cbor(&wire));

    // The newest cache is also incomplete: it lost three bodies. No single cache
    // can therefore rebuild the Hub on its own — the union is what recovers the
    // history *including its payloads*, which is the acceptance criterion.
    let stream_nodes: Vec<NodeId> = written
        .iter()
        .filter_map(|frame| match frame {
            Frame::Node(wire) => Some(node_id(&wire.envelope)),
            Frame::NamingOp(_) => None,
            other => unreachable!("unexpected frame {other:?}"),
        })
        .collect();
    let mut stripped: Vec<NodeId> = Vec::new();
    for index in [3usize, 17, 31] {
        let id = stream_nodes[index];
        let mut wire = passband_proto::decode_wire_node(&caches[2].nodes[&id]).unwrap();
        assert!(wire.payload.is_some());
        wire.payload = None;
        caches[2].nodes.insert(id, canonical_cbor(&wire));
        stripped.push(id);
    }
    for id in &stripped {
        let older = [&caches[0], &caches[1]].iter().any(|cache| {
            cache
                .nodes
                .get(id)
                .and_then(|bytes| passband_proto::decode_wire_node(bytes).ok())
                .is_some_and(|wire| wire.payload.is_some())
        });
        assert!(older, "an older cache still holds the body of {id}");
    }

    // Total wipeout, then a fresh Hub.
    wipe_space(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 2)
        .await
        .unwrap();

    let book = author_book();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);
    // Upload the caches with the tail first, so it arrives before its ancestors.
    let mut stored_ops: Vec<VerifiedNamingOp> = Vec::new();
    for (position, index) in [2usize, 0, 1].into_iter().enumerate() {
        let client = &caches[index];
        let ack = accept_heal_push(
            &store,
            SPACE,
            &FixtureVerifier,
            &admission,
            &HealPush {
                nodes: client.wire_nodes(),
                naming_ops: client.naming_ops(),
            },
        )
        .await
        .unwrap();
        assert!(
            ack.rejected.is_empty() && ack.rejected_naming_ops.is_empty(),
            "clean caches merge cleanly: {:?} {:?}",
            ack.rejected,
            ack.rejected_naming_ops
        );
        stored_ops.extend(ack.naming_ops);
        if position == 0 {
            // The first cache alone leaves the DAG without those bodies: the
            // resurrection is not one client's copy, it is the union.
            for id in &stripped {
                let payload: Option<Vec<u8>> =
                    sqlx::query_scalar("SELECT payload_cbor FROM dag_nodes WHERE node_id = $1")
                        .bind(id.0.as_slice())
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                assert!(payload.is_none(), "cache 2 alone cannot supply every body");
            }
        }
    }
    let seeded = store.seed_naming(SPACE, &stored_ops).await.unwrap();
    assert!(seeded.refs_written);

    assert_eq!(
        dag_snapshot(&pool).await,
        original_dag,
        "the DAG is identical to the pre-wipeout Hub"
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        original_partition,
        "the single-home partition is identical"
    );

    // And the client-facing view agrees: a healing client is offered the whole
    // recovered history, and replaying it lands on the same partition.
    let reply = frontier_diff(&store, SPACE, &FrontierExchange::default())
        .await
        .unwrap();
    assert_eq!(reply.current.epoch, 2, "the replacement Hub's own epoch");
    assert_eq!(reply.naming_ops.len(), 1, "one CreateTopic recovered");
    assert_eq!(
        reply.missing_from_client.len(),
        written.len() - 1,
        "every node the Hub holds is offered; only the naming event is not a node"
    );
    let mut healed = Client::default();
    for id in reply.missing_from_client {
        let (_, wire) = store.wire_node(id).await.unwrap().unwrap();
        healed.apply(&Frame::Node(wire));
    }
    for op in reply.naming_ops {
        healed.apply(&Frame::NamingOp(op));
    }
    let mut healed_state = passband_dag::SpaceState::new();
    for wire in healed.wire_nodes() {
        healed_state.nodes.insert(
            node_id(&wire.envelope),
            passband_dag::NodeHeader::topology(
                node_id(&wire.envelope),
                wire.envelope.parents.clone(),
                wire.envelope.kind,
                wire.envelope.authored_at_ms,
            ),
        );
    }
    let ops = healed.naming_ops();
    passband_dag::replay(&mut healed_state, &ops).unwrap();
    assert_eq!(
        healed_state.to_layer2(),
        replayed(&pool, SPACE).await.to_layer2(),
        "a client healing from the resurrection lands on the same partition"
    );
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn import_seed_resurrects_a_wiped_hub_with_its_key_logs_and_governance(pool: PgPool) {
    let store = store(&pool).await;

    // The seed a surviving client holds: its identity chain with a governance
    // chain, and the nodes it authored. The Space identity is derived from the
    // genesis governance node (RFC 002 §4), so it is built before the Space.
    let identity = common::seed::Identity::new(1);
    let verifier = common::seed::LogVerifier::new(vec![identity.state.clone()]);
    let governance = common::seed::governance_seed(&identity);
    let space = governance.space;
    store
        .create_space(space, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let root = identity.message(space, 0, vec![], "root");
    let create = identity.naming(
        space,
        NamingOpKind::CreateTopic {
            topic_id: topic(1),
            root: node_id(&root.envelope),
            slug: "general".into(),
            default_lens: passband_proto::LensKind::Stream,
        },
    );
    let reply = identity.message(space, 1, vec![node_id(&root.envelope)], "reply");

    wipe_space(&pool).await;
    store
        .create_space(space, SpaceVisibility::PublicSigned, 2)
        .await
        .unwrap();

    let mut book = GrantBook::new(space, [identity.id()]);
    book.admit(
        capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            space,
            &[
                Capability::Post,
                Capability::NameTopic,
                Capability::ManageCapabilities,
            ],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .unwrap();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);

    let seed = ImportSeed {
        nodes: vec![root, reply],
        naming_ops: vec![create],
        key_logs: vec![identity.log().clone()],
        records: governance.approvals.clone(),
        governance_nodes: governance.nodes.clone(),
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert!(
        outcome.history.rejected.is_empty() && outcome.history.rejected_naming_ops.is_empty(),
        "{:?} {:?}",
        outcome.history.rejected,
        outcome.history.rejected_naming_ops
    );
    assert!(
        outcome.rejected_key_logs.is_empty(),
        "{:?}",
        outcome.rejected_key_logs
    );
    assert!(
        outcome.rejected_governance.is_empty(),
        "{:?}",
        outcome.rejected_governance
    );
    assert_eq!(
        outcome.governance_head, governance.head,
        "the genesis is the anchor; no in-space governance node was seeded"
    );
    assert_eq!(outcome.governance_chain, vec![governance.genesis]);
    assert_eq!(outcome.key_logs.get(&identity.id()), Some(&2));

    // Layer 2 is applied by the seeder, not by the import.
    let seeded = store
        .seed_naming(space, &outcome.history.naming_ops)
        .await
        .unwrap();
    assert!(seeded.refs_written);
    let state = replayed(&pool, space).await;
    assert_eq!(
        state.topics.get(&topic(1)).map(|t| t.slug.as_str()),
        Some("general")
    );

    // The key log really is usable: the recovered Hub resolves the author's
    // certified device, which is what makes the recovered nodes verifiable.
    let devices = store.device_table().await.unwrap();
    assert!(!devices.is_empty());
    assert!(
        passband_crypto::DeviceResolver::device(&devices, &identity.id(), DEVICE_SEQ).is_some()
    );
    assert_eq!(
        store
            .governance_head(space)
            .await
            .unwrap()
            .map(|h| h.node_id),
        governance.head
    );

    // Uploading the same seed again changes nothing.
    let before = counts(&pool).await;
    let again = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert!(again.history.rejected.is_empty() && again.history.rejected_naming_ops.is_empty());
    assert_eq!(again.key_logs.get(&identity.id()), Some(&0));
    assert_eq!(counts(&pool).await, before);
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn import_seed_refuses_a_forged_key_log_whole(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let identity = common::seed::Identity::new(2);
    let verifier = common::seed::LogVerifier::new(vec![identity.state.clone()]);
    let mut book = GrantBook::new(SPACE, [identity.id()]);
    book.admit(
        capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            SPACE,
            &[Capability::Post],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .unwrap();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);

    // A log whose second entry was re-signed by the wrong key: the genesis entry
    // is genuine, which is exactly the "trust the prefix" attack.
    let mut log = identity.log().clone();
    common::seed::forge_second_entry(&mut log, &SigningKey::from([0x5e; 32]));

    let seed = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![log],
        records: vec![],
        governance_nodes: vec![],
        blobs: vec![],
    };
    let outcome = accept_import(&store, SPACE, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(outcome.rejected_key_logs.len(), 1);
    assert!(
        outcome.key_logs.is_empty(),
        "a log refused whole stores nothing"
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM principal_key_log")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn import_seed_refuses_tampered_payloads_forged_ops_and_bad_blobs_per_object(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let written = write_history(&store, 6).await;
    let client = online(&written);

    // Two clean nodes are damaged and one naming op is re-signed by a
    // non-member; everything else must still merge.
    let mut nodes = client.wire_nodes();
    let tampered_id = node_id(&nodes[2].envelope);
    nodes[2].payload.as_mut().unwrap()[3] ^= 1;
    let forged_node = message_with(
        SPACE,
        500,
        vec![node_id(&nodes[0].envelope)],
        "forged",
        &SigningKey::from([0x77; 32]),
    );
    let forged_id = node_id(&forged_node.envelope);
    nodes.push(forged_node);
    let mut ops = client.naming_ops();
    let forged_op = sign_op_as(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "stolen".into(),
        },
        STRANGER,
        &stranger_key(),
    );
    ops.push(forged_op.clone());

    let book = author_book();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);

    // A blob whose bytes do not hash to its address, and a good one no sink will
    // keep.
    let good = vec![1u8, 2, 3];
    let good_hash: [u8; 32] = blake3::hash(&good).into();
    let bad_hash = [0xAB; 32];
    let seed = ImportSeed {
        nodes,
        naming_ops: ops,
        key_logs: vec![],
        records: vec![],
        governance_nodes: vec![],
        blobs: vec![
            (minicbor::bytes::ByteArray::from(bad_hash), vec![9u8; 4]),
            (minicbor::bytes::ByteArray::from(good_hash), good),
        ],
    };
    let outcome = accept_import(&store, SPACE, &FixtureVerifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();

    assert!(
        outcome
            .history
            .rejected
            .contains(&(tampered_id, HealRejection::Tampered)),
        "{:?}",
        outcome.history.rejected
    );
    assert!(
        outcome
            .history
            .rejected
            .contains(&(forged_id, HealRejection::Forged)),
        "{:?}",
        outcome.history.rejected
    );
    // A genuine `STRANGER` signature verifies, so the verdict is the capability
    // it lacks rather than `Forged`: the two checks are separate on purpose.
    assert_eq!(
        outcome.history.rejected_naming_ops,
        vec![(
            *forged_op.op_id,
            HealRejection::Refused(RefusalCode::PermissionDenied {
                capability: Capability::RenameTopic
            })
        )]
    );
    assert!(
        outcome.history.accepted.len() >= 5,
        "the rest of the seed merges: {:?}",
        outcome.history.accepted
    );
    assert_eq!(outcome.rejected_blobs.len(), 2);
    assert!(
        outcome.rejected_blobs.iter().any(
            |(hash, reason)| *hash == bad_hash && matches!(reason, ImportRejection::BlobDigest)
        )
    );
    assert!(
        outcome
            .rejected_blobs
            .iter()
            .any(|(hash, reason)| *hash == good_hash
                && matches!(reason, ImportRejection::NoBlobStore(_)))
    );
    assert!(outcome.blobs_stored.is_empty());
}

#[sqlx::test(migrations = false)]
async fn import_seed_is_refused_for_an_e2ee_space(pool: PgPool) {
    let store = store(&pool).await;
    let e2ee = SpaceId([0x52; 32]);
    store
        .create_space(e2ee, SpaceVisibility::E2eePrivate, 1)
        .await
        .unwrap();

    assert!(!HubMode::Live.accepts_import());
    assert!(HubMode::ImportSeed.accepts_import());
    assert!(HubMode::Live.accepts_writes());
    assert!(!HubMode::ImportSeed.accepts_writes());

    let book = GrantBook::new(SPACE, [AUTHOR]);
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0);
    let empty = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![],
        records: vec![],
        governance_nodes: vec![],
        blobs: vec![],
    };
    // An E2EE Space has no Hub-visible signed DAG, so seeding one is a category
    // error, not an empty import.
    assert!(matches!(
        accept_import(&store, e2ee, &FixtureVerifier, &admission, &empty, &NoBlobs).await,
        Err(passband_hub::store::StoreError::WrongVisibility)
    ));
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_header_only_copy_is_backfilled_by_a_later_full_copy(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let wire = message(SPACE, 1, vec![], "the body everyone needs");
    let id = node_id(&wire.envelope);

    // Header first: the envelope only, as a delta stream sends a purged payload.
    let mut header_only = wire.clone();
    header_only.payload = None;
    submit(&store, SPACE, &header_only).await.unwrap();
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT payload_cbor FROM dag_nodes WHERE node_id = $1")
            .bind(id.0.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(stored.is_none(), "the header-only copy landed first");

    // Then the real copy, in a later push.
    let ack = submit(&store, SPACE, &wire).await.unwrap();
    assert!(ack.deduplicated, "same node, so it is the same row");
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT payload_cbor FROM dag_nodes WHERE node_id = $1")
            .bind(id.0.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, wire.payload, "the body was backfilled");
    assert_eq!(counts(&pool).await, (1, 1), "one node, one event");

    // An explicitly purged row stays purged (RFC 003 §3.1, REQ-DAG-12).
    store
        .purge_payload(id, passband_hub::store::PurgeReason::Redaction)
        .await
        .unwrap();
    submit(&store, SPACE, &wire).await.unwrap();
    let (payload, purged): (Option<Vec<u8>>, bool) =
        sqlx::query_as("SELECT payload_cbor, payload_purged FROM dag_nodes WHERE node_id = $1")
            .bind(id.0.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        payload.is_none() && purged,
        "a purge is a decision, not a gap to fill"
    );
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn edit_and_redact_follow_the_authorship_rule(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let root = message(SPACE, 0, vec![], "root");
    submit(&store, SPACE, &root).await.unwrap();
    let root_id = node_id(&root.envelope);
    drop(store);
    let authors = Authors::default().with(&root);

    let mut book = GrantBook::new(SPACE, [AUTHOR]);
    // The author: `Post` only.
    book.admit(
        capability_grant(AUTHOR, &key(), AUTHOR, SPACE, &[Capability::Post]),
        &FixtureDevices,
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .unwrap();
    // The stranger: `Post` + `Moderate`.
    book.admit(
        capability_grant(
            AUTHOR,
            &key(),
            STRANGER,
            SPACE,
            &[Capability::Post, Capability::Moderate],
        ),
        &FixtureDevices,
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .unwrap();
    let admission = GrantAdmission::new(&book, &authors, T0 + 1_000);

    // The target's author may Edit it.
    let edit = edit_of(SPACE, root_id, "edited", AUTHOR);
    assert_eq!(NodeAdmission::admit(&admission, SPACE, &edit, None), Ok(()));

    // A non-author with `Moderate` may Redact, but may not Edit: the rule names
    // the target's author, so `Moderate` is not a substitute.
    let redact = redact_of(SPACE, root_id, STRANGER);
    assert_eq!(
        NodeAdmission::admit(&admission, SPACE, &redact, None),
        Ok(())
    );
    let stranger_edit = edit_of(SPACE, root_id, "hijacked", STRANGER);
    assert_eq!(
        NodeAdmission::admit(&admission, SPACE, &stranger_edit, None),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        })
    );
    // The push itself is authorship evidence. An index that does not hold the
    // target must not let a non-author edit it: the merge hands the verified
    // target's author in, and the rule bites on that instead.
    let empty = Authors::default();
    let without_index = GrantAdmission::new(&book, &empty, T0 + 1_000);
    assert_eq!(
        NodeAdmission::admit(&without_index, SPACE, &stranger_edit, Some(AUTHOR)),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "an author carried by the same push is enough to refuse a non-author Edit"
    );
    // A target nobody knows is the merge's `MissingParent`, not this rule's
    // refusal — refusing here would make the verdict depend on cache shape.
    assert_eq!(
        NodeAdmission::admit(&without_index, SPACE, &stranger_edit, None),
        Ok(())
    );

    // Without `Moderate`, even `Redact` is refused.
    let mut narrow = GrantBook::new(SPACE, [AUTHOR]);
    for (subject, caps) in [
        (AUTHOR, vec![Capability::Post]),
        (STRANGER, vec![Capability::Post]),
    ] {
        narrow
            .admit(
                capability_grant(AUTHOR, &key(), subject, SPACE, &caps),
                &FixtureDevices,
                &passband_crypto::NoAdmissionEvidence,
                T0 + 10,
            )
            .unwrap();
    }
    let admission = GrantAdmission::new(&narrow, &authors, T0 + 1_000);
    assert_eq!(
        NodeAdmission::admit(&admission, SPACE, &redact, None),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        })
    );
}

/// A Hub rebuilt from client copies takes back a topic opened with `Post` alone
/// (RFC 001 §2.4), and no other `CreateTopic` from the same author.
// r[verify req-syn-10]
// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_heal_push_opens_a_topic_for_the_authors_own_new_root_only(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let mut book = GrantBook::new(SPACE, [AUTHOR]);
    for subject in [AUTHOR, STRANGER] {
        book.admit(
            capability_grant(AUTHOR, &key(), subject, SPACE, &[Capability::Post]),
            &FixtureDevices,
            &passband_crypto::NoAdmissionEvidence,
            T0 + 10,
        )
        .unwrap();
    }
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);
    let mine = message(SPACE, 0, vec![], "mine");
    let theirs = message_as(SPACE, 1, vec![], "theirs", STRANGER);
    let (mine_id, theirs_id) = (node_id(&mine.envelope), node_id(&theirs.envelope));
    let reply = message(SPACE, 2, vec![theirs_id], "a reply with no topic yet");
    let reply_id = node_id(&reply.envelope);
    let create = |n, root| {
        let op = NamingOpKind::CreateTopic {
            topic_id: topic(n),
            root,
            slug: format!("topic-{n}"),
            default_lens: passband_proto::LensKind::Stream,
        };
        sign_op(SPACE, op, &key())
    };
    let push = async |nodes: Vec<WireNode>, naming_ops: Vec<SignedNamingOp>| {
        let push = HealPush { nodes, naming_ops };
        let ack = accept_heal_push(&store, SPACE, &FixtureVerifier, &admission, &push)
            .await
            .unwrap();
        assert!(ack.rejected.is_empty(), "{:?}", ack.rejected);
        store.seed_naming(SPACE, &ack.naming_ops).await.unwrap();
        ack
    };
    let refused = |op: &SignedNamingOp| {
        let code = RefusalCode::PermissionDenied {
            capability: Capability::NameTopic,
        };
        (*op.op_id, HealRejection::Refused(code))
    };

    let (first, second) = (create(1, mine_id), create(2, mine_id));
    let (foreign, on_reply) = (create(3, theirs_id), create(4, reply_id));
    let ops = [&first, &second, &foreign, &on_reply].map(Clone::clone);
    let ack = push(vec![mine.clone(), theirs, reply], ops.to_vec()).await;
    assert_eq!(
        ack.rejected_naming_ops,
        [refused(&second), refused(&foreign), refused(&on_reply)]
    );
    let state = store.space_state(SPACE).await.unwrap();
    assert_eq!(state.topics.keys().collect::<Vec<_>>(), [&topic(1)]);
    assert!(state.topics[&topic(1)].origins.contains(&mine_id));

    // The Hub holds the root by now, so the same answers come from the store.
    let ack = push(vec![], vec![second.clone(), first]).await;
    assert_eq!(ack.rejected_naming_ops, [refused(&second)]);
    assert_eq!(store.space_state(SPACE).await.unwrap(), state);

    let later = message(SPACE, 3, vec![], "posted before its topic was healed");
    let later_id = node_id(&later.envelope);
    push(vec![later], vec![]).await;
    let healed = HealPush {
        nodes: vec![],
        naming_ops: vec![create(5, later_id)],
    };
    let no_grants = GrantBook::new(SPACE, [AUTHOR]);
    let nobody = GrantAdmission::new(&no_grants, EMPTY_AUTHORS, T0 + 1_000);
    let ack = accept_heal_push(&store, SPACE, &FixtureVerifier, &nobody, &healed)
        .await
        .unwrap();
    assert_eq!(
        ack.rejected_naming_ops,
        [(
            *healed.naming_ops[0].op_id,
            HealRejection::Refused(RefusalCode::PermissionDenied {
                capability: Capability::Post
            })
        )],
        "the author's grant is gone"
    );
    let ack = push(vec![], healed.naming_ops).await;
    assert!(ack.rejected_naming_ops.is_empty());
    let state = store.space_state(SPACE).await.unwrap();
    assert!(state.topics[&topic(5)].origins.contains(&later_id));
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_hub_with_no_grants_fails_closed_on_a_heal_push(pool: PgPool) {
    use passband_hub::seed::RefuseAll;

    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let wire = message(SPACE, 1, vec![], "root");
    let ack = accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &RefuseAll,
        &HealPush {
            nodes: vec![wire.clone()],
            naming_ops: vec![],
        },
    )
    .await
    .unwrap();
    assert!(ack.accepted.is_empty());
    assert_eq!(
        ack.rejected,
        vec![(
            node_id(&wire.envelope),
            HealRejection::Refused(RefusalCode::PermissionDenied {
                capability: Capability::Post
            })
        )]
    );

    // And the naming half fails closed too: a default `NodeAdmission` that only
    // knows about nodes does not silently authorize naming.
    let op = sign_op(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "x".into(),
        },
        &key(),
    );
    let ack = accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &RefuseAll,
        &HealPush {
            nodes: vec![],
            naming_ops: vec![op.clone()],
        },
    )
    .await
    .unwrap();
    assert!(ack.naming_ops.is_empty());
    assert_eq!(
        ack.rejected_naming_ops,
        vec![(
            *op.op_id,
            HealRejection::Refused(RefusalCode::PermissionDenied {
                // The op's own capability, so the refusal names what a would-be
                // renamer was missing rather than a generic naming right.
                capability: Capability::RenameTopic
            })
        )]
    );
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_lapsed_grant_cannot_be_revived_by_a_backdated_push(pool: PgPool) {
    // Authority is judged at the Hub's admission clock, never at the object's own
    // timestamp: the signer picks its timestamps, so a grant that lapsed before
    // the Hub admitted the push must refuse it even though the node claims to have
    // been authored inside the window.
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let mut book = GrantBook::new(SPACE, [AUTHOR]);
    let mut grant = capability_grant(AUTHOR, &key(), AUTHOR, SPACE, &[Capability::Post]);
    grant.expires_at_ms = Some(T0 + 500);
    grant.grant_id = passband_proto::GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = common::sign(&key(), &grant);
    book.admit(
        grant,
        &FixtureDevices,
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .unwrap();
    // The node claims T0 + 1, inside the grant's window.
    let wire = message(SPACE, 1, vec![], "backdated");

    let late = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 10_000);
    let ack = accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &late,
        &HealPush {
            nodes: vec![wire.clone()],
            naming_ops: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ack.rejected,
        vec![(
            node_id(&wire.envelope),
            HealRejection::Refused(RefusalCode::PermissionDenied {
                capability: Capability::Post
            })
        )],
        "the lapsed grant does not authorize a push admitted after it expired"
    );

    // The same push inside the window is admitted, so the refusal above is the
    // clock and not something else.
    let timely = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 100);
    let ack = accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &timely,
        &HealPush {
            nodes: vec![wire.clone()],
            naming_ops: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(ack.accepted, vec![node_id(&wire.envelope)]);
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn import_seed_refuses_a_governance_node_without_its_quorum(pool: PgPool) {
    // A seeded governance node is only as good as its approvals. Without them the
    // chain never reaches its threshold, and a Hub that recorded the head anyway
    // would adopt a keyset no steward agreed to — the fail-open version of this
    // check. The node must also stay out of the DAG: publishing it would offer
    // readers a keyset nobody ratified.
    let store = store(&pool).await;
    let identity = common::seed::Identity::new(3);
    let verifier = common::seed::LogVerifier::new(vec![identity.state.clone()]);
    let mut governance = common::seed::governance_seed(&identity);
    let space = governance.space;
    store
        .create_space(space, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    governance.approvals.clear();

    let mut book = GrantBook::new(space, [identity.id()]);
    book.admit(
        capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            space,
            &[Capability::Post, Capability::ManageCapabilities],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .unwrap();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);

    let seed = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![identity.log().clone()],
        records: vec![],
        governance_nodes: governance.nodes.clone(),
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert!(!outcome.rejected_governance.is_empty(), "{outcome:?}");
    assert_eq!(outcome.governance_chain.len(), 0);
    assert!(outcome.governance_head.is_none());
    assert_eq!(
        store.governance_head(space).await.unwrap(),
        None,
        "no head is recorded for a chain that never reached its threshold"
    );
    assert_eq!(
        counts(&pool).await,
        (0, 0),
        "an unquorate governance node is neither stored nor streamed"
    );

    // With its approval, the same node is accepted, so the refusal above is the
    // quorum and not something else about the seed.
    let approved = common::seed::governance_seed(&identity);
    assert_eq!(
        approved.space, space,
        "same genesis, so same Space identity"
    );
    let seed = ImportSeed {
        records: approved.approvals,
        ..seed
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert!(outcome.rejected_governance.is_empty(), "{outcome:?}");
    assert_eq!(
        outcome.governance_head, approved.head,
        "the genesis anchor is stored, and no in-space head exists yet"
    );
    let stored = store.governance_chain(space).await.unwrap();
    assert_eq!(
        stored.len(),
        1,
        "the quorate genesis anchor is stored for readers"
    );
    assert_eq!(node_id(&stored[0].wire.envelope), approved.genesis);
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn import_seed_bootstraps_the_device_table_from_its_own_key_logs(pool: PgPool) {
    // A replacement Hub was wiped: it holds no device table at all. The seed's key
    // logs are the only thing that can authenticate the history it carries, so they
    // have to be verified and stored *before* the nodes are checked against them.
    // Passing an empty resolver is what makes this test about the ordering.
    let store = store(&pool).await;
    let space = SpaceId([0x52; 32]);
    store
        .create_space(space, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let identity = common::seed::Identity::new(5);
    let root = identity.message(space, 0, vec![], "root");
    let create = identity.naming(
        space,
        NamingOpKind::CreateTopic {
            topic_id: topic(1),
            root: node_id(&root.envelope),
            slug: "general".into(),
            default_lens: passband_proto::LensKind::Stream,
        },
    );
    // Nothing is known yet — this is the empty Hub.
    let unknown = common::seed::LogVerifier::new(Vec::new());

    let mut book = GrantBook::new(space, [identity.id()]);
    book.admit(
        capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            space,
            &[Capability::Post, Capability::NameTopic],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .unwrap();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);

    let seed = ImportSeed {
        nodes: vec![root],
        naming_ops: vec![create],
        key_logs: vec![identity.log().clone()],
        records: vec![],
        governance_nodes: vec![],
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &unknown, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert!(
        outcome.history.rejected.is_empty() && outcome.history.rejected_naming_ops.is_empty(),
        "{:?} {:?}",
        outcome.history.rejected,
        outcome.history.rejected_naming_ops
    );
    assert_eq!(outcome.key_logs.get(&identity.id()), Some(&2));
    // And the bootstrapped table is what a later live write resolves against.
    let devices = store.device_table().await.unwrap();
    assert!(
        passband_crypto::DeviceResolver::device(&devices, &identity.id(), DEVICE_SEQ).is_some()
    );
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn governance_chain_is_anchored_and_the_head_only_advances(pool: PgPool) {
    let store = store(&pool).await;
    let identity = common::seed::Identity::new(7);
    let genesis = common::seed::governance_seed(&identity);
    let space = genesis.space;
    store
        .create_space(space, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let (successor, approval) = common::seed::governance_successor(&identity, &genesis);
    let successor_id = node_id(&successor.envelope);
    // A tampered copy of the same node: same `NodeId` (the id covers the payload
    // digest, not the payload bytes) and a payload that still decodes, so the only
    // thing that can reject it is the commitment check. It claims a different
    // Active Hub, which is exactly the kind of edit a payload-only check would let
    // through.
    let mut tampered = successor.clone();
    let payload = tampered.payload.as_mut().expect("has a payload");
    let at = payload
        .windows(b"hub2.example".len())
        .position(|window| window == b"hub2.example")
        .expect("fixture names hub2.example");
    // A same-length edit keeps the CBOR well-formed.
    payload[at] = b'X';
    assert_ne!(tampered.payload, successor.payload);
    assert_eq!(node_id(&tampered.envelope), successor_id);

    let verifier = common::seed::LogVerifier::new(vec![identity.state.clone()]);
    let mut book = GrantBook::new(space, [identity.id()]);
    book.admit(
        capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            space,
            &[Capability::Post, Capability::ManageCapabilities],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .unwrap();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);

    let seed = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![identity.log().clone()],
        records: vec![genesis.approvals[0].clone(), approval],
        // The tampered copy comes first: it must not shadow the genuine one.
        governance_nodes: vec![
            genesis.nodes[0].clone(),
            tampered.clone(),
            successor.clone(),
        ],
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(
        outcome.governance_chain,
        vec![genesis.genesis, successor_id],
        "the chain is anchored on the genesis and walks to its successor: {outcome:?}"
    );
    assert!(
        outcome
            .rejected_governance
            .iter()
            .any(|(id, reason)| *id == successor_id && *reason == ImportRejection::Tampered),
        "the tampered copy is named, not silently ignored: {outcome:?}"
    );
    // The chain verifies from its genesis anchor and is stored in
    // `governance_nodes` (migration 0009): genesis first, then the in-Space
    // successor that reached quorum. The successor becomes the installed head.
    assert_eq!(
        outcome.governance_head,
        Some(successor_id),
        "the verified in-space successor is installed as head: {outcome:?}"
    );
    assert_eq!(
        store
            .governance_head(space)
            .await
            .unwrap()
            .map(|h| h.node_id),
        Some(successor_id),
        "the head row names the successor"
    );
    let stored = store.governance_chain(space).await.unwrap();
    let stored_ids: Vec<_> = stored
        .iter()
        .map(|node| node_id(&node.wire.envelope))
        .collect();
    assert_eq!(
        stored_ids,
        vec![genesis.genesis, successor_id],
        "the stored chain is genesis first, then the accepted successor"
    );
    assert_eq!(
        node_id(&stored[1].wire.envelope),
        successor_id,
        "the stored successor is the genuine copy, not the tampered one"
    );
    assert_eq!(
        counts(&pool).await,
        (0, 0),
        "governance nodes stay out of dag_nodes and the Space stream"
    );

    // Replaying an older prefix is a no-op, never a rollback (REQ-SYN-09).
    let stale = ImportSeed {
        governance_nodes: vec![genesis.nodes[0].clone()],
        records: genesis.approvals.clone(),
        ..seed.clone()
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &stale, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(
        outcome.governance_head,
        Some(successor_id),
        "a stale seed does not roll the head back"
    );
    assert_eq!(
        store
            .governance_head(space)
            .await
            .unwrap()
            .map(|h| h.node_id),
        Some(successor_id)
    );
    assert_eq!(
        store.governance_chain(space).await.unwrap().len(),
        2,
        "a stale prefix does not truncate the stored chain"
    );
    assert_eq!(counts(&pool).await, (0, 0));
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_heal_push_cannot_merge_a_governance_node_on_its_own(pool: PgPool) {
    // Governance is authorized by detached steward approvals counted against the
    // prior keyset (RFC 002 §4). A per-node merge cannot decide that, so a pushed
    // governance node is refused rather than stored on its author's capability
    // alone — the fail-open version of this check would let one `Modify` holder
    // install a keyset nobody ratified.
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let book = author_book();
    let admission = GrantAdmission::new(&book, EMPTY_AUTHORS, T0 + 1_000);

    let payload = passband_proto::NodePayload::Governance(passband_proto::GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: 1,
        stewards: vec![AUTHOR],
        active_hubs: vec!["https://rogue.example".to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    });
    let mut wire = passband_proto::wire_node(
        passband_proto::Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: SPACE,
            parents: vec![],
            author: AUTHOR,
            device_seq: DEVICE_SEQ,
            authored_at_ms: T0 + 5,
            kind: passband_proto::NodeKind::Governance,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [9; 16],
            signature: passband_proto::Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid governance node");
    wire.envelope.signature = common::sign(&key(), &wire.envelope);

    let id = node_id(&wire.envelope);
    let ack = accept_heal_push(
        &store,
        SPACE,
        &FixtureVerifier,
        &admission,
        &HealPush {
            nodes: vec![wire],
            naming_ops: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ack.rejected,
        vec![(id, HealRejection::GovernanceNode)],
        "the node is named as a governance node, not stored"
    );
    assert!(ack.accepted.is_empty());
    assert_eq!(counts(&pool).await, (0, 0));
}

/// A `HubTransport` serving the Hub's stored event frames in `seq` order.  The
/// test reads them from the real `HubStore` (delta stream and naming log) and
/// hands them here, so `Core::sync` runs its real delta/frontier code against
/// what the Hub actually sequenced.
struct FramesTransport {
    frames: Vec<(u64, Frame)>,
    epoch: u64,
    current: passband_proto::StreamCursor,
    /// Each principal's key log as the Hub holds it (#191). Verified intake
    /// needs the author's certified device before it will store a frame, so a
    /// cold client asks the transport for the log of any author it has not
    /// certified yet.
    key_logs: BTreeMap<passband_proto::PrincipalId, passband_proto::PrincipalKeyLog>,
    /// The Space's verified governance chain, genesis first (RFC 002 §4), so a
    /// cold client can certify the stewards who root its grant book (#191).
    governance: Vec<passband_core::GovernanceChainEntry>,
}

impl passband_core::HubTransport for FramesTransport {
    fn origin(&self) -> Option<String> {
        None
    }

    fn author_key_log(
        &self,
        principal: passband_proto::PrincipalId,
    ) -> Result<Option<passband_proto::PrincipalKeyLog>, passband_core::transport::TransportError>
    {
        Ok(self.key_logs.get(&principal).cloned())
    }

    fn plan_sync(
        &self,
        _space: SpaceId,
        cursor: Option<passband_proto::StreamCursor>,
    ) -> Result<passband_core::transport::SyncReply, passband_core::transport::TransportError> {
        use passband_core::transport::SyncReply;
        let Some(cursor) = cursor else {
            return Ok(SyncReply::FrontierDiff {
                current: self.current.clone(),
            });
        };
        if cursor.epoch != self.epoch || cursor.seq > self.current.seq {
            return Ok(SyncReply::FrontierDiff {
                current: self.current.clone(),
            });
        }
        if cursor.seq == self.current.seq {
            return Ok(SyncReply::UpToDate);
        }
        let frames = self
            .frames
            .iter()
            .filter(|(seq, _)| *seq > cursor.seq)
            .map(|(_, frame)| frame.clone())
            .collect();
        Ok(SyncReply::Deltas {
            frames,
            current: self.current.clone(),
        })
    }

    fn frontier(
        &self,
        _space: SpaceId,
        _request: &passband_core::transport::FrontierRequest,
    ) -> Result<passband_core::transport::FrontierReply, passband_core::transport::TransportError>
    {
        Ok(passband_core::transport::FrontierReply {
            missing_from_client: self
                .frames
                .iter()
                .filter_map(|(_, frame)| match frame {
                    Frame::Node(wire) => Some(wire.clone()),
                    _ => None,
                })
                .collect(),
            missing_from_hub: Vec::new(),
            naming_ops: self
                .frames
                .iter()
                .filter_map(|(_, frame)| match frame {
                    Frame::NamingOp(op) => Some(op.clone()),
                    _ => None,
                })
                .collect(),
            stream: self
                .frames
                .iter()
                .filter_map(|(seq, frame)| match frame {
                    Frame::Node(wire) => Some(passband_core::transport::FrontierFrame {
                        seq: *seq,
                        frame: Frame::Node(wire.clone()),
                    }),
                    Frame::NamingOp(op) => Some(passband_core::transport::FrontierFrame {
                        seq: *seq,
                        frame: Frame::NamingOp(op.clone()),
                    }),
                    Frame::Record(record) => Some(passband_core::transport::FrontierFrame {
                        seq: *seq,
                        frame: Frame::Record(record.clone()),
                    }),
                    _ => None,
                })
                .collect(),
            merge_anchors: Vec::new(),
            records: self
                .frames
                .iter()
                .filter_map(|(_, frame)| match frame {
                    Frame::Record(record) => Some(record.clone()),
                    _ => None,
                })
                .collect(),
            governance: self.governance.clone(),
            current: self.current.clone(),
        })
    }

    fn submit(
        &self,
        _post: &passband_core::transport::SignedPost,
    ) -> Result<passband_core::transport::SubmitOutcome, passband_core::transport::TransportError>
    {
        Err(passband_core::transport::TransportError::Unavailable(
            "test transport never submits".to_owned(),
        ))
    }
}

/// Reads the Space's sequenced frames from the real store as a transport.
async fn frames_transport(store: &HubStore, space: SpaceId) -> FramesTransport {
    let cursor = store.space_cursor(space).await.unwrap();
    let frames = store.frames_between(space, 0, cursor.seq).await.unwrap();
    let key_logs: BTreeMap<passband_proto::PrincipalId, passband_proto::PrincipalKeyLog> =
        store.key_logs().await.unwrap().into_iter().collect();
    let governance: Vec<passband_core::GovernanceChainEntry> = store
        .governance_chain(space)
        .await
        .unwrap()
        .into_iter()
        .map(|node| passband_core::GovernanceChainEntry {
            wire: node.wire,
            approvals: node.approvals,
        })
        .collect();
    FramesTransport {
        frames,
        epoch: cursor.epoch,
        current: passband_proto::StreamCursor {
            epoch: cursor.epoch,
            seq: cursor.seq,
        },
        key_logs,
        governance,
    }
}

/// The fixture steward's governance genesis and its approval: a parentless
/// `Governance` node in the zero sentinel Space whose `NodeId` is [`SPACE`]
/// (`REQ-CRY-12`), signed by [`sync_steward`]'s device (RFC 002 §4).
fn sync_governance_chain() -> Vec<passband_core::GovernanceChainEntry> {
    let steward = sync_steward();
    let payload = passband_proto::NodePayload::Governance(passband_proto::GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: 1,
        stewards: vec![steward.id()],
        active_hubs: vec!["https://hub.example".to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    });
    let bytes = canonical_cbor(&payload);
    let mut node = passband_proto::Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: SpaceId([0; 32]),
        author: steward.id(),
        parents: vec![],
        device_seq: common::DEVICE_SEQ,
        authored_at_ms: common::T0 + 100,
        kind: passband_proto::NodeKind::Governance,
        target: None,
        payload_digest: passband_proto::payload_digest(&bytes),
        payload_len: u32::try_from(bytes.len()).unwrap(),
        client_nonce: [0x60; 16],
        signature: passband_proto::Signature::Ed25519([0; 64]),
    };
    node.signature = common::sign(&steward.device, &node);
    let id = node_id(&node);
    assert_eq!(id.0, SPACE.0, "fixture genesis derives SPACE");
    let wire = passband_proto::wire_node(node, &payload).expect("valid governance node");
    let mut approval = passband_proto::GovernanceApproval {
        governance_node: id,
        steward: steward.id(),
        device_seq: common::DEVICE_SEQ,
        signature: passband_proto::Signature::Ed25519([0; 64]),
    };
    approval.signature = common::sign(&steward.device, &approval);
    vec![passband_core::GovernanceChainEntry {
        wire,
        approvals: vec![approval],
    }]
}

/// Grants every Space-scope capability to `subject` from the fixture steward,
/// and appends the `CapabilityGrant` to the Space stream so a synced client
/// replays it before the ops it authorizes (#191 review round 1).
async fn seed_capability_grant(
    store: &HubStore,
    identity: &common::seed::Identity,
) -> passband_proto::CapabilityGrant {
    use passband_proto::{Capability, CapabilityGrant, CapabilityScope, GrantId};
    let steward = sync_steward();
    let capabilities = [
        Capability::Post,
        Capability::React,
        Capability::NameTopic,
        Capability::MoveRun,
        Capability::RenameTopic,
        Capability::UnnameTopic,
        Capability::Crystallize,
        Capability::ApplyLabel,
        Capability::Moderate,
        Capability::UpdatePrompt,
        Capability::Propose,
        Capability::DecideProposals,
        Capability::Speak,
        Capability::Video,
        Capability::ScreenShare,
        Capability::Invite,
        Capability::ManageCapabilities,
    ];
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject: identity.id(),
        scope: CapabilityScope::Space { id: SPACE },
        capabilities: capabilities.into_iter().collect(),
        issued_by: steward.id(),
        issuer_device_seq: common::DEVICE_SEQ,
        issued_at_ms: 1,
        expires_at_ms: None,
        signature: passband_proto::Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = common::sign(&steward.device, &grant);
    store
        .append_record(
            SPACE,
            &SignedRecord::CapabilityGrant {
                grant: grant.clone(),
            },
        )
        .await
        .unwrap();
    grant
}

/// Posts `root` as a new topic `topic_id` from a certified identity, using the
/// real device verifier for its key log (#191). Returns the CreateTopic op so a
/// test can chain further ops from it.
async fn post_certified_root(
    store: &HubStore,
    space: SpaceId,
    identity: &common::seed::Identity,
    root: &WireNode,
    topic_id: TopicId,
    slug: &str,
) -> SignedNamingOp {
    let verifier = common::seed::LogVerifier::new(vec![identity.state.clone()]);
    let root_bytes = canonical_cbor(root);
    let verified =
        passband_hub::store::VerifiedNode::verify(&root_bytes, &verifier).expect("root verifies");
    let a = verified.node_id();
    let create = identity.naming(
        space,
        NamingOpKind::CreateTopic {
            topic_id,
            root: a,
            slug: slug.into(),
            default_lens: passband_proto::LensKind::Stream,
        },
    );
    let op_bytes = canonical_cbor(&create);
    let signed = VerifiedNamingOp::verify(&op_bytes, &verifier).expect("create verifies");
    let refs = passband_hub::store::RefChanges {
        topics: [(
            topic_id,
            Some(passband_proto::Topic {
                topic_id,
                slug: slug.into(),
                default_lens: passband_proto::LensKind::Stream,
                original_origin: a,
                origins: [a].into(),
                leaves: [a].into(),
            }),
        )]
        .into(),
        ..Default::default()
    };
    let base = store.space_cursor(space).await.unwrap();
    store
        .append_post(
            space,
            &verified,
            passband_hub::store::PostPlan {
                base,
                refs: &refs,
                create_topic: Some(&signed),
            },
        )
        .await
        .unwrap();
    create
}

/// Posts a reply from a certified identity through the live Post path.
async fn submit_certified_post(
    store: &HubStore,
    space: SpaceId,
    identity: &common::seed::Identity,
    wire: &WireNode,
) {
    let verifier = common::seed::LogVerifier::new(vec![identity.state.clone()]);
    let bytes = canonical_cbor(wire);
    let verified =
        passband_hub::store::VerifiedNode::verify(&bytes, &verifier).expect("reply verifies");
    let state = store.space_state(space).await.unwrap();
    let base = store.space_cursor(space).await.unwrap();
    let envelope = &wire.envelope;
    let admission = passband_hub::layer2::admit(
        &state,
        verified.node_id(),
        envelope.parents.clone(),
        envelope.kind,
        envelope.target,
        envelope.authored_at_ms,
    )
    .expect("placement admits");
    store
        .append_post(
            space,
            &verified,
            passband_hub::store::PostPlan {
                base,
                refs: &admission.refs,
                create_topic: None,
            },
        )
        .await
        .unwrap();
}

/// Seeds naming ops signed by a certified identity, verified against its key
/// log.
async fn seed_certified_naming(
    store: &HubStore,
    space: SpaceId,
    identity: &common::seed::Identity,
    ops: &[SignedNamingOp],
) -> passband_hub::store::SeededNaming {
    let verifier = common::seed::LogVerifier::new(vec![identity.state.clone()]);
    let verified: Vec<VerifiedNamingOp> = ops
        .iter()
        .map(|op| VerifiedNamingOp::verify(&canonical_cbor(op), &verifier).expect("op verifies"))
        .collect();
    store.seed_naming(space, &verified).await.unwrap()
}

/// A store whose Space has a certified identity's key log, so a cold
/// `passband_core::Core` client can verify that identity's frames (#191).
async fn store_with_key_log(
    pool: &PgPool,
    space: SpaceId,
    identity: &common::seed::Identity,
) -> HubStore {
    let store = store(pool).await;
    store
        .create_space(space, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    store
        .store_key_log(&identity.state, identity.log())
        .await
        .unwrap();
    // The steward's key log and its verified governance chain (RFC 002 §4), so
    // the cold client's grant book has governors to root in (#191).
    let steward = sync_steward();
    store
        .store_key_log(&steward.state, steward.log())
        .await
        .unwrap();
    let chain: Vec<passband_hub::store::GovernanceChainNode> = sync_governance_chain()
        .into_iter()
        .map(|entry| passband_hub::store::GovernanceChainNode {
            wire: entry.wire,
            approvals: entry.approvals,
        })
        .collect();
    let head = node_id(&chain[0].wire.envelope);
    store
        .commit_governance_chain(space, &chain, Some(head))
        .await
        .unwrap();
    seed_capability_grant(&store, identity).await;
    store
}

struct ClientSigner(passband_proto::PrincipalId);

impl passband_core::NodeSigner for ClientSigner {
    fn author(&self) -> passband_proto::PrincipalId {
        self.0
    }
    fn device_seq(&self) -> u32 {
        1
    }
    fn sign(&self, message: &[u8]) -> Result<passband_proto::Signature, String> {
        let mut sig = [0x42_u8; 64];
        for (slot, byte) in sig.iter_mut().zip(message.iter()) {
            *slot ^= *byte;
        }
        Ok(passband_proto::Signature::Ed25519(sig))
    }
}

struct FixedEnv;

impl passband_core::Environment for FixedEnv {
    fn now_ms(&self) -> i64 {
        1_700_000_100_000
    }
    fn nonce(&self) -> [u8; 16] {
        [0x77; 16]
    }
}

/// #134-5 (review round 9 item 1): the strict seq barrier must not wedge on an
/// op the Hub's recovery replay skipped.  The Hub's recovery replay processes
/// `Unname C`, `Rename C -> c2` (skipped as UnknownTopic), `Rename G -> g2`
/// (applied) and sequences all three.  A real `passband-core` client syncing
/// that stream must reach the Hub's state (G = `g2`) with nothing waiting, so a
/// later local rename is accepted instead of refused `Stale` by the barrier.
#[sqlx::test(migrations = false)]
async fn cold_frontier_carries_stewards_and_grants_before_content(pool: PgPool) {
    use passband_hub::sync::FrontierFrame;
    let member = common::seed::Identity::new(11);
    let store = store_with_key_log(&pool, SPACE, &member).await;
    let root = member.message(SPACE, 0, vec![], "cold root");
    post_certified_root(&store, SPACE, &member, &root, topic(1), "general").await;
    let reply = frontier_diff(
        &store,
        SPACE,
        &FrontierExchange {
            client_leaves: vec![],
        },
    )
    .await
    .unwrap();
    assert_eq!(
        reply.governance,
        store.governance_chain(SPACE).await.unwrap()
    );
    assert!(!reply.governance.is_empty());
    assert!(
        matches!(reply.stream.as_slice(),[FrontierFrame::Record{record,..},FrontierFrame::Node{..},FrontierFrame::Naming{..}] if matches!(record.as_ref(),SignedRecord::CapabilityGrant{grant} if grant.subject==member.id()))
    );
    assert!(
        reply
            .stream
            .windows(2)
            .all(|pair| pair[0].seq() < pair[1].seq())
    );
}

#[sqlx::test(migrations = false)]
async fn a_seeded_skipped_unknown_topic_op_does_not_wedge_a_real_client(pool: PgPool) {
    // Verified intake (#191): the client checks every frame's author device, so
    // the history is authored by a certified identity whose key log the Hub
    // holds and its transport serves.
    let identity = common::seed::Identity::new(11);
    let store = store_with_key_log(&pool, SPACE, &identity).await;

    // Top-level G with one reply, and carved C from that reply.
    let root = identity.message(SPACE, 0, vec![], "g root");
    let create_g = post_certified_root(&store, SPACE, &identity, &root, topic(1), "g").await;
    let g_root = node_id(&root.envelope);
    let r2 = identity.message(SPACE, 1, vec![g_root], "r2");
    submit_certified_post(&store, SPACE, &identity, &r2).await;
    let r2_id = node_id(&r2.envelope);
    let name_c = identity.naming_after(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(2),
            tops: vec![r2_id],
            slug: "c".into(),
            default_lens: passband_proto::LensKind::Stream,
        },
        Some(*create_g.op_id),
    );
    let seeded_setup =
        seed_certified_naming(&store, SPACE, &identity, std::slice::from_ref(&name_c)).await;
    assert_eq!(seeded_setup.appended.len(), 1);

    // A real client syncs the setup (nodes + Create G + Name C) through the
    // frontier path (it has no cursor yet).
    let transport = frames_transport(&store, SPACE).await;
    let mut client = passband_core::Core::open_in_memory(
        std::sync::Arc::new(ClientSigner(AUTHOR)),
        std::sync::Arc::new(FixedEnv),
    )
    .expect("core");
    client
        .register_space(passband_core::SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register");
    let first = client.sync(&transport).expect("setup sync");
    assert!(first.failures.is_empty(), "{:?}", first.failures);
    assert_eq!(
        client
            .cache()
            .layer2(SPACE)
            .unwrap()
            .topics
            .get(&topic(2))
            .map(|t| t.slug.as_str()),
        Some("c"),
        "the carved topic exists before the failover history lands"
    );

    // Failover history: Unname C, then Rename C -> c2 (skipped by recovery
    // replay), then Rename G -> g2 (applied).
    let unname_c = identity.naming_after(
        SPACE,
        NamingOpKind::Unname { topic_id: topic(2) },
        Some(*name_c.op_id),
    );
    let rename_c = identity.naming_after(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(2),
            slug: "c2".into(),
        },
        Some(*unname_c.op_id),
    );
    let rename_g = identity.naming_after(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "g2".into(),
        },
        Some(*rename_c.op_id),
    );
    let seeded_tail =
        seed_certified_naming(&store, SPACE, &identity, &[unname_c, rename_c, rename_g]).await;
    assert_eq!(
        seeded_tail.appended.len(),
        3,
        "the Hub sequences all three ops, including the one replay skipped"
    );
    let hub = store.space_state(SPACE).await.unwrap();
    assert_eq!(
        hub.topics.get(&topic(1)).map(|t| t.slug.as_str()),
        Some("g2")
    );
    assert!(
        !hub.topics.contains_key(&topic(2)),
        "C was dissolved on the Hub"
    );

    // The client syncs the delta; it must reach the Hub's state.
    let transport = frames_transport(&store, SPACE).await;
    let second = client.sync(&transport).expect("tail sync");
    assert!(second.failures.is_empty(), "{:?}", second.failures);
    let client_state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        passband_dag::ownership::resolve(&client_state).home,
        passband_dag::ownership::resolve(&hub).home,
        "the client's partition matches the Hub's after the skipped-op history"
    );
    assert_eq!(
        client_state.topics.get(&topic(1)).map(|t| t.slug.as_str()),
        Some("g2"),
        "the client applied Rename G -> g2 behind the skipped Rename C"
    );
    assert_eq!(
        client.cache().unapplied_op_count(SPACE).expect("count"),
        0,
        "no op stays wedged waiting for a topic that cannot return"
    );

    // A later local naming action must be accepted, not refused `Stale`.
    let applied = client
        .apply_naming_op(
            SPACE,
            NamingOpKind::Rename {
                topic_id: topic(1),
                slug: "g3".into(),
            },
        )
        .expect("a local rename must unblock after the skipped history");
    assert_eq!(applied, Some(topic(1)));
}

/// #134-5 (review round 10): a permanently missing node must not wedge every
/// later Hub-seq op and all local naming actions.  The Hub's recovery replay
/// skips any op whose `root` is not in its DAG (`UnknownNode`) but still
/// sequences it; a client that holds the complete stream up to the Hub's
/// cursor must settle that op rather than hold the strict barrier forever.
/// History: top-level G synced to a real client; failover seeding adds
/// `CreateTopic X` rooted at `r` (a signed node id present nowhere) and
/// `Rename G -> g2`.  The Hub has G=`g2` and no X; the client must reach that
/// state with nothing waiting and accept a later local Rename.
#[sqlx::test(migrations = false)]
async fn a_seeded_skipped_unknown_node_op_does_not_wedge_a_real_client(pool: PgPool) {
    // Verified intake (#191): certified identity and its key log, so the cold
    // client can verify every frame it syncs.
    let identity = common::seed::Identity::new(12);
    let store = store_with_key_log(&pool, SPACE, &identity).await;

    let root = identity.message(SPACE, 0, vec![], "g root");
    let create_g = post_certified_root(&store, SPACE, &identity, &root, topic(1), "g").await;

    // A signed node id that exists in no DAG: take a real node's id and never
    // submit it.
    let phantom = identity.message(SPACE, 99, vec![], "never submitted");
    let phantom_id = node_id(&phantom.envelope);

    let transport = frames_transport(&store, SPACE).await;
    let mut client = passband_core::Core::open_in_memory(
        std::sync::Arc::new(ClientSigner(AUTHOR)),
        std::sync::Arc::new(FixedEnv),
    )
    .expect("core");
    client
        .register_space(passband_core::SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register");
    let first = client.sync(&transport).expect("setup sync");
    assert!(first.failures.is_empty(), "{:?}", first.failures);
    assert_eq!(
        client
            .cache()
            .layer2(SPACE)
            .unwrap()
            .topics
            .get(&topic(1))
            .map(|t| t.slug.as_str()),
        Some("g")
    );

    // Failover history: CreateTopic X rooted at the absent node r, then
    // Rename G -> g2. The Hub's recovery replay skips Create X as UnknownNode
    // and applies Rename G, and sequences both.
    let create_x = identity.naming_after(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id: topic(2),
            root: phantom_id,
            slug: "x".into(),
            default_lens: passband_proto::LensKind::Stream,
        },
        Some(*create_g.op_id),
    );
    let rename_g = identity.naming_after(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "g2".into(),
        },
        Some(*create_x.op_id),
    );
    let seeded = seed_certified_naming(&store, SPACE, &identity, &[create_x, rename_g]).await;
    assert_eq!(
        seeded.appended.len(),
        2,
        "the Hub sequences both ops, including the one replay skipped"
    );
    let hub = store.space_state(SPACE).await.unwrap();
    assert_eq!(
        hub.topics.get(&topic(1)).map(|t| t.slug.as_str()),
        Some("g2"),
        "the Hub applied Rename G behind the skipped Create X"
    );
    assert!(
        !hub.topics.contains_key(&topic(2)),
        "X never existed on the Hub: its root is absent"
    );

    // The client syncs the delta (it has a cursor from the setup sync), which
    // carries the absent node's op and Rename G in seq order.
    let transport = frames_transport(&store, SPACE).await;
    let second = client.sync(&transport).expect("tail sync");
    assert!(second.failures.is_empty(), "{:?}", second.failures);
    let client_state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        client_state.topics.get(&topic(1)).map(|t| t.slug.as_str()),
        Some("g2"),
        "the client applied Rename G -> g2 behind the permanently missing node"
    );
    assert_eq!(
        passband_dag::ownership::resolve(&client_state).home,
        passband_dag::ownership::resolve(&hub).home,
        "the client's partition matches the Hub's after the skipped UnknownNode history"
    );
    assert_eq!(
        client.cache().unapplied_op_count(SPACE).expect("count"),
        0,
        "the unresolvable Create X settles so nothing stays wedged waiting"
    );

    // A later local naming action must be accepted, not refused `Stale`.
    let applied = client
        .apply_naming_op(
            SPACE,
            NamingOpKind::Rename {
                topic_id: topic(1),
                slug: "g3".into(),
            },
        )
        .expect("a local rename must unblock after the skipped history");
    assert_eq!(applied, Some(topic(1)));
}

/// The same permanent-`UnknownNode` history through the cursor-less frontier
/// path: a cold client has no cursor, so sync takes the frontier diff, and the
/// op that names the absent node is applied in the very same batch as the ops
/// behind it. The converged frontier exchange must settle it too.
#[sqlx::test(migrations = false)]
async fn a_frontier_sync_settles_a_skipped_unknown_node_op(pool: PgPool) {
    // Verified intake (#191): certified identity + key log, so a cold client
    // can verify every frame of the frontier exchange.
    let identity = common::seed::Identity::new(13);
    let store = store_with_key_log(&pool, SPACE, &identity).await;

    let root = identity.message(SPACE, 0, vec![], "g root");
    let create_g = post_certified_root(&store, SPACE, &identity, &root, topic(1), "g").await;
    let phantom = identity.message(SPACE, 99, vec![], "never submitted");
    let phantom_id = node_id(&phantom.envelope);
    let create_x = identity.naming_after(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id: topic(2),
            root: phantom_id,
            slug: "x".into(),
            default_lens: passband_proto::LensKind::Stream,
        },
        Some(*create_g.op_id),
    );
    let rename_g = identity.naming_after(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "g2".into(),
        },
        Some(*create_x.op_id),
    );
    seed_certified_naming(&store, SPACE, &identity, &[create_x, rename_g]).await;
    let hub = store.space_state(SPACE).await.unwrap();

    let transport = frames_transport(&store, SPACE).await;
    let mut cold = passband_core::Core::open_in_memory(
        std::sync::Arc::new(ClientSigner(AUTHOR)),
        std::sync::Arc::new(FixedEnv),
    )
    .expect("core");
    cold.register_space(passband_core::SpaceConfig {
        space_id: SPACE,
        visibility: SpaceVisibility::PublicSigned,
    })
    .expect("register");
    let result = cold.sync(&transport).expect("frontier sync");
    assert!(result.failures.is_empty(), "{:?}", result.failures);
    let state = cold.cache().space_state(SPACE).expect("state");
    assert_eq!(
        state.topics.get(&topic(1)).map(|t| t.slug.as_str()),
        Some("g2"),
        "a frontier sync settles the UnknownNode op and applies Rename G behind it"
    );
    assert_eq!(
        passband_dag::ownership::resolve(&state).home,
        passband_dag::ownership::resolve(&hub).home,
        "the cold client's partition matches the Hub's"
    );
    assert_eq!(
        cold.cache().unapplied_op_count(SPACE).expect("count"),
        0,
        "nothing stays waiting after the converged frontier sync"
    );
}

/// A `Record` event in the stream is delivered in order as `Frame::Record`
/// (RFC 002 §2.5.4, §2.5.8), and does not take delta sync or live fan-out down
/// with it.
///
/// Before this, `frames_between` refused kind 4/5 with `InvalidRow`: one grant
/// or delegation revoke made `plan_sync` fail and parked the Space's ordered
/// reader on the same failing range forever.
// r[verify req-syn-02]
#[sqlx::test(migrations = false)]
async fn a_record_in_the_stream_does_not_break_delta_sync(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 77)
        .await
        .unwrap();
    let root = message(SPACE, 0, vec![], "root");
    let _create = post_root(&store, SPACE, &root, topic(1), "general").await;

    // A capability grant lands in the Space stream as a Record event.
    let grant = capability_grant(
        AUTHOR,
        &key(),
        STRANGER,
        SPACE,
        &[passband_proto::Capability::Post],
    );
    let record = SignedRecord::CapabilityGrant { grant };
    store
        .append_record(SPACE, &record)
        .await
        .expect("the grant appends");

    let reply = message(SPACE, 1, vec![node_id(&root.envelope)], "after the grant");
    submit_post(&store, SPACE, &reply).await.unwrap();

    let current = store.space_cursor(SPACE).await.unwrap();
    assert!(current.seq >= 4, "root, topic, grant, reply");

    // The delta from seq 0 reaches the reply and reports the full cursor.
    let directive = plan_sync(&store, SPACE, StreamCursor::new(current.epoch, 0), 5_000)
        .await
        .expect("a record in the range must not fail the plan");
    let SyncDirective::Deltas {
        frames,
        current: reached,
    } = directive
    else {
        panic!("expected deltas");
    };
    assert!(
        matches!(frames.last(), Some(Frame::Node(w)) if node_id(&w.envelope) == node_id(&reply.envelope))
    );
    assert_eq!(reached, current);
    // The grant travels on the stream, between the topic and the reply, so a
    // client sees authority changes in the order the Hub admitted them.
    let positions: Vec<&str> = frames
        .iter()
        .map(|frame| match frame {
            Frame::Node(_) => "node",
            Frame::NamingOp(_) => "naming",
            Frame::Record(_) => "record",
            _ => "other",
        })
        .collect();
    assert_eq!(positions, ["node", "naming", "record", "node"]);
    assert!(
        frames
            .iter()
            .any(|frame| matches!(frame, Frame::Record(r) if *r == record)),
        "the delivered record is the exact signed record"
    );

    // And a delta that *starts* after the grant still works.
    let directive = plan_sync(
        &store,
        SPACE,
        StreamCursor::new(current.epoch, current.seq - 1),
        5_000,
    )
    .await
    .expect("a delta after the record works");
    assert!(matches!(directive, SyncDirective::Deltas { .. }));
}

/// Appends a label event, which has no `Frame`. Written directly because only
/// its position in the stream matters here.
async fn append_label_row(pool: &PgPool, target: NodeId, digest: u8) {
    sqlx::query("UPDATE spaces SET current_seq = current_seq + 1 WHERE space_id = $1")
        .bind(SPACE.0.as_slice())
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO space_events
            (space_id, seq, event_kind, payload_cbor, label_digest, label_target_node, admitted_at_ms)
         SELECT space_id, current_seq, 5, $2, $3, $4, 0 FROM spaces WHERE space_id = $1",
    )
    .bind(SPACE.0.as_slice())
    .bind([0xa0_u8].as_slice())
    .bind([digest; 32].as_slice())
    .bind(target.0.as_slice())
    .execute(pool)
    .await
    .unwrap();
}

/// The live reader delivers a record, steps over a label, and carries on: neither
/// may park the Space or re-deliver anything.
#[sqlx::test(migrations = false)]
async fn live_fan_out_delivers_records_and_steps_over_labels(pool: PgPool) {
    use passband_hub::fanout::{Delivery, Fanout};
    use passband_hub::writer::SpaceWriter;

    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 77)
        .await
        .unwrap();
    let root = message(SPACE, 0, vec![], "root");
    post_root(&store, SPACE, &root, topic(1), "general").await;
    let start = store.space_cursor(SPACE).await.unwrap();
    let fanout = Fanout::default();
    let mut live = fanout.subscribe_member(SPACE);
    let writer = SpaceWriter::spawn(std::sync::Arc::new(store.clone()), fanout, SPACE, start);

    let grant = capability_grant(AUTHOR, &key(), STRANGER, SPACE, &[Capability::Post]);
    store
        .append_record(SPACE, &SignedRecord::CapabilityGrant { grant })
        .await
        .unwrap();
    append_label_row(&pool, node_id(&root.envelope), 1).await;
    writer.committed();
    let mut next = async || {
        let delivery = tokio::time::timeout(std::time::Duration::from_secs(5), live.recv())
            .await
            .expect("the live reader is parked")
            .expect("the stream is open");
        match delivery {
            Delivery::Durable { cursor, frame } => (cursor.seq, *frame),
            other => panic!("unexpected delivery {other:?}"),
        }
    };
    let (seq, frame) = next().await;
    assert_eq!(seq, start.seq + 1);
    assert!(matches!(frame, Frame::Record(_)), "{frame:?}");

    let reply = message(SPACE, 1, vec![node_id(&root.envelope)], "after the label");
    submit_post(&store, SPACE, &reply).await.unwrap();
    writer.committed();
    let (seq, frame) = next().await;
    assert_eq!(seq, start.seq + 3, "the label kept its position");
    assert!(matches!(frame, Frame::Node(_)), "{frame:?}");

    // A delta range containing a label is answered with a frontier diff: a
    // client takes a delta as one frame per missed seq and would reject a short
    // batch (RFC 003 §2.3, `a delta batch does not cover the gap exactly`).
    let end = StreamCursor::new(start.epoch, start.seq + 2);
    append_label_row(&pool, node_id(&root.envelope), 2).await;
    assert!(
        matches!(
            plan_sync(&store, SPACE, end, 5_000).await.unwrap(),
            SyncDirective::FrontierDiff { .. }
        ),
        "a label in the delta range must fall back to a frontier diff"
    );
    // A cursor at the head is up to date, and a range that holds only frames
    // (no label in it) is exact again and answered with Deltas.
    let end_now = store.space_cursor(SPACE).await.unwrap();
    match plan_sync(&store, SPACE, end_now, 5_000).await.unwrap() {
        SyncDirective::UpToDate => {},
        other => panic!("a cursor at the head is up to date: {other:?}"),
    }

    // The same label ahead of a frame in one read is stepped over too.
    let last = message(SPACE, 2, vec![node_id(&reply.envelope)], "after both");
    submit_post(&store, SPACE, &last).await.unwrap();
    writer.committed();
    let (seq, frame) = next().await;
    assert_eq!(seq, start.seq + 5);
    assert!(matches!(frame, Frame::Node(_)), "{frame:?}");
}

/// Skipping labels must not hide a lost event: a real hole in the log is refused.
#[sqlx::test(migrations = false)]
async fn a_missing_event_is_refused_rather_than_skipped(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 77)
        .await
        .unwrap();
    let root = message(SPACE, 0, vec![], "root");
    post_root(&store, SPACE, &root, topic(1), "general").await;
    let from = StreamCursor::new(store.space_cursor(SPACE).await.unwrap().epoch, 0);
    let lose_one = "UPDATE spaces SET current_seq = current_seq + 1 WHERE space_id = $1";
    sqlx::query(lose_one)
        .bind(SPACE.0.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        plan_sync(&store, SPACE, from, 5_000).await.is_err(),
        "a hole at the end of the range"
    );
    let reply = message(SPACE, 1, vec![node_id(&root.envelope)], "after the hole");
    submit_post(&store, SPACE, &reply).await.unwrap();
    assert!(
        plan_sync(&store, SPACE, from, 5_000).await.is_err(),
        "a hole in the middle of the range"
    );
}
