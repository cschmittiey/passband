//! `REQ-SYN-02`: a client that missed a run of frames and replays them must end
//! up byte-identical to a client that stayed connected.
//!
//! The test is shaped like the requirement, not like the code: build one stream
//! of frames, feed all of it to cache A, feed the first half and then the second
//! half to cache B, and compare the reconstructed state. If replay had any
//! order-dependence or any "already applied" shortcut that lost data, the two
//! caches would diverge.

mod common;

use common::{SPACE, create_topic_op, node, topic};
use passband_core::sync::{FrameLog, apply_log, causal_order};
use passband_core::{SpaceCache, SpaceConfig};
use passband_dag::ownership;
use passband_proto::{Frame, NodeKind, SpaceVisibility};

fn cache() -> SpaceCache {
    let cache = SpaceCache::open_in_memory().expect("cache");
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register");
    cache
}

/// A chain of messages plus a naming op, as a Hub would stream them.
fn stream() -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut parents = Vec::new();
    let mut first = passband_proto::NodeId([0; 32]);
    for seq in 0..12_u8 {
        let wire = node(
            parents.clone(),
            NodeKind::Message,
            seq + 1,
            &format!("m{seq}"),
            1_000 + i64::from(seq),
        );
        if seq == 0 {
            first = common::id(&wire);
        }
        parents = vec![common::id(&wire)];
        frames.push(Frame::Node(wire));
    }
    // The run's root post opens the topic, so the stream carries a
    // `CreateTopic` op for it (RFC 001 §2.4).
    frames.push(Frame::NamingOp(create_topic_op(topic(0x31), first, 2_000)));
    frames
}

#[test]
// r[verify req-syn-02]
fn a_replayed_gap_reconstructs_the_same_state_as_a_continuous_client() {
    let frames = stream();
    let split = 6;

    let mut continuous = cache();
    let mut log = FrameLog::new(SPACE);
    for frame in &frames {
        log.push(frame.clone());
    }
    apply_log(&mut continuous, &log).expect("continuous apply");

    // The second client syncs the first half, then "disconnects" and replays the
    // rest from its cursor. Its frames must be applied in causal order, exactly
    // as a delta window would deliver them.
    let mut resumed = cache();
    let mut first = FrameLog::new(SPACE);
    for frame in &frames[..split] {
        first.push(frame.clone());
    }
    apply_log(&mut resumed, &first).expect("first half");

    // The transport hands the missed window over in `seq` order, which is NOT
    // causal order once two authors interleave — so reverse it before ordering
    // it. If `causal_order` were a no-op this half would be applied backwards.
    let shuffled: Vec<Frame> = frames[split..].iter().rev().cloned().collect();
    let tail = causal_order(&resumed, &shuffled).expect("causal order");
    let mut second = FrameLog::new(SPACE);
    for frame in tail {
        second.push(frame);
    }
    let outcome = apply_log(&mut resumed, &second).expect("second half");
    assert_eq!(
        outcome.nodes + outcome.naming_ops,
        frames.len() - split,
        "the whole missed window must apply, not a prefix"
    );

    // Byte-identical DAG, partition, and index.
    assert_eq!(
        continuous.linear_stream(SPACE).expect("a"),
        resumed.linear_stream(SPACE).expect("b"),
        "causal order must match after replay"
    );
    assert_eq!(
        continuous.layer2(SPACE).expect("a"),
        resumed.layer2(SPACE).expect("b"),
        "Layer 2 must match after replay"
    );
    assert_eq!(
        continuous.ownership(SPACE).expect("a").len(),
        resumed.ownership(SPACE).expect("b").len()
    );
    assert_eq!(
        continuous.search(SPACE, "m7", 10).expect("a"),
        resumed.search(SPACE, "m7", 10).expect("b"),
        "the FTS index must hold the same rows"
    );
}

#[test]
// r[verify req-syn-02]
fn replaying_the_same_log_twice_changes_nothing() {
    // Idempotency is what lets a client retry a sync after a dropped connection
    // without corrupting anything.
    let frames = stream();
    let mut cache = cache();
    let mut log = FrameLog::new(SPACE);
    for frame in &frames {
        log.push(frame.clone());
    }
    let first = apply_log(&mut cache, &log).expect("first");
    assert_eq!(first.nodes, 12);
    assert_eq!(first.naming_ops, 1);

    let second = apply_log(&mut cache, &log).expect("second");
    assert_eq!(second.nodes, 0, "nothing new on replay");
    assert_eq!(second.naming_ops, 0);
    assert_eq!(
        u64::try_from(second.duplicates).expect("small"),
        13,
        "every object should report as already present"
    );
}

/// A `Record` in a Hub download stream is valid input (RFC 002 §2.5.4 puts
/// grants and revocations on the ordered stream), and this cache, which has no
/// record store, accepts it without writing anything. Refusing it as corrupt
/// made one grant in a Space fail every client's sync of that Space.
#[test]
// r[verify req-syn-02]
fn a_record_in_the_download_stream_is_accepted_and_not_ingested() {
    use passband_proto::{DelegationId, DelegationRevoke, PrincipalId, Signature, SignedRecord};

    let frames = stream();
    let split = 6;
    let mut with_record = FrameLog::new(SPACE);
    let mut without = FrameLog::new(SPACE);
    for (i, frame) in frames.iter().enumerate() {
        if i == split {
            with_record.push(Frame::Record(SignedRecord::DelegationRevoke {
                revoke: DelegationRevoke {
                    cert_id: DelegationId([0x5A; 32]),
                    delegator: PrincipalId([0x5B; 32]),
                    delegator_device_seq: 1,
                    revoked_at_ms: 1_500,
                    signature: Signature::Ed25519([0; 64]),
                },
            }));
        }
        with_record.push(frame.clone());
        without.push(frame.clone());
    }
    let mut a = cache();
    let mut b = cache();
    let with = apply_log(&mut a, &with_record).expect("a record must not fail the sync");
    let plain = apply_log(&mut b, &without).expect("baseline");
    assert_eq!(with.nodes, plain.nodes);
    assert_eq!(with.naming_ops, plain.naming_ops);
    assert_eq!(
        a.linear_stream(SPACE).expect("a"),
        b.linear_stream(SPACE).expect("b"),
        "the record changed nothing the cache stores"
    );
    assert_eq!(a.layer2(SPACE).expect("a"), b.layer2(SPACE).expect("b"));
}

/// #134-5 review round 5 item 1: the reviewer's same-slug repro through the
/// real sync path. Create G with slug `g`; Rename G -> `g` (accepted,
/// effect-free); Rename G -> `general` (applies); then another sync batch
/// retries pending ops. The older effect-free Rename must NOT re-run against
/// `general` and flip the slug back to `g`, and no unrelated local op may fail
/// `Corrupt` afterwards.
#[test]
fn a_settled_effect_free_rename_does_not_time_travel_through_apply_log() {
    use passband_proto::{LensKind, NamingOpKind};

    let mut cache = cache();
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let root_id = common::id(&root);
    let topic_id = topic(0x77);

    // Batch 1: the root node and a CreateTopic with slug `g`.
    let mut first = FrameLog::new(SPACE);
    first.push(Frame::Node(root.clone()));
    first.push(Frame::NamingOp(common::naming_op(
        None,
        1_100,
        NamingOpKind::CreateTopic {
            topic_id,
            root: root_id,
            slug: "g".to_owned(),
            default_lens: LensKind::Stream,
        },
    )));
    apply_log(&mut cache, &first).expect("create G");
    assert_eq!(
        cache.layer2(SPACE).expect("layer2").topics[&topic_id].slug,
        "g"
    );

    // Batch 2: Rename G -> `g` (effect-free), then Rename G -> `general`.
    let mut second = FrameLog::new(SPACE);
    second.push(Frame::NamingOp(common::naming_op(
        None,
        1_200,
        NamingOpKind::Rename {
            topic_id,
            slug: "g".to_owned(),
        },
    )));
    second.push(Frame::NamingOp(common::naming_op(
        None,
        1_300,
        NamingOpKind::Rename {
            topic_id,
            slug: "general".to_owned(),
        },
    )));
    apply_log(&mut cache, &second).expect("same-slug + general");
    assert_eq!(
        cache.layer2(SPACE).expect("layer2").topics[&topic_id].slug,
        "general",
        "the later rename wins"
    );
    assert_eq!(
        cache.unapplied_op_count(SPACE).expect("count"),
        0,
        "the effect-free Rename must settle, not stay pending for a retry"
    );

    // Batch 3: another sync batch that carries a fresh op. The retry path runs
    // after the batch; it must leave the slug at `general`, never flip it back
    // to `g` by replaying the older effect-free Rename.
    let mut third = FrameLog::new(SPACE);
    third.push(Frame::NamingOp(common::naming_op(
        None,
        1_400,
        NamingOpKind::Rename {
            topic_id,
            slug: "general-two".to_owned(),
        },
    )));
    apply_log(&mut cache, &third).expect("later rename still applies");
    assert_eq!(
        cache.layer2(SPACE).expect("layer2").topics[&topic_id].slug,
        "general-two"
    );
}

#[test]
fn causal_order_rescues_a_batch_that_arrives_child_first() {
    // A transport delivers by `seq`, but two authors' frames interleave, so a
    // child can precede its parent inside one delta window.
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let child = node(
        vec![common::id(&root)],
        NodeKind::Message,
        2,
        "child",
        1_001,
    );
    let cache = cache();
    let ordered = causal_order(
        &cache,
        &[Frame::Node(child.clone()), Frame::Node(root.clone())],
    )
    .expect("order");
    match (&ordered[0], &ordered[1]) {
        (Frame::Node(first), Frame::Node(second)) => {
            assert_eq!(common::id(first), common::id(&root));
            assert_eq!(common::id(second), common::id(&child));
        },
        other => panic!("expected two node frames, got {other:?}"),
    }
}

#[test]
fn a_frame_for_another_space_is_refused() {
    // Silently dropping a mis-routed frame would hide a transport bug behind a
    // green sync.
    let mut cache = cache();
    let mut other = node(vec![], NodeKind::Message, 1, "x", 1_000);
    other.envelope.space_id = passband_proto::SpaceId([0x99; 32]);
    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(other));
    // The node's own space is unregistered, so this surfaces as UnknownSpace —
    // either way it must not be silently accepted.
    assert!(apply_log(&mut cache, &log).is_err());
    assert!(cache.linear_stream(SPACE).expect("stream").is_empty());
}

#[test]
fn a_missing_parent_inside_a_log_is_an_error_not_a_partial_apply() {
    let mut cache = cache();
    let grandparent = node(vec![], NodeKind::Message, 1, "gp", 1_000);
    let grandchild = node(
        vec![passband_proto::NodeId([0x77; 32])],
        NodeKind::Message,
        3,
        "gc",
        1_002,
    );
    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(grandparent.clone()));
    log.push(Frame::Node(grandchild));
    let err = apply_log(&mut cache, &log).expect_err("must fail");
    assert!(matches!(err, passband_core::CoreError::ParentMissing(_)));
    // The first frame did land; the failure is reported, not hidden. The caller
    // re-syncs, and idempotency makes that harmless.
    assert_eq!(cache.linear_stream(SPACE).expect("stream").len(), 1);
    let _ = ownership::resolve;
}

/// #134-5 (review round 6 item 1): the Hub `seq` stream is the total order for
/// live sync (RFC 001 §3.6). Two peers Move reply `a` home chaining on the same
/// head; A's clock is 60s fast so its `authored_at_ms` is LATER than B's, but
/// the Hub sequenced A first and B second. `apply_log` must leave `a` where the
/// Hub's seq order put it (T2), not where timestamp order would (T1).
#[test]
fn a_sync_batch_keeps_hub_seq_order_for_racing_skew_timestamped_moves() {
    use minicbor::bytes::ByteArray;
    use passband_proto::{LensKind, NamingOpKind, PrincipalId, Signature, SignedNamingOp};

    let mut cache = cache();
    let root = node(vec![], NodeKind::Message, 1, "g root", 1_000);
    let root_id = common::id(&root);
    let a = node(vec![root_id], NodeKind::Message, 2, "a", 1_100);
    let a_id = common::id(&a);
    let t1_root = node(vec![], NodeKind::Message, 3, "t1 root", 1_200);
    let t1_root_id = common::id(&t1_root);
    let t2_root = node(vec![], NodeKind::Message, 4, "t2 root", 1_300);
    let t2_root_id = common::id(&t2_root);
    let g = topic(0x41);
    let t1 = topic(0x42);
    let t2 = topic(0x43);

    let mut first = FrameLog::new(SPACE);
    for wire in [&root, &a, &t1_root, &t2_root] {
        first.push(Frame::Node(wire.clone()));
    }
    let create_g = common::naming_op(
        None,
        1_400,
        NamingOpKind::CreateTopic {
            topic_id: g,
            root: root_id,
            slug: "g".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    let create_t1 = common::naming_op(
        Some(*create_g.op_id),
        1_500,
        NamingOpKind::CreateTopic {
            topic_id: t1,
            root: t1_root_id,
            slug: "t1".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    let create_t2 = common::naming_op(
        Some(*create_t1.op_id),
        1_600,
        NamingOpKind::CreateTopic {
            topic_id: t2,
            root: t2_root_id,
            slug: "t2".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    let head = *create_t2.op_id;
    first.push(Frame::NamingOp(create_g));
    first.push(Frame::NamingOp(create_t1));
    first.push(Frame::NamingOp(create_t2));
    apply_log(&mut cache, &first).expect("setup batch");

    // A: fast clock (LATER timestamp), Hub seq first.
    let mut a_move = SignedNamingOp {
        op_id: ByteArray::from([0u8; 32]),
        space_id: SPACE,
        actor: PrincipalId([0x44; 32]),
        device_seq: 1,
        prev_op_id: Some(ByteArray::from(head)),
        authored_at_ms: 70_000,
        op: NamingOpKind::Move {
            tops: vec![a_id],
            dest_topic: t1,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0xAB; 64]),
    };
    a_move.op_id = ByteArray::from(a_move.compute_op_id());
    // B: honest clock (EARLIER timestamp), Hub seq second.
    let mut b_move = SignedNamingOp {
        op_id: ByteArray::from([0u8; 32]),
        space_id: SPACE,
        actor: PrincipalId([0x55; 32]),
        device_seq: 1,
        prev_op_id: Some(ByteArray::from(head)),
        authored_at_ms: 10_000,
        op: NamingOpKind::Move {
            tops: vec![a_id],
            dest_topic: t2,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0xCD; 64]),
    };
    b_move.op_id = ByteArray::from(b_move.compute_op_id());

    let mut racing = FrameLog::new(SPACE);
    racing.push(Frame::NamingOp(a_move));
    racing.push(Frame::NamingOp(b_move));
    apply_log(&mut cache, &racing).expect("racing batch");

    let homes = ownership::resolve(&cache.space_state(SPACE).expect("state"));
    assert_eq!(
        homes.home.get(&a_id),
        Some(&t2),
        "the batch's seq order (A then B) leaves `a` in T2; timestamp order would wrongly leave it in T1"
    );
}

/// #134-5 (review round 8 item 1): a strict seq barrier in `SpaceCache`. A
/// supported two-log archive: Y(`y`) exists first; the first log carries Create
/// X(`x`) rooted at the withheld `r`, Rename X->`z`, Rename Y->`x`. On the
/// Hub's `seq` stream all three apply in that order, leaving X(`z`) + Y(`x`).
/// If the client lets Rename Y->`x` run before the waiting Create X, it takes
/// `x` early and Create X permanently settles `DuplicateSlug` once `r` lands.
/// The barrier holds the two trailing ops until Create X resolves, and
/// `apply_log` produces the same Layer 2 as the continuous stream.
#[test]
fn a_waiting_op_barriers_later_ops_in_apply_log() {
    use passband_proto::{LensKind, NamingOpKind};

    let y_root = node(vec![], NodeKind::Message, 1, "y root", 1_000);
    let y_root_id = common::id(&y_root);
    let withheld = node(vec![], NodeKind::Message, 2, "withheld r", 1_100);
    let withheld_id = common::id(&withheld);
    let y = topic(0x51);
    let x = topic(0x52);

    let create_y = common::naming_op(
        None,
        1_200,
        NamingOpKind::CreateTopic {
            topic_id: y,
            root: y_root_id,
            slug: "y".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    let create_x = common::naming_op(
        Some(*create_y.op_id),
        1_300,
        NamingOpKind::CreateTopic {
            topic_id: x,
            root: withheld_id,
            slug: "x".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    let rename_x = common::naming_op(
        Some(*create_x.op_id),
        1_400,
        NamingOpKind::Rename {
            topic_id: x,
            slug: "z".to_owned(),
        },
    );
    let rename_y = common::naming_op(
        Some(*rename_x.op_id),
        1_500,
        NamingOpKind::Rename {
            topic_id: y,
            slug: "x".to_owned(),
        },
    );

    // Continuous: every node and op in Hub seq order in one log.
    let mut continuous = cache();
    let mut all = FrameLog::new(SPACE);
    all.push(Frame::Node(y_root.clone()));
    all.push(Frame::Node(withheld.clone()));
    all.push(Frame::NamingOp(create_y.clone()));
    all.push(Frame::NamingOp(create_x.clone()));
    all.push(Frame::NamingOp(rename_x.clone()));
    all.push(Frame::NamingOp(rename_y.clone()));
    apply_log(&mut continuous, &all).expect("continuous");
    let hub_state = continuous.layer2(SPACE).expect("layer2");
    assert_eq!(hub_state.topics[&x].slug, "z");
    assert_eq!(hub_state.topics[&y].slug, "x");

    // Two-log client: batch 1 establishes Y; the first archive log has the
    // three trailing ops but is missing `r`; the second supplies `r`.
    let mut split = cache();
    let mut seed = FrameLog::new(SPACE);
    seed.push(Frame::Node(y_root.clone()));
    seed.push(Frame::NamingOp(create_y.clone()));
    apply_log(&mut split, &seed).expect("seed Y");
    let mut first = FrameLog::new(SPACE);
    first.push(Frame::NamingOp(create_x.clone()));
    first.push(Frame::NamingOp(rename_x.clone()));
    first.push(Frame::NamingOp(rename_y.clone()));
    apply_log(&mut split, &first).expect("first log");
    assert_eq!(
        split.unapplied_op_count(SPACE).expect("count"),
        3,
        "all three wait behind the unresolved Create X"
    );
    assert_eq!(
        split.layer2(SPACE).expect("layer2").topics[&y].slug,
        "y",
        "Rename Y->x must NOT run before the earlier waiting Create X"
    );
    let mut second = FrameLog::new(SPACE);
    second.push(Frame::Node(withheld.clone()));
    apply_log(&mut split, &second).expect("second log");
    let split_state = split.layer2(SPACE).expect("layer2");
    assert_eq!(
        split_state, hub_state,
        "the two-log replay matches the continuous Hub seq state"
    );
    assert_eq!(
        split.unapplied_op_count(SPACE).expect("count"),
        0,
        "nothing is left waiting"
    );
}

/// #134-5 (review round 9 item 1): a strict barrier must not permanently wedge
/// on an op the Hub's recovery replay skipped.  Two caches share top-level G
/// and carved C.  After failover the Hub's log carries `Unname C`, then
/// `Rename C -> c2` (which the Hub's recovery replay skips as `UnknownTopic`),
/// then `Rename G -> g2` (which the Hub applies).  The client must settle the
/// unresolvable `Rename C` and keep going, reaching the Hub's state; holding
/// the barrier forever leaves G at `g` and blocks every later local action.
#[test]
fn a_skipped_unknown_topic_op_does_not_wedge_later_ops_in_the_stream() {
    use passband_proto::{LensKind, NamingOpKind};

    let g_root = node(vec![], NodeKind::Message, 1, "g root", 1_000);
    let g_root_id = common::id(&g_root);
    let r2 = node(vec![g_root_id], NodeKind::Message, 2, "r2", 1_100);
    let r2_id = common::id(&r2);
    let g = topic(0x61);
    let c = topic(0x62);

    let create_g = common::naming_op(
        None,
        1_200,
        NamingOpKind::CreateTopic {
            topic_id: g,
            root: g_root_id,
            slug: "g".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    let name_c = common::naming_op(
        Some(*create_g.op_id),
        1_300,
        NamingOpKind::Name {
            topic_id: c,
            tops: vec![r2_id],
            slug: "c".to_owned(),
            default_lens: LensKind::Stream,
        },
    );

    let unname_c = common::naming_op(
        Some(*name_c.op_id),
        1_400,
        NamingOpKind::Unname { topic_id: c },
    );
    let rename_c = common::naming_op(
        Some(*unname_c.op_id),
        1_500,
        NamingOpKind::Rename {
            topic_id: c,
            slug: "c2".to_owned(),
        },
    );
    let rename_g = common::naming_op(
        Some(*rename_c.op_id),
        1_600,
        NamingOpKind::Rename {
            topic_id: g,
            slug: "g2".to_owned(),
        },
    );

    // Continuous: the recovered Hub's log, in seq order, all in one batch.
    let mut continuous = cache();
    let mut all = FrameLog::new(SPACE);
    all.push(Frame::Node(g_root.clone()));
    all.push(Frame::Node(r2.clone()));
    all.push(Frame::NamingOp(create_g.clone()));
    all.push(Frame::NamingOp(name_c.clone()));
    all.push(Frame::NamingOp(unname_c.clone()));
    all.push(Frame::NamingOp(rename_c.clone()));
    all.push(Frame::NamingOp(rename_g.clone()));
    apply_log(&mut continuous, &all).expect("continuous");
    let hub_state = continuous.layer2(SPACE).expect("layer2");
    assert_eq!(hub_state.topics[&g].slug, "g2");
    assert!(!hub_state.topics.contains_key(&c), "C was dissolved");
    assert_eq!(
        continuous.unapplied_op_count(SPACE).expect("count"),
        0,
        "no op may be left waiting: nothing can resolve a missing topic"
    );

    // Delta client: syncs the setup, then receives the three skipped-history
    // ops in one later batch.
    let mut live = cache();
    let mut setup = FrameLog::new(SPACE);
    setup.push(Frame::Node(g_root.clone()));
    setup.push(Frame::Node(r2.clone()));
    setup.push(Frame::NamingOp(create_g.clone()));
    setup.push(Frame::NamingOp(name_c.clone()));
    apply_log(&mut live, &setup).expect("setup");

    let mut tail = FrameLog::new(SPACE);
    tail.push(Frame::NamingOp(unname_c.clone()));
    tail.push(Frame::NamingOp(rename_c.clone()));
    tail.push(Frame::NamingOp(rename_g.clone()));
    apply_log(&mut live, &tail).expect("tail");
    assert_eq!(
        live.layer2(SPACE).expect("layer2"),
        hub_state,
        "the client reaches the Hub state after a skipped UnknownTopic op"
    );
    assert_eq!(
        live.unapplied_op_count(SPACE).expect("count"),
        0,
        "the unresolvable Rename C settles so nothing stays wedged waiting"
    );
}
