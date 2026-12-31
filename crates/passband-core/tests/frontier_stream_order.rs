//! The **frontier** path is a stream path, and it must preserve the Hub's
//! interleaving of nodes and naming ops (RFC 001 §3.6, RFC 003 §1.4).
//!
//! A `FrontierReply` used to be two lists — every missing node, then the whole
//! naming log — and the engine re-sorted the nodes and applied the ops last.
//! That is the *recovery* shape (§1.4), and it silently places a node in the
//! wrong room: `dag_nodes.seq` and `space_events.seq` come from one per-Space
//! counter, so a reply posted after a carve was not present when the carve ran.
//!
//! The owner's counterexample (#131, from the #88 review): `general` holds `a`
//! with replies `x` and `m`. `Name(tops=[m])` opens `c`. Then `q` is posted with
//! parents `[m, x]` — after `m` left. Live, `q` merges back into `general`
//! through `x`. Rebuilt nodes-first, the carve's descendant closure drags `q`
//! into `c` and records anchor `m`; nothing is skipped and no defect is
//! reported. Both `home(q)` and `merge_homes[q]` differ, silently.

mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use common::{SPACE, naming_op, topic};
use passband_core::transport::{
    FrontierFrame, FrontierReply, FrontierRequest, HubTransport, SignedPost, SubmitOutcome,
    SyncReply, TransportError,
};
use passband_core::{Core, Environment, NodeSigner, SpaceConfig};
use passband_proto::{
    Frame, LensKind, NamingOpKind, NodeId, NodeKind, PrincipalId, Signature, SignedNamingOp,
    SpaceId, SpaceVisibility, StreamCursor, TopicId, WireNode, node_id,
};

/// Signs with the fixture `me()` identity's certified device key.
struct TestSigner(common::Identity);

impl NodeSigner for TestSigner {
    fn author(&self) -> PrincipalId {
        self.0.principal
    }
    fn device_seq(&self) -> u32 {
        self.0.device_seq
    }
    fn sign(&self, message: &[u8]) -> Result<Signature, String> {
        Ok(self.0.sign_message(message))
    }
}

/// `Environment` is `Send + Sync`, so the clock is an atomic rather than a cell.
struct TestEnv {
    now: AtomicI64,
}

impl Environment for TestEnv {
    fn now_ms(&self) -> i64 {
        self.now.load(Ordering::Relaxed)
    }
    fn nonce(&self) -> [u8; 16] {
        [0x5a; 16]
    }
}

/// A node authored by the fixture `other()` identity and really signed, so
/// verified intake (#191) accepts it after the client fetched its key log.
fn wire(parents: Vec<NodeId>, nonce: u8, body: &str) -> WireNode {
    common::other().node(
        SPACE,
        parents,
        NodeKind::Message,
        nonce,
        body,
        1_700_000_000_000 + i64::from(nonce),
    )
}

/// A Hub that keeps one interleaved log — nodes and naming ops at their shared
/// `seq` — and answers a frontier exchange from it.
struct StreamHub {
    log: Mutex<Vec<Frame>>,
    merge_anchors: Mutex<Vec<(NodeId, NodeId)>>,
    epoch: u64,
}

impl StreamHub {
    fn new() -> Self {
        Self {
            log: Mutex::new(Vec::new()),
            merge_anchors: Mutex::new(Vec::new()),
            epoch: 7,
        }
    }

    /// Commits a node at the next `seq`, recording `anchor` when the live
    /// admission would have recorded a merge (RFC 001 §3.4).
    fn post_merge(&self, wire: WireNode, anchor: NodeId) -> NodeId {
        let id = self.post(wire);
        self.merge_anchors
            .lock()
            .expect("anchors")
            .push((id, anchor));
        id
    }

    fn cursor(&self) -> StreamCursor {
        StreamCursor {
            epoch: self.epoch,
            seq: self.log.lock().expect("log").len() as u64,
        }
    }

    /// Commits a node at the next `seq`.
    fn post(&self, wire: WireNode) -> NodeId {
        let id = node_id(&wire.envelope);
        self.log.lock().expect("log").push(Frame::Node(wire));
        id
    }

    /// Commits a naming op at the next `seq`.
    fn name(&self, signed: SignedNamingOp) {
        self.log.lock().expect("log").push(Frame::NamingOp(signed));
    }
}

impl HubTransport for StreamHub {
    fn origin(&self) -> Option<String> {
        Some("https://hub.example".to_owned())
    }

    fn plan_sync(
        &self,
        _space: SpaceId,
        _cursor: Option<StreamCursor>,
    ) -> Result<SyncReply, TransportError> {
        // Force every client down the frontier path: that is the path under test.
        Ok(SyncReply::FrontierDiff {
            current: self.cursor(),
        })
    }

    fn frontier(
        &self,
        _space: SpaceId,
        _request: &FrontierRequest,
    ) -> Result<FrontierReply, TransportError> {
        // The Hub's one counter: position == index in the log.
        let log = self.log.lock().expect("log").clone();
        let mut missing_from_client = Vec::new();
        let mut naming_ops = Vec::new();
        let mut records = Vec::new();
        let mut stream = Vec::new();
        for (index, frame) in log.into_iter().enumerate() {
            let seq = index as u64 + 1;
            stream.push(FrontierFrame {
                seq,
                frame: frame.clone(),
            });
            match frame {
                Frame::Node(wire) => missing_from_client.push(wire),
                Frame::NamingOp(signed) => naming_ops.push(signed),
                Frame::Record(record) => records.push(record),
                _ => unreachable!("unexpected control frame"),
            }
        }
        Ok(FrontierReply {
            missing_from_client,
            missing_from_hub: Vec::new(),
            naming_ops,
            current: self.cursor(),
            stream,
            // The Hub's own `merge_homes`: the continuing side it recorded when
            // it admitted `q` (RFC 001 §3.4).
            merge_anchors: self.merge_anchors.lock().expect("anchors").clone(),
            records,
            governance: Vec::new(),
        })
    }

    fn submit(&self, _post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
        unreachable!("the frontier test does not submit")
    }
}

fn core() -> Core {
    core_at(1_700_000_000_000)
}

/// A client whose clock reads `now`, for ops authored on a skewed device.
fn core_at(now: i64) -> Core {
    let core = Core::open_in_memory(
        Arc::new(TestSigner(common::me())),
        Arc::new(TestEnv {
            now: AtomicI64::new(now),
        }),
    )
    .expect("core");
    core.register_space(SpaceConfig {
        space_id: SPACE,
        visibility: SpaceVisibility::PublicSigned,
    })
    .expect("register");
    common::install_fixture_identities(core.cache());
    core
}

fn topics(core: &Core) -> Vec<(TopicId, String)> {
    let mut rows = core.topics(SPACE).expect("topics");
    rows.sort();
    rows
}

// r[verify req-syn-02]
// r[verify req-dag-13]
#[test]
fn grant_reduction_does_not_stall_frontier_confirmation() {
    let hub = StreamHub::new();
    let author = common::other();
    let root =
        hub.post(common::default_author().node(SPACE, vec![], NodeKind::Message, 1, "root", 100));
    hub.name(author.naming_op(
        SPACE,
        None,
        200,
        NamingOpKind::CreateTopic {
            topic_id: topic(5),
            root,
            slug: "general".into(),
            default_lens: LensKind::Stream,
        },
    ));
    hub.log
        .lock()
        .unwrap()
        .push(Frame::Record(common::reduce_grant(&author, 300)));
    let mut client = core();
    // The first response applies the op and the reduction in stream order.
    // The confirmation response repeats the op under the reduced grant.
    let result = client
        .sync_space(&hub, SPACE)
        .expect("frontier must converge");
    assert_eq!(result.outcome.duplicates, 2);
    assert_eq!(topics(&client), vec![(topic(5), "general".into())]);
    let confirmed = hub.cursor();
    assert_eq!(
        client.cache().cursor(SPACE).unwrap(),
        Some(confirmed.clone())
    );
    hub.name(author.naming_op(
        SPACE,
        None,
        400,
        NamingOpKind::Rename {
            topic_id: topic(5),
            slug: "forbidden".into(),
        },
    ));
    assert!(matches!(
        client.sync_space(&hub, SPACE),
        Err(passband_core::CoreError::Unverified(_))
    ));
    assert_eq!(client.cache().cursor(SPACE).unwrap(), Some(confirmed));
    assert_eq!(topics(&client), vec![(topic(5), "general".into())]);
}

/// Builds the owner's `q` counterexample on a Hub whose `seq` order is the live
/// one, then syncs one client through the frontier exchange.
fn owner_counterexample() -> (Core, NodeId, NodeId, NodeId, NodeId) {
    owner_counterexample_at(1_700_000_000_000)
}

/// [`owner_counterexample`] synced into a client whose clock reads `now`.
fn owner_counterexample_at(now: i64) -> (Core, NodeId, NodeId, NodeId, NodeId) {
    let hub = StreamHub::new();
    let general = topic(0x71);
    let carved = topic(0x72);

    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let x = hub.post(wire(vec![a], 2, "x"));
    let m = hub.post(wire(vec![a], 3, "m"));
    // Carve `m` out of `general` into `c` — sequenced *before* `q` is posted.
    hub.name(naming_op(
        None,
        2_000,
        NamingOpKind::Name {
            topic_id: carved,
            tops: vec![m],
            slug: "c".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    // `q` merges `m` (now home in `c`) with `x` (still in `general`). The live
    // admission records the continuing side: the parent still in the target
    // topic, which is `x`.
    let q = hub.post_merge(wire(vec![m, x], 4, "q"), x);

    let mut client = core_at(now);
    client.sync(&hub).expect("frontier sync");
    (client, a, m, x, q)
}

// r[verify req-dag-13]
#[test]
fn the_frontier_path_reproduces_the_live_interleaving_not_nodes_first() {
    let (client, _a, m, x, q) = owner_counterexample();
    let general = topic(0x71);
    let carved = topic(0x72);

    let state = client.cache().space_state(SPACE).expect("state");
    let home = passband_dag::ownership::resolve(&state);
    assert_eq!(
        topics(&client),
        vec![(general, "general".to_owned()), (carved, "c".to_owned())],
        "the frontier reply opened both topics"
    );
    assert_eq!(
        home.home_of(&q),
        Some(general),
        "the frontier rebuild must not drag q into the carved topic: the Hub \
         sequenced this post after the carve ran"
    );
    assert_eq!(
        state.merge_homes.get(&q),
        Some(&x),
        "and it keeps the anchor the Hub recorded, not one a nodes-first replay \
         would have invented ({m:?} is the parent the carve took away)"
    );
}

// r[verify req-dag-13]
#[test]
fn a_same_topic_merge_needs_no_explicit_anchor() {
    let hub = StreamHub::new();
    let general = topic(0x71);
    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let x = hub.post(wire(vec![a], 2, "x"));
    let m = hub.post(wire(vec![a], 3, "m"));
    let q = hub.post(wire(vec![m, x], 4, "q"));

    let mut client = core();
    client.sync(&hub).expect("frontier sync");
    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(general),
        "parents sharing a home need no anchor"
    );
}

// r[verify req-dag-04]
#[test]
fn a_later_split_moves_the_live_anchor_and_unname_returns_to_the_new_home() {
    // #227 finding 1, the later-split case: the Hub's own oracle
    // (`naming_anchors_live_split_moves_while_admission_history_stays`) says a
    // later carve that splits a node's parents again moves the *live* anchor
    // from the admission anchor `x` to the new parent `m`. A Core read that
    // substitutes admission history for the live projection returns `x` and
    // sends `Unname` to the wrong topic.
    let hub = StreamHub::new();
    let general = topic(0x71);
    let carved = topic(0x72);
    let split = topic(0x74);

    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let x = hub.post(wire(vec![a], 2, "x"));
    let m = hub.post(wire(vec![a], 3, "m"));
    hub.name(naming_op(
        None,
        2_000,
        NamingOpKind::Name {
            topic_id: carved,
            tops: vec![m],
            slug: "c".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    // q = merge(m, x), admitted continuing through x (home general).
    let q = hub.post_merge(wire(vec![m, x], 4, "q"), x);
    // Unname(c) reunites m with x, which prunes q's projection row (REQ-DAG-04).
    hub.name(naming_op(
        None,
        3_000,
        NamingOpKind::Unname { topic_id: carved },
    ));
    // A later carve of m splits q's parents again, outside the run: RFC 001 §3.4
    // records signed parents[0] = m as the live anchor.
    hub.name(naming_op(
        None,
        4_000,
        NamingOpKind::Name {
            topic_id: split,
            tops: vec![m],
            slug: "split".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));

    let mut client = core();
    client.sync(&hub).expect("frontier sync");
    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        state.merge_homes.get(&q),
        Some(&m),
        "the live anchor moved to the new parent m; admission history stays x"
    );
    // The live anchor (in `space_state` and the stored projection) must be m:
    // the projection is a derived row, not the admission history a rebuild reads.
    let stored = client.cache().stored_state(SPACE).expect("rows");
    assert_eq!(
        stored.merge_homes.get(&q),
        Some(&m),
        "the stored projection holds the new parent m, not the admission anchor x"
    );
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(split),
        "q lives in the new split topic"
    );

    // The live table says m, and `Unname(split)` must send the run back to
    // general (where m now lives), not to the stale anchor x's home.
    let mut probe = state.clone();
    let seats =
        passband_dag::ops::dissolve_destinations(&probe, split).expect("dissolve destinations");
    assert_eq!(
        seats.get(&m).map(|seat| seat.destination),
        Some(general),
        "m returns to general"
    );
    passband_dag::unname(&mut probe, split).expect("unname succeeds");
    assert_eq!(
        passband_dag::ownership::resolve(&probe).home_of(&q),
        Some(general),
        "Unname(split) dissolves q back to general through its live anchor m"
    );
}

// r[verify req-dag-04]
// r[verify req-dag-13]
#[test]
fn a_mixed_carve_created_and_admission_anchor_keeps_every_split_record() {
    // #227 finding 1, second clause: `space_state` used to load admission
    // anchors wholesale and fall back to the stored projection *only* when that
    // whole map was empty. A carve-created anchor is projection-only (not an
    // admission record), so as soon as one admission anchor existed the
    // projection was dropped and the carve-created node became
    // `SplitWithoutMergeHome`.
    //
    // Fixture: `q = merge(m, x)` is admitted while both parents share general —
    // no admission anchor. `Name(d, [q])` carves q into d; then `Name(s, [m])`
    // carves m into s, splitting q's parents while q is an origin of d. The
    // carve records a projection-only anchor q -> m (`parents[0]`, RFC 001
    // §3.4). Then `r = merge(m, x)` is admitted (m in s, x in general, target
    // general owns x), so the Hub records an admission anchor r -> x. That one
    // admission row used to hide q's projection anchor.
    let hub = StreamHub::new();
    let general = topic(0x71);
    let d_topic = topic(0x73);
    let s_topic = topic(0x74);

    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let x = hub.post(wire(vec![a], 2, "x"));
    let m = hub.post(wire(vec![a], 3, "m"));
    // Same-topic merge: no admission anchor.
    let q = hub.post(wire(vec![m, x], 4, "q"));
    // Carve q (and any in-topic descendants it has) into d.
    hub.name(naming_op(
        None,
        2_000,
        NamingOpKind::Name {
            topic_id: d_topic,
            tops: vec![q],
            slug: "d".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    // Carve m into s: q's parents now split, so the carve records q -> m.
    hub.name(naming_op(
        None,
        3_000,
        NamingOpKind::Name {
            topic_id: s_topic,
            tops: vec![m],
            slug: "s".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    // A second merge admitted after the split: m is in s, x in general, so the
    // target topic (general) owns x and the Hub records the admission anchor
    // r -> x in dag_node_merge_anchors.
    let r = hub.post_merge(wire(vec![m, x], 5, "r"), x);

    let mut client = core();
    client.sync(&hub).expect("frontier sync");

    let state = client.cache().space_state(SPACE).expect("state");
    let resolution = passband_dag::ownership::resolve_with_defects(&state);
    assert!(
        resolution.is_clean(),
        "a mixed admission + carve-created anchor history must resolve cleanly: {:?}",
        resolution.defects
    );
    assert_eq!(
        resolution.ownership.home_of(&q),
        Some(d_topic),
        "q (carve-created anchor m) stays in d"
    );
    assert_eq!(
        resolution.ownership.home_of(&r),
        Some(general),
        "r (admission anchor x) stays in general"
    );
    assert_eq!(
        state.merge_homes.get(&q),
        Some(&m),
        "the projection keeps the carve-created anchor for q"
    );
    assert_eq!(
        state.merge_homes.get(&r),
        Some(&x),
        "and the admission anchor for r"
    );
}

// r[verify req-dag-13]
#[test]
fn a_later_op_does_not_depend_on_admission_anchors_overriding_the_projection() {
    // #227 finding 5: the ordering test must discriminate an ordering-only
    // failure. Assert the stored projection *and* the resolver's placement after
    // a later valid op, with admission anchors staged but never substituted for
    // the projection.
    let (mut client, _a, m, x, q) = owner_counterexample();
    let general = topic(0x71);

    let mut later = passband_core::sync::FrameLog::new(SPACE);
    later.push(Frame::NamingOp(common::naming_op(
        None,
        5_000,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "lobby".to_owned(),
        },
    )));
    later.seqs = Some(vec![99]);
    passband_core::sync::apply_log(client.cache_mut(), &later).expect("rename");

    let stored = client.cache().stored_state(SPACE).expect("rows");
    assert_eq!(
        stored.merge_homes.get(&q),
        Some(&x),
        "the live projection holds the admission anchor x, not m"
    );
    assert_ne!(
        stored.merge_homes.get(&q),
        Some(&m),
        "the earlier carve's candidate anchor m must not be recorded as the live merge home"
    );
    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(general),
        "a later op keeps q home in general"
    );
}

// r[verify req-dag-13]
#[test]
fn a_second_unname_folded_later_agrees_with_a_full_replay() {
    // #227 finding 5: the round-5 test from wip/t_5e7d8b22-round5 that never
    // landed in #225's tree. Two actors unname the same topic; the second arrives
    // in a later delta, so the client must reach the same rows a full replay
    // reaches instead of parking the repeat as waiting.
    let hub = StreamHub::new();
    let general = topic(0x71);
    let branch = topic(0x72);
    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let b = hub.post(wire(vec![a], 2, "b"));
    let mut client = core();
    client.sync(&hub).expect("frontier sync");

    let mut first = passband_core::sync::FrameLog::new(SPACE);
    first.seqs = Some(vec![4, 5]);
    first.frames = vec![
        Frame::NamingOp(common::naming_op(
            None,
            2_000,
            NamingOpKind::Name {
                topic_id: branch,
                tops: vec![b],
                slug: "brand".to_owned(),
                default_lens: LensKind::Stream,
            },
        )),
        Frame::NamingOp(common::naming_op(
            None,
            3_000,
            NamingOpKind::Unname { topic_id: branch },
        )),
    ];
    passband_core::sync::apply_log(client.cache_mut(), &first).expect("first unname");

    let mut second = passband_core::sync::FrameLog::new(SPACE);
    second.seqs = Some(vec![6]);
    second.frames = vec![Frame::NamingOp(common::naming_op(
        None,
        4_000,
        NamingOpKind::Unname { topic_id: branch },
    ))];
    let outcome =
        passband_core::sync::apply_log(client.cache_mut(), &second).expect("second unname");
    assert_eq!(
        outcome.skipped_ops, 1,
        "an effect-free repeat is settled, not waiting for a prerequisite"
    );
    assert_eq!(client.cache().unapplied_op_count(SPACE).unwrap(), 0);

    let folded = client.cache().snapshot(SPACE).expect("snapshot");
    client
        .cache_mut()
        .retry_unapplied_ops(SPACE)
        .expect("full replay");
    assert_eq!(
        client.cache().snapshot(SPACE).expect("snapshot after"),
        folded,
        "a full replay disagrees with the fold"
    );
}

// r[verify req-dag-13]
// r[verify req-syn-02]
#[test]
fn a_truncated_frontier_stream_is_a_protocol_error_not_a_sync() {
    // #227 finding 4: the engine used to trust any nonempty `reply.stream`,
    // ignoring the three lists the reply also carries. A repeatedly truncated
    // stream inserted its subset, then looked like duplicates, ended the loop on
    // `progress == 0`, and persisted the Hub cursor over missing history.
    struct TruncatingHub {
        inner: StreamHub,
        keep: usize,
    }
    impl HubTransport for TruncatingHub {
        fn origin(&self) -> Option<String> {
            self.inner.origin()
        }
        fn plan_sync(
            &self,
            space: SpaceId,
            cursor: Option<StreamCursor>,
        ) -> Result<SyncReply, TransportError> {
            self.inner.plan_sync(space, cursor)
        }
        fn frontier(
            &self,
            space: SpaceId,
            request: &FrontierRequest,
        ) -> Result<FrontierReply, TransportError> {
            let mut reply = self.inner.frontier(space, request)?;
            reply.stream.truncate(self.keep);
            Ok(reply)
        }
        fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
            self.inner.submit(post)
        }
    }

    let hub = StreamHub::new();
    let general = topic(0x71);
    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let _b = hub.post(wire(vec![a], 2, "b"));
    let truncated = TruncatingHub {
        inner: hub,
        keep: 1,
    };

    let mut client = core();
    let error = client
        .sync_space(&truncated, SPACE)
        .expect_err("a truncated positional stream must be refused");
    assert!(
        matches!(
            error,
            passband_core::CoreError::Transport(TransportError::Protocol(_))
        ),
        "expected a protocol error, got {error:?}"
    );
    assert_eq!(
        client.cache().cursor(SPACE).expect("cursor read"),
        None,
        "a refused reply must not persist the Hub cursor"
    );
    assert!(
        client
            .cache()
            .space_state(SPACE)
            .expect("state")
            .topics
            .is_empty(),
        "a refused reply must not apply any of its frames"
    );
}

// r[verify req-dag-13]
#[test]
fn a_frontier_stream_with_a_duplicate_position_is_a_protocol_error() {
    struct DuplicatingHub(StreamHub);
    impl HubTransport for DuplicatingHub {
        fn origin(&self) -> Option<String> {
            self.0.origin()
        }
        fn plan_sync(
            &self,
            space: SpaceId,
            cursor: Option<StreamCursor>,
        ) -> Result<SyncReply, TransportError> {
            self.0.plan_sync(space, cursor)
        }
        fn frontier(
            &self,
            space: SpaceId,
            request: &FrontierRequest,
        ) -> Result<FrontierReply, TransportError> {
            let mut reply = self.0.frontier(space, request)?;
            let dup = reply.stream[0].clone();
            reply.stream.push(dup);
            Ok(reply)
        }
        fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
            self.0.submit(post)
        }
    }
    let hub = StreamHub::new();
    let a = hub.post(wire(vec![], 1, "a"));
    let _ = a;
    let mut client = core();
    let error = client
        .sync_space(&DuplicatingHub(hub), SPACE)
        .expect_err("duplicate positions must be refused");
    assert!(
        matches!(
            error,
            passband_core::CoreError::Transport(TransportError::Protocol(_))
        ),
        "got {error:?}"
    );
}

// r[verify req-dag-13]
#[test]
fn a_frontier_stream_missing_a_listed_naming_op_is_a_protocol_error() {
    struct DropOpHub(StreamHub);
    impl HubTransport for DropOpHub {
        fn origin(&self) -> Option<String> {
            self.0.origin()
        }
        fn plan_sync(
            &self,
            space: SpaceId,
            cursor: Option<StreamCursor>,
        ) -> Result<SyncReply, TransportError> {
            self.0.plan_sync(space, cursor)
        }
        fn frontier(
            &self,
            space: SpaceId,
            request: &FrontierRequest,
        ) -> Result<FrontierReply, TransportError> {
            let mut reply = self.0.frontier(space, request)?;
            reply
                .stream
                .retain(|entry| !matches!(entry.frame, Frame::NamingOp(_)));
            Ok(reply)
        }
        fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
            self.0.submit(post)
        }
    }
    let hub = StreamHub::new();
    let general = topic(0x71);
    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let mut client = core();
    let error = client
        .sync_space(&DropOpHub(hub), SPACE)
        .expect_err("a stream missing a listed op must be refused");
    assert!(
        matches!(
            error,
            passband_core::CoreError::Transport(TransportError::Protocol(_))
        ),
        "got {error:?}"
    );
    assert_eq!(client.cache().cursor(SPACE).expect("cursor read"), None);
}

// r[verify req-dag-13]
#[test]
fn a_frontier_stream_with_non_monotonic_positions_is_a_protocol_error() {
    // #227 finding 4, review round 1: sorting a copy of the stream before
    // validating accepted a reversed reply as a successful `SpaceSync` and
    // persisted the Hub cursor. Positions must arrive strictly increasing, in
    // stream order; a non-monotonic reply is a protocol error before any sort.
    struct ReversingHub(StreamHub);
    impl HubTransport for ReversingHub {
        fn origin(&self) -> Option<String> {
            self.0.origin()
        }
        fn plan_sync(
            &self,
            space: SpaceId,
            cursor: Option<StreamCursor>,
        ) -> Result<SyncReply, TransportError> {
            self.0.plan_sync(space, cursor)
        }
        fn frontier(
            &self,
            space: SpaceId,
            request: &FrontierRequest,
        ) -> Result<FrontierReply, TransportError> {
            let mut reply = self.0.frontier(space, request)?;
            reply.stream.reverse();
            assert!(reply.stream.len() >= 2, "need at least two positions");
            Ok(reply)
        }
        fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
            self.0.submit(post)
        }
    }

    let hub = StreamHub::new();
    let general = topic(0x71);
    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let _b = hub.post(wire(vec![a], 2, "b"));

    let mut client = core();
    let error = client
        .sync_space(&ReversingHub(hub), SPACE)
        .expect_err("a reversed positional stream must be refused");
    assert!(
        matches!(
            error,
            passband_core::CoreError::Transport(TransportError::Protocol(_))
        ),
        "expected a protocol error, got {error:?}"
    );
    assert_eq!(
        client.cache().cursor(SPACE).expect("cursor read"),
        None,
        "a non-monotonic reply must not persist the Hub cursor"
    );
    assert!(
        client
            .cache()
            .space_state(SPACE)
            .expect("state")
            .topics
            .is_empty(),
        "a non-monotonic reply must not apply any of its frames"
    );
}

// r[verify req-dag-13]
#[test]
fn a_frontier_stream_duplicating_a_frame_at_a_fresh_position_is_a_protocol_error() {
    // #227 finding 4, review round 1: a second copy of the root at a fresh
    // increasing `seq`, with a duplicate `missing_from_client` entry, passed
    // length-plus-contains validation and persisted `(epoch 7, seq 4)`.
    // Frame identity must be unique across the stream and the lists must be an
    // exact multiset of the stream.
    struct DupFrameHub(StreamHub);
    impl HubTransport for DupFrameHub {
        fn origin(&self) -> Option<String> {
            self.0.origin()
        }
        fn plan_sync(
            &self,
            space: SpaceId,
            cursor: Option<StreamCursor>,
        ) -> Result<SyncReply, TransportError> {
            self.0.plan_sync(space, cursor)
        }
        fn frontier(
            &self,
            space: SpaceId,
            request: &FrontierRequest,
        ) -> Result<FrontierReply, TransportError> {
            let mut reply = self.0.frontier(space, request)?;
            let next_seq = reply
                .stream
                .iter()
                .map(|entry| entry.seq)
                .max()
                .unwrap_or(0)
                + 1;
            let first = reply.stream[0].clone();
            assert!(matches!(first.frame, Frame::Node(_)));
            if let Frame::Node(ref duplicate) = first.frame {
                reply.missing_from_client.push(duplicate.clone());
            }
            reply.stream.push(FrontierFrame {
                seq: next_seq,
                frame: first.frame,
            });
            Ok(reply)
        }
        fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
            self.0.submit(post)
        }
    }

    let hub = StreamHub::new();
    let general = topic(0x71);
    let a = hub.post(wire(vec![], 1, "a"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: a,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    let _b = hub.post(wire(vec![a], 2, "b"));

    let mut client = core();
    let error = client
        .sync_space(&DupFrameHub(hub), SPACE)
        .expect_err("a duplicated frame at a fresh position must be refused");
    assert!(
        matches!(
            error,
            passband_core::CoreError::Transport(TransportError::Protocol(_))
        ),
        "expected a protocol error, got {error:?}"
    );
    assert_eq!(
        client.cache().cursor(SPACE).expect("cursor read"),
        None,
        "a duplicate-frame reply must not persist the Hub cursor"
    );
    assert!(
        client
            .cache()
            .space_state(SPACE)
            .expect("state")
            .topics
            .is_empty(),
        "a duplicate-frame reply must not apply any of its frames"
    );
}
