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
    SyncReply, TransportError, frontier_frames,
};
use passband_core::{Core, Environment, Ingest, NamingOrder, NodeSigner, SpaceConfig, SyncPath};
use passband_proto::{
    Frame, LensKind, MessagePayload, NamingOpKind, Node, NodeId, NodeKind, NodePayload,
    PROTOCOL_VERSION, PrincipalId, Signature, SignedNamingOp, SpaceId, SpaceVisibility,
    StreamCursor, TopicId, WireNode, canonical_cbor, node_id, payload_digest,
};

const ME: PrincipalId = PrincipalId([0x44; 32]);
const OTHER: PrincipalId = PrincipalId([0x55; 32]);

struct TestSigner(PrincipalId);

impl NodeSigner for TestSigner {
    fn author(&self) -> PrincipalId {
        self.0
    }
    fn device_seq(&self) -> u32 {
        1
    }
    fn sign(&self, message: &[u8]) -> Result<Signature, String> {
        Ok(Signature::Ed25519(noise::<64>(message)))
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

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn noise<const N: usize>(seed: &[u8]) -> [u8; N] {
    let mut state = seed.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    });
    let mut out = [0_u8; N];
    for chunk in out.chunks_mut(8) {
        let word = splitmix(&mut state).to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
    out
}

fn payload(body: &str) -> Vec<u8> {
    canonical_cbor(&NodePayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: Vec::new(),
        cross_posts: Vec::new(),
        attachments: Vec::new(),
        emote_refs: Vec::new(),
    }))
}

fn wire(parents: Vec<NodeId>, nonce: u8, body: &str) -> WireNode {
    let payload = payload(body);
    let mut envelope = Node {
        version: PROTOCOL_VERSION,
        space_id: SPACE,
        parents,
        author: OTHER,
        device_seq: 1,
        authored_at_ms: 1_700_000_000_000 + i64::from(nonce),
        kind: NodeKind::Message,
        target: None,
        payload_digest: payload_digest(&payload),
        payload_len: u32::try_from(payload.len()).expect("small"),
        client_nonce: [nonce; 16],
        signature: Signature::Ed25519([0; 64]),
    };
    envelope.signature = Signature::Ed25519(noise::<64>(&node_id(&envelope).0));
    WireNode {
        envelope,
        payload: Some(payload),
    }
}

/// A Hub that keeps one interleaved log — nodes and naming ops at their shared
/// `seq` — and answers a frontier exchange from it.
///
/// The reply is exposed through the transport as a single ordered frame batch,
/// which is what the Hub's `dag_nodes` + `space_events` at their shared counter
/// actually is.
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
                _ => unreachable!("a Hub stream carries only nodes and naming ops"),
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
        Arc::new(TestSigner(ME)),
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
    core
}

fn topics(core: &Core) -> Vec<(TopicId, String)> {
    let mut rows = core.topics(SPACE).expect("topics");
    rows.sort();
    rows
}

/// Builds the owner's `q` counterexample on a Hub whose `seq` order is the live
/// one, then syncs one client through the frontier exchange.
///
/// The Hub writes in exactly this order, so its state *is* the reference for
/// what a rebuild has to reproduce.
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
    let q = hub.post(wire(vec![m, x], 4, "in-topic reply"));
    let mut client = core();
    client.sync(&hub).expect("frontier sync");
    assert!(client.cache().can_replay_as_stream(SPACE).expect("stream"));
    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(general)
    );
}

// r[verify req-dag-13]
#[test]
fn a_frontier_sync_takes_the_frontier_path() {
    // Guards the test above: if the engine stopped taking the frontier shape,
    // `home(q)` could be right for a reason this suite does not claim to test.
    let hub = StreamHub::new();
    let mut client = core();
    let result = client.sync(&hub).expect("sync");
    assert_eq!(result.spaces[0].path, SyncPath::FrontierDiff);
}

// r[verify req-dag-13]
#[test]
fn a_frontier_reply_with_positions_is_applied_in_the_hubs_order() {
    // Structural guard on the transport seam. The engine can only reproduce the
    // live interleaving if the reply hands it over: `frontier_frames` must
    // return the Hub's `seq` order for a reply that carries positions, and say
    // so, instead of flattening two lists into "nodes, then ops".
    let hub = StreamHub::new();
    let a = hub.post(wire(vec![], 1, "a"));
    let general = topic(0x71);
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

    let reply = hub
        .frontier(SPACE, &FrontierRequest::default())
        .expect("frontier");
    let (frames, ordered) = frontier_frames(&reply);
    assert!(ordered, "a reply with positions is a stream");
    // Node, op, node — the interleaving. A two-list reply would be node, node,
    // op, which is the recovery shape and places `b` as if the topic already
    // existed when it was posted.
    let labels: Vec<&str> = frames
        .iter()
        .map(|frame| match frame {
            Frame::Node(_) => "node",
            Frame::NamingOp(_) => "op",
            _ => "other",
        })
        .collect();
    assert_eq!(
        labels,
        vec!["node", "op", "node"],
        "the reply is applied at the positions the Hub minted, got {labels:?}"
    );
    assert!(
        reply
            .stream
            .windows(2)
            .all(|pair| pair[0].seq < pair[1].seq),
        "positions are strictly increasing"
    );
    let _ = b;
}

// r[verify req-dag-13]
#[test]
fn a_later_op_does_not_replay_an_earlier_carve_over_a_cached_merge() {
    // Finding 1 on #131 round 3: the client rebuilt its whole naming log over the
    // **final** node set on every new op, so once `q` was cached a later valid op
    // reapplied the earlier `Name([m])` and the carve's descendant closure could
    // move `q`. The frontier test above cannot see that, because `apply_log`
    // installs the admission anchors after the frames.
    //
    // What this test establishes, precisely: syncing `q` and then applying another
    // valid op leaves `q` home in `general` with anchor `x`. That is the required
    // behaviour, and the interleaved replayer is what the cache now uses.
    //
    // Use an accepted rename so that a skipped op cannot mask stale rows.
    let (mut client, _, _, x, q) = owner_counterexample();
    let general = topic(0x71);

    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(general),
        "precondition: the first sync placed q correctly"
    );

    let mut later = passband_core::sync::FrameLog::new(SPACE);
    later.push(Frame::NamingOp(common::naming_op(
        None,
        5_000,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "lobby".to_owned(),
        },
    )));
    later.frame_seqs = vec![99];
    let outcome = passband_core::sync::apply_log(client.cache_mut(), &later).expect("rename");
    assert_eq!(outcome.naming_ops, 1);

    let state = client.cache().space_state(SPACE).expect("state");
    let home = passband_dag::ownership::resolve(&state);
    assert_eq!(
        home.home_of(&q),
        Some(general),
        "a later op must not move q out of general: the carve that took m away \
         ran before q was posted, and the cache knows where q sits in that stream"
    );
    assert_eq!(
        state.merge_homes.get(&q),
        Some(&x),
        "and q's anchor is still x, not the parent the carve took away"
    );
    assert!(topics(&client).contains(&(general, "lobby".to_owned())));
}

// r[verify req-dag-13]
#[test]
fn a_later_op_still_places_a_merge_whose_anchor_the_partition_pruned() {
    // The client half of finding 4 on #131 round 3, in the form where it is
    // observable from the cache.
    //
    // `q` merges `m` (carved into `c`) with `x` (still in `general`), so it is
    // admitted continuing through `x`. `d` is then carved from `[q]`, and only
    // afterwards does `Unname(c)` reunite `m` with `x`. That prunes `q`'s row
    // from the Layer 2 `merge_homes` projection (`REQ-DAG-04`): correct for a
    // live read, but `q`'s own earlier stream position still needs the anchor.
    // A replay that reads anchors from the pruned projection cannot place `q`,
    // skips `Name(d,[q])`, and the topic disappears on the next op.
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
    let q = hub.post_merge(wire(vec![m, x], 4, "q"), x);
    hub.name(naming_op(
        None,
        3_000,
        NamingOpKind::Name {
            topic_id: split,
            tops: vec![q],
            slug: "d".to_owned(),
            default_lens: LensKind::Stream,
        },
    ));
    hub.name(naming_op(
        None,
        4_000,
        NamingOpKind::Unname { topic_id: carved },
    ));

    let mut client = core();
    client.sync(&hub).expect("frontier sync");
    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(split),
        "precondition: the sync reproduced the Hub, with q carved into d"
    );

    let snapshot = client.cache().stored_state(SPACE).expect("fresh snapshot");
    assert!(
        !snapshot.merge_homes.contains_key(&q),
        "stale anchor after sync"
    );

    // A later op that touches nothing about `q`: the next replay must still
    // find the anchor `q` was admitted with.
    let mut later = passband_core::sync::FrameLog::new(SPACE);
    later.push(Frame::NamingOp(common::naming_op(
        None,
        5_000,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "lobby".to_owned(),
        },
    )));
    later.frame_seqs = vec![99];
    passband_core::sync::apply_log(client.cache_mut(), &later).expect("apply the later op");
    // A second rewrite must still find the anchor outside the pruned projection.
    let mut later = passband_core::sync::FrameLog::new(SPACE);
    later.push(Frame::NamingOp(common::naming_op(
        None,
        6_000,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "hall".to_owned(),
        },
    )));
    later.frame_seqs = vec![100];
    passband_core::sync::apply_log(client.cache_mut(), &later).expect("apply the second op");

    // The Layer 2 projection has legitimately dropped `q`'s row by now: both its
    // parents are back in `general`.
    assert_eq!(
        client
            .cache()
            .stored_state(SPACE)
            .expect("rows")
            .merge_homes
            .get(&q),
        None,
        "precondition: the partition pruned q's anchor (REQ-DAG-04)"
    );
    // Reading only the pruned projection would defer q at its post position.
    assert!(
        client
            .cache()
            .can_replay_as_stream(SPACE)
            .expect("stream check"),
        "a pruned Layer 2 anchor must not cost the cache its stream order"
    );

    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        topics(&client),
        vec![(general, "hall".to_owned()), (split, "d".to_owned())],
        "the later op applied and d survived it"
    );
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(split),
        "q stays carved into d: its admitted anchor x is history, not projection"
    );
    let _ = (m, x);
}

// r[verify req-syn-10]
#[test]
fn a_healed_frontier_applies_a_waiting_create_before_the_next_carve() {
    let hub = StreamHub::new();
    let root = wire(vec![], 1, "a");
    let a = node_id(&root.envelope);
    hub.name(common::create_topic_op(topic(1), a, 2_000));
    hub.post(root);
    let b = hub.post(wire(vec![a], 2, "b"));
    hub.name(naming_op(
        None,
        1_000,
        NamingOpKind::Name {
            topic_id: topic(2),
            tops: vec![b],
            slug: "branch".into(),
            default_lens: LensKind::Stream,
        },
    ));
    let mut client = core();
    client.sync(&hub).unwrap();
    let state = client.cache().stored_state(SPACE).unwrap();
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&b),
        Some(topic(2))
    );
    assert!(client.cache().can_replay_as_stream(SPACE).unwrap());
}

#[test]
fn a_partial_native_frontier_keeps_sparse_positions() {
    let hub = StreamHub::new();
    let root = hub.post(wire(vec![], 1, "root"));
    hub.name(common::create_topic_op(topic(1), root, 1_000));
    let mut reply = hub.frontier(SPACE, &FrontierRequest::default()).unwrap();
    reply.stream[0].seq = 17;
    reply.stream[1].seq = 81;
    reply.current.seq = 93;
    let (_, ordered, positions) = passband_core::transport::frontier_frames_with_seqs(&reply);
    assert!(ordered);
    assert_eq!(positions, vec![17, 81]);
}

fn positioned_branch() -> (Core, NodeId) {
    let mut client = core();
    let root = wire(vec![], 1, "root");
    let a = node_id(&root.envelope);
    let reply = wire(vec![a], 2, "branch");
    let b = node_id(&reply.envelope);
    let mut log = passband_core::FrameLog::new(SPACE);
    log.start_seq = Some(1);
    log.frames = vec![
        Frame::Node(root),
        Frame::NamingOp(common::create_topic_op(topic(1), a, 1_000)),
        Frame::Node(reply),
    ];
    passband_core::sync::apply_log(client.cache_mut(), &log).unwrap();
    (client, b)
}

// r[verify req-dag-13]
#[test]
fn a_final_node_position_alone_reprojects_the_partition_atomically() {
    let (mut client, b) = positioned_branch();
    let cache = client.cache_mut();
    let reply = wire(vec![b], 3, "leaf");
    let c = node_id(&reply.envelope);
    cache.ingest_node(&reply).unwrap();
    // Recovery moves c while it is still home, then carves b and c together.
    // Hub order carves first, then moves c back out.
    let carve = common::name_op(topic(2), vec![b], 3_000);
    let back = naming_op(
        None,
        2_000,
        NamingOpKind::Move {
            tops: vec![c],
            dest_topic: topic(1),
        },
    );
    cache
        .ingest_naming_op_at(&carve, NamingOrder::Recovery, Some(5))
        .unwrap();
    cache
        .ingest_naming_op_at(&back, NamingOrder::Stream, Some(6))
        .unwrap();
    assert_eq!(cache.unapplied_op_count(SPACE).unwrap(), 0);
    assert_eq!(cache.ownership(SPACE).unwrap().home_of(&c), Some(topic(2)));
    let aborted = cache.atomically(|cache| {
        assert_eq!(
            cache.ingest_node_at(&reply, Some(4))?,
            Ingest::AlreadyPresent
        );
        assert_eq!(cache.ownership(SPACE)?.home_of(&c), Some(topic(1)));
        Err::<(), _>(passband_core::CoreError::Corrupt("abort batch".into()))
    });
    assert!(aborted.is_err());
    assert!(!cache.can_replay_as_stream(SPACE).unwrap());
    assert_eq!(cache.ownership(SPACE).unwrap().home_of(&c), Some(topic(2)));
    for _ in 0..2 {
        assert_eq!(
            cache.ingest_node_at(&reply, Some(4)).unwrap(),
            Ingest::AlreadyPresent
        );
        assert!(cache.can_replay_as_stream(SPACE).unwrap());
        assert_eq!(cache.ownership(SPACE).unwrap().home_of(&c), Some(topic(1)));
        assert_eq!(cache.ownership(SPACE).unwrap().home_of(&b), Some(topic(2)));
    }
}

// r[verify req-dag-13]
#[test]
fn authoritative_positions_reverse_both_name_flags_and_the_winner() {
    let (mut client, b) = positioned_branch();
    let cache = client.cache_mut();
    let early = common::name_op(topic(2), vec![b], 2_000);
    let first = common::name_op(topic(3), vec![b], 3_000);
    cache
        .ingest_naming_op(&early, NamingOrder::Recovery)
        .unwrap();
    assert_eq!(
        cache
            .ingest_naming_op_at(&first, NamingOrder::Stream, Some(4))
            .unwrap(),
        Ingest::Skipped
    );
    assert_eq!(cache.ownership(SPACE).unwrap().home_of(&b), Some(topic(2)));
    assert_eq!(cache.unapplied_op_count(SPACE).unwrap(), 1);
    cache
        .ingest_naming_op_at(&early, NamingOrder::Stream, Some(5))
        .unwrap();
    assert_eq!(cache.ownership(SPACE).unwrap().home_of(&b), Some(topic(3)));
    assert_eq!(cache.unapplied_op_count(SPACE).unwrap(), 1);
    assert_eq!(
        cache.ingest_naming_op(&first, NamingOrder::Stream).unwrap(),
        Ingest::AlreadyPresent
    );
    assert_eq!(
        cache.ingest_naming_op(&early, NamingOrder::Stream).unwrap(),
        Ingest::Skipped
    );
    assert_eq!(cache.retry_unapplied_ops(SPACE).unwrap(), 0);
}

// r[verify req-dag-13]
#[test]
fn a_fresh_earlier_name_displaces_the_previous_winner() {
    let (mut client, b) = positioned_branch();
    let cache = client.cache_mut();
    let late = common::name_op(topic(2), vec![b], 2_000);
    let first = common::name_op(topic(3), vec![b], 3_000);
    cache
        .ingest_naming_op_at(&late, NamingOrder::Stream, Some(5))
        .unwrap();
    cache
        .ingest_naming_op_at(&first, NamingOrder::Stream, Some(4))
        .unwrap();
    assert_eq!(cache.ownership(SPACE).unwrap().home_of(&b), Some(topic(3)));
    assert_eq!(cache.unapplied_op_count(SPACE).unwrap(), 1);
    assert_eq!(
        cache.ingest_naming_op(&late, NamingOrder::Stream).unwrap(),
        Ingest::Skipped
    );
    // Even a refused fresh recovery op changes which order is available.
    let refused = common::name_op(topic(4), vec![b], 4_000);
    assert_eq!(
        cache
            .ingest_naming_op(&refused, NamingOrder::Recovery)
            .unwrap(),
        Ingest::Skipped
    );
    assert_eq!(cache.ownership(SPACE).unwrap().home_of(&b), Some(topic(2)));
    assert_eq!(cache.unapplied_op_count(SPACE).unwrap(), 2);
}

// r[verify req-syn-10]
#[test]
fn a_healed_unname_counts_as_applied_in_the_same_batch() {
    let (mut client, b) = positioned_branch();
    let cache = client.cache_mut();
    let mut log = passband_core::FrameLog::new(SPACE);
    log.start_seq = Some(4);
    log.frames = vec![
        Frame::NamingOp(naming_op(
            None,
            3_000,
            NamingOpKind::Unname { topic_id: topic(2) },
        )),
        Frame::NamingOp(common::name_op(topic(2), vec![b], 2_000)),
    ];
    let outcome = passband_core::sync::apply_log(cache, &log).unwrap();
    assert_eq!(cache.ownership(SPACE).unwrap().home_of(&b), Some(topic(1)));
    assert_eq!(cache.unapplied_op_count(SPACE).unwrap(), 0);
    assert_eq!((outcome.naming_ops, outcome.skipped_ops), (2, 0));
    let mut retry = passband_core::FrameLog::new(SPACE);
    retry.push(log.frames[0].clone());
    let unname = passband_core::sync::apply_log(cache, &retry).unwrap();
    assert_eq!(
        (unname.naming_ops, unname.skipped_ops, unname.duplicates),
        (0, 0, 1)
    );
    let again = passband_core::sync::apply_log(cache, &log).unwrap();
    assert_eq!(
        (again.naming_ops, again.skipped_ops, again.duplicates),
        (0, 0, 2)
    );
}

#[test]
fn a_satisfied_rename_is_not_an_unapplied_conflict() {
    let (mut client, _) = positioned_branch();
    let cache = client.cache_mut();
    let same = naming_op(
        None,
        2_000,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "general".into(),
        },
    );
    cache
        .ingest_naming_op(&same, NamingOrder::Recovery)
        .unwrap();
    assert_eq!(cache.unapplied_op_count(SPACE).unwrap(), 0);
    assert_eq!(
        cache
            .ingest_naming_op_at(&same, NamingOrder::Stream, Some(4))
            .unwrap(),
        Ingest::AlreadyPresent
    );
    assert_eq!(cache.unapplied_op_count(SPACE).unwrap(), 0);
}

fn positioned_prefix() -> (Core, Frame) {
    let mut client = core();
    let root = wire(vec![], 1, "a");
    let create = common::create_topic_op(topic(1), node_id(&root.envelope), 1_000);
    let rename = |time, slug: &str| {
        Frame::NamingOp(naming_op(
            None,
            time,
            NamingOpKind::Rename {
                topic_id: topic(1),
                slug: slug.into(),
            },
        ))
    };
    let mut log = passband_core::FrameLog::new(SPACE);
    log.frames = vec![
        Frame::Node(root),
        Frame::NamingOp(create),
        rename(3_000, "newer"),
    ];
    log.frame_seqs = vec![17, 23, 41];
    passband_core::sync::apply_log(client.cache_mut(), &log).unwrap();
    (client, rename(2_000, "older"))
}

#[test]
fn first_unpositioned_op_uses_recovery_even_after_a_positioned_prefix() {
    let (mut client, frame) = positioned_prefix();
    let mut diff = passband_core::FrameLog::new(SPACE).unordered();
    diff.push(frame);
    passband_core::sync::apply_log(client.cache_mut(), &diff).unwrap();
    assert_eq!(topics(&client), vec![(topic(1), "newer".into())]);
    assert!(!client.cache().can_replay_as_stream(SPACE).unwrap());
}

#[test]
fn a_real_position_upgrades_an_already_cached_recovery_op() {
    let (mut client, frame) = positioned_prefix();
    let mut diff = passband_core::FrameLog::new(SPACE).unordered();
    diff.push(frame.clone());
    passband_core::sync::apply_log(client.cache_mut(), &diff).unwrap();
    let mut positioned = passband_core::FrameLog::new(SPACE);
    positioned.push(frame);
    positioned.frame_seqs = vec![81];
    passband_core::sync::apply_log(client.cache_mut(), &positioned).unwrap();
    assert!(client.cache().can_replay_as_stream(SPACE).unwrap());
    assert_eq!(topics(&client), vec![(topic(1), "older".into())]);
}

// ---------------------------------------------------------------------------
// One replay model (#131 round 5): a local op runs on top of the replayed
// stream, and admission anchors are replay input, never live Layer 2.
// ---------------------------------------------------------------------------

fn rows(client: &Core) -> passband_core::CacheSnapshot {
    client.cache().snapshot(SPACE).expect("snapshot")
}

/// Applies a local op and requires it to succeed. A failure must also leave
/// every stored row as it was, so that is checked before the result.
fn apply_local(client: &mut Core, op: NamingOpKind) {
    let before = rows(client);
    let result = client.apply_naming_op(SPACE, op);
    if let Err(error) = &result {
        assert_eq!(
            rows(client),
            before,
            "a local op that failed ({error}) must not commit any row"
        );
    }
    result.expect("the local op applies on top of the state the user saw");
    assert_eq!(client.cache().unapplied_op_count(SPACE).unwrap(), 0);
    // The apply may fold the op onto the stored rows. A replay from scratch of
    // the same inputs (Hub order, then the local tail) must agree with it.
    let folded = rows(client);
    client
        .cache_mut()
        .retry_unapplied_ops(SPACE)
        .expect("full replay");
    assert_eq!(
        rows(client),
        folded,
        "a full replay disagrees with the fold"
    );
}

// r[verify req-dag-13]
#[test]
fn a_skewed_local_rename_runs_after_the_name_it_follows() {
    // The device clock reads 1_500, earlier than the Hub-sequenced Name at
    // 2_000. The user renamed `c` after seeing it, so the op follows the
    // stream. Sorting it by timestamp would run it before `c` exists.
    let (mut client, ..) = owner_counterexample_at(1_500);
    let carved = topic(0x72);
    apply_local(
        &mut client,
        NamingOpKind::Rename {
            topic_id: carved,
            slug: "renamed".to_owned(),
        },
    );
    assert!(topics(&client).contains(&(carved, "renamed".to_owned())));
}

// r[verify req-dag-13]
#[test]
fn a_local_op_keeps_the_merge_the_positioned_stream_placed() {
    let (mut client, _, _, x, q) = owner_counterexample();
    let general = topic(0x71);
    apply_local(
        &mut client,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "lobby".to_owned(),
        },
    );
    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(general)
    );
    assert_eq!(state.merge_homes.get(&q), Some(&x));
}

// r[verify req-dag-04]
#[test]
fn an_admission_anchor_never_becomes_a_stale_live_row() {
    // An unpositioned archive: `q` was admitted through `x` while `m` sat in
    // `c`, and `Unname(c)` later reunited the parents. The anchor is history:
    // the live projection must not keep a split record for joined parents.
    let mut client = core();
    let general = topic(0x71);
    let carved = topic(0x72);
    let root = wire(vec![], 1, "a");
    let a = node_id(&root.envelope);
    let xw = wire(vec![a], 2, "x");
    let x = node_id(&xw.envelope);
    let mw = wire(vec![a], 3, "m");
    let m = node_id(&mw.envelope);
    let qw = wire(vec![m, x], 4, "q");
    let q = node_id(&qw.envelope);
    let mut log = passband_core::FrameLog::new(SPACE).unordered();
    log.frames = vec![
        Frame::Node(root),
        Frame::NamingOp(common::create_topic_op(general, a, 1_000)),
        Frame::Node(xw),
        Frame::Node(mw),
        Frame::NamingOp(common::name_op(carved, vec![m], 2_000)),
        Frame::Node(qw),
        Frame::NamingOp(naming_op(
            None,
            3_000,
            NamingOpKind::Unname { topic_id: carved },
        )),
    ];
    log.merge_anchors = vec![(q, x)];
    client.replay(&log).expect("archive");
    let stored = client.cache().stored_state(SPACE).expect("rows");
    assert_eq!(
        stored.merge_homes.get(&q),
        None,
        "q's parents share general again; its admission anchor is not a live split"
    );
    assert!(client.ownership_defects(SPACE).unwrap().is_empty());
    assert_eq!(
        client.cache().ownership(SPACE).unwrap().home_of(&q),
        Some(general)
    );
}

#[test]
fn a_second_unname_folded_later_agrees_with_a_full_replay() {
    // Two actors unname the same topic. The second arrives in a later delta,
    // so the cache folds it onto a projection where the topic is already gone.
    // A replay from the start knows the topic existed and treats the second
    // Unname as already satisfied; the fold has to reach the same answer
    // instead of parking it as an op still waiting for its Name.
    let (mut client, b) = positioned_branch();
    let dissolved = topic(2);
    let unname = |time| {
        Frame::NamingOp(naming_op(
            None,
            time,
            NamingOpKind::Unname {
                topic_id: dissolved,
            },
        ))
    };
    let mut first = passband_core::FrameLog::new(SPACE);
    first.start_seq = Some(4);
    first.frames = vec![
        Frame::NamingOp(common::name_op(dissolved, vec![b], 2_000)),
        unname(3_000),
    ];
    passband_core::sync::apply_log(client.cache_mut(), &first).unwrap();

    let mut second = passband_core::FrameLog::new(SPACE);
    second.start_seq = Some(6);
    second.frames = vec![unname(4_000)];
    let outcome = passband_core::sync::apply_log(client.cache_mut(), &second).unwrap();
    assert_eq!(
        outcome.skipped_ops, 0,
        "the repeat is satisfied, not waiting"
    );
    assert_eq!(client.cache().unapplied_op_count(SPACE).unwrap(), 0);

    let folded = rows(&client);
    client
        .cache_mut()
        .retry_unapplied_ops(SPACE)
        .expect("full replay");
    assert_eq!(
        rows(&client),
        folded,
        "a full replay disagrees with the fold"
    );
}

#[test]
fn a_skipped_op_repeated_in_one_log_counts_the_copy_as_a_duplicate() {
    let (mut client, b) = positioned_branch();
    let cache = client.cache_mut();
    let wins = common::name_op(topic(2), vec![b], 2_000);
    let loses = common::name_op(topic(3), vec![b], 3_000);
    let mut log = passband_core::FrameLog::new(SPACE);
    log.start_seq = Some(4);
    log.frames = vec![
        Frame::NamingOp(wins),
        Frame::NamingOp(loses.clone()),
        Frame::NamingOp(loses),
    ];
    let outcome = passband_core::sync::apply_log(cache, &log).unwrap();
    assert_eq!(
        (outcome.naming_ops, outcome.skipped_ops, outcome.duplicates),
        (1, 1, 1),
        "every frame is accounted for exactly once"
    );
}
