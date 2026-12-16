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
use passband_core::{Core, Environment, NodeSigner, SpaceConfig, SyncPath};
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
    let core = Core::open_in_memory(
        Arc::new(TestSigner(ME)),
        Arc::new(TestEnv {
            now: AtomicI64::new(1_700_000_000_000),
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

    let mut client = core();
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
    // upserts the final anchors after the frames.
    //
    // What this test establishes, precisely: syncing `q` and then applying another
    // valid op leaves `q` home in `general` with anchor `x`. That is the required
    // behaviour, and the interleaved replayer is what the cache now uses.
    //
    // What it does **not** establish: that the flattened path would fail. It would
    // not, on this fixture, and the reason is worth recording rather than hiding.
    // `topology_only_state` restores the stored `merge_homes` rows, so a flattened
    // replay still has `q`'s anchor and places it correctly. The client-side
    // divergence needs a merge whose anchor is known only at its own stream
    // position — i.e. the `dag_node_merge_anchors` history that finding 4 added on
    // the Hub side, which the client does not yet receive (#69). Sabotaging the
    // stream path here leaves this test green, so it is a behaviour pin, not proof
    // of the interleaving. The proof for the interleaving itself is
    // `passband-dag::tests::replay_order::a_stream_replay_needs_the_anchor_at_the_nodes_own_position`
    // plus the Hub-side `naming_seq_order` fixtures.
    let (mut client, a, m, x, q) = owner_counterexample();
    let general = topic(0x71);
    let carved = topic(0x72);

    let state = client.cache().space_state(SPACE).expect("state");
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&q),
        Some(general),
        "precondition: the first sync placed q correctly"
    );

    // A later valid naming op, on a topic of its own. It changes nothing about
    // `q`'s room, so any move of `q` is the flattened replay, not this op.
    let extra = topic(0x73);
    let mut later = passband_core::sync::FrameLog::new(SPACE);
    later.push(Frame::NamingOp(common::naming_op(
        None,
        5_000,
        NamingOpKind::Name {
            topic_id: extra,
            tops: vec![a],
            slug: "later".to_owned(),
            default_lens: LensKind::Stream,
        },
    )));
    // The position a delta batch would carry: past everything already cached.
    later.frame_seqs = vec![99];
    passband_core::sync::apply_log(client.cache_mut(), &later).expect("apply the later op");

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
    let _ = (carved, m);
}
