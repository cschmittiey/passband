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
