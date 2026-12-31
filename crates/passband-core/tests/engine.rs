//! The client engine against an in-memory Hub that keeps the Hub's rules:
//! `(space, author, client_nonce)` dedupe with `NonceReuse` on a different node,
//! parents-before-children admission, exact delta windows, and an
//! ancestor-closure frontier diff (RFC 003 §2.3).
//!
//! The fake Hub is the test's oracle, so it is written from the RFC, not from
//! the engine: it never looks at engine state.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

use common::{SPACE, naming_op, topic};
use passband_conformance::link_budget::{CongestionController, LinkModel};
use passband_core::sync::FrameLog;
use passband_core::transport::{
    FrontierReply, FrontierRequest, HubTransport, PostTarget, SignedPost, SubmitOutcome, SyncReply,
    TransportError,
};
use passband_core::{
    Core, CoreError, Draft, EntryStatus, Environment, NodeSigner, PendingWrite, SpaceCache,
    SpaceConfig, SyncPath, sync, wire,
};
use passband_proto::{
    Frame, LensKind, MessagePayload, NamingOpKind, NodeId, NodeKind, NodePayload, PrincipalId,
    ReactionPayload, RedactPayload, RefusalCode, Signature, SignedNamingOp, SpaceId,
    SpaceVisibility, StreamCursor, Topic, TopicId, WireNode, canonical_cbor, canonical_decode,
    node_id, payload_digest,
};

/// The governance head every fixture cache holds: the fixture genesis node,
/// whose `NodeId` is [`SPACE`] (`REQ-CRY-12`). The fake Hub reports it on every
/// acknowledgement so the fence check (`REQ-SYN-09`) accepts the write.
const SPACE_GOVERNANCE_HEAD: NodeId = NodeId(SPACE.0);

/// Fixture principals are derived from key-log seeds, never hand-picked bytes:
/// #191 verifies every node against its author's certified device, so a
/// hard-coded id would have no key log to check it against.
fn me_principal() -> PrincipalId {
    common::me().principal
}

/// splitmix64: cheap, deterministic, and high-entropy, so fixture signatures
/// and nonces compress like real ones (a constant-byte "signature" would make
/// zstd look far better than it is on the wire).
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

/// Signs with the fixture `me()` identity's certified device key, so a node it
/// produces really verifies against that identity's key log.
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

/// Deterministic clock and nonces.
struct TestEnv {
    now: AtomicI64,
    nonce: AtomicU64,
}

impl TestEnv {
    fn new(seed: u64) -> Self {
        Self {
            now: AtomicI64::new(1_800_000_000_000),
            nonce: AtomicU64::new(seed),
        }
    }
}

impl Environment for TestEnv {
    fn now_ms(&self) -> i64 {
        self.now.fetch_add(1, Ordering::SeqCst)
    }
    fn nonce(&self) -> [u8; 16] {
        noise::<16>(&self.nonce.fetch_add(1, Ordering::SeqCst).to_le_bytes())
    }
}

fn core_with(seed: u64) -> Core {
    let core = Core::open_in_memory(
        Arc::new(TestSigner(common::me())),
        Arc::new(TestEnv::new(seed)),
    )
    .expect("core");
    register_space(&core);
    core
}

/// Registers `SPACE` and installs every fixture identity's key log, since
/// verified intake (#191) refuses a frame from a principal the cache holds no
/// key log for.
fn register_space(core: &Core) {
    core.register_space(SpaceConfig {
        space_id: SPACE,
        visibility: SpaceVisibility::PublicSigned,
    })
    .expect("register");
    common::install_fixture_identities(core.cache());
}

/// Canonical CBOR of `NodePayload::Message`, exactly what a Hub decodes
/// (RFC 001 §2.2). A bare CBOR string here would make the fake Hub accept a
/// node no real Hub stores.
fn message_payload(body: &str) -> Vec<u8> {
    canonical_cbor(&NodePayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: Vec::new(),
        cross_posts: Vec::new(),
        attachments: Vec::new(),
        emote_refs: Vec::new(),
    }))
}

/// A node by someone else, published straight into the Hub. Really signed by
/// the `other()` identity's certified device, so verified intake accepts it.
fn foreign(parents: Vec<NodeId>, n: u64, body: &str) -> WireNode {
    // Keep high-entropy nonce bytes (zstd-compression realism for the link
    // budget test) while staying deterministic per `n`.
    let nonce = noise::<16>(&n.to_be_bytes());
    let identity = common::other();
    identity.node_with_nonce(
        SPACE,
        parents,
        NodeKind::Message,
        nonce,
        body,
        1_700_000_000_000 + i64::try_from(n).expect("small"),
    )
}

fn create_topic(topic_id: TopicId, root: NodeId, slug: &str, at_ms: i64) -> SignedNamingOp {
    naming_op(
        None,
        at_ms,
        NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug: slug.to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}

// ---------------------------------------------------------------------------
// The fake Hub
// ---------------------------------------------------------------------------

#[derive(Default)]
struct HubState {
    epoch: u64,
    window: u64,
    /// Stream log; `seq` is index + 1.
    log: Vec<Frame>,
    nodes: BTreeMap<NodeId, WireNode>,
    by_nonce: BTreeMap<(PrincipalId, [u8; 16]), NodeId>,
    /// Every submitted node, as received, in call order.
    submissions: Vec<Vec<u8>>,
    /// The Layer 2 request field each submission carried, in the same order
    /// (RFC 001 §2.4). A real Hub needs it to place the node; a test asserts a
    /// transport did not drop it.
    targets: Vec<Option<PostTarget>>,
    /// Commit the Nth submission, then fail the call (a crash mid-flush).
    fail_after_commit: Option<usize>,
    /// Acknowledge every submission with this id instead of the real one.
    lie_with: Option<NodeId>,
    /// Drop the first frame of every delta batch.
    lossy_deltas: bool,
    /// Accept even a node whose parents the Hub has never stored. A Hub does
    /// not do this; it stands in for a client whose mirror is behind the write
    /// it is acknowledging.
    accept_orphans: bool,
    /// Send only this many missing nodes per frontier reply, so the engine
    /// must notice the reply was short and ask again.
    trim_frontier: Option<usize>,
}

struct FakeHub {
    state: RefCell<HubState>,
}

impl FakeHub {
    fn new(window: u64) -> Self {
        Self {
            state: RefCell::new(HubState {
                epoch: 0x0e90_c400_0000_0001,
                window,
                ..HubState::default()
            }),
        }
    }

    fn cursor(&self) -> StreamCursor {
        let state = self.state.borrow();
        StreamCursor {
            epoch: state.epoch,
            seq: state.log.len() as u64,
        }
    }

    fn admit(state: &mut HubState, wire: &WireNode) -> SubmitOutcome {
        let id = node_id(&wire.envelope);
        // The Hub decodes the payload as a `NodePayload` and requires the
        // variant to match the envelope kind (store/public.rs). The fake must
        // too, or it accepts nodes no Hub ever would.
        if let Some(bytes) = wire.payload.as_deref() {
            match canonical_decode::<NodePayload>(bytes) {
                Ok(payload) if payload.kind() == wire.envelope.kind => {},
                _ => return SubmitOutcome::Refused(RefusalCode::DisconnectedRun),
            }
        }
        if let Some(existing) = state
            .by_nonce
            .get(&(wire.envelope.author, wire.envelope.client_nonce))
        {
            return if *existing == id {
                SubmitOutcome::Accepted {
                    node_id: id,
                    seq: None,
                    governance_head: Some(SPACE_GOVERNANCE_HEAD),
                }
            } else {
                SubmitOutcome::Refused(RefusalCode::NonceReuse {
                    existing: *existing,
                })
            };
        }
        if let Some(parent) = wire
            .envelope
            .parents
            .iter()
            .find(|parent| !state.accept_orphans && !state.nodes.contains_key(parent))
        {
            return SubmitOutcome::Refused(RefusalCode::UnknownNode { node_id: *parent });
        }
        state.nodes.insert(id, wire.clone());
        state
            .by_nonce
            .insert((wire.envelope.author, wire.envelope.client_nonce), id);
        state.log.push(Frame::Node(wire.clone()));
        SubmitOutcome::Accepted {
            node_id: id,
            seq: Some(state.log.len() as u64),
            governance_head: Some(SPACE_GOVERNANCE_HEAD),
        }
    }

    fn publish(&self, wire: &WireNode) -> NodeId {
        match Self::admit(&mut self.state.borrow_mut(), wire) {
            SubmitOutcome::Accepted { node_id, .. } => node_id,
            SubmitOutcome::Refused(code) => panic!("fixture refused: {code:?}"),
        }
    }

    fn publish_op(&self, op: SignedNamingOp) {
        self.state.borrow_mut().log.push(Frame::NamingOp(op));
    }

    fn frames(&self) -> Vec<Frame> {
        self.state.borrow().log.clone()
    }

    fn node_count(&self) -> usize {
        self.state.borrow().nodes.len()
    }
}

impl HubTransport for FakeHub {
    fn origin(&self) -> Option<String> {
        // The fixture genesis every cache here verifies names this Active Hub.
        Some("https://hub.example".to_owned())
    }

    fn plan_sync(
        &self,
        space: SpaceId,
        cursor: Option<StreamCursor>,
    ) -> Result<SyncReply, TransportError> {
        if space != SPACE {
            // Only SPACE is simulated; another registered Space is simply
            // current, which is all the isolation test needs from it.
            return Ok(SyncReply::UpToDate);
        }
        let state = self.state.borrow();
        let current = StreamCursor {
            epoch: state.epoch,
            seq: state.log.len() as u64,
        };
        let Some(cursor) = cursor else {
            return Ok(SyncReply::FrontierDiff { current });
        };
        if cursor.epoch != current.epoch || current.seq - cursor.seq.min(current.seq) > state.window
        {
            return Ok(SyncReply::FrontierDiff { current });
        }
        if cursor.seq >= current.seq {
            return Ok(SyncReply::UpToDate);
        }
        let from = usize::try_from(cursor.seq).expect("small");
        let skip = usize::from(state.lossy_deltas);
        Ok(SyncReply::Deltas {
            frames: state.log[from + skip..].to_vec(),
            current,
        })
    }

    fn frontier(
        &self,
        space: SpaceId,
        request: &FrontierRequest,
    ) -> Result<FrontierReply, TransportError> {
        assert_eq!(space, SPACE);
        let mut state = self.state.borrow_mut();
        let leaves: BTreeSet<NodeId> = request.client_leaves.iter().map(|(_, id)| *id).collect();
        // Ancestor closure of the client's leaves, over Hub-known nodes.
        let mut closure = BTreeSet::new();
        let mut stack: Vec<NodeId> = leaves
            .iter()
            .copied()
            .filter(|id| state.nodes.contains_key(id))
            .collect();
        while let Some(id) = stack.pop() {
            if closure.insert(id) {
                stack.extend(state.nodes[&id].envelope.parents.iter().copied());
            }
        }
        let mut missing = Vec::new();
        let mut ops = Vec::new();
        for frame in &state.log {
            match frame {
                Frame::Node(wire) if !closure.contains(&node_id(&wire.envelope)) => {
                    missing.push(wire.clone());
                },
                Frame::NamingOp(op) => ops.push(op.clone()),
                _ => {},
            }
        }
        // A short reply: the Hub sends only the first N nodes it owes, as a
        // buggy or half-flushed batch would. It happens once, so a client that
        // asks again converges; a client that trusts the first reply does not.
        let trim = state.trim_frontier.take();
        if let Some(n) = trim {
            missing.truncate(n);
        }
        Ok(FrontierReply {
            missing_from_client: missing,
            missing_from_hub: leaves
                .into_iter()
                .filter(|id| !state.nodes.contains_key(id))
                .collect(),
            naming_ops: ops,
            stream: Vec::new(),
            merge_anchors: Vec::new(),
            current: StreamCursor {
                epoch: state.epoch,
                seq: state.log.len() as u64,
            },
            records: Vec::new(),
            governance: Vec::new(),
        })
    }

    fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
        let mut state = self.state.borrow_mut();
        state.submissions.push(canonical_cbor(&post.node));
        state.targets.push(post.target.clone());
        let outcome = Self::admit(&mut state, &post.node);
        if let Some(lie) = state.lie_with {
            return Ok(SubmitOutcome::Accepted {
                node_id: lie,
                seq: None,
                governance_head: Some(SPACE_GOVERNANCE_HEAD),
            });
        }
        if state.fail_after_commit == Some(state.submissions.len()) {
            return Err(TransportError::Unavailable(
                "connection reset after commit".to_owned(),
            ));
        }
        Ok(outcome)
    }
}

/// Counts what a sync costs on the `REQ-SYN-03` cell link, using the real
/// batch codec for every response so compression is measured, not assumed.
struct Throttled<'a> {
    inner: &'a FakeHub,
    link: LinkModel,
    network_ms: Cell<f64>,
    down_bytes: Cell<usize>,
    /// Time spent encoding on the Hub's side, excluded from the client total.
    hub_ms: Cell<f64>,
}

impl<'a> Throttled<'a> {
    fn new(inner: &'a FakeHub, controller: CongestionController) -> Self {
        Self {
            inner,
            link: LinkModel::cell(controller),
            network_ms: Cell::new(0.0),
            down_bytes: Cell::new(0),
            hub_ms: Cell::new(0.0),
        }
    }

    /// Encodes `frames` as the Hub would (timed as Hub work), charges the
    /// bytes, then decodes them as the client must (client work).
    fn ship(&self, frames: Vec<Frame>, up: usize) -> Vec<Frame> {
        let started = Instant::now();
        let bytes = wire::encode_batch(&frames);
        self.hub_ms
            .set(self.hub_ms.get() + started.elapsed().as_secs_f64() * 1_000.0);
        self.charge(up, bytes.len() + CURSOR_BYTES);
        wire::decode_batch(&bytes).expect("the client decodes what the hub encodes")
    }

    fn charge(&self, up: usize, down: usize) {
        self.network_ms
            .set(self.network_ms.get() + self.link.exchange_ms(up, down));
        self.down_bytes.set(self.down_bytes.get() + down);
    }
}

fn reply_without_bodies(missing_from_hub: Vec<NodeId>, current: StreamCursor) -> FrontierReply {
    FrontierReply {
        missing_from_client: Vec::new(),
        missing_from_hub,
        naming_ops: Vec::new(),
        stream: Vec::new(),
        merge_anchors: Vec::new(),
        current,
        records: Vec::new(),
        governance: Vec::new(),
    }
}

/// A cursor costs two CBOR u64s plus the Space id.
const CURSOR_BYTES: usize = 32 + 9 + 9 + 4;

impl HubTransport for Throttled<'_> {
    fn origin(&self) -> Option<String> {
        self.inner.origin()
    }

    fn plan_sync(
        &self,
        space: SpaceId,
        cursor: Option<StreamCursor>,
    ) -> Result<SyncReply, TransportError> {
        match self.inner.plan_sync(space, cursor)? {
            SyncReply::Deltas { frames, current } => Ok(SyncReply::Deltas {
                frames: self.ship(frames, CURSOR_BYTES),
                current,
            }),
            other => {
                self.charge(CURSOR_BYTES, CURSOR_BYTES);
                Ok(other)
            },
        }
    }

    fn frontier(
        &self,
        space: SpaceId,
        request: &FrontierRequest,
    ) -> Result<FrontierReply, TransportError> {
        let reply = self.inner.frontier(space, request)?;
        let mut frames: Vec<Frame> = reply
            .missing_from_client
            .into_iter()
            .map(Frame::Node)
            .collect();
        frames.extend(reply.naming_ops.into_iter().map(Frame::NamingOp));
        let up = CURSOR_BYTES + request.client_leaves.len() * (16 + 32 + 2);
        let mut missing = Vec::new();
        let mut ops = Vec::new();
        for frame in self.ship(frames, up) {
            match frame {
                Frame::Node(wire) => missing.push(wire),
                Frame::NamingOp(op) => ops.push(op),
                other => panic!("unexpected frame {other:?}"),
            }
        }
        Ok(FrontierReply {
            missing_from_client: missing,
            naming_ops: ops,
            ..reply_without_bodies(reply.missing_from_hub, reply.current)
        })
    }

    fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
        let up = wire::encode_batch(&[Frame::Node(post.node.clone())]).len();
        self.charge(up, 48);
        self.inner.submit(post)
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const BODIES: [&str; 8] = [
    "on my way, ten minutes out",
    "does anyone have the venue address?",
    "lunch at the usual place?",
    "pushed the fix, CI is running now",
    "can we move standup to 10:30 tomorrow",
    "the cell signal here is awful lol",
    "photos from saturday are in the shared album",
    "ok see you all there",
];

/// A realistic public room: one topic, a long reply chain with a side branch
/// every 16 messages that merges back in.
fn seed_room(hub: &FakeHub, messages: u64, topic_id: TopicId) -> NodeId {
    let root = hub.publish(&foreign(vec![], 0, "welcome to the room"));
    hub.publish_op(create_topic(topic_id, root, "general", 1_700_000_000_000));
    let mut tip = root;
    let mut n = 1;
    while n < messages {
        let body = format!("{} (#{n})", BODIES[(n as usize) % BODIES.len()]);
        if n % 16 == 0 && n + 2 < messages {
            let left = hub.publish(&foreign(vec![tip], n, &body));
            let right = hub.publish(&foreign(vec![tip], n + 1, "side thread reply"));
            let mut parents = vec![left, right];
            parents.sort();
            tip = hub.publish(&foreign(parents, n + 2, "merging both threads"));
            n += 3;
        } else {
            tip = hub.publish(&foreign(vec![tip], n, &body));
            n += 1;
        }
    }
    tip
}

fn assert_same_state(a: &Core, b: &Core, topics: &[TopicId], label: &str) {
    let (left, right) = (
        a.cache().snapshot(SPACE).expect("a"),
        b.cache().snapshot(SPACE).expect("b"),
    );
    // Component by component first, so a failure names what diverged instead
    // of dumping two megabytes of bytes.
    let ids = |s: &passband_core::CacheSnapshot| -> BTreeSet<NodeId> {
        s.nodes.iter().map(|(id, ..)| *id).collect()
    };
    assert_eq!(
        ids(&left).symmetric_difference(&ids(&right)).count(),
        0,
        "{label}: node sets differ ({} vs {})",
        left.nodes.len(),
        right.nodes.len()
    );
    assert!(left.nodes == right.nodes, "{label}: node bytes differ");
    assert!(
        left.naming_ops == right.naming_ops,
        "{label}: naming logs differ ({} vs {})",
        left.naming_ops.len(),
        right.naming_ops.len()
    );
    assert_eq!(left.layer2, right.layer2, "{label}: Layer 2 differs");
    assert!(
        left.fts == right.fts,
        "{label}: FTS rows differ ({} vs {})",
        left.fts.len(),
        right.fts.len()
    );
    assert!(
        left.topic_rows == right.topic_rows,
        "{label}: stored topic rows differ ({} vs {})",
        left.topic_rows.len(),
        right.topic_rows.len()
    );
    // `leaves` is derived on read, never stored (`SpaceCache::layer2`): a
    // stored copy would make these bytes depend on the order nodes arrived in.
    for (topic_id, body) in &left.topic_rows {
        let stored: Topic = canonical_decode(body).expect("stored topic");
        assert!(
            stored.leaves.is_empty(),
            "{label}: topic {topic_id:?} stores leaves"
        );
    }
    assert!(left == right, "{label}: snapshots must be byte-identical");
    for topic_id in topics {
        assert_eq!(
            a.cache().topic_leaves(SPACE, *topic_id).expect("a"),
            b.cache().topic_leaves(SPACE, *topic_id).expect("b"),
            "{label}: topic leaves"
        );
        assert_eq!(
            a.linear_stream(SPACE, *topic_id).expect("a"),
            b.linear_stream(SPACE, *topic_id).expect("b"),
            "{label}: per-topic causal stream"
        );
    }
    for q in ["lunch", "merging", "venue"] {
        assert_eq!(
            a.search(SPACE, q, 50).expect("a"),
            b.search(SPACE, q, 50).expect("b"),
            "{label}: search {q}"
        );
    }
}

// ---------------------------------------------------------------------------
// REQ-SYN-02
// ---------------------------------------------------------------------------

#[test]
// r[verify req-syn-02]
fn every_recovery_path_reconstructs_the_continuous_clients_state() {
    let hub = FakeHub::new(5_000);
    let general = topic(0x61);
    let side = topic(0x62);

    // The continuous client syncs after every single Hub event, and posts too,
    // so the ack-time mirroring path is part of what must match.
    let mut continuous = core_with(1);
    let tip = seed_room(&hub, 40, general);
    continuous.sync(&hub).expect("initial");

    // Late clients last saw the Hub here.
    let mut deltas = core_with(2);
    let mut beyond_window = core_with(3);
    let mut epoch_change = core_with(4);
    for late in [&mut deltas, &mut beyond_window, &mut epoch_change] {
        late.sync(&hub).expect("catch up to N");
    }

    // 500 more events: replies, merges, a second topic, and our own posts.
    let mut tip = tip;
    let side_root = hub.publish(&foreign(vec![], 10_000, "a different subject"));
    continuous.sync(&hub).expect("live");
    hub.publish_op(create_topic(side, side_root, "side", 1_700_000_100_000));
    continuous.sync(&hub).expect("live");
    let mut side_tip = side_root;
    let mut n = 10_001_u64;
    while hub.cursor().seq < 40 + 1 + 500 {
        if n % 7 == 0 {
            let draft = Draft::text(SPACE, vec![tip], &format!("my own reply {n}"));
            continuous.enqueue(draft).expect("enqueue");
            let report = continuous.flush_outbox(&hub).expect("flush");
            tip = report.acked[0].node_id;
        } else if n % 5 == 0 {
            side_tip = hub.publish(&foreign(vec![side_tip], n, "side lunch plans"));
        } else {
            tip = hub.publish(&foreign(vec![tip], n, BODIES[(n as usize) % 8]));
        }
        let sync_result = continuous.sync(&hub).expect("live");
        if !sync_result.failures.is_empty() {
            panic!("sync failures at n={n}: {:?}", sync_result.failures);
        }
        n += 1;
    }
    let gap = hub.cursor().seq;

    // Inside the window: exact deltas.
    let result = deltas.sync(&hub).expect("deltas");
    assert_eq!(result.spaces[0].path, SyncPath::Deltas);
    assert_same_state(&continuous, &deltas, &[general, side], "delta path");

    // Past the window: frontier diff.
    hub.state.borrow_mut().window = 100;
    let result = beyond_window.sync(&hub).expect("beyond window");
    assert_eq!(result.spaces[0].path, SyncPath::FrontierDiff);
    assert!(
        result.spaces[0].outcome.nodes < usize::try_from(gap).expect("small"),
        "a frontier diff sends only what is outside the client's closure"
    );
    assert_same_state(&continuous, &beyond_window, &[general, side], "window path");

    // After a failover the epoch changes: frontier diff again.
    hub.state.borrow_mut().epoch ^= 0xffff;
    hub.state.borrow_mut().window = 5_000;
    let result = epoch_change.sync(&hub).expect("epoch change");
    assert_eq!(result.spaces[0].path, SyncPath::FrontierDiff);
    assert_same_state(&continuous, &epoch_change, &[general, side], "epoch path");

    // A client that has never synced.
    let mut cold = core_with(5);
    cold.sync(&hub).expect("cold");
    assert_same_state(&continuous, &cold, &[general, side], "cold path");

    // And the recorded frame log, replayed verbatim into a fresh engine.
    let mut fresh = core_with(6);
    let log = sync::FrameLog {
        space: Some(SPACE),
        frames: hub.frames(),
        cursor: Some(hub.cursor()),
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    };
    let replayed = fresh.replay(&log).expect("replay");
    assert_eq!(replayed.nodes, hub.node_count());
    assert_same_state(&continuous, &fresh, &[general, side], "recorded log");
    assert_eq!(
        fresh.cache().cursor(SPACE).expect("cursor"),
        Some(hub.cursor()),
        "the log's cursor commits with its frames"
    );

    // Clients that synced before the epoch change reconcile once more, then
    // every client is current and still identical.
    for late in [
        &mut deltas,
        &mut beyond_window,
        &mut epoch_change,
        &mut cold,
    ] {
        late.sync(&hub).expect("reconcile");
        let result = late.sync(&hub).expect("again");
        assert_eq!(result.spaces[0].path, SyncPath::UpToDate);
        assert_same_state(&continuous, late, &[general, side], "after epoch change");
    }
}

#[test]
fn a_delta_batch_that_skips_a_frame_is_refused_and_changes_nothing() {
    let hub = FakeHub::new(5_000);
    let mut client = core_with(1);
    let tip = seed_room(&hub, 5, topic(0x63));
    client.sync(&hub).expect("initial");
    let before = client.cache().snapshot(SPACE).expect("snapshot");
    let cursor = client.cache().cursor(SPACE).expect("cursor");

    hub.publish(&foreign(vec![tip], 900, "one"));
    hub.publish(&foreign(vec![], 901, "two"));
    hub.state.borrow_mut().lossy_deltas = true;

    let error = client
        .sync_space(&hub, SPACE)
        .expect_err("a short batch must not apply");
    assert!(
        matches!(&error, CoreError::Transport(TransportError::Protocol(m)) if m.contains("exactly")),
        "{error:?}"
    );
    assert_eq!(client.cache().snapshot(SPACE).expect("after"), before);
    assert_eq!(client.cache().cursor(SPACE).expect("cursor"), cursor);
}

#[test]
fn a_delta_batch_that_fails_halfway_rolls_back_every_frame_and_the_cursor() {
    let hub = FakeHub::new(5_000);
    let mut client = core_with(1);
    let tip = seed_room(&hub, 5, topic(0x6b));
    client.sync(&hub).expect("initial");
    let before = client.cache().snapshot(SPACE).expect("snapshot");
    let cursor = client.cache().cursor(SPACE).expect("cursor");

    // A valid frame first, so a non-atomic apply would leave it behind, then
    // one whose parent nobody has ever seen.
    hub.publish(&foreign(vec![tip], 910, "this one is fine"));
    let orphan = foreign(vec![NodeId([7; 32])], 911, "parent never existed");
    hub.state.borrow_mut().log.push(Frame::Node(orphan));

    let error = client
        .sync_space(&hub, SPACE)
        .expect_err("an orphan must not apply");
    assert!(
        matches!(error, CoreError::ParentMissing(parent) if parent == NodeId([7; 32])),
        "{error:?}"
    );
    assert_eq!(
        client.cache().snapshot(SPACE).expect("after"),
        before,
        "the valid frame ahead of the orphan must roll back too"
    );
    assert_eq!(client.cache().cursor(SPACE).expect("cursor"), cursor);
}

#[test]
fn a_short_frontier_reply_never_advances_the_cursor_past_what_it_delivered() {
    let hub = FakeHub::new(5_000);
    let general = topic(0x6c);
    seed_room(&hub, 60, general);
    let mut client = core_with(15);
    client.sync(&hub).expect("initial");
    // 40 more nodes, then a frontier path that sends only 5 of them at a time.
    let tip = hub.publish(&foreign(vec![], 20_000, "more"));
    let mut tip = tip;
    for n in 20_001..20_040 {
        tip = hub.publish(&foreign(vec![tip], n, "more still"));
    }
    let mut continuous = core_with(16);
    continuous.sync(&hub).expect("continuous");

    hub.state.borrow_mut().epoch ^= 0xffff;
    hub.state.borrow_mut().trim_frontier = Some(5);
    let result = client.sync(&hub).expect("frontier");
    assert!(
        result.failures.is_empty(),
        "the retry must converge, not fail: {:?}",
        result.failures
    );
    assert_eq!(result.spaces[0].path, SyncPath::FrontierDiff);
    assert_same_state(&continuous, &client, &[general], "short frontier");
    assert_eq!(
        client.cache().cursor(SPACE).expect("cursor"),
        Some(hub.cursor()),
        "the cursor only moves once the Hub has nothing left to send"
    );
}

/// A transport that fails a chosen `frontier` call, so a test can stop a
/// multi-round frontier exchange after round one and inspect what the client
/// persisted between rounds.
struct FailOnFrontier<'a> {
    inner: &'a FakeHub,
    calls: Cell<usize>,
    fail_on: usize,
}

impl HubTransport for FailOnFrontier<'_> {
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
        let call = self.calls.get() + 1;
        self.calls.set(call);
        if call == self.fail_on {
            return Err(TransportError::Unavailable(
                "the exchange was cut between frontier replies".to_owned(),
            ));
        }
        self.inner.frontier(space, request)
    }

    fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
        self.inner.submit(post)
    }
}

/// #134-5 (review round 11): a short frontier reply whose only new row is an
/// op waiting on its root must NOT be treated as the "nothing new" round that
/// ends the exchange. The reply carried a brand-new `Waiting` row; its root
/// can be in the very next reply. Ending the loop there and running the
/// terminal settle would discard the temporary gap permanently and advance
/// the cursor, diverging from a continuous client.
///
/// Cold client, first frontier reply trimmed to zero nodes (full naming log
/// only). CreateTopic waits for its root. The first reply must leave the op
/// `Waiting` and the cursor unset; the untrimmed retry supplies the root and
/// reconstructs the continuous client's state.
#[test]
fn a_short_frontier_reply_with_a_newly_waiting_op_is_not_a_confirmation_round() {
    let hub = FakeHub::new(5_000);
    let general = topic(0x71);
    let root = hub.publish(&foreign(vec![], 40_000, "the root"));
    hub.publish_op(create_topic(general, root, "general", 1_700_005_000_000));

    // Continuous client: gets the root and the op in one stream.
    let mut continuous = core_with(20);
    continuous.sync(&hub).expect("continuous");
    assert_eq!(
        continuous
            .linear_stream(SPACE, general)
            .expect("stream")
            .len(),
        1,
        "the continuous client has the topic"
    );

    // Cold client: the first frontier reply carries no nodes, only the log.
    hub.state.borrow_mut().trim_frontier = Some(0);
    let mut client = core_with(21);
    let cut = FailOnFrontier {
        inner: &hub,
        calls: Cell::new(0),
        fail_on: 2,
    };
    let error = client
        .sync_space(&cut, SPACE)
        .expect_err("the second reply was cut");
    assert!(matches!(
        error,
        CoreError::Transport(TransportError::Unavailable(_))
    ));

    assert_eq!(
        client.cache().cursor(SPACE).expect("cursor"),
        None,
        "a partial frontier round must not advance the cursor"
    );
    assert_eq!(
        client.cache().unapplied_op_count(SPACE).expect("count"),
        1,
        "the newly waiting op must stay Waiting, not be settled as permanent"
    );
    assert!(
        !client
            .cache()
            .layer2(SPACE)
            .expect("layer2")
            .topics
            .contains_key(&general),
        "the topic cannot exist until its root arrives"
    );

    // The retry supplies the root (the trim seam fires once) and converges.
    let result = client.sync(&hub).expect("retry");
    assert!(
        result.failures.is_empty(),
        "the retry must converge: {:?}",
        result.failures
    );
    assert_same_state(
        &continuous,
        &client,
        &[general],
        "short frontier waiting op",
    );
    assert_eq!(
        client.cache().cursor(SPACE).expect("cursor"),
        Some(hub.cursor()),
        "the cursor advances only once the exchange is complete"
    );
    assert_eq!(
        client.cache().unapplied_op_count(SPACE).expect("count"),
        0,
        "the op applies once its root lands"
    );
    assert_eq!(
        client.linear_stream(SPACE, general).expect("stream").len(),
        1,
        "the topic exists after convergence"
    );
}

/// The reviewer's exact repro shape: no artificial cut, a single `sync()` on a
/// cold client with a frontier reply trimmed to zero nodes. The trimmed round
/// carries the naming log only; the next reply supplies the root. One call
/// must converge on the continuous client's state and leave nothing waiting.
#[test]
fn a_single_short_frontier_sync_converges_when_the_root_is_in_the_next_reply() {
    let hub = FakeHub::new(5_000);
    let general = topic(0x72);
    let root = hub.publish(&foreign(vec![], 41_000, "the root"));
    hub.publish_op(create_topic(general, root, "general", 1_700_005_100_000));

    let mut continuous = core_with(22);
    continuous.sync(&hub).expect("continuous");

    hub.state.borrow_mut().trim_frontier = Some(0);
    let mut cold = core_with(23);
    let result = cold.sync(&hub).expect("frontier");
    assert!(
        result.failures.is_empty(),
        "the short frontier must converge: {:?}",
        result.failures
    );
    assert_eq!(result.spaces[0].path, SyncPath::FrontierDiff);
    assert_same_state(&continuous, &cold, &[general], "cold short frontier");
    assert_eq!(
        cold.cache().cursor(SPACE).expect("cursor"),
        Some(hub.cursor()),
        "the cursor advances once the exchange converged"
    );
    assert_eq!(
        cold.cache().unapplied_op_count(SPACE).expect("count"),
        0,
        "the op applied when its root arrived in the next reply"
    );
}

#[test]
fn an_op_that_arrives_before_its_node_is_applied_when_the_node_lands() {
    let hub = FakeHub::new(5_000);
    let general = topic(0x6d);
    let root = hub.publish(&foreign(vec![], 30_000, "the root"));
    let op = create_topic(general, root, "general", 1_700_003_000_000);

    let mut core = core_with(17);
    // An archive writes the naming log first and the nodes after it.
    let first = FrameLog {
        space: Some(SPACE),
        frames: vec![Frame::NamingOp(op.clone())],
        cursor: None,
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    };
    let outcome = core.replay(&first).expect("op first");
    assert_eq!(outcome.skipped_ops, 1, "the op cannot apply yet");
    let second = FrameLog {
        space: Some(SPACE),
        frames: vec![Frame::Node(hub.state.borrow().nodes[&root].clone())],
        cursor: None,
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    };
    core.replay(&second).expect("node second");

    assert_eq!(
        core.linear_stream(SPACE, general).expect("stream").len(),
        1,
        "the op applies once its root arrives, without waiting for another op"
    );
    // And re-feeding the same op is a duplicate, never a reset.
    let again = core.replay(&first).expect("op again");
    assert_eq!(again.naming_ops, 0);
    assert_eq!(core.linear_stream(SPACE, general).expect("stream").len(), 1);
}

#[test]
fn a_purged_header_does_not_shadow_the_body_that_arrives_later() {
    let hub = FakeHub::new(5_000);
    let mut core = core_with(18);
    let mut other = core_with(19);
    let tip = seed_room(&hub, 4, topic(0x6e));
    let seeded = FrameLog {
        space: Some(SPACE),
        frames: hub.frames(),
        cursor: None,
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    };
    core.replay(&seeded).expect("seed");
    other.replay(&seeded).expect("seed");
    let full = foreign(vec![tip], 40_000, "purged then refetched");
    let id = node_id(&full.envelope);
    let header = WireNode {
        envelope: full.envelope.clone(),
        payload: None,
    };

    core.replay(&FrameLog {
        space: Some(SPACE),
        frames: vec![Frame::Node(header.clone())],
        cursor: None,
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    })
    .expect("header");
    core.replay(&FrameLog {
        space: Some(SPACE),
        frames: vec![Frame::Node(full.clone())],
        cursor: None,
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    })
    .expect("body");

    other
        .replay(&FrameLog {
            space: Some(SPACE),
            frames: vec![Frame::Node(full), Frame::Node(header)],
            cursor: None,
            seqs: None,
            governance: Vec::new(),
            merge_anchors: Vec::new(),
        })
        .expect("body first");

    assert!(
        core.cache()
            .node(SPACE, id)
            .expect("read")
            .expect("row")
            .payload
            .is_some(),
        "the body is kept whichever encoding arrived first"
    );
    assert_eq!(
        core.cache().snapshot(SPACE).expect("a"),
        other.cache().snapshot(SPACE).expect("b"),
        "arrival order must not change the stored bytes"
    );
    assert_eq!(
        core.search(SPACE, "refetched", 10).expect("search").len(),
        1
    );
}

#[test]
// r[verify req-dag-09] An admission violation is refused, never stored.
fn an_over_limit_draft_is_refused_and_the_outbox_stays_usable() {
    // #94: `enqueue` used to persist before validating, so a 17-parent draft
    // became a durable row that `pending()`/`timeline()` could not decode:
    // every later send and read failed until the database was deleted.
    let hub = FakeHub::new(5_000);
    seed_room(&hub, 20, topic(0x69));
    let mut core = core_with(22);
    core.sync(&hub).expect("sync");

    let timeline = core.timeline(SPACE).expect("timeline before");
    let parents: Vec<NodeId> = timeline
        .iter()
        .filter(|entry| !matches!(entry.status, EntryStatus::Refused(_)))
        .take(passband_proto::MAX_PARENTS + 1)
        .map(|entry| entry.node_id)
        .collect();
    assert_eq!(
        parents.len(),
        passband_proto::MAX_PARENTS + 1,
        "the fixture needs one parent past the cap"
    );

    let refused = core.enqueue(Draft::text(SPACE, parents.clone(), "too many parents"));
    assert!(
        matches!(
            &refused,
            Err(CoreError::InvalidDraft(message)) if message.contains("too many parents")
        ),
        "{refused:?}"
    );
    assert_eq!(
        core.cache().outbox_len().expect("len"),
        0,
        "a refused draft must never reach the outbox"
    );

    // The outbox is still readable and still accepts valid drafts: the same
    // reads and sends that the bad row used to break.
    assert_eq!(core.pending(SPACE).expect("pending").len(), 0);
    assert_eq!(core.timeline(SPACE).expect("timeline after").len(), 20);
    let before = core.enqueue(Draft::text(SPACE, vec![parents[0]], "still works"));
    assert!(before.is_ok(), "{before:?}");
    let reply = before.expect("valid send");
    assert_eq!(core.pending(SPACE).expect("pending").len(), 1);
    assert_eq!(core.timeline(SPACE).expect("timeline").len(), 21);
    core.enqueue(Draft::text(
        SPACE,
        vec![reply.node_id().expect("signed")],
        "and a reply to the draft",
    ))
    .expect("a queued draft is a valid parent");

    // The same class, one rule further: an encoded node above
    // `MAX_NODE_BYTES` is a WireNode the decoder refuses, so it must not be
    // stored either (RFC 001 §2.5 rule 4).
    let huge = "x".repeat(passband_proto::MAX_NODE_BYTES);
    let refused = core.enqueue(Draft::text(SPACE, vec![parents[0]], &huge));
    assert!(
        matches!(
            &refused,
            Err(CoreError::InvalidDraft(message)) if message.contains("MAX_NODE_BYTES")
        ),
        "{refused:?}"
    );
    assert_eq!(core.cache().outbox_len().expect("len"), 2);
    assert_eq!(core.pending(SPACE).expect("pending").len(), 2);
    assert_eq!(
        core.timeline(SPACE).expect("timeline").len(),
        22,
        "the rest of the outbox and mirror still read"
    );
}

#[test]
fn a_payload_whose_kind_disagrees_with_the_draft_is_refused() {
    let mut core = core_with(20);
    let mut draft = Draft::text(SPACE, vec![], "hi");
    // Canonical CBOR of a `NodePayload::Post` in a `Message` draft: a Hub
    // decodes the payload and refuses the kind mismatch, so the client must
    // never queue one.
    draft.payload = canonical_cbor(&NodePayload::Post(passband_proto::PostPayload {
        body: "hi".to_owned(),
        quotes: Vec::new(),
        cross_posts: Vec::new(),
        attachments: Vec::new(),
        emote_refs: Vec::new(),
        title: "a post".to_owned(),
        tags: Vec::new(),
        summary: None,
        source_commits: Vec::new(),
    }));
    assert!(matches!(
        core.enqueue(draft),
        Err(CoreError::InvalidDraft(message)) if message.contains("payload is a")
    ));
    assert_eq!(core.cache().outbox_len().expect("len"), 0);
}

#[test]
fn one_broken_space_does_not_starve_the_others() {
    let hub = FakeHub::new(5_000);
    let mut core = core_with(21);
    let other_space = SpaceId([0x77; 32]);
    core.register_space(SpaceConfig {
        space_id: other_space,
        visibility: SpaceVisibility::PublicSigned,
    })
    .expect("register");

    // Make this Space fail deterministically: a delta whose parent never
    // existed on the Hub.
    core.sync(&hub).expect("initial");
    hub.state.borrow_mut().log.push(Frame::Node(foreign(
        vec![NodeId([7; 32])],
        50_000,
        "orphan",
    )));

    let result = core.sync(&hub).expect("sync must isolate the failure");
    assert_eq!(result.failures.len(), 1);
    assert_eq!(result.failures[0].0, SPACE);
    assert!(
        result.failures[0].1.contains("not cached"),
        "{:?}",
        result.failures
    );
    assert!(
        result.spaces.iter().any(|s| s.space_id == other_space),
        "the healthy Space still synced"
    );
}

#[test]
fn flipping_a_space_to_e2ee_drops_its_plaintext_and_index() {
    let hub = FakeHub::new(5_000);
    let mut core = core_with(22);
    seed_room(&hub, 3, topic(0x6f));
    core.sync(&hub).expect("sync");
    assert!(
        !core
            .search(SPACE, "welcome", 10)
            .expect("search")
            .is_empty()
    );

    core.register_space(SpaceConfig {
        space_id: SPACE,
        visibility: SpaceVisibility::E2eePrivate,
    })
    .expect("flip");
    assert!(
        core.search(SPACE, "welcome", 10)
            .expect("search")
            .is_empty(),
        "an E2EE Space keeps no public search index"
    );
    let payloads = core
        .cache()
        .nodes(SPACE)
        .expect("nodes")
        .into_values()
        .filter(|wire| wire.payload.is_some())
        .count();
    assert_eq!(payloads, 0, "an E2EE Space keeps no plaintext bodies");
}

#[test]
fn a_cross_topic_merge_is_reported_not_silently_dropped() {
    // The anchor that places a node whose parents span two topics is chosen by
    // the posting client and is not carried by the sync contract (the Hub
    // stores it at post time; a frontier reply carries naming ops only). Until
    // the wire carries it, the engine reports the defect rather than guessing
    // a topic.
    let hub = FakeHub::new(5_000);
    let mut core = core_with(23);
    let left_topic = topic(0x70);
    let right_topic = topic(0x71);
    let left = hub.publish(&foreign(vec![], 60_000, "left root"));
    let right = hub.publish(&foreign(vec![], 60_001, "right root"));
    hub.publish_op(create_topic(left_topic, left, "left", 1_700_004_000_000));
    hub.publish_op(create_topic(right_topic, right, "right", 1_700_004_000_001));
    let mut parents = vec![left, right];
    parents.sort();
    let merge = hub.publish(&foreign(parents, 60_002, "both sides at once"));
    core.sync(&hub).expect("sync");

    let defects = core.ownership_defects(SPACE).expect("defects");
    assert!(
        defects.iter().any(|defect| matches!(
            defect,
            passband_dag::ownership::OwnershipDefect::SplitWithoutMergeHome { node_id } if *node_id == merge
        )),
        "the unplaced merge must be reported: {defects:?}"
    );
    // It is still in the timeline (nothing is lost), and in neither topic.
    assert!(
        core.timeline(SPACE)
            .expect("timeline")
            .iter()
            .any(|entry| entry.node_id == merge)
    );
    for topic_id in [left_topic, right_topic] {
        assert!(
            !core
                .linear_stream(SPACE, topic_id)
                .expect("stream")
                .contains(&merge)
        );
    }
}

// ---------------------------------------------------------------------------
// #92: topic leaves, target_topic, quotes, parents, refusals, other kinds
// ---------------------------------------------------------------------------

/// A room with a root and one reply, in a known topic.
fn one_room(hub: &FakeHub, topic_id: TopicId) -> (NodeId, NodeId) {
    let root = hub.publish(&foreign(vec![], 0, "root"));
    hub.publish_op(create_topic(topic_id, root, "general", 1_700_000_000_000));
    let reply = hub.publish(&foreign(vec![root], 1, "the only reply"));
    (root, reply)
}

#[test]
// r[verify req-dag-03] The frontier is every leaf of the topic, derived.
fn topic_leaves_is_the_frontier_and_a_send_continues_it_exactly() {
    // RFC 001 §2.5: empty parents on a non-empty topic are refused, and the
    // frontier a client must name is the topic's leaves. Before #92 the shell
    // guessed "the newest row", which is one tip, not the frontier.
    let hub = FakeHub::new(5_000);
    let general = topic(0x72);
    let (root, reply) = one_room(&hub, general);
    // Two independent children of the reply: the frontier is two leaves.
    let left = hub.publish(&foreign(vec![reply], 2, "left branch"));
    let right = hub.publish(&foreign(vec![reply], 3, "right branch"));
    let mut core = core_with(31);
    core.sync(&hub).expect("sync");

    let mut leaves = core.topic_leaves(SPACE, general).expect("leaves");
    leaves.sort();
    let mut expected = vec![left, right];
    expected.sort();
    assert_eq!(leaves, expected, "the frontier is every leaf, not one tip");
    assert!(!leaves.contains(&root) && !leaves.contains(&reply));

    // Naming the frontier is accepted by the local §2.4 check...
    let draft = Draft::text(SPACE, leaves.clone(), "continuing both branches").in_topic(general);
    let write = core
        .enqueue(draft)
        .expect("the frontier is a legal parent set");

    // ...and the Hub sees the target topic with the node, not just the node.
    assert!(write.node_id().is_some());
    let report = core.flush_outbox(&hub).expect("flush");
    assert_eq!(report.acked.len(), 1);
    let state = hub.state.borrow();
    assert_eq!(
        state.targets.last().cloned().expect("a submission"),
        Some(PostTarget::Topic(general)),
        "the target_topic must reach the transport, or a real Hub cannot place the reply"
    );
    drop(state);
    // The merge joined both branches, so the frontier is the new node alone.
    assert_eq!(
        core.topic_leaves(SPACE, general).expect("leaves"),
        vec![report.acked[0].node_id]
    );
}

#[test]
fn a_reply_that_names_another_topics_topic_is_refused_before_it_is_queued() {
    // RFC 001 §2.4: `UnattachedReply`. A real Hub refuses this, so storing it
    // would leave a draft that jams the outbox until it is refused (the #94
    // shape, one rule along).
    let hub = FakeHub::new(5_000);
    let general = topic(0x73);
    let elsewhere = topic(0x74);
    let (_, reply) = one_room(&hub, general);
    let other_root = hub.publish(&foreign(vec![], 50_000, "another room"));
    hub.publish_op(create_topic(
        elsewhere,
        other_root,
        "elsewhere",
        1_700_000_200_000,
    ));
    let mut core = core_with(32);
    core.sync(&hub).expect("sync");

    let refused = core.enqueue(Draft::text(SPACE, vec![reply], "wrong room").in_topic(elsewhere));
    assert!(
        matches!(
            &refused,
            Err(CoreError::InvalidDraft(message)) if message.contains("UnattachedReply")
        ),
        "{refused:?}"
    );
    assert_eq!(core.cache().outbox_len().expect("len"), 0);

    // A reply may not open a topic either: only a root does that.
    let refused = core.enqueue(
        Draft::text(SPACE, vec![reply], "opening a room").with_target_topic(PostTarget::NewTopic {
            topic_id: elsewhere,
            slug: "nope".to_owned(),
            default_lens: LensKind::Stream,
        }),
    );
    assert!(
        matches!(
            &refused,
            Err(CoreError::InvalidDraft(message)) if message.contains("must continue an existing topic")
        ),
        "{refused:?}"
    );
    assert_eq!(core.cache().outbox_len().expect("len"), 0);

    // And the right topic is accepted — the check is not just "refuse replies".
    core.enqueue(Draft::text(SPACE, vec![reply], "right room").in_topic(general))
        .expect("the parents' own topic is legal");
}

#[test]
fn a_queued_draft_remembers_its_target_topic_across_a_restart() {
    // A draft queued offline is submitted after a restart, by which time the
    // partition may have changed. Re-deriving the target would put the message
    // in a different room than the user wrote it for, so it is stored.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("core.sqlite");
    let hub = FakeHub::new(5_000);
    let general = topic(0x75);
    let (_, reply) = one_room(&hub, general);
    let mut core = Core::open(
        &path,
        Arc::new(TestSigner(common::me())),
        Arc::new(TestEnv::new(33)),
    )
    .expect("open");
    register_space(&core);
    core.sync(&hub).expect("sync");
    let new_topic = PostTarget::NewTopic {
        topic_id: topic(0x76),
        slug: "a-fresh-room".to_owned(),
        default_lens: LensKind::Board,
    };
    let root_draft =
        Draft::text(SPACE, vec![], "opening a board").with_target_topic(new_topic.clone());
    let root = core.enqueue(root_draft).expect("root with a new topic");
    core.enqueue(Draft::text(SPACE, vec![reply], "queued reply").in_topic(general))
        .expect("reply");
    drop(core);

    let core = Core::open(
        &path,
        Arc::new(TestSigner(common::me())),
        Arc::new(TestEnv::new(34)),
    )
    .expect("reopen");
    let queued = core.cache().outbox().expect("outbox");
    assert_eq!(queued.len(), 2);
    assert_eq!(queued[0].target_topic.as_ref(), Some(&new_topic));
    assert_eq!(
        queued[1].target_topic,
        Some(PostTarget::Topic(general)),
        "the reply still names the room the user wrote it for"
    );
    assert_eq!(queued[0].key().2, root.client_nonce);
}

#[test]
fn quotes_are_encoded_into_the_signed_payload_and_read_back_on_the_row() {
    // RFC 001 §2.2: a partial quote is a node id plus a UTF-8 byte span. The
    // span belongs to the *quoted* body, so the shell's selection offset goes
    // straight through.
    let hub = FakeHub::new(5_000);
    let general = topic(0x77);
    let (root, _) = one_room(&hub, general);
    let mut core = core_with(35);
    core.sync(&hub).expect("sync");

    let quote = passband_proto::PartialQuote {
        target: root,
        start_utf8: 0,
        end_utf8: 4,
    };
    let write = core
        .enqueue(
            Draft::text_quoting(SPACE, vec![root], "yes, this part", vec![quote.clone()])
                .in_topic(general),
        )
        .expect("enqueue a quote reply");
    let entry = core
        .pending(SPACE)
        .expect("pending")
        .into_iter()
        .find(|entry| entry.node_id == write.node_id().expect("signed"))
        .expect("the queued row");
    assert_eq!(entry.quotes, vec![quote.clone()], "quotes ride the row");
    assert_eq!(entry.parents, vec![root], "and so do the parents");

    // The signed payload is what the signature covers: decode it back the way a
    // Hub does, and the quote must be there.
    let wire = write.wire.clone().expect("signed");
    let decoded = canonical_decode::<NodePayload>(wire.payload.as_deref().expect("body"))
        .expect("a Hub decodes the payload");
    match decoded {
        NodePayload::Message(message) => assert_eq!(message.quotes, vec![quote]),
        other => panic!("wrong payload kind: {other:?}"),
    }
}

#[test]
fn a_plain_text_row_carries_its_parents_and_an_empty_quote_list() {
    let hub = FakeHub::new(5_000);
    let general = topic(0x78);
    let (root, reply) = one_room(&hub, general);
    let mut core = core_with(36);
    core.sync(&hub).expect("sync");
    let timeline = core.timeline(SPACE).expect("timeline");
    let root_row = timeline
        .iter()
        .find(|entry| entry.node_id == root)
        .expect("root row");
    assert!(root_row.parents.is_empty(), "a root names no parents");
    assert!(root_row.quotes.is_empty());
    let reply_row = timeline
        .iter()
        .find(|entry| entry.node_id == reply)
        .expect("reply row");
    assert_eq!(
        reply_row.parents,
        vec![root],
        "a reply names what it answers"
    );
}

#[test]
// r[verify req-dag-11+2] An annotation has no parents and a real target.
fn an_annotations_payload_kinds_are_queued_and_decoded_by_core() {
    // #92 item 7: only text messages could be queued. A reaction, an edit and a
    // redaction are detached annotations (RFC 001 §2.3, REQ-DAG-11).
    let hub = FakeHub::new(5_000);
    let general = topic(0x79);
    let (root, _) = one_room(&hub, general);
    let mut core = core_with(37);
    core.sync(&hub).expect("sync");

    let reaction = core
        .enqueue_annotation(
            SPACE,
            NodeKind::Reaction,
            root,
            canonical_cbor(&NodePayload::Reaction(ReactionPayload {
                emote_ref: passband_proto::EmoteRef::Unicode {
                    value: "🐶".to_owned(),
                },
                placement: None,
                remove: false,
            })),
        )
        .expect("a reaction");
    let reaction_row = core
        .pending(SPACE)
        .expect("pending")
        .into_iter()
        .find(|entry| entry.node_id == reaction.node_id().expect("signed"))
        .expect("the reaction row");
    assert_eq!(reaction_row.kind, NodeKind::Reaction);
    assert!(
        reaction_row.parents.is_empty(),
        "an annotation has no parent edges"
    );

    let redact = core
        .enqueue_annotation(
            SPACE,
            NodeKind::Redact,
            root,
            canonical_cbor(&NodePayload::Redact(RedactPayload {
                reason: Some("off topic".to_owned()),
            })),
        )
        .expect("a redaction");
    assert!(redact.node_id().is_some());
    let edit = core
        .enqueue_annotation(
            SPACE,
            NodeKind::Edit,
            root,
            canonical_cbor(&NodePayload::Edit(passband_proto::EditPayload::Message(
                MessagePayload {
                    body: "fixed".to_owned(),
                    quotes: Vec::new(),
                    cross_posts: Vec::new(),
                    attachments: Vec::new(),
                    emote_refs: Vec::new(),
                },
            ))),
        )
        .expect("an edit");
    assert!(edit.node_id().is_some());
    assert_eq!(core.cache().outbox_len().expect("len"), 3);

    // Not an annotation, an unknown target, and a target that is itself an
    // annotation are all refused rather than queued.
    let refused = core.enqueue_annotation(SPACE, NodeKind::Message, root, Vec::new());
    assert!(
        matches!(refused, Err(CoreError::InvalidDraft(_))),
        "{refused:?}"
    );
    let refused = core.enqueue_annotation(SPACE, NodeKind::Reaction, NodeId([9; 32]), Vec::new());
    assert!(
        matches!(refused, Err(CoreError::InvalidDraft(_))),
        "{refused:?}"
    );
    let refused = core.enqueue_annotation(
        SPACE,
        NodeKind::Reaction,
        reaction.node_id().expect("id"),
        Vec::new(),
    );
    assert!(
        matches!(refused, Err(CoreError::InvalidDraft(_))),
        "{refused:?}"
    );
    assert_eq!(core.cache().outbox_len().expect("len"), 3);

    // An edit is an annotation, so the Hub admits it; a redaction and a
    // reaction too. The fake Hub checks kinds the way the store does.
    let report = core.flush_outbox(&hub).expect("flush");
    assert_eq!(report.acked.len(), 3);
    assert!(report.refused.is_empty());
}

#[test]
fn a_purged_payload_is_distinguishable_from_an_empty_one() {
    // REQ-DAG-12 and #92 item 7: `text == nil` covered a purged body, an empty
    // body and an undecodable one, so a row could not say "Payload purged".
    // `payload_present` is the field that separates them: a purge is a stored
    // row with no payload bytes, an empty body is stored bytes that decode to
    // no text.
    let root = foreign(vec![], 0, "root");
    let empty = foreign(vec![node_id(&root.envelope)], 1, "");
    let purged = foreign(vec![node_id(&root.envelope)], 2, "taken down");
    let mut header_only = purged.clone();
    header_only.payload = None;

    let mut cache = SpaceCache::open_in_memory().expect("cache");
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register");
    for wire in [&root, &empty, &header_only] {
        common::ingest(&mut cache, wire).expect("ingest");
    }
    let purged_row = cache
        .node(SPACE, node_id(&header_only.envelope))
        .expect("read")
        .expect("row");
    assert!(
        purged_row.payload.is_none(),
        "a purge is a stored envelope with no body: the row says so"
    );
    let empty_row = cache
        .node(SPACE, node_id(&empty.envelope))
        .expect("read")
        .expect("row");
    assert!(
        empty_row.payload.is_some(),
        "an empty body is still a present payload"
    );
    assert_eq!(
        passband_core::search::payload_text(empty_row.payload.as_deref().expect("present")),
        None,
        "an empty body has no text, which is why `text` alone cannot say 'purged'"
    );
}

#[test]
fn a_system_event_has_a_display_string_not_an_empty_row() {
    // #92 item 7: `payload_text` returned `None` for `SystemEvent`, so a join
    // notice rendered as a blank row.
    let payload = canonical_cbor(&NodePayload::SystemEvent(
        passband_proto::SystemEventPayload::Joined {
            principal: PrincipalId([0xAB; 32]),
        },
    ));
    let text = passband_core::search::payload_text(&payload).expect("a system event has text");
    assert!(text.contains("joined"), "{text}");
    assert!(text.contains("abababab"), "the actor is named: {text}");
    assert_eq!(
        passband_core::search::system_event_text(&passband_proto::SystemEventPayload::TopicEvent {
            topic_id: topic(1),
            summary: "#general was carved out".to_owned(),
        }),
        "#general was carved out"
    );
}

// ---------------------------------------------------------------------------
// #92: carve preview and naming operations decode their refusals
// ---------------------------------------------------------------------------

/// A room whose stream is `root -> a -> b -> c`, with the topic created.
fn seeded_stream(hub: &FakeHub, topic_id: TopicId, length: usize) -> Vec<NodeId> {
    let root = hub.publish(&foreign(vec![], 0, "root"));
    hub.publish_op(create_topic(topic_id, root, "general", 1_700_000_000_000));
    let mut chain = vec![root];
    for n in 1..length {
        let parent = *chain.last().expect("root");
        chain.push(hub.publish(&foreign(vec![parent], n as u64, "reply")));
    }
    chain
}

#[test]
// r[verify req-dag-07] Preview and Name cannot disagree.
// r[verify req-dag-08] A refusal leaves the partition byte-identical.
// r[verify req-dag-06] Name then Unname restores the partition.
fn preview_and_name_agree_and_a_whole_topic_or_a_root_is_refused_with_its_node() {
    // REQ-DAG-07: Preview and Name must not disagree. The refusals #92 asks for
    // are the ones a UI attaches inline, so they must carry the id.
    let hub = FakeHub::new(5_000);
    let general = topic(0x7b);
    let chain = seeded_stream(&hub, general, 4);
    let mut core = core_with(40);
    core.sync(&hub).expect("sync");

    // A carve of the middle of the stream is a legal run.
    let carve_topic = topic(0x7c);
    let preview = passband_dag::carve::preview(
        &core.cache().space_state(SPACE).expect("state"),
        &[chain[1]],
    )
    .expect("a middle carve is legal");
    assert_eq!(preview.home, general);
    assert_eq!(preview.run_root, chain[1]);
    assert_eq!(preview.nodes.len(), 3, "the run and everything below it");

    let outcome = core
        .apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: carve_topic,
                tops: vec![chain[1]],
                slug: "tangent".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("name applies");
    assert_eq!(outcome, Some(carve_topic));
    // The carved nodes moved: the topic's own stream is the source root only.
    assert_eq!(
        core.linear_stream(SPACE, general).expect("source"),
        vec![chain[0]],
        "the run left the source topic"
    );
    assert_eq!(
        core.linear_stream(SPACE, carve_topic).expect("carved"),
        chain[1..].to_vec()
    );
    // And it is undone by Unname (REQ-DAG-06).
    core.apply_naming_op(
        SPACE,
        NamingOpKind::Unname {
            topic_id: carve_topic,
        },
    )
    .expect("unname");
    assert_eq!(core.linear_stream(SPACE, general).expect("restored"), chain);

    // A carve that would take the whole topic: `WholeTopic`, with the topic id.
    let whole = core.apply_naming_op(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(0x7d),
            tops: vec![chain[0]],
            slug: "everything".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    match whole {
        Err(CoreError::Refused(RefusalCode::WholeTopic { topic_id })) => {
            assert_eq!(topic_id, general);
        },
        other => panic!("expected WholeTopic, got {other:?}"),
    }
    // A refusal changes nothing (REQ-DAG-08).
    assert_eq!(
        core.linear_stream(SPACE, general).expect("unchanged"),
        chain
    );
    assert_eq!(core.topics(SPACE).expect("topics").len(), 1);

    // A carve whose run root is parentless: `ParentlessRoot`, with the node.
    // A parentless root needs a home before it can be carved at all, so the
    // fixture puts a second root into a topic of its own and moves it into
    // `general` — which then holds two parentless roots and more than one run,
    // so carving just the root is neither `WholeTopic` nor `UnknownNode`.
    let side = hub.publish(&foreign(vec![], 9_000, "another root"));
    let second = topic(0x7e);
    hub.publish_op(create_topic(second, side, "second", 1_700_000_300_000));
    let mut core2 = core_with(41);
    core2.sync(&hub).expect("sync");
    core2
        .apply_naming_op(
            SPACE,
            NamingOpKind::Move {
                tops: vec![side],
                dest_topic: general,
            },
        )
        .expect("move the second root into general");
    let outcome = core2.apply_naming_op(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(0x7f),
            tops: vec![side],
            slug: "from-root".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    match outcome {
        Err(CoreError::Refused(RefusalCode::ParentlessRoot { node_id })) => {
            assert_eq!(node_id, side);
        },
        other => panic!("expected ParentlessRoot, got {other:?}"),
    }
    // Unname cannot dissolve a top-level topic either.
    let outcome = core2.apply_naming_op(SPACE, NamingOpKind::Unname { topic_id: general });
    match outcome {
        Err(CoreError::Refused(RefusalCode::TopLevelTopic { topic_id })) => {
            assert_eq!(topic_id, general);
        },
        other => panic!("expected TopLevelTopic, got {other:?}"),
    }
    // A duplicate slug is refused and names the slug.
    let other_topic = topic(0x82);
    core2
        .apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: other_topic,
                tops: vec![chain[1]],
                slug: "tangent-again".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("a carved topic");
    let outcome = core2.apply_naming_op(
        SPACE,
        NamingOpKind::Rename {
            topic_id: other_topic,
            slug: "general".to_owned(),
        },
    );
    match outcome {
        Err(CoreError::Refused(RefusalCode::DuplicateSlug { slug })) => assert_eq!(slug, "general"),
        other => panic!("expected DuplicateSlug, got {other:?}"),
    }
}

#[test]
// r[verify req-dag-13] A signed op replays to the same partition.
fn a_naming_op_is_signed_and_replays_to_the_same_partition() {
    // REQ-DAG-13: the op this device applies must be replayable from its signed
    // form alone, or a mirror would derive a different partition.
    let hub = FakeHub::new(5_000);
    let general = topic(0x80);
    let chain = seeded_stream(&hub, general, 3);
    let mut core = core_with(42);
    core.sync(&hub).expect("sync");
    let carved = topic(0x81);
    core.apply_naming_op(
        SPACE,
        NamingOpKind::Name {
            topic_id: carved,
            tops: vec![chain[1]],
            slug: "tangent".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("name");

    let applied = core.cache().space_state(SPACE).expect("state");
    // A *fresh* engine holding the same nodes, with no naming ops applied: only
    // the signed log can produce the partition, so replaying into the engine
    // that already holds it would prove nothing.
    let mut fresh = core_with(43);
    // Parents first: a `BTreeMap` walk would hit a child before its parent.
    let nodes: Vec<_> = core
        .cache()
        .nodes(SPACE)
        .expect("nodes")
        .into_values()
        .collect();
    let mut pending = nodes;
    while !pending.is_empty() {
        let before = pending.len();
        let mut remaining = Vec::new();
        for wire in pending {
            match common::ingest(fresh.cache_mut(), &wire) {
                Ok(_) => {},
                Err(CoreError::ParentMissing(_)) => remaining.push(wire),
                Err(error) => panic!("ingest: {error:?}"),
            }
        }
        assert!(
            remaining.len() < before,
            "no node could be ingested: the fixture has a cycle"
        );
        pending = remaining;
    }
    let mut log = FrameLog::new(SPACE);
    for frame in hub.frames() {
        log.push(frame);
    }
    // The cache's own naming log is what carries our applied op.
    let snapshot = core.cache().snapshot(SPACE).expect("snapshot");
    assert_eq!(snapshot.naming_ops.len(), 2, "CreateTopic + Name");
    for (_, body) in &snapshot.naming_ops {
        log.push(Frame::NamingOp(
            canonical_decode(body).expect("a stored op is canonical"),
        ));
    }
    // Nothing is named before the log is replayed.
    assert!(
        fresh.topics(SPACE).expect("topics").is_empty(),
        "a fresh engine derives no topics from nodes alone"
    );
    fresh.replay(&log).expect("replay");
    let replayed_state = fresh.cache().space_state(SPACE).expect("state");
    assert_eq!(
        applied.topics, replayed_state.topics,
        "a replayed log derives the same topic rows"
    );
    assert_eq!(applied.move_ledger, replayed_state.move_ledger);
}

// ---------------------------------------------------------------------------
// REQ-SYN-03
// ---------------------------------------------------------------------------

#[test]
// r[verify req-syn-03]
fn a_send_is_rendered_well_inside_fifty_milliseconds() {
    let hub = FakeHub::new(5_000);
    let mut client = core_with(1);
    let tip = seed_room(&hub, 1_000, topic(0x64));
    client.sync(&hub).expect("hydrate");

    // Send-to-render: sign + persist the draft, then read back what the shell
    // draws for it. No network call happens in between.
    let started = Instant::now();
    let write = client
        .enqueue(Draft::text(
            SPACE,
            vec![tip],
            "rendered before the hub answers",
        ))
        .expect("enqueue");
    let pending = client.pending(SPACE).expect("pending");
    let elapsed = started.elapsed();

    assert_eq!(pending.len(), 1);
    assert_eq!(Some(pending[0].node_id), write.node_id());
    assert_eq!(pending[0].status, EntryStatus::Pending { attempts: 0 });
    assert_eq!(
        pending[0].payload.as_deref(),
        Some(message_payload("rendered before the hub answers").as_slice())
    );
    println!("send-to-render with 1,000 cached messages: {elapsed:?}");
    assert!(
        elapsed.as_millis() < 50,
        "optimistic render took {elapsed:?}, budget is 50 ms"
    );

    // The full re-render agrees, and is reported (not gated) for visibility.
    let started = Instant::now();
    let timeline = client.timeline(SPACE).expect("timeline");
    println!("full timeline of 1,001 entries: {:?}", started.elapsed());
    assert_eq!(timeline.len(), 1_001);
    assert_eq!(timeline.last().map(|e| e.node_id), write.node_id());
}

#[test]
// r[verify req-syn-03]
fn a_cold_sync_of_1000_messages_fits_the_cell_link_budget() {
    let hub = FakeHub::new(5_000);
    seed_room(&hub, 1_000, topic(0x65));
    assert_eq!(hub.node_count(), 1_000);

    // File-backed, like a phone: per-commit fsync cost is part of the budget.
    let dir = tempfile::tempdir().expect("tempdir");
    let mut client = Core::open(
        &dir.path().join("cold.sqlite"),
        Arc::new(TestSigner(common::me())),
        Arc::new(TestEnv::new(1)),
    )
    .expect("open");
    register_space(&client);
    let link = Throttled::new(&hub, CongestionController::RateBased);
    let started = Instant::now();
    let result = client.sync(&link).expect("cold sync");
    // Wall time minus the Hub's own encoding work: decode, ordering, and the
    // SQLite writes are all client time and stay in.
    let cpu_ms = started.elapsed().as_secs_f64() * 1_000.0 - link.hub_ms.get();
    let total_ms = cpu_ms + link.network_ms.get();

    assert_eq!(result.spaces[0].outcome.nodes, 1_000);
    assert_eq!(client.timeline(SPACE).expect("timeline").len(), 1_000);

    let per_node = link.down_bytes.get() as f64 / 1_000.0;
    let loss_based = LinkModel::cell(CongestionController::LossBased);
    let loss_based_ms = cpu_ms
        + loss_based.exchange_ms(2 * CURSOR_BYTES, CURSOR_BYTES)
        + loss_based.exchange_ms(CURSOR_BYTES, link.down_bytes.get() - CURSOR_BYTES);
    println!(
        "REQ-SYN-03 cold sync: controller={:?}, {:.0} B/node down (zstd batch), \
         network {:.0} ms + local apply {:.0} ms = {:.0} ms \
         (loss-based controller would take {:.0} ms)",
        link.link.controller,
        per_node,
        link.network_ms.get(),
        cpu_ms,
        total_ms,
        loss_based_ms,
    );
    // The budget describes the shipped (optimized) client. An unoptimized test
    // build spends several times longer in CBOR and SQLite glue, so it reports
    // the number and CI gates it in the `--release` step instead; the network
    // half is deterministic and is gated everywhere.
    assert!(
        link.network_ms.get() < 2_500.0,
        "the transfer alone exceeds the budget"
    );
    if cfg!(debug_assertions) {
        println!("debug build: wall-clock budget reported only; gated under --release");
    } else {
        assert!(
            total_ms < 2_500.0,
            "cold sync took {total_ms:.0} ms on the cell link, budget is 2,500 ms"
        );
    }
}

// ---------------------------------------------------------------------------
// Outbox
// ---------------------------------------------------------------------------

#[test]
fn a_crash_mid_flush_posts_every_draft_exactly_once_after_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("client.sqlite");
    let hub = FakeHub::new(5_000);
    let root = seed_room(&hub, 3, topic(0x66));
    let env = Arc::new(TestEnv::new(77));

    let mut ids = Vec::new();
    {
        let mut core =
            Core::open(&path, Arc::new(TestSigner(common::me())), env.clone()).expect("open");
        register_space(&core);
        core.sync(&hub).expect("sync");
        let mut parent = root;
        for body in ["first", "second", "third"] {
            let write = core
                .enqueue(Draft::text(SPACE, vec![parent], body))
                .expect("enqueue");
            parent = write.node_id().expect("signed");
            ids.push(parent);
        }
        // The Hub commits the second draft, then the connection dies before
        // the ack reaches us.
        hub.state.borrow_mut().fail_after_commit = Some(2);
        let error = core.flush_outbox(&hub).expect_err("connection reset");
        assert!(matches!(error, CoreError::Transport(_)), "{error:?}");
        // The process dies here: `core` is dropped with two rows queued.
    }
    hub.state.borrow_mut().fail_after_commit = None;

    let mut core = Core::open(&path, Arc::new(TestSigner(common::me())), env).expect("reopen");
    let queued: Vec<_> = core.cache().outbox().expect("outbox");
    assert_eq!(queued.len(), 2, "the unacked drafts survived the restart");
    assert_eq!(queued[0].attempts, 1, "the failed attempt was recorded");

    let report = core.flush_outbox(&hub).expect("flush after restart");
    assert_eq!(
        report
            .acked
            .iter()
            .map(|ack| ack.node_id)
            .collect::<Vec<_>>(),
        ids[1..].to_vec()
    );
    assert_eq!(core.cache().outbox_len().expect("len"), 0);

    // Exactly once on the Hub, and the retry carried byte-identical bytes.
    let frames = hub.frames();
    for id in &ids {
        let copies = frames
            .iter()
            .filter(|f| matches!(f, Frame::Node(w) if node_id(&w.envelope) == *id))
            .count();
        assert_eq!(copies, 1, "{id} must be stored exactly once");
    }
    let state = hub.state.borrow();
    assert_eq!(state.submissions.len(), 4, "1 + (crashed) 1 + retry 1 + 1");
    assert_eq!(
        state.submissions[1], state.submissions[2],
        "a retry resubmits the signed bytes, never a re-signed sibling"
    );
    drop(state);

    let timeline = core.timeline(SPACE).expect("timeline");
    assert!(
        timeline[timeline.len() - 3..]
            .iter()
            .all(|e| e.status == EntryStatus::Confirmed)
    );
}

#[test]
fn an_ack_is_mirrored_before_the_outbox_row_is_dropped() {
    // The Hub acknowledges a node whose parent this mirror does not have: it
    // lost a tail it already acknowledged. Mirroring must happen first, so
    // happen first: dropping the row before the node is stored would lose the
    // message from the outbox with nothing in its place.
    let hub = FakeHub::new(5_000);
    let mut core = core_with(14);
    core.sync(&hub).expect("sync");
    hub.state.borrow_mut().accept_orphans = true;

    let orphan = foreign(vec![NodeId([7; 32])], 920, "a parent i never saw");
    let write = PendingWrite::new(
        SPACE,
        me_principal(),
        [0x5a; 16],
        orphan.envelope.parents.clone(),
    )
    .with_body(orphan.envelope.kind, None, Vec::new(), 920);
    let write = PendingWrite {
        wire: Some(orphan),
        ..write
    };
    assert!(core.cache().enqueue(&write).expect("queue"));

    let error = core
        .flush_outbox(&hub)
        .expect_err("the mirror cannot store it");
    assert!(
        matches!(error, CoreError::ParentMissing(parent) if parent == NodeId([7; 32])),
        "{error:?}"
    );
    let queued = core.cache().outbox().expect("outbox");
    assert_eq!(
        queued.len(),
        1,
        "the acknowledged row is still queued, not silently dropped"
    );
    assert_eq!(queued[0].key(), (SPACE, me_principal(), [0x5a; 16]));
}

#[test]
fn a_nonce_reuse_refusal_stays_visible_and_is_never_retried() {
    let hub = FakeHub::new(5_000);
    let root = seed_room(&hub, 2, topic(0x67));
    let mut core = core_with(9);
    core.sync(&hub).expect("sync");

    let write = core
        .enqueue(Draft::text(SPACE, vec![root], "mine"))
        .expect("enqueue");
    // Somebody already stored a *different* node under our nonce.
    let mut squatter = write.wire.clone().expect("signed");
    squatter.payload = Some(message_payload("not mine"));
    squatter.envelope.payload_digest = payload_digest(squatter.payload.as_deref().expect("body"));
    squatter.envelope.payload_len =
        u32::try_from(squatter.payload.as_ref().expect("body").len()).expect("small");
    let existing = hub.publish(&squatter);

    let report = core.flush_outbox(&hub).expect("flush");
    assert_eq!(
        report.refused,
        vec![(write.client_nonce, RefusalCode::NonceReuse { existing })]
    );
    assert!(report.acked.is_empty());
    let last = core
        .timeline(SPACE)
        .expect("timeline")
        .pop()
        .expect("entry");
    assert_eq!(
        last.status,
        EntryStatus::Refused(RefusalCode::NonceReuse { existing })
    );

    let submitted = hub.state.borrow().submissions.len();
    core.flush_outbox(&hub).expect("flush again");
    assert_eq!(
        hub.state.borrow().submissions.len(),
        submitted,
        "never retried"
    );
}

#[test]
fn an_ack_for_a_different_node_is_a_protocol_error_not_a_success() {
    let hub = FakeHub::new(5_000);
    let root = seed_room(&hub, 2, topic(0x68));
    let mut core = core_with(10);
    core.sync(&hub).expect("sync");
    core.enqueue(Draft::text(SPACE, vec![root], "mine"))
        .expect("enqueue");
    hub.state.borrow_mut().lie_with = Some(root);

    let error = core.flush_outbox(&hub).expect_err("must not accept");
    assert!(
        matches!(error, CoreError::Transport(TransportError::Protocol(_))),
        "{error:?}"
    );
    let queued = core.cache().outbox().expect("outbox");
    assert_eq!(queued.len(), 1, "the draft is still queued");
    assert_eq!(queued[0].attempts, 1);
}

#[test]
fn drafts_are_validated_before_they_are_signed() {
    let mut core = core_with(11);
    let unknown = NodeId([9; 32]);
    assert!(matches!(
        core.enqueue(Draft::text(SPACE, vec![unknown], "orphan")),
        Err(CoreError::InvalidDraft(_))
    ));
    let first = core
        .enqueue(Draft::text(SPACE, vec![], "a root"))
        .expect("root")
        .node_id()
        .expect("signed");
    // Replying to one's own pending draft is allowed: it is queued.
    core.enqueue(Draft::text(SPACE, vec![first], "reply to pending"))
        .expect("reply to pending");
    assert!(matches!(
        core.enqueue(Draft::text(SPACE, vec![first, first], "dup")),
        Err(CoreError::InvalidDraft(_))
    ));
    let mut reaction = Draft::text(SPACE, vec![first], "+1");
    reaction.kind = NodeKind::Reaction;
    assert!(matches!(
        core.enqueue(reaction),
        Err(CoreError::InvalidDraft(_))
    ));
    assert_eq!(core.cache().outbox_len().expect("len"), 2);
}

#[test]
fn e2ee_spaces_are_kept_out_of_the_public_outbox_and_public_sync() {
    let hub = FakeHub::new(5_000);
    let mut core = core_with(12);
    let secret = SpaceId([0x99; 32]);
    core.register_space(SpaceConfig {
        space_id: secret,
        visibility: SpaceVisibility::E2eePrivate,
    })
    .expect("register");
    assert!(matches!(
        core.enqueue(Draft::text(secret, vec![], "plaintext must not leave")),
        Err(CoreError::E2eeSpace(space)) if space == secret
    ));
    let result = core.sync(&hub).expect("sync");
    assert_eq!(result.skipped_e2ee, vec![secret]);
    assert!(result.spaces.iter().all(|s| s.space_id != secret));
}

// ---------------------------------------------------------------------------
// RFC 001 §4.2
// ---------------------------------------------------------------------------

#[test]
fn a_topics_linear_stream_puts_parents_first_across_merges_and_excludes_other_topics() {
    let hub = FakeHub::new(5_000);
    let general = topic(0x69);
    seed_room(&hub, 120, general);
    let other_root = hub.publish(&foreign(vec![], 50_000, "elsewhere"));
    hub.publish(&foreign(vec![other_root], 50_001, "elsewhere reply"));
    let other = topic(0x6a);
    hub.publish_op(create_topic(
        other,
        other_root,
        "elsewhere",
        1_700_000_200_000,
    ));

    let mut core = core_with(13);
    core.sync(&hub).expect("sync");
    let stream = core.linear_stream(SPACE, general).expect("stream");
    assert_eq!(
        stream.len(),
        120,
        "every message of the topic, nothing else"
    );

    let position: BTreeMap<NodeId, usize> =
        stream.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let mut merges = 0;
    for id in &stream {
        let wire = core.cache().node(SPACE, *id).expect("read").expect("row");
        if wire.envelope.parents.len() > 1 {
            merges += 1;
        }
        for parent in &wire.envelope.parents {
            assert!(position[parent] < position[id], "parent after child");
        }
    }
    assert!(merges >= 5, "the fixture must actually contain merges");
    assert_eq!(core.linear_stream(SPACE, other).expect("other").len(), 2);
}

// ---------------------------------------------------------------------------
// The missing prerequisite: a store with no `CreateTopic` has no topics, so
// every carve preview answers `UnknownNode`. These are the engine-level proofs
// that the op a shell can now write is what fixes that.
// ---------------------------------------------------------------------------

#[test]
// r[verify req-dag-13] A created topic replays from its signed op alone.
// r[verify req-dag-07] Preview agrees with the solver once a topic exists.
fn a_created_topic_is_what_lets_a_carve_preview_plan_instead_of_unknown_node() {
    // The measured baseline this card exists to beat: a root enqueued through
    // the outbox and flushed leaves the store with zero topics, because a
    // post's `NewTopic` request is not itself a naming op. Preview then has no
    // partition to answer from.
    let hub = FakeHub::new(5_000);
    let mut core = core_with(70);
    let general = topic(0x91);
    let root = hub.publish(&foreign(vec![], 0, "root opens the room"));
    core.sync(&hub).expect("sync");

    assert_eq!(
        core.topics(SPACE).expect("topics"),
        Vec::new(),
        "a client derives topics only from replayed naming ops"
    );
    assert_eq!(
        passband_dag::carve::preview(&core.cache().space_state(SPACE).expect("state"), &[root]),
        Err(RefusalCode::UnknownNode { node_id: root })
    );

    // The op a shell can now write.
    let outcome = core
        .apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: general,
                root,
                slug: "general".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("create the topic");
    assert_eq!(outcome, Some(general));

    let topics = core.topics(SPACE).expect("topics");
    assert_eq!(topics, vec![(general, "general".to_owned())]);
    assert_eq!(
        core.topic_leaves(SPACE, general).expect("leaves"),
        vec![root],
        "the created topic's frontier is its root"
    );
    // The baseline, beaten: preview now describes a real carve of that topic's
    // one reply. A reply first, so the whole-topic rule does not answer instead.
    let reply = hub.publish(&foreign(vec![root], 1, "a reply"));
    core.sync(&hub).expect("sync");
    let plan =
        passband_dag::carve::preview(&core.cache().space_state(SPACE).expect("state"), &[reply])
            .expect("now there is a topic to carve out of");
    assert_eq!(plan.home, general);
    assert_eq!(plan.nodes, BTreeSet::from([reply]));

    // And it replays: a fresh engine holding the same nodes derives the same
    // topic from the signed op alone, which is the whole reason the FFI must not
    // mint a topic locally (REQ-DAG-13).
    let mut fresh = core_with(71);
    for id in [root, reply] {
        let wire = core.cache().node(SPACE, id).expect("read").expect("row");
        common::ingest(fresh.cache_mut(), &wire).expect("ingest");
    }
    assert!(fresh.topics(SPACE).expect("topics").is_empty());
    let mut log = FrameLog::new(SPACE);
    for (_, body) in core.cache().snapshot(SPACE).expect("snapshot").naming_ops {
        log.push(Frame::NamingOp(
            canonical_decode(&body).expect("a stored op is canonical"),
        ));
    }
    fresh.replay(&log).expect("replay");
    assert_eq!(
        fresh.topics(SPACE).expect("topics"),
        vec![(general, "general".to_owned())],
        "the signed CreateTopic is the only record of the topic"
    );
}

#[test]
// r[verify req-dag-08] A refused CreateTopic leaves the partition byte-identical.
fn create_topic_is_refused_for_a_taken_id_an_unknown_root_and_a_duplicate_slug() {
    let hub = FakeHub::new(5_000);
    let general = topic(0x92);
    let chain = seeded_stream(&hub, general, 3);
    let mut core = core_with(72);
    core.sync(&hub).expect("sync");
    let before = core.cache().snapshot(SPACE).expect("snapshot");

    // A taken topic id.
    match core.apply_naming_op(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root: chain[0],
            slug: "another".to_owned(),
            default_lens: LensKind::Stream,
        },
    ) {
        Err(CoreError::Refused(RefusalCode::DuplicateSlug { slug })) => {
            assert_eq!(slug, "another");
        },
        other => panic!("expected DuplicateSlug for a taken id, got {other:?}"),
    }

    // An unknown root.
    match core.apply_naming_op(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id: topic(0x93),
            root: NodeId([0xAA; 32]),
            slug: "ghost".to_owned(),
            default_lens: LensKind::Stream,
        },
    ) {
        Err(CoreError::Refused(RefusalCode::UnknownNode { node_id })) => {
            assert_eq!(node_id, NodeId([0xAA; 32]));
        },
        other => panic!("expected UnknownNode for an unknown root, got {other:?}"),
    }

    // An annotation is never a root (REQ-DAG-11): it rides a target's home and
    // cannot open a topic.
    let reaction = core
        .enqueue_annotation(
            SPACE,
            NodeKind::Reaction,
            chain[0],
            canonical_cbor(&NodePayload::Reaction(ReactionPayload {
                emote_ref: passband_proto::EmoteRef::Unicode {
                    value: "🐶".to_owned(),
                },
                placement: None,
                remove: false,
            })),
        )
        .expect("a reaction");
    let reaction_id = reaction.node_id().expect("signed");
    let before_note = core.cache().snapshot(SPACE).expect("snapshot");
    match core.apply_naming_op(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id: topic(0x94),
            root: reaction_id,
            slug: "from-a-reaction".to_owned(),
            default_lens: LensKind::Stream,
        },
    ) {
        Err(CoreError::Refused(RefusalCode::UnknownNode { node_id })) => {
            assert_eq!(node_id, reaction_id);
        },
        other => panic!("expected UnknownNode for an annotation root, got {other:?}"),
    }
    assert_eq!(
        core.cache().snapshot(SPACE).expect("snapshot"),
        before_note,
        "REQ-DAG-08: a refused CreateTopic changed the cache"
    );

    // A duplicate slug: a Hub stores `(space, slug)` uniquely, so a slug
    // `general` already holds must be refused here rather than diverging.
    match core.apply_naming_op(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id: topic(0x95),
            root: chain[1],
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    ) {
        Err(CoreError::Refused(RefusalCode::DuplicateSlug { slug })) => {
            assert_eq!(slug, "general");
        },
        other => panic!("expected DuplicateSlug, got {other:?}"),
    }

    assert_eq!(
        core.cache().snapshot(SPACE).expect("snapshot"),
        before,
        "REQ-DAG-08: no refusal may change the partition or the log"
    );
    assert_eq!(core.topics(SPACE).expect("topics").len(), 1);
}

#[test]
// r[verify req-dag-13] A created topic replays to the same partition.
fn the_create_topic_op_a_shell_writes_matches_the_one_a_hub_stores() {
    // The op crosses as `FfiNamingOp` now, but the record it becomes is the
    // `SignedNamingOp` a Hub commits beside the root and a Mirror replays. This
    // is the same flow the Swift smoke test drives, checked here against the
    // real core so a decode failure would be a build failure rather than a
    // surprise on a phone.
    let hub = FakeHub::new(5_000);
    let mut core = core_with(73);
    let general = topic(0x96);
    let root = hub.publish(&foreign(vec![], 0, "root"));
    core.sync(&hub).expect("sync");

    core.apply_naming_op(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("create the topic");

    // The stored record is canonical CBOR of a SignedNamingOp that validates —
    // including `op_id` and the UUIDv7 rule — exactly as a Hub would check it.
    let snapshot = core.cache().snapshot(SPACE).expect("snapshot");
    assert_eq!(snapshot.naming_ops.len(), 1);
    let op: SignedNamingOp =
        canonical_decode(&snapshot.naming_ops[0].1).expect("a stored op decodes");
    op.validate().expect("the stored op passes the wire rules");
    assert_eq!(
        op.op,
        NamingOpKind::CreateTopic {
            topic_id: general,
            root,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        }
    );
    assert_eq!(op.space_id, SPACE);
    assert_eq!(op.actor, me_principal());
}

#[test]
// r[verify req-dag-08] A refusal leaves the partition byte-identical.
fn opening_a_topic_over_an_already_homed_root_reports_a_defect_rather_than_guessing() {
    // `REQ-DAG-01` in the shape a caller can reach by mistake: a root belongs to
    // exactly one topic. A `CreateTopic` naming a root that already has a home
    // does not *steal* it — the resolver must then choose, and a resolver that
    // chose silently would move a live topic's rows out from under a user. This
    // pins the boundary as it stands: the op replays (it is a signed record and
    // a Hub may already hold it) and the ambiguity surfaces as the
    // `DuplicateOrigin` defect. A shell must post a fresh parentless root into
    // `NewTopic` instead, which is what M1-13c's flow does.
    let hub = FakeHub::new(5_000);
    let general = topic(0x97);
    let (root, _reply) = one_room(&hub, general);
    let mut core = core_with(74);
    core.sync(&hub).expect("sync");
    let before = core.cache().snapshot(SPACE).expect("snapshot");

    // The root is already `general`'s origin. A second topic claiming it would
    // resolve to two homes, which is the defect `DuplicateOrigin` reports.
    let created = core
        .apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: topic(0x98),
                root,
                slug: "a-second-view".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("the op applies");
    assert_eq!(created, Some(topic(0x98)));
    // What matters is that the op does not *steal* or silently re-point the
    // root: `general` keeps it as an origin and the split is reported as the
    // defect `REQ-DAG-01` names, never resolved by guessing. (A shell is
    // expected to post a fresh parentless root into `NewTopic` instead; the
    // invariant is what catches one that does not.)
    let defects = core.ownership_defects(SPACE).expect("defects");
    assert!(
        defects.iter().any(|defect| matches!(
            defect,
            passband_dag::ownership::OwnershipDefect::DuplicateOrigin { node_id } if *node_id == root
        )),
        "two topics claiming one origin must be reported, never silently resolved: {defects:?}"
    );
    // Nothing about the *previous* partition changed: the first topic is intact.
    let after = core.cache().snapshot(SPACE).expect("snapshot");
    assert_eq!(after.layer2.topics.len(), 2);
    assert_ne!(after, before, "the second topic was created");
    assert_eq!(
        core.topics(SPACE).expect("topics").len(),
        2,
        "both topics exist; the report is the defect, not a missing row"
    );
}

#[test]
// r[verify req-dag-13]
fn a_hub_seq_stream_with_racing_skew_timestamped_moves_matches_the_active_hub() {
    // #134-5 (review round 6 item 1): two peers both Move reply `a` home,
    // chaining on the same `prev_op_id`. A's clock is 60s fast so its
    // `authored_at_ms` is LATER, but the Hub admitted A first (seq N) and B
    // second (seq N+1) and its live graph ends with `a` in T2. A client that
    // syncs the `seq` stream must derive the Hub's partition, not a
    // timestamp-reordered one.
    let hub = FakeHub::new(5_000);
    let g = topic(0x71);
    let t1 = topic(0x72);
    let t2 = topic(0x73);
    let g_root = hub.publish(&foreign(vec![], 1, "g root"));
    hub.publish_op(create_topic(g, g_root, "g", 1_700_000_000_000));
    let t1_root = hub.publish(&foreign(vec![], 2, "t1 root"));
    hub.publish_op(create_topic(t1, t1_root, "t1", 1_700_000_001_000));
    let t2_root = hub.publish(&foreign(vec![], 3, "t2 root"));
    hub.publish_op(create_topic(t2, t2_root, "t2", 1_700_000_002_000));
    let a = hub.publish(&foreign(vec![g_root], 4, "a reply"));
    let head = hub
        .frames()
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::NamingOp(op) => Some(*op.op_id),
            _ => None,
        })
        .next_back()
        .expect("the t2 create op");
    // A: fast clock (LATER authored_at_ms), admitted FIRST by the Hub.
    let a_move = naming_op(
        Some(head),
        1_700_000_070_000,
        NamingOpKind::Move {
            tops: vec![a],
            dest_topic: t1,
        },
    );
    // B: honest clock (EARLIER authored_at_ms), admitted SECOND.
    let b_move = naming_op(
        Some(head),
        1_700_000_010_000,
        NamingOpKind::Move {
            tops: vec![a],
            dest_topic: t2,
        },
    );
    hub.publish_op(a_move.clone());
    hub.publish_op(b_move.clone());

    // The active Hub's live graph: A applied at seq N, B at seq N+1.
    let mut active = passband_dag::SpaceState::new();
    for frame in hub.frames() {
        match frame {
            Frame::Node(wire) => {
                let id = node_id(&wire.envelope);
                active.nodes.insert(
                    id,
                    passband_dag::NodeHeader::topology(
                        id,
                        wire.envelope.parents.clone(),
                        wire.envelope.kind,
                        wire.envelope.authored_at_ms,
                    ),
                );
            },
            Frame::NamingOp(op) => {
                passband_dag::apply_one(&mut active, &op).expect("hub seq order applies");
            },
            _ => {},
        }
    }
    let hub_home = passband_dag::ownership::resolve(&active)
        .home
        .get(&a)
        .copied()
        .expect("a has a home");
    assert_eq!(hub_home, t2, "the active Hub ended with `a` in T2");

    // A fresh client syncs the Hub's ordered stream.
    let mut client = core_with(77);
    client.sync(&hub).expect("sync");
    let client_home = client
        .cache()
        .ownership(SPACE)
        .expect("ownership")
        .home
        .get(&a)
        .copied();
    assert_eq!(
        client_home,
        Some(hub_home),
        "a client must derive the active Hub's partition from the ordered stream"
    );

    // A second client that missed the whole stream and replays it as one
    // recorded FrameLog byte-matches the first.
    let mut replayer = core_with(78);
    let log = FrameLog {
        space: Some(SPACE),
        frames: hub.frames(),
        cursor: Some(hub.cursor()),
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    };
    replayer.replay(&log).expect("replay");
    assert_same_state(&client, &replayer, &[g, t1, t2], "replayed seq stream");
}

#[test]
fn a_waiting_op_barriers_later_ops_so_a_two_log_replay_matches_the_hub_seq() {
    // #134-5 (review round 8 item 1): a supported two-log archive shape.
    // Start with Y(`y`). First log: Create X(`x`) rooted at the withheld node
    // `r`, Rename X->`z`, Rename Y->`x`. On the Hub's `seq` stream the order
    // is Create X, Rename X->`z`, Rename Y->`x`, leaving X(`z`) + Y(`x`).
    // A client that evaluates Rename Y->`x` before Create X can run takes `x`
    // early, and when `r` finally arrives Create X permanently refuses with
    // `DuplicateSlug`. The strict seq barrier holds every later op behind the
    // first unresolved one, so the second log converges on the Hub's state.
    let y_root = foreign(vec![], 1, "y root");
    let y_root_id = node_id(&y_root.envelope);
    let y = topic(0x81);
    let x = topic(0x82);
    let withheld_root = foreign(vec![], 2, "withheld r");
    let withheld_id = node_id(&withheld_root.envelope);

    // Continuous client: the full stream in Hub `seq` order.
    let create_x = naming_op(
        None,
        1_700_000_100_000,
        NamingOpKind::CreateTopic {
            topic_id: x,
            root: withheld_id,
            slug: "x".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    let rename_x = naming_op(
        Some(*create_x.op_id),
        1_700_000_101_000,
        NamingOpKind::Rename {
            topic_id: x,
            slug: "z".to_owned(),
        },
    );
    let rename_y = naming_op(
        Some(*rename_x.op_id),
        1_700_000_102_000,
        NamingOpKind::Rename {
            topic_id: y,
            slug: "x".to_owned(),
        },
    );
    let create_y = naming_op(
        None,
        1_700_000_000_000,
        NamingOpKind::CreateTopic {
            topic_id: y,
            root: y_root_id,
            slug: "y".to_owned(),
            default_lens: LensKind::Stream,
        },
    );

    let mut continuous = core_with(91);
    common::ingest(continuous.cache_mut(), &y_root).expect("y root");
    common::ingest(continuous.cache_mut(), &withheld_root).expect("withheld root");
    for op in [&create_y, &create_x, &rename_x, &rename_y] {
        common::ingest_op(continuous.cache_mut(), op).expect("hub seq order");
    }

    // Two-log client: the first log has the three later ops but none of the
    // nodes they need; the second log supplies `r` and `y`'s root.
    let mut split = core_with(92);
    let first = FrameLog {
        space: Some(SPACE),
        frames: vec![
            Frame::Node(y_root.clone()),
            Frame::NamingOp(create_y.clone()),
            Frame::NamingOp(create_x.clone()),
            Frame::NamingOp(rename_x.clone()),
            Frame::NamingOp(rename_y.clone()),
        ],
        cursor: None,
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    };
    let outcome = split.replay(&first).expect("first log");
    assert_eq!(
        outcome.naming_ops, 1,
        "Create Y applies; the three ops behind the unresolved Create X wait"
    );
    assert_eq!(
        split.cache().unapplied_op_count(SPACE).expect("count"),
        3,
        "Create X, Rename X and Rename Y all wait behind the barrier"
    );
    let state = split.cache().space_state(SPACE).expect("state");
    assert_eq!(
        state.topics.get(&y).map(|row| row.slug.as_str()),
        Some("y"),
        "Rename Y->x must NOT run before the earlier waiting Create X"
    );

    let second = FrameLog {
        space: Some(SPACE),
        frames: vec![Frame::Node(withheld_root.clone())],
        cursor: None,
        seqs: None,
        governance: Vec::new(),
        merge_anchors: Vec::new(),
    };
    split.replay(&second).expect("second log");
    let state = split.cache().space_state(SPACE).expect("state");
    assert_eq!(
        state.topics.get(&x).map(|row| row.slug.as_str()),
        Some("z"),
        "Create X then Rename X->z apply once r arrives"
    );
    assert_eq!(
        state.topics.get(&y).map(|row| row.slug.as_str()),
        Some("x"),
        "Rename Y->x then applies against a slug Create X no longer holds"
    );
    assert_eq!(
        split.cache().unapplied_op_count(SPACE).expect("count"),
        0,
        "nothing is left waiting"
    );

    // The split replay is byte-identical to the continuous client.
    assert_same_state(&continuous, &split, &[x, y], "two-log replay");
}
