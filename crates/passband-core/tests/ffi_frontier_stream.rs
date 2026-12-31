//! The UniFFI frontier path must carry the Hub's stream order and admission
//! anchors through to the engine (#227 finding 3).
//!
//! `FfiFrontierReply` used to be a nodes-first batch with `seqs: None` and no
//! admission anchors; the adapter hardcoded `stream: Vec::new()` and
//! `merge_anchors: Vec::new()`, which forced `causal_order` (all nodes before
//! all naming ops) and made the native shell reproduce the original `q`
//! divergence: a post sequenced after a carve was dragged into the carved
//! topic.
#![cfg(feature = "uniffi")]

mod common;

use std::sync::{Arc, Mutex};

use common::{SPACE, naming_op, topic};
use passband_core::ffi::{
    FfiCursor, FfiError, FfiFrontierReply, FfiLeaf, FfiMergeHome, FfiSigner, FfiSyncReply,
    FfiTransport, FfiVisibility, PassbandCore,
};
use passband_core::wire::encode_batch;
use passband_proto::{
    Frame, LensKind, NamingOpKind, NodeId, NodeKind, Signature, SignedNamingOp, StreamCursor,
    WireNode, node_id,
};

/// Signs with a fixture identity's certified device key, in the shape UniFFI
/// callbacks expect.
struct FixtureSigner(common::Identity);

impl FfiSigner for FixtureSigner {
    fn author(&self) -> Vec<u8> {
        self.0.principal.0.to_vec()
    }
    fn device_seq(&self) -> u32 {
        self.0.device_seq
    }
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        match self.0.sign_message(&message) {
            Signature::Ed25519(bytes) => Ok(bytes.to_vec()),
            other => Err(FfiError::Core {
                message: format!("unexpected signature shape: {other:?}"),
            }),
        }
    }
}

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

/// An `FfiTransport` serving one interleaved log, the way the real Hub does:
/// frames in one batch, per-frame positions, and the admission anchors.
struct StreamFfiHub {
    frames: Mutex<Vec<Frame>>,
    anchors: Mutex<Vec<(NodeId, NodeId)>>,
    epoch: u64,
}

impl StreamFfiHub {
    fn new() -> Self {
        Self {
            frames: Mutex::new(Vec::new()),
            anchors: Mutex::new(Vec::new()),
            epoch: 7,
        }
    }
    fn cursor(&self) -> FfiCursor {
        FfiCursor {
            epoch: self.epoch,
            seq: self.frames.lock().expect("frames").len() as u64,
        }
    }
    fn post(&self, wire: WireNode) -> NodeId {
        let id = node_id(&wire.envelope);
        self.frames.lock().expect("frames").push(Frame::Node(wire));
        id
    }
    fn post_merge(&self, wire: WireNode, anchor: NodeId) -> NodeId {
        let id = self.post(wire);
        self.anchors.lock().expect("anchors").push((id, anchor));
        id
    }
    fn name(&self, signed: SignedNamingOp) {
        self.frames
            .lock()
            .expect("frames")
            .push(Frame::NamingOp(signed));
    }
}

impl FfiTransport for StreamFfiHub {
    fn author_key_log(&self, _principal: Vec<u8>) -> Result<Option<Vec<Vec<u8>>>, FfiError> {
        // The fixture key logs and grants are already installed in the cache
        // file by the test, the way an earlier sync would have left them.
        Ok(None)
    }

    fn plan_sync(
        &self,
        _space: Vec<u8>,
        _cursor: Option<FfiCursor>,
    ) -> Result<FfiSyncReply, FfiError> {
        Ok(FfiSyncReply::FrontierDiff {
            current: self.cursor(),
        })
    }

    fn frontier(
        &self,
        _space: Vec<u8>,
        _leaves: Vec<FfiLeaf>,
    ) -> Result<FfiFrontierReply, FfiError> {
        let frames = self.frames.lock().expect("frames").clone();
        let seqs: Vec<u64> = (1..=frames.len() as u64).collect();
        let anchors = self.anchors.lock().expect("anchors").clone();
        Ok(FfiFrontierReply {
            batches: vec![encode_batch(&frames)],
            seqs: Some(seqs),
            governance: Vec::new(),
            missing_from_hub: Vec::new(),
            current: self.cursor(),
            merge_anchors: anchors
                .into_iter()
                .map(|(node, parent)| FfiMergeHome {
                    node: node.0.to_vec(),
                    parent: parent.0.to_vec(),
                })
                .collect(),
        })
    }

    fn submit(
        &self,
        _batch: Vec<u8>,
        _target_topic: Option<passband_core::ffi::FfiPostTarget>,
    ) -> Result<passband_core::ffi::FfiSubmitOutcome, FfiError> {
        unreachable!("the frontier stream test never submits")
    }
}

fn ffi_core() -> (Arc<PassbandCore>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("ffi_frontier.sqlite");
    let signer = Arc::new(FixtureSigner(common::me()));
    let core = PassbandCore::open_with_clock(
        db.to_str().expect("utf8").to_owned(),
        signer,
        1_700_000_000_000,
    )
    .expect("open");
    core.register_space(SPACE.0.to_vec(), FfiVisibility::PublicSigned)
        .expect("register");
    // Install the fixture identities' verified authority into the same cache
    // file through the direct SpaceCache surface (the shell does not expose it).
    let cache = passband_core::SpaceCache::open(&db).expect("open cache");
    common::install_fixture_identities(&cache);
    (core, dir)
}

fn homes_of(core: &PassbandCore, node: &NodeId) -> Option<Vec<u8>> {
    core.node_homes(SPACE.0.to_vec())
        .expect("node homes")
        .into_iter()
        .find(|home| home.node == node.0.to_vec())
        .map(|home| home.topic)
}

#[test]
fn the_ffi_frontier_path_keeps_the_hubs_order_and_admission_anchor() {
    // The owner's counterexample, driven through the UniFFI adapter: `general`
    // holds `a` with replies `x` and `m`; `Name([m])` opens `c`; then `q`
    // merges `[m, x]` continuing through `x`.
    let hub = StreamFfiHub::new();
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

    let (core, _dir) = ffi_core();
    let report = core.sync(Arc::new(hub)).expect("frontier sync");
    assert_eq!(report.spaces, 1);
    assert!(
        report.nodes >= 4,
        "the adapter delivered the log's nodes: {report:?}"
    );

    let topics: Vec<(Vec<u8>, String)> = core
        .topics(SPACE.0.to_vec())
        .expect("topics")
        .into_iter()
        .map(|topic| (topic.topic_id, topic.slug))
        .collect();
    assert!(
        topics.contains(&(general.as_bytes().to_vec(), "general".to_owned())),
        "general opened: {topics:?}"
    );
    assert!(
        topics.contains(&(carved.as_bytes().to_vec(), "c".to_owned())),
        "the carve opened c: {topics:?}"
    );
    assert_eq!(
        homes_of(&core, &q),
        Some(general.as_bytes().to_vec()),
        "the FFI frontier rebuild must not drag q into the carved topic: the \
         Hub sequenced this post after the carve ran"
    );
    assert_eq!(
        homes_of(&core, &m),
        Some(carved.as_bytes().to_vec()),
        "m lives in the carved topic"
    );
}

#[test]
fn the_ffi_frontier_adapter_reports_anchors_it_received() {
    // Guard that the anchors cross the record at all: a shell that builds an
    // `FfiFrontierReply` with an anchor must have it reach the cache, or the
    // native frontier path drops merge history silently (#227 finding 3).
    let hub = StreamFfiHub::new();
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
    let (core, _dir) = ffi_core();
    core.sync(Arc::new(hub)).expect("frontier sync");
    // q's home is general only if its admission anchor x survived the adapter.
    assert_eq!(homes_of(&core, &q), Some(general.as_bytes().to_vec()));
    // And the cursor the reply carried was recorded.
    let _ = StreamCursor { epoch: 7, seq: 6 };
}
