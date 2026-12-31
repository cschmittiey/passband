//! #134-7 / #134-10 over the FFI surface: `restore_topic` is a verified,
//! whole-topic-capable, atomic inverse for a consumed or dissolved topic.
//!
//! Each case drives the real forward operations (`apply_naming_op`) and takes
//! the `removed_topic` capture core itself returns when a topic is consumed or
//! dissolved, then hands it back to `restore_topic`. Every refusal / drift /
//! unsupported answer is asserted to leave the persisted cache snapshot
//! byte-identical.
#![cfg(feature = "uniffi")]

mod common;

use std::sync::{Arc, Mutex};

use passband_core::SpaceCache;
use passband_core::ffi::{
    FfiApplyExpectation, FfiCarvePreview, FfiCursor, FfiError, FfiFrontierReply, FfiLeaf, FfiLens,
    FfiNamingOp, FfiNamingOutcome, FfiNodeHomeTarget, FfiPostTarget, FfiRefusal, FfiRestoreOutcome,
    FfiRestoreRequest, FfiSigner, FfiSubmitOutcome, FfiSyncReply, FfiTopic, FfiTransport,
    FfiVisibility, PassbandCore,
};
use passband_proto::SpaceId;

struct StubSigner {
    author: Vec<u8>,
}

impl FfiSigner for StubSigner {
    fn author(&self) -> Vec<u8> {
        self.author.clone()
    }
    fn device_seq(&self) -> u32 {
        1
    }
    fn sign(&self, _payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        Ok(vec![0x55; 64])
    }
}

struct AcceptHub {
    next_id: Mutex<Option<Vec<u8>>>,
}

impl FfiTransport for AcceptHub {
    fn author_key_log(&self, _: Vec<u8>) -> Result<Option<Vec<Vec<u8>>>, FfiError> {
        Ok(None)
    }
    fn plan_sync(
        &self,
        _space: Vec<u8>,
        _cursor: Option<FfiCursor>,
    ) -> Result<FfiSyncReply, FfiError> {
        Ok(FfiSyncReply::UpToDate)
    }
    fn frontier(
        &self,
        _space: Vec<u8>,
        _leaves: Vec<FfiLeaf>,
    ) -> Result<FfiFrontierReply, FfiError> {
        Ok(FfiFrontierReply {
            batches: Vec::new(),
            seqs: None,
            governance: Vec::new(),
            missing_from_hub: Vec::new(),
            current: FfiCursor { epoch: 0, seq: 0 },
            merge_anchors: Vec::new(),
        })
    }
    fn submit(
        &self,
        _wire: Vec<u8>,
        _target: Option<FfiPostTarget>,
    ) -> Result<FfiSubmitOutcome, FfiError> {
        let id = self
            .next_id
            .lock()
            .expect("lock")
            .take()
            .expect("expected id queued");
        Ok(FfiSubmitOutcome::Accepted {
            node_id: id,
            seq: Some(1),
            governance_head: None,
        })
    }
}

struct Fixture {
    core: Arc<PassbandCore>,
    hub: Arc<AcceptHub>,
    space: Vec<u8>,
    db: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn open(name: &str) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join(format!("{name}.sqlite"));
    let signer = Arc::new(StubSigner {
        author: common::author().0.to_vec(),
    });
    let core = PassbandCore::open(db.to_str().expect("utf8").to_owned(), signer).expect("open");
    let space = common::SPACE.0.to_vec();
    core.register_space(space.clone(), FfiVisibility::PublicSigned)
        .expect("register");
    Fixture {
        core,
        hub: Arc::new(AcceptHub {
            next_id: Mutex::new(None),
        }),
        space,
        db,
        _dir: dir,
    }
}

impl Fixture {
    fn post(&self, parents: Vec<Vec<u8>>, body: &str, target: FfiPostTarget) -> Vec<u8> {
        let entry = self
            .core
            .enqueue_text(
                self.space.clone(),
                parents,
                body.to_owned(),
                Some(target),
                Vec::new(),
            )
            .expect("enqueue");
        *self.hub.next_id.lock().expect("lock") = Some(entry.node_id.clone());
        let report = self.core.flush_outbox(self.hub.clone()).expect("flush");
        assert_eq!(report.acked, vec![entry.node_id.clone()]);
        entry.node_id
    }

    fn open_topic(&self, topic: &[u8], root: &[u8], slug: &str) {
        let outcome = self
            .core
            .apply_naming_op(
                self.space.clone(),
                FfiNamingOp::CreateTopic {
                    topic: topic.to_vec(),
                    root: root.to_vec(),
                    slug: slug.to_owned(),
                },
            )
            .expect("create topic");
        assert!(
            matches!(outcome, FfiNamingOutcome::Applied { .. }),
            "{outcome:?}"
        );
    }

    /// Applies a naming op and returns the `removed_topic` capture, if any.
    fn apply(&self, op: FfiNamingOp) -> Option<FfiRestoreRequest> {
        let outcome = self
            .core
            .apply_naming_op(self.space.clone(), op)
            .expect("apply");
        match outcome {
            FfiNamingOutcome::Applied { removed_topic, .. } => removed_topic,
            FfiNamingOutcome::Refused { refusal } => panic!("unexpected refusal: {refusal:?}"),
        }
    }

    /// A fresh SQLite read of the persisted state, not the open handle's memory.
    fn persisted(&self) -> passband_core::CacheSnapshot {
        let cache = SpaceCache::open(&self.db).expect("reopen cache");
        cache.snapshot(SpaceId(common::SPACE.0)).expect("snapshot")
    }

    fn homes(&self) -> std::collections::BTreeMap<Vec<u8>, Vec<u8>> {
        self.core
            .node_homes(self.space.clone())
            .expect("homes")
            .into_iter()
            .filter(|home| !home.annotation)
            .map(|home| (home.node, home.topic))
            .collect()
    }

    fn topics(&self) -> Vec<FfiTopic> {
        self.core.topics(self.space.clone()).expect("topics")
    }
}

fn v7(byte: u8) -> Vec<u8> {
    common::topic(byte).as_bytes().to_vec()
}

fn tid(bytes: &[u8]) -> passband_proto::TopicId {
    passband_proto::TopicId::from_bytes(bytes.try_into().expect("16-byte topic id"))
}

fn nid(bytes: &[u8]) -> passband_proto::NodeId {
    passband_proto::NodeId::from_bytes(bytes.try_into().expect("32-byte node id"))
}

// #134-7: a whole carved topic moved into an EMPTY top-level destination is
// restorable through the FFI, from the capture core returned at the consuming
// Move; the exact id, slug, anchor and lens come back.
#[test]
fn restore_topic_restores_a_consumed_carved_topic_into_an_empty_top_level_destination() {
    let f = open("restore_consumed");
    let general = v7(0x10);
    let b = v7(0x20);
    let a = v7(0x30);

    let root = f.post(
        Vec::new(),
        "root",
        FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".to_owned(),
        },
    );
    f.open_topic(&general, &root, "general");
    let reply = f.post(
        vec![root.clone()],
        "reply",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let root_b = f.post(
        Vec::new(),
        "b root",
        FfiPostTarget::NewTopic {
            topic: b.clone(),
            slug: "b".to_owned(),
        },
    );
    f.open_topic(&b, &root_b, "b");

    // Empty top-level B by moving its root into occupied #general.
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![root_b],
        destination: general.clone(),
    });

    // Carve #a out of #general's reply, then move whole #a into empty #b.
    let _ = f.apply(FfiNamingOp::Name {
        topic: a.clone(),
        tops: vec![reply.clone()],
        slug: "a".to_owned(),
    });
    let anchor = f
        .topics()
        .into_iter()
        .find(|t| t.topic_id == a)
        .expect("a exists")
        .original_origin;
    assert_eq!(anchor, reply, "the carved topic's anchor is the run root");

    let request = f
        .apply(FfiNamingOp::Move {
            tops: vec![reply.clone()],
            destination: b.clone(),
        })
        .expect("the consuming Move captures the removed topic");
    assert_eq!(request.topic_id, a);
    assert_eq!(request.slug, "a");
    assert_eq!(request.lens, FfiLens::Stream);
    assert_eq!(request.original_origin, Some(anchor.clone()));
    assert_eq!(request.expected_origins, vec![reply.clone()]);
    assert_eq!(request.runs.len(), 1);
    assert_eq!(request.runs[0].destination, b);
    assert_eq!(request.runs[0].expected_nodes, vec![reply.clone()]);
    assert_eq!(request.expected_nodes, vec![reply.clone()]);
    assert!(
        !f.topics().iter().any(|t| t.topic_id == a),
        "moving whole #a into empty #b consumed #a"
    );
    // The precondition the old Undo failed on:
    assert_eq!(
        f.core
            .preview_carve(f.space.clone(), vec![reply.clone()])
            .expect("preview"),
        FfiCarvePreview::Refused {
            refusal: FfiRefusal::WholeTopic { topic: b.clone() },
        }
    );
    let homes_before = f.homes();
    let persisted_before = f.persisted();
    let ops_before = persisted_before.naming_ops.len();
    let nodes_before = persisted_before.nodes.len();

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: a.clone() },
        "empty-destination consumed-move inverse must apply (#134-7)"
    );

    let restored = f
        .topics()
        .into_iter()
        .find(|t| t.topic_id == a)
        .expect("exact topic id restored");
    assert_eq!(restored.slug, "a");
    assert_eq!(restored.original_origin, anchor, "exact anchor restored");
    assert_eq!(restored.lens, FfiLens::Stream, "lens restored");
    assert_eq!(f.homes().get(&reply), Some(&a), "the run is back in #a");
    assert!(
        f.topics().iter().any(|t| t.topic_id == b),
        "emptied top-level #b survives"
    );

    // History gained only restoration ops: existing timeline unchanged, and
    // replaying the persisted log reproduces the partition.
    let after = f.persisted();
    assert!(
        after.naming_ops.len() > ops_before,
        "restoration is signed history"
    );
    assert_eq!(
        after.nodes.len(),
        nodes_before,
        "no timeline row added or removed"
    );
    let _ = homes_before;

    // The store reopened fresh sees the same partition.
    let reopened = PassbandCore::open(
        f.db.to_str().expect("utf8").to_owned(),
        Arc::new(StubSigner {
            author: common::author().0.to_vec(),
        }),
    )
    .expect("reopen");
    let reopened_homes: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = reopened
        .node_homes(f.space.clone())
        .expect("homes")
        .into_iter()
        .filter(|h| !h.annotation)
        .map(|h| (h.node, h.topic))
        .collect();
    assert_eq!(reopened_homes, f.homes());
}

// #134-10 whole-topic case: move whole top-level A into carved C, move C's
// original run away, dissolve C. The returned run owns exactly the now-empty
// top-level A. Restore must still succeed with exact identity and lens.
#[test]
fn restore_topic_restores_a_dissolved_topic_whose_returned_run_is_the_whole_of_its_destination() {
    let f = open("restore_dissolved");
    let general = v7(0x11);
    let a = v7(0x21);
    let c = v7(0x31);

    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".into(),
        },
    );
    f.open_topic(&general, &g_root, "general");
    let _g_reply = f.post(
        vec![g_root.clone()],
        "g reply",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );

    let a_root = f.post(
        Vec::new(),
        "a root",
        FfiPostTarget::NewTopic {
            topic: a.clone(),
            slug: "a".into(),
        },
    );
    f.open_topic(&a, &a_root, "a");
    let c_run = f.post(
        vec![g_root.clone()],
        "c run",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );

    // Carved topic C holding c_run.
    let _ = f.apply(FfiNamingOp::Name {
        topic: c.clone(),
        tops: vec![c_run.clone()],
        slug: "c".into(),
    });
    let c_anchor = f
        .topics()
        .into_iter()
        .find(|t| t.topic_id == c)
        .expect("c")
        .original_origin;
    assert_eq!(c_anchor, c_run);

    // Whole top-level A into C; C's original run away into #general; dissolve C.
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![a_root.clone()],
        destination: c.clone(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![c_run.clone()],
        destination: general.clone(),
    });
    let request = f
        .apply(FfiNamingOp::Unname { topic: c.clone() })
        .expect("the dissolve captures the removed topic");
    assert!(!f.topics().iter().any(|t| t.topic_id == c));
    assert_eq!(
        f.homes().get(&a_root),
        Some(&a),
        "A's run returned to the emptied top-level A"
    );
    // The exact state the old review found: preview refuses every candidate.
    assert!(matches!(
        f.core
            .preview_carve(f.space.clone(), vec![a_root.clone()])
            .expect("preview"),
        FfiCarvePreview::Refused {
            refusal: FfiRefusal::WholeTopic { .. }
        }
    ));
    assert_eq!(request.topic_id, c);
    assert_eq!(request.original_origin, Some(c_anchor.clone()));
    assert_eq!(request.lens, FfiLens::Stream);
    assert_eq!(request.runs.len(), 1);
    assert_eq!(request.runs[0].destination, a);

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: c.clone() },
        "whole-topic returned run must be restorable (#134-10)"
    );
    let restored = f
        .topics()
        .into_iter()
        .find(|t| t.topic_id == c)
        .expect("c restored");
    assert_eq!(restored.slug, "c");
    assert_eq!(restored.original_origin, c_anchor, "exact anchor restored");
    assert_eq!(restored.lens, FfiLens::Stream);
    assert_eq!(f.homes().get(&a_root), Some(&c));
    assert_eq!(
        f.homes().get(&c_run),
        Some(&general),
        "unrelated nodes stayed put"
    );
}

// Drift (#134-10 intervening edit) and refused/unsupported answers must leave
// the persisted cache snapshot byte-identical: zero partial mutation.
#[test]
fn restore_topic_failures_leave_the_persisted_snapshot_byte_identical() {
    let f = open("restore_refusals");
    let general = v7(0x12);
    let b = v7(0x22);
    let a = v7(0x32);

    let root = f.post(
        Vec::new(),
        "root",
        FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".into(),
        },
    );
    f.open_topic(&general, &root, "general");
    let reply = f.post(
        vec![root.clone()],
        "reply",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let b_root = f.post(
        Vec::new(),
        "b root",
        FfiPostTarget::NewTopic {
            topic: b.clone(),
            slug: "b".into(),
        },
    );
    f.open_topic(&b, &b_root, "b");
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![b_root],
        destination: general.clone(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: a.clone(),
        tops: vec![reply.clone()],
        slug: "a".into(),
    });
    let request = f
        .apply(FfiNamingOp::Move {
            tops: vec![reply.clone()],
            destination: b.clone(),
        })
        .expect("capture consumed #a");

    // 1. Duplicate slug -> Refused(DuplicateSlug), nothing mutated.
    let snapshot = f.persisted();
    let mut duplicate = request.clone();
    duplicate.slug = "general".into();
    let duplicate = f
        .core
        .restore_topic(f.space.clone(), duplicate)
        .expect("restore");
    assert!(
        matches!(duplicate, FfiRestoreOutcome::Refused { .. }),
        "{duplicate:?}"
    );
    assert_eq!(
        f.persisted(),
        snapshot,
        "refused restore must not mutate anything"
    );

    // 2. Intervening reply joins the run -> Changed, nothing mutated.
    let _intervening = f.post(
        vec![reply.clone()],
        "intervening",
        FfiPostTarget::Topic { topic: b.clone() },
    );
    let snapshot = f.persisted();
    let drifted = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(drifted, FfiRestoreOutcome::Changed, "grown run is drift");
    assert_eq!(
        f.persisted(),
        snapshot,
        "drifted restore must not mutate anything"
    );
}

// #134-5 whole-log replay through the FFI: after history containing Move ops,
// a checked Move consumes a carved topic and commits its predicted partition
// (the historical Move is not re-executed against the current Layer 2 rows),
// and returns the removed-topic capture.
#[test]
fn apply_naming_op_expecting_commits_predictable_partition_after_move_history() {
    let f = open("expect_history_moves");
    let g = v7(0x17);
    let h = v7(0x27);
    let x = v7(0x37);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: g.clone(),
            slug: "g".into(),
        },
    );
    f.open_topic(&g, &g_root, "g");
    let a = f.post(
        vec![g_root.clone()],
        "a",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let h_root = f.post(
        Vec::new(),
        "h root",
        FfiPostTarget::NewTopic {
            topic: h.clone(),
            slug: "h".into(),
        },
    );
    f.open_topic(&h, &h_root, "h");
    // History with moves: Move a -> H, Name X from a, then Move g -> X.
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![a.clone()],
        destination: h.clone(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: x.clone(),
        tops: vec![a.clone()],
        slug: "x".into(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![g_root.clone()],
        destination: x.clone(),
    });
    assert_eq!(f.homes().get(&a), Some(&x));
    assert_eq!(f.homes().get(&g_root), Some(&x));

    // Checked Move g -> G moves {g,a} and consumes X.
    let expected = FfiApplyExpectation::Move {
        destination: g.clone(),
        source: x.clone(),
        nodes: vec![g_root.clone(), a.clone()],
        source_consumed: true,
    };
    let outcome = f
        .core
        .apply_naming_op_expecting(
            f.space.clone(),
            FfiNamingOp::Move {
                tops: vec![g_root.clone()],
                destination: g.clone(),
            },
            expected,
        )
        .expect("checked move commits");
    match outcome {
        FfiNamingOutcome::Applied {
            topic,
            removed_topic,
        } => {
            assert_eq!(topic, Some(g.clone()));
            let removed = removed_topic.expect("consuming move captures X");
            assert_eq!(removed.topic_id, x);
        },
        other => panic!("expected Applied, got {other:?}"),
    }
    let homes = f.homes();
    assert_eq!(homes.get(&g_root), Some(&g), "g is in G");
    assert_eq!(homes.get(&a), Some(&g), "a went with g, not back to H");
    assert_eq!(homes.get(&h_root), Some(&h), "H keeps its root");
    assert!(
        !f.topics().iter().any(|t| t.topic_id == x),
        "X was consumed"
    );
}

// #134-5: a commit whose previewed effect no longer matches the live graph is
// refused with `Stale` and nothing moves.
#[test]
fn apply_naming_op_expecting_refuses_a_stale_effect_and_moves_nothing() {
    let f = open("expect_stale");
    let general = v7(0x14);
    let b = v7(0x24);
    let a = v7(0x34);

    let root = f.post(
        Vec::new(),
        "root",
        FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".into(),
        },
    );
    f.open_topic(&general, &root, "general");
    let reply = f.post(
        vec![root.clone()],
        "reply",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let b_root = f.post(
        Vec::new(),
        "b root",
        FfiPostTarget::NewTopic {
            topic: b.clone(),
            slug: "b".into(),
        },
    );
    f.open_topic(&b, &b_root, "b");
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![b_root],
        destination: general.clone(),
    });
    // Preview a Name of exactly `reply` into a fresh topic `a`.
    assert_eq!(
        f.core
            .preview_carve(f.space.clone(), vec![reply.clone()])
            .expect("preview"),
        FfiCarvePreview::Plan {
            home: general.clone(),
            run_root: reply.clone(),
            nodes: vec![reply.clone()],
        }
    );
    // Before the commit, an unseen reply lands below `reply` in #general.
    let late = f.post(
        vec![reply.clone()],
        "late reply",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let homes_before = f.homes();
    let snapshot = f.persisted();

    let expected = FfiApplyExpectation::Name {
        topic: a.clone(),
        source: general.clone(),
        nodes: vec![reply.clone()],
    };
    let err = f
        .core
        .apply_naming_op_expecting(
            f.space.clone(),
            FfiNamingOp::Name {
                topic: a.clone(),
                tops: vec![reply.clone()],
                slug: "a".into(),
            },
            expected,
        )
        .expect_err("the run grew after preview");
    assert!(
        matches!(err, FfiError::Stale { .. }),
        "stale commit must be refused with Stale: {err:?}"
    );
    assert_eq!(f.homes(), homes_before, "nothing moved");
    assert_eq!(
        f.homes().get(&late),
        Some(&general),
        "the unseen reply was not swept along"
    );
    assert_eq!(
        f.persisted(),
        snapshot,
        "a stale commit must not write anything"
    );
    assert!(
        !f.topics().iter().any(|t| t.topic_id == a),
        "no topic was created for the stale commit"
    );
}

// #134-10 nested origins through the FFI: replies 2 and 3 (3 parented by 2);
// Name T from 3; Move 2 into T; Dissolve T; immediate Undo must be Restored,
// not Changed, and reproduce the exact topic rows and provenance.
#[test]
fn restore_topic_handles_nested_origins_with_an_exact_immediate_inverse() {
    let f = open("restore_nested");
    let general = v7(0x15);
    let t = v7(0x35);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".into(),
        },
    );
    f.open_topic(&general, &g_root, "general");
    let r2 = f.post(
        vec![g_root.clone()],
        "two",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let r3 = f.post(
        vec![r2.clone()],
        "three",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: t.clone(),
        tops: vec![r3.clone()],
        slug: "t".into(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![r2.clone()],
        destination: t.clone(),
    });
    let topics_before = f.topics();
    let homes_before = f.homes();
    let snapshot_before_dissolve = f.persisted();

    let request = f
        .apply(FfiNamingOp::Unname { topic: t.clone() })
        .expect("dissolve captures nested T");
    assert_eq!(request.runs.len(), 2, "disjoint nested runs captured");

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: t.clone() },
        "nested-origin immediate Undo must restore, not report Changed"
    );
    assert_eq!(f.topics(), topics_before, "exact topic rows restored");
    assert_eq!(f.homes(), homes_before, "exact partition restored");
    let after = f.persisted();
    assert!(
        after.naming_ops.len() > snapshot_before_dissolve.naming_ops.len(),
        "restoration is signed history"
    );
    assert_eq!(
        after.nodes.len(),
        snapshot_before_dissolve.nodes.len(),
        "no timeline row added or removed"
    );
}

// #134-10 three nested origins through the FFI: G has g -> a -> b -> c and a
// side reply s under a; Name T from c; Move b into T; Move a into T; Dissolve
// T; immediate Undo must be Restored with exact topic rows, partition and
// ledger — the run order must follow closure topology, not run size.
#[test]
fn restore_topic_handles_three_nested_origins_with_an_exact_immediate_inverse() {
    let f = open("restore_nested_three");
    let general = v7(0x19);
    let t = v7(0x39);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".into(),
        },
    );
    f.open_topic(&general, &g_root, "general");
    let a = f.post(
        vec![g_root.clone()],
        "a",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let b = f.post(
        vec![a.clone()],
        "b",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let c = f.post(
        vec![b.clone()],
        "c",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let _s = f.post(
        vec![a.clone()],
        "s",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: t.clone(),
        tops: vec![c.clone()],
        slug: "t".into(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![b.clone()],
        destination: t.clone(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![a.clone()],
        destination: t.clone(),
    });
    let topics_before = f.topics();
    let homes_before = f.homes();
    let snapshot_before_dissolve = f.persisted();

    let request = f
        .apply(FfiNamingOp::Unname { topic: t.clone() })
        .expect("dissolve captures three-origin T");
    assert_eq!(request.runs.len(), 3, "three disjoint nested runs captured");

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: t.clone() },
        "three-level nested-origin immediate Undo must restore, not report Unsupported"
    );
    assert_eq!(f.topics(), topics_before, "exact topic rows restored");
    assert_eq!(f.homes(), homes_before, "exact partition restored");
    let after = f.persisted();
    assert!(
        after.naming_ops.len() > snapshot_before_dissolve.naming_ops.len(),
        "restoration is signed history"
    );
    assert_eq!(
        after.nodes.len(),
        snapshot_before_dissolve.nodes.len(),
        "no timeline row added or removed"
    );
    // The provenance fields are exact; actor/timestamp of a re-recorded row
    // legitimately differ.
    let provenance = |rows: &[passband_proto::MoveEntry]| -> Vec<_> {
        rows.iter()
            .map(|row| {
                (
                    row.run_root,
                    row.from_topic,
                    row.to_topic,
                    row.from_seat,
                    row.to_seat,
                    row.node_ids.clone(),
                )
            })
            .collect()
    };
    assert_eq!(
        provenance(&after.layer2.move_ledger),
        provenance(&snapshot_before_dissolve.layer2.move_ledger),
        "exact ledger provenance restored"
    );
    assert_eq!(
        after.layer2.merge_homes, snapshot_before_dissolve.layer2.merge_homes,
        "exact merge homes restored"
    );
}

// #134-10 outgoing provenance through the FFI: siblings 2/3/4; Name A from 2;
// Move 3 to A; Name X from 4; Move 3 to X (recording A -> X); Dissolve A;
// Undo A.  The restoration must put the outgoing A -> X ledger row back, so a
// later Dissolve of X returns 3 to A, not to #general.
#[test]
fn restore_topic_restores_outgoing_ledger_provenance_used_by_a_later_dissolve() {
    let f = open("restore_outgoing");
    let general = v7(0x16);
    let a = v7(0x26);
    let x = v7(0x36);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".into(),
        },
    );
    f.open_topic(&general, &g_root, "general");
    let r2 = f.post(
        vec![g_root.clone()],
        "two",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let r3 = f.post(
        vec![g_root.clone()],
        "three",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let r4 = f.post(
        vec![g_root.clone()],
        "four",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: a.clone(),
        tops: vec![r2.clone()],
        slug: "a".into(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![r3.clone()],
        destination: a.clone(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: x.clone(),
        tops: vec![r4.clone()],
        slug: "x".into(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![r3.clone()],
        destination: x.clone(),
    });

    let request = f
        .apply(FfiNamingOp::Unname { topic: a.clone() })
        .expect("dissolve captures A");
    assert!(
        request
            .ledger
            .iter()
            .any(|row| row.from_topic == a && row.to_topic == x && row.run_root == r3),
        "outgoing A -> X provenance captured: {:?}",
        request.ledger
    );
    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(outcome, FfiRestoreOutcome::Restored { topic: a.clone() });
    // A later Dissolve of X must send 3 back to A, not fall back to #general.
    let _ = f.apply(FfiNamingOp::Unname { topic: x.clone() });
    assert_eq!(
        f.homes().get(&r3),
        Some(&a),
        "outgoing provenance returns 3 to A on a later dissolve"
    );
    assert_eq!(f.homes().get(&r4), Some(&general));
}

// #134-5 (Dissolve destinations): Preview Dissolve T promises each node's home
// (its run returns to H).  Before the guarded commit, a second handle dissolves
// H, deleting the H -> T ledger row; the live Dissolve T would now send the run
// to #general via the parent fallback.  The expectation carrying the previewed
// homes must refuse with Stale before signing, and nothing moves.
#[test]
fn dissolve_expectation_refuses_a_live_destination_redirect_without_signing() {
    let f = open("dissolve_redirect");
    let general = v7(0x18);
    let h = v7(0x28);
    let t = v7(0x38);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".into(),
        },
    );
    f.open_topic(&general, &g_root, "general");
    let h_root = f.post(
        vec![g_root.clone()],
        "h root",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let t_root = f.post(
        vec![h_root.clone()],
        "t root",
        FfiPostTarget::Topic {
            topic: general.clone(),
        },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: h.clone(),
        tops: vec![h_root.clone()],
        slug: "h".into(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: t.clone(),
        tops: vec![t_root.clone()],
        slug: "t".into(),
    });

    // Preview promised t_root lands in H.
    let expected = FfiApplyExpectation::Unname {
        topic: t.clone(),
        homes: vec![FfiNodeHomeTarget {
            node: t_root.clone(),
            topic: h.clone(),
        }],
    };
    // Second-handle dissolve of H, without any reload of the shell.
    let _ = f.apply(FfiNamingOp::Unname { topic: h.clone() });

    let snapshot = f.persisted();
    let homes_before = f.homes();
    let err = f
        .core
        .apply_naming_op_expecting(
            f.space.clone(),
            FfiNamingOp::Unname { topic: t.clone() },
            expected,
        )
        .expect_err("redirected dissolve must be Stale");
    assert!(
        matches!(err, FfiError::Stale { .. }),
        "expected Stale, got {err:?}"
    );
    assert_eq!(f.homes(), homes_before, "nothing moved");
    assert_eq!(f.homes().get(&t_root), Some(&t), "run did not leave T");
    assert_eq!(
        f.persisted(),
        snapshot,
        "a stale dissolve must not write anything"
    );
    assert!(f.topics().iter().any(|topic| topic.topic_id == t));
}

// #134-5 (review round 5 item 1): an ordinary reply landing after a carve must
// not make a subsequent Rename/Move/Unname fail Corrupt.  The historical Name
// X recorded node_ids=[a]; replaying the whole log from a nodes-only baseline
// would re-run it over {a, late} and rewrite node_ids.  A later reply must
// leave the stored ledger row untouched and the next naming op must commit.
#[test]
fn a_later_reply_does_not_brick_a_subsequent_naming_op_through_ffi() {
    let f = open("late_reply_not_brick");
    let g = v7(0x12);
    let x = v7(0x22);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: g.clone(),
            slug: "g".into(),
        },
    );
    f.open_topic(&g, &g_root, "g");
    let a = f.post(
        vec![g_root.clone()],
        "a",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: x.clone(),
        tops: vec![a.clone()],
        slug: "x".into(),
    });
    let ledger_before = f.persisted().layer2.move_ledger;
    assert!(
        ledger_before.iter().any(|entry| entry.run_root == nid(&a)
            && entry.node_ids == vec![nid(&a)]
            && entry.from_topic == tid(&g)
            && entry.to_topic == tid(&x)),
        "Name X recorded node_ids=[a]: {ledger_before:?}"
    );

    // An ordinary reply under `a` lands in X (parent inheritance).
    let late = f.post(
        vec![a.clone()],
        "late reply",
        FfiPostTarget::Topic { topic: x.clone() },
    );
    assert_eq!(f.homes().get(&late), Some(&x));

    // A valid Rename with the exact expectation must commit, not Corrupt.
    let outcome = f
        .core
        .apply_naming_op_expecting(
            f.space.clone(),
            FfiNamingOp::Rename {
                topic: x.clone(),
                slug: "x-renamed".into(),
            },
            FfiApplyExpectation::Rename { topic: x.clone() },
        )
        .expect("a valid Rename after a late reply must not be rolled back as Corrupt");
    assert!(
        matches!(outcome, FfiNamingOutcome::Applied { .. }),
        "{outcome:?}"
    );
    assert!(
        f.topics()
            .iter()
            .any(|t| t.topic_id == x && t.slug == "x-renamed"),
        "Rename committed"
    );
    let ledger_after = f.persisted().layer2.move_ledger;
    assert!(
        ledger_after
            .iter()
            .any(|entry| entry.run_root == nid(&a) && entry.node_ids == vec![nid(&a)]),
        "historical Name X kept node_ids=[a]: {ledger_after:?}"
    );

    // Plain Move and Unname through the unguarded path also stay healthy.
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![late.clone()],
        destination: g.clone(),
    });
    let _ = f.apply(FfiNamingOp::Unname { topic: x.clone() });
    let homes = f.homes();
    assert_eq!(homes.get(&a), Some(&g));
    assert_eq!(homes.get(&late), Some(&g));
}

// #134-10 (review round 5 item 2) through the FFI: G with 1 -> 2 -> 3, Name T
// from 2, Move 3 back to G, Unname T, then immediate Undo.  The captured
// outgoing T -> G row is not drift; the exact inverse is Name T [2] + Move
// 3 -> G.
#[test]
fn restore_topic_handles_moved_out_descendant_immediately() {
    let f = open("restore_moved_out_descendant");
    let g = v7(0x13);
    let t = v7(0x23);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: g.clone(),
            slug: "g".into(),
        },
    );
    f.open_topic(&g, &g_root, "g");
    let r2 = f.post(
        vec![g_root.clone()],
        "two",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let r3 = f.post(
        vec![r2.clone()],
        "three",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: t.clone(),
        tops: vec![r2.clone()],
        slug: "t".into(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![r3.clone()],
        destination: g.clone(),
    });
    let topics_before = f.topics();
    let homes_before = f.homes();
    let ledger_before: Vec<(
        passband_proto::NodeId,
        passband_proto::TopicId,
        passband_proto::TopicId,
    )> = f
        .persisted()
        .layer2
        .move_ledger
        .iter()
        .map(|e| (e.run_root, e.from_topic, e.to_topic))
        .collect();
    assert!(
        ledger_before.contains(&(nid(&r3), tid(&t), tid(&g))),
        "T -> G row recorded before the dissolve: {ledger_before:?}"
    );

    let request = f
        .apply(FfiNamingOp::Unname { topic: t.clone() })
        .expect("dissolve captures T");
    assert!(
        request
            .ledger
            .iter()
            .any(|row| row.run_root == r3 && row.from_topic == t && row.to_topic == g),
        "outgoing T -> G provenance captured: {:?}",
        request.ledger
    );
    let persisted_before = f.persisted();

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: t.clone() },
        "immediate Undo must not report Changed for a moved-out descendant"
    );
    assert_eq!(f.topics(), topics_before, "exact topic rows restored");
    assert_eq!(f.homes(), homes_before, "exact partition restored");
    let restored_ledger = f.persisted().layer2.move_ledger;
    assert!(
        restored_ledger
            .iter()
            .any(|e| e.run_root == nid(&r3) && e.from_topic == tid(&t) && e.to_topic == tid(&g)),
        "outgoing T -> G row restored: {restored_ledger:?}"
    );
    assert_eq!(
        f.persisted().nodes.len(),
        persisted_before.nodes.len(),
        "no timeline row added or removed"
    );
}

// #134-10 (review round 5 item 3) through the FFI: outgoing provenance whose
// destination seat is inherited.  Top-level G (root g) and B, sibling replies
// 2 and 3 under g: Name X [3]; Name T [2]; Move [3] -> T (consuming X);
// Move [3] -> G; Unname T; immediately Undo.  The captured row is T -> G with
// to_seat=Some(g); the bridge path would record B -> G, so the planner uses
// the temporary-topic fallback and restores the exact row.
#[test]
fn restore_topic_restores_outgoing_row_with_inherited_destination_seat() {
    let f = open("restore_inherited_seat");
    let g = v7(0x14);
    let b = v7(0x24);
    let x = v7(0x34);
    let t = v7(0x44);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: g.clone(),
            slug: "g".into(),
        },
    );
    f.open_topic(&g, &g_root, "g");
    let b_root = f.post(
        Vec::new(),
        "b root",
        FfiPostTarget::NewTopic {
            topic: b.clone(),
            slug: "b".into(),
        },
    );
    f.open_topic(&b, &b_root, "b");
    let r2 = f.post(
        vec![g_root.clone()],
        "two",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let r3 = f.post(
        vec![g_root.clone()],
        "three",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: x.clone(),
        tops: vec![r3.clone()],
        slug: "x".into(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: t.clone(),
        tops: vec![r2.clone()],
        slug: "t".into(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![r3.clone()],
        destination: t.clone(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![r3.clone()],
        destination: g.clone(),
    });
    let row = f
        .persisted()
        .layer2
        .move_ledger
        .into_iter()
        .find(|e| e.run_root == nid(&r3))
        .expect("T -> G row recorded");
    assert_eq!(row.from_topic, tid(&t));
    assert_eq!(row.to_topic, tid(&g));
    assert_eq!(row.from_seat, None);
    assert_eq!(row.to_seat, Some(nid(&g_root)));

    let topics_before = f.topics();
    let homes_before = f.homes();
    let request = f
        .apply(FfiNamingOp::Unname { topic: t.clone() })
        .expect("dissolve captures T");
    assert!(
        request.ledger.iter().any(|r| r.run_root == r3
            && r.from_topic == t
            && r.to_topic == g
            && r.to_seat == Some(g_root.clone())),
        "inherited-destination outgoing row captured: {:?}",
        request.ledger
    );

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: t.clone() },
        "exact inverse through the temporary-topic fallback must plan"
    );
    assert_eq!(f.topics(), topics_before, "exact topic rows restored");
    assert_eq!(f.homes(), homes_before, "exact partition restored");
    let restored = f
        .persisted()
        .layer2
        .move_ledger
        .into_iter()
        .find(|e| e.run_root == nid(&r3))
        .expect("outgoing row restored");
    assert_eq!(
        restored.from_topic,
        tid(&t),
        "from_topic is T, not bridge B"
    );
    assert_eq!(restored.to_topic, tid(&g));
    assert_eq!(restored.from_seat, None);
    assert_eq!(restored.to_seat, Some(nid(&g_root)));
}

// #134-10 (review round 5 item 2) through the FFI: immediate Dissolve Undo when
// the dissolved topic has a carved child X that owns only the moved run.
// Top-level G holds 1 -> 2 -> 3; Name T [2]; Name X [3]; Unname T; immediately
// Undo.  The exact legal inverse is Name T [2], Move [3] -> T (consuming
// carved X), then Name X [3]: same id, slug, anchor and ledger provenance.
#[test]
fn restore_topic_handles_dissolved_topic_with_a_consumed_carved_child() {
    let f = open("restore_consumed_carved_child");
    let g = v7(0x15);
    let t = v7(0x25);
    let x = v7(0x35);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: g.clone(),
            slug: "g".into(),
        },
    );
    f.open_topic(&g, &g_root, "g");
    let r2 = f.post(
        vec![g_root.clone()],
        "two",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let r3 = f.post(
        vec![r2.clone()],
        "three",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: t.clone(),
        tops: vec![r2.clone()],
        slug: "t".into(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: x.clone(),
        tops: vec![r3.clone()],
        slug: "x".into(),
    });
    let topics_before = f.topics();
    let homes_before = f.homes();
    let ledger_before: Vec<(
        passband_proto::NodeId,
        passband_proto::TopicId,
        passband_proto::TopicId,
    )> = f
        .persisted()
        .layer2
        .move_ledger
        .iter()
        .map(|e| (e.run_root, e.from_topic, e.to_topic))
        .collect();
    assert!(
        ledger_before.contains(&(nid(&r3), tid(&t), tid(&x))),
        "T -> X row recorded before the dissolve: {ledger_before:?}"
    );

    let request = f
        .apply(FfiNamingOp::Unname { topic: t.clone() })
        .expect("dissolve captures T");
    assert!(
        request
            .ledger
            .iter()
            .any(|row| row.run_root == r3 && row.from_topic == t && row.to_topic == x),
        "outgoing T -> X provenance captured: {:?}",
        request.ledger
    );
    let persisted_before = f.persisted();

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: t.clone() },
        "immediate Undo must restore T even when X is consumed by the inverse"
    );
    assert_eq!(
        f.topics(),
        topics_before,
        "exact topic rows restored, including X"
    );
    assert_eq!(f.homes(), homes_before, "exact partition restored");
    let restored_ledger = f.persisted().layer2.move_ledger;
    assert!(
        restored_ledger
            .iter()
            .any(|e| e.run_root == nid(&r3) && e.from_topic == tid(&t) && e.to_topic == tid(&x)),
        "outgoing T -> X row restored: {restored_ledger:?}"
    );
    assert_eq!(
        f.persisted().nodes.len(),
        persisted_before.nodes.len(),
        "no timeline row added or removed"
    );
}

// #134-10 (review round 6 item 3) through the FFI: immediate Dissolve Undo
// when the consumed carved child X itself owns a carved child Z.  Top-level G
// holds 1 -> 2 -> 3 -> 4; Name T [2]; Name X [3]; Name Z [4]; Unname T;
// immediately Undo.  Consuming X deletes the X -> Z row for 4 as collateral;
// the inverse must recreate X and Z and restore all three provenance rows.
#[test]
fn restore_topic_handles_two_level_consumed_carved_child() {
    let f = open("restore_two_level_consumed_child");
    let g = v7(0x16);
    let t = v7(0x26);
    let x = v7(0x36);
    let z = v7(0x46);
    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: g.clone(),
            slug: "g".into(),
        },
    );
    f.open_topic(&g, &g_root, "g");
    let r2 = f.post(
        vec![g_root.clone()],
        "two",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let r3 = f.post(
        vec![r2.clone()],
        "three",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let r4 = f.post(
        vec![r3.clone()],
        "four",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let _ = f.apply(FfiNamingOp::Name {
        topic: t.clone(),
        tops: vec![r2.clone()],
        slug: "t".into(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: x.clone(),
        tops: vec![r3.clone()],
        slug: "x".into(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: z.clone(),
        tops: vec![r4.clone()],
        slug: "z".into(),
    });
    let topics_before = f.topics();
    let homes_before = f.homes();
    let ledger_before: Vec<(
        passband_proto::NodeId,
        passband_proto::TopicId,
        passband_proto::TopicId,
    )> = f
        .persisted()
        .layer2
        .move_ledger
        .iter()
        .map(|e| (e.run_root, e.from_topic, e.to_topic))
        .collect();
    assert!(
        ledger_before.contains(&(nid(&r4), tid(&x), tid(&z))),
        "X -> Z row recorded before the dissolve: {ledger_before:?}"
    );

    let request = f
        .apply(FfiNamingOp::Unname { topic: t.clone() })
        .expect("dissolve captures T");
    assert!(
        request
            .ledger
            .iter()
            .all(|row| row.from_topic == t || row.to_topic == t),
        "captured ledger is only the T-touching rows: {:?}",
        request.ledger
    );

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: t.clone() },
        "immediate Undo must restore T even through a two-level consumed child"
    );
    assert_eq!(
        f.topics(),
        topics_before,
        "exact topic rows restored, including X and Z"
    );
    assert_eq!(f.homes(), homes_before, "exact partition restored");
    let restored_ledger: Vec<(
        passband_proto::NodeId,
        passband_proto::TopicId,
        passband_proto::TopicId,
    )> = f
        .persisted()
        .layer2
        .move_ledger
        .iter()
        .map(|e| (e.run_root, e.from_topic, e.to_topic))
        .collect();
    for row in &ledger_before {
        assert!(
            restored_ledger.contains(row),
            "provenance row {row:?} restored: {restored_ledger:?}"
        );
    }
}

// #134-10 (review round 8 item 2): a legal 12-level consumed-child chain
// through the FFI.  G holds a linear chain; Name T0..T11 from successive
// replies; Unname T0; immediate Undo must plan and apply the exact inverse even
// though the captured request only carries the two T0-touching rows and the
// inverse cascades through 11 collateral repairs.
#[test]
fn restore_topic_handles_twelve_level_consumed_child_chain() {
    let f = open("restore_twelve_level_consumed_chain");
    let g = v7(0x17);
    let g_root = f.post(
        Vec::new(),
        "chain g root",
        FfiPostTarget::NewTopic {
            topic: g.clone(),
            slug: "g".into(),
        },
    );
    f.open_topic(&g, &g_root, "g");

    let mut parent = g_root.clone();
    let mut nodes = Vec::new();
    for index in 0..12_u8 {
        let node = f.post(
            vec![parent.clone()],
            &format!("level {index}"),
            FfiPostTarget::Topic { topic: g.clone() },
        );
        parent = node.clone();
        nodes.push(node);
    }
    let topics: Vec<Vec<u8>> = (0..12_u8).map(|index| v7(0x30 + index)).collect();
    for (index, topic) in topics.iter().enumerate() {
        let _ = f.apply(FfiNamingOp::Name {
            topic: topic.clone(),
            tops: vec![nodes[index].clone()],
            slug: format!("t{index}"),
        });
    }
    let topics_before = f.topics();
    let homes_before = f.homes();
    let merges_before = f.persisted().layer2.merge_homes;
    let ledger_before: Vec<(
        passband_proto::NodeId,
        passband_proto::TopicId,
        passband_proto::TopicId,
    )> = f
        .persisted()
        .layer2
        .move_ledger
        .iter()
        .map(|e| (e.run_root, e.from_topic, e.to_topic))
        .collect();
    assert_eq!(ledger_before.len(), 12, "one incoming row per level");

    let request = f
        .apply(FfiNamingOp::Unname {
            topic: topics[0].clone(),
        })
        .expect("dissolve captures T0");
    assert_eq!(
        request.ledger.len(),
        2,
        "capture holds only the two T0-touching rows: {:?}",
        request.ledger
    );

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored {
            topic: topics[0].clone()
        },
        "immediate Undo must restore T0 through the 12-level consumed-child chain"
    );
    assert_eq!(f.topics(), topics_before, "exact topic rows restored");
    assert_eq!(f.homes(), homes_before, "exact partition restored");
    let restored = f.persisted().layer2.move_ledger;
    let restored_rows: Vec<(
        passband_proto::NodeId,
        passband_proto::TopicId,
        passband_proto::TopicId,
    )> = restored
        .iter()
        .map(|e| (e.run_root, e.from_topic, e.to_topic))
        .collect();
    for row in &ledger_before {
        assert!(
            restored_rows.contains(row),
            "provenance row {row:?} restored: {restored_rows:?}"
        );
    }
    assert_eq!(restored.len(), ledger_before.len(), "no extra ledger rows");
    assert_eq!(
        f.persisted().layer2.merge_homes,
        merges_before,
        "exact merge homes restored"
    );
    for (index, node) in nodes.iter().enumerate() {
        assert_eq!(
            f.homes().get(node),
            Some(&topics[index]),
            "level {index} sits in its restored topic"
        );
    }
}

// #134-10 (review round 9 item 2) through the FFI: immediate Dissolve Undo
// when recreating a consumed carved child X deletes X's own outgoing row into
// an independent top-level topic D.  G holds `g -> a -> b -> c`; D is an
// independent top-level topic; apply Name T [a], Name X [b], Move c -> D,
// Unname T, then immediately Undo.  The exact inverse has to route c back
// through the recorded sources (G, then T, then X, then D) and must restore
// every topic row, the partition, the merge homes and all three ledger rows
// with their exact seats.
#[test]
fn restore_topic_restores_consumed_child_with_outgoing_row_into_top_level_topic() {
    let f = open("restore_child_outgoing_top_level");
    let g = v7(0x18);
    let d = v7(0x28);
    let t = v7(0x38);
    let x = v7(0x48);

    let g_root = f.post(
        Vec::new(),
        "g root",
        FfiPostTarget::NewTopic {
            topic: g.clone(),
            slug: "g".into(),
        },
    );
    f.open_topic(&g, &g_root, "g");
    let d_root = f.post(
        Vec::new(),
        "d root",
        FfiPostTarget::NewTopic {
            topic: d.clone(),
            slug: "d".into(),
        },
    );
    f.open_topic(&d, &d_root, "d");
    let a = f.post(
        vec![g_root.clone()],
        "a",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let b = f.post(
        vec![a.clone()],
        "b",
        FfiPostTarget::Topic { topic: g.clone() },
    );
    let c = f.post(
        vec![b.clone()],
        "c",
        FfiPostTarget::Topic { topic: g.clone() },
    );

    let _ = f.apply(FfiNamingOp::Name {
        topic: t.clone(),
        tops: vec![a.clone()],
        slug: "t".into(),
    });
    let _ = f.apply(FfiNamingOp::Name {
        topic: x.clone(),
        tops: vec![b.clone()],
        slug: "x".into(),
    });
    let _ = f.apply(FfiNamingOp::Move {
        tops: vec![c.clone()],
        destination: d.clone(),
    });

    let topics_before = f.topics();
    let homes_before = f.homes();
    let persisted_before = f.persisted();
    let ledger_before = persisted_before.layer2.move_ledger.clone();
    let merges_before = persisted_before.layer2.merge_homes.clone();
    assert!(
        ledger_before
            .iter()
            .any(|e| e.run_root == nid(&c) && e.from_topic == tid(&x) && e.to_topic == tid(&d)),
        "X -> D provenance recorded before the dissolve: {ledger_before:?}"
    );

    let request = f
        .apply(FfiNamingOp::Unname { topic: t.clone() })
        .expect("dissolve captures T");
    assert!(
        request.runs.iter().any(|run| run.tops == vec![a.clone()]),
        "the returned run is captured: {:?}",
        request.runs
    );

    let outcome = f
        .core
        .restore_topic(f.space.clone(), request)
        .expect("restore");
    assert_eq!(
        outcome,
        FfiRestoreOutcome::Restored { topic: t.clone() },
        "immediate Undo must restore T and X and the X -> D provenance row"
    );
    assert_eq!(f.topics(), topics_before, "exact topic rows restored");
    assert_eq!(f.homes(), homes_before, "exact partition restored");
    let restored = f.persisted();
    assert_eq!(
        restored.layer2.merge_homes, merges_before,
        "exact merge homes restored"
    );
    assert_eq!(
        restored.layer2.move_ledger.len(),
        ledger_before.len(),
        "no extra or missing ledger rows: {:?}",
        restored.layer2.move_ledger
    );
    for row in &ledger_before {
        let got = restored
            .layer2
            .move_ledger
            .iter()
            .find(|e| e.run_root == row.run_root)
            .unwrap_or_else(|| panic!("missing restored row for {:?}", row.run_root));
        assert_eq!(
            got.from_topic, row.from_topic,
            "from_topic for {:?}",
            row.run_root
        );
        assert_eq!(
            got.to_topic, row.to_topic,
            "to_topic for {:?}",
            row.run_root
        );
        assert_eq!(
            got.from_seat, row.from_seat,
            "from_seat for {:?}",
            row.run_root
        );
        assert_eq!(got.to_seat, row.to_seat, "to_seat for {:?}", row.run_root);
    }
    assert_eq!(
        restored.nodes.len(),
        persisted_before.nodes.len(),
        "no timeline row added or removed"
    );
}
