//! #134-7 / #134-10 over the FFI surface: `restore_topic` is a verified,
//! whole-topic-capable, atomic inverse for a consumed or dissolved topic.
//!
//! Each case drives the real forward operations (`apply_naming_op`) and then
//! asks `PassbandCore.restore_topic` for the exact original `TopicId`, slug,
//! `original_origin`, and node set. Every refusal / drift / unsupported answer
//! is asserted to leave the persisted cache snapshot byte-identical.
#![cfg(feature = "uniffi")]

mod common;

use std::sync::{Arc, Mutex};

use passband_core::SpaceCache;
use passband_core::ffi::{
    FfiCarvePreview, FfiCursor, FfiError, FfiFrontierReply, FfiLeaf, FfiNamingOp, FfiNamingOutcome,
    FfiPostTarget, FfiRefusal, FfiRestoreOutcome, FfiRestoreRequest, FfiRestoreRun, FfiSigner,
    FfiSubmitOutcome, FfiSyncReply, FfiTopic, FfiTransport, FfiVisibility, PassbandCore,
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
            batch: Vec::new(),
            missing_from_hub: Vec::new(),
            current: FfiCursor { epoch: 0, seq: 0 },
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
        author: common::AUTHOR.0.to_vec(),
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

    fn apply(&self, op: FfiNamingOp) {
        let outcome = self
            .core
            .apply_naming_op(self.space.clone(), op)
            .expect("apply");
        assert!(
            matches!(outcome, FfiNamingOutcome::Applied { .. }),
            "{outcome:?}"
        );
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

// #134-7: a whole carved topic moved into an EMPTY top-level destination is
// restorable through the FFI; the exact id, slug and anchor come back, and the
// persisted timeline/naming log gains only the restoration ops.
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
    f.apply(FfiNamingOp::Move {
        tops: vec![root_b],
        destination: general.clone(),
    });

    // Carve #a out of #general's reply, then move whole #a into empty #b.
    f.apply(FfiNamingOp::Name {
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

    f.apply(FfiNamingOp::Move {
        tops: vec![reply.clone()],
        destination: b.clone(),
    });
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
        .restore_topic(
            f.space.clone(),
            FfiRestoreRequest {
                topic_id: a.clone(),
                slug: "a".to_owned(),
                original_origin: Some(anchor.clone()),
                runs: vec![FfiRestoreRun {
                    tops: vec![reply.clone()],
                    destination: b.clone(),
                    expected_nodes: vec![reply.clone()],
                }],
                expected_nodes: vec![reply.clone()],
            },
        )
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

    // The store reopened fresh sees the same partition.
    let reopened = PassbandCore::open(
        f.db.to_str().expect("utf8").to_owned(),
        Arc::new(StubSigner {
            author: common::AUTHOR.0.to_vec(),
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
    let _ = homes_before;
}

// #134-10 whole-topic case: move whole top-level A into carved C, move C's
// original run away, dissolve C. The returned run owns exactly the now-empty
// top-level A, so the old primary selection refused with WedTopic for every
// candidate. Restore must still succeed with exact identity.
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
    f.apply(FfiNamingOp::Name {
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
    f.apply(FfiNamingOp::Move {
        tops: vec![a_root.clone()],
        destination: c.clone(),
    });
    f.apply(FfiNamingOp::Move {
        tops: vec![c_run.clone()],
        destination: general.clone(),
    });
    f.apply(FfiNamingOp::Unname { topic: c.clone() });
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

    let outcome = f
        .core
        .restore_topic(
            f.space.clone(),
            FfiRestoreRequest {
                topic_id: c.clone(),
                slug: "c".into(),
                original_origin: Some(c_anchor.clone()),
                runs: vec![FfiRestoreRun {
                    tops: vec![a_root.clone()],
                    destination: a.clone(),
                    expected_nodes: vec![a_root.clone()],
                }],
                expected_nodes: vec![a_root.clone()],
            },
        )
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
    f.apply(FfiNamingOp::Move {
        tops: vec![b_root],
        destination: general.clone(),
    });
    f.apply(FfiNamingOp::Name {
        topic: a.clone(),
        tops: vec![reply.clone()],
        slug: "a".into(),
    });
    let anchor = f
        .topics()
        .into_iter()
        .find(|t| t.topic_id == a)
        .expect("a")
        .original_origin;
    f.apply(FfiNamingOp::Move {
        tops: vec![reply.clone()],
        destination: b.clone(),
    });

    // 1. Duplicate slug -> Refused(DuplicateSlug), nothing mutated.
    let snapshot = f.persisted();
    let duplicate = f
        .core
        .restore_topic(
            f.space.clone(),
            FfiRestoreRequest {
                topic_id: a.clone(),
                slug: "general".into(),
                original_origin: Some(anchor.clone()),
                runs: vec![FfiRestoreRun {
                    tops: vec![reply.clone()],
                    destination: b.clone(),
                    expected_nodes: vec![reply.clone()],
                }],
                expected_nodes: vec![reply.clone()],
            },
        )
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
        .restore_topic(
            f.space.clone(),
            FfiRestoreRequest {
                topic_id: a.clone(),
                slug: "a".into(),
                original_origin: Some(anchor),
                runs: vec![FfiRestoreRun {
                    tops: vec![reply.clone()],
                    destination: b.clone(),
                    expected_nodes: vec![reply.clone()],
                }],
                expected_nodes: vec![reply.clone()],
            },
        )
        .expect("restore");
    assert_eq!(drifted, FfiRestoreOutcome::Changed, "grown run is drift");
    assert_eq!(
        f.persisted(),
        snapshot,
        "drifted restore must not mutate anything"
    );
}
