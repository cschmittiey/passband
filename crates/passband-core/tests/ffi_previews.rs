//! Read-only `preview_move` (#151) and `preview_unname` (#134 finding 2) FFI
//! contract tests.
//!
//! Every case verifies both the returned plan/refusal and that persisted nodes,
//! topics, and ownership homes are completely unchanged after the preview.
#![cfg(feature = "uniffi")]

mod common;

use std::sync::{Arc, Mutex};

use passband_core::ffi::{
    FfiCursor, FfiDissolvePreview, FfiError, FfiFrontierReply, FfiLeaf, FfiMovePreview,
    FfiNamingOp, FfiNamingOutcome, FfiNodeHomeTarget, FfiPostTarget, FfiRefusal, FfiSigner,
    FfiSubmitOutcome, FfiSyncReply, FfiTransport, FfiVisibility, PassbandCore,
};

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
        _wire_node: Vec<u8>,
        _target_topic: Option<FfiPostTarget>,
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

fn open_core(
    name: &str,
) -> (
    Arc<PassbandCore>,
    Arc<AcceptHub>,
    Vec<u8>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join(format!("{name}.sqlite"));
    let signer = Arc::new(StubSigner {
        author: common::author().0.to_vec(),
    });
    // #160: a fixed clock so naming-op ids and authored times are deterministic.
    let core = PassbandCore::open_with_clock(
        db.to_str().expect("utf8").to_owned(),
        signer,
        1_700_000_000_000,
    )
    .expect("open");
    let space = common::SPACE.0.to_vec();
    core.register_space(space.clone(), FfiVisibility::PublicSigned)
        .expect("register");
    let hub = Arc::new(AcceptHub {
        next_id: Mutex::new(None),
    });
    (core, hub, space, dir)
}

/// The full persisted cache state of SPACE, read through a fresh SQLite
/// connection on the same database file: raw timeline (nodes + payloads),
/// naming-op log, Layer 2 rows, FTS rows and stored topic rows. Comparing this
/// across a read-only preview proves the read really persisted nothing.
fn persisted_snapshot(dir: &tempfile::TempDir, name: &str) -> passband_core::CacheSnapshot {
    let db = dir.path().join(format!("{name}.sqlite"));
    let cache = passband_core::SpaceCache::open(&db).expect("reopen for snapshot");
    cache
        .snapshot(passband_proto::SpaceId(common::SPACE.0))
        .expect("snapshot")
}

/// The persisted naming-op chain as decoded `SignedNamingOp`s, oldest first by
/// `prev_op_id` link start, so tests can assert op ids are distinct and chained.
fn persisted_naming_chain(
    dir: &tempfile::TempDir,
    name: &str,
) -> Vec<passband_proto::SignedNamingOp> {
    let db = dir.path().join(format!("{name}.sqlite"));
    let cache = passband_core::SpaceCache::open(&db).expect("reopen for chain");
    let snapshot = cache
        .snapshot(passband_proto::SpaceId(common::SPACE.0))
        .expect("snapshot");
    let mut ops: Vec<passband_proto::SignedNamingOp> = snapshot
        .naming_ops
        .iter()
        .map(|(_, body)| passband_proto::canonical_decode(body).expect("decode naming op"))
        .collect();
    // Order by the `prev_op_id` causal chain: begin at the op with no
    // predecessor and follow the link to its successor.
    let mut ordered: Vec<passband_proto::SignedNamingOp> = Vec::with_capacity(ops.len());
    let mut by_prev: std::collections::BTreeMap<Option<[u8; 32]>, passband_proto::SignedNamingOp> =
        std::collections::BTreeMap::new();
    for op in ops.drain(..) {
        by_prev.insert(op.prev_op_id.map(|prev| *prev), op);
    }
    let mut cursor: Option<[u8; 32]> = None;
    while let Some(op) = by_prev.remove(&cursor) {
        cursor = Some(*op.op_id);
        ordered.push(op);
    }
    assert!(
        by_prev.is_empty(),
        "naming ops must form one prev_op_id chain"
    );
    ordered
}

fn post(
    core: &PassbandCore,
    hub: &Arc<AcceptHub>,
    space: &[u8],
    parents: Vec<Vec<u8>>,
    body: &str,
    target: Option<FfiPostTarget>,
) -> Vec<u8> {
    let entry = core
        .enqueue_text(space.to_vec(), parents, body.to_owned(), target, Vec::new())
        .expect("enqueue");
    *hub.next_id.lock().expect("lock") = Some(entry.node_id.clone());
    let report = core.flush_outbox(hub.clone()).expect("flush");
    assert_eq!(report.acked, vec![entry.node_id.clone()]);
    entry.node_id
}

#[test]
fn preview_move_covers_valid_refused_consumption_and_parentless_root_without_mutating() {
    let (core, hub, space, dir) = open_core("preview_move");
    let general = common::topic(0x10).as_bytes().to_vec();
    let other = common::topic(0x20).as_bytes().to_vec();
    let missing = common::topic(0x99).as_bytes().to_vec();

    // Open top-level topic #general with root -> r1 -> r2.
    let root = post(
        &core,
        &hub,
        &space,
        Vec::new(),
        "root",
        Some(FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".to_owned(),
        }),
    );
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::CreateTopic {
                topic: general.clone(),
                root: root.clone(),
                slug: "general".to_owned(),
            }
        )
        .expect("create general"),
        FfiNamingOutcome::Applied { .. }
    ));
    let r1 = post(
        &core,
        &hub,
        &space,
        vec![root.clone()],
        "r1",
        Some(FfiPostTarget::Topic {
            topic: general.clone(),
        }),
    );
    let r2 = post(
        &core,
        &hub,
        &space,
        vec![r1.clone()],
        "r2",
        Some(FfiPostTarget::Topic {
            topic: general.clone(),
        }),
    );

    // Carve r2 into #other so we have two topics.
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::Name {
                topic: other.clone(),
                tops: vec![r2.clone()],
                slug: "other".to_owned(),
            }
        )
        .expect("name other"),
        FfiNamingOutcome::Applied { .. }
    ));

    let topics_before = core.topics(space.clone()).expect("topics");
    let homes_before = core.node_homes(space.clone()).expect("homes");
    let persisted_before = persisted_snapshot(&dir, "preview_move");

    // 1. Unknown destination is refused with UnknownTopic.
    assert_eq!(
        core.preview_move(space.clone(), vec![r1.clone()], missing.clone())
            .expect("preview missing"),
        FfiMovePreview::Refused {
            refusal: FfiRefusal::UnknownTopic { topic: missing },
        }
    );

    // 2. Valid partial move from #general to #other: source is NOT consumed.
    assert_eq!(
        core.preview_move(space.clone(), vec![r1.clone()], other.clone())
            .expect("preview partial"),
        FfiMovePreview::Plan {
            home: general.clone(),
            run_root: r1.clone(),
            destination: other.clone(),
            nodes: vec![r1.clone()],
            source_consumed: false,
        }
    );

    // 3. Moving the whole carved topic #other back to #general consumes #other.
    assert_eq!(
        core.preview_move(space.clone(), vec![r2.clone()], general.clone())
            .expect("preview consume"),
        FfiMovePreview::Plan {
            home: other.clone(),
            run_root: r2.clone(),
            destination: general.clone(),
            nodes: vec![r2.clone()],
            source_consumed: true,
        }
    );

    // 4. Moving a whole top-level topic #general into #other does NOT consume #general.
    assert_eq!(
        core.preview_move(space.clone(), vec![root.clone()], other.clone())
            .expect("preview whole top-level"),
        FfiMovePreview::Plan {
            home: general.clone(),
            run_root: root.clone(),
            destination: other.clone(),
            nodes: {
                let mut n = vec![root.clone(), r1.clone()];
                n.sort();
                n
            },
            source_consumed: false,
        }
    );

    // Zero mutation check: in-memory reads AND the reopened persisted state
    // (raw timeline, naming log, Layer 2 rows, FTS, stored topic rows).
    assert_eq!(core.topics(space.clone()).expect("topics"), topics_before);
    assert_eq!(core.node_homes(space.clone()).expect("homes"), homes_before);
    assert_eq!(
        persisted_snapshot(&dir, "preview_move"),
        persisted_before,
        "preview_move must not change any persisted byte"
    );

    // 5. #134 finding 3 repro: move whole #general (including parentless root)
    // into an occupied topic whose existing content does NOT descend from root
    // (a second top-level topic #second with its own root2), then preview
    // moving just the moved parentless-root run back to #general.
    // `preview_carve` refuses ParentlessRoot (it is not the whole topic, and
    // run_root is parentless), while `preview_move` permits it!
    let second = common::topic(0x25).as_bytes().to_vec();
    let root2 = post(
        &core,
        &hub,
        &space,
        Vec::new(),
        "root2",
        Some(FfiPostTarget::NewTopic {
            topic: second.clone(),
            slug: "second".to_owned(),
        }),
    );
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::CreateTopic {
                topic: second.clone(),
                root: root2,
                slug: "second".to_owned(),
            }
        )
        .expect("create second"),
        FfiNamingOutcome::Applied { .. }
    ));
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::Move {
                tops: vec![root.clone()],
                destination: second.clone(),
            }
        )
        .expect("move whole general into second"),
        FfiNamingOutcome::Applied { .. }
    ));
    let topics_after_move = core.topics(space.clone()).expect("topics");
    let homes_after_move = core.node_homes(space.clone()).expect("homes");
    let persisted_after_move = persisted_snapshot(&dir, "preview_move");

    // Verify the exact precondition: `preview_carve` returns ParentlessRoot.
    assert_eq!(
        core.preview_carve(space.clone(), vec![root.clone()])
            .expect("preview_carve parentless"),
        passband_core::ffi::FfiCarvePreview::Refused {
            refusal: FfiRefusal::ParentlessRoot { node: root.clone() },
        }
    );
    // And `preview_move` succeeds for moving that exact parentless-root run back!
    assert_eq!(
        core.preview_move(space.clone(), vec![root.clone()], general.clone())
            .expect("preview_move parentless"),
        FfiMovePreview::Plan {
            home: second,
            run_root: root.clone(),
            destination: general,
            nodes: {
                let mut n = vec![root, r1];
                n.sort();
                n
            },
            source_consumed: false,
        }
    );
    // Still zero mutation from previews (in memory and persisted/reopened).
    assert_eq!(
        core.topics(space.clone()).expect("topics"),
        topics_after_move
    );
    assert_eq!(core.node_homes(space).expect("homes"), homes_after_move);
    assert_eq!(
        persisted_snapshot(&dir, "preview_move"),
        persisted_after_move,
        "preview_move must not change any persisted byte after the move"
    );
}

#[test]
fn preview_unname_refuses_top_level_and_previews_carved_destinations_without_mutating() {
    let (core, hub, space, dir) = open_core("preview_unname");
    let general = common::topic(0x30).as_bytes().to_vec();
    let carved = common::topic(0x40).as_bytes().to_vec();
    let missing = common::topic(0x98).as_bytes().to_vec();

    let root = post(
        &core,
        &hub,
        &space,
        Vec::new(),
        "root",
        Some(FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".to_owned(),
        }),
    );
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::CreateTopic {
                topic: general.clone(),
                root: root.clone(),
                slug: "general".to_owned(),
            }
        )
        .expect("create general"),
        FfiNamingOutcome::Applied { .. }
    ));
    let r1 = post(
        &core,
        &hub,
        &space,
        vec![root],
        "r1",
        Some(FfiPostTarget::Topic {
            topic: general.clone(),
        }),
    );
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::Name {
                topic: carved.clone(),
                tops: vec![r1.clone()],
                slug: "carved".to_owned(),
            }
        )
        .expect("name carved"),
        FfiNamingOutcome::Applied { .. }
    ));

    let topics_before = core.topics(space.clone()).expect("topics");
    let homes_before = core.node_homes(space.clone()).expect("homes");
    let persisted_before = persisted_snapshot(&dir, "preview_unname");

    // Top-level topic is refused with TopLevelTopic at preview time.
    assert_eq!(
        core.preview_unname(space.clone(), general.clone())
            .expect("preview top level"),
        FfiDissolvePreview::Refused {
            refusal: FfiRefusal::TopLevelTopic {
                topic: general.clone(),
            },
        }
    );
    // Unknown topic is refused with UnknownTopic.
    assert_eq!(
        core.preview_unname(space.clone(), missing.clone())
            .expect("preview unknown"),
        FfiDissolvePreview::Refused {
            refusal: FfiRefusal::UnknownTopic { topic: missing },
        }
    );
    // Carved topic returns exact nodes and destination topics.
    assert_eq!(
        core.preview_unname(space.clone(), carved.clone())
            .expect("preview carved"),
        FfiDissolvePreview::Plan {
            topic: carved,
            nodes: vec![r1.clone()],
            destinations: vec![general.clone()],
            homes: vec![FfiNodeHomeTarget {
                node: r1,
                topic: general,
            }],
        }
    );

    // Zero mutation check: in-memory reads AND the reopened persisted state.
    assert_eq!(core.topics(space.clone()).expect("topics"), topics_before);
    assert_eq!(core.node_homes(space.clone()).expect("homes"), homes_before);
    assert_eq!(
        persisted_snapshot(&dir, "preview_unname"),
        persisted_before,
        "preview_unname must not change any persisted byte"
    );
}

#[test]
fn local_naming_ops_chain_prev_op_id_for_rapid_undo() {
    let (core, hub, space, dir) = open_core("rapid_undo");
    let general = common::topic(0x50).as_bytes().to_vec();
    let carved = common::topic(0x51).as_bytes().to_vec();

    let root = post(
        &core,
        &hub,
        &space,
        Vec::new(),
        "root",
        Some(FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".to_owned(),
        }),
    );
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::CreateTopic {
                topic: general.clone(),
                root: root.clone(),
                slug: "general".to_owned(),
            }
        )
        .expect("create general"),
        FfiNamingOutcome::Applied { .. }
    ));
    let reply = post(
        &core,
        &hub,
        &space,
        vec![root],
        "reply",
        Some(FfiPostTarget::Topic {
            topic: general.clone(),
        }),
    );

    // Same-millisecond Name -> Unname -> Name restoring the exact same TopicId
    // and slug must stay causally ordered and never collide on op_id.
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::Name {
                topic: carved.clone(),
                tops: vec![reply.clone()],
                slug: "tangent".to_owned(),
            }
        )
        .expect("initial name"),
        FfiNamingOutcome::Applied { .. }
    ));
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::Unname {
                topic: carved.clone(),
            }
        )
        .expect("unname"),
        FfiNamingOutcome::Applied { .. }
    ));
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::Name {
                topic: carved.clone(),
                tops: vec![reply.clone()],
                slug: "tangent".to_owned(),
            }
        )
        .expect("undo unname restoring exact topic id"),
        FfiNamingOutcome::Applied { .. }
    ));

    // Same-millisecond Move consuming carved -> Name recreating exact TopicId.
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::Move {
                tops: vec![reply.clone()],
                destination: general,
            }
        )
        .expect("move consuming carved"),
        FfiNamingOutcome::Applied { .. }
    ));
    assert!(matches!(
        core.apply_naming_op(
            space.clone(),
            FfiNamingOp::Name {
                topic: carved.clone(),
                tops: vec![reply],
                slug: "tangent".to_owned(),
            }
        )
        .expect("undo consumed move restoring exact topic id"),
        FfiNamingOutcome::Applied { .. }
    ));
    let topics = core.topics(space).expect("topics");
    assert!(
        topics
            .iter()
            .any(|t| t.topic_id == carved && t.slug == "tangent")
    );

    // The persisted log proves causal chaining deterministically, independent of
    // wall-clock millisecond boundaries: every adjacent pair of ops is linked by
    // `prev_op_id`, and every op id is distinct (the old `prev_op_id: nil`
    // behaviour produced an unlinked, same-millisecond collision-prone log).
    let chain = persisted_naming_chain(&dir, "rapid_undo");
    assert_eq!(
        chain.len(),
        6,
        "create + name + unname + name + move + name"
    );
    let ids: std::collections::BTreeSet<[u8; 32]> = chain.iter().map(|op| *op.op_id).collect();
    assert_eq!(ids.len(), chain.len(), "every naming op id is distinct");
    assert!(
        chain[0].prev_op_id.is_none(),
        "the first op has no predecessor: {:?}",
        chain[0].prev_op_id
    );
    for pair in chain.windows(2) {
        assert_eq!(
            pair[1].prev_op_id.as_deref().copied(),
            Some(*pair[0].op_id),
            "each op chains its prev_op_id onto the applied head"
        );
    }
    // Reopening the database reproduces the same distinct, chained chain.
    let reopened = persisted_naming_chain(&dir, "rapid_undo");
    assert_eq!(reopened, chain);
}

// Neither signer is installed in the empty database. All evidence must cross UniFFI.
#[test]
fn cold_frontier_fetches_authority_and_refreshes_a_known_author() {
    use passband_core::{ffi::FfiGovernanceEntry, wire::encode_batch};
    use passband_proto::{Frame, NodeKind, SignedRecord, canonical_cbor};
    struct Cold {
        revoke: bool,
        sent: Mutex<bool>,
    }
    impl Cold {
        fn cursor(&self) -> FfiCursor {
            FfiCursor {
                epoch: 91,
                seq: if self.revoke { 3 } else { 2 },
            }
        }
    }
    impl FfiTransport for Cold {
        fn author_key_log(&self, principal: Vec<u8>) -> Result<Option<Vec<Vec<u8>>>, FfiError> {
            for id in [common::default_author(), common::other()] {
                if principal == id.principal.0 {
                    let mut entries = id.log.entries().to_vec();
                    if self.revoke && id.principal == common::other().principal {
                        entries.push(id.revoke_entry(id.device_seq, 500));
                    }
                    return Ok(Some(entries.iter().map(canonical_cbor).collect()));
                }
            }
            panic!("unexpected principal")
        }
        fn plan_sync(
            &self,
            _: Vec<u8>,
            cursor: Option<FfiCursor>,
        ) -> Result<FfiSyncReply, FfiError> {
            assert_eq!(cursor.map(|c| c.seq), self.revoke.then_some(2));
            Ok(FfiSyncReply::FrontierDiff {
                current: self.cursor(),
            })
        }
        fn frontier(&self, _: Vec<u8>, _: Vec<FfiLeaf>) -> Result<FfiFrontierReply, FfiError> {
            let mut reply = FfiFrontierReply {
                batches: vec![],
                seqs: Some(vec![]),
                governance: vec![],
                missing_from_hub: vec![],
                current: self.cursor(),
                merge_anchors: Vec::new(),
            };
            if std::mem::replace(&mut *self.sent.lock().unwrap(), true) {
                return Ok(reply);
            }
            let steward = common::default_author();
            let member = common::other();
            let entry = common::fixture_governance_chain(&steward).remove(0);
            reply.governance.push(FfiGovernanceEntry {
                wire: canonical_cbor(&entry.wire),
                approvals: entry.approvals.iter().map(canonical_cbor).collect(),
            });
            let grant = common::fixture_grants(&steward, std::slice::from_ref(&member)).remove(0);
            reply.batches.push(encode_batch(&[Frame::Record(
                SignedRecord::CapabilityGrant { grant },
            )]));
            let post = member.node(
                common::SPACE,
                vec![],
                NodeKind::Message,
                if self.revoke { 2 } else { 1 },
                "cold",
                if self.revoke { 501 } else { 100 },
            );
            reply.batches.push(encode_batch(&[Frame::Node(post)]));
            reply.seqs = Some(vec![1, self.cursor().seq]);
            Ok(reply)
        }
        fn submit(
            &self,
            _: Vec<u8>,
            _: Option<FfiPostTarget>,
        ) -> Result<FfiSubmitOutcome, FfiError> {
            unreachable!()
        }
    }
    let (core, _, _, dir) = open_core("cold");
    let hub = |revoke| {
        Arc::new(Cold {
            revoke,
            sent: Mutex::new(false),
        })
    };
    assert_eq!(core.sync(hub(false)).expect("cold sync").nodes, 1);
    let before = persisted_snapshot(&dir, "cold");
    let error = core
        .sync(hub(true))
        .expect_err("must refresh a known principal");
    assert!(error.to_string().contains("revoked"), "{error:?}");
    assert_eq!(persisted_snapshot(&dir, "cold"), before);
    let cache = passband_core::SpaceCache::open(&dir.path().join("cold.sqlite")).unwrap();
    assert_eq!(cache.cursor(common::SPACE).unwrap().unwrap().seq, 2);
    assert_eq!(cache.admission_epoch(common::SPACE).unwrap(), 91);
    assert!(
        cache
            .stored_key_logs()
            .unwrap()
            .iter()
            .all(|(_, log)| log.len() == 2)
    );
}
