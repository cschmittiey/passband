// SPDX-License-Identifier: AGPL-3.0-only

//! Delta sync, frontier diff and `HealPush` (RFC 003 §1.4, §2.3).
//!
//! These are transport-independent: the WS session (and the QUIC/WebTransport
//! session once it lands) calls them with decoded frames.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{
    Frame, HealPush, NamingOpKind, NodeId, NodeKind, PrincipalId, RefusalCode, SignedNamingOp,
    SpaceId, TopicId, WireNode, canonical_cbor,
};

use crate::store::{HubStore, SignatureVerifier, StoreError, VerifiedNamingOp, VerifiedNode};
use crate::{StreamCursor, SyncPlan, choose_plan};

/// What the Hub does for one `(SpaceId, StreamCursor)` from a `Hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncDirective {
    /// The client is current.
    UpToDate,
    /// Exactly the missed events, in stream order, ending at `current`.
    Deltas {
        frames: Vec<Frame>,
        current: StreamCursor,
    },
    /// Epoch changed or the gap exceeds `DELTA_WINDOW`: the client must send
    /// its known leaves ([`FrontierExchange`]) and reconcile with
    /// [`frontier_diff`] instead of replaying `seq`s.
    FrontierDiff { current: StreamCursor },
}

/// Chooses and materializes the recovery path for one Space cursor.
///
/// Inside the window the client receives exactly the events it missed, so
/// applying them to a state captured at `cursor` yields the same signed
/// objects (and therefore the same Layer 2 replay input) a continuously
/// connected client received live.
// r[related req-syn-02] The Hub half: exact signed inputs on both paths.
// Rebuilding topic state from them is the client engine's job (M1-10).
pub async fn plan_sync(
    store: &HubStore,
    space: SpaceId,
    cursor: StreamCursor,
    window: u64,
) -> Result<SyncDirective, StoreError> {
    let current = store.space_cursor(space).await?;
    match choose_plan(cursor, current, window) {
        SyncPlan::UpToDate => Ok(SyncDirective::UpToDate),
        SyncPlan::FrontierDiff => Ok(SyncDirective::FrontierDiff { current }),
        SyncPlan::Delta {
            from_exclusive,
            to_inclusive,
        } => {
            let frames = store
                .frames_between(space, from_exclusive, to_inclusive)
                .await?;
            // `frames_between` refuses a gap in the log itself. A label in the
            // range has no `Frame`, so what comes back is increasing rather than
            // contiguous. A client takes a delta as one frame per missed seq
            // (RFC 003 §2.3: exact signed inputs) and rejects a short batch, so
            // a range that contains a label is answered with a frontier diff
            // instead: that path does not assume every seq has a frame.
            let mut previous = from_exclusive;
            for (seq, _) in &frames {
                if *seq <= previous || *seq > to_inclusive {
                    return Err(StoreError::InvalidRow("gap in the Space event stream"));
                }
                previous = *seq;
            }
            if u64::try_from(frames.len()).ok() != Some(to_inclusive - from_exclusive) {
                return Ok(SyncDirective::FrontierDiff { current });
            }
            Ok(SyncDirective::Deltas {
                frames: frames.into_iter().map(|(_, frame)| frame).collect(),
                current: StreamCursor::new(current.epoch, to_inclusive),
            })
        },
    }
}

/// Client half of a frontier exchange: the leaves it holds per topic.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FrontierExchange {
    pub client_leaves: Vec<(TopicId, NodeId)>,
}

/// Hub half of a frontier exchange. Both directions are answered at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierReply {
    /// Genesis first, with detached approvals; clients verify the chain locally.
    pub governance: Vec<crate::store::GovernanceChainNode>,
    /// Hub nodes outside the ancestor closure of the client's leaves, in
    /// stream order (parents before children).
    pub missing_from_client: Vec<NodeId>,
    /// Client leaves this Hub has never stored. On an epoch change the client
    /// may `HealPush` them (RFC 003 §1.4).
    pub missing_from_hub: Vec<NodeId>,
    /// Layer 2 as the verified `SignedNamingOp` log (RFC 003 §2.3: the
    /// frontier diff MUST deliver it). Replay is idempotent by `op_id`.
    pub naming_ops: Vec<SignedNamingOp>,
    /// The two halves above, merged into the one order the Hub sequenced.
    ///
    /// `dag_nodes.seq` and `space_events.seq` share a per-Space counter
    /// (`store/mod.rs` `next_seq`), so this is the live interleaving and not
    /// two lists. A client that applies `missing_from_client` and then
    /// `naming_ops` is applying the *recovery* shape and can place a node in
    /// the wrong room (#131). This vector is what a transport must forward.
    pub stream: Vec<FrontierFrame>,
    /// `node -> the parent it continues`, for every multi-parent merge this
    /// Space has recorded (RFC 001 §3.4).
    ///
    /// A merge's continuing side is a client choice no signature carries, so
    /// `Frame` has no field for it (issue #69) and no replay can invent it. A
    /// client that receives the nodes without it cannot place the merge at all
    /// — `resolve` answers `SplitWithoutMergeHome` — so this is Layer 2 that
    /// RFC 003 §2.3 has to deliver alongside the log, not an optimisation.
    pub merge_anchors: Vec<(NodeId, NodeId)>,
    /// Cursor the diff was taken at; the client resumes deltas from here.
    pub current: StreamCursor,
}

/// One position of the Hub's shared `seq` stream, as a frontier reply carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontierFrame {
    /// Authority records keep their original position relative to content.
    Record {
        seq: i64,
        record: Box<passband_proto::SignedRecord>,
    },
    /// A node the client is missing, at its `seq`.
    Node {
        /// The Hub's per-Space sequence number.
        seq: i64,
        /// The node's id; the body is fetched by content address.
        node_id: NodeId,
    },
    /// A naming op, at its `seq`.
    Naming {
        /// The Hub's per-Space sequence number.
        seq: i64,
        /// The verified signed op. Boxed: a `SignedNamingOp` carries its
        /// signature and payload inline, so an unboxed variant would make every
        /// node frame pay for the largest op's footprint.
        op: Box<SignedNamingOp>,
    },
}

impl FrontierFrame {
    /// The stream position of this frame.
    #[must_use]
    pub fn seq(&self) -> i64 {
        match self {
            Self::Node { seq, .. } | Self::Naming { seq, .. } | Self::Record { seq, .. } => *seq,
        }
    }
}

/// Bidirectional frontier diff (RFC 003 §1.4, §2.3).
// r[related req-syn-10] Detects tail loss in both directions; the seeding half
// lives in `accept_heal_push` + `seed_naming`.
pub async fn frontier_diff(
    store: &HubStore,
    space: SpaceId,
    req: &FrontierExchange,
) -> Result<FrontierReply, StoreError> {
    let leaves: Vec<NodeId> = req
        .client_leaves
        .iter()
        .map(|(_, id)| *id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let snap = store.frontier_snapshot(space, &leaves).await?;
    // One counter, so one sort: this is the interleaving the Hub sequenced, not
    // two lists that happen to be individually ordered (RFC 001 §3.6, #131).
    let mut stream: Vec<FrontierFrame> = snap
        .outside_closure
        .iter()
        .map(|(node_id, seq)| FrontierFrame::Node {
            seq: *seq,
            node_id: *node_id,
        })
        .collect();
    stream.extend(
        snap.naming_log
            .iter()
            .map(|(op, seq)| FrontierFrame::Naming {
                seq: *seq,
                op: Box::new(op.clone()),
            }),
    );
    stream.extend(
        snap.records
            .into_iter()
            .map(|(record, seq)| FrontierFrame::Record {
                seq,
                record: Box::new(record),
            }),
    );
    stream.sort_by_key(FrontierFrame::seq);
    Ok(FrontierReply {
        governance: snap.governance,
        missing_from_client: snap.outside_closure.into_iter().map(|(id, _)| id).collect(),
        missing_from_hub: leaves
            .into_iter()
            .filter(|id| !snap.known.contains(id))
            .collect(),
        naming_ops: snap.naming_log.into_iter().map(|(op, _)| op).collect(),
        stream,
        merge_anchors: snap.merge_anchors,
        current: snap.cursor,
    })
}

/// Why one pushed object was not merged. Every pushed object gets exactly
/// one verdict: accepted, rejected with a reason, or deferred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealRejection {
    /// Signature does not verify for the claimed author/actor device.
    Forged,
    /// Payload does not match the signed digest, or the record is not
    /// canonical CBOR.
    Tampered,
    /// The object names another Space.
    WrongSpace,
    /// A parent or target is neither stored nor in this push.
    MissingParent { node_id: NodeId },
    /// Same `(author, client_nonce)` already holds a different node.
    NonceReuse { existing: NodeId },
    /// The Space's visibility forbids this record (e.g. E2EE).
    WrongVisibility,
    /// The caller's admission policy refused it (capability grant, edit
    /// authorship, or another live-write rule).
    Refused(RefusalCode),
    /// A field the store cannot represent (e.g. an out-of-range timestamp).
    Unrepresentable,
    /// A governance node. Governance is authorized by detached steward approvals
    /// counted against the prior keyset (RFC 002 §4), which a per-node merge
    /// cannot decide; `ImportSeed` walks the whole chain instead. Merging one
    /// here would store a keyset nobody ratified.
    GovernanceNode,
}

/// Live-write admission applied to every pushed node before it is stored:
/// capability grants, kind-specific rules such as "only the target's author
/// may Edit it", and any other check a live `Post` gets. Signature and
/// payload checks are done by the store and are not repeated here.
pub trait NodeAdmission {
    /// Checks one pushed node.
    ///
    /// `target_author` is the author of the node's `target` when the push
    /// itself carried that target and it already merged. The update path passes
    /// it so a target that arrived in the same `HealPush` — the usual shape of
    /// an `Edit` travelling with the message it edits — is judged by its real
    /// author instead of falling back to "target unknown". An implementation
    /// that holds a fuller authorship index may ignore it; one that does not
    /// must not treat it as weaker evidence than its own index.
    fn admit(
        &self,
        space: SpaceId,
        node: &WireNode,
        target_author: Option<PrincipalId>,
    ) -> Result<(), RefusalCode>;

    /// The same check for a naming op. A `HealPush` merges Layer 2 too, so a
    /// pushed `Rename` is a write somebody has to be allowed to make. The
    /// default refuses, so an admission that only knows about nodes does not
    /// silently authorize naming.
    ///
    /// `opens_own_root` is [`passband_dag::opens_own_root`], judged on the roots
    /// this Hub has merged: `Post` covers that `CreateTopic` (RFC 001 §2.4).
    fn admit_naming(
        &self,
        space: SpaceId,
        op: &SignedNamingOp,
        opens_own_root: bool,
    ) -> Result<(), RefusalCode> {
        let _ = (space, op, opens_own_root);
        Err(RefusalCode::PermissionDenied {
            capability: passband_proto::Capability::NameTopic,
        })
    }
}

/// Per-object result of a `HealPush`.
#[derive(Debug, Default)]
pub struct HealAck {
    /// Newly merged or already-present (idempotent) nodes.
    pub accepted: Vec<NodeId>,
    pub rejected: Vec<(NodeId, HealRejection)>,
    /// Naming ops whose signature, space and live-write admission all passed,
    /// with their canonical bytes bound so the caller can persist them exactly as
    /// signed. Merging them into Layer 2 is [`crate::store::HubStore::seed_naming`]'s
    /// job: replaying a log needs the node set, and this function only merges
    /// Layer 1. Forged or unauthorized ones are in `rejected_naming_ops`, never
    /// here.
    pub naming_ops: Vec<VerifiedNamingOp>,
    pub rejected_naming_ops: Vec<([u8; 32], HealRejection)>,
}

/// Validates and merges pushed Layer 1 nodes like a live write: canonical
/// decode, payload commitment, author signature through the caller's
/// certified-device verifier, the caller's live-write admission policy, and
/// parent existence. Merge is idempotent
/// by content hash, and input order does not matter: nodes are admitted once
/// every parent is present.
///
/// Naming ops are checked the same way — space, canonical bytes, actor
/// signature, live-write admission — and returned verified in
/// [`HealAck::naming_ops`]. Applying them is a separate step because replay is
/// order-independent over the *whole* log and needs the node set this call has
/// just completed.
// r[impl req-syn-10]
pub async fn accept_heal_push(
    store: &HubStore,
    space: SpaceId,
    verifier: &(impl SignatureVerifier + Sync),
    admission: &(impl NodeAdmission + Sync),
    push: &HealPush,
) -> Result<HealAck, StoreError> {
    let mut ack = HealAck::default();
    // Node IDs do not cover the signature bytes, so one ID can arrive as
    // several encodings (the genuine one and a forged copy). Keep every
    // candidate: a forgery must never shadow the genuine node.
    let mut pending: BTreeMap<NodeId, Vec<Vec<u8>>> = BTreeMap::new();
    let mut parents_of: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for wire in &push.nodes {
        let id = passband_proto::node_id(&wire.envelope);
        if wire.envelope.space_id != space {
            ack.rejected.push((id, HealRejection::WrongSpace));
            continue;
        }
        if wire.verify_payload().is_err() {
            ack.rejected.push((id, HealRejection::Tampered));
            continue;
        }
        let bytes = canonical_cbor(wire);
        let candidates = pending.entry(id).or_default();
        if !candidates.contains(&bytes) {
            // A copy that still carries its payload goes first, so a
            // header-only copy cannot win the merge and lose the body.
            if wire.payload.is_some() {
                candidates.insert(0, bytes);
            } else {
                candidates.push(bytes);
            }
        }
        parents_of.entry(id).or_insert_with(|| {
            wire.envelope
                .parents
                .iter()
                .chain(wire.envelope.target.iter())
                .copied()
                .collect()
        });
    }

    let mut present: BTreeSet<NodeId> = {
        let refs: Vec<NodeId> = parents_of
            .values()
            .flatten()
            .copied()
            .chain(pending.keys().copied())
            .collect();
        store.known_nodes(space, &refs).await?
    };
    // Authors of nodes this pass verified and merged. Kept apart from the push's
    // raw envelopes: a forged copy shares the genuine `NodeId`, so an unverified
    // envelope's `author` would let an attacker nominate itself as a target's
    // author and then "edit" a message it does not own.
    let mut merged_authors: BTreeMap<NodeId, PrincipalId> = BTreeMap::new();
    loop {
        let ready: Vec<NodeId> = pending
            .keys()
            .filter(|id| parents_of[*id].iter().all(|p| present.contains(p)))
            .copied()
            .collect();
        if ready.is_empty() {
            break;
        }
        for id in ready {
            let mut merged = false;
            for bytes in pending.remove(&id).expect("selected from pending") {
                let verdict = match VerifiedNode::verify(&bytes, verifier) {
                    Err(StoreError::UnverifiedSignature) => Err(HealRejection::Forged),
                    Err(StoreError::Decode(_)) => Err(HealRejection::Tampered),
                    Err(other) => return Err(other),
                    // A second valid encoding of a merged node is a duplicate.
                    Ok(_) if merged => Ok(()),
                    Ok(verified) if verified.wire().envelope.kind == NodeKind::Governance => {
                        Err(HealRejection::GovernanceNode)
                    },
                    Ok(verified) => {
                        let author = verified.wire().envelope.author;
                        let target_author = verified
                            .wire()
                            .envelope
                            .target
                            .and_then(|target| merged_authors.get(&target).copied());
                        let outcome = match admission.admit(space, verified.wire(), target_author) {
                            Err(code) => Err(HealRejection::Refused(code)),
                            Ok(()) => match store.append_node(space, &verified).await {
                                Ok(_) => Ok(()),
                                Err(StoreError::NonceReuse { existing }) => {
                                    Err(HealRejection::NonceReuse { existing })
                                },
                                Err(StoreError::WrongVisibility) => {
                                    Err(HealRejection::WrongVisibility)
                                },
                                Err(StoreError::UnknownNode(node_id)) => {
                                    Err(HealRejection::MissingParent { node_id })
                                },
                                Err(StoreError::TimestampRange) => {
                                    Err(HealRejection::Unrepresentable)
                                },
                                Err(other) => return Err(other),
                            },
                        };
                        if outcome.is_ok() {
                            // The `NodeId` covers the author field, so a node
                            // whose signature verified carries an author nobody
                            // else can claim under that ID.
                            merged_authors.insert(id, author);
                        }
                        outcome
                    },
                };
                match verdict {
                    Ok(()) if merged => {},
                    Ok(()) => {
                        merged = true;
                        present.insert(id);
                        ack.accepted.push(id);
                    },
                    Err(reason) => ack.rejected.push((id, reason)),
                }
            }
        }
    }
    for (id, candidates) in pending {
        let node_id = parents_of[&id]
            .iter()
            .find(|p| !present.contains(p))
            .copied()
            .unwrap_or(id);
        for _ in candidates {
            ack.rejected
                .push((id, HealRejection::MissingParent { node_id }));
        }
    }

    // What a `CreateTopic` is judged against: the graph with this push's nodes in it,
    // and who wrote the roots. The ops themselves are applied later, all together, so
    // `opened` stands in for the ones already accepted here.
    let roots: Vec<NodeId> = push.naming_ops.iter().filter_map(created_root).collect();
    let (state, root_authors) = if roots.is_empty() {
        Default::default()
    } else {
        (
            store.space_state(space).await?,
            store.node_authors(space, &roots).await?,
        )
    };
    let homes = passband_dag::resolve(&state);
    let mut opened: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();

    for op in &push.naming_ops {
        let bytes = canonical_cbor(op);
        let verdict = if op.space_id != space {
            Err(HealRejection::WrongSpace)
        } else {
            match VerifiedNamingOp::verify(&bytes, verifier) {
                Ok(_) => Ok(()),
                Err(StoreError::UnverifiedSignature) => Err(HealRejection::Forged),
                Err(StoreError::Decode(_)) => Err(HealRejection::Tampered),
                Err(other) => return Err(other),
            }
        };
        let root = created_root(op);
        let opens_own_root = root
            .is_some_and(|root| opened.get(&root).is_none_or(|first| *first == *op.op_id))
            && passband_dag::opens_own_root(&state, &homes, op, |root| {
                root_authors.get(root).copied()
            });
        let verdict = verdict.and_then(|()| {
            admission
                .admit_naming(space, op, opens_own_root)
                .map_err(HealRejection::Refused)
        });
        match verdict {
            Ok(()) => {
                if let Some(root) = root {
                    opened.entry(root).or_insert(*op.op_id);
                }
                // Verified afresh so the returned value owns its canonical
                // bytes: the caller persists exactly what the actor signed.
                match VerifiedNamingOp::verify(&bytes, verifier) {
                    Ok(verified) => ack.naming_ops.push(verified),
                    Err(error) => return Err(error),
                }
            },
            Err(reason) => ack.rejected_naming_ops.push((*op.op_id, reason)),
        }
    }
    Ok(ack)
}

/// The root a `CreateTopic` names.
fn created_root(op: &SignedNamingOp) -> Option<NodeId> {
    match &op.op {
        NamingOpKind::CreateTopic { root, .. } => Some(*root),
        _ => None,
    }
}
