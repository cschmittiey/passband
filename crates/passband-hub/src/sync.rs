// SPDX-License-Identifier: AGPL-3.0-only

//! Delta sync, frontier diff and `HealPush` (RFC 003 §1.4, §2.3).
//!
//! These are transport-independent: the WS session (and the QUIC/WebTransport
//! session once it lands) calls them with decoded frames.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{
    Frame, HealPush, NodeId, RefusalCode, SignedNamingOp, SpaceId, TopicId, WireNode,
    canonical_cbor,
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
            let expected = to_inclusive - from_exclusive;
            if u64::try_from(frames.len()).ok() != Some(expected)
                || frames
                    .iter()
                    .zip(from_exclusive + 1..)
                    .any(|((seq, _), want)| *seq != want)
            {
                return Err(StoreError::InvalidRow("gap in the Space event stream"));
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
    /// Hub nodes outside the ancestor closure of the client's leaves, in
    /// stream order (parents before children).
    pub missing_from_client: Vec<NodeId>,
    /// Client leaves this Hub has never stored. On an epoch change the client
    /// may `HealPush` them (RFC 003 §1.4).
    pub missing_from_hub: Vec<NodeId>,
    /// Layer 2 as the verified `SignedNamingOp` log (RFC 003 §2.3: the
    /// frontier diff MUST deliver it). Replay is idempotent by `op_id`.
    pub naming_ops: Vec<SignedNamingOp>,
    /// Cursor the diff was taken at; the client resumes deltas from here.
    pub current: StreamCursor,
}

/// Bidirectional frontier diff (RFC 003 §1.4, §2.3).
// r[related req-syn-10] Detects tail loss in both directions; Layer 2 seeding
// of a wiped Hub is not implemented yet (see HealAck::deferred_naming_ops).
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
    Ok(FrontierReply {
        missing_from_client: snap.outside_closure,
        missing_from_hub: leaves
            .into_iter()
            .filter(|id| !snap.known.contains(id))
            .collect(),
        naming_ops: snap.naming_log,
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
}

/// Live-write admission applied to every pushed node before it is stored:
/// capability grants, kind-specific rules such as "only the target's author
/// may Edit it", and any other check a live `Post` gets. Signature and
/// payload checks are done by the store and are not repeated here.
pub trait NodeAdmission {
    fn admit(&self, space: SpaceId, node: &WireNode) -> Result<(), RefusalCode>;
}

/// Per-object result of a `HealPush`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HealAck {
    /// Newly merged or already-present (idempotent) nodes.
    pub accepted: Vec<NodeId>,
    pub rejected: Vec<(NodeId, HealRejection)>,
    /// Naming ops whose signature verified but which were not applied:
    /// merging Layer 2 into a live or seeded Hub needs the pure `passband-dag`
    /// replay wired to the store (tracked as a follow-up). Forged ones are in
    /// `rejected_naming_ops`, never here.
    pub deferred_naming_ops: Vec<[u8; 32]>,
    pub rejected_naming_ops: Vec<([u8; 32], HealRejection)>,
}

/// Validates and merges pushed Layer 1 nodes like a live write: canonical
/// decode, payload commitment, author signature through the caller's
/// certified-device verifier, the caller's live-write admission policy, and
/// parent existence. Merge is idempotent
/// by content hash, and input order does not matter: nodes are admitted once
/// every parent is present.
// r[related req-syn-10] Layer 1 merge with per-object verdicts; naming ops are
// verified but deferred, so the Layer 2 half of the requirement is not met.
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
                    Ok(verified) => match admission.admit(space, verified.wire()) {
                        Err(code) => Err(HealRejection::Refused(code)),
                        Ok(()) => match store.append_node(space, &verified).await {
                            Ok(_) => Ok(()),
                            Err(StoreError::NonceReuse { existing }) => {
                                Err(HealRejection::NonceReuse { existing })
                            },
                            Err(StoreError::WrongVisibility) => Err(HealRejection::WrongVisibility),
                            Err(StoreError::UnknownNode(node_id)) => {
                                Err(HealRejection::MissingParent { node_id })
                            },
                            Err(StoreError::TimestampRange) => Err(HealRejection::Unrepresentable),
                            Err(other) => return Err(other),
                        },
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
        match verdict {
            Ok(()) => ack.deferred_naming_ops.push(*op.op_id),
            Err(reason) => ack.rejected_naming_ops.push((*op.op_id, reason)),
        }
    }
    Ok(ack)
}
