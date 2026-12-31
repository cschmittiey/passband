//! Applying a recorded stream of frames to the cache (RFC 003 §2.3, `REQ-SYN-02`).
//!
//! The whole requirement is exactness: a client that missed frames and then
//! replays them must end up in the *same* state as a client that never
//! disconnected. That is only true if applying a frame is a deterministic
//! function of the frame and the prior state, with no dependence on arrival
//! order beyond causality — so this module applies frames one at a time, in
//! causal order, and refuses rather than guesses when an order is violated.
//!
//! Nothing here talks to a network. A transport decodes frames, and hands the
//! ordered result in; the sync loop and the tests share this exact code path.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{Frame, NodeId, SpaceId, StreamCursor, WireNode};

use crate::error::CoreError;
use crate::intake::IntakeVerifier;
use crate::{Ingest, SpaceCache};

/// What one apply pass did, so a caller can report sync progress instead of
/// assuming success.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Nodes newly written.
    pub nodes: usize,
    /// Naming ops newly applied.
    pub naming_ops: usize,
    /// Objects that were already present (replayed or duplicated).
    pub duplicates: usize,
    /// Naming ops newly stored that did not change Layer 2 (waiting on a
    /// prerequisite, or effect-free / permanently refused) — see
    /// [`crate::Ingest::Skipped`]. A re-delivered row counts as a duplicate,
    /// not a skip.
    pub skipped_ops: usize,
    /// Cursor after the last applied frame, when the log carried one.
    pub cursor: Option<StreamCursor>,
}

/// An ordered log of frames as a transport received them.
///
/// `cursor` is the cursor the *sender* claimed the log ends at. Keeping it
/// alongside the frames is what lets a caller record "I am caught up to here"
/// without recomputing it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameLog {
    /// Space every frame in this log must belong to.
    pub space: Option<SpaceId>,
    /// Frames in causal order.
    pub frames: Vec<Frame>,
    /// Sender's cursor for the end of the log.
    pub cursor: Option<StreamCursor>,
    /// `node -> the parent it continues`, for every multi-parent merge the
    /// source admitted (RFC 001 §3.4).
    ///
    /// A merge's continuing side is a client choice no signature carries
    /// (`Frame` has no field for it, issue #69), so a catch-up from a Hub that
    /// knows the split must deliver the admission anchors alongside the frames.
    /// They are replay history: staged onto `nodes.merge_anchor` the moment
    /// their node is stored, never read back as the live projection (#227).
    pub merge_anchors: Vec<(NodeId, NodeId)>,
    /// Hub stream position of each frame, aligned with `frames`, when the
    /// transport knows them (a delta batch and a stream-ordered frontier reply
    /// both do). Those positions become RFC 002 §2.5.4 admission evidence, so
    /// a record that predates a revocation can still be admitted when it sits
    /// before it. `None` means the log carries no positions (a legacy frontier
    /// reply, or an archive that was re-ordered), so no evidence is recorded.
    pub seqs: Option<Vec<u64>>,
    /// The Space's verified governance chain (genesis anchor first, head last),
    /// when the transport delivered it alongside the frames (a frontier reply
    /// carries it so a truly empty cache can certify the stewards who root the
    /// grant book, RFC 002 §4). A delta batch leaves this empty because the
    /// client already has the chain from its earlier sync.
    pub governance: Vec<crate::authority::GovernanceChainEntry>,
}

impl FrameLog {
    /// Creates an empty log for one Space.
    #[must_use]
    pub fn new(space: SpaceId) -> Self {
        Self {
            space: Some(space),
            frames: Vec::new(),
            cursor: None,
            seqs: None,
            governance: Vec::new(),
            merge_anchors: Vec::new(),
        }
    }

    /// Appends a frame.
    pub fn push(&mut self, frame: Frame) {
        self.frames.push(frame);
    }

    /// The Hub stream position of the frame at `index`, if this log carries
    /// positions that line up with its frames.
    #[must_use]
    pub fn seq_of(&self, index: usize) -> Option<u64> {
        self.seqs
            .as_ref()
            .filter(|seqs| seqs.len() == self.frames.len())
            .and_then(|seqs| seqs.get(index).copied())
    }
}

/// Applies a whole log in order.
///
/// Every frame passes [`crate::IntakeVerifier`] before the cache stores it or
/// the cursor moves (#191): a node's payload commitment, device authorization
/// and author signature; a naming op's `op_id`, device and signature; an
/// authority record's own signature, with a `KeyLogEntry` applied to its
/// principal's chain in order. The verifier is loaded from the cache's stored
/// key logs and stream evidence, which is what makes a client that synced a
/// principal once able to verify that principal's later frames.
///
/// Frames for another Space are an error, not a skippable surprise: a
/// cross-space frame means the transport mis-routed, and silently dropping it
/// would hide a real bug behind a green test.
///
/// # Errors
/// Returns [`CoreError::UnknownSpace`], [`CoreError::ParentMissing`],
/// [`CoreError::Unverified`] when a frame fails a check, or
/// [`CoreError::Corrupt`] when the log cannot be applied as given.
pub fn apply_log(cache: &mut SpaceCache, log: &FrameLog) -> Result<SyncOutcome, CoreError> {
    cache.atomically(|cache| apply_prefetched(cache, log, None, &[]))
}

/// Called inside the same savepoint as cursor installation.
pub(crate) fn apply_prefetched(
    cache: &mut SpaceCache,
    log: &FrameLog,
    frontier: Option<&StreamCursor>,
    logs: &[passband_crypto::PrincipalKeyLog],
) -> Result<SyncOutcome, CoreError> {
    let stream = frontier.or(log.cursor.as_ref());
    if let Some(seqs) = &log.seqs
        && (seqs.len() != log.frames.len()
            || seqs.first() == Some(&0)
            || seqs.windows(2).any(|w| w[0] >= w[1])
            || seqs
                .last()
                .is_some_and(|n| stream.is_some_and(|c| *n > c.seq)))
    {
        return Err(CoreError::Unverified("invalid stream positions".into()));
    }
    let mut outcome = SyncOutcome {
        cursor: log.cursor.clone(),
        ..SyncOutcome::default()
    };
    if let Some(space) = log.space
        && cache.visibility(space)?.is_none()
    {
        return Err(CoreError::UnknownSpace(space));
    }
    let mut verifier = match log.space {
        Some(space) => {
            let mut verifier = IntakeVerifier::load(cache, space)?;
            for key_log in logs {
                verifier.install_key_log(key_log)?;
            }
            if !log.governance.is_empty() {
                verifier.install_governance_chain(&log.governance)?;
            }
            if log.seqs.is_some() {
                verifier.set_epoch(
                    stream.map_or_else(|| verifier.epoch().unwrap_or_default(), |c| c.epoch),
                );
            }
            verifier.set_stream_evidence(log.seqs.is_some());
            if let Some(seqs) = &log.seqs {
                verifier.index_revocations(&log.frames, seqs);
            }
            verifier
        },
        None => IntakeVerifier::empty(SpaceId([0; 32])),
    };
    // A merge's continuing side rides beside the frames (issue #69). It is
    // replay history: stage it onto the node the moment that node is stored,
    // so a naming op later in the same log is judged against the partition the
    // Hub admitted it at, and never read back as the live projection (#227).
    let anchors: BTreeMap<NodeId, NodeId> = log.merge_anchors.iter().copied().collect();
    let mut staged_anchors = false;
    for (index, frame) in log.frames.iter().enumerate() {
        let seq = log.seq_of(index);
        verifier.set_candidate(seq);
        match frame {
            Frame::Node(wire) => {
                verifier.refresh_homes_for(cache, wire)?;
                let verified = verifier.verify_node(wire, seq)?;
                if wire.envelope.kind == passband_proto::NodeKind::Governance {
                    continue;
                }
                count(cache.ingest_node(&verified)?, &mut outcome);
                let node_id = passband_proto::node_id(&wire.envelope);
                if let (Some(space), Some(anchor)) = (log.space, anchors.get(&node_id)) {
                    staged_anchors |= cache.stage_merge_anchors(space, &[(node_id, *anchor)])? > 0;
                }
                if wire.envelope.target.is_none() {
                    verifier.remember_author(node_id, wire.envelope.author);
                }
            },
            Frame::NamingOp(op) => {
                if let Some(space) = log.space
                    && op.space_id != space
                {
                    return Err(CoreError::Corrupt(
                        "naming op belongs to another Space".to_owned(),
                    ));
                }
                let verified = verifier.verify_naming_op(cache, op, seq)?;
                match cache.ingest_naming_op(&verified)? {
                    Ingest::Inserted => outcome.naming_ops += 1,
                    Ingest::AlreadyPresent => outcome.duplicates += 1,
                    Ingest::Skipped => outcome.skipped_ops += 1,
                }
            },
            // An ordered authority record (RFC 002 §2.5.4, §2.5.8). Verified
            // before anything else happens; a `KeyLogEntry` extends the
            // principal's log, a `CapabilityGrant` enters the Space's grant
            // book (which the next naming op is checked against), a
            // `DelegationCert`/`DelegationRevoke` is retained and applied, and a
            // `GovernanceApproval` is retained so a split chain can complete.
            Frame::Record(record) => {
                verifier.verify_record(record, seq)?;
            },
            // Stream-control frames carry no state the cache stores. They are
            // valid input; they just do not change a mirror.
            Frame::Hello(_)
            | Frame::HelloAck(_)
            | Frame::ResyncRequired(_)
            | Frame::SyncStatus(_)
            | Frame::GuestStreamShed(_)
            | Frame::Refusal(_) => {},
            // HealPush/ImportSeed are client-to-Hub uploads; ingesting them from
            // a *server* stream would be a second, unaudited write path.
            // The session requests and replies are read by the transport and carry
            // positions this loop would lose.
            Frame::HealPush(_)
            | Frame::ImportSeed(_)
            | Frame::SyncRequest(_)
            | Frame::SyncReply(_)
            | Frame::FrontierRequest(_)
            | Frame::FrontierReply(_)
            | Frame::KeyLogRequest(_)
            | Frame::KeyLogReply(_)
            | Frame::WriteVerdict(_) => {
                return Err(CoreError::Corrupt(format!(
                    "frame {frame:?} is not part of a client download stream"
                )));
            },
        }
    }
    if let Some(space) = log.space {
        // Anchors for nodes that were already held (a re-sent frontier reply)
        // still have to reach the row, or a later rebuild cannot place them.
        if !anchors.is_empty() && !staged_anchors {
            staged_anchors = cache.stage_merge_anchors(space, &log.merge_anchors)? > 0;
        }
        if staged_anchors {
            // The live projection is derived from the partition: persist the
            // new merge's split record so a read that runs before any further
            // naming op sees the same rows the Hub admitted.
            cache.reproject_merge_homes(space)?;
        }
        // A governance successor whose approvals were split from its node
        // across batches can only be verified once both halves are retained.
        // `advance_governance_chain` re-walks the retained chain plus any
        // pending link whose approvals now reach the prior keyset's threshold.
        verifier.advance_governance_chain(space)?;
        verifier.commit(cache)?;
    }
    // An op that arrived ahead of the node it names was stored but not
    // applied. The batch is fully in now, so give those ops their second
    // chance rather than leaving a topic missing until the next op shows up.
    //
    // A log that carries the sender's cursor is a complete Hub-sequenced
    // stream: the client holds every node the Hub had up to it, so an op that
    // still cannot see its node is one the Hub skipped in recovery replay
    // (round 10). Settle it and keep walking so later ops converge on the
    // Hub's state; a cursorless archive log keeps the strict barrier because
    // a later log can still supply the node.
    if let Some(space) = log.space
        && cache.unapplied_op_count(space)? > 0
    {
        let applied = usize::try_from(if log.cursor.is_some() {
            cache.settle_terminal_waiting_ops(space)?
        } else {
            cache.retry_unapplied_ops(space)?
        })
        .unwrap_or(usize::MAX);
        outcome.naming_ops = outcome.naming_ops.saturating_add(applied);
        outcome.skipped_ops = outcome.skipped_ops.saturating_sub(applied);
    }
    Ok(outcome)
}

fn count(ingest: Ingest, outcome: &mut SyncOutcome) {
    match ingest {
        Ingest::Inserted => outcome.nodes += 1,
        Ingest::AlreadyPresent => outcome.duplicates += 1,
        // Nodes are never skipped: an op that no longer applies is the only
        // "skipped" outcome, and it is counted at the op site.
        Ingest::Skipped => outcome.skipped_ops += 1,
    }
}

/// Node ids in `frames` in causal order, parents first.
///
/// A transport can deliver delta frames `seq`-ordered and still see a child
/// before its parent when two authors' frames interleave; sorting here by the
/// graph, not by `seq`, is what makes `apply_log` safe on real streams.
///
/// Naming ops are emitted last, because they may name nodes in the same batch;
/// stream-control frames keep their relative order and are emitted after the
/// nodes, which is safe because none of them mutate the cache.
///
/// # Errors
/// Returns [`CoreError::Corrupt`] when the frames contain a parent cycle, or a
/// parent absent from the log and the cache.
pub fn causal_order(cache: &SpaceCache, frames: &[Frame]) -> Result<Vec<Frame>, CoreError> {
    let mut headers: Vec<(NodeId, Vec<NodeId>)> = Vec::new();
    let mut ops: Vec<usize> = Vec::new();
    let mut rest: Vec<Frame> = Vec::new();
    for (index, frame) in frames.iter().enumerate() {
        match frame {
            Frame::Node(WireNode { envelope, .. }) => {
                let mut dependencies = envelope.parents.clone();
                dependencies.extend(envelope.target);
                headers.push((passband_proto::node_id(envelope), dependencies))
            },
            Frame::NamingOp(_) => ops.push(index),
            _ => rest.push(frame.clone()),
        }
    }
    // Kahn's algorithm over the in-batch edges. Parents already in the cache
    // are satisfied up front; a parent in neither place is missing. The ready
    // set is ordered by id so the output is deterministic.
    //
    // (A round-based "emit whatever is ready, repeat" loop is quadratic on a
    // reply chain, the most common shape there is: 1,000 messages cost a
    // million parent checks.)
    let space = frames.iter().find_map(|f| match f {
        Frame::Node(w) => Some(w.envelope.space_id),
        Frame::NamingOp(op) => Some(op.space_id),
        _ => None,
    });
    let cached: BTreeSet<NodeId> = match space {
        Some(space) => cache.cached_node_ids(space)?.into_iter().collect(),
        None => BTreeSet::new(),
    };
    let in_batch: BTreeSet<NodeId> = headers.iter().map(|(id, _)| *id).collect();
    let mut waiting: BTreeMap<NodeId, usize> = BTreeMap::new();
    let mut children: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    let mut ready: BTreeSet<NodeId> = BTreeSet::new();
    let mut seen: BTreeSet<NodeId> = BTreeSet::new();
    for (id, parents) in &headers {
        // A node repeated in one batch is one node; counting its edges twice
        // would leave its children waiting forever.
        if !seen.insert(*id) {
            continue;
        }
        let mut pending = 0;
        for parent in parents {
            if in_batch.contains(parent) {
                pending += 1;
                children.entry(*parent).or_default().push(*id);
            } else if !cached.contains(parent) {
                return Err(CoreError::ParentMissing(*parent));
            }
        }
        if pending == 0 {
            ready.insert(*id);
        } else {
            waiting.insert(*id, pending);
        }
    }
    let mut ordered: Vec<NodeId> = Vec::with_capacity(headers.len());
    while let Some(id) = ready.pop_first() {
        ordered.push(id);
        for child in children.remove(&id).unwrap_or_default() {
            if let Some(count) = waiting.get_mut(&child) {
                *count -= 1;
                if *count == 0 {
                    waiting.remove(&child);
                    ready.insert(child);
                }
            }
        }
    }
    if !waiting.is_empty() {
        return Err(CoreError::Corrupt(
            "frame batch contains a parent cycle".to_owned(),
        ));
    }
    let mut by_id: BTreeMap<NodeId, Frame> = BTreeMap::new();
    for frame in frames {
        if let Frame::Node(wire) = frame {
            let id = passband_proto::node_id(&wire.envelope);
            // One id can appear twice in a batch: a purged header and a copy
            // that still carries its body. The body must win, or the batch's
            // stored bytes would depend on frame order (REQ-SYN-02).
            let keep_new = match by_id.get(&id) {
                Some(Frame::Node(held)) => {
                    if held.envelope != wire.envelope
                        || (held.payload.is_some()
                            && wire.payload.is_some()
                            && held.payload != wire.payload)
                    {
                        return Err(CoreError::Unverified("conflicting duplicate node".into()));
                    }
                    wire.payload.is_some() && held.payload.is_none()
                },
                _ => true,
            };
            if keep_new {
                by_id.insert(id, frame.clone());
            }
        }
    }
    let mut out: Vec<Frame> = ordered
        .into_iter()
        .filter_map(|id| by_id.remove(&id))
        .collect();
    for index in ops {
        out.push(frames[index].clone());
    }
    out.extend(rest);
    Ok(out)
}
