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

use passband_proto::{Frame, NodeId, SpaceId, StreamCursor, WireNode};

use crate::error::CoreError;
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
    /// Naming ops that verified but no longer applied (RFC 001 §3.6).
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
}

impl FrameLog {
    /// Creates an empty log for one Space.
    #[must_use]
    pub fn new(space: SpaceId) -> Self {
        Self {
            space: Some(space),
            frames: Vec::new(),
            cursor: None,
        }
    }

    /// Appends a frame.
    pub fn push(&mut self, frame: Frame) {
        self.frames.push(frame);
    }
}

/// Applies a whole log in order.
///
/// Frames for another Space are an error, not a skippable surprise: a
/// cross-space frame means the transport mis-routed, and silently dropping it
/// would hide a real bug behind a green test.
///
/// # Errors
/// Returns [`CoreError::UnknownSpace`], [`CoreError::ParentMissing`], or
/// [`CoreError::Corrupt`] when the log cannot be applied as given.
pub fn apply_log(cache: &mut SpaceCache, log: &FrameLog) -> Result<SyncOutcome, CoreError> {
    let mut outcome = SyncOutcome {
        cursor: log.cursor.clone(),
        ..SyncOutcome::default()
    };
    for frame in &log.frames {
        match frame {
            Frame::Node(wire) => count(cache.ingest_node(wire)?, &mut outcome),
            Frame::NamingOp(op) => {
                if let Some(space) = log.space
                    && op.space_id != space
                {
                    return Err(CoreError::Corrupt(
                        "naming op belongs to another Space".to_owned(),
                    ));
                }
                match cache.ingest_naming_op(op)? {
                    Ingest::Inserted => outcome.naming_ops += 1,
                    Ingest::AlreadyPresent => outcome.duplicates += 1,
                    Ingest::Skipped => outcome.skipped_ops += 1,
                }
            },
            // Stream-control frames carry no state the cache stores. They are
            // valid input; they just do not change a mirror.
            Frame::Hello(_)
            | Frame::HelloAck(_)
            | Frame::ResyncRequired(_)
            | Frame::SyncStatus(_)
            | Frame::GuestStreamShed(_)
            | Frame::Refusal(_) => {},
            // HealPush/ImportSeed/Record are transport-level or verified
            // elsewhere in M1; ingesting them from a *server* stream would be a
            // second, unaudited write path.
            Frame::HealPush(_) | Frame::ImportSeed(_) | Frame::Record(_) => {
                return Err(CoreError::Corrupt(format!(
                    "frame {frame:?} is not part of a client download stream"
                )));
            },
        }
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
                headers.push((passband_proto::node_id(envelope), envelope.parents.clone()))
            },
            Frame::NamingOp(_) => ops.push(index),
            _ => rest.push(frame.clone()),
        }
    }
    // Causal order inside the batch is the whole job here, so a parent that is
    // also in the batch must be emitted first. Parents already in the cache are
    // satisfied already, but they must NOT put a child ahead of a sibling parent
    // that is only in this batch — so the ready set starts from nodes whose
    // in-batch parents are all emitted, and the cache is consulted only to tell
    // "missing" apart from "already satisfied".
    let in_batch: std::collections::BTreeSet<NodeId> = headers.iter().map(|(id, _)| *id).collect();
    let mut ordered: Vec<NodeId> = Vec::with_capacity(headers.len());
    let mut remaining = headers;
    let space = frames.iter().find_map(|f| match f {
        Frame::Node(w) => Some(w.envelope.space_id),
        Frame::NamingOp(op) => Some(op.space_id),
        _ => None,
    });
    let cached = match space {
        Some(space) => cache
            .cached_node_ids(space)?
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        None => std::collections::BTreeSet::new(),
    };
    let mut emitted: std::collections::BTreeSet<NodeId> = std::collections::BTreeSet::new();
    while !remaining.is_empty() {
        let before = remaining.len();
        let mut ready: Vec<NodeId> = Vec::new();
        remaining.retain(|(id, parents)| {
            let satisfied = parents.iter().all(|p| {
                // An in-batch parent must be emitted first; anything else is
                // either already cached or genuinely missing.
                if in_batch.contains(p) {
                    emitted.contains(p)
                } else {
                    cached.contains(p)
                }
            });
            if satisfied {
                ready.push(*id);
                false
            } else {
                true
            }
        });
        ready.sort();
        for id in ready {
            emitted.insert(id);
            ordered.push(id);
        }
        if remaining.len() == before {
            let missing = remaining
                .iter()
                .flat_map(|(_, parents)| parents.iter().copied())
                .find(|p| !cached.contains(p));
            return Err(match missing {
                Some(parent) => CoreError::ParentMissing(parent),
                None => CoreError::Corrupt("frame batch contains a parent cycle".to_owned()),
            });
        }
    }
    let mut by_id: std::collections::BTreeMap<NodeId, Frame> = std::collections::BTreeMap::new();
    for frame in frames {
        if let Frame::Node(wire) = frame {
            by_id.insert(passband_proto::node_id(&wire.envelope), frame.clone());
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
