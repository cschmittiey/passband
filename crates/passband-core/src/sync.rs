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
    /// Whether `frames` is the Space's `seq` order (RFC 001 §3.6).
    ///
    /// A delta batch is (`REQ-SYN-02`: exactly the missed sequence numbers, in
    /// order). A `FrontierReply` is **not**: it hands over nodes and the naming
    /// log as two lists with no interleaving, and `causal_order` re-sorts the
    /// nodes topologically. Nor is an archive whose frame order is whatever the
    /// exporter wrote. So the log says which it is instead of the cache assuming,
    /// and a `false` log replays its ops under the seq-less recovery rule
    /// (RFC 003 §1.4).
    pub stream_ordered: bool,
    /// The Hub `seq` of `frames[0]`, when the log is stream-ordered and the
    /// transport knows where the batch started.
    ///
    /// A delta batch is exactly the missed sequence numbers in order, so frame `i`
    /// sits at `start_seq + i` — one number per frame. A frontier reply is *not* a
    /// contiguous run (it carries only what the client is missing), so it supplies
    /// `frame_seqs` instead. Without either, the cache cannot record positions and
    /// falls back to the op-log rule.
    pub start_seq: Option<u64>,
    /// One Hub `seq` per frame, for a stream-ordered log that is not contiguous.
    ///
    /// Must be the same length as `frames`. Takes precedence over `start_seq`.
    pub frame_seqs: Vec<u64>,
    /// `node -> the parent it continues`, for every merge the log's source had
    /// recorded (RFC 001 §3.4).
    ///
    /// A multi-parent merge's continuing side is a client choice no signature
    /// carries, so no `Frame` holds it (issue #69). Without these rows a merge
    /// whose parents sit in two topics cannot be placed at all: `resolve`
    /// answers `SplitWithoutMergeHome` and the node has no home. A log built
    /// from a Hub therefore has to carry them.
    pub merge_anchors: Vec<(NodeId, NodeId)>,
}

impl FrameLog {
    /// Creates an empty log for one Space, in the sender's stream order.
    ///
    /// That is the shape a delta batch has. A caller assembling frames from
    /// several sources, or re-sorting them itself, must clear
    /// [`Self::stream_ordered`].
    #[must_use]
    pub fn new(space: SpaceId) -> Self {
        Self {
            space: Some(space),
            frames: Vec::new(),
            cursor: None,
            stream_ordered: true,
            start_seq: None,
            frame_seqs: Vec::new(),
            merge_anchors: Vec::new(),
        }
    }

    /// The same log, declared **not** to be in the Hub's `seq` order.
    ///
    /// Use for a `FrontierReply` (two lists, re-sorted by `causal_order`) or an
    /// archive: the ops must take the recovery order, because the position they
    /// happen to sit at is not the Space's total order.
    #[must_use]
    pub fn unordered(self) -> Self {
        Self {
            stream_ordered: false,
            ..self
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
    // A stream-ordered log states each frame's Hub position: `frame_seqs` for a
    // non-contiguous reply, or `start_seq` for a delta batch (one number per
    // frame).
    let order_for = |index: usize| match (log.stream_ordered, log.start_seq) {
        (true, _) if !log.frame_seqs.is_empty() => log.frame_seqs.get(index).copied(),
        (true, Some(start)) => Some(start.saturating_add(index as u64)),
        _ => None,
    };
    let mut outcome = SyncOutcome {
        cursor: log.cursor.clone(),
        ..SyncOutcome::default()
    };
    for (index, frame) in log.frames.iter().enumerate() {
        match frame {
            Frame::Node(wire) => {
                // Same rule as for naming ops below: `ingest_node` writes into
                // whichever Space the envelope names, so a mis-routed node
                // would otherwise land silently in another registered Space.
                if let Some(space) = log.space
                    && wire.envelope.space_id != space
                {
                    return Err(CoreError::Corrupt(
                        "node belongs to another Space".to_owned(),
                    ));
                }
                count(cache.ingest_node_at(wire, order_for(index))?, &mut outcome);
            },
            Frame::NamingOp(op) => {
                if let Some(space) = log.space
                    && op.space_id != space
                {
                    return Err(CoreError::Corrupt(
                        "naming op belongs to another Space".to_owned(),
                    ));
                }
                let order = if log.stream_ordered {
                    crate::NamingOrder::Stream
                } else {
                    crate::NamingOrder::Recovery
                };
                match cache.ingest_naming_op_at(op, order, order_for(index))? {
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
    // An op that arrived ahead of the node it names was stored but not
    // applied. The batch is fully in now, so give those ops their second
    // chance rather than leaving a topic missing until the next op shows up.
    if let Some(space) = log.space
        && cache.unapplied_op_count(space)? > 0
    {
        let applied = usize::try_from(cache.retry_unapplied_ops(space)?).unwrap_or(usize::MAX);
        outcome.naming_ops = outcome.naming_ops.saturating_add(applied);
        outcome.skipped_ops = outcome.skipped_ops.saturating_sub(applied);
    }
    // The log's merge anchors, written **after** the frames: an anchor names a
    // node, so it can only be recorded once that node is in the cache. A merge's
    // home is not a function of the op order — no signature carries its
    // continuing side (#69) — so this is the only way to restore it, and because
    // the row changes the partition the naming log is replayed once more so the
    // Layer 2 rows agree with the anchors that now exist.
    if !log.merge_anchors.is_empty() {
        let space = log
            .space
            .or_else(|| log.frames.iter().find_map(frame_space))
            .ok_or(CoreError::Corrupt(
                "a log with merge anchors must name its Space".to_owned(),
            ))?;
        if cache.record_merge_anchors(space, &log.merge_anchors)? > 0 {
            cache.replay_naming_log(space)?;
        }
    }
    Ok(outcome)
}

/// The Space a frame belongs to, when it names one.
fn frame_space(frame: &Frame) -> Option<SpaceId> {
    match frame {
        Frame::Node(wire) => Some(wire.envelope.space_id),
        Frame::NamingOp(op) => Some(op.space_id),
        _ => None,
    }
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
                Some(Frame::Node(held)) => wire.payload.is_some() && held.payload.is_none(),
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
