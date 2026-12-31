// SPDX-License-Identifier: AGPL-3.0-only

//! Catching a member up on the session it already has (RFC 003 §2.3.1).
//!
//! `Hello` can only offer a cursor, and only once. These answers let a client ask
//! again at any time, finish a frontier diff, and fetch the key logs it needs to
//! verify what it was sent. Each answer is written before the session reads its next
//! message, so a client can match answers to requests by order alone.

use passband_proto::{
    Capability, Frame, FrontierReply, FrontierRequest, GovernanceLink, KeyLogReply, KeyLogRequest,
    PrincipalKeyLog, RefusalCode, SpaceId, SyncPlan, SyncReply, SyncRequest,
};

use crate::StreamCursor;
use crate::hub::LiveHub;
use crate::live_governance::refusal;
use crate::session::{Outgoing, Reaction, Session, SessionHost};
use crate::store::StoreError;
use crate::sync::{FrontierExchange, FrontierFrame, SyncDirective, frontier_diff};

impl LiveHub {
    /// Answers a [`SyncRequest`]: the plan, then the missed frames if there are any.
    // r[impl req-syn-11]
    pub(crate) async fn dispatch_sync(
        &self,
        session: &mut Session,
        request: SyncRequest,
    ) -> Reaction {
        let space = request.space_id;
        if !session.reads(space) {
            return not_readable();
        }
        let Some(cursor) = request.cursor.map(StreamCursor::from) else {
            // A client with no cursor also has no governance chain, and only a
            // frontier reply carries that.
            return match self.store.space_cursor(space).await {
                Ok(current) => frontier_owed(session, space, current),
                Err(error) => refusal(error),
            };
        };
        match self.plan(space, cursor).await {
            Ok(SyncDirective::UpToDate) => {
                session.caught_up(space, cursor);
                answer(sync_reply(space, SyncPlan::UpToDate, cursor), Vec::new())
            },
            Ok(SyncDirective::Deltas { frames, current }) => {
                session.caught_up(space, current);
                let frames = frames
                    .into_iter()
                    .map(|frame| streamed(space, current, frame))
                    .collect();
                answer(sync_reply(space, SyncPlan::Deltas, current), frames)
            },
            Ok(SyncDirective::FrontierDiff { current }) => frontier_owed(session, space, current),
            Err(code) => Reaction::refuse(code),
        }
    }

    /// Answers a [`FrontierRequest`]: one header, then every frame the client is
    /// missing, in stream order.
    // r[impl req-syn-11]
    pub(crate) async fn dispatch_frontier(
        &self,
        session: &mut Session,
        request: FrontierRequest,
    ) -> Reaction {
        let space = request.space_id;
        if !session.reads(space) {
            return not_readable();
        }
        match self.frontier(space, request).await {
            Ok((header, frames)) => {
                session.caught_up(space, StreamCursor::from(header.current.clone()));
                answer(Frame::FrontierReply(header), frames)
            },
            Err(error) => refusal(error),
        }
    }

    async fn frontier(
        &self,
        space: SpaceId,
        request: FrontierRequest,
    ) -> Result<(FrontierReply, Vec<Outgoing>), StoreError> {
        let exchange = FrontierExchange {
            client_leaves: request.leaves,
        };
        let diff = frontier_diff(&self.store, space, &exchange).await?;
        // Read after the snapshot. A node cannot disappear, and a payload purged in
        // between is served purged.
        let mut nodes = self
            .store
            .wire_nodes(space, &diff.missing_from_client)
            .await?;
        let mut seqs = Vec::with_capacity(diff.stream.len());
        let mut frames = Vec::with_capacity(diff.stream.len());
        for entry in diff.stream {
            let seq = u64::try_from(entry.seq())
                .map_err(|_| StoreError::InvalidRow("negative stream position"))?;
            let frame = match entry {
                FrontierFrame::Node { node_id, .. } => Frame::Node(
                    nodes
                        .remove(&node_id)
                        .ok_or(StoreError::UnknownNode(node_id))?,
                ),
                FrontierFrame::Naming { op, .. } => Frame::NamingOp(*op),
                FrontierFrame::Record { record, .. } => Frame::Record(*record),
            };
            seqs.push(seq);
            let cursor = StreamCursor::new(diff.current.epoch, seq);
            frames.push(streamed(space, cursor, frame));
        }
        let header = FrontierReply {
            space_id: space,
            current: diff.current.into(),
            seqs,
            missing_from_hub: diff.missing_from_hub,
            governance: diff
                .governance
                .into_iter()
                .map(|link| GovernanceLink {
                    node: link.wire,
                    approvals: link.approvals,
                })
                .collect(),
            merge_anchors: diff.merge_anchors,
        };
        Ok((header, frames))
    }

    /// Answers a [`KeyLogRequest`]. Key logs are public: `/v1/keylogs` serves the same
    /// bytes to anyone who knows the head.
    // r[impl req-syn-11]
    pub(crate) async fn dispatch_key_log(&self, request: KeyLogRequest) -> Reaction {
        let principal = request.principal;
        let log = async {
            let Some(head) = self.store.key_log_head(principal).await? else {
                return Ok(None);
            };
            self.store
                .key_log_at(principal, head)
                .await?
                .map(PrincipalKeyLog::new)
                .transpose()
                .map_err(StoreError::from)
        };
        match log.await {
            Ok(log) => answer(
                Frame::KeyLogReply(KeyLogReply { principal, log }),
                Vec::new(),
            ),
            Err(error) => refusal(error),
        }
    }
}

/// Withholds live frames until the client has run the exchange, as `Hello` does.
fn frontier_owed(session: &mut Session, space: SpaceId, current: StreamCursor) -> Reaction {
    session.owes_frontier(space);
    answer(
        sync_reply(space, SyncPlan::FrontierDiff, current),
        Vec::new(),
    )
}

/// The refusal a guest gets for a Space it may not read, so neither learns whether
/// the Space exists.
fn not_readable() -> Reaction {
    Reaction::refuse(RefusalCode::PermissionDenied {
        capability: Capability::Invite,
    })
}

fn sync_reply(space_id: SpaceId, plan: SyncPlan, current: StreamCursor) -> Frame {
    Frame::SyncReply(SyncReply {
        space_id,
        plan,
        current: current.into(),
    })
}

fn streamed(space: SpaceId, cursor: StreamCursor, frame: Frame) -> Outgoing {
    Outgoing {
        space: Some(space),
        cursor: Some(cursor),
        frame: Box::new(frame),
    }
}

fn answer(header: Frame, frames: Vec<Outgoing>) -> Reaction {
    let header = Outgoing {
        space: None,
        cursor: None,
        frame: Box::new(header),
    };
    Reaction {
        frames: std::iter::once(header).chain(frames).collect(),
        close: None,
    }
}
