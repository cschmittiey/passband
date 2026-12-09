// SPDX-License-Identifier: AGPL-3.0-only

//! Assembling a Space's live authority from what the Hub has committed
//! (RFC 005 §2.1, §4; RFC 002 §2.5.4).
//!
//! [`crate::authority::SpaceAuthority`] is the state; this is how it is built.
//! Everything it needs is already in the store — the authority records in the
//! Space stream, the proposals and ballots as Layer 1 nodes, the decided statuses
//! in the modlog, and the stewards in the governance head — so a restart needs no
//! authority migration and no startup job: the answer is recomputed from bytes the
//! Hub already has.
//!
//! # Ordering and time
//!
//! The rebuild walks the Space's **one** ordered stream — authority records,
//! proposals and ballots together — in `seq` order ([`STREAM_SQL`]). Splitting it
//! into "all records, then all proposals" would put a proposal after a grant that
//! arrived later, which is not the log the Hub committed.
//!
//! Each event is judged at **its own recorded verdict time** — the Hub clock the
//! live verdict ran on (`space_events.admitted_at_ms`) — not at the database's
//! `created_at` and not at the clock of the rebuild. History was admitted against
//! the authority in force *then*: a grant that has since been revoked or has since
//! expired was live when the proposal it authorized arrived, and judging it at now
//! would turn a legal log into `InvalidRow` and poison every later governance write
//! that has to rebuild. That is the difference between replaying a log and
//! re-deciding it.
//!
//! `created_at` alone is not that time. It defaults to PostgreSQL's `now()`, which
//! is the transaction's **start**, taken after the Hub read its clock and possibly
//! on a different clock altogether — so an event admitted one millisecond before a
//! grant expired could be stored with a timestamp past the expiry and fail to
//! re-admit. The governance paths therefore persist the exact `now_ms` they judged
//! with ([`crate::store::LockedSpace::admitted_at_ms`]), and this read prefers it.
//! Rows written by a path that makes no verdict (a seed, a Post, an MLS append)
//! carry no verdict time and fall back to `created_at`, truncated to the
//! millisecond so replay never moves a row *later* than it was stored.
//!
//! The returned [`StreamCursor`] is where the read stopped, so a write that used it
//! commits against the same state ([`crate::store::DecisionCommit::base`]).
//!
//! The one input still read at now is the quorate governance head
//! ([`HubStore::quorum`]): a Space's stewards are whoever its newest head names,
//! not a historical set. That is unchanged by this rebuild and is the same
//! assumption the live path makes.

use passband_crypto::{DeviceResolver, RuleOneOnly};

/// The device table a rebuild resolves signers against.
///
/// `Sync` is part of the bound, not just `DeviceResolver`, because the rebuild is
/// awaited inside a `Send` future (`FrameService::dispatch`): a `&dyn
/// DeviceResolver` with no `Sync` would make every governance write hold a
/// non-`Send` reference across an await, and the listener cannot spawn that.
type Devices<'a> = &'a (dyn DeviceResolver + Sync);
use passband_dag::SpaceState;
use passband_proto::{
    Capability, CapabilityScope, NamingOpKind, NodeId, NodeKind, NodePayload, SignedRecord,
    SpaceId, canonical_decode,
};

use super::{EventKind, HubStore, StoreError, id_from_row, read_seq};
use crate::StreamCursor;
use crate::authority::{Quorum, SpaceAuthority, status_from_modlog};

/// A Space's authority plus the cursor it was built at.
///
/// The cursor is not decoration: a write that used this has to commit against it, or
/// the authority it checked and the state it wrote to were different states.
#[derive(Debug, Clone)]
pub struct LoadedAuthority {
    pub authority: SpaceAuthority,
    pub cursor: StreamCursor,
}

/// A Space's authority plus the Layer 2 snapshot a decision is planned against.
///
/// One struct because the two are read together and must describe the same instant:
/// the engine's staleness re-run and the refs the commit applies have to be derived
/// from one graph, or "the plan the approver saw" and "the plan that was applied"
/// could be different plans.
#[derive(Debug, Clone)]
pub struct LoadedDecision {
    pub authority: LoadedAuthority,
    pub graph: SpaceState,
}

impl HubStore {
    /// The authority a Space has, plus the graph a decision plans against.
    ///
    /// # Errors
    /// As [`Self::load_authority`], or an unrepresentable Layer 2 row.
    pub async fn load_decision(
        &self,
        space: SpaceId,
        devices: Devices<'_>,
    ) -> Result<LoadedDecision, StoreError> {
        // The cursor is read **once, first**, and both halves are then read at it:
        // the graph through a `REPEATABLE READ` snapshot and the authority through
        // the cursor this function returns.
        //
        // The order matters and used to be wrong. Reading the graph first and the
        // cursor second meant a row committed between them left `base` *newer* than
        // the graph, so the commit's `StalePlan` check passed against a prefix the
        // plan was not derived from — and `commit_decision` does not re-run the
        // `GraphStale` dry-run, so a proposal that was stale on the real commit
        // prefix could execute. Reading the cursor first inverts that: any write
        // that slips in afterwards leaves `base` *older* than the state the graph
        // was read at, and `require_cursor` refuses it.
        let base = self.space_cursor(space).await?;
        let authority = self.load_authority_at(space, base, devices).await?;
        let graph = self.space_state(space).await?;
        Ok(LoadedDecision { authority, graph })
    }

    /// The authority a Space has, rebuilt from its committed stream.
    ///
    /// # Errors
    /// [`StoreError::UnknownSpace`], or [`StoreError::InvalidRow`] when a stored
    /// record no longer admits — a defect in the Hub's own log, surfaced rather than
    /// skipped.
    // r[related req-agt-01] This rebuilds the state the single capability check
    // reads; `GrantBook::require` is the check itself.
    pub async fn load_authority(
        &self,
        space: SpaceId,
        devices: Devices<'_>,
    ) -> Result<LoadedAuthority, StoreError> {
        let cursor = self.space_cursor(space).await?;
        self.load_authority_at(space, cursor, devices).await
    }

    /// [`Self::load_authority`] at an explicit cursor.
    ///
    /// The caller that already read the cursor — [`Self::load_decision`] does, so
    /// its graph and its authority describe one prefix — passes it rather than pay
    /// a second read that could return a different one.
    async fn load_authority_at(
        &self,
        space: SpaceId,
        cursor: StreamCursor,
        devices: Devices<'_>,
    ) -> Result<LoadedAuthority, StoreError> {
        let mut conn = self.pool.acquire().await?;
        let authority = self.rebuild_authority(&mut conn, space, devices).await?;
        Ok(LoadedAuthority { authority, cursor })
    }

    /// [`Self::load_authority`]'s rebuild half, reading through the caller's
    /// connection and returning no cursor.
    ///
    /// The write paths that must bind a verdict to the state they commit against
    /// call this **under the Space lock**, on the connection that holds it, and pair
    /// it with the cursor they read in that same transaction
    /// ([`crate::store::LockedSpace::base`]). A rebuild taken outside the lock can
    /// describe a prefix a concurrent writer has already extended, and then the
    /// append it justified lands against different history.
    pub(super) async fn rebuild_authority(
        &self,
        conn: &mut sqlx::PgConnection,
        space: SpaceId,
        devices: Devices<'_>,
    ) -> Result<SpaceAuthority, StoreError> {
        // Every read below goes through `conn`: while a Space lock is held, taking a
        // second pooled connection would put the rebuild on a connection the lock does
        // not protect, and `READ COMMITTED` would then be free to see a different set
        // of rows from the appends that follow.
        let quorum = self.quorum_in(&mut *conn, space).await?;
        let mut authority = SpaceAuthority::new(space, quorum);

        // One ordered read of the Space's own stream: authority records, proposals
        // and ballots interleaved by `seq`, each with the admission time the Hub
        // stamped on it. Two partitions would not be the log.
        let rows: Vec<StreamRow> = sqlx::query_as(STREAM_SQL)
            .bind(space.0.as_slice())
            .bind(EventKind::Record as i16)
            .bind(EventKind::Node as i16)
            .bind(NodeKind::Proposal as i16)
            .bind(NodeKind::Vote as i16)
            .fetch_all(&mut *conn)
            .await?;

        for row in rows {
            let seq = read_seq(row.seq)?;
            // The Hub's own admission time for this row, in ms. Judging every event
            // at one current clock would re-decide history under rules that were not
            // in force when it arrived: a grant revoked or expired *later* is still a
            // grant that authorized the proposal it preceded.
            let admitted_at_ms = row.admitted_at_ms;
            if row.is_record() {
                // `RuleOneOnly` is the honest view: these positions are being
                // re-derived, so treating them as evidence for themselves would be
                // circular (see `crate::authority`'s module docs).
                authority
                    .admit_record(&row.record()?, seq, devices, &RuleOneOnly, admitted_at_ms)
                    .map_err(|error| StoreError::InvalidRow(describe(&error)))?;
            } else {
                let Some(bytes) = row.payload.as_deref() else {
                    // A purged payload leaves only the envelope, which no engine can
                    // re-admit. That is a legal state (RFC 001 §2.2) and not a defect,
                    // so the proposal simply is not in the engine; its status still
                    // is, from the modlog below.
                    continue;
                };
                let admission = authority.evidence().clone();
                match row.kind {
                    Some(kind) if kind == NodeKind::Proposal as i16 => {
                        if let Some(payload) = crate::authority::proposal_payload(bytes) {
                            let node = row.envelope()?;
                            authority
                                .admit_proposal(
                                    &node,
                                    &payload,
                                    devices,
                                    &admission,
                                    admitted_at_ms,
                                )
                                .map_err(|_| {
                                    StoreError::InvalidRow("a stored proposal no longer admits")
                                })?;
                        }
                    },
                    Some(kind) if kind == NodeKind::Vote as i16 => {
                        if let Ok(NodePayload::Vote(vote)) = canonical_decode::<NodePayload>(bytes)
                        {
                            let node = row.envelope()?;
                            // A ballot for a proposal this Hub does not hold (its
                            // payload was purged, or it predates this Hub's history)
                            // is not a defect: the engine reports it as
                            // `UnknownNode` and the tally simply does not include it.
                            let _ = authority.admit_vote(
                                &node,
                                &vote,
                                devices,
                                &admission,
                                admitted_at_ms,
                            );
                        }
                    },
                    _ => {},
                }
            }
        }

        // Statuses from the modlog, written in the same transaction as the decision
        // node. This is what makes `AlreadyApproved` survive a restart.
        for entry in self.modlog_in(&mut *conn, space).await? {
            authority.restore_status(entry.proposal, status_from_modlog(&entry));
        }
        Ok(authority)
    }

    /// The quorum a Space's governance head names.
    ///
    /// A Space with no head has no stewards: an empty, honest authority rather than
    /// an error, because a Space whose genesis the Hub has not verified has no
    /// authority to serve yet.
    ///
    /// A head that names a quorum nobody can reach — a threshold of zero, or more
    /// voters than there are stewards — is reported as that same empty quorum. It is
    /// the fail-closed direction: an unreachable quorum has no governing majority, so
    /// rooting `GrantBook`/`ProposalEngine` in its stewards would let a head that
    /// cannot pass a vote nonetheless issue grants for the Space. `verify_governance`
    /// refuses such a head at the chain (RFC 002 §4), and this is the last check
    /// before the Hub acts on the stored row.
    ///
    /// # Errors
    /// Unknown Space, or a stored head whose payload will not decode.
    ///
    /// The next function is [`Self::proposal_nodes`], a separate read.
    pub async fn quorum(&self, space: SpaceId) -> Result<Quorum, StoreError> {
        let mut conn = self.pool.acquire().await?;
        self.quorum_in(&mut conn, space).await
    }

    /// [`Self::quorum`] through the caller's transaction.
    ///
    /// The in-lock authority rebuild uses this so the head it roots a `GrantBook` in
    /// is read on the connection that holds the Space lock.
    ///
    /// # Errors
    /// As [`Self::quorum`].
    pub(super) async fn quorum_in(
        &self,
        conn: &mut sqlx::PgConnection,
        space: SpaceId,
    ) -> Result<Quorum, StoreError> {
        // Two nested `Option`s on purpose: `fetch_optional` is "no such Space" and the
        // inner one is "a Space with no head yet".
        let head = sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT governance_head FROM spaces WHERE space_id = $1",
        )
        .bind(space.0.as_slice())
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(StoreError::UnknownSpace(space))?;
        let Some(head) = head else {
            return Ok(Quorum::default());
        };
        let head = id_from_row(head)?;
        // The head's payload is the signed `GovernancePayload`; reading it from the
        // row means a purged head yields an empty quorum rather than a decode error,
        // which is the fail-closed direction.
        let payload: Option<Vec<u8>> = sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT payload_cbor FROM dag_nodes WHERE node_id = $1 AND space_id = $2",
        )
        .bind(head.0.as_slice())
        .bind(space.0.as_slice())
        .fetch_optional(&mut *conn)
        .await?
        .flatten();
        let Some(bytes) = payload.as_deref() else {
            return Ok(Quorum::default());
        };
        match canonical_decode::<NodePayload>(bytes) {
            Ok(NodePayload::Governance(payload)) => {
                let quorum = Quorum::of(&payload);
                // r[impl req-agt-01]
                if quorum.is_satisfiable() {
                    Ok(quorum)
                } else {
                    // Fail closed: a head that cannot be met governs nothing, so it
                    // roots nobody. Not an error — the row is stored and readable; it
                    // simply has no authority to hand out.
                    Ok(Quorum::default())
                }
            },
            // A head that is not a governance payload cannot name a quorum. Reported as
            // an empty one rather than an error, for the same reason.
            _ => Ok(Quorum::default()),
        }
    }

    /// Every stored `Proposal`/`Vote` node of a Space, in stream order.
    ///
    /// A test- and tooling-facing view of the same rows [`Self::rebuild_authority`]
    /// walks. It is deliberately **not** what the rebuild uses: the rebuild needs the
    /// interleaved stream, and taking a separate partition of it would put a proposal
    /// after a grant that arrived later.
    ///
    /// # Errors
    /// A database failure, or a row whose envelope will not decode.
    pub async fn proposal_nodes(&self, space: SpaceId) -> Result<Vec<StoredProposal>, StoreError> {
        type ProposalRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, i64);
        let rows: Vec<ProposalRow> = sqlx::query_as(
            "SELECT node_id, envelope_cbor, payload_cbor, seq FROM dag_nodes
             WHERE space_id = $1 AND kind IN ($2, $3) ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .bind(NodeKind::Proposal as i16)
        .bind(NodeKind::Vote as i16)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(node_id, envelope, payload, seq)| -> Result<StoredProposal, StoreError> {
                    let node_id = NodeId(
                        node_id
                            .try_into()
                            .map_err(|_| StoreError::InvalidRow("node ID"))?,
                    );
                    Ok(StoredProposal {
                        node_id,
                        envelope: passband_proto::decode_node(&envelope)?,
                        payload,
                        seq: u64::try_from(seq)
                            .map_err(|_| StoreError::InvalidRow("stream seq"))?,
                    })
                },
            )
            .collect()
    }
}

/// The Space's authority-bearing stream, in one ordered read: `space_events` rows
/// of kind `$2` (a `SignedRecord`) and kind `$3` (a node) whose `dag_nodes.kind`
/// is `$4` (`Proposal`) or `$5` (`Vote`), each joined to the node row that holds
/// its envelope and payload.
///
/// `LEFT JOIN` rather than `JOIN` because a record row has no `dag_nodes` entry:
/// its signed bytes *are* the `space_events` payload. For a node row the payload
/// comes from `dag_nodes`, which is also where a purge clears it — the join
/// preserves the row with `payload_cbor` NULL, which is the legal purged state.
///
/// `created_at` is a fallback for a row written by a path that makes no governance
/// verdict (a seed, a Post, an MLS append); every governance row carries the exact
/// Hub clock its verdict ran on in `admitted_at_ms`, which is what replay judges at.
/// `FLOOR`, not a bare cast: a cast rounds, so a row stored at `E - 0.2 ms` would
/// be judged at `E` and could cross a grant's expiry that the live verdict did not.
/// Every column here is read, so a row either replays as itself or fails loudly.
const STREAM_SQL: &str = "SELECT e.seq,
        -- The exact clock the live verdict ran on. `created_at` is only a
        -- fallback: it is the database's transaction-start time, later than the
        -- Hub's read and on another clock, and it is truncated rather than
        -- rounded so replay never judges a row later than it was stored.
        COALESCE(
            e.admitted_at_ms,
            FLOOR(EXTRACT(EPOCH FROM e.created_at) * 1000)::bigint
        ) AS admitted_at_ms,
        e.payload_cbor AS record_cbor,
        n.kind,
        n.envelope_cbor,
        n.payload_cbor AS payload
   FROM space_events e
   LEFT JOIN dag_nodes n
     ON n.space_id = e.space_id AND n.seq = e.seq
  WHERE e.space_id = $1
    AND (e.event_kind = $2
         OR (e.event_kind = $3 AND n.kind IN ($4, $5)))
  ORDER BY e.seq";

/// One row of [`STREAM_SQL`].
///
/// Two shapes in one tuple: a `SignedRecord` (its own `space_events` payload) and a
/// `Proposal`/`Vote` node (its `dag_nodes` envelope plus payload). Nothing is
/// decoded here, so a malformed row surfaces as the engine's refusal rather than as
/// a second decode path.
#[derive(sqlx::FromRow)]
struct StreamRow {
    /// The stream position the event holds.
    seq: i64,
    /// The Hub-admission time, in ms.
    admitted_at_ms: i64,
    /// The `space_events` payload bytes: a CBOR `SignedRecord` for an authority row.
    record_cbor: Option<Vec<u8>>,
    /// `dag_nodes.kind` for a node row; `NULL` where the space_events row is not a
    /// node (an authority record).
    kind: Option<i16>,
    /// `dag_nodes.envelope_cbor` — forward or verify these bytes, do not re-encode.
    envelope_cbor: Option<Vec<u8>>,
    /// `dag_nodes.payload_cbor`; `NULL` is the legal purged state.
    payload: Option<Vec<u8>>,
}

impl StreamRow {
    /// Whether this row is an authority record rather than a node.
    const fn is_record(&self) -> bool {
        self.envelope_cbor.is_none() && self.record_cbor.is_some()
    }

    /// Decodes the `SignedRecord` an authority row carries.
    ///
    /// A `space_events` row of kind 4 always holds one; decoding here rather than in
    /// SQL keeps a malformed row a typed `StoreError` instead of a driver surprise.
    fn record(&self) -> Result<SignedRecord, StoreError> {
        let bytes = self
            .record_cbor
            .as_deref()
            .ok_or(StoreError::InvalidRow("an authority record with no bytes"))?;
        Ok(canonical_decode::<SignedRecord>(bytes)?)
    }

    /// Decodes the node envelope of a node row.
    fn envelope(&self) -> Result<passband_proto::Node, StoreError> {
        let bytes = self
            .envelope_cbor
            .as_deref()
            .ok_or(StoreError::InvalidRow("a node event with no envelope"))?;
        Ok(passband_proto::decode_node(bytes)?)
    }
}

/// One stored proposal or ballot, with the stream position it holds.
#[derive(Debug, Clone)]
pub struct StoredProposal {
    pub node_id: NodeId,
    pub envelope: passband_proto::Node,
    pub payload: Option<Vec<u8>>,
    pub seq: u64,
}

/// A one-line reason for an admission failure, for a `StoreError` with no variant of
/// its own.
///
/// Lossy in type and precise in text on purpose: this only fires when the Hub's own
/// stored log contradicts itself, and the operator needs the words more than the
/// enum.
fn describe(error: &crate::authority::AdmissionError) -> &'static str {
    match error {
        crate::authority::AdmissionError::Grant(_) => "a stored grant no longer admits",
        crate::authority::AdmissionError::Forged(_) => "a stored record no longer verifies",
        crate::authority::AdmissionError::WrongSpace => "a stored record names another space",
        crate::authority::AdmissionError::NotSpaceAuthority => {
            "a record type that carries no space authority is in the space stream"
        },
        // Replay has no submitter to authenticate against; a stored revocation past the
        // pending bound can only mean the bound was lowered on an existing log.
        crate::authority::AdmissionError::TooManyPendingRevokes => {
            "a stored log exceeds the pending-revocation bound"
        },
    }
}

/// The scope a direct naming op's capability is checked in.
///
/// A `Rename`/`Unname` names one topic, and a topic scope includes space-level grants
/// (RFC 005 §2.1). A `Name` opens a topic that does not exist yet, so there is no
/// topic scope to check it in; a `Move` needs its destination *and* its source, which
/// is why the caller checks both rather than this returning one.
#[must_use]
pub fn naming_scope(space: SpaceId, op: &NamingOpKind) -> CapabilityScope {
    match op {
        NamingOpKind::Rename { topic_id, .. } | NamingOpKind::Unname { topic_id } => {
            CapabilityScope::Topic {
                space_id: space,
                topic_id: *topic_id,
            }
        },
        _ => CapabilityScope::Space { id: space },
    }
}

/// The capability a direct naming op costs (RFC 005 §2.1).
///
/// The same mapping `seed::capability_for_naming` uses, so a healed naming op and a
/// live one cannot need different rights.
#[must_use]
pub const fn naming_capability(op: &NamingOpKind) -> Capability {
    match op {
        NamingOpKind::Move { .. } => Capability::MoveRun,
        NamingOpKind::Rename { .. } => Capability::RenameTopic,
        NamingOpKind::Unname { .. } => Capability::UnnameTopic,
        NamingOpKind::CreateTopic { .. } | NamingOpKind::Name { .. } => Capability::NameTopic,
    }
}
