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
//! Records are applied in `seq` order, and each one is judged at the Hub's clock as
//! read once for the whole rebuild. Reading the clock per record would let two rows
//! of one log be judged against different "now"s, and grant expiry *is* judged at
//! now. The returned [`StreamCursor`] is where the read stopped, so a write that
//! used it commits against the same state ([`crate::store::DecisionCommit::base`]).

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
    Capability, CapabilityScope, NamingOpKind, NodeId, NodeKind, NodePayload, SpaceId,
    canonical_decode,
};

use super::{HubStore, StoreError};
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
        // Graph first: `space_state` is a `REPEATABLE READ` read, and the authority
        // load below reads the stream at its own cursor. A row committed between them
        // makes the cursor newer than the graph, which the commit's `base` check then
        // refuses rather than mixing the two.
        let graph = self.space_state(space).await?;
        let authority = self.load_authority(space, devices).await?;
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
        // One clock read for the whole rebuild: see the module docs.
        let now_ms = crate::hub::clock_ms();
        let quorum = self.quorum(space).await?;
        let mut authority = SpaceAuthority::new(space, quorum);

        // 1. Authority records, in stream order. `RuleOneOnly` is the honest view:
        //    these positions are being re-derived, so treating them as evidence for
        //    themselves would be circular (see `crate::authority`'s module docs).
        for (seq, record) in self.records(space).await? {
            authority
                .admit_record(&record, seq, devices, &RuleOneOnly, now_ms)
                .map_err(|error| StoreError::InvalidRow(describe(&error)))?;
        }

        // 2. Proposals and ballots, in stream order, so a ballot always finds the
        //    proposal it targets. Each is judged against the evidence built so far,
        //    which is exactly the prefix that precedes it.
        for stored in self.proposal_nodes(space).await? {
            let Some(bytes) = stored.payload.as_deref() else {
                // A purged payload leaves only the envelope, which no engine can
                // re-admit. That is a legal state (RFC 001 §2.2) and not a defect, so
                // the proposal simply is not in the engine; its status still is, from
                // the modlog below.
                continue;
            };
            let admission = authority.evidence().clone();
            match stored.envelope.kind {
                NodeKind::Proposal => {
                    if let Some(payload) = crate::authority::proposal_payload(bytes) {
                        authority
                            .admit_proposal(&stored.envelope, &payload, devices, &admission, now_ms)
                            .map_err(|_| {
                                StoreError::InvalidRow("a stored proposal no longer admits")
                            })?;
                    }
                },
                NodeKind::Vote => {
                    if let Ok(NodePayload::Vote(vote)) = canonical_decode::<NodePayload>(bytes) {
                        // A ballot for a proposal this Hub does not hold (its payload
                        // was purged, or it predates this Hub's history) is not a
                        // defect: the engine reports it as `UnknownNode` and the tally
                        // simply does not include it.
                        let _ = authority.admit_vote(
                            &stored.envelope,
                            &vote,
                            devices,
                            &admission,
                            now_ms,
                        );
                    }
                },
                _ => {},
            }
        }

        // 3. Statuses from the modlog, written in the same transaction as the
        //    decision node. This is what makes `AlreadyApproved` survive a restart.
        for entry in self.modlog(space).await? {
            authority.restore_status(entry.proposal, status_from_modlog(&entry));
        }
        Ok(LoadedAuthority { authority, cursor })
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
    pub async fn quorum(&self, space: SpaceId) -> Result<Quorum, StoreError> {
        let Some(head) = self.governance_head(space).await? else {
            return Ok(Quorum::default());
        };
        // The head's payload is the signed `GovernancePayload`; reading it through
        // `wire_node` means a purged head yields an empty quorum rather than a
        // decode error, which is the fail-closed direction.
        let Some((_, wire)) = self.wire_node(head.node_id).await? else {
            return Ok(Quorum::default());
        };
        let Some(bytes) = wire.payload.as_deref() else {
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
                    // roots nobody. Not an error — the row is stored and readable;
                    // it simply has no authority to hand out.
                    Ok(Quorum::default())
                }
            },
            // A head that is not a governance payload cannot name a quorum. Reported
            // as an empty one rather than an error, for the same reason.
            _ => Ok(Quorum::default()),
        }
    }

    /// Every stored `Proposal`/`Vote` node of a Space, in stream order.
    ///
    /// Read as a page large enough for a Space's whole proposal history, because the
    /// engine needs them in order and a second query would rather duplicate the
    /// ordering rule than the row.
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
