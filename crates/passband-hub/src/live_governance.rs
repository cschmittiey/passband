// SPDX-License-Identifier: AGPL-3.0-only

//! Live governance on the real session path (RFC 005 §2.1, §4; RFC 002 §2.5.4).
//!
//! `LiveHub::dispatch` is the one place a `Frame` becomes a write. These are its
//! governance branches: a `Proposal`, `ProposalDecision` or `Vote` node, a
//! `Record`, and a live `NamingOp`. Before #78 the first four were refused and the
//! last answered `DisconnectedRun`, because the store had no place for the state
//! they needed. This module is that place.
//!
//! # The rule every branch shares
//!
//! Authority is loaded from the Space's own stream
//! ([`crate::store::HubStore::load_authority`]) and `now_ms` is
//! [`crate::hub::clock_ms`]. Nothing here reads a signer-chosen timestamp to decide
//! whether a principal may act: a lapsed grant cannot be revived by backdating, and
//! judging a decision at its author's clock is that same hole with extra steps
//! (RFC 005 §4, `REQ-AGT-07`, `REQ-AGT-08`).
//!
//! # How a decision and its execution meet
//!
//! `Frame` has no field that carries a `ProposalDecision` and a `SignedNamingOp`
//! together — they are two frame variants — so a client that approves a naming
//! action sends the op with `proposal_ref` set and then the decision. The Hub
//! verifies the op when it arrives ([`LiveHub::hold_execution`]) and applies it
//! inside the decision's transaction ([`crate::store::HubStore::commit_decision`]).
//!
//! If the op never arrived, the decision is **refused**: the engine reports
//! `ExecutionMismatch`, nothing is written, and a client retries both frames. That
//! is the fail-closed direction, and it is also why the hold is memory-only — a
//! restart loses a held op, so after one a decision that needs it is refused rather
//! than committed without its effect.

use std::sync::Arc;

use passband_crypto::{CryptoError, NodeVerifier};
use passband_proto::{
    Capability, CapabilityScope, NamingOpKind, NodeKind, NodePayload, ProposalDecision,
    ProposalRefusal, RefusalCode, SignedNamingOp, SignedRecord, SpaceId,
};

use crate::admission::ClaimedDevice;
use crate::authority::AdmissionError;
use crate::hub::{LiveHub, clock_ms};
use crate::prompts::PromptBook;
use crate::proposals::{ProposalError, Targets};
use crate::session::{Reaction, Session};
use crate::store::{
    DecisionCommit, LoadedAuthority, LoadedDecision, NamingPlan, RefChanges, SignatureVerifier,
    StoreError, VerifiedNamingOp, VerifiedNode, naming_capability, naming_scope,
};

/// Wraps the Hub's device table as the two traits the crypto layer wants.
///
/// The Hub's own [`crate::hub::DeviceResolver`] answers a `Hello` (keys, no expiry
/// marks); `passband_crypto::DeviceResolver` answers the device rules (expiry and
/// revocation marks). One adapter, so a governance write and a node signature cannot
/// resolve the same principal differently.
pub(crate) struct Verified(Arc<dyn crate::hub::DeviceResolver>);

impl Verified {
    pub(crate) fn new(devices: Arc<dyn crate::hub::DeviceResolver>) -> Self {
        Self(devices)
    }
}

impl passband_crypto::DeviceResolver for Verified {
    fn device(
        &self,
        principal: &passband_proto::PrincipalId,
        device_seq: u32,
    ) -> Option<passband_crypto::DeviceRecord> {
        let device: ClaimedDevice = self.0.resolve(*principal, device_seq)?;
        Some(passband_crypto::DeviceRecord {
            principal: device.principal,
            device_seq: device.device_seq,
            signer: passband_crypto::Signer {
                ed25519: device.ed25519,
                ml_dsa_65: device.ml_dsa_65,
            },
            // The Hub's live table is a `Hello` projection and carries no expiry.
            // A key log is what expires or revokes a device, and
            // `crate::store::KeyLogDevices` is the resolver for that; until the live
            // path is wired to one, a device here may sign for as long as its key is
            // in the table. That is deliberately the *weaker* claim, not a shortcut
            // past it: nothing here can un-expire a device a key log expired.
            expires_at_ms: i64::MAX,
            revoked_at_ms: None,
        })
    }
}

impl SignatureVerifier for Verified {
    fn verify(
        &self,
        principal: passband_proto::PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &passband_proto::Signature,
    ) -> bool {
        let Some(device) = self.0.resolve(principal, device_seq) else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(passband_proto::SignatureContext::from_wire)
        else {
            return false;
        };
        passband_crypto::verify_signature(
            context,
            digest,
            &device.ed25519,
            device.ml_dsa_65.as_deref(),
            signature,
        )
        .is_ok()
    }
}

impl LiveHub {
    /// Handles one governance node: `Proposal`, `ProposalDecision` or `Vote`.
    pub(crate) async fn dispatch_governance(
        &self,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
    ) -> Reaction {
        match verified.wire().envelope.kind {
            NodeKind::Proposal | NodeKind::Vote => self.record_annotation(space, verified).await,
            NodeKind::ProposalDecision => self.dispatch_decision(space, verified).await,
            _ => Reaction::refuse(RefusalCode::DisconnectedRun),
        }
    }

    /// Admits a `Proposal` or a `Vote` (RFC 005 §4, §4.3).
    ///
    /// Both are Layer 1 appends once the engine has admitted them, and neither
    /// changes Layer 2: a ballot is an annotation, and a proposal is a node that
    /// only its decision acts on. So one function covers both, and the engine's own
    /// admission is what makes either authoritative.
    async fn record_annotation(&self, space: SpaceId, verified: &VerifiedNode<'_>) -> Reaction {
        let Some(bytes) = verified.wire().payload.as_deref() else {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        };
        let payload = match passband_proto::canonical_decode::<NodePayload>(bytes) {
            Ok(payload) => payload,
            Err(_) => return Reaction::refuse(RefusalCode::DisconnectedRun),
        };
        let devices = Verified::new(self.devices.clone());
        let now_ms = clock_ms();
        let loaded = match self.store.load_authority(space, &devices).await {
            Ok(loaded) => loaded,
            Err(error) => return refusal(error),
        };
        // Scoped so the borrow-checker-visible lifetime of the evidence ends before the
        // append: `NodeVerifier` holds `&dyn` references with no `Sync` bound, so a
        // value held across an `await` would make this future non-`Send` and the
        // listener could not spawn it.
        let admitted = {
            let verifier = NodeVerifier::with_admission(&devices, loaded.authority.evidence());
            let evidence = loaded.authority.evidence_for(
                &devices,
                &verifier,
                loaded.authority.evidence(),
                now_ms,
            );
            // The engine is mutated on a clone: its admission is the authority check,
            // and the durable effect is the node itself. Rebuilding the engine from the
            // stream is what makes the clone as good as the original.
            let mut engine = loaded.authority.engine().clone();
            match payload {
                NodePayload::Proposal(payload) => engine
                    .submit(
                        &verified.wire().envelope,
                        &payload,
                        loaded.authority.grants(),
                        &evidence,
                    )
                    .map(|_| ()),
                NodePayload::Vote(vote) => {
                    engine.record_vote(&verified.wire().envelope, &vote, &evidence)
                },
                _ => return Reaction::refuse(RefusalCode::DisconnectedRun),
            }
        };
        if let Err(error) = admitted {
            return proposal_refusal(error);
        }
        self.append_and_announce(space, verified).await
    }

    /// Admits a `ProposalDecision` and commits its execution atomically
    /// (`REQ-AGT-02`, `REQ-AGT-04`).
    ///
    /// Order: load the graph once, load the authority, take any held execution op,
    /// run the engine on a clone of that graph, derive the op's Layer 2 rows from the
    /// same graph, then commit decision + op + refs + modlog in one transaction. A
    /// refusal at any step writes nothing.
    async fn dispatch_decision(&self, space: SpaceId, verified: &VerifiedNode<'_>) -> Reaction {
        let Some(bytes) = verified.wire().payload.as_deref() else {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        };
        let Ok(NodePayload::ProposalDecision(decision)) =
            passband_proto::canonical_decode::<NodePayload>(bytes)
        else {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        };
        let devices = Verified::new(self.devices.clone());
        let now_ms = clock_ms();
        // Read once: the engine's staleness re-run and the committed refs must be the
        // same read, or "the plan the approver saw" and "the plan that was applied"
        // could be different plans.
        let LoadedDecision { authority, graph } =
            match self.store.load_decision(space, &devices).await {
                Ok(loaded) => loaded,
                Err(error) => return refusal(error),
            };
        let loaded = &authority;
        // `UpdateTopicPrompt` executes into a prompt book this schema has no table for
        // (#80 item 4). Recording the decision without the text would claim an effect
        // that did not land, so it is refused until a prompt record exists.
        if let Some(record) = loaded.authority.engine().proposal(&decision.proposal)
            && let passband_proto::ProposedAction::UpdateTopicPrompt { .. } = record.payload.action
        {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        }
        let execution = self
            .pending_naming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(space, decision.proposal));
        let execution = match execution {
            Some(op) => match VerifiedNamingOp::verified(&op, &devices) {
                Ok(verified_op) => Some(verified_op),
                Err(error) => return refusal(error),
            },
            None => None,
        };
        let refs = match &execution {
            Some(op) => match crate::store::plan_execution(&graph, op.record()) {
                Ok(refs) => refs,
                // Validly signed, but it no longer solves on this graph: the stale
                // plan `REQ-AGT-02` names, arriving through the execution.
                Err(_) => {
                    return Reaction::refuse(RefusalCode::Proposal(ProposalRefusal::GraphStale));
                },
            },
            None => RefChanges::default(),
        };
        let outcome = match Self::decide(
            space,
            verified,
            &decision,
            &devices,
            loaded,
            graph,
            now_ms,
            execution.as_ref().map(VerifiedNamingOp::record),
        ) {
            Ok(outcome) => outcome,
            Err(reaction) => return reaction,
        };
        let commit = DecisionCommit {
            decision: verified,
            execution: execution.as_ref(),
            refs,
            modlog: &outcome.modlog,
            base: loaded.cursor,
        };
        match self.store.commit_decision(space, &commit).await {
            Ok(_) => {
                self.announce(space).await;
                Reaction::default()
            },
            Err(error) => refusal(error),
        }
    }

    /// Runs one decision through the pure engine.
    ///
    /// The graph is mutated on the caller's clone, so an approval that later fails to
    /// commit cannot have moved anything the Hub serves: what it returns is the
    /// outcome plus the exact refs, and the commit re-derives those from the same
    /// clone.
    #[allow(clippy::too_many_arguments)]
    fn decide(
        space: SpaceId,
        verified: &VerifiedNode<'_>,
        decision: &ProposalDecision,
        devices: &Verified,
        loaded: &LoadedAuthority,
        mut graph: passband_dag::SpaceState,
        now_ms: i64,
        execution: Option<&SignedNamingOp>,
    ) -> Result<crate::proposals::ProposalOutcome, Reaction> {
        let verifier = NodeVerifier::with_admission(devices, loaded.authority.evidence());
        let evidence =
            loaded
                .authority
                .evidence_for(devices, &verifier, loaded.authority.evidence(), now_ms);
        let mut prompts =
            match PromptBook::new(space, passband_proto::SpaceVisibility::PublicSigned) {
                Ok(prompts) => prompts,
                Err(_) => return Err(Reaction::refuse(RefusalCode::DisconnectedRun)),
            };
        let mut engine = loaded.authority.engine().clone();
        let mut targets = Targets {
            graph: &mut graph,
            prompts: &mut prompts,
        };
        engine
            .decide(
                &verified.wire().envelope,
                decision,
                execution,
                loaded.authority.grants(),
                &evidence,
                &mut targets,
            )
            .map_err(proposal_refusal)
    }

    /// Holds an execution op for the decision that will execute it
    /// (`REQ-AGT-02`, `REQ-AGT-08`).
    ///
    /// Every check here is a check the decision's own transaction would make, moved
    /// earlier so a doomed hold is refused at the frame that carried it:
    ///
    /// * the proposal exists in this Space (a decision naming an unknown proposal is
    ///   `UnknownNode` either way);
    /// * the op is signed by a principal that holds `DecideProposals` **and** the
    ///   action's own capability, through the engine's own pairing rule;
    /// * the op is exactly the action the proposal names, with `proposal_ref` set to
    ///   it, and the approver signed it (`ProposalEngine`'s `check_execution`, which
    ///   is what `decide` will run).
    ///
    /// What is deliberately *not* checked here is the graph: the op is only held, so
    /// the plan is re-derived from the graph the decision commits against. Replacing a
    /// hold re-checks it, so the map holds at most one op per `(Space, proposal)` and
    /// a member cannot grow it past the number of proposals that exist.
    async fn hold_execution(
        &self,
        space: SpaceId,
        op: &VerifiedNamingOp,
        proposal: passband_proto::NodeId,
    ) -> Reaction {
        let devices = Verified::new(self.devices.clone());
        let now_ms = clock_ms();
        let LoadedDecision { authority, graph } =
            match self.store.load_decision(space, &devices).await {
                Ok(loaded) => loaded,
                Err(error) => return refusal(error),
            };
        let loaded = &authority;
        // A `CreateTopic` is a Post's companion, never an approval's execution
        // (RFC 001 §3.3, `passband_dag`): no proposal can name one, so no hold for it
        // can ever execute.
        if matches!(op.record().op, NamingOpKind::CreateTopic { .. }) {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        }
        let Some(record) = loaded.authority.engine().proposal(&proposal) else {
            return Reaction::refuse(RefusalCode::UnknownNode { node_id: proposal });
        };
        // The approval authority, by the engine's own rule so the two cannot drift.
        let verifier = NodeVerifier::with_admission(&devices, loaded.authority.evidence());
        let evidence =
            loaded
                .authority
                .evidence_for(&devices, &verifier, loaded.authority.evidence(), now_ms);
        if let Err(error) = loaded.authority.engine().check_approval_authority(
            record,
            op.record().actor,
            now_ms,
            loaded.authority.grants(),
            &graph,
        ) {
            return proposal_refusal(error);
        }
        // ...and that the op is the action, signed by that approver, naming this
        // proposal.
        if let Err(error) = loaded.authority.engine().check_execution_record(
            op.record(),
            proposal,
            op.record().actor,
            &record.payload.action,
            &evidence,
        ) {
            return proposal_refusal(error);
        }
        self.pending_naming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((space, proposal), op.record().clone());
        Reaction::default()
    }

    /// Admits a `Record`: a grant, a delegation certificate, or a delegation
    /// revocation (RFC 002 §2.5.4, §2.5.8).
    ///
    /// Verified against the Space's authority before it is stored, and against the
    /// *live* evidence rather than the replay fallback: this is where "a Hub that
    /// already holds a revocation MUST refuse every covered record it has not yet
    /// admitted" is enforced.
    ///
    /// # Which Space
    ///
    /// `Frame::Record` carries no `space_id` (RFC 002 §2.5.8), while a record is
    /// verified against the Space it joins. So the landing places are derived from
    /// the record itself and from what the session reads
    /// ([`Self::record_targets`]): a grant or certificate that names a Space is
    /// addressed to that Space alone, and a revocation — which names no Space —
    /// is addressed to every Space this session reads, which is the only membership
    /// view this Hub has.
    ///
    /// # All or nothing
    ///
    /// The frame is **one** write from the client's point of view, so it is one
    /// write here too: every target Space renders its verdict first
    /// ([`Self::admit_record_in_space`] admits into memory and writes nothing), and
    /// only when all of them admit is the record appended to any of them. One
    /// refusal refuses the frame and stores nothing.
    ///
    /// That is the rule RFC 002 §2.5.4 actually needs. A revocation that lands in
    /// one Space and not another is the asymmetric state the section exists to
    /// prevent, and an earlier form of this function produced it while answering
    /// `Reaction::default()`, so the client could not even learn the record was
    /// missing. Partial success is not success.
    ///
    /// The remaining risk is a *store* failure part-way through the appends, which
    /// no in-memory verdict can rule out. That is not silent: the frame is refused
    /// with the store's error, and `append_record` is idempotent on the record's
    /// digest, so a client that re-sends the same record completes it — the Spaces
    /// that already hold it gain nothing, and the missing one gains the row.
    ///
    /// # Who
    ///
    /// The record must be submitted by its own signer. The session's principal comes
    /// from the verified possession proof in `Hello`, so this is the Hub's view of
    /// the connection rather than a claim the frame makes. Without it a session could
    /// append records naming any principal, which is the shape the review reproduced.
    pub(crate) async fn dispatch_record(
        &self,
        session: &Session,
        record: &SignedRecord,
    ) -> Reaction {
        let Some(submitter) = session.principal() else {
            // A guest has no principal to sign a record with, and
            // `authorize_inbound` already refuses `Frame::Record` for a guest.
            return Reaction::refuse(RefusalCode::PermissionDenied {
                capability: Capability::ManageCapabilities,
            });
        };
        let targets = Self::record_targets(session, record);
        if targets.is_empty() {
            // A grant or certificate addressed to a Space this session does not read
            // has nowhere to go, and a session reading no Space at all has no
            // record scope. Both are refusals rather than silent no-ops.
            return Reaction::refuse(RefusalCode::PermissionDenied {
                capability: Capability::ManageCapabilities,
            });
        }
        let devices = Verified::new(self.devices.clone());
        let now_ms = clock_ms();
        // Phase one: every Space renders its verdict against the state it holds, and
        // writes nothing (`verdict_in_space` stops before the append).
        for space in &targets {
            if let Err(reaction) = self
                .verdict_in_space(*space, record, submitter, &devices, now_ms)
                .await
            {
                return reaction;
            }
        }
        // Phase two: every Space admitted it, so append to each. Nothing here can
        // refuse on authority — that was decided above — so the only failure left is
        // the store's, and `append_record` is idempotent on the record's digest: a
        // client that re-sends the same record completes the Spaces that missed the
        // row instead of duplicating it in the ones that kept it.
        for space in targets {
            if let Err(error) = self.store.append_record(space, record).await {
                return refusal(error);
            }
            self.announce(space).await;
        }
        Reaction::default()
    }

    /// The Spaces one record frame is addressed to.
    ///
    /// A grant or a certificate names its Space, and it is an address rather than a
    /// hint: `CapabilityScope::Space { id }` and `DelegationCert::space_scope` both
    /// say which Space's authority the record belongs to, so the record is judged
    /// against that Space and no other. A grant scoped to a Space the session does
    /// not read therefore has no landing place (it is refused), and one written
    /// while the session reads several lands only in the one it names.
    ///
    /// A `DelegationRevoke` names no Space at all — it identifies a certificate and a
    /// delegator — and §2.5.4 requires it in the stream of every Space where the
    /// affected principal holds membership, which this Hub cannot see. Every Space
    /// the session reads is the honest upper bound, and the all-or-nothing rule is
    /// what keeps that from being an asymmetric revocation.
    fn record_targets(session: &Session, record: &SignedRecord) -> Vec<SpaceId> {
        match record {
            SignedRecord::CapabilityGrant { grant } => {
                let space = match grant.scope {
                    CapabilityScope::Space { id } => id,
                    CapabilityScope::Topic { space_id, .. } => space_id,
                };
                session.reads(space).then_some(space).into_iter().collect()
            },
            // A certificate pinned to a Space belongs to that Space. One with no
            // `space_scope` delegates in every Space, so it is offered to every Space
            // this session reads — the same shape as a revocation, and for the same
            // reason: the record itself cannot name a single home.
            SignedRecord::DelegationCert { cert } => match cert.space_scope {
                Some(space) => session.reads(space).then_some(space).into_iter().collect(),
                None => session.spaces().collect(),
            },
            _ => session.spaces().collect(),
        }
    }

    /// Renders one record's verdict for one Space, writing nothing.
    ///
    /// Deliberately split from the append: a caller asks every target Space in turn
    /// and only writes once all of them have admitted (see
    /// [`Self::dispatch_record`]), so one refusal leaves no partial record behind.
    async fn verdict_in_space(
        &self,
        space: SpaceId,
        record: &SignedRecord,
        submitter: passband_proto::PrincipalId,
        devices: &Verified,
        now_ms: i64,
    ) -> Result<(), Reaction> {
        let mut loaded = self
            .store
            .load_authority(space, devices)
            .await
            .map_err(refusal)?;
        // Who may hand this record to this Hub. Two answers, and only two: the
        // record's own signer, or a holder of `ManageCapabilities` in this Space (which
        // is how a relay or an operator forwards authority it did not mint).
        //
        // The session's principal comes from the verified possession proof, so a
        // connection cannot claim to be someone else. Without this rule a session could
        // append records naming any principal at all — the shape the review reproduced
        // with an unsigned revoke naming the steward.
        if record.signer() != submitter {
            loaded
                .authority
                .require(
                    submitter,
                    &CapabilityScope::Space { id: space },
                    Capability::ManageCapabilities,
                    now_ms,
                )
                .map_err(Reaction::refuse)?;
        }
        let evidence = loaded.authority.evidence().clone();
        // The seq this record is about to occupy, so its own position is part of the
        // evidence a later record is judged against. Admission already rejects a
        // duplicate record, so a re-sent frame is a verdict here and a no-op append
        // there — it cannot occupy a second position.
        let seq = loaded.cursor.seq + 1;
        loaded
            .authority
            .admit_record(record, seq, devices, &evidence, now_ms)
            .map_err(admission_refusal)?;
        Ok(())
    }

    /// Admits a live `NamingOp` (RFC 005 §2.1, `REQ-AGT-01`).
    ///
    /// Before #78 this answered `DisconnectedRun`. It is now a real write, and the
    /// check is the same [`crate::agents::GrantBook::require`] every other path uses:
    /// an agent without `NameTopic` gets `PermissionDenied { NameTopic }` on a direct
    /// `Name` exactly as a human would.
    ///
    /// An op carrying `proposal_ref` is not a direct write — it is the execution of an
    /// approved proposal, held for the decision that names it. Applying it here would
    /// make a naming op land twice or land without its decision, which is the split
    /// `REQ-AGT-02` forbids.
    ///
    /// Holding it is still a decision about the approver, and everything it needs is
    /// already here: the proposal's own capability pairing (`REQ-AGT-08`), whether the
    /// op is the action that proposal names, and the approver's signature. Refusing
    /// now rather than at the decision is the difference between "the Hub said ok" and
    /// "the Hub will say ok later": nothing can make the hold durable, so a hold the
    /// decision is guaranteed to reject is a wasted promise — and, since only a
    /// decision removes one, an unbounded place for a member to put bytes.
    pub(crate) async fn dispatch_naming(&self, space: SpaceId, op: &SignedNamingOp) -> Reaction {
        let devices = Verified::new(self.devices.clone());
        // The signature first: an op nobody signed is not a request, whatever it says.
        let verified = match VerifiedNamingOp::verified(op, &devices) {
            Ok(verified) => verified,
            Err(error) => return refusal(error),
        };
        if let Some(proposal) = op.proposal_ref {
            return self.hold_execution(space, &verified, proposal).await;
        }
        let now_ms = clock_ms();
        let loaded = match self.store.load_authority(space, &devices).await {
            Ok(loaded) => loaded,
            Err(error) => return refusal(error),
        };
        // A `CreateTopic` is a Post's companion (RFC 001 §3.3): it is admitted with
        // the node whose topic it opens, never as a direct op of its own. Charging a
        // `NameTopic` capability for a bare `CreateTopic` frame would let one open a
        // topic with no root in it, and `plan_execution` refuses it anyway — so it is
        // refused before any capability check, where the refusal says what happened.
        if matches!(op.op, NamingOpKind::CreateTopic { .. }) {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        }
        // r[impl req-agt-01]
        let scope = naming_scope(space, &op.op);
        let capability = naming_capability(&op.op);
        if let Err(code) = loaded
            .authority
            .require(op.actor, &scope, capability, now_ms)
        {
            return Reaction::refuse(code);
        }
        let graph = match self.store.space_state(space).await {
            Ok(graph) => graph,
            Err(error) => return refusal(error),
        };
        // A `Move` also needs authority over the source topic: moving a run out of a
        // carved topic consumes it (RFC 001 §3.3). A `Move` whose `tops` do not solve
        // cannot be authorized at all — there is no source topic to check, and
        // `plan_execution` would refuse it as disconnected next — so that is a refusal
        // here too rather than a silently skipped check.
        if let NamingOpKind::Move { tops, .. } = &op.op {
            let plan = match passband_dag::solve(&graph, tops) {
                Ok(plan) => plan,
                Err(code) => return Reaction::refuse(code),
            };
            if let Err(code) = loaded.authority.require(
                op.actor,
                &passband_proto::CapabilityScope::Topic {
                    space_id: space,
                    topic_id: plan.home,
                },
                capability,
                now_ms,
            ) {
                return Reaction::refuse(code);
            }
        }
        let refs = match crate::store::plan_execution(&graph, op) {
            Ok(refs) => refs,
            Err(code) => return Reaction::refuse(code),
        };
        let plan = NamingPlan {
            base: loaded.cursor,
            op_id: *op.op_id,
            refs,
        };
        match self.store.apply_naming(space, &plan, &verified).await {
            Ok(_) => {
                self.announce(space).await;
                Reaction::default()
            },
            Err(error) => refusal(error),
        }
    }

    /// Appends a verified node and wakes the Space's ordered reader.
    async fn append_and_announce(&self, space: SpaceId, verified: &VerifiedNode<'_>) -> Reaction {
        match self.store.append_node(space, verified).await {
            Ok(_) => {
                self.announce(space).await;
                Reaction::default()
            },
            Err(error) => refusal(error),
        }
    }
}

/// Maps an engine refusal to the wire code the client is sent.
///
/// `PermissionDenied` and the typed `Proposal(..)` codes pass through verbatim: they
/// are the ones `REQ-AGT-01`, `REQ-AGT-02` and `REQ-AGT-08` name, and a client has to
/// tell "you may not" from "someone already did".
pub(crate) fn proposal_refusal(error: ProposalError) -> Reaction {
    let code = match error {
        ProposalError::Refused(code) => code,
        ProposalError::Forged(_)
        | ProposalError::PayloadMismatch
        | ProposalError::Delegation(_)
        | ProposalError::UnknownDelegation(_) => RefusalCode::PermissionDenied {
            capability: Capability::Propose,
        },
        ProposalError::NotStewardOrAssignee => RefusalCode::PermissionDenied {
            capability: Capability::DecideProposals,
        },
        // A malformed action, a decision the action does not take, an execution the
        // Hub cannot carry out, or an execution record that does not match: none has
        // a wire code of its own in v1 (#69), and `DisconnectedRun` is what the store
        // already uses for "this frame cannot be applied".
        ProposalError::WrongSpace
        | ProposalError::MalformedAction(_)
        | ProposalError::DecisionNotApplicable
        | ProposalError::ExecutionUnavailable(_)
        | ProposalError::ExecutionMismatch(_) => RefusalCode::DisconnectedRun,
    };
    Reaction::refuse(code)
}

/// Maps an authority-record refusal to the wire code.
fn admission_refusal(error: AdmissionError) -> Reaction {
    let code = match error {
        AdmissionError::Grant(crate::agents::GrantError::Refused(code)) => code,
        // A revoke that is correctly signed but names a delegator other than the
        // certificate's own is not a forgery of its signature: it is a refusal to let
        // one principal cancel another's delegation (RFC 002 §2.5.5).
        AdmissionError::Forged(CryptoError::DelegationRevokeDelegatorMismatch { .. }) => {
            RefusalCode::PermissionDenied {
                capability: Capability::ManageCapabilities,
            }
        },
        AdmissionError::Grant(_) | AdmissionError::Forged(_) => RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities,
        },
        AdmissionError::WrongSpace | AdmissionError::NotSpaceAuthority => {
            RefusalCode::DisconnectedRun
        },
        // A record for a certificate the Hub does not hold, past the per-delegator
        // bound: the frame is refused and nothing is stored.
        AdmissionError::TooManyPendingRevokes => RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities,
        },
    };
    Reaction::refuse(code)
}

/// Maps a store failure to a wire code.
///
/// The same mapping `crate::hub` uses; kept here so the governance path can reach it
/// without that module's private helper.
pub(crate) fn refusal(error: StoreError) -> Reaction {
    let code = match error {
        StoreError::NonceReuse { existing } => RefusalCode::NonceReuse { existing },
        StoreError::UnknownNode(node_id) => RefusalCode::UnknownNode { node_id },
        StoreError::UnknownTopic(topic_id) => RefusalCode::UnknownTopic { topic_id },
        // A plan the Space moved past is the stale plan `REQ-AGT-02` names.
        StoreError::StalePlan { .. } => RefusalCode::Proposal(ProposalRefusal::GraphStale),
        StoreError::Deposed { .. } => RefusalCode::PermissionDenied {
            capability: Capability::Post,
        },
        _ => RefusalCode::DisconnectedRun,
    };
    Reaction::refuse(code)
}
