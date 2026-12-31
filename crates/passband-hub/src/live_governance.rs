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
//! [`LiveHub::now_ms`] — the Hub clock. Nothing here reads a signer-chosen timestamp
//! to decide whether a principal may act: a lapsed grant cannot be revived by
//! backdating, and judging a decision at its author's clock is that same hole with
//! extra steps (RFC 005 §4, `REQ-AGT-07`, `REQ-AGT-08`). The value each verdict used
//! is recorded on the rows it writes, so replay re-judges them at the same
//! millisecond rather than at the database's later `created_at`.
//!
//! # How a decision and its execution meet
//!
//! `Frame` has no field that carries a `ProposalDecision` and a `SignedNamingOp`
//! together — they are two frame variants — so a client that approves a naming
//! action sends the op with `proposal_ref` set and then the decision. The Hub
//! verifies the op when it arrives ([`LiveHub::hold_execution`]) and applies it
//! inside the decision's transaction
//! ([`crate::store::HubStore::commit_decision_in`], on the lock the verdict was
//! taken under).
//!
//! If the op never arrived, the decision is **refused**: the engine reports
//! `ExecutionMismatch`, nothing is written, and a client retries both frames. That
//! is the fail-closed direction, and it is also why the hold is memory-only — a
//! restart loses a held op, so after one a decision that needs it is refused rather
//! than committed without its effect.

use std::sync::Arc;

use passband_crypto::{CryptoError, NodeVerifier};
use passband_proto::{
    Capability, CapabilityScope, Decision, NamingOpKind, NodeKind, NodePayload, ProposalDecision,
    ProposalRefusal, RefusalCode, SignedNamingOp, SignedRecord, SpaceId,
};

use crate::admission::ClaimedDevice;
use crate::authority::AdmissionError;
use crate::hub::LiveHub;
use crate::prompts::PromptBook;
use crate::proposals::{ProposalError, Targets};
use crate::session::{Reaction, Session};
use crate::store::{
    DecisionCommit, KeyLogDevices, LoadedAuthority, LoadedDecision, NamingPlan, RefChanges,
    SignatureVerifier, StoreError, VerifiedNamingOp, VerifiedNode, naming_capability, naming_scope,
};

/// The Hub's certified devices, as the two traits the crypto layer wants.
///
/// One type, so a `Hello`, a node signature and a governance write cannot resolve
/// the same principal differently. Take a fresh one per verdict
/// ([`LiveHub::verifier`]): the key-log form is a snapshot.
#[derive(Clone)]
pub(crate) enum Verified {
    /// A table the caller supplied, which carries no expiry or revocation marks.
    Fixed(Arc<dyn crate::hub::DeviceResolver>),
    /// The replayed key logs, and the Hub clock a new signature is judged at.
    KeyLog {
        devices: Arc<KeyLogDevices>,
        now_ms: i64,
    },
}

impl passband_crypto::DeviceResolver for Verified {
    fn device(
        &self,
        principal: &passband_proto::PrincipalId,
        device_seq: u32,
    ) -> Option<passband_crypto::DeviceRecord> {
        match self {
            // Marks included: the caller judges a stored record at its signed time.
            Self::KeyLog { devices, .. } => devices.device(principal, device_seq),
            Self::Fixed(devices) => {
                let device: ClaimedDevice = devices.resolve(*principal, device_seq)?;
                Some(passband_crypto::DeviceRecord {
                    principal: device.principal,
                    device_seq: device.device_seq,
                    signer: passband_crypto::Signer {
                        ed25519: device.ed25519,
                        ml_dsa_65: device.ml_dsa_65,
                    },
                    expires_at_ms: i64::MAX,
                    revoked_at_ms: None,
                })
            },
        }
    }
}

impl SignatureVerifier for Verified {
    /// Checks a signature on an object the Hub has not admitted yet.
    ///
    /// The device has to be good **now**, not at the time the object claims: the
    /// signer picks that time, and RFC 002 §2.5.4 has a Hub that holds a revocation
    /// refuse everything from the device it has not already admitted.
    fn verify(
        &self,
        principal: passband_proto::PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &passband_proto::Signature,
    ) -> bool {
        let Some(device) = passband_crypto::DeviceResolver::device(self, &principal, device_seq)
        else {
            return false;
        };
        if let Self::KeyLog { now_ms, .. } = self
            && (device.revoked_at_ms.is_some() || device.expires_at_ms <= *now_ms)
        {
            return false;
        }
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(passband_proto::SignatureContext::from_wire)
        else {
            return false;
        };
        passband_crypto::verify_signature(
            context,
            digest,
            &device.signer.ed25519,
            device.signer.ml_dsa_65.as_deref(),
            signature,
        )
        .is_ok()
    }
}

impl LiveHub {
    /// Kind and authorship rules every live node outside the governance kinds
    /// must pass (RFC 001 §2.3), the same ones `GrantAdmission` applies to a
    /// `HealPush`, so the store's contents do not depend on which door an object
    /// came through.
    ///
    /// * `Governance` nodes are not authored on the live Post path at all: they
    ///   belong to the steward governance chain.
    /// * `Edit` is valid only from the target's author.
    /// * `Redact` is valid from the target's author or a holder of `Moderate` in
    ///   the target's topic or the Space, judged at the Hub clock.
    ///
    /// A target this Space does not hold is refused with `UnknownNode`.
    pub(crate) async fn live_kind_rules(
        &self,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
    ) -> Result<(), RefusalCode> {
        let envelope = &verified.wire().envelope;
        match envelope.kind {
            NodeKind::Governance => Err(RefusalCode::PermissionDenied {
                capability: Capability::ManageCapabilities,
            }),
            NodeKind::Edit | NodeKind::Redact => {
                let Some(target) = envelope.target else {
                    return Err(RefusalCode::UnknownNode {
                        node_id: verified.node_id(),
                    });
                };
                let owners = self
                    .store
                    .node_authors(space, &[target])
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                // Refused here rather than left to Layer 2: the target could be
                // written between this check and the append, and then nobody would
                // have compared the authors.
                let Some(owner) = owners.get(&target).copied() else {
                    return Err(RefusalCode::UnknownNode { node_id: target });
                };
                if owner == envelope.author {
                    return Ok(());
                }
                if envelope.kind == NodeKind::Edit {
                    return Err(RefusalCode::PermissionDenied {
                        capability: Capability::Moderate,
                    });
                }
                // A non-author `Redact` needs `Moderate`. The lock is taken only
                // to read the authority at one stream position; nothing is
                // written under it, and dropping it rolls nothing back.
                let devices = self
                    .verifier()
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                let now_ms = self.now_ms();
                let mut locked = self
                    .store
                    .lock_one(space, now_ms)
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                let authority = locked
                    .authority(&self.store, &devices)
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                // RFC 001 §2.3: `Moderate` in the target's topic or the Space. A
                // topic-scope query already includes a space-level grant, so the
                // topic scope is the wider check when the target has a home.
                let graph = locked
                    .state()
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                let scope = match passband_dag::ownership::resolve(&graph).home_of(&target) {
                    Some(topic_id) => CapabilityScope::Topic {
                        space_id: space,
                        topic_id,
                    },
                    None => CapabilityScope::Space { id: space },
                };
                authority
                    .grants()
                    .require(envelope.author, &scope, Capability::Moderate, now_ms)
            },
            NodeKind::SystemEvent => {
                let Some(bytes) = verified.wire().payload.as_deref() else {
                    // A purged/header-only SystemEvent cannot state what it
                    // asserts, so it has no authority to be applied.
                    return Err(RefusalCode::UnknownNode {
                        node_id: verified.node_id(),
                    });
                };
                let Ok(NodePayload::SystemEvent(event)) =
                    passband_proto::canonical_decode::<NodePayload>(bytes)
                else {
                    return Err(RefusalCode::DisconnectedRun);
                };
                let devices = self
                    .verifier()
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                let now_ms = self.now_ms();
                let mut locked = self
                    .store
                    .lock_one(space, now_ms)
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                let graph = locked
                    .state()
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                let authority = locked
                    .authority(&self.store, &devices)
                    .await
                    .map_err(|_| RefusalCode::DisconnectedRun)?;
                let target_home = match &event {
                    passband_proto::SystemEventPayload::ModRemoved { target, .. } => {
                        passband_dag::ownership::resolve(&graph).home_of(target)
                    },
                    _ => None,
                };
                match crate::seed::system_event_rule(&event, envelope.author, target_home)? {
                    crate::seed::SystemEventAuthority::None => Ok(()),
                    crate::seed::SystemEventAuthority::Moderate(Some(topic_id)) => {
                        authority.grants().require(
                            envelope.author,
                            &CapabilityScope::Topic {
                                space_id: space,
                                topic_id,
                            },
                            Capability::Moderate,
                            now_ms,
                        )
                    },
                    crate::seed::SystemEventAuthority::Moderate(None) => {
                        authority.grants().require(
                            envelope.author,
                            &CapabilityScope::Space { id: space },
                            Capability::Moderate,
                            now_ms,
                        )
                    },
                    crate::seed::SystemEventAuthority::ManageCapabilities => {
                        authority.grants().require(
                            envelope.author,
                            &CapabilityScope::Space { id: space },
                            Capability::ManageCapabilities,
                            now_ms,
                        )
                    },
                }
            },
            _ => Ok(()),
        }
    }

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
    ///
    /// The engine runs on the authority rebuilt **under the Space write lock**, and
    /// the append re-checks that same cursor inside the same transaction
    /// ([`crate::store::LockedSpace::append_node`]). Checking outside the lock would
    /// let a grant that removes `Propose` commit between the admission and the
    /// append, so a proposal the Space would refuse landed anyway — the same defect
    /// as the record path, one level down.
    async fn record_annotation(&self, space: SpaceId, verified: &VerifiedNode<'_>) -> Reaction {
        let Some(bytes) = verified.wire().payload.as_deref() else {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        };
        let payload = match passband_proto::canonical_decode::<NodePayload>(bytes) {
            Ok(payload) => payload,
            Err(_) => return Reaction::refuse(RefusalCode::DisconnectedRun),
        };
        if !matches!(payload, NodePayload::Proposal(_) | NodePayload::Vote(_)) {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        }
        let devices = match self.verifier().await {
            Ok(devices) => devices,
            Err(error) => return refusal(error),
        };
        let now_ms = self.now_ms();
        let mut locked = match self.store.lock_one(space, now_ms).await {
            Ok(locked) => locked,
            Err(error) => return refusal(error),
        };
        let authority = match locked.authority(&self.store, &devices).await {
            Ok(authority) => authority,
            Err(error) => return refusal(error),
        };
        // Scoped so the borrow-checker-visible lifetime of the evidence ends before the
        // append: `NodeVerifier` holds `&dyn` references with no `Sync` bound, so a
        // value held across an `await` would make this future non-`Send` and the
        // listener could not spawn it.
        let admitted = {
            let verifier = NodeVerifier::with_admission(&devices, authority.evidence());
            let evidence =
                authority.evidence_for(&devices, &verifier, authority.evidence(), now_ms);
            // The engine is mutated on a clone: its admission is the authority check,
            // and the durable effect is the node itself. Rebuilding the engine from the
            // stream is what makes the clone as good as the original.
            let mut engine = authority.engine().clone();
            match payload {
                NodePayload::Proposal(payload) => engine
                    .submit(
                        &verified.wire().envelope,
                        &payload,
                        authority.grants(),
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
        // The append re-checks the cursor the verdict was taken at, inside the same
        // transaction and under the same lock, so a grant that would refuse this node
        // cannot commit between the two.
        let ack = match locked.append_node(verified).await {
            Ok(ack) => ack,
            Err(error) => return refusal(error),
        };
        if let Err(error) = locked.commit().await {
            return refusal(error);
        }
        self.announce(space).await;
        Reaction::one_verdict(
            space,
            passband_proto::WriteTag::Node,
            verified.node_id(),
            Some(ack.seq),
            ack.governance_head,
        )
    }

    /// Admits a `ProposalDecision` and commits its execution atomically
    /// (`REQ-AGT-02`, `REQ-AGT-04`).
    ///
    /// Order: take the Space lock, rebuild the authority and read the graph **under
    /// it**, take any held execution op, run the engine on a clone of that graph,
    /// derive the op's Layer 2 rows from the same graph, then commit decision + op +
    /// refs + modlog in the transaction that lock already holds. A refusal at any
    /// step writes nothing.
    ///
    /// Doing all of this under one lock is the difference between a plan and a
    /// guess. Reading the graph, then the authority, then committing was three
    /// separate prefixes: a naming write landing between the graph read and the
    /// commit left the plan derived from graph C written against cursor C+1, and
    /// because `commit_decision` does not re-run the `GraphStale` dry-run, a
    /// proposal that was stale on the real prefix could execute. Under the lock
    /// there is no prefix to disagree about.
    async fn dispatch_decision(&self, space: SpaceId, verified: &VerifiedNode<'_>) -> Reaction {
        let Some(bytes) = verified.wire().payload.as_deref() else {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        };
        let Ok(NodePayload::ProposalDecision(decision)) =
            passband_proto::canonical_decode::<NodePayload>(bytes)
        else {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        };
        let devices = match self.verifier().await {
            Ok(devices) => devices,
            Err(error) => return refusal(error),
        };
        let now_ms = self.now_ms();
        let mut locked = match self.store.lock_one(space, now_ms).await {
            Ok(locked) => locked,
            Err(error) => return refusal(error),
        };
        let loaded = match loaded_under_lock(&self.store, &mut locked, &devices).await {
            Ok(loaded) => loaded,
            Err(error) => return refusal(error),
        };
        let LoadedDecision { authority, graph } = loaded;
        // `UpdateTopicPrompt` executes into a prompt book this schema has no table for
        // (#80 item 4). Recording the decision without the text would claim an effect
        // that did not land, so it is refused until a prompt record exists.
        if let Some(record) = authority.authority.engine().proposal(&decision.proposal)
            && let passband_proto::ProposedAction::UpdateTopicPrompt { .. } = record.payload.action
        {
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        }
        // Decide on the held execution op *without* consuming it. Any member can
        // send a `ProposalDecision` naming an open proposal, and a refused one
        // used to remove the approver's held op before authority was checked —
        // so one bogus frame from an ungranted member could block the real
        // approval indefinitely. Peek here, verify authority first, and only take
        // the op once the decision has actually committed (or is at least
        // authorized and about to run in this one-lock transaction).
        //
        // Only an `Approve` executes the held op; a `Dismiss` runs without it and
        // clears the hold on commit, so a hold left behind for a proposal that
        // was dismissed cannot block the dismissal forever.
        let held = self
            .pending_naming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(space, decision.proposal))
            .cloned();
        let had_held = held.is_some();
        let approving = matches!(decision.decision, Decision::Approve);
        let execution = match held {
            Some(op) if approving => match VerifiedNamingOp::verified(&op, &devices) {
                Ok(verified_op) => Some(verified_op),
                Err(error) => return refusal(error),
            },
            _ => None,
        };
        // Refuse an unauthorized or self-approving decision before it can touch
        // the held op. `decide` runs the same checks again under this lock; this
        // is the cheap pre-check that keeps a refused decision side-effect free.
        if let Some(record) = authority.authority.engine().proposal(&decision.proposal)
            && let Err(error) = authority.authority.engine().check_approval_authority(
                record,
                verified.wire().envelope.author,
                now_ms,
                authority.authority.grants(),
                &graph,
            )
        {
            return proposal_refusal(error);
        }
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
            &authority,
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
            base: authority.cursor,
        };
        match self.store.commit_decision_in(locked, &commit).await {
            Ok(ack) => {
                // The decision that consumed the held op has committed: drop it
                // now, not before. A refused decision above leaves the approver's
                // op in place for the real approval.
                // A committed approval consumed it; a committed dismissal makes it
                // dead, since the proposal can never be approved.
                if had_held {
                    self.pending_naming
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&(space, decision.proposal));
                }
                self.announce(space).await;
                Reaction::one_verdict(
                    space,
                    passband_proto::WriteTag::Node,
                    verified.node_id(),
                    Some(ack.decision_seq),
                    ack.governance_head,
                )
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
        let devices = match self.verifier().await {
            Ok(devices) => devices,
            Err(error) => return refusal(error),
        };
        let now_ms = self.now_ms();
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
        // Scoped so the borrow-checker-visible lifetime of `verifier` and
        // `evidence` ends before the `await` below: `NodeVerifier` holds `&dyn`
        // references with no `Sync` bound, so a value held across an `await`
        // would make this future non-`Send`.
        {
            let Some(record) = loaded.authority.engine().proposal(&proposal) else {
                return Reaction::refuse(RefusalCode::UnknownNode { node_id: proposal });
            };
            // The approval authority, by the engine's own rule so the two cannot drift.
            let verifier = NodeVerifier::with_admission(&devices, loaded.authority.evidence());
            let evidence = loaded.authority.evidence_for(
                &devices,
                &verifier,
                loaded.authority.evidence(),
                now_ms,
            );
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
        }
        self.pending_naming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((space, proposal), op.record().clone());
        let head = match self.head_of(space).await {
            Ok(head) => head,
            Err(error) => return refusal(error),
        };
        Reaction::one_verdict(
            space,
            passband_proto::WriteTag::NamingOp,
            passband_proto::NodeId(*op.record().op_id),
            None,
            head,
        )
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
    /// addressed to that Space alone, and a revocation — which names no Space — is
    /// addressed to every Space this session reads, which is the only membership
    /// view this Hub has.
    ///
    /// # All or nothing, under one lock set
    ///
    /// The frame is **one** write from the client's point of view, so it is one
    /// write here too. Every target Space is locked first, in ascending `SpaceId`
    /// order ([`crate::store::HubStore::lock_spaces`]); then each renders its verdict
    /// against the authority it holds **under that lock**
    /// ([`Self::admit_record_in_space`] admits into memory and writes nothing); and
    /// only when all of them admit is the record appended to every one — still under
    /// the same locks, so nothing can be revoked between the last verdict and the
    /// first append. One refusal refuses the frame and stores nothing anywhere.
    ///
    /// That is the rule RFC 002 §2.5.4 actually needs. A revocation that lands in
    /// one Space and not another is the asymmetric state the section exists to
    /// prevent; an earlier form of this function produced it while answering
    /// `Reaction::default()`, so the client could not even learn the record was
    /// missing, and a later one still allowed a concurrent grant to be revoked
    /// between the verdict and the append. Partial success is not success, and a
    /// verdict that is not bound to the state it writes to is not a verdict.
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
        let devices = match self.verifier().await {
            Ok(devices) => devices,
            Err(error) => return refusal(error),
        };
        let now_ms = self.now_ms();
        // Every target Space's lock, held for the whole verdict-then-append pass, and
        // stamped with the one `now_ms` this frame is judged at.
        let mut locked = match self.store.lock_spaces_at(&targets, now_ms).await {
            Ok(locked) => locked,
            Err(error) => return refusal(error),
        };
        // Phase one: every Space renders its verdict against the state it holds under
        // its lock, and writes nothing (`admit_record_in_space` stops before the
        // append). The cursor each verdict was taken at is the one the append below
        // re-checks, so a writer that slipped in could not have — these locks are
        // held.
        let mut bases = Vec::with_capacity(locked.len());
        for space in &mut locked {
            bases.push(space.base());
            if let Err(reaction) = self
                .admit_record_in_space(space, record, submitter, &devices, now_ms)
                .await
            {
                return reaction;
            }
        }
        // Phase two: every Space admitted it, so append to each. Nothing here can
        // refuse on authority — that was decided above, under these locks — so the
        // only failure left is the store's, and `record_event` is idempotent on the
        // record's digest. Dropping the locks instead of committing rolls back
        // whatever had already been appended, so even that failure leaves no partial
        // frame behind.
        let mut places = Vec::with_capacity(locked.len());
        for (space, base) in locked.iter_mut().zip(bases) {
            match space.append_record(record, base).await {
                Ok(seq) => places.push(passband_proto::WrittenSpace {
                    space_id: space.space(),
                    seq: Some(seq),
                    governance_head: space.head(),
                }),
                Err(error) => return refusal(error),
            }
        }
        for space in locked {
            if let Err(error) = space.commit().await {
                return refusal(error);
            }
        }
        for place in &places {
            self.announce(place.space_id).await;
        }
        Reaction::verdict(passband_proto::WriteVerdict {
            tag: passband_proto::WriteTag::Record,
            target_id: passband_proto::record_id(record),
            spaces: places,
        })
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

    /// Renders one record's verdict for one Space, under that Space's lock, writing
    /// nothing.
    ///
    /// Deliberately split from the append: a caller locks every target Space, asks
    /// each in turn, and only refuses or appends once all of them have answered (see
    /// [`Self::dispatch_record`]), so one refusal leaves no partial record behind and
    /// no concurrent writer can slip between a verdict and its append.
    async fn admit_record_in_space(
        &self,
        space: &mut crate::store::LockedSpace,
        record: &SignedRecord,
        submitter: passband_proto::PrincipalId,
        devices: &Verified,
        now_ms: i64,
    ) -> Result<(), Reaction> {
        let space_id = space.space();
        let mut authority = space
            .authority(&self.store, devices)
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
            authority
                .require(
                    submitter,
                    &CapabilityScope::Space { id: space_id },
                    Capability::ManageCapabilities,
                    now_ms,
                )
                .map_err(Reaction::refuse)?;
        }
        let evidence = authority.evidence().clone();
        // The seq this record is about to occupy, so its own position is part of the
        // evidence a later record is judged against. Admission already rejects a
        // duplicate record, so a re-sent frame is a verdict here and a no-op append
        // there — it cannot occupy a second position.
        let seq = space.base().seq + 1;
        authority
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
        let devices = match self.verifier().await {
            Ok(devices) => devices,
            Err(error) => return refusal(error),
        };
        // The signature first: an op nobody signed is not a request, whatever it says.
        let verified = match VerifiedNamingOp::verified(op, &devices) {
            Ok(verified) => verified,
            Err(error) => return refusal(error),
        };
        if let Some(proposal) = op.proposal_ref {
            return self.hold_execution(space, &verified, proposal).await;
        }
        let now_ms = self.now_ms();
        // A direct naming op is a write, so its capability check and the plan it
        // justifies have to run under the Space lock: a grant that removes the
        // capability could otherwise commit between the check and `apply_naming`, and
        // the op would land on a prefix that refuses it. `apply_naming` re-checks the
        // same cursor inside this transaction.
        let mut locked = match self.store.lock_one(space, now_ms).await {
            Ok(locked) => locked,
            Err(error) => return refusal(error),
        };
        let authority = match locked.authority(&self.store, &devices).await {
            Ok(authority) => authority,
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
        if let Err(code) = authority.require(op.actor, &scope, capability, now_ms) {
            return Reaction::refuse(code);
        }
        let graph = match locked.state().await {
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
            if let Err(code) = authority.require(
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
            base: locked.base(),
            op_id: *op.op_id,
            refs,
        };
        // `apply_naming_in` runs the same checks and the same writes on this very
        // write, so its cursor check is the one the capability check above was taken
        // at — nothing can be revoked between them.
        match self
            .store
            .apply_naming_in(space, &plan, &verified, Some(locked))
            .await
        {
            Ok(ack) => {
                self.announce(space).await;
                Reaction::one_verdict(
                    space,
                    passband_proto::WriteTag::NamingOp,
                    passband_proto::NodeId(*op.op_id),
                    Some(ack.seq),
                    ack.governance_head,
                )
            },
            Err(error) => refusal(error),
        }
    }

    /// Appends a verified node and wakes the Space's ordered reader.
    #[expect(dead_code, reason = "kept for a caller that has no cursor to bind to")]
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

/// The authority and Layer 2 graph of a Space, both read through a lock the caller
/// already holds.
///
/// The point of taking the lock first is that these two reads and the write that
/// follows describe one prefix: there is no window for a naming write to land
/// between the graph the plan was derived from and the cursor the commit checks.
/// The cursor returned is the lock's own base
/// ([`crate::store::LockedSpace::base`]), read under the lock itself, so
/// `commit_decision_in` verifies exactly the prefix these reads saw.
async fn loaded_under_lock(
    store: &crate::store::HubStore,
    locked: &mut crate::store::LockedSpace,
    devices: &Verified,
) -> Result<LoadedDecision, StoreError> {
    let authority = locked.authority(store, devices).await?;
    let graph = locked.state().await?;
    Ok(LoadedDecision {
        authority: LoadedAuthority {
            authority,
            cursor: locked.base(),
        },
        graph,
    })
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
