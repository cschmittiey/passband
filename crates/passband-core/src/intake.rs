//! Verified intake (#191): every Hub-sent frame passes a verifier before the
//! cache stores it or advances a cursor.
//!
//! RFC 001 §3.6 and RFC 002 §2.5.2 say a client must not have to trust the Hub
//! for authorship. This module is that check, and it is the only way to build
//! the values [`crate::SpaceCache::ingest_node`],
//! [`crate::SpaceCache::ingest_naming_op`] and [`crate::sync::apply_log`] take:
//!
//! * [`Verified<T>`] has a private field and no public constructor, so a frame
//!   that did not pass [`IntakeVerifier`] cannot reach the store.
//! * [`IntakeVerifier::verify_node`] checks the payload commitment
//!   (`payload_digest`/`payload_len`), the envelope's own invariants, the
//!   author's certified device at `authored_at_ms` (expiry and forward-only
//!   revocation, RFC 002 §2.5.3–§2.5.4) and the `passband:v1:node` signature.
//! * [`IntakeVerifier::verify_naming_op`] checks `op_id` against the signed
//!   content, the actor's device at `authored_at_ms`, the
//!   `passband:v1:naming-op` signature, and — as the same function replayed by
//!   the Hub — that the actor holds the capability the op costs, taking it
//!   from the Space's grant book or from an approved Proposal's pairing
//!   (`REQ-DAG-13`, RFC 005 §2.1, §2.2).
//! * [`IntakeVerifier::verify_record`] handles the ordered authority records of
//!   RFC 002 §2.5.8: a `KeyLogEntry` extends the principal's key log in order
//!   and is replayed as a whole chain (a fork or a gap is refused), a
//!   `CapabilityGrant` must be issued by a steward or a holder of
//!   `ManageCapabilities`, a `DelegationCert`/`DelegationRevoke` is retained and
//!   applied (a revoked certificate refuses the nodes delegated under it), and
//!   a `GovernanceApproval` is retained so a chain advance split across batches
//!   can complete.
//!
//! # Stream evidence
//!
//! A revoked device's record stamped *before* the revocation is admissible only
//! when the record sits earlier than the revocation in the same `(space, epoch)`
//! ordered stream (RFC 002 §2.5.4 rule 2). The client holds such a stream, so
//! [`Admission`] records the position every admitted object occupies and the
//! position of every revocation, all scoped to one `(space, epoch)` pair;
//! [`Admission::admitted_before_revocation`] answers from those two positions
//! and defaults to `false`.
//!
//! A path with **no** stream evidence (a legacy seq-less frontier, a
//! cursorless archive replay) takes RFC 002 §2.5.4's explicit fallback: rule 1
//! alone, accepting a record stamped before the cutoff on its timestamp. A
//! stream with positions never uses that fallback, and a stream whose epoch
//! differs from the evidence's epoch treats the evidence as absent.

use std::collections::BTreeMap;

use passband_crypto::{
    AdmissionView, CryptoError, IdentityState, KeyLogEntry, KeyLogOp,
    KeyLogResolver, NodeVerifier, PrincipalKeyLog, authorize_device_at, replay_key_log_entries,
    verify_delegation_revoke_signature, verify_handle_claim,
    verify_operator_attestation, verify_signed_object,
};
use passband_proto::{
    Capability, CapabilityScope, DelegationCert, DelegationId, NodeId,
    NamingOpKind, NodeKind, PrincipalId, SignedNamingOp, SignedRecord, SpaceId,
    TopicId, WireNode, node_id,
};

use crate::Ingest;
use crate::authority::{
    Delegations, GovernanceState, GrantAdmission, Grants, governance_payload, refused,
    verify_cert_for_space,
};
use crate::error::CoreError;

/// A value that passed [`IntakeVerifier`]'s checks.
///
/// The inner value is private and there is no public constructor: the only way
/// to obtain one is a verifying method on [`IntakeVerifier`], which is what
/// makes "every ingestion path verifies before it stores" a property of the
/// type system rather than a rule someone has to remember.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified<T> {
    value: T,
}

impl<T> Verified<T> {
    /// The verified value.
    #[must_use]
    pub const fn get(&self) -> &T {
        &self.value
    }

    /// Consumes the wrapper, returning the verified value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.value
    }

    /// Wraps an object **this device just signed itself** (a queued draft the
    /// Hub acknowledged, or a naming op produced by the local signer).
    ///
    /// Crate-private on purpose: a shell or transport has no way to call it, so
    /// every value that came from a Hub must still pass [`IntakeVerifier`].
    /// The signature here was produced in this same call by the local
    /// [`crate::NodeSigner`], so there is no remote author to check.
    pub(crate) const fn locally_signed(value: T) -> Self {
        Self { value }
    }
}

/// The stream an admission position belongs to (RFC 002 §2.5.4: evidence is
/// per `(space_id, epoch)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamScope {
    /// The Space whose stream carries the evidence.
    pub space: SpaceId,
    /// The stream epoch (`spaces.current_epoch` on the Hub, RFC 003 §2.3).
    pub epoch: u64,
}

/// Who was admitted where in one `(space, epoch)` ordered stream
/// (RFC 002 §2.5.4 rule 2).
///
/// `admitted` maps a signer at its own timestamp to the lowest stream position
/// that admitted it; `revoked` maps a signer to the lowest stream position that
/// carried a revocation for it. Both keep the earliest position, so a re-upload
/// at a later position can never make an object look newer than the first copy
/// did. Evidence from one epoch never answers for another: a failover mints a
/// fresh epoch whose `seq` values count from a new start, so mixing them would
/// compare unrelated numbers.
#[derive(Debug, Clone, Default)]
pub struct Admission {
    scope: Option<StreamScope>,
    admitted: BTreeMap<(PrincipalId, u32, i64), u64>,
    revoked: BTreeMap<(PrincipalId, u32), u64>,
    /// `NodeId` → `authored_at_ms` for governance nodes, so an approval naming
    /// one can be checked at its device window.
    governance_times: BTreeMap<NodeId, i64>,
}

impl Admission {
    /// An admission view bound to `(space, epoch)`.
    #[must_use]
    pub fn for_stream(space: SpaceId, epoch: u64) -> Self {
        Self {
            scope: Some(StreamScope { space, epoch }),
            ..Self::default()
        }
    }

    /// The stream this evidence belongs to, when one is set.
    #[must_use]
    pub const fn scope(&self) -> Option<StreamScope> {
        self.scope
    }

    /// Re-binds this evidence to `(space, epoch)`; an epoch change discards
    /// the old positions because they count in the old stream.
    pub fn rebind(&mut self, space: SpaceId, epoch: u64) {
        let next = Some(StreamScope { space, epoch });
        if self.scope != next {
            self.admitted.clear();
            self.revoked.clear();
            self.scope = next;
        }
    }

    /// Records that `seq` admitted an object signed by `(signer, device_seq)` at
    /// `authored_at_ms`.
    pub fn admit(&mut self, signer: PrincipalId, device_seq: u32, authored_at_ms: i64, seq: u64) {
        let slot = self
            .admitted
            .entry((signer, device_seq, authored_at_ms))
            .or_insert(seq);
        *slot = (*slot).min(seq);
    }

    /// Records that `seq` carried a revocation for `(signer, device_seq)`.
    pub fn revoke(&mut self, signer: PrincipalId, device_seq: u32, seq: u64) {
        let slot = self.revoked.entry((signer, device_seq)).or_insert(seq);
        *slot = (*slot).min(seq);
    }

    /// Records a governance node's `authored_at_ms`.
    pub fn note_governance(&mut self, node: NodeId, authored_at_ms: i64) {
        self.governance_times.insert(node, authored_at_ms);
    }

    /// Whether any position is recorded at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.admitted.is_empty() && self.revoked.is_empty()
    }

    /// The admitted objects and revocations as stored rows.
    #[must_use]
    pub fn admitted_rows(&self) -> Vec<(PrincipalId, u32, i64, u64)> {
        self.admitted
            .iter()
            .map(|((principal, device_seq, at_ms), seq)| (*principal, *device_seq, *at_ms, *seq))
            .collect()
    }

    /// The revocations as stored rows.
    #[must_use]
    pub fn revoked_rows(&self) -> Vec<(PrincipalId, u32, u64)> {
        self.revoked
            .iter()
            .map(|((principal, device_seq), seq)| (*principal, *device_seq, *seq))
            .collect()
    }

    /// Builds an admission view from stored rows, bound to `(space, epoch)`.
    #[must_use]
    pub fn from_rows(
        space: SpaceId,
        epoch: u64,
        admitted: BTreeMap<(PrincipalId, u32, i64), u64>,
        revoked: BTreeMap<(PrincipalId, u32), u64>,
    ) -> Self {
        Self {
            scope: Some(StreamScope { space, epoch }),
            admitted,
            revoked,
            governance_times: BTreeMap::new(),
        }
    }
}

impl AdmissionView for Admission {
    /// `true` only when the exact object sits earlier than the earliest
    /// revocation for its signer. A lookup miss is `false`: no evidence is a
    /// refusal under rule 2 of §2.5.4, never an assumption of innocence.
    fn admitted_before_revocation(
        &self,
        principal: &PrincipalId,
        device_seq: u32,
        authored_at_ms: i64,
    ) -> bool {
        let Some(admitted) = self.admitted.get(&(*principal, device_seq, authored_at_ms)) else {
            return false;
        };
        self.revoked
            .get(&(*principal, device_seq))
            .is_some_and(|revoked| admitted < revoked)
    }
}

/// A verified `CapabilityGrant` the verifier admitted into the grant book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedGrant {
    /// The grant itself.
    pub grant: passband_proto::CapabilityGrant,
    /// Whether it became effective or was superseded by a newer one.
    pub admission: GrantAdmission,
}

/// The verifier one apply pass runs frames through.
///
/// Created for one Space, loaded from what the cache already holds
/// ([`IntakeVerifier::load`]), and committed back in the same savepoint as the
/// frames it verified ([`IntakeVerifier::commit`]). It owns its key-log,
/// evidence and authority state, so the cache borrow is free for the writes
/// that follow.
pub struct IntakeVerifier {
    space: SpaceId,
    /// The epoch the frames of this pass come from, when known.
    epoch: Option<u64>,
    entries: BTreeMap<PrincipalId, Vec<KeyLogEntry>>,
    states: BTreeMap<PrincipalId, IdentityState>,
    admission: Admission,
    /// The Space's governance chain and retained approvals (RFC 002 §4).
    governance: GovernanceState,
    /// The Space's effective capability grants (RFC 005 §2.1).
    grants: Grants,
    /// Delegation certificates and revocations (RFC 002 §2.5.5).
    delegations: Delegations,
    /// principals whose log changed in this pass and must be written back.
    changed: Vec<PrincipalId>,
    /// Whether a real stream position exists for the frames of this pass. A
    /// cursorless archive has none, so its frames are never used as evidence
    /// and it takes RFC 002 §2.5.4's rule-1-only fallback.
    has_stream: bool,
    /// Whether the admission view has changed in this pass.
    evidence_changed: bool,
    /// Whether the grant book changed and must be written back.
    grants_changed: bool,
    /// Whether delegation state changed and must be written back.
    delegations_changed: bool,
    /// Whether governance state changed and must be written back.
    governance_changed: bool,
    /// Grants admitted in this pass, in stream order (for tests and reports).
    admitted_grants: Vec<AdmittedGrant>,
    /// Cached per-topic home lookup for `Edit`/`Redact`/`Moderate` scope.
    /// Purely a read view of the cache as of the last load.
    targets: BTreeMap<NodeId, TopicId>,
    /// The author of each node the cache already holds (for Edit/Redact
    /// authorship), filled by the caller or from the cache.
    authors: BTreeMap<NodeId, PrincipalId>,
}

impl IntakeVerifier {
    /// A verifier with no key logs and no evidence, for a Space whose cache is
    /// empty (or whose key logs are supplied by the caller).
    #[must_use]
    pub fn empty(space: SpaceId) -> Self {
        Self {
            space,
            epoch: None,
            entries: BTreeMap::new(),
            states: BTreeMap::new(),
            admission: Admission::default(),
            governance: GovernanceState::default(),
            grants: Grants::new(space, []),
            delegations: Delegations::default(),
            changed: Vec::new(),
            has_stream: false,
            evidence_changed: false,
            grants_changed: false,
            delegations_changed: false,
            governance_changed: false,
            admitted_grants: Vec::new(),
            targets: BTreeMap::new(),
            authors: BTreeMap::new(),
        }
    }

    /// Loads the Space's key logs, stream evidence and authority state from the
    /// cache.
    ///
    /// # Errors
    /// [`CoreError::Corrupt`] when a stored key log no longer replays, or
    /// [`CoreError::Sqlite`] when the cache cannot be read.
    pub fn load(cache: &crate::SpaceCache, space: SpaceId) -> Result<Self, CoreError> {
        let mut verifier = Self::empty(space);
        for (principal, entries) in cache.stored_key_logs()? {
            let state = replay_key_log_entries(&entries).map_err(|error| {
                CoreError::Corrupt(format!(
                    "stored key log for {principal} no longer replays: {error}"
                ))
            })?;
            if state.principal_id() != principal {
                return Err(CoreError::Corrupt(format!(
                    "stored key log for {principal} belongs to {}",
                    state.principal_id()
                )));
            }
            verifier.entries.insert(principal, entries);
            verifier.states.insert(principal, state);
        }
        verifier.admission = cache.stored_admission(space)?;
        verifier.epoch = verifier.admission.scope().map(|scope| scope.epoch);
        verifier.governance = cache.stored_governance(space)?;
        verifier.grants = cache.stored_grants(space, &verifier.governance)?;
        verifier.delegations = cache.stored_delegations(space)?;
        for (node, topic) in cache.node_homes(space)? {
            verifier.targets.insert(node, topic);
        }
        for (node, author) in cache.node_authors(space)? {
            verifier.authors.insert(node, author);
        }
        Ok(verifier)
    }

    /// The Space this verifier is checking.
    #[must_use]
    pub const fn space(&self) -> SpaceId {
        self.space
    }

    /// The epoch the pass's frames belong to, when known.
    #[must_use]
    pub const fn epoch(&self) -> Option<u64> {
        self.epoch
    }

    /// Tells the verifier whether the frames it will see carry real stream
    /// positions, and which epoch those positions count in.
    ///
    /// With positions, every admitted object is recorded against `(space,
    /// epoch)` and rule 2 of RFC 002 §2.5.4 applies. Without them the verifier
    /// takes the RFC's rule-1-only fallback, which is the honest answer for a
    /// cursorless archive and a legacy seq-less frontier reply.
    pub fn set_stream_evidence(&mut self, enabled: bool) {
        self.has_stream = enabled;
        if !enabled {
            self.admission = Admission::default();
        }
    }

    /// Binds the pass to one stream epoch. A different epoch discards the
    /// stored positions (they count in the old stream), keeping rule 2 closed
    /// rather than comparing `seq` values from two unrelated counters.
    pub fn set_epoch(&mut self, epoch: u64) {
        self.epoch = Some(epoch);
        self.admission.rebind(self.space, epoch);
    }

    /// Kept for callers that explicitly want RFC 002 §2.5.4's evidence-free
    /// rule-1 fallback. A stream-ordered client must not use this; the fallback
    /// is now automatic for a pass with no stream positions.
    pub fn allow_evidence_free(&mut self) {
        self.has_stream = false;
        self.admission = Admission::default();
    }

    /// Whether this pass is using the rule-1-only fallback (no positions).
    #[must_use]
    pub const fn is_evidence_free(&self) -> bool {
        !self.has_stream
    }

    /// The admission view the device checks use: the stream evidence when this
    /// pass has positions, and `RuleOneOnly` (rule 1 alone) when it has none.
    fn admission_view(&self) -> &dyn AdmissionView {
        if self.has_stream {
            &self.admission
        } else {
            &passband_crypto::RuleOneOnly
        }
    }

    /// Adds a key log obtained out of band (a key-log response, a seed, or the
    /// local device's own log) so the principals it certifies can be verified.
    ///
    /// The log is replayed whole (RFC 002 §2.5.3): a broken chain, an ineligible
    /// key or an invalid signature refuses it, never a prefix.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] when the log does not replay, does not belong
    /// to its own genesis principal, or forks or rolls back a log already held.
    pub fn install_key_log(&mut self, log: &PrincipalKeyLog) -> Result<PrincipalId, CoreError> {
        let state = replay_key_log_entries(log.entries())
            .map_err(|error| CoreError::Unverified(format!("key log does not replay: {error}")))?;
        let principal = state.principal_id();
        if principal != log.principal_id() {
            return Err(CoreError::Unverified(format!(
                "key log claims {} but its genesis derives {principal}",
                log.principal_id()
            )));
        }
        self.merge_log(principal, log.entries().to_vec())?;
        Ok(principal)
    }

    /// Merges one principal's signed entries into what is held, refusing a
    /// divergence (RFC 002 §2.5.3: never pick a branch by arrival order).
    fn merge_log(
        &mut self,
        principal: PrincipalId,
        entries: Vec<KeyLogEntry>,
    ) -> Result<(), CoreError> {
        let Some(held) = self.entries.get(&principal) else {
            if entries.first().is_none_or(|entry| entry.log_seq != 0) {
                return Err(CoreError::Unverified(format!(
                    "the first key-log entry for {principal} is not genesis"
                )));
            }
            let state = replay_key_log_entries(&entries).map_err(|error| {
                CoreError::Unverified(format!("key log for {principal} does not replay: {error}"))
            })?;
            if state.principal_id() != principal {
                return Err(CoreError::Unverified(format!(
                    "key log for {principal} derives another principal"
                )));
            }
            self.entries.insert(principal, entries);
            self.states.insert(principal, state);
            if !self.changed.contains(&principal) {
                self.changed.push(principal);
            }
            return Ok(());
        };
        for (index, entry) in entries.iter().enumerate() {
            let Some(existing) = held.get(index) else {
                break;
            };
            if existing.entry_digest() != entry.entry_digest() {
                return Err(CoreError::Unverified(format!(
                    "key log for {principal} forks at log_seq {index}"
                )));
            }
        }
        if entries.len() < held.len() {
            return Err(CoreError::Unverified(format!(
                "key log for {principal} rolls back from log_seq {} to {}",
                held.len().saturating_sub(1),
                entries.len().saturating_sub(1)
            )));
        }
        if entries.len() == held.len() {
            return Ok(());
        }
        let longer = replay_key_log_entries(&entries).map_err(|error| {
            CoreError::Unverified(format!(
                "extended key log for {principal} does not replay: {error}"
            ))
        })?;
        if longer.principal_id() != principal {
            return Err(CoreError::Unverified(format!(
                "extended key log for {principal} derives another principal"
            )));
        }
        self.entries.insert(principal, entries);
        self.states.insert(principal, longer);
        if !self.changed.contains(&principal) {
            self.changed.push(principal);
        }
        Ok(())
    }

    fn resolver(&self) -> KeyLogResolver<'_> {
        KeyLogResolver(&self.states)
    }

    /// Whether a principal's replayed identity is held.
    #[must_use]
    pub fn knows(&self, principal: &PrincipalId) -> bool {
        self.states.contains_key(principal)
    }

    /// The governance state held (chain head, retained approvals).
    #[must_use]
    pub const fn governance(&self) -> &GovernanceState {
        &self.governance
    }

    /// Re-walks the governance chain and any pending link whose approvals now
    /// reach the prior keyset's threshold, advancing the head when a successor
    /// (or the anchor) can be verified (RFC 002 §4).
    ///
    /// This is what lets a governance node, its approvals split across batches,
    /// and an approval arriving later still advance the chain: both halves are
    /// retained in [`GovernanceState`], and this runs at the end of each pass.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] when a link that appears ready does not verify.
    pub fn advance_governance_chain(&mut self, space: SpaceId) -> Result<(), CoreError> {
        let mut advanced = false;
        // Anchor: a pending governance node whose NodeId is the SpaceId, in the
        // all-zero sentinel Space with no parents.
        if self.governance.chain.is_empty() {
            let anchor = self
                .governance
                .pending
                .iter()
                .find(|(id, wire)| {
                    id.0 == space.0
                        && wire.envelope.space_id == SpaceId([0; 32])
                        && wire.envelope.parents.is_empty()
                })
                .map(|(id, _)| *id);
            if let Some(id) = anchor {
                let wire = self.governance.pending.remove(&id).expect("just found");
                let approvals = self
                    .governance
                    .approvals
                    .get(&id)
                    .cloned()
                    .unwrap_or_default();
                let entry = crate::authority::GovernanceChainEntry { wire, approvals };
                let state = crate::authority::verify_governance_chain(
                    space,
                    std::slice::from_ref(&entry),
                    &self.states,
                    self.admission_view(),
                )?;
                self.governance.chain = state.chain;
                advanced = true;
            }
        }
        // Successors: each parented on the current head. Walk until nothing
        // more can advance; a successor whose approvals are short stays pending
        // and is retried next pass.
        loop {
            if !advanced && self.governance.chain.is_empty() {
                break;
            }
            let Some(head_id) = self.governance.head_id() else {
                break;
            };
            let next = self
                .governance
                .pending
                .iter()
                .find(|(_, wire)| {
                    wire.envelope.space_id == space
                        && wire.envelope.parents.as_slice() == [head_id]
                })
                .map(|(id, _)| *id);
            let Some(next_id) = next else {
                break;
            };
            let wire = self.governance.pending.get(&next_id).cloned().expect("just found");
            let approvals = self
                .governance
                .approvals
                .get(&next_id)
                .cloned()
                .unwrap_or_default();
            let prior = self
                .governance
                .chain
                .last()
                .map(|entry| crate::authority::governance_payload(&entry.wire))
                .transpose()?
                .expect("chain has a head");
            let current_head_wire = self
                .governance
                .chain
                .last()
                .map(|entry| entry.wire.clone())
                .expect("chain has a head");
            let mut entries: Vec<crate::authority::GovernanceChainEntry> =
                self.governance.chain.clone();
            entries.push(crate::authority::GovernanceChainEntry {
                wire: wire.clone(),
                approvals,
            });
            match crate::authority::verify_governance_chain(
                space,
                &entries,
                &self.states,
                self.admission_view(),
            ) {
                Ok(state) => {
                    let _ = (prior, current_head_wire);
                    self.governance.pending.remove(&next_id);
                    self.governance.chain = state.chain;
                    advanced = true;
                },
                // Not enough approvals yet: keep it pending for a later pass.
                Err(_) => break,
            }
        }
        if advanced {
            let governors = self.governance.governors();
            self.grants.set_governors(governors);
            self.governance_changed = true;
        }
        Ok(())
    }

    /// The grant book held.
    #[must_use]
    pub const fn grants(&self) -> &Grants {
        &self.grants
    }

    /// The delegation state held.
    #[must_use]
    pub const fn delegations(&self) -> &Delegations {
        &self.delegations
    }

    /// Grants admitted during this pass, in stream order.
    #[must_use]
    pub fn admitted_grants(&self) -> &[AdmittedGrant] {
        &self.admitted_grants
    }

    /// Installs a verified governance chain (the anchor plus any successors
    /// whose approvals reach quorum), validates it from the anchor forward, and
    /// re-roots the grant book's governors at the new head.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] naming the rule that refused the chain.
    pub fn install_governance_chain(
        &mut self,
        entries: &[crate::authority::GovernanceChainEntry],
    ) -> Result<(), CoreError> {
        let state = crate::authority::verify_governance_chain(
            self.space,
            entries,
            &self.states,
            self.admission_view(),
        )?;
        let governors = state.governors();
        self.governance = state;
        self.grants.set_governors(governors);
        self.governance_changed = true;
        Ok(())
    }

    /// Records a governance node's own authored time and payload so a later
    /// `GovernanceApproval` for it can be checked, and a later chain advance
    /// verified (RFC 002 §4).
    ///
    /// # Errors
    /// [`CoreError::Unverified`] when the node is not a well-formed governance
    /// node.
    pub fn note_governance_node(&mut self, wire: &WireNode) -> Result<(), CoreError> {
        let payload = governance_payload(wire)?;
        let id = node_id(&wire.envelope);
        self.governance.times.insert(id, wire.envelope.authored_at_ms);
        // A single governance node seen in the stream may already be the anchor
        // or may be an isolated node whose chain we cannot establish on its own.
        // Keep it for approval checks either way; the chain itself is installed
        // explicitly (frontier/import) or advanced incrementally below.
        let _ = payload;
        self.governance_changed = true;
        Ok(())
    }

    /// Verifies one Hub-sent node: payload commitment, envelope invariants,
    /// device authorization at `authored_at_ms`, the `passband:v1:node`
    /// signature, and the authority checks the node kind requires — a
    /// `Governance` node must be a well-formed chain link (it never mutates the
    /// keyset on its own), and a delegated node (`on_behalf_of`) must sit
    /// under a held, unrevoked delegation certificate.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] naming the rule that refused it.
    // r[impl req-cry-01]
    pub fn verify_node(
        &mut self,
        wire: &WireNode,
        seq: Option<u64>,
    ) -> Result<Verified<WireNode>, CoreError> {
        let envelope = &wire.envelope;
        envelope
            .validate()
            .map_err(|error| CoreError::Unverified(format!("node envelope is invalid: {error}")))?;
        wire.verify_payload()
            .map_err(|error| CoreError::Unverified(format!("node payload mismatch: {error}")))?;
        let devices = self.resolver();
        let verifier = NodeVerifier::with_admission(&devices, self.admission_view());
        let device = verifier
            .authorize_device(envelope)
            .map_err(|error| self.refuse("node", error))?;
        verify_signed_object(&device.signer, envelope, &envelope.signature)
            .map_err(|error| self.refuse("node", error))?;
        if envelope.kind == NodeKind::Governance {
            // A governance node carries authority only through the verified
            // chain (RFC 002 §4). Validate its payload shape here so a malformed
            // one cannot be stored and later read as policy; the head moves only
            // through `advance_governance_chain`/`install_governance_chain`.
            governance_payload(wire)?;
            self.governance
                .times
                .insert(node_id(envelope), envelope.authored_at_ms);
            self.governance
                .pending
                .entry(node_id(envelope))
                .or_insert_with(|| wire.clone());
            self.governance_changed = true;
        }
        if let Some(seq) = seq.filter(|_| self.has_stream) {
            let preferred = preferred_admit_seq(
                self,
                envelope.author,
                envelope.device_seq,
                envelope.authored_at_ms,
            );
            let seq = preferred.unwrap_or(seq);
            self.admission.admit(
                envelope.author,
                envelope.device_seq,
                envelope.authored_at_ms,
                seq,
            );
            self.evidence_changed = true;
        }
        self.check_node_authority(wire)?;
        Ok(Verified {
            value: wire.clone(),
        })
    }

    /// The capability and authorship rules a node kind requires, the same
    /// rules a Hub's live `Post` path and its `GrantAdmission` apply
    /// (RFC 001 §2.3, RFC 005 §2.1–§2.2; #191 review round 1):
    ///
    /// * `Edit`: only the target's author may submit one (no capability needed
    ///   for the author; anyone else would need `Moderate`, which the Hub refuses
    ///   for `Edit`).
    /// * `Redact`: the target's author, or a holder of `Moderate` in the target's
    ///   topic or the Space.
    /// * `Reaction` → `React`; `Crystallize` → `Crystallize`; `Proposal` →
    ///   `Propose` (held by the proposer: the author, or the `on_behalf_of`
    ///   delegator when present); `Vote`/`ProposalDecision` → `DecideProposals`;
    ///   `Governance` → `ManageCapabilities`; `SystemEvent` → the author's own
    ///   self-event, `Moderate` for moderation notices, `ManageCapabilities` for
    ///   `CapabilityChanged`; everything else (a plain `Message`/`Post`) → `Post`.
    ///
    /// Every capability is judged at the node's own `authored_at_ms`, the time
    /// a client can check deterministically, and its scope is Space scope except
    /// for `Moderate` on `Redact`/`ModRemoved` which is the target's home topic
    /// (a topic scope includes a live Space-level grant).
    fn check_node_authority(&self, wire: &WireNode) -> Result<(), CoreError> {
        use passband_proto::{Capability, CapabilityScope, NodeKind, NodePayload};
        let envelope = &wire.envelope;
        let at_ms = envelope.authored_at_ms;
        let space_scope = CapabilityScope::Space { id: self.space };
        let require = |capability: Capability, scope: &CapabilityScope| -> Result<(), CoreError> {
            if self.grants.holds(envelope.author, scope, capability, at_ms) {
                Ok(())
            } else {
                Err(CoreError::Unverified(format!(
                    "node refused: {} holds no {capability:?} for a {:?} node in {scope:?}",
                    envelope.author, envelope.kind
                )))
            }
        };
        // A node of another Space is not this verifier's to judge; `apply_log`
        // refuses a cross-Space frame before this point.
        if envelope.space_id != self.space {
            return Ok(());
        }
        // The target's home topic, when the target is known, for topic-scoped
        // `Moderate` checks.
        let target_scope = |target: Option<NodeId>| -> CapabilityScope {
            match target.and_then(|id| self.targets.get(&id).copied()) {
                Some(topic_id) => CapabilityScope::Topic {
                    space_id: self.space,
                    topic_id,
                },
                None => CapabilityScope::Space { id: self.space },
            }
        };
        // A `Proposal` may be submitted `on_behalf_of` a delegation: its
        // capability is held by the delegator, and the delegation certificate
        // must be held, live and unrevoked (RFC 005 §2.2).
        let payload = || -> Option<NodePayload> {
            wire.payload
                .as_deref()
                .and_then(|bytes| passband_proto::canonical_decode::<NodePayload>(bytes).ok())
        };
        match envelope.kind {
            NodeKind::Edit => {
                let target = envelope.target.ok_or_else(|| {
                    CoreError::Unverified(format!(
                        "edit {} names no target",
                        node_id(envelope)
                    ))
                })?;
                let Some(owner) = self.authors.get(&target) else {
                    // Unknown target: `ingest_node` refuses it as a missing
                    // parent, which is the exact verdict; not this rule.
                    return Ok(());
                };
                if *owner != envelope.author {
                    return Err(CoreError::Unverified(format!(
                        "node refused: {} may not edit a node authored by {owner}",
                        envelope.author
                    )));
                }
                Ok(())
            },
            NodeKind::Redact => {
                let target = envelope.target.ok_or_else(|| {
                    CoreError::Unverified(format!(
                        "redaction {} names no target",
                        node_id(envelope)
                    ))
                })?;
                let Some(owner) = self.authors.get(&target) else {
                    return Ok(());
                };
                if *owner == envelope.author {
                    return Ok(());
                }
                require(Capability::Moderate, &target_scope(Some(target)))
            },
            NodeKind::Reaction => require(Capability::React, &space_scope),
            NodeKind::Crystallize => require(Capability::Crystallize, &space_scope),
            NodeKind::Vote | NodeKind::ProposalDecision => {
                require(Capability::DecideProposals, &space_scope)
            },
            NodeKind::Governance => require(Capability::ManageCapabilities, &space_scope),
            NodeKind::Proposal => {
                let Some(NodePayload::Proposal(proposal)) = payload() else {
                    return Err(CoreError::Unverified(format!(
                        "proposal {} does not decode as a ProposalPayload",
                        node_id(envelope)
                    )));
                };
                let (proposer, scope) = match &proposal.on_behalf_of {
                    None => (envelope.author, space_scope),
                    Some(reference) => {
                        let cert = self.check_delegation(
                            &reference.cert_id,
                            envelope.author,
                            self.space,
                            at_ms,
                        )?;
                        if cert.delegator != reference.delegator {
                            return Err(CoreError::Unverified(format!(
                                "delegation reference names {} but cert {} delegates for {}",
                                reference.delegator, cert.cert_id, cert.delegator
                            )));
                        }
                        passband_crypto::authorize_delegation(
                            cert,
                            &passband_crypto::DelegatedOperation {
                                delegate: envelope.author,
                                at_ms,
                                action: passband_proto::DelegatedAction::Propose {
                                    action_kind: proposal.action.kind(),
                                },
                                space: Some(proposal.target_space),
                            },
                            self.delegations.revokes(),
                            &self.resolver(),
                            self.admission_view(),
                        )
                        .map_err(|error| refused("delegated proposal", error))?;
                        (
                            reference.delegator,
                            passband_core_scope(self.space, &proposal.action),
                        )
                    },
                };
                if self.grants.holds(proposer, &scope, Capability::Propose, at_ms) {
                    Ok(())
                } else {
                    Err(CoreError::Unverified(format!(
                        "node refused: {proposer} holds no Propose for a Proposal in {scope:?}"
                    )))
                }
            },
            NodeKind::SystemEvent => {
                let Some(NodePayload::SystemEvent(event)) = payload() else {
                    return Err(CoreError::Unverified(format!(
                        "system event {} does not decode as a SystemEventPayload",
                        node_id(envelope)
                    )));
                };
                match system_event_requirement(&event, envelope.author, &self.targets, self.space) {
                    SystemEventNeed::AnyMember => Ok(()),
                    SystemEventNeed::Moderate(scope) => require(Capability::Moderate, &scope),
                    SystemEventNeed::ManageCapabilities => {
                        require(Capability::ManageCapabilities, &space_scope)
                    },
                    SystemEventNeed::Refused(reason) => {
                        Err(CoreError::Unverified(format!("system event refused: {reason}")))
                    },
                }
            },
            _ => require(Capability::Post, &space_scope),
        }
    }

    /// Verifies one delegated record's certificate reference against the held
    /// delegation state: the named `cert_id` must be held, its `delegate` must
    /// be the record's signer, it must be in scope and unexpired at `at_ms`,
    /// and it must not have been revoked before `at_ms` under rule 1/2 of
    /// RFC 002 §2.5.4.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] naming the rule that refused it.
    pub fn check_delegation(
        &self,
        cert_id: &DelegationId,
        signer: PrincipalId,
        space: SpaceId,
        at_ms: i64,
    ) -> Result<&DelegationCert, CoreError> {
        let cert = self.delegations.cert(cert_id).ok_or_else(|| {
            CoreError::Unverified(format!(
                "delegation reference names unknown certificate {cert_id}"
            ))
        })?;
        if cert.delegate != signer {
            return Err(CoreError::Unverified(format!(
                "delegation certificate {cert_id} delegates to {}, not {signer}",
                cert.delegate
            )));
        }
        if cert.space_scope.is_some_and(|pinned| pinned != space) {
            return Err(CoreError::Unverified(format!(
                "delegation certificate {cert_id} is pinned to another Space"
            )));
        }
        if at_ms < cert.issued_at_ms || at_ms >= cert.expires_at_ms {
            return Err(CoreError::Unverified(format!(
                "delegation certificate {cert_id} is not live at {at_ms}"
            )));
        }
        // Rule 1: a record stamped at or after a revocation's cutoff is refused.
        // Rule 2: a record stamped before it needs admission evidence, which the
        // admission view answers from the stream's positions.
        let admission = self.admission_view();
        let devices = self.resolver();
        passband_crypto::check_delegation_revoked(
            cert,
            self.delegations.revokes(),
            &devices,
            admission,
            at_ms,
        )
        .map_err(|error| refused("delegated record", error))?;
        Ok(cert)
    }

    /// The capability a naming op costs (RFC 005 §2.1, RFC 001 §3.3). The same
    /// mapping a Hub's grant gate uses (`passband_hub::seed::capability_for_naming`
    /// / `store::authority_load::naming_capability`) so a client replay and a
    /// Hub verdict can never disagree.
    #[must_use]
    pub fn capability_for_naming(op: &NamingOpKind) -> Capability {
        match op {
            NamingOpKind::CreateTopic { .. } | NamingOpKind::Name { .. } => Capability::NameTopic,
            NamingOpKind::Move { .. } => Capability::MoveRun,
            NamingOpKind::Rename { .. } => Capability::RenameTopic,
            NamingOpKind::Unname { .. } => Capability::UnnameTopic,
        }
    }

    /// The scope a naming op's capability is judged in: `Rename`/`Unname` act on
    /// one topic, so they are judged at topic scope (a topic-scope query
    /// includes a live Space-level grant); the rest at Space scope. Mirrors the
    /// Hub's `naming_scope`.
    #[must_use]
    pub fn scope_for_naming(space: SpaceId, op: &NamingOpKind) -> CapabilityScope {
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

    /// Verifies one Hub-sent naming op: `op_id` against the signed content, the
    /// actor's device at `authored_at_ms`, the `passband:v1:naming-op`
    /// signature, and the authority to perform the op (`REQ-DAG-13`).
    ///
    /// Authority, the same function a Hub's grant gate replays:
    ///
    /// * A `CreateTopic` is a Post's companion (`REQ-DAG-13`, RFC 001 §3.3): it
    ///   costs `Post` in the Space when it is the local root's own companion,
    ///   and otherwise `NameTopic`.
    /// * Every other op costs the capability `capability_for_naming` names in
    ///   the Space (or, when the op names a topic-scoped action that can be
    ///   narrowed, the junction of Space-level and topic-level — here Space
    ///   scope, since a rename/move acts on the Space's own partition).
    /// * An op carrying `proposal_ref` is the approval of an executed Proposal
    ///   (RFC 005 §2.2, §4): it needs **both** `DecideProposals` and the op's
    ///   own capability in the Space, and — because RFC 005 §2.2 forbids a bare
    ///   approval from acting as a proposal's op — it must be checked against
    ///   the proposal itself by the caller that holds one. This layer requires
    ///   `DecideProposals` + the action capability.
    ///
    /// A Space whose governance chain names no steward and whose grant book is
    /// empty authorizes nothing, because nothing was ever granted: this is the
    /// fail-closed direction, and it is what makes "the valid-sync test applies
    /// `CreateTopic` with no grant" a real refusal.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] naming the rule that refused it.
    // r[impl req-dag-13]
    pub fn verify_naming_op(
        &mut self,
        op: &SignedNamingOp,
        seq: Option<u64>,
    ) -> Result<Verified<SignedNamingOp>, CoreError> {
        op.validate()
            .map_err(|error| CoreError::Unverified(format!("naming op is malformed: {error}")))?;
        let devices = self.resolver();
        let device = authorize_device_at(
            &devices,
            self.admission_view(),
            op.actor,
            op.device_seq,
            op.authored_at_ms,
        )
        .map_err(|error| self.refuse("naming op", error))?;
        verify_signed_object(&device.signer, op, &op.signature)
            .map_err(|error| self.refuse("naming op", error))?;
        self.check_naming_authority(op)?;
        if let Some(seq) = seq.filter(|_| self.has_stream) {
            let preferred = preferred_admit_seq(self, op.actor, op.device_seq, op.authored_at_ms);
            let seq = preferred.unwrap_or(seq);
            self.admission
                .admit(op.actor, op.device_seq, op.authored_at_ms, seq);
            self.evidence_changed = true;
        }
        Ok(Verified { value: op.clone() })
    }

    /// The capability gate for a verified naming op (RFC 001 §3.6, RFC 005
    /// §2.1–§2.2).
    ///
    /// The same rule a Hub's own gate applies to a direct op: the capability
    /// the op costs, in the op's scope, held at the op's own `authored_at_ms`.
    /// An op carrying `proposal_ref` is the approval of an executed Proposal
    /// (RFC 005 §2.2): it also needs `DecideProposals`, and the caller holding
    /// the proposal is what checks it names that proposal's action.
    fn check_naming_authority(&self, op: &SignedNamingOp) -> Result<(), CoreError> {
        let scope = Self::scope_for_naming(self.space, &op.op);
        let capability = Self::capability_for_naming(&op.op);
        if !self.grants.holds(op.actor, &scope, capability, op.authored_at_ms) {
            return Err(CoreError::Unverified(format!(
                "naming op refused: {} holds no {capability:?} in {scope:?}",
                op.actor
            )));
        }
        // RFC 001 §3.3: a `CreateTopic` is a root `Post`'s companion; the
        // capability is the same one the Hub charges (`NameTopic`), and the
        // grant book is what decides whether the actor may open the topic.
        if op.proposal_ref.is_some() {
            let space_scope = CapabilityScope::Space { id: self.space };
            if !self
                .grants
                .holds(op.actor, &space_scope, Capability::DecideProposals, op.authored_at_ms)
                && !self
                    .grants
                    .holds(op.actor, &scope, Capability::DecideProposals, op.authored_at_ms)
            {
                return Err(CoreError::Unverified(format!(
                    "naming op refused: {} holds no DecideProposals to approve a proposal",
                    op.actor
                )));
            }
        }
        Ok(())
    }

    /// Verifies one ordered authority record (RFC 002 §2.5.4, §2.5.8) and
    /// applies its effect to the verifier's authority state: a `KeyLogEntry`
    /// extends a chain, a `CapabilityGrant` is admitted into the grant book, a
    /// `DelegationCert`/`DelegationRevoke` is retained, and a
    /// `GovernanceApproval` is retained for the chain it belongs to.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] naming the rule that refused it.
    pub fn verify_record(
        &mut self,
        record: &SignedRecord,
        seq: Option<u64>,
    ) -> Result<Verified<SignedRecord>, CoreError> {
        match record {
            SignedRecord::KeyLogEntry { principal, entry } => {
                self.apply_key_log_entry(*principal, entry)?;
                // A `DeviceCertRevoke` streamed as a key-log entry is also a
                // revocation at this position (RFC 002 §2.5.4 rule 2): a record
                // for that device arriving *later* in the stream must fail even
                // when its own timestamp predates the cutoff.
                if let KeyLogOp::DeviceCertRevoke { device_seq, .. } = &entry.op
                    && let Some(seq) = seq.filter(|_| self.has_stream)
                {
                    self.admission.revoke(*principal, *device_seq, seq);
                    self.evidence_changed = true;
                }
            },
            SignedRecord::HandleClaim { claim } => {
                let state = self.states.get(&claim.principal).ok_or_else(|| {
                    CoreError::Unverified(format!(
                        "handle claim for {} needs that principal's key log",
                        claim.principal
                    ))
                })?;
                verify_handle_claim(claim, state.active_root())
                    .map_err(|error| self.refuse("handle claim", error))?;
            },
            SignedRecord::OperatorAttestation { attestation } => {
                let agent = self.states.get(&attestation.agent).ok_or_else(|| {
                    CoreError::Unverified(format!(
                        "operator attestation for {} needs the agent's key log",
                        attestation.agent
                    ))
                })?;
                let devices = self.resolver();
                verify_operator_attestation(attestation, agent, &devices, self.admission_view())
                    .map_err(|error| self.refuse("operator attestation", error))?;
            },
            SignedRecord::DelegationCert { cert } => {
                let devices = self.resolver();
                verify_cert_for_space(cert, self.space, &devices, self.admission_view())?;
                if self.delegations.insert_cert(cert.clone())? {
                    self.delegations_changed = true;
                }
                if let Some(seq) = seq.filter(|_| self.has_stream) {
                    let preferred = preferred_admit_seq(
                        self,
                        cert.delegator,
                        cert.delegator_device_seq,
                        cert.issued_at_ms,
                    );
                    let seq = preferred.unwrap_or(seq);
                    self.admission.admit(
                        cert.delegator,
                        cert.delegator_device_seq,
                        cert.issued_at_ms,
                        seq,
                    );
                    self.evidence_changed = true;
                }
            },
            SignedRecord::DelegationRevoke { revoke } => {
                let devices = self.resolver();
                verify_delegation_revoke_signature(revoke, &devices, self.admission_view())
                    .map_err(|error| self.refuse("delegation revoke", error))?;
                // A revoke naming a held cert must match its delegator
                // (RFC 002 §2.5.5). One naming an unknown cert is kept and
                // applied when the cert arrives.
                if let Some(cert) = self.delegations.cert(&revoke.cert_id)
                    && cert.delegator != revoke.delegator
                {
                    return Err(CoreError::Unverified(format!(
                        "delegation revoke for {} names {} but the certificate's delegator is {}",
                        revoke.cert_id, revoke.delegator, cert.delegator
                    )));
                }
                if self.delegations.insert_revoke(revoke.clone()) {
                    self.delegations_changed = true;
                }
                if let Some(seq) = seq.filter(|_| self.has_stream) {
                    let preferred = preferred_admit_seq(
                        self,
                        revoke.delegator,
                        revoke.delegator_device_seq,
                        revoke.revoked_at_ms,
                    );
                    let seq = preferred.unwrap_or(seq);
                    self.admission.admit(
                        revoke.delegator,
                        revoke.delegator_device_seq,
                        revoke.revoked_at_ms,
                        seq,
                    );
                    self.evidence_changed = true;
                }
            },
            SignedRecord::CapabilityGrant { grant } => {
                grant.validate().map_err(|error| {
                    CoreError::Unverified(format!("capability grant is malformed: {error}"))
                })?;
                let admission = if self.has_stream {
                    self.grants.admit(grant, &self.states, &self.admission)?
                } else {
                    self.grants.admit(grant, &self.states, &passband_crypto::RuleOneOnly)?
                };
                if admission == GrantAdmission::Applied {
                    self.grants_changed = true;
                    self.admitted_grants.push(AdmittedGrant {
                        grant: grant.clone(),
                        admission,
                    });
                }
                if let Some(seq) = seq.filter(|_| self.has_stream) {
                    let preferred = preferred_admit_seq(
                        self,
                        grant.issued_by,
                        grant.issuer_device_seq,
                        grant.issued_at_ms,
                    );
                    let seq = preferred.unwrap_or(seq);
                    self.admission.admit(
                        grant.issued_by,
                        grant.issuer_device_seq,
                        grant.issued_at_ms,
                        seq,
                    );
                    self.evidence_changed = true;
                }
            },
            SignedRecord::GovernanceApproval { approval } => {
                // The approval signs one governance node's exact `NodeId` at that
                // node's own `authored_at_ms` (RFC 002 §4). The node's authored
                // time survives across passes (retained in `GovernanceState`), so
                // an approval split from its node across batches still checks.
                let at_ms = self
                    .governance
                    .times
                    .get(&approval.governance_node)
                    .copied()
                    .ok_or_else(|| {
                        CoreError::Unverified(format!(
                            "governance approval for {} needs that node to check its device window",
                            approval.governance_node
                        ))
                    })?;
                let devices = self.resolver();
                let device = authorize_device_at(
                    &devices,
                    self.admission_view(),
                    approval.steward,
                    approval.device_seq,
                    at_ms,
                )
                .map_err(|error| self.refuse("governance approval", error))?;
                verify_signed_object(&device.signer, approval, &approval.signature)
                    .map_err(|error| self.refuse("governance approval", error))?;
                if self.governance.retain_approval(approval.clone()) {
                    self.governance_changed = true;
                }
            },
        }
        Ok(Verified {
            value: record.clone(),
        })
    }

    /// Remembers a governance node's authored time so a following
    /// `GovernanceApproval` can be checked against the right device window.
    pub fn note_governance_time(&mut self, node: NodeId, authored_at_ms: i64) {
        self.governance.times.insert(node, authored_at_ms);
        self.admission.note_governance(node, authored_at_ms);
        self.governance_changed = true;
    }

    fn refuse(&self, what: &str, error: CryptoError) -> CoreError {
        CoreError::Unverified(format!("{what} refused: {error}"))
    }

    /// Applies one key-log entry to its principal's chain, in order.
    fn apply_key_log_entry(
        &mut self,
        principal: PrincipalId,
        entry: &KeyLogEntry,
    ) -> Result<(), CoreError> {
        let held_len = self.entries.get(&principal).map_or(0, Vec::len);
        let head = u64::try_from(held_len).unwrap_or(u64::MAX);
        if entry.log_seq < head {
            let index = usize::try_from(entry.log_seq).unwrap_or(usize::MAX);
            let existing = self
                .entries
                .get(&principal)
                .and_then(|entries| entries.get(index))
                .ok_or_else(|| {
                    CoreError::Unverified(format!(
                        "key-log entry for {principal} at log_seq {} is out of order",
                        entry.log_seq
                    ))
                })?;
            return if existing.entry_digest() == entry.entry_digest() {
                Ok(())
            } else {
                Err(CoreError::Unverified(format!(
                    "key log for {principal} forks at log_seq {}",
                    entry.log_seq
                )))
            };
        }
        if entry.log_seq > head {
            return Err(CoreError::Unverified(format!(
                "key-log entry for {principal} skips from log_seq {head} to {}",
                entry.log_seq
            )));
        }
        entry.validate().map_err(|error| {
            CoreError::Unverified(format!("key-log entry is malformed: {error}"))
        })?;
        let mut entries = self.entries.get(&principal).cloned().unwrap_or_default();
        entries.push(entry.clone());
        let state = replay_key_log_entries(&entries).map_err(|error| {
            CoreError::Unverified(format!(
                "key-log entry for {principal} at log_seq {} does not verify: {error}",
                entry.log_seq
            ))
        })?;
        if state.principal_id() != principal {
            return Err(CoreError::Unverified(format!(
                "key log for {principal} derives another principal"
            )));
        }
        self.states.insert(principal, state);
        self.entries.insert(principal, entries);
        if !self.changed.contains(&principal) {
            self.changed.push(principal);
        }
        Ok(())
    }

    /// Verifies one node and stores it in `cache`, committing any key-log or
    /// evidence update in the same step. This is the one-call form of
    /// [`Self::verify_node`] + [`SpaceCache::ingest_node`] a shell or test uses.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] naming the rule that refused it, or the
    /// errors of [`SpaceCache::ingest_node`].
    pub fn ingest_node(
        &mut self,
        cache: &mut crate::SpaceCache,
        wire: &WireNode,
        seq: Option<u64>,
    ) -> Result<Ingest, CoreError> {
        let verified = self.verify_node(wire, seq)?;
        let outcome = cache.ingest_node(&verified)?;
        self.commit(cache)?;
        Ok(outcome)
    }

    /// Verifies one naming op and stores it in `cache`, committing any key-log
    /// or evidence update in the same step.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] naming the rule that refused it, or the
    /// errors of [`SpaceCache::ingest_naming_op`].
    pub fn ingest_naming_op(
        &mut self,
        cache: &mut crate::SpaceCache,
        op: &SignedNamingOp,
        seq: Option<u64>,
    ) -> Result<Ingest, CoreError> {
        let verified = self.verify_naming_op(op, seq)?;
        let outcome = cache.ingest_naming_op(&verified)?;
        self.commit(cache)?;
        Ok(outcome)
    }

    /// Records a node's author for a later `CreateTopic`/`Edit`/`Redact`
    /// authorship decision in the same pass.
    pub fn remember_author(&mut self, node: NodeId, author: PrincipalId) {
        self.authors.insert(node, author);
    }

    /// Records a node's home topic for the same pass's scope decisions.
    pub fn remember_home(&mut self, node: NodeId, topic: TopicId) {
        self.targets.insert(node, topic);
    }

    /// The home topic of `node` as known to this pass, if any.
    #[must_use]
    pub fn home_of(&self, node: &NodeId) -> Option<TopicId> {
        self.targets.get(node).copied()
    }

    /// Writes this pass's key-log, evidence, authority and grant updates into
    /// the cache; call it inside the same savepoint (`SpaceCache::atomically`)
    /// as the frames, so a rolled-back pass leaves neither behind.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a failed write.
    pub fn commit(&self, cache: &crate::SpaceCache) -> Result<(), CoreError> {
        for principal in &self.changed {
            if let Some(entries) = self.entries.get(principal) {
                cache.store_key_log(*principal, entries)?;
            }
        }
        if self.evidence_changed {
            cache.store_admission(self.space, &self.admission)?;
        }
        if self.governance_changed {
            cache.store_governance(self.space, &self.governance)?;
        }
        if self.grants_changed {
            cache.store_grants(self.space, &self.grants)?;
        }
        if self.delegations_changed {
            cache.store_delegations(self.space, &self.delegations)?;
        }
        Ok(())
    }
}

/// Keep an earlier recorded position when a re-delivered frame arrives at a
/// later seq, so the first admission survives.
fn preferred_admit_seq(
    verifier: &IntakeVerifier,
    principal: PrincipalId,
    device_seq: u32,
    authored_at_ms: i64,
) -> Option<u64> {
    verifier
        .admission
        .admitted
        .get(&(principal, device_seq, authored_at_ms))
        .copied()
}

/// The `NodeId` a wire node is stored under.
#[must_use]
pub fn verified_node_id(wire: &WireNode) -> NodeId {
    node_id(&wire.envelope)
}

/// The `NamingOpKind` capability mapping, also usable by shells that present
/// refusals (RFC 005 §2.1).
#[must_use]
pub fn capability_for_naming_op(op: &NamingOpKind) -> Capability {
    IntakeVerifier::capability_for_naming(op)
}

/// The scope a `ProposedAction`'s capability is judged in (RFC 005 §4.2): the
/// action's own topic when it names one, else the Space. Mirrors
/// `passband_hub::proposals::action_scope`.
#[must_use]
pub fn passband_core_scope(space: SpaceId, action: &passband_proto::ProposedAction) -> CapabilityScope {
    use passband_proto::ProposedAction;
    let topic = match action {
        ProposedAction::MoveRun { dest_topic, .. } => Some(*dest_topic),
        ProposedAction::RenameTopic { topic_id, .. }
        | ProposedAction::UnnameTopic { topic_id }
        | ProposedAction::UpdateTopicPrompt { topic_id, .. } => Some(*topic_id),
        ProposedAction::CrystallizeToBoard { dest_board, .. } => Some(*dest_board),
        _ => None,
    };
    topic.map_or(CapabilityScope::Space { id: space }, |topic_id| {
        CapabilityScope::Topic {
            space_id: space,
            topic_id,
        }
    })
}

/// What a `SystemEventPayload` variant requires of its author (RFC 001 §2.3),
/// mirroring `passband_hub::seed::system_event_rule`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemEventNeed {
    /// The author speaks only for itself (self-join/leave).
    AnyMember,
    /// `Moderate` in the given scope (a topic when known, else the Space).
    Moderate(CapabilityScope),
    /// `ManageCapabilities` at Space scope.
    ManageCapabilities,
    /// A variant with no defined rule: refused rather than trusted.
    Refused(&'static str),
}

/// The authority a `SystemEvent` variant requires (RFC 001 §2.3).
#[must_use]
pub fn system_event_requirement(
    event: &passband_proto::SystemEventPayload,
    author: PrincipalId,
    homes: &BTreeMap<NodeId, TopicId>,
    space: SpaceId,
) -> SystemEventNeed {
    use passband_proto::SystemEventPayload as E;
    let space_scope = || CapabilityScope::Space { id: space };
    let topic_scope = |topic_id: Option<TopicId>| match topic_id {
        Some(topic_id) => CapabilityScope::Topic {
            space_id: space,
            topic_id,
        },
        None => space_scope(),
    };
    match event {
        E::Joined { principal } | E::Left { principal } => {
            if *principal == author {
                SystemEventNeed::AnyMember
            } else {
                SystemEventNeed::Refused("a member cannot announce another principal's join or leave")
            }
        },
        E::Kicked { .. } | E::Banned { .. } | E::Muted { .. } => {
            SystemEventNeed::Moderate(space_scope())
        },
        E::ModRemoved { target, .. } => {
            SystemEventNeed::Moderate(topic_scope(homes.get(target).copied()))
        },
        E::CapabilityChanged { .. } => SystemEventNeed::ManageCapabilities,
        _ => SystemEventNeed::Refused("this system event has no defined authority rule"),
    }
}
