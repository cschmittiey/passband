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
//!   the Hub - that the actor holds the capability the op costs. Proposal
//!   references additionally require DecideProposals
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

use std::collections::{BTreeMap, BTreeSet};

use passband_crypto::{
    AdmissionView, CryptoError, IdentityState, KeyLogEntry, KeyLogOp, KeyLogResolver, NodeVerifier,
    PrincipalKeyLog, authorize_device_at, replay_key_log_entries,
    verify_delegation_revoke_signature, verify_handle_claim, verify_operator_attestation,
    verify_signed_object,
};
use passband_proto::{
    Capability, CapabilityScope, DelegationCert, DelegationId, NamingOpKind, NodeId, NodeKind,
    PrincipalId, SignedNamingOp, SignedRecord, SpaceId, TopicId, WireNode, node_id,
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
/// A timestamp is not an object identity. Bind the first position to the
/// canonical signed object (not the optional body), and restrict the view
/// to its signer so a nested delegation cannot borrow a proposal's evidence.
#[derive(Debug, Clone, Default)]
pub struct Admission {
    scope: Option<StreamScope>,
    admitted: BTreeMap<[u8; 32], u64>,
    current: Option<(PrincipalId, [u8; 32])>,
    candidate: Option<u64>,
    revoked: BTreeMap<(PrincipalId, u32), u64>,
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

    fn select(&mut self, signer: PrincipalId, bytes: &[u8]) -> [u8; 32] {
        let id = passband_proto::payload_digest(bytes);
        self.current = Some((signer, id));
        id
    }
    fn admit(&mut self, seq: u64) {
        if let Some((_, id)) = self.current {
            let slot = self.admitted.entry(id).or_insert(seq);
            *slot = (*slot).min(seq);
        }
    }
    pub fn revoke(&mut self, signer: PrincipalId, device_seq: u32, seq: u64) {
        let slot = self.revoked.entry((signer, device_seq)).or_insert(seq);
        *slot = (*slot).min(seq);
    }

    /// Records a governance node's `authored_at_ms`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.admitted.is_empty() && self.revoked.is_empty()
    }

    /// The admitted objects and revocations as stored rows.
    pub fn admitted_rows(&self) -> impl Iterator<Item = (&[u8; 32], &u64)> {
        self.admitted.iter()
    }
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
        admitted: BTreeMap<[u8; 32], u64>,
        revoked: BTreeMap<(PrincipalId, u32), u64>,
    ) -> Self {
        Self {
            scope: Some(StreamScope { space, epoch }),
            admitted,
            revoked,
            current: None,
            candidate: None,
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
        _authored_at_ms: i64,
    ) -> bool {
        let Some((signer, id)) = self.current else {
            return false;
        };
        if signer != *principal {
            return false;
        }
        let Some(admitted) = self.admitted.get(&id).or(self.candidate.as_ref()) else {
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
    // Proof of a past capability decision, not a grant or a stream position.
    // Keyed by the exact signed envelope, op or grant record in this Space.
    // Local drafts and legacy cache rows are not evidence. Never infer a
    // decision from authored_at_ms: a new write can be backdated.
    authorized: BTreeSet<[u8; 32]>,
    newly_authorized: Vec<[u8; 32]>,
    /// Delegation certificates and revocations (RFC 002 §2.5.5).
    delegations: Delegations,
    /// principals whose log changed in this pass and must be written back.
    changed: Vec<PrincipalId>,
    /// Whether a real stream position exists for the frames of this pass. A
    /// cursorless archive has none, so its frames are never used as evidence
    /// and it takes RFC 002 §2.5.4's rule-1-only fallback.
    has_stream: bool,
    encrypted: bool,
    /// The stream position of the frame being verified in this pass, for a
    /// refusal that names it (#241). `None` for a pass with no positions.
    position: Option<u64>,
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
            authorized: BTreeSet::new(),
            newly_authorized: Vec::new(),
            delegations: Delegations::default(),
            changed: Vec::new(),
            has_stream: false,
            encrypted: false,
            position: None,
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
        verifier.encrypted =
            cache.visibility(space)? == Some(passband_proto::SpaceVisibility::E2eePrivate);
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
        verifier.authorized = cache.capability_receipts(space)?;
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
        self.evidence_changed |= self.epoch != Some(epoch);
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

    /// Whether `subject` holds `capability` in `scope` for a frame dated
    /// `written_at_ms`, under the rule that fits the pass (RFC 005 §2.2,
    /// `REQ-AGT-10`).
    ///
    /// A pass that carries Hub stream positions judges against the grant book
    /// **as replayed to this frame's position** — what the Hub enforced when it
    /// admitted the frame. A pass with no positions (a legacy seq-less frontier
    /// reply, a cursorless archive) has no admission position to offer, so it
    /// keeps the signer-timestamp window as its only evidence. The two cannot
    /// disagree on a stream, which is the defect this rule fixes: the Hub judges
    /// at its own clock, never at `authored_at_ms` (RFC 005 §8.8).
    // r[impl req-agt-10]
    fn grant_holds(
        &self,
        subject: PrincipalId,
        scope: &CapabilityScope,
        capability: Capability,
        written_at_ms: i64,
    ) -> bool {
        if self.has_stream {
            self.grants
                .holds_in_force(subject, scope, capability, written_at_ms)
        } else {
            self.grants.holds(subject, scope, capability, written_at_ms)
        }
    }

    /// The phrase a refusal carries when the pass has a stream position: it
    /// says the check was taken at that position, not at `authored_at_ms`, so
    /// a human reading the error knows which rule applied and which frame was
    /// refused (#241).
    fn position_note(&self) -> String {
        if !self.has_stream {
            return String::new();
        }
        match self.position {
            Some(seq) => format!(" at stream position {seq}"),
            None => " at its stream position".to_owned(),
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
            if existing != entry {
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
        let head = self.governance.head_id();
        for (&id, wire) in &self.governance.pending {
            if !match head {
                None => id.0 == space.0 && wire.envelope.parents.is_empty(),
                Some(prev) => wire.envelope.parents.as_slice() == [prev],
            } {
                continue;
            }
            let keyset = self
                .governance
                .head_keyset()
                .unwrap_or(crate::authority::Keyset::of(&governance_payload(wire)?));
            let approvals = self
                .governance
                .approvals
                .get(&id)
                .cloned()
                .unwrap_or_default();
            let votes: std::collections::BTreeSet<_> = approvals
                .iter()
                .map(|a| a.steward)
                .filter(|p| keyset.stewards.contains(p))
                .collect();
            if votes.len() < usize::from(keyset.threshold) {
                continue;
            }
            let mut chain = self.governance.chain.clone();
            chain.push(crate::authority::GovernanceChainEntry {
                wire: wire.clone(),
                approvals,
            });
            self.install_governance_chain(&chain)?;
            break;
        }
        Ok(())
    }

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
        if entries.len() < self.governance.chain.len()
            || !self
                .governance
                .chain
                .iter()
                .zip(entries)
                .all(|(a, b)| node_id(&a.wire.envelope) == node_id(&b.wire.envelope))
        {
            return Err(CoreError::Unverified("governance rollback or fork".into()));
        }
        for entry in &state.chain {
            self.governance
                .pending
                .remove(&node_id(&entry.wire.envelope));
        }
        self.governance.chain = state.chain;
        self.governance.times.extend(state.times);
        self.governance.approvals.extend(state.approvals);
        self.grants.set_governors(governors);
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
        self.position = seq;
        let envelope = &wire.envelope;
        envelope
            .validate()
            .map_err(|error| CoreError::Unverified(format!("node envelope is invalid: {error}")))?;
        wire.verify_payload()
            .map_err(|error| CoreError::Unverified(format!("node payload mismatch: {error}")))?;
        let object = self
            .admission
            .select(envelope.author, &passband_proto::canonical_cbor(envelope));
        let devices = self.resolver();
        let verifier = NodeVerifier::with_admission(&devices, self.admission_view());
        let device = verifier
            .authorize_device(envelope)
            .map_err(|error| self.refuse("node", error))?;
        verify_signed_object(&device.signer, envelope, &envelope.signature)
            .map_err(|error| self.refuse("node", error))?;
        self.check_node_authority(wire, self.authorized.contains(&object))?;
        if envelope.kind == NodeKind::Governance
            && !self
                .governance
                .chain
                .iter()
                .any(|g| node_id(&g.wire.envelope) == node_id(envelope))
        {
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
        if envelope.kind != NodeKind::Governance {
            self.remember_capabilities(object);
        }
        self.admit_current(seq);
        Ok(Verified {
            value: wire.clone(),
        })
    }

    // A refreshed log may already contain a revocation later in this snapshot.
    // Only index exact entries of the previously verified chain. The record is
    // still processed in order; a bad suffix rolls back the entire savepoint.
    pub(crate) fn index_revocations(&mut self, frames: &[passband_proto::Frame], seqs: &[u64]) {
        for (frame, seq) in frames.iter().zip(seqs) {
            if let passband_proto::Frame::Record(SignedRecord::KeyLogEntry { principal, entry }) =
                frame
                && let KeyLogOp::DeviceCertRevoke { device_seq, .. } = &entry.op
                && self
                    .entries
                    .get(principal)
                    .and_then(|log| log.get(usize::try_from(entry.log_seq).ok()?))
                    == Some(entry)
            {
                self.admission.revoke(*principal, *device_seq, *seq);
            }
        }
    }

    // A candidate position is not persisted until all checks pass.
    pub(crate) fn set_candidate(&mut self, seq: Option<u64>) {
        self.position = seq;
        self.admission.candidate = seq;
    }

    fn admit_current(&mut self, seq: Option<u64>) {
        if let Some(seq) = seq.filter(|_| self.has_stream) {
            self.admission.admit(seq);
            self.evidence_changed = true;
        }
    }

    fn remember_capabilities(&mut self, object: [u8; 32]) {
        if self.authorized.insert(object) {
            self.newly_authorized.push(object);
        }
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
    ///   `Governance` uses the steward chain; `SystemEvent` → the author's own
    ///   self-event, `Moderate` for moderation notices, `ManageCapabilities` for
    ///   `CapabilityChanged`; everything else (a plain `Message`/`Post`) → `Post`.
    ///   A reply is judged in the topic its parents share, a root in the Space.
    ///
    /// Exact replays reuse only the capability decision, never a device,
    /// authorship or delegation check. On first admission each capability is
    /// judged by the grants in force at the node's stream position when the
    /// pass carries positions (RFC 005 §2.2, `REQ-AGT-10`), and at its
    /// `authored_at_ms` otherwise. A topic scope includes a live Space-level
    /// grant.
    fn check_node_authority(&self, wire: &WireNode, replay: bool) -> Result<(), CoreError> {
        use passband_proto::{Capability, CapabilityScope, NodeKind, NodePayload};
        let envelope = &wire.envelope;
        let at_ms = envelope.authored_at_ms;
        let space_scope = CapabilityScope::Space { id: self.space };
        let require = |capability: Capability, scope: &CapabilityScope| -> Result<(), CoreError> {
            if replay || self.grant_holds(envelope.author, scope, capability, at_ms) {
                Ok(())
            } else {
                Err(CoreError::Unverified(format!(
                    "node {} refused: {} holds no {capability:?} for a {:?} node in {scope:?}{}",
                    node_id(envelope),
                    envelope.author,
                    envelope.kind,
                    self.position_note()
                )))
            }
        };
        // A node of another Space is not this verifier's to judge; `apply_log`
        // refuses a cross-Space frame before this point.
        if envelope.kind == NodeKind::Governance {
            let payload = governance_payload(wire)?;
            let id = node_id(envelope);
            if self
                .governance
                .chain
                .iter()
                .any(|g| node_id(&g.wire.envelope) == id)
            {
                return Ok(());
            }
            let authorized = match self.governance.head_id() {
                None => {
                    envelope.space_id == SpaceId([0; 32])
                        && id.0 == self.space.0
                        && envelope.parents.is_empty()
                        && payload.stewards.contains(&envelope.author)
                },
                Some(prev) => {
                    envelope.space_id == self.space
                        && envelope.parents.as_slice() == [prev]
                        && self.governance.governors().contains(&envelope.author)
                },
            };
            return if authorized {
                Ok(())
            } else {
                Err(CoreError::Unverified("unanchored governance node".into()))
            };
        }
        if envelope.space_id != self.space {
            return Err(CoreError::Unverified("foreign node".into()));
        }
        let topic_scope = |home: Option<TopicId>| match home {
            Some(topic_id) => CapabilityScope::Topic {
                space_id: self.space,
                topic_id,
            },
            None => CapabilityScope::Space { id: self.space },
        };
        // The target's home topic, when the target is known, for topic-scoped
        // `Moderate` checks.
        let target_scope =
            |target: Option<NodeId>| topic_scope(target.and_then(|id| self.home_of(&id)));
        // A reply is judged in the topic its parents share, as the Hub judges it.
        let reply_scope = || {
            topic_scope(passband_dag::ownership::shared_home(
                &envelope.parents,
                |parent| self.home_of(parent),
            ))
        };
        // A `Proposal` may be submitted `on_behalf_of` a delegation: its
        // capability is held by the delegator, and the delegation certificate
        // must be held, live and unrevoked (RFC 005 §4.2).
        let payload = wire
            .payload
            .as_deref()
            .filter(|_| !self.encrypted)
            .map(passband_proto::canonical_decode::<NodePayload>)
            .transpose()
            .map_err(|e| CoreError::Unverified(format!("invalid node payload: {e}")))?;
        if payload
            .as_ref()
            .is_some_and(|body| body.kind() != envelope.kind)
        {
            return Err(CoreError::Unverified("node payload kind mismatch".into()));
        }
        match envelope.kind {
            NodeKind::Edit => {
                let target = envelope.target.ok_or_else(|| {
                    CoreError::Unverified(format!("edit {} names no target", node_id(envelope)))
                })?;
                let Some(owner) = self.authors.get(&target) else {
                    return Err(CoreError::Unverified("unknown edit target".into()));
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
                    return Err(CoreError::Unverified("unknown annotation target".into()));
                };
                if *owner == envelope.author {
                    return Ok(());
                }
                require(Capability::Moderate, &target_scope(Some(target)))
            },
            NodeKind::Reaction => {
                if !envelope
                    .target
                    .is_some_and(|id| self.authors.contains_key(&id))
                {
                    return Err(CoreError::Unverified("unknown reaction target".into()));
                }
                require(Capability::React, &target_scope(envelope.target))
            },
            NodeKind::Crystallize => require(Capability::Crystallize, &reply_scope()),
            NodeKind::Vote | NodeKind::ProposalDecision => {
                require(Capability::DecideProposals, &space_scope)
            },
            NodeKind::Governance => unreachable!("checked against the prior steward set"),
            NodeKind::Proposal => {
                let Some(NodePayload::Proposal(proposal)) = payload else {
                    return Err(CoreError::Unverified(format!(
                        "proposal {} does not decode as a ProposalPayload",
                        node_id(envelope)
                    )));
                };
                if proposal.target_space != self.space {
                    return Err(CoreError::Unverified("foreign proposal".into()));
                }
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
                if replay || self.grant_holds(proposer, &scope, Capability::Propose, at_ms) {
                    Ok(())
                } else {
                    Err(CoreError::Unverified(format!(
                        "node {} refused: {proposer} holds no Propose for a Proposal in {scope:?}{}",
                        node_id(envelope),
                        self.position_note()
                    )))
                }
            },
            NodeKind::SystemEvent => {
                let Some(NodePayload::SystemEvent(event)) = payload else {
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
                    SystemEventNeed::Refused(reason) => Err(CoreError::Unverified(format!(
                        "system event refused: {reason}"
                    ))),
                }
            },
            _ => require(Capability::Post, &reply_scope()),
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

    /// The capability a naming op costs (RFC 005 §2.1, RFC 001 §3.3). `Post` also
    /// covers the `CreateTopic` of its author's own new root
    /// ([`passband_dag::opens_own_root`]), which the op alone cannot show. The same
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
    /// * A `CreateTopic` that belongs to its author's own new root costs `Post`
    ///   in the Space (RFC 001 §2.4), and any other costs `NameTopic`. The root
    ///   comes first in the stream, so `cache` already holds it.
    /// * Every other op costs the capability `capability_for_naming` names in
    ///   the Space (or, when the op names a topic-scoped action that can be
    ///   narrowed, the junction of Space-level and topic-level — here Space
    ///   scope, since a rename/move acts on the Space's own partition).
    /// * An op carrying `proposal_ref` is the approval of an executed Proposal
    ///   (RFC 005 §4.2, §4): it needs **both** `DecideProposals` and the op's
    ///   own capability in the Space, and — because RFC 005 §4.2 forbids a bare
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
        cache: &crate::SpaceCache,
        op: &SignedNamingOp,
        seq: Option<u64>,
    ) -> Result<Verified<SignedNamingOp>, CoreError> {
        self.position = seq;
        if op.space_id != self.space {
            return Err(CoreError::Unverified("foreign naming op".into()));
        }
        let object = self
            .admission
            .select(op.actor, &passband_proto::canonical_cbor(op));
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
        if !self.authorized.contains(&object) {
            self.check_naming_authority(cache, op)?;
            self.remember_capabilities(object);
        }
        self.admit_current(seq);
        Ok(Verified { value: op.clone() })
    }

    /// The capability gate for a verified naming op (RFC 001 §3.6, RFC 005
    /// §2.1–§2.2).
    ///
    /// The same rule a Hub's own gate applies to a direct op: the capability
    /// the op costs, in the op's scope, held at the op's stream position when
    /// the pass carries positions (RFC 005 §2.2, `REQ-AGT-10`) and at its own
    /// `authored_at_ms` otherwise. An op carrying `proposal_ref` is the
    /// approval of an executed Proposal (RFC 005 §4.2): it also needs
    /// `DecideProposals`, and the caller holding the proposal is what checks it
    /// names that proposal's action.
    fn check_naming_authority(
        &self,
        cache: &crate::SpaceCache,
        op: &SignedNamingOp,
    ) -> Result<(), CoreError> {
        let scope = Self::scope_for_naming(self.space, &op.op);
        let capability = Self::capability_for_naming(&op.op);
        let holds = |capability| self.grant_holds(op.actor, &scope, capability, op.authored_at_ms);
        if !holds(capability) && !(holds(Capability::Post) && self.opens_own_root(cache, op)?) {
            return Err(CoreError::Unverified(format!(
                "naming op {} refused: {} holds no {capability:?} in {scope:?}{}",
                op.op_id
                    .as_ref()
                    .iter()
                    .fold(String::new(), |mut out, byte| {
                        use std::fmt::Write as _;
                        let _ = write!(out, "{byte:02x}");
                        out
                    }),
                op.actor,
                self.position_note()
            )));
        }
        if op.proposal_ref.is_some() {
            let space_scope = CapabilityScope::Space { id: self.space };
            if !self.grant_holds(
                op.actor,
                &space_scope,
                Capability::DecideProposals,
                op.authored_at_ms,
            ) && !self.grant_holds(
                op.actor,
                &scope,
                Capability::DecideProposals,
                op.authored_at_ms,
            ) {
                return Err(CoreError::Unverified(format!(
                    "naming op refused: {} holds no DecideProposals to approve a proposal{}",
                    op.actor,
                    self.position_note()
                )));
            }
        }
        Ok(())
    }

    fn opens_own_root(
        &self,
        cache: &crate::SpaceCache,
        op: &SignedNamingOp,
    ) -> Result<bool, CoreError> {
        // Reading a Space costs a pass over its graph, so only a `CreateTopic` does.
        if !matches!(op.op, NamingOpKind::CreateTopic { .. }) {
            return Ok(false);
        }
        let state = cache.space_state(self.space)?;
        let homes = passband_dag::resolve(&state);
        Ok(passband_dag::opens_own_root(&state, &homes, op, |root| {
            self.authors.get(root).copied()
        }))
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
        let object = self
            .admission
            .select(record.signer(), &passband_proto::canonical_cbor(record));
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
            },
            SignedRecord::CapabilityGrant { grant } => {
                self.position = seq;
                let evidence: &dyn AdmissionView = if self.has_stream {
                    &self.admission
                } else {
                    &passband_crypto::RuleOneOnly
                };
                let admission = self.grants.admit_or_replay_at(
                    grant,
                    &self.states,
                    evidence,
                    self.authorized.contains(&object),
                    self.has_stream,
                )?;
                self.remember_capabilities(object);
                if admission == GrantAdmission::Applied {
                    self.grants_changed = true;
                    self.admitted_grants.push(AdmittedGrant {
                        grant: grant.clone(),
                        admission,
                    });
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
                    self.advance_governance_chain(self.space)?;
                    self.governance_changed = true;
                }
            },
        }
        self.admit_current(seq);
        Ok(Verified {
            value: record.clone(),
        })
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
            return if existing == entry {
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
        self.refresh_homes_for(cache, wire)?;
        let verified = self.verify_node(wire, seq)?;
        let outcome = cache.ingest_node(&verified)?;
        if wire.envelope.target.is_none() {
            self.remember_author(node_id(&wire.envelope), wire.envelope.author);
        }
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
        let verified = self.verify_naming_op(cache, op, seq)?;
        let outcome = cache.ingest_naming_op(&verified)?;
        self.commit(cache)?;
        Ok(outcome)
    }

    /// Records a node's author for a later `CreateTopic`/`Edit`/`Redact`
    /// authorship decision in the same pass.
    pub(crate) fn remember_author(&mut self, node: NodeId, author: PrincipalId) {
        self.authors.insert(node, author);
    }

    /// Re-reads the home topics when `wire`'s scope depends on them.
    ///
    /// Resolving a Space costs a pass over its whole graph, so a reply only asks
    /// for it when its author has no Space grant to settle the question.
    pub(crate) fn refresh_homes_for(
        &mut self,
        cache: &crate::SpaceCache,
        wire: &WireNode,
    ) -> Result<(), CoreError> {
        let envelope = &wire.envelope;
        let space = CapabilityScope::Space { id: self.space };
        let holds = |capability| {
            self.grant_holds(envelope.author, &space, capability, envelope.authored_at_ms)
        };
        let needed = match envelope.kind {
            NodeKind::SystemEvent => true,
            NodeKind::Message | NodeKind::Post => {
                !envelope.parents.is_empty() && !holds(Capability::Post)
            },
            NodeKind::Crystallize => {
                !envelope.parents.is_empty() && !holds(Capability::Crystallize)
            },
            _ => envelope.target.is_some(),
        };
        if needed {
            self.targets = cache.node_homes(self.space)?;
        }
        Ok(())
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
        cache.store_capability_receipts(self.space, &self.newly_authorized)
    }
}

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
pub fn passband_core_scope(
    space: SpaceId,
    action: &passband_proto::ProposedAction,
) -> CapabilityScope {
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
                SystemEventNeed::Refused(
                    "a member cannot announce another principal's join or leave",
                )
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
