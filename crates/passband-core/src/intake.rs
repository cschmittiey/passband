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
//!   content, the actor's device at `authored_at_ms`, and the
//!   `passband:v1:naming-op` signature (`REQ-DAG-13`).
//! * [`IntakeVerifier::verify_record`] handles the ordered authority records of
//!   RFC 002 §2.5.8: a `KeyLogEntry` extends the principal's key log in order
//!   and is replayed as a whole chain (a fork or a gap is refused), and every
//!   other record is checked for its own signature and signer device. A
//!   `DelegationRevoke` is remembered at its stream position so a covered record
//!   arriving **after** it is refused (RFC 002 §2.5.4 stream evidence).
//!
//! # Stream evidence
//!
//! A revoked device's record stamped *before* the revocation is admissible only
//! when the record sits earlier than the revocation in the same ordered stream
//! (RFC 002 §2.5.4 rule 2). The client holds such a stream, so [`Admission`]
//! records the position every admitted object occupies and the position of
//! every revocation; [`Admission::admitted_before_revocation`] answers from those
//! two positions and defaults to `false`. With no stream evidence (a cursorless
//! archive) the caller passes [`passband_crypto::RuleOneOnly`] instead, exactly
//! as the RFC prescribes for evidence-free paths.

use std::collections::BTreeMap;

use passband_crypto::{
    AdmissionView, CryptoError, IdentityState, KeyLogEntry, KeyLogOp, KeyLogResolver, NodeVerifier,
    PrincipalKeyLog, authorize_device_at, replay_key_log_entries, verify_delegation_cert,
    verify_delegation_revoke_signature, verify_handle_claim, verify_operator_attestation,
    verify_signed_object,
};
use passband_proto::{PrincipalId, SignedNamingOp, SignedRecord, SpaceId, WireNode, node_id};

use crate::Ingest;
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

/// Who was admitted where in the ordered stream (RFC 002 §2.5.4 rule 2).
///
/// `admitted` maps a signer at its own timestamp to the lowest stream position
/// that admitted it; `revoked` maps a signer to the lowest stream position that
/// carried a revocation for it. Both keep the earliest position, so a re-upload
/// at a later position can never make an object look newer than the first copy
/// did.
#[derive(Debug, Clone, Default)]
pub struct Admission {
    admitted: BTreeMap<(PrincipalId, u32, i64), u64>,
    revoked: BTreeMap<(PrincipalId, u32), u64>,
    /// `NodeId` → `authored_at_ms` for governance nodes in the stream, so a
    /// `GovernanceApproval` that names one can be checked at its device window.
    governance_times: BTreeMap<passband_proto::NodeId, i64>,
}

impl Admission {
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
    pub fn note_governance(&mut self, node: passband_proto::NodeId, authored_at_ms: i64) {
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
}

impl Admission {
    /// Builds an admission view from stored rows.
    #[must_use]
    pub fn from_rows(
        admitted: BTreeMap<(PrincipalId, u32, i64), u64>,
        revoked: BTreeMap<(PrincipalId, u32), u64>,
    ) -> Self {
        Self {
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

/// The verifier one apply pass runs frames through.
///
/// Created for one Space, loaded from what the cache already holds
/// ([`IntakeVerifier::load`]), and committed back in the same savepoint as the
/// frames it verified ([`IntakeVerifier::commit`]). It owns its key-log and
/// evidence state, so the cache borrow is free for the writes that follow.
pub struct IntakeVerifier {
    space: SpaceId,
    entries: BTreeMap<PrincipalId, Vec<KeyLogEntry>>,
    states: BTreeMap<PrincipalId, IdentityState>,
    admission: Admission,
    /// principals whose log changed in this pass and must be written back.
    changed: Vec<PrincipalId>,
    /// Whether a real stream position exists for the frames of this pass. A
    /// cursorless archive has none, so its frames are never used as evidence.
    has_stream: bool,
    /// Evidence-free fallback for a reader with no ordered stream at all (a
    /// Tier 1 guest fetching a board snapshot): a record stamped before its
    /// device's revocation cutoff is accepted on the timestamp alone, which is
    /// what RFC 002 §2.5.4 states is the residual risk of a path with no
    /// admission evidence. Off by default; the ordered stream path never sets it.
    evidence_free: bool,
    /// Whether the admission view has changed in this pass.
    evidence_changed: bool,
}

impl IntakeVerifier {
    /// A verifier with no key logs and no evidence, for a Space whose cache is
    /// empty (or whose key logs are supplied by the caller).
    #[must_use]
    pub fn empty(space: SpaceId) -> Self {
        Self {
            space,
            entries: BTreeMap::new(),
            states: BTreeMap::new(),
            admission: Admission::default(),
            changed: Vec::new(),
            has_stream: false,
            evidence_free: false,
            evidence_changed: false,
        }
    }

    /// Loads the Space's key logs and stream evidence from the cache.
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
        Ok(verifier)
    }

    /// The Space this verifier is checking.
    #[must_use]
    pub const fn space(&self) -> SpaceId {
        self.space
    }

    /// Tells the verifier whether the frames it will see carry real stream
    /// positions. Without them no admission evidence is recorded, so a covered
    /// record after a revocation is refused rather than assumed early.
    pub fn set_stream_evidence(&mut self, enabled: bool) {
        self.has_stream = enabled;
    }

    /// Opts into RFC 002 §2.5.4's residual-risk fallback for a reader with no
    /// ordered stream: a record stamped before its device's revocation cutoff
    /// is accepted on its own timestamp. A stream-ordered client must not use
    /// this; a Tier 1 guest reading a board snapshot has no `seq` to check
    /// against and does.
    pub fn allow_evidence_free(&mut self) {
        self.evidence_free = true;
    }

    /// The admission view the device checks use.
    fn admission_view(&self) -> &dyn AdmissionView {
        if self.evidence_free {
            &passband_crypto::RuleOneOnly
        } else {
            &self.admission
        }
    }

    /// Adds a key log obtained out of band (a Tier 1 key-log response, a seed,
    /// or the local device's own log) so the principals it certifies can be
    /// verified.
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

    /// Verifies one Hub-sent node: payload commitment, envelope invariants,
    /// device authorization at `authored_at_ms`, and the `passband:v1:node`
    /// signature over the node's own id.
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
        Ok(Verified {
            value: wire.clone(),
        })
    }

    /// Verifies one Hub-sent naming op: `op_id` against the signed content, the
    /// actor's device at `authored_at_ms`, and the `passband:v1:naming-op`
    /// signature (`REQ-DAG-13`).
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
        if let Some(seq) = seq.filter(|_| self.has_stream) {
            let preferred = preferred_admit_seq(self, op.actor, op.device_seq, op.authored_at_ms);
            let seq = preferred.unwrap_or(seq);
            self.admission
                .admit(op.actor, op.device_seq, op.authored_at_ms, seq);
            self.evidence_changed = true;
        }
        Ok(Verified { value: op.clone() })
    }

    /// Verifies one ordered authority record (RFC 002 §2.5.4, §2.5.8).
    ///
    /// A `KeyLogEntry` is applied to its principal's log in order; every other
    /// record is checked for its own signature and signer device.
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
                verify_delegation_cert(cert, &devices, self.admission_view())
                    .map_err(|error| self.refuse("delegation cert", error))?;
            },
            SignedRecord::DelegationRevoke { revoke } => {
                let devices = self.resolver();
                verify_delegation_revoke_signature(revoke, &devices, self.admission_view())
                    .map_err(|error| self.refuse("delegation revoke", error))?;
                if let Some(seq) = seq.filter(|_| self.has_stream) {
                    self.admission
                        .revoke(revoke.delegator, revoke.delegator_device_seq, seq);
                    self.evidence_changed = true;
                }
            },
            SignedRecord::CapabilityGrant { grant } => {
                grant.validate().map_err(|error| {
                    CoreError::Unverified(format!("capability grant is malformed: {error}"))
                })?;
                let devices = self.resolver();
                let device = authorize_device_at(
                    &devices,
                    self.admission_view(),
                    grant.issued_by,
                    grant.issuer_device_seq,
                    grant.issued_at_ms,
                )
                .map_err(|error| self.refuse("capability grant", error))?;
                verify_signed_object(&device.signer, grant, &grant.signature)
                    .map_err(|error| self.refuse("capability grant", error))?;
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
                // node's own `authored_at_ms` (RFC 002 §4). Without the node
                // there is no device window to check, so refuse rather than guess.
                let at_ms = self
                    .admission
                    .governance_times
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
            },
        }
        Ok(Verified {
            value: record.clone(),
        })
    }

    /// Remembers a governance node's authored time so a following
    /// `GovernanceApproval` can be checked against the right device window.
    pub fn note_governance_time(&mut self, node: passband_proto::NodeId, authored_at_ms: i64) {
        self.admission.note_governance(node, authored_at_ms);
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

    /// Writes this pass's key-log and evidence updates into the cache; call it
    /// inside the same savepoint (`SpaceCache::atomically`) as the frames, so a
    /// rolled-back pass leaves neither behind.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a failed write.
    pub fn commit(&self, cache: &mut crate::SpaceCache) -> Result<(), CoreError> {
        for principal in &self.changed {
            if let Some(entries) = self.entries.get(principal) {
                cache.store_key_log(*principal, entries)?;
            }
        }
        if self.evidence_changed {
            cache.store_admission(self.space, &self.admission)?;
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
pub fn verified_node_id(wire: &WireNode) -> passband_proto::NodeId {
    node_id(&wire.envelope)
}
