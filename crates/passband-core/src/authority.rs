//! Replayed Space authority for a client (#191; RFC 001 §3.6, RFC 005 §2.1,
//! RFC 002 §2.5.4–§2.5.5, RFC 002 §4).
//!
//! Verified intake does not stop at "this device signed these bytes". RFC 001
//! §3.6 (`REQ-DAG-13`) says Mirrors and clients derive Layer 2 "by verifying
//! every `SignedNamingOp` signature and capability grant and replaying them in
//! order", and RFC 005 §2.1 defines who may issue a capability grant. This
//! module is that authority state, replayed from the Space's own signed
//! objects. It is written here from the RFC text, independently of
//! `passband-hub`'s authority loader, because `passband-core` and
//! `passband-hub` sit on opposite sides of the licence boundary (AGENTS.md
//! rule 7) and a client must never depend on a Hub binary.
//!
//! # What roots it
//!
//! Two kinds of signed authority exist in the protocol; they are distinct and
//! this module keeps them apart:
//!
//! * **Governance chain** (RFC 002 §4): an anchor governance node in the
//!   all-zero sentinel Space whose `NodeId` *is* the `SpaceId` (`REQ-CRY-12`),
//!   then in-Space successors, each parented on the one it supersedes and each
//!   carrying steward approvals that reach the **prior** keyset's threshold.
//!   The chain's stewards seat the governance keyset.
//! * **Capability grants** (RFC 005 §2.1): signed `CapabilityGrant` records,
//!   each issued by "a principal holding `ManageCapabilities` or a Steward
//!   role". A steward of the chain head may issue grants without holding
//!   `ManageCapabilities`; everyone else needs it in the grant's own scope.
//!
//! A Space with no verified chain has no stewards, so only a holder of
//! `ManageCapabilities` (which in turn had to be granted by someone already
//! holding it or by a steward) can issue a grant — which is impossible from an
//! empty book, so the Space fails closed. That is the same direction a Hub
//! takes for a Space whose genesis it has not verified.

use std::collections::{BTreeMap, BTreeSet};

use passband_crypto::{
    AdmissionView, DeviceResolver, IdentityLookup, KeyLogResolver, PriorKeyset,
    authorize_device_at, verify_delegation_cert, verify_governance, verify_signed_object,
};
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, DelegationCert, DelegationId, DelegationRevoke,
    GovernanceApproval, GovernancePayload, NodeId, NodeKind, NodePayload, PrincipalId, SpaceId,
    TopicId, WireNode, canonical_decode, node_id,
};

use crate::error::CoreError;

/// One link of a Space's governance chain: the signed governance node and the
/// detached steward approvals consenting to it (RFC 002 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceChainEntry {
    /// The exact signed governance node.
    pub wire: WireNode,
    /// Detached steward approvals for this node's `NodeId`.
    pub approvals: Vec<GovernanceApproval>,
}

/// The `(threshold, stewards)` a governance payload seats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyset {
    /// The M in M-of-N.
    pub threshold: u8,
    /// The seated principals, sorted.
    pub stewards: BTreeSet<PrincipalId>,
}

impl Keyset {
    /// Reads the keyset out of a governance payload.
    #[must_use]
    pub fn of(payload: &GovernancePayload) -> Self {
        Self {
            threshold: payload.steward_threshold,
            stewards: payload.stewards.iter().copied().collect(),
        }
    }

    /// Whether `principal` holds a steward seat.
    #[must_use]
    pub fn contains(&self, principal: &PrincipalId) -> bool {
        self.stewards.contains(principal)
    }

    /// A head keyset a quorum can actually be met in.
    #[must_use]
    pub fn is_satisfiable(&self) -> bool {
        self.threshold > 0 && usize::from(self.threshold) <= self.stewards.len()
    }
}

/// The governance state of one Space (RFC 002 §4).
///
/// `chain` is genesis first and ends at the head. `times` and `approvals` keep
/// every governance node the client has seen — including a successor whose
/// approvals have not yet reached quorum — so an approval arriving in a later
/// batch can be checked at its node's `authored_at_ms`, and a later approval
/// can complete the quorum that advances the head.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GovernanceState {
    /// Verified chain, genesis first.
    pub chain: Vec<GovernanceChainEntry>,
    /// `node_id -> authored_at_ms` for every governance node seen.
    pub times: BTreeMap<NodeId, i64>,
    /// `node_id -> retained approvals` for every governance node seen.
    pub approvals: BTreeMap<NodeId, Vec<GovernanceApproval>>,
    /// Governance nodes seen that are not (yet) chain entries: an anchor not
    /// yet anchored, or a successor whose approvals have not reached quorum.
    pub pending: BTreeMap<NodeId, WireNode>,
}

impl GovernanceState {
    /// The head keyset, or `None` when no verified chain is held.
    #[must_use]
    pub fn head_keyset(&self) -> Option<Keyset> {
        let head = self.chain.last()?;
        let payload = governance_payload(&head.wire).ok()?;
        let keyset = Keyset::of(&payload);
        keyset.is_satisfiable().then_some(keyset)
    }

    /// The head governance node's id.
    #[must_use]
    pub fn head_id(&self) -> Option<NodeId> {
        self.chain.last().map(|entry| node_id(&entry.wire.envelope))
    }

    /// The Active Hub URLs the verified head names (RFC 001 §4, `active_hubs`).
    ///
    /// Empty when no verified chain is held, or when the head's payload no
    /// longer decodes (a header-only node names nobody).
    #[must_use]
    pub fn active_hubs(&self) -> Vec<String> {
        self.chain
            .last()
            .and_then(|entry| governance_payload(&entry.wire).ok())
            .map(|payload| payload.active_hubs)
            .unwrap_or_default()
    }

    /// Whether a write acknowledgement naming `ack_head` and answered by the
    /// Hub at `responder` may be accepted (RFC 003 §1.3, `REQ-SYN-09`).
    ///
    /// The requirement is about the head the client has *verified* and the Hub
    /// it is talking to: a verdict is accepted only when it names the newest
    /// head this client holds **and** the origin the transport dialed is one
    /// of the Active Hubs that head names. Both halves are needed: a deposed
    /// Hub can report the newest head without being named by it, so the head
    /// id alone would let it clear the outbox. A head that names no Active Hub
    /// names no responder, and `None` (a transport that cannot say which Hub
    /// it spoke to) never matches. With no verified head there is nothing to
    /// fence against.
    // r[impl req-syn-09]
    #[must_use]
    pub fn accepts_ack(&self, ack_head: Option<NodeId>, responder: Option<&str>) -> bool {
        let Some(head) = self.head_id() else {
            return true;
        };
        ack_head == Some(head)
            && responder
                .is_some_and(|origin| passband_proto::names_active_hub(&self.active_hubs(), origin))
    }

    /// The head's stewards, empty when no verified chain is held.
    #[must_use]
    pub fn governors(&self) -> BTreeSet<PrincipalId> {
        self.head_keyset()
            .map(|keyset| keyset.stewards)
            .unwrap_or_default()
    }

    /// Retains one approval for `governance_node`, ignoring an exact duplicate.
    /// Returns `true` when a new approval was added.
    pub fn retain_approval(&mut self, approval: GovernanceApproval) -> bool {
        let held = self.approvals.entry(approval.governance_node).or_default();
        if held.contains(&approval) {
            return false;
        }
        held.push(approval);
        true
    }
}

/// The payload of a `Governance` wire node, after its commitment is checked.
///
/// # Errors
/// [`CoreError::Unverified`] when the node is not a `Governance` node, its
/// payload does not match its envelope commitment, or the payload does not
/// decode as a `GovernancePayload`.
pub fn governance_payload(wire: &WireNode) -> Result<GovernancePayload, CoreError> {
    if wire.envelope.kind != NodeKind::Governance {
        return Err(CoreError::Unverified(format!(
            "{} is a {:?} node, not a governance node",
            node_id(&wire.envelope),
            wire.envelope.kind
        )));
    }
    wire.verify_payload()
        .map_err(|error| CoreError::Unverified(format!("governance payload mismatch: {error}")))?;
    let Some(bytes) = wire.payload.as_deref() else {
        return Err(CoreError::Unverified(
            "governance node carries no payload".to_owned(),
        ));
    };
    match canonical_decode::<NodePayload>(bytes) {
        Ok(NodePayload::Governance(payload)) => Ok(payload),
        Ok(other) => Err(CoreError::Unverified(format!(
            "governance node payload decodes as {:?}",
            other.kind()
        ))),
        Err(error) => Err(CoreError::Unverified(format!(
            "governance payload does not decode: {error}"
        ))),
    }
}

/// Verifies a whole governance chain from its anchor forward and rebuilds the
/// Space's governance state (RFC 002 §4, `REQ-CRY-12`).
///
/// Entry 0 must be a parentless `Governance` node in the all-zero sentinel
/// Space whose `NodeId` equals `space`; every later entry must live in `space`
/// and be parented on the one before it. Each entry's approvals are counted
/// against the **prior** keyset — the entry's own payload for the anchor, the
/// previous entry's payload for a successor — and the chain must end at the
/// latest governance node the caller named (no skipping a link).
///
/// # Errors
/// [`CoreError::Unverified`] naming the rule that refused it.
pub fn verify_governance_chain(
    space: SpaceId,
    entries: &[GovernanceChainEntry],
    states: &dyn IdentityLookup,
    admission: &dyn AdmissionView,
) -> Result<GovernanceState, CoreError> {
    if entries.is_empty() {
        return Err(CoreError::Unverified(
            "a governance chain needs at least its genesis anchor".to_owned(),
        ));
    }
    let mut state = GovernanceState::default();
    let mut prior: Option<GovernancePayload> = None;
    let mut previous_id: Option<NodeId> = None;
    for (index, entry) in entries.iter().enumerate() {
        let envelope = &entry.wire.envelope;
        if envelope.kind != NodeKind::Governance {
            return Err(CoreError::Unverified(format!(
                "governance chain entry {index} is a {:?} node",
                envelope.kind
            )));
        }
        let id = node_id(envelope);
        if let Some(previous_id) = previous_id {
            if envelope.space_id != space {
                return Err(CoreError::Unverified(format!(
                    "governance chain entry {index} names another Space"
                )));
            }
            if envelope.parents.as_slice() != [previous_id] {
                return Err(CoreError::Unverified(format!(
                    "governance chain entry {index} does not supersede the previous node"
                )));
            }
        } else {
            // RFC 002 §4 / REQ-CRY-12: the anchor is a parentless Governance
            // node in the all-zero sentinel Space and its NodeId IS the SpaceId.
            if envelope.space_id != SpaceId([0; 32]) || !envelope.parents.is_empty() {
                return Err(CoreError::Unverified(
                    "the governance genesis must be a parentless node in the all-zero sentinel Space"
                        .to_owned(),
                ));
            }
            if id.0 != space.0 {
                return Err(CoreError::Unverified(format!(
                    "the governance genesis derives a different SpaceId ({id})"
                )));
            }
        }
        let payload = governance_payload(&entry.wire)?;
        envelope.validate().map_err(|error| {
            CoreError::Unverified(format!("governance node is invalid: {error}"))
        })?;
        let keyset_payload = prior.as_ref().unwrap_or(&payload);
        let tally = verify_governance(
            envelope,
            &entry.approvals,
            PriorKeyset::of(keyset_payload),
            states,
            admission,
        )
        .map_err(|error| {
            CoreError::Unverified(format!("governance chain entry {index} refused: {error}"))
        })?;
        state.times.insert(id, envelope.authored_at_ms);
        // The quorum verifier tolerates extra invalid or duplicate signatures.
        // Never retain ignored approvals as verified evidence.
        let mut verified = entry.clone();
        for ignored in tally.ignored().iter().rev() {
            verified.approvals.remove(ignored.index);
        }
        state.approvals.insert(id, verified.approvals.clone());
        state.chain.push(verified);
        prior = Some(payload);
        previous_id = Some(id);
    }
    Ok(state)
}

/// What admitting a verified grant did (RFC 005 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantAdmission {
    /// The grant is now the effective set for its `(subject, scope)`.
    Applied,
    /// A newer grant for the same `(subject, scope)` is already active.
    Superseded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ScopeKey {
    Space,
    Topic(TopicId),
}

/// The capability grants in force in one Space, replayed from its
/// `CapabilityGrant` records (RFC 005 §2.1).
///
/// Mirrors a Hub's grant book: each `(subject, scope)` has at most one active
/// grant — the newest by `(issued_at_ms, grant_id)` — so reducing or emptying a
/// grant's capabilities is a newer grant, and admission order does not matter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants {
    space: SpaceId,
    governors: BTreeSet<PrincipalId>,
    active: BTreeMap<(PrincipalId, ScopeKey), CapabilityGrant>,
}

impl Grants {
    /// An empty book for `space`, rooted in the chain head's `governors`.
    #[must_use]
    pub fn new(space: SpaceId, governors: impl IntoIterator<Item = PrincipalId>) -> Self {
        Self {
            space,
            governors: governors.into_iter().collect(),
            active: BTreeMap::new(),
        }
    }

    /// The Space this book governs.
    #[must_use]
    pub const fn space(&self) -> SpaceId {
        self.space
    }

    /// Replaces the governor set (the head keyset's stewards). Grants already
    /// admitted stay admitted: the stream replayed to here produced them under
    /// an authority that was real at the time.
    pub fn set_governors(&mut self, governors: impl IntoIterator<Item = PrincipalId>) {
        self.governors = governors.into_iter().collect();
    }

    /// Every active grant, for persistence.
    #[must_use]
    pub fn active_grants(&self) -> Vec<CapabilityGrant> {
        self.active.values().cloned().collect()
    }

    /// Rebuilds a book from the chain head's stewards and persisted grants.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] when a stored grant does not validate or
    /// names another Space.
    pub fn from_grants(
        space: SpaceId,
        governors: impl IntoIterator<Item = PrincipalId>,
        grants: Vec<CapabilityGrant>,
    ) -> Result<Self, CoreError> {
        let mut book = Self::new(space, governors);
        for grant in grants {
            grant.validate().map_err(|error| {
                CoreError::Unverified(format!("stored grant is malformed: {error}"))
            })?;
            let Some(key) = book.key(&grant.scope) else {
                return Err(CoreError::Unverified(
                    "stored grant names another Space".to_owned(),
                ));
            };
            let slot = (grant.subject, key);
            let replace = match book.active.get(&slot) {
                Some(current) => {
                    (grant.issued_at_ms, grant.grant_id) > (current.issued_at_ms, current.grant_id)
                },
                None => true,
            };
            if replace {
                book.active.insert(slot, grant);
            }
        }
        Ok(book)
    }

    /// Verifies and admits one grant as a client replaying an ordered stream.
    ///
    /// Order: grant shape (`grant_id`, window), the grant's Space, the issuer's
    /// certified device at `issued_at_ms`, the
    /// `passband:v1:capability-grant` signature, and finally the issuer's
    /// authority: a governor of the Space's governance chain, or a holder of
    /// `ManageCapabilities` in the grant's own scope at `issued_at_ms`
    /// (RFC 005 §2.1). The supersede rule keeps the newest grant for each
    /// `(subject, scope)`.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] naming the rule that refused it.
    pub fn admit(
        &mut self,
        grant: &CapabilityGrant,
        states: &dyn IdentityLookup,
        admission: &dyn AdmissionView,
    ) -> Result<GrantAdmission, CoreError> {
        self.admit_or_replay(grant, states, admission, false)
    }

    pub(crate) fn admit_or_replay(
        &mut self,
        grant: &CapabilityGrant,
        states: &dyn IdentityLookup,
        admission: &dyn AdmissionView,
        replay: bool,
    ) -> Result<GrantAdmission, CoreError> {
        self.admit_or_replay_at(grant, states, admission, replay, false)
    }

    /// [`Self::admit_or_replay`] with the pass's authority rule: when
    /// `positioned`, the issuer's authority is judged by the grants in force at
    /// this record's stream position (RFC 005 §2.2), the same set the Hub
    /// enforced when it admitted the grant; otherwise by the signer-timestamp
    /// window, which is all an unpositioned archive has.
    pub(crate) fn admit_or_replay_at(
        &mut self,
        grant: &CapabilityGrant,
        states: &dyn IdentityLookup,
        admission: &dyn AdmissionView,
        replay: bool,
        positioned: bool,
    ) -> Result<GrantAdmission, CoreError> {
        grant.validate().map_err(|error| {
            CoreError::Unverified(format!("capability grant is malformed: {error}"))
        })?;
        let Some(key) = self.key(&grant.scope) else {
            return Err(CoreError::Unverified(
                "capability grant is for another Space".to_owned(),
            ));
        };
        let devices = KeyLogResolver(states);
        let device = authorize_device_at(
            &devices,
            admission,
            grant.issued_by,
            grant.issuer_device_seq,
            grant.issued_at_ms,
        )
        .map_err(|error| refused("capability grant", error))?;
        verify_signed_object(&device.signer, grant, &grant.signature)
            .map_err(|error| refused("capability grant", error))?;
        // The issuer's original authority was checked before the receipt
        // was stored. Re-delivery must never reinstall a superseded grant.
        if replay {
            return Ok(GrantAdmission::Superseded);
        }
        let issuer_holds = if positioned {
            self.effective_in_force(grant.issued_by, &grant.scope, grant.issued_at_ms)
        } else {
            self.effective(grant.issued_by, &grant.scope, grant.issued_at_ms)
        };
        if !self.governors.contains(&grant.issued_by)
            && !issuer_holds.contains(&Capability::ManageCapabilities)
        {
            return Err(CoreError::Unverified(format!(
                "capability grant refused: {} holds no ManageCapabilities or steward seat for {:?}",
                grant.issued_by, grant.scope
            )));
        }
        let slot = (grant.subject, key);
        if let Some(current) = self.active.get(&slot)
            && (current.issued_at_ms, current.grant_id) >= (grant.issued_at_ms, grant.grant_id)
        {
            return Ok(GrantAdmission::Superseded);
        }
        self.active.insert(slot, grant.clone());
        Ok(GrantAdmission::Applied)
    }

    /// Effective capabilities of `subject` in `scope` at `at_ms`: the union of
    /// its live space-level grant and, for a topic scope, its live grant for
    /// that topic (RFC 005 §2.1). A scope in another Space holds nothing.
    ///
    /// This is the **signer-timestamp** view, for a frame that carries no Hub
    /// stream position (a cursorless archive, a legacy seq-less frontier reply)
    /// where a timestamp is all there is. A positioned frame is judged with
    /// [`Self::effective_in_force`] instead (RFC 005 §2.2, `REQ-AGT-10`).
    #[must_use]
    pub fn effective(
        &self,
        subject: PrincipalId,
        scope: &CapabilityScope,
        at_ms: i64,
    ) -> BTreeSet<Capability> {
        let Some(key) = self.key(scope) else {
            return BTreeSet::new();
        };
        let mut slots = vec![(subject, ScopeKey::Space)];
        if key != ScopeKey::Space {
            slots.push((subject, key));
        }
        slots
            .iter()
            .filter_map(|slot| self.active.get(slot))
            .filter(|grant| live(grant, at_ms))
            .flat_map(|grant| grant.capabilities.iter().copied())
            .collect()
    }

    /// Whether `subject` holds `capability` in `scope` at `at_ms`.
    #[must_use]
    pub fn holds(
        &self,
        subject: PrincipalId,
        scope: &CapabilityScope,
        capability: Capability,
        at_ms: i64,
    ) -> bool {
        self.effective(subject, scope, at_ms).contains(&capability)
    }

    /// Effective capabilities of `subject` in `scope` **at the stream position
    /// this book has been replayed to** (RFC 005 §2.2, `REQ-AGT-10`).
    ///
    /// The book already is the reduce of every `CapabilityGrant` sequenced at or
    /// before that position — the newest per `(subject, scope)` — which is the
    /// grant set in force there. A positioned frame is admitted or refused on
    /// this set, not on the timestamp the signer wrote, because the Hub judges
    /// every write at its own admission clock (RFC 005 §8.8) and a signer
    /// chooses `authored_at_ms`.
    ///
    /// `written_at_ms` is the frame's own timestamp and is used for one thing
    /// only: a grant's `expires_at_ms` cannot be re-evaluated against an
    /// admission clock the client never sees, but RFC 001 §2.5 rule 5 bounds
    /// every accepted frame by `authored_at_ms <= hub_now_ms +
    /// `MAX_FUTURE_SKEW_MS`. A grant is live for `at_ms < expires_at_ms`, so the
    /// latest admission it can cover is `expires - 1`; the latest authored time
    /// consistent with that is `expires - 1 + MAX_FUTURE_SKEW_MS`. A frame
    /// dated at or after `expires + MAX_FUTURE_SKEW_MS` therefore cannot have
    /// been admitted while the grant was live and is refused; anything earlier
    /// is admitted at its position. A superseded or
    /// revoked grant is a newer record at a later position, so a frame after it
    /// is judged by the newer grant and backdating cannot revive the old one.
    // r[impl req-agt-10]
    #[must_use]
    pub fn effective_in_force(
        &self,
        subject: PrincipalId,
        scope: &CapabilityScope,
        written_at_ms: i64,
    ) -> BTreeSet<Capability> {
        let Some(key) = self.key(scope) else {
            return BTreeSet::new();
        };
        let mut slots = vec![(subject, ScopeKey::Space)];
        if key != ScopeKey::Space {
            slots.push((subject, key));
        }
        slots
            .iter()
            .filter_map(|slot| self.active.get(slot))
            .filter(|grant| live_at_position(grant, written_at_ms))
            .flat_map(|grant| grant.capabilities.iter().copied())
            .collect()
    }

    /// Whether `subject` holds `capability` in `scope` at the stream position
    /// this book has been replayed to. See [`Self::effective_in_force`].
    #[must_use]
    pub fn holds_in_force(
        &self,
        subject: PrincipalId,
        scope: &CapabilityScope,
        capability: Capability,
        written_at_ms: i64,
    ) -> bool {
        self.effective_in_force(subject, scope, written_at_ms)
            .contains(&capability)
    }

    fn key(&self, scope: &CapabilityScope) -> Option<ScopeKey> {
        match *scope {
            CapabilityScope::Space { id } if id == self.space => Some(ScopeKey::Space),
            CapabilityScope::Topic { space_id, topic_id } if space_id == self.space => {
                Some(ScopeKey::Topic(topic_id))
            },
            _ => None,
        }
    }
}

fn live(grant: &CapabilityGrant, at_ms: i64) -> bool {
    grant.issued_at_ms <= at_ms && grant.expires_at_ms.is_none_or(|expires| at_ms < expires)
}

/// The expiry bound a positioned check can still prove without the Hub's
/// admission clock (RFC 001 §2.5 rule 5: an accepted frame has
/// `authored_at_ms <= hub_now_ms + MAX_FUTURE_SKEW_MS`). A live admission needs
/// `hub_now_ms < expires_at_ms`, so its latest value is `expires - 1` and the
/// latest authored time it can explain is `expires - 1 + skew`; the bound is
/// therefore strict. See [`Grants::effective_in_force`].
fn live_at_position(grant: &CapabilityGrant, written_at_ms: i64) -> bool {
    grant.expires_at_ms.is_none_or(|expires| {
        written_at_ms < expires.saturating_add(passband_proto::MAX_FUTURE_SKEW_MS)
    })
}

/// Delegation certificates and revocations the stream has carried
/// (RFC 002 §2.5.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delegations {
    certs: BTreeMap<DelegationId, DelegationCert>,
    revokes: Vec<DelegationRevoke>,
}

impl Delegations {
    /// Records one verified certificate, keyed by `cert_id`. Idempotent for an
    /// identical duplicate.
    ///
    /// Authority checks resolve one exact cert, never a chain. Being another
    /// principal's delegate does not remove one's own capabilities.
    ///
    /// # Errors
    /// [`CoreError::Unverified`] when the certificate is equivocal.
    pub fn insert_cert(&mut self, cert: DelegationCert) -> Result<bool, CoreError> {
        if let Some(held) = self.certs.get(&cert.cert_id) {
            if held != &cert {
                return Err(CoreError::Unverified(format!(
                    "delegation certificate {} is equivocal",
                    cert.cert_id
                )));
            }
            return Ok(false);
        }
        self.certs.insert(cert.cert_id, cert);
        Ok(true)
    }

    /// Records one signed revocation, deduplicated by `(cert_id, revoked_at_ms)`.
    pub fn insert_revoke(&mut self, revoke: DelegationRevoke) -> bool {
        if self.revokes.iter().any(|held| {
            held.cert_id == revoke.cert_id && held.revoked_at_ms == revoke.revoked_at_ms
        }) {
            return false;
        }
        self.revokes.push(revoke);
        true
    }

    /// A held certificate by id.
    #[must_use]
    pub fn cert(&self, cert_id: &DelegationId) -> Option<&DelegationCert> {
        self.certs.get(cert_id)
    }

    /// A certificate whose `delegate` is `principal` (RFC 002 §2.5.5: a
    /// `DelegationRef` resolves the cert whose `delegate == Node.author`).
    #[must_use]
    pub fn cert_for_delegate(&self, principal: PrincipalId) -> Option<&DelegationCert> {
        self.certs.values().find(|cert| cert.delegate == principal)
    }

    /// Every held certificate, ordered by id.
    #[must_use]
    pub fn certs(&self) -> Vec<DelegationCert> {
        self.certs.values().cloned().collect()
    }

    /// Every held revocation.
    #[must_use]
    pub fn revokes(&self) -> &[DelegationRevoke] {
        &self.revokes
    }
}

/// Verifies a certificate's shape, delegator device and signature, and checks
/// it is inside this Space when its scope pins a Space.
///
/// # Errors
/// [`CoreError::Unverified`] naming the rule that refused it.
pub fn verify_cert_for_space(
    cert: &DelegationCert,
    space: SpaceId,
    devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> Result<(), CoreError> {
    verify_delegation_cert(cert, devices, admission)
        .map_err(|error| refused("delegation cert", error))?;
    if cert.space_scope.is_some_and(|pinned| pinned != space) {
        return Err(CoreError::Unverified(
            "delegation cert is pinned to another Space".to_owned(),
        ));
    }
    Ok(())
}

/// The `CoreError::Unverified` shape for a refusal from `passband_crypto`.
pub(crate) fn refused(what: &str, error: impl std::fmt::Display) -> CoreError {
    CoreError::Unverified(format!("{what} refused: {error}"))
}
