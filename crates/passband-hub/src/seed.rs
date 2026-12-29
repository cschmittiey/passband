// SPDX-License-Identifier: AGPL-3.0-only

//! Client-seeded Hub resurrection and the live-write admission a `HealPush`
//! needs (RFC 003 §1.4, `REQ-SYN-10`; RFC 001 §2.3, §2.5).
//!
//! Two things live here because they are the same decision seen twice:
//!
//! * [`GrantAdmission`] — the admission a pushed object gets. A `HealPush` is a
//!   *write*: it merges objects into a Space that other people are reading, so it
//!   must satisfy exactly the rules a live `Post`/`NamingOp` satisfies (decision
//!   `REQ-SYN-10` on the first slice: "HealPush needed live-write admission, not
//!   just signatures"). It is built from M1-09's one capability check
//!   ([`GrantBook::require`]) plus the kind-specific authorship rules of RFC 001
//!   §2.3, so a human and an agent holding the same grant get the same answer
//!   (`REQ-AGT-01`).
//! * [`accept_import`] — the `ImportSeed` half of total wipeout recovery. A fresh
//!   empty Hub in [`HubMode::ImportSeed`] takes the union of surviving client
//!   caches, verifies every record, and rebuilds Layer 1 and Layer 2 so the
//!   partition matches the Hub that died.
//!
//! # What is derived, and what is refused
//!
//! Layer 2 is never accepted from the client. A seeding upload carries signed
//! nodes and signed naming ops; the Hub replays the ops through the pure engine
//! ([`passband_dag::replay`]) and diffs the result. So a seeder cannot assert a
//! topic partition, only the signed history that implies one — the whole reason
//! the resurrection is trustless.
//!
//! Everything the Hub cannot verify is refused rather than stored. That is why
//! blobs need a [`BlobSink`]: verifying a blob's content address proves *what*
//! it is, not that this Hub has somewhere to keep it, and silently accepting
//! bytes that are then dropped would tell a seeder its history was recovered
//! when it was not.
//!
//! # What is verified but not persisted
//!
//! `SignedRecord`s other than key-log entries are verified (signature, identity,
//! delegation window) and counted, but the membership tables that would hold
//! them are #78's work: `capability_grants`, handles, operators and delegation
//! certificates have no Home in this schema yet. (Governance approvals are the
//! exception: they travel with an accepted governance-chain node into
//! `governance_nodes`, because `/policy` must be able to count them.) Refusing
//! to invent one is deliberate — a `CapabilityGrant` written into a table
//! nothing reads is worse than an honest "verified, not stored", because the
//! first looks like authorization and the second does not.

use std::collections::{BTreeMap, BTreeSet};

use crate::StreamCursor;
use crate::agents::GrantBook;
use crate::store::{GovernanceChainNode, HubStore, SignatureVerifier, StoreError};
use crate::sync::{HealAck, HealRejection, NodeAdmission, accept_heal_push};
use passband_crypto::{
    CryptoError, DeviceResolver, IdentityState, NoAdmissionEvidence, PriorKeyset, replay_key_log,
    verify_delegation_cert, verify_governance,
};
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, GovernanceApproval, GovernancePayload, HealPush,
    ImportSeed, NamingOpKind, NodeId, NodeKind, PrincipalId, PrincipalKeyLog, RefusalCode,
    SignedNamingOp, SignedRecord, SpaceId, SpaceVisibility, WireNode, canonical_decode, node_id,
};

/// What a Hub is allowed to accept right now (RFC 003 §1.4).
///
/// A Hub destroyed with no surviving Mirror is replaced by a fresh empty one that
/// starts in [`Self::ImportSeed`]. The mode exists as an explicit value rather
/// than a flag on the listener because it changes *what a write is*: in seed mode
/// a client uploads history, and in live mode it authors new history. Accepting
/// both at once would let a seeder silently become a writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HubMode {
    /// Ordinary operation: clients post, naming ops apply, healing repairs tails.
    #[default]
    Live,
    /// Resurrection: `ImportSeed` uploads are accepted, new authorship is not.
    ImportSeed,
}

impl HubMode {
    /// Whether a `Frame::ImportSeed` may be processed.
    #[must_use]
    pub const fn accepts_import(self) -> bool {
        matches!(self, Self::ImportSeed)
    }

    /// Whether a client may author new objects (a `Post`, a naming op).
    #[must_use]
    pub const fn accepts_writes(self) -> bool {
        matches!(self, Self::Live)
    }
}

/// Where this Hub is allowed to put recovered blob bytes.
///
/// Deliberately not a `Vec<u8>` return: a Hub whose object store is not
/// configured must fail the blob, not accept it and lose it.
pub trait BlobSink: Sync {
    /// Stores `bytes` under their already-verified content address.
    ///
    /// # Errors
    /// Any reason the bytes were not stored. The caller reports it per blob.
    fn put(&self, hash: [u8; 32], bytes: &[u8]) -> Result<(), String>;
}

/// A Hub with no blob storage: accepts no blob bytes.
///
/// The honest default. Registering a blob's metadata without its bytes would
/// make a later read 404 on content the Hub claims to have.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoBlobs;

impl BlobSink for NoBlobs {
    fn put(&self, _hash: [u8; 32], _bytes: &[u8]) -> Result<(), String> {
        Err("this Hub has no blob storage configured".to_owned())
    }
}

/// The principal that authored a node, for the authorship rules of RFC 001 §2.3.
///
/// A trait rather than a store handle so [`GrantAdmission`] stays pure and a
/// test can drive it without PostgreSQL; the caller prefetches the small set of
/// targets a push names.
pub trait TargetAuthor: Sync {
    /// `Some(author)` when this Space has the node, `None` when it does not.
    fn author_of(&self, space: SpaceId, node: NodeId) -> Option<PrincipalId>;
}

/// A map is enough for a Hub that prefetched the targets a push names.
///
/// `TargetAuthor` is required to be `Sync` because [`GrantAdmission`] is an
/// `impl NodeAdmission + Sync` on an async write path, so the reference it holds
/// travels with the future.
impl TargetAuthor for BTreeMap<NodeId, PrincipalId> {
    fn author_of(&self, _space: SpaceId, node: NodeId) -> Option<PrincipalId> {
        self.get(&node).copied()
    }
}

/// Refuses everything: the admission of a Hub with no grant book.
///
/// Fail closed on purpose. A Hub with no grant book for a Space must refuse a
/// `HealPush` rather than merge objects nobody is known to be allowed to write.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefuseAll;

impl NodeAdmission for RefuseAll {
    fn admit(
        &self,
        _space: SpaceId,
        node: &WireNode,
        _target_author: Option<PrincipalId>,
    ) -> Result<(), RefusalCode> {
        Err(RefusalCode::PermissionDenied {
            capability: capability_for_node(node.envelope.kind),
        })
    }

    fn admit_naming(
        &self,
        _space: SpaceId,
        op: &SignedNamingOp,
        _opens_own_root: bool,
    ) -> Result<(), RefusalCode> {
        Err(RefusalCode::PermissionDenied {
            capability: capability_for_naming(&op.op),
        })
    }
}

/// The live-write admission a pushed object gets, built from the real
/// capability grants (RFC 005 §2.1) and the authorship rules of RFC 001 §2.3.
///
/// # Clock
///
/// Authority is judged at `now_ms`, the Hub's admission clock — never at the
/// object's own `authored_at_ms`. A signer chooses its timestamps, so judging a
/// lapsed grant, an expired delegation or a revocation cutoff at the signer's
/// clock is exactly the backdating hole M1-09's review found: a manager whose
/// grant expired could keep issuing grants by dating them inside the old window.
/// The signed time is still used for the *signature* rules, which is what
/// RFC 002 §2.5.2 scopes it to.
///
/// # Scope
///
/// Capabilities are checked at Space scope. A topic-scoped grant is stricter
/// than a Space grant and topic ownership is derived from the signed op log,
/// which a pushing client is not trusted to have applied yet, so the check would
/// have to run after the merge — i.e. after the object was already stored. That
/// ordering is the bug, not the fix, so a topic-scoped grant does not authorize a
/// pushed object and the refusal names the capability at Space scope. A Hub that
/// stores per-topic authority can widen this deliberately.
#[derive(Clone, Copy)]
pub struct GrantAdmission<'a> {
    grants: &'a GrantBook,
    authors: &'a dyn TargetAuthor,
    now_ms: i64,
}

impl<'a> GrantAdmission<'a> {
    /// Binds a grant book to the authorship evidence the `Edit`/`Redact` rules
    /// need, judged at `now_ms` (the Hub's admission clock).
    ///
    /// Device validity is not re-decided here: the caller's
    /// [`SignatureVerifier`] already resolved each author's certified device
    /// from a replayed key log, which is the one place that rule lives
    /// (`REQ-CRY-11`).
    #[must_use]
    pub fn new(grants: &'a GrantBook, authors: &'a dyn TargetAuthor, now_ms: i64) -> Self {
        Self {
            grants,
            authors,
            now_ms,
        }
    }

    fn require(
        &self,
        space: SpaceId,
        subject: PrincipalId,
        capability: Capability,
    ) -> Result<(), RefusalCode> {
        self.grants.require(
            subject,
            &CapabilityScope::Space { id: space },
            capability,
            self.now_ms,
        )
    }
}

impl NodeAdmission for GrantAdmission<'_> {
    // r[impl req-syn-10]
    // r[impl req-agt-01]
    fn admit(
        &self,
        space: SpaceId,
        node: &WireNode,
        target_author: Option<PrincipalId>,
    ) -> Result<(), RefusalCode> {
        let envelope = &node.envelope;
        let author = envelope.author;
        match envelope.kind {
            // RFC 001 §2.3: only the original target's author may submit a
            // valid `Edit`. The target's author comes from the store, never from
            // the pushed node, so an author cannot claim its own authority.
            NodeKind::Edit => {
                let Some(target) = envelope.target else {
                    return Err(RefusalCode::UnknownNode {
                        node_id: node_id(envelope),
                    });
                };
                let owner = target_author.or_else(|| self.authors.author_of(space, target));
                match owner {
                    Some(owner) if owner == author => Ok(()),
                    // An unknown target is not this rule's refusal: the merge
                    // reports `MissingParent` for it, which is more precise.
                    None => Ok(()),
                    Some(_) => Err(RefusalCode::PermissionDenied {
                        capability: Capability::Moderate,
                    }),
                }
            },
            // RFC 001 §2.3: `Redact` is valid for the target's author **or** a
            // holder of `Moderate`.
            NodeKind::Redact => {
                let Some(target) = envelope.target else {
                    return Err(RefusalCode::UnknownNode {
                        node_id: node_id(envelope),
                    });
                };
                let owner = target_author.or_else(|| self.authors.author_of(space, target));
                match owner {
                    Some(owner) if owner == author => Ok(()),
                    None => Ok(()),
                    Some(_) => self.require(space, author, Capability::Moderate),
                }
            },
            NodeKind::SystemEvent => {
                let Some(bytes) = node.payload.as_deref() else {
                    return Err(RefusalCode::UnknownNode {
                        node_id: node_id(envelope),
                    });
                };
                let Ok(passband_proto::NodePayload::SystemEvent(event)) =
                    passband_proto::canonical_decode::<passband_proto::NodePayload>(bytes)
                else {
                    return Err(RefusalCode::DisconnectedRun);
                };
                // The heal path holds no graph, so a moderation notice is
                // judged at Space scope (stricter than topic scope). The live
                // path narrows it to the target's home topic.
                match system_event_rule(&event, author, None)? {
                    SystemEventAuthority::None => Ok(()),
                    SystemEventAuthority::Moderate(Some(topic_id)) => self.grants.require(
                        author,
                        &CapabilityScope::Topic {
                            space_id: space,
                            topic_id,
                        },
                        Capability::Moderate,
                        self.now_ms,
                    ),
                    SystemEventAuthority::Moderate(None) => {
                        self.require(space, author, Capability::Moderate)
                    },
                    SystemEventAuthority::ManageCapabilities => {
                        self.require(space, author, Capability::ManageCapabilities)
                    },
                }
            },
            kind => self.require(space, author, capability_for_node(kind)),
        }
    }

    fn admit_naming(
        &self,
        space: SpaceId,
        op: &SignedNamingOp,
        opens_own_root: bool,
    ) -> Result<(), RefusalCode> {
        let direct = self.require(space, op.actor, capability_for_naming(&op.op));
        if direct.is_err() && opens_own_root {
            return self.require(space, op.actor, Capability::Post);
        }
        direct
    }
}

/// The capability a node kind costs (RFC 005 §2.1, RFC 001 §3.3).
///
/// The same mapping the guest gate uses, kept in one function so a guest, a
/// member and a healed push cannot disagree about what writing a `Reaction`
/// requires.
#[must_use]
pub fn capability_for_node(kind: NodeKind) -> Capability {
    match kind {
        NodeKind::Proposal => Capability::Propose,
        NodeKind::Vote | NodeKind::ProposalDecision => Capability::DecideProposals,
        NodeKind::Reaction => Capability::React,
        NodeKind::Crystallize => Capability::Crystallize,
        NodeKind::Governance => Capability::ManageCapabilities,
        // RFC 001 §2.3: `SystemEvent` is a normal Layer 1 node authored by the
        // initiating principal (a joining member, moderator, host), never a Hub
        // banner, so it costs the ordinary write capability.
        NodeKind::SystemEvent => Capability::Post,
        // `Edit` is authorship-gated and `Redact` is authorship-or-Moderate;
        // both fall back to the write capability for a non-author caller.
        _ => Capability::Post,
    }
}

/// Who may author each `SystemEventPayload` variant (RFC 001 §2.3).
///
/// A `SystemEvent` is a normal Layer 1 node, so the live path and the heal
/// path must both apply this rule: a self-join is ordinary membership, while
/// a moderation notice (`Kicked`, `Banned`, `Muted`, `ModRemoved`) needs
/// `Moderate` in the target's topic or the Space, a `CapabilityChanged` needs
/// `ManageCapabilities`, and a variant with no defined rule is refused rather
/// than trusted. `Joined`/`Left` may only name their own author: a member
/// cannot announce that somebody else joined or left.
///
/// `target_home` is the home topic of the referenced node (`ModRemoved`'s
/// target), resolved by the same `passband_dag::ownership::resolve` the rest
/// of the Hub uses. `None` means the Space does not hold that node.
pub fn system_event_rule(
    event: &passband_proto::SystemEventPayload,
    author: passband_proto::PrincipalId,
    target_home: Option<passband_proto::TopicId>,
) -> Result<SystemEventAuthority, RefusalCode> {
    use passband_proto::SystemEventPayload as E;
    match event {
        E::Joined { principal } | E::Left { principal } => {
            if *principal == author {
                Ok(SystemEventAuthority::None)
            } else {
                Err(RefusalCode::PermissionDenied {
                    capability: Capability::Moderate,
                })
            }
        },
        E::Kicked { .. } | E::Banned { .. } | E::Muted { .. } => {
            Ok(SystemEventAuthority::Moderate(None))
        },
        E::ModRemoved { .. } => Ok(SystemEventAuthority::Moderate(target_home)),
        E::CapabilityChanged { .. } => Ok(SystemEventAuthority::ManageCapabilities),
        // `HistoryRequested` is a client-to-client request liveness rule, not a
        // public notice; `Voice*` and `TopicEvent` have no authorization rule
        // yet. Refusing is the only safe answer until one exists.
        _ => Err(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities,
        }),
    }
}

/// What a `SystemEventPayload` variant requires of its author.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemEventAuthority {
    /// The author speaks only for itself (self-join/leave).
    None,
    /// `Moderate` in the given topic (when the target has one) or the Space.
    Moderate(Option<passband_proto::TopicId>),
    /// `ManageCapabilities` at Space scope.
    ManageCapabilities,
}

/// The capability a naming op costs, except the `CreateTopic` that `Post` covers
/// ([`passband_dag::opens_own_root`]).
#[must_use]
pub fn capability_for_naming(op: &NamingOpKind) -> Capability {
    match op {
        NamingOpKind::Move { .. } => Capability::MoveRun,
        NamingOpKind::Rename { .. } => Capability::RenameTopic,
        NamingOpKind::Unname { .. } => Capability::UnnameTopic,
        NamingOpKind::CreateTopic { .. } | NamingOpKind::Name { .. } => Capability::NameTopic,
    }
}

/// Why one seeded object was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportRejection {
    /// The record's signature did not verify.
    Forged,
    /// The bytes are not the canonical encoding of the record they claim to be.
    Tampered,
    /// The record belongs to another Space, or to no Space this Hub hosts.
    WrongSpace,
    /// The record is for an E2EE Space, whose signed DAG this Hub never holds.
    WrongVisibility,
    /// The key log's own replay refused it (broken chain, ineligible key,
    /// invalid entry signature). The log is refused whole, never by prefix.
    KeyLog(String),
    /// This build cannot check the record (missing ML-DSA support, say). Kept
    /// distinct from `Forged` because "cannot check" is not "forged".
    Unverifiable(String),
    /// The blob's bytes do not hash to the address they were sent under.
    BlobDigest,
    /// The Hub has nowhere to put the blob.
    NoBlobStore(String),
    /// A governance approval that did not count, so the node's threshold was
    /// never reached (RFC 002 §4), or two distinct quorate governance
    /// successors competing at one position (an unresolved `OQ-CRY-4(a)` fork
    /// this Hub refuses to choose between).
    Governance(String),
}

/// What one `ImportSeed` did.
///
/// Per-object verdicts, mirroring [`HealAck`]: every pushed object is either
/// merged or named in a rejection list, never silently dropped.
#[derive(Debug, Default)]
pub struct ImportOutcome {
    /// Layer 1 nodes and Layer 2 naming ops, with a verdict per object.
    pub history: HealAck,
    /// Key-log entries persisted, per principal.
    pub key_logs: BTreeMap<PrincipalId, usize>,
    pub rejected_key_logs: Vec<(PrincipalId, ImportRejection)>,
    /// Signed records that verified but have no table to live in yet (#78).
    pub records_verified: usize,
    pub rejected_records: Vec<(usize, ImportRejection)>,
    /// Governance heads the chain accepted, genesis first.
    pub governance_chain: Vec<NodeId>,
    pub governance_head: Option<NodeId>,
    pub rejected_governance: Vec<(NodeId, ImportRejection)>,
    /// Blobs stored, by content address.
    pub blobs_stored: Vec<[u8; 32]>,
    pub rejected_blobs: Vec<([u8; 32], ImportRejection)>,
    /// The Space cursor the seeder should resume from.
    pub cursor: StreamCursor,
}

impl ImportOutcome {
    /// Whether every pushed object was taken.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.history.rejected.is_empty()
            && self.history.rejected_naming_ops.is_empty()
            && self.rejected_key_logs.is_empty()
            && self.rejected_records.is_empty()
            && self.rejected_governance.is_empty()
            && self.rejected_blobs.is_empty()
    }
}

/// Merges one `ImportSeed` into a Space (RFC 003 §1.4, `REQ-SYN-10`).
///
/// The order is load-bearing:
///
/// 1. **Key logs first.** They are the one thing in a seed that authenticates
///    itself: [`replay_key_log`] checks every entry against the root the chain
///    commits to. Everything else is verified *against the identities they
///    establish*, and a replacement Hub that was just wiped has an empty device
///    table — verifying history first would refuse exactly the history those
///    logs describe.
/// 2. **Layer 1** — ordinary nodes through [`accept_heal_push`], so a seeded
///    node gets the same signature, parent, nonce and admission checks a live
///    write gets. Governance nodes are deliberately *not* in this pass: a
///    governance node whose quorum was never reached must not enter the DAG.
/// 3. **Governance chain** — anchored on the genesis node (`space_id` = the
///    all-zero sentinel, `SpaceId := NodeId(genesis)` per RFC 002 §4 /
///    `REQ-CRY-12`), walked forward, each node's detached approvals counted
///    against the **prior** keyset. The accepted chain is reported and stored in
///    `governance_nodes` (migration 0009), apart from `dag_nodes`, so an
///    unquorate node never enters the DAG and a quorate one is never faked into
///    it either. A fork between two distinct quorate successors is left
///    unresolved (`OQ-CRY-4(a)`): the walk stops at the last unambiguous node.
/// 4. **Layer 2** — the naming ops replayed over the now-complete node set, which
///    is what happens inside [`HubStore::seed_naming`].
/// 5. **Blobs** — content addresses checked, then handed to the caller's
///    [`BlobSink`].
///
/// Uploading the same seed twice changes nothing: nodes are content-addressed,
/// naming ops are deduplicated by `op_id`, key-log entries by
/// `(principal, log_seq)`, and blobs by hash.
///
/// # Errors
/// Only conditions that make the *frame* meaningless: an unknown Space, an E2EE
/// Space (whose DAG this Hub never holds), or a database failure. Everything
/// attributable to one object is a rejection, not an error.
// r[impl req-syn-10]
pub async fn accept_import(
    store: &HubStore,
    space: SpaceId,
    verifier: &(impl SignatureVerifier + Sync),
    admission: &(impl NodeAdmission + Sync),
    seed: &ImportSeed,
    blobs: &dyn BlobSink,
) -> Result<ImportOutcome, StoreError> {
    // r[impl req-cry-06]
    if store.space_visibility(space).await? == SpaceVisibility::E2eePrivate {
        return Err(StoreError::WrongVisibility);
    }
    let mut outcome = ImportOutcome::default();

    // 1. Key logs: authenticated, then persisted. "Trust the prefix" is how a
    //    forged device certificate gets in, so a log verifies whole or not at
    //    all, and a fork is reported per principal instead of aborting the seed.
    for log in &seed.key_logs {
        let claimed = claimed_principal(log);
        match verify_key_log(log) {
            Ok(state) => match store.store_key_log(&state, log).await {
                Ok(stored) => {
                    outcome.key_logs.insert(state.principal_id(), stored);
                },
                Err(StoreError::KeyLogFork { log_seq, .. }) => outcome.rejected_key_logs.push((
                    state.principal_id(),
                    ImportRejection::KeyLog(format!(
                        "fork at log_seq {log_seq}: the Hub already holds a different entry there"
                    )),
                )),
                Err(other) => return Err(other),
            },
            Err(rejection) => outcome.rejected_key_logs.push((claimed, rejection)),
        }
    }
    let identities = store.key_log_states().await?;
    let devices = crate::store::KeyLogDevices::new(identities.clone());
    // A fresh Hub's caller holds no devices; the logs this seed just installed
    // are the bootstrap. Accept either, so a seed into an empty Hub is not
    // refused by the very table it is about to fill.
    let verifier = SeedVerifier(verifier, &devices);

    // 2. Layer 1: ordinary nodes.
    outcome.history = accept_heal_push(
        store,
        space,
        &verifier,
        admission,
        &HealPush {
            nodes: seed.nodes.clone(),
            naming_ops: seed.naming_ops.clone(),
        },
    )
    .await?;

    // 3. Governance chain: verified from its anchor, then stored (RFC 002 §4).
    //
    // A successor names its predecessor as a parent (RFC 002 §4), and the chain
    // starts at the genesis node, which lives in the all-zero sentinel space. A
    // `dag_edges` row cannot join two Spaces (AGENTS.md rule 5 / `REQ-DAG-09`),
    // so the chain gets its own table (`governance_nodes`, migration 0009) holding
    // the signed `WireNode` bytes and the detached approvals. Only the accepted
    // chain is stored: an unquorate or tampered node never reaches a reader.
    let approvals = governance_approvals(&seed.records);
    let (accepted, head, rejected) =
        verify_governance_chain(space, &seed.governance_nodes, &approvals, &identities);
    // Replaying an older prefix is a no-op, never a rollback (REQ-SYN-09): the
    // stored chain and head only move when the verified chain extends what the
    // Hub already holds. A seed that stops early (or predates the stored head)
    // leaves both untouched, exactly like re-uploading the same seed. The
    // stored-prefix check, chain write and head install are one Space-locked
    // transaction so a partial failure cannot strand a chain without its head.
    store
        .commit_governance_chain(space, &accepted, head)
        .await?;
    let chain: Vec<NodeId> = accepted
        .iter()
        .map(|node| node_id(&node.wire.envelope))
        .collect();
    outcome.governance_chain = chain;
    outcome.rejected_governance = rejected;
    outcome.governance_head = store.governance_head(space).await?.map(|head| head.node_id);

    // 4. Signed records with no table yet (#78). Verified, counted, never
    //    pretended into storage.
    let mut nodes: BTreeMap<NodeId, &WireNode> = BTreeMap::new();
    for node in seed.nodes.iter().chain(seed.governance_nodes.iter()) {
        nodes.insert(node_id(&node.envelope), node);
    }
    for (index, record) in seed.records.iter().enumerate() {
        match verify_record(record, &identities, &nodes) {
            Ok(()) => outcome.records_verified += 1,
            Err(rejection) => outcome.rejected_records.push((index, rejection)),
        }
    }

    // 5. Blobs: check the content address before asking anyone to keep the bytes.
    for (hash, bytes) in &seed.blobs {
        let hash: [u8; 32] = (*hash).into();
        if blake3::hash(bytes).as_bytes() != &hash {
            outcome
                .rejected_blobs
                .push((hash, ImportRejection::BlobDigest));
            continue;
        }
        match blobs.put(hash, bytes) {
            Ok(()) => outcome.blobs_stored.push(hash),
            Err(reason) => outcome
                .rejected_blobs
                .push((hash, ImportRejection::NoBlobStore(reason))),
        }
    }

    outcome.cursor = store.space_cursor(space).await?;
    Ok(outcome)
}

/// A signature verifier that accepts a device the caller's resolver knows, or one
/// the Hub's persisted key logs establish.
///
/// This exists so a seed into a wiped Hub can verify the history it is importing
/// using the identity chain it arrives with. The key-log side is not weaker
/// evidence: every entry it is built from passed [`replay_key_log`].
struct SeedVerifier<'a, V: SignatureVerifier>(&'a V, &'a crate::store::KeyLogDevices);

impl<V: SignatureVerifier> SignatureVerifier for SeedVerifier<'_, V> {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &passband_proto::Signature,
    ) -> bool {
        if self
            .0
            .verify(principal, device_seq, context, digest, signature)
        {
            return true;
        }
        let Some(device) = passband_crypto::DeviceResolver::device(self.1, &principal, device_seq)
        else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(passband_crypto::SignatureContext::from_wire)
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

/// A seed's candidate governance anchors: every parentless Governance node.
///
/// The genesis node lives in the all-zero sentinel space (RFC 002 §4), so it is
/// never a DAG node of `space` and must not go through the ordinary node merge —
/// that merge would refuse it for the wrong `space_id`, and "accept it anyway"
/// would put a node in the wrong Space's history. A seed may carry more than one
/// parentless candidate (for example a forged clone before the genuine anchor),
/// so all of them are offered to [`verify_governance_chain`] rather than only
/// the first: the anchor is whichever one's author signature verifies.
pub(crate) fn governance_anchors(nodes: &[WireNode]) -> Vec<&WireNode> {
    nodes
        .iter()
        .filter(|node| {
            node.envelope.kind == NodeKind::Governance && node.envelope.parents.is_empty()
        })
        .collect()
}

/// Detached approvals indexed by the governance node they consent to.
pub(crate) fn governance_approvals(
    records: &[SignedRecord],
) -> BTreeMap<NodeId, Vec<GovernanceApproval>> {
    let mut approvals: BTreeMap<NodeId, Vec<GovernanceApproval>> = BTreeMap::new();
    for record in records {
        if let SignedRecord::GovernanceApproval { approval } = record {
            approvals
                .entry(approval.governance_node)
                .or_default()
                .push(approval.clone());
        }
    }
    approvals
}

/// The payload of a governance node, but only after it matches the envelope's own
/// commitment.
///
/// This is the difference between "bytes somebody uploaded" and "the bytes this
/// `NodeId` commits to": a tampered copy shares the genuine `NodeId`, so using its
/// payload as the next keyset would let an uploader choose who the stewards are
/// (`REQ-CRY-05`).
pub(crate) fn verified_governance_payload(node: &WireNode) -> Option<GovernancePayload> {
    node.verify_payload().ok()?;
    let bytes = node.payload.as_deref()?;
    match canonical_decode::<passband_proto::NodePayload>(bytes).ok()? {
        passband_proto::NodePayload::Governance(payload) => Some(payload),
        _ => None,
    }
}

/// Walks a seeded governance chain from its genesis anchor (RFC 002 §4).
///
/// Returns the accepted chain as exact `WireNode` candidates (genesis first),
/// each paired with its detached approvals, the newest in-space node, and
/// per-node rejections. A node is accepted only when [`verify_governance`]
/// counts enough distinct stewards of the **prior** keyset — the keyset of the
/// node it supersedes, or, for the genesis, its own.
///
/// The stored wire bytes are the exact candidates whose author signature and
/// quorum verified, never a re-lookup by `NodeId`: `NodeId` excludes the
/// signature (RFC 002 §2.1), so a same-ID clone with a bad signature would
/// otherwise be persisted in place of the genuine candidate.
///
/// Competing anchors and competing successors are all checked before the walk
/// moves on: a forged or unquorate sibling must not be able to block the
/// genuine one simply by sorting first, and a tie between two *distinct*
/// threshold-signed successors is not broken here at all. RFC 002 §4 leaves
/// the choice between competing quorate successors open (`OQ-CRY-4(a)`), and
/// RFC 000 §7 forbids an implementation answering an open question itself, so
/// the walk stops at the last unambiguous node, reports every competitor, and
/// installs nothing beyond it.
pub(crate) fn verify_governance_chain(
    space: SpaceId,
    governance_nodes: &[WireNode],
    approvals: &BTreeMap<NodeId, Vec<GovernanceApproval>>,
    identities: &[IdentityState],
) -> (
    Vec<GovernanceChainNode>,
    Option<NodeId>,
    Vec<(NodeId, ImportRejection)>,
) {
    let mut rejected = Vec::new();
    // RFC 002 §4 / `REQ-CRY-12`: the genesis node is signed in the all-zero
    // sentinel space and its `NodeId` *is* the space's permanent identity.
    // Every parentless candidate is verified rather than only the first: a
    // forged clone sharing the genuine anchor's `NodeId` must not stop the
    // genuine one from being tried.
    let mut valid_anchors: BTreeMap<NodeId, (GovernanceChainNode, GovernancePayload)> =
        BTreeMap::new();
    for genesis in governance_anchors(governance_nodes) {
        let genesis_id = node_id(&genesis.envelope);
        if genesis.envelope.space_id != SpaceId([0; 32]) {
            rejected.push((
                genesis_id,
                ImportRejection::Governance(
                    "genesis governance node must carry the all-zero SpaceId sentinel".to_owned(),
                ),
            ));
            continue;
        }
        if SpaceId(genesis_id.0) != space {
            rejected.push((
                genesis_id,
                ImportRejection::Governance(
                    "genesis NodeId does not derive this Space's identity".to_owned(),
                ),
            ));
            continue;
        }
        let Some(payload) = verified_governance_payload(genesis) else {
            rejected.push((genesis_id, ImportRejection::Tampered));
            continue;
        };
        let genesis_approvals = approvals.get(&genesis_id).cloned().unwrap_or_default();
        // The founding stewards consent at their own threshold.
        match verify_governance(
            &genesis.envelope,
            &genesis_approvals,
            PriorKeyset::of(&payload),
            &identities,
            &NoAdmissionEvidence,
        ) {
            Ok(_) => {
                valid_anchors.entry(genesis_id).or_insert((
                    GovernanceChainNode {
                        wire: genesis.clone(),
                        approvals: genesis_approvals,
                    },
                    payload,
                ));
            },
            Err(error) => {
                rejected.push((genesis_id, ImportRejection::Governance(error.to_string())));
            },
        }
    }
    if valid_anchors.is_empty() {
        // No anchor, no chain: a keyset nobody's signature introduces is a
        // keyset somebody invented.
        return (Vec::new(), None, rejected);
    }
    let (genesis_node, mut prior) = valid_anchors
        .into_values()
        .next()
        .expect("at least one valid genesis anchor");

    let mut chain = vec![genesis_node];
    // The genesis is the anchor, not a DAG node of this Space (RFC 002 §4), so
    // the installed head is the newest *in-space* governance node: `None` until a
    // successor reaches quorum. The chain itself — genesis included — is stored
    // in `governance_nodes` (migration 0009), apart from `dag_nodes`.
    let mut head = None;
    loop {
        let current = chain
            .last()
            .map(|node| node_id(&node.wire.envelope))
            .expect("chain starts with the genesis");
        let mut valid: BTreeMap<NodeId, (GovernanceChainNode, GovernancePayload)> = BTreeMap::new();
        for candidate in governance_nodes.iter().filter(|node| {
            node.envelope.kind == NodeKind::Governance
                && node.envelope.space_id == space
                && node.envelope.parents.as_slice() == [current]
        }) {
            let id = node_id(&candidate.envelope);
            let Some(payload) = verified_governance_payload(candidate) else {
                rejected.push((id, ImportRejection::Tampered));
                continue;
            };
            let candidate_approvals = approvals.get(&id).cloned().unwrap_or_default();
            match verify_governance(
                &candidate.envelope,
                &candidate_approvals,
                PriorKeyset::of(&prior),
                &identities,
                &NoAdmissionEvidence,
            ) {
                Ok(_) => {
                    valid.entry(id).or_insert((
                        GovernanceChainNode {
                            wire: candidate.clone(),
                            approvals: candidate_approvals,
                        },
                        payload,
                    ));
                },
                Err(error) => rejected.push((id, ImportRejection::Governance(error.to_string()))),
            }
        }
        match valid.len() {
            0 => break,
            1 => {
                let (id, (node, payload)) = valid.into_iter().next().expect("one valid successor");
                chain.push(node);
                head = Some(id);
                prior = payload;
            },
            _ => {
                // Two or more distinct threshold-signed successors of `current`:
                // OQ-CRY-4(a) leaves the choice open, so fail closed. Stop at
                // `current` (the last unambiguous node), report every competing
                // successor, and install nothing beyond it.
                for id in valid.keys() {
                    rejected.push((
                        *id,
                        ImportRejection::Governance(format!(
                            "unresolved OQ-CRY-4(a) fork: multiple distinct threshold-signed \
                             governance successors of {}; refusing to choose a governance branch",
                            current.to_hex()
                        )),
                    ));
                }
                break;
            },
        }
    }
    (chain, head, rejected)
}

/// The `PrincipalId` a log claims, for reporting a refusal of an unverifiable
/// log. Derived from the genesis entry, which is the RFC 002 §2.5.3 preimage;
/// a log whose genesis cannot be read has no principal, so this falls back to
/// the zero id and the refusal carries the reason instead.
fn claimed_principal(log: &PrincipalKeyLog) -> PrincipalId {
    log.entries()
        .first()
        .and_then(|entry| entry.principal_id().ok())
        .unwrap_or(PrincipalId([0; 32]))
}

/// Replays one key log and keeps "cannot check" distinct from "forged".
pub(crate) fn verify_key_log(log: &PrincipalKeyLog) -> Result<IdentityState, ImportRejection> {
    replay_key_log(log).map_err(|error| match error {
        CryptoError::MlDsaUnsupported | CryptoError::MissingMlDsa65Key => {
            ImportRejection::Unverifiable(error.to_string())
        },
        other => ImportRejection::KeyLog(other.to_string()),
    })
}

fn verify_record(
    record: &SignedRecord,
    identities: &[IdentityState],
    nodes: &BTreeMap<NodeId, &WireNode>,
) -> Result<(), ImportRejection> {
    let devices = passband_crypto::KeyLogResolver(&identities);
    let admission = NoAdmissionEvidence;
    match record {
        SignedRecord::KeyLogEntry { .. } => Err(ImportRejection::Unverifiable(
            "a lone key-log entry has no chain to authenticate it; send the whole log in `key_logs`"
                .to_owned(),
        )),
        SignedRecord::HandleClaim { claim } => {
            let state = identities
                .iter()
                .find(|state| state.principal_id() == claim.principal)
                .ok_or(ImportRejection::Unverifiable(
                    "handle claim for a principal this Hub holds no key log for".to_owned(),
                ))?;
            passband_crypto::verify_handle_claim(claim, state.active_root()).map_err(forged_or)
        }
        SignedRecord::OperatorAttestation { attestation } => {
            let operator = identities
                .iter()
                .find(|state| state.principal_id() == attestation.operator);
            let Some(operator) = operator else {
                return Err(ImportRejection::Unverifiable(
                    "operator attestation for an unknown operator".to_owned(),
                ));
            };
            passband_crypto::verify_operator_attestation(
                attestation,
                operator,
                &devices,
                &admission,
            )
            .map(|_| ())
            .map_err(forged_or)
        }
        SignedRecord::DelegationCert { cert } => {
            verify_delegation_cert(cert, &devices, &admission).map_err(forged_or)
        }
        // A revocation is only meaningful against the certificate it revokes,
        // which travels in the same seed; without it the bytes cannot be
        // checked, so it is reported as unverifiable rather than accepted.
        SignedRecord::DelegationRevoke { revoke } => Err(ImportRejection::Unverifiable(format!(
            "delegation revocation {} needs its certificate to verify",
            revoke.cert_id
        ))),
        SignedRecord::CapabilityGrant { grant } => verify_grant(grant, &devices, &admission),
        // An approval is a signature over one governance node's `NodeId`, checked
        // at that node's `authored_at_ms` (RFC 002 §4). Whether it *counts*
        // toward quorum is the chain walk's question, not this one.
        SignedRecord::GovernanceApproval { approval } => {
            let Some(node) = nodes.get(&approval.governance_node) else {
                return Err(ImportRejection::Unverifiable(format!(
                    "approval for governance node {} which this seed does not carry",
                    approval.governance_node
                )));
            };
            if identities
                .iter()
                .all(|state| state.principal_id() != approval.steward)
            {
                return Err(ImportRejection::Unverifiable(
                    "governance approval from a steward this Hub holds no key log for".to_owned(),
                ));
            }
            let device = passband_crypto::authorize_device_at(
                &devices,
                &admission,
                approval.steward,
                approval.device_seq,
                node.envelope.authored_at_ms,
            )
            .map_err(forged_or)?;
            passband_crypto::verify_signed_object(&device.signer, approval, &approval.signature)
                .map_err(forged_or)
        }
    }
}

fn verify_grant(
    grant: &CapabilityGrant,
    devices: &dyn DeviceResolver,
    admission: &dyn passband_crypto::AdmissionView,
) -> Result<(), ImportRejection> {
    grant.validate().map_err(|_| ImportRejection::Tampered)?;
    let device = passband_crypto::authorize_device_at(
        devices,
        admission,
        grant.issued_by,
        grant.issuer_device_seq,
        grant.issued_at_ms,
    )
    .map_err(forged_or)?;
    passband_crypto::verify_signed_object(&device.signer, grant, &grant.signature)
        .map_err(forged_or)
}

/// Maps a crypto error to "cannot check" or "does not verify".
fn forged_or(error: CryptoError) -> ImportRejection {
    match error {
        CryptoError::MlDsaUnsupported | CryptoError::MissingMlDsa65Key => {
            ImportRejection::Unverifiable(error.to_string())
        },
        _ => ImportRejection::Forged,
    }
}

/// Reads the certified devices a seed's key logs establish, so Layer 1
/// admission can resolve the authors it is about to admit.
///
/// # Errors
/// A stored chain that no longer replays (see [`HubStore::key_log_states`]).
pub async fn seed_devices(store: &HubStore) -> Result<Vec<IdentityState>, StoreError> {
    store.key_log_states().await
}

/// The blob content addresses a seed carries, without reading the bytes.
#[must_use]
pub fn blob_hashes(seed: &ImportSeed) -> BTreeSet<[u8; 32]> {
    seed.blobs.iter().map(|(hash, _)| **hash).collect()
}

/// A pushed object's verdict as a string, for a log line that names the object.
#[must_use]
pub fn describe(rejection: &HealRejection) -> String {
    match rejection {
        HealRejection::Forged => "forged".to_owned(),
        HealRejection::Tampered => "tampered".to_owned(),
        HealRejection::WrongSpace => "wrong space".to_owned(),
        HealRejection::WrongVisibility => "wrong visibility".to_owned(),
        HealRejection::MissingParent { node_id } => format!("missing parent {node_id}"),
        HealRejection::NonceReuse { existing } => format!("nonce reuse of {existing}"),
        HealRejection::Refused(code) => format!("refused: {code}"),
        HealRejection::Unrepresentable => "unrepresentable".to_owned(),
        HealRejection::GovernanceNode => {
            "a governance node needs its quorum checked as a chain".to_owned()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hub_with_no_grant_book_refuses_every_pushed_object() {
        let node = passband_proto::wire_node(
            passband_proto::Node {
                version: passband_proto::PROTOCOL_VERSION,
                space_id: SpaceId([1; 32]),
                parents: vec![],
                author: PrincipalId([2; 32]),
                device_seq: 1,
                authored_at_ms: 0,
                kind: NodeKind::Message,
                target: None,
                payload_digest: [0; 32],
                payload_len: 0,
                client_nonce: [0; 16],
                signature: passband_proto::Signature::Ed25519([0; 64]),
            },
            &passband_proto::NodePayload::Message(passband_proto::MessagePayload {
                body: "x".to_owned(),
                quotes: vec![],
                cross_posts: vec![],
                attachments: vec![],
                emote_refs: vec![],
            }),
        )
        .expect("valid fixture node");
        assert_eq!(
            RefuseAll.admit(SpaceId([1; 32]), &node, None),
            Err(RefusalCode::PermissionDenied {
                capability: Capability::Post
            })
        );
    }

    #[test]
    fn a_governance_node_costs_manage_capabilities() {
        assert_eq!(
            capability_for_node(NodeKind::Governance),
            Capability::ManageCapabilities
        );
        assert_eq!(
            capability_for_naming(&NamingOpKind::Move {
                tops: vec![],
                dest_topic: passband_proto::TopicId::from_bytes([0; 16])
            }),
            Capability::MoveRun
        );
    }
}
