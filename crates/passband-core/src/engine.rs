//! The client engine a native shell drives (RFC 000 §3, RFC 003 §2.3).
//!
//! [`Core`] ties the pieces together without adding a second copy of any rule:
//!
//! * **Drafts are signed once.** [`Core::enqueue`] builds the envelope, signs it
//!   with the injected [`NodeSigner`], and stores the signed bytes in the
//!   outbox in one SQLite write. Every later retry submits those exact bytes,
//!   so a resubmission after a crash can only ever be the same `NodeId`, which
//!   the Hub dedupes (`REQ-SYN-01`) instead of refusing as a nonce reuse.
//! * **Rendering does not wait for the Hub.** [`Core::timeline`] shows confirmed
//!   nodes in causal order followed by pending drafts, so a send is on screen
//!   as soon as `enqueue` returns (`REQ-SYN-03`'s 50 ms budget).
//! * **The mirror only holds what the Hub holds.** A draft enters the DAG cache
//!   when the Hub acknowledges it, never before; a refused draft stays in the
//!   outbox marked refused. A cache that had optimistically ingested a node the
//!   Hub later refused would no longer match a continuously synced client
//!   (`REQ-SYN-02`).
//! * **Sync is the Hub's plan, checked.** Deltas must cover the gap exactly; a
//!   frontier diff is ordered causally and applied through the same
//!   [`crate::sync::apply_log`] the replay tests use.
//!
//! Clocks, randomness, and keys come in through [`Environment`] and
//! [`NodeSigner`], never from globals (AGENTS.md rule 5), so every test is
//! deterministic.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use passband_dag::ownership::{leaves_for, resolve};
use passband_proto::{
    NamingOpKind, Node, NodeId, NodeKind, PROTOCOL_VERSION, PrincipalId, RefusalCode, Signature,
    SignedObject, SpaceId, SpaceVisibility, StreamCursor, TopicId, TopicRhythm, WireNode,
    canonical_cbor, node_id, payload_digest,
};

use crate::error::CoreError;
use crate::outbox::PendingWrite;
use crate::search::SearchHit;
use crate::sync::{FrameLog, SyncOutcome, apply_log, causal_order};
use crate::transport::{
    FrontierRequest, HubTransport, PostTarget, SignedPost, SubmitOutcome, SyncReply, TransportError,
};
use crate::{Ingest, SpaceCache, SpaceConfig, Verified};

/// How a restored-topic request ended (`Core::restore_topic`).
///
/// Only `Restored` changed anything: every other variant means the store is
/// byte-identical to what it was before the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The exact topic identity and ownership partition were restored.
    Restored(TopicId),
    /// One of the restoration steps was refused with a wire refusal code.
    Refused(RefusalCode),
    /// The live graph no longer matches the recorded runs/topic.
    Changed,
    /// No legal sequence of the existing naming ops rebuilds this exact state.
    Unsupported,
}

/// How many frontier exchanges one sync may take before it gives up. A
/// healthy Hub needs two (send what is missing, confirm nothing is), plus one
/// per concurrent writer that lands during the exchange.
const MAX_FRONTIER_ROUNDS: usize = 8;

/// What one applied naming op did, including the removal capture for Undo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedNaming {
    /// The topic the operation created or landed on, when it has one.
    pub topic: Option<TopicId>,
    /// The restoration request for a topic this op removed (a whole-topic
    /// `Move` consuming a carved source, or an `Unname` dissolving one).
    pub removed: Option<passband_dag::RestoreRequest>,
}

/// The exact effect a Preview promised for one naming op (#134-5).
///
/// A shell passes this with the commit; core checks it against the live state
/// in the same locked step as the apply. A run that gained or lost a member
/// (or a topic that changed shape) since Preview does not match, so the op is
/// not applied and no unseen node can move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyExpectation {
    /// `Name` creates exactly `topic_id` from `nodes`, all of which were home in
    /// `source` before.
    Name {
        /// The minted topic id `Name` will create.
        topic_id: TopicId,
        /// The topic the run was carved from.
        source: TopicId,
        /// Exactly the nodes whose home changes.
        nodes: BTreeSet<NodeId>,
    },
    /// `Move` relocates exactly `nodes`, each from another topic into
    /// `destination`, and consumes the source topic exactly when
    /// `source_consumed` says so.
    Move {
        /// The destination topic.
        destination: TopicId,
        /// The topic the run currently lives in (preview's `home`).
        source: TopicId,
        /// Exactly the nodes whose home changes (empty for an already-home run).
        nodes: BTreeSet<NodeId>,
        /// Whether the move empties and consumes `source`.
        source_consumed: bool,
    },
    /// `Unname` dissolves exactly `topic_id`, sending each listed node to the
    /// exact home Preview showed for it.
    Unname {
        /// The topic being dissolved.
        topic_id: TopicId,
        /// Every node that leaves and the exact destination Preview promised.
        homes: BTreeMap<NodeId, TopicId>,
    },
    /// `Rename` changes only the slug of `topic_id` and moves nothing.
    Rename {
        /// The topic being renamed.
        topic_id: TopicId,
    },
}

impl ApplyExpectation {
    /// Checks `expect` against the effect `probe` actually had on `before`.
    fn matches(&self, before: &passband_dag::SpaceState, probe: &passband_dag::SpaceState) -> bool {
        let before_owns = resolve(before);
        let after_owns = resolve(probe);
        let changed: BTreeSet<NodeId> = before_owns
            .home
            .iter()
            .filter(|(node, home)| after_owns.home.get(node) != Some(home))
            .map(|(node, _)| *node)
            .collect();
        let created: BTreeSet<TopicId> = probe
            .topics
            .keys()
            .filter(|topic| !before.topics.contains_key(topic))
            .copied()
            .collect();
        let removed: BTreeSet<TopicId> = before
            .topics
            .keys()
            .filter(|topic| !probe.topics.contains_key(topic))
            .copied()
            .collect();
        match self {
            Self::Name {
                topic_id,
                source,
                nodes,
            } => {
                created == [*topic_id].into_iter().collect()
                    && removed.is_empty()
                    && changed == *nodes
                    && !nodes.is_empty()
                    && nodes
                        .iter()
                        .all(|node| before_owns.home.get(node) == Some(source))
                    && nodes
                        .iter()
                        .all(|node| after_owns.home.get(node) == Some(topic_id))
            },
            Self::Move {
                destination,
                source,
                nodes,
                source_consumed,
            } => {
                let changed_members: BTreeSet<NodeId> = changed.clone();
                created.is_empty()
                    && before.topics.contains_key(destination)
                    && changed_members == *nodes
                    && nodes.iter().all(|node| {
                        before_owns.home.get(node) != Some(destination)
                            && after_owns.home.get(node) == Some(destination)
                    })
                    && nodes
                        .iter()
                        .all(|node| before_owns.home.contains_key(node))
                    && nodes
                        .iter()
                        .all(|node| before_owns.home.get(node) == Some(source))
                    // The live op must still leave the previewed source the
                    // same way: untouched when Preview said it survives, and
                    // gone (consumed) when Preview said it is consumed.
                    && (if *source_consumed {
                        !probe.topics.contains_key(source) && removed.contains(source)
                    } else {
                        probe.topics.contains_key(source) && !removed.contains(source)
                    })
                    && removed.iter().all(|topic| {
                        !before_owns.members(*topic).is_empty()
                            && before_owns.members(*topic).is_subset(nodes)
                    })
            },
            Self::Unname { topic_id, homes } => {
                let node_set: BTreeSet<NodeId> = homes.keys().copied().collect();
                created.is_empty()
                    && removed == [*topic_id].into_iter().collect()
                    && changed == node_set
                    && homes.iter().all(|(node, dest)| {
                        before_owns.home.get(node) == Some(topic_id)
                            && after_owns.home.get(node) == Some(dest)
                            && dest != topic_id
                    })
                    && homes.values().all(|dest| probe.topics.contains_key(dest))
            },
            Self::Rename { topic_id } => {
                created.is_empty()
                    && removed.is_empty()
                    && changed.is_empty()
                    && before.topics.contains_key(topic_id)
                    && probe.topics.contains_key(topic_id)
            },
        }
    }
}

/// The device key that signs drafts.
///
/// A shell implements this over its keystore (the Keychain on Apple
/// platforms); tests implement it over a fixed seed.
pub trait NodeSigner: Send + Sync {
    /// Principal the device belongs to.
    fn author(&self) -> PrincipalId;
    /// This device's sequence number in the principal's key log.
    fn device_seq(&self) -> u32;
    /// Signs `message`, which is already the full `ctx || d` input of
    /// RFC 002 §2.5.1 for a `Node`.
    ///
    /// # Errors
    /// A human-readable reason when the key is unavailable (a locked
    /// keychain, a revoked device); the draft is then not queued.
    fn sign(&self, message: &[u8]) -> Result<Signature, String>;
}

#[cfg(feature = "keyfile")]
impl NodeSigner for passband_crypto::keyfile::DeviceKey {
    fn author(&self) -> PrincipalId {
        self.cert().principal
    }

    fn device_seq(&self) -> u32 {
        self.cert().device_seq
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, String> {
        Ok(Self::sign(self, message))
    }
}

/// Wall clock and randomness, injected so tests are deterministic.
pub trait Environment: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> i64;
    /// A fresh 16-byte idempotency nonce. Must not repeat for one author.
    fn nonce(&self) -> [u8; 16];
}

/// The real clock and the OS CSPRNG.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemEnvironment;

impl Environment for SystemEnvironment {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
            })
    }

    fn nonce(&self) -> [u8; 16] {
        let mut nonce = [0_u8; 16];
        // The OS RNG failing is not a condition a chat client can recover
        // from, and a predictable nonce would be worse than stopping.
        getrandom::fill(&mut nonce).expect("the OS random source is unavailable");
        nonce
    }
}

/// Something a user wants to post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// Target Space.
    pub space_id: SpaceId,
    /// Node kind.
    pub kind: NodeKind,
    /// Nodes this one replies to (empty for a root post).
    pub parents: Vec<NodeId>,
    /// Annotation target; required exactly for annotation kinds.
    pub target: Option<NodeId>,
    /// Where the node attaches (RFC 001 §2.4). The node carries no topic, so
    /// this is the `target_topic` that rides beside the signed bytes and
    /// reaches the Hub with the submission. `None` means "not named": legal
    /// only for a detached annotation, which is placed by its target's home.
    pub target_topic: Option<PostTarget>,
    /// Body bytes (canonical CBOR text for messages).
    pub payload: Vec<u8>,
}

impl Draft {
    /// A plain text message.
    ///
    /// `payload` is canonical CBOR of `NodePayload::Message` (RFC 001 §2.2) —
    /// not a bare string. A Hub decodes the payload as a `NodePayload` and
    /// refuses the node when the variant does not match the envelope's kind.
    ///
    /// The draft names no `target_topic`; add one with
    /// [`Draft::with_target_topic`] when the node is a reply or opens a topic.
    #[must_use]
    pub fn text(space_id: SpaceId, parents: Vec<NodeId>, body: &str) -> Self {
        Self {
            space_id,
            kind: NodeKind::Message,
            parents,
            target: None,
            target_topic: None,
            payload: canonical_cbor(&passband_proto::NodePayload::Message(
                passband_proto::MessagePayload {
                    body: body.to_owned(),
                    quotes: Vec::new(),
                    cross_posts: Vec::new(),
                    attachments: Vec::new(),
                    emote_refs: Vec::new(),
                },
            )),
        }
    }

    /// A text message that quotes `spans` of other nodes (RFC 001 §2.2).
    ///
    /// Spans are UTF-8 byte offsets into the quoted node's body, exactly as the
    /// protocol carries them; the caller (the shell's selection) owns the
    /// offsets, and this only encodes them.
    #[must_use]
    pub fn text_quoting(
        space_id: SpaceId,
        parents: Vec<NodeId>,
        body: &str,
        quotes: Vec<passband_proto::PartialQuote>,
    ) -> Self {
        let mut draft = Self::text(space_id, parents, body);
        draft.payload = canonical_cbor(&passband_proto::NodePayload::Message(
            passband_proto::MessagePayload {
                body: body.to_owned(),
                quotes,
                cross_posts: Vec::new(),
                attachments: Vec::new(),
                emote_refs: Vec::new(),
            },
        ));
        draft
    }

    /// Names the topic this node attaches to (RFC 001 §2.4).
    #[must_use]
    pub fn with_target_topic(mut self, target: PostTarget) -> Self {
        self.target_topic = Some(target);
        self
    }

    /// Continues `topic`, which is what a reply always does.
    #[must_use]
    pub fn in_topic(self, topic: TopicId) -> Self {
        self.with_target_topic(PostTarget::Topic(topic))
    }

    /// A detached annotation draft: empty parents, a target, no topic.
    #[must_use]
    pub fn annotation(space_id: SpaceId, kind: NodeKind, target: NodeId, payload: Vec<u8>) -> Self {
        Self {
            space_id,
            kind,
            parents: Vec::new(),
            target: Some(target),
            target_topic: None,
            payload,
        }
    }
}

/// Where a timeline entry stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryStatus {
    /// Stored by the Hub and mirrored locally.
    Confirmed,
    /// Signed and queued; not acknowledged yet.
    Pending {
        /// Failed delivery attempts so far.
        attempts: u32,
    },
    /// The Hub refused it; it will not be retried.
    Refused(RefusalCode),
}

/// One renderable row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEntry {
    /// Content address.
    pub node_id: NodeId,
    /// Author principal.
    pub author: PrincipalId,
    /// Author-asserted time.
    pub authored_at_ms: i64,
    /// Node kind.
    pub kind: NodeKind,
    /// Nodes this one replies to, in the signer's order. Empty for a root and
    /// for a detached annotation. A shell needs it to show what a row answers
    /// and which rows a merge joins (RFC 001 §2.4).
    pub parents: Vec<NodeId>,
    /// Partial quotes carried by a text body (RFC 001 §2.2), empty when none.
    pub quotes: Vec<passband_proto::PartialQuote>,
    /// Body bytes, `Some` only when a body is actually stored.
    ///
    /// `None` covers a purged payload (`REQ-DAG-12`) and a header-only row;
    /// it never means "the body is empty", which is `Some` of an empty string.
    pub payload: Option<Vec<u8>>,
    /// Delivery state.
    pub status: EntryStatus,
}

/// One acknowledged write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    /// Space written to.
    pub space_id: SpaceId,
    /// Idempotency key that was acknowledged.
    pub client_nonce: [u8; 16],
    /// Node the Hub stored.
    pub node_id: NodeId,
    /// Stream sequence, when the transport reported it.
    pub seq: Option<u64>,
}

/// What one [`Core::flush_outbox`] pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// Writes the Hub now holds, in submission order.
    pub acked: Vec<Ack>,
    /// Writes the Hub refused, by nonce.
    pub refused: Vec<([u8; 16], RefusalCode)>,
}

/// Which recovery path a Space took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPath {
    /// Nothing to fetch.
    UpToDate,
    /// Exact missed frames (`hub.seq - client.seq <= DELTA_WINDOW`).
    Deltas,
    /// Leaf-based reconciliation (epoch change or a gap past the window).
    FrontierDiff,
}

/// Result of syncing one Space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceSync {
    /// The Space.
    pub space_id: SpaceId,
    /// Path the Hub chose.
    pub path: SyncPath,
    /// What was applied.
    pub outcome: SyncOutcome,
    /// Cursor recorded afterwards.
    pub cursor: Option<StreamCursor>,
    /// Local leaves the Hub never stored; candidates for a `HealPush`
    /// (RFC 003 §1.4). Reported, not pushed: `HealPush` is not a client
    /// download frame.
    pub heal_candidates: Vec<NodeId>,
}

/// Result of [`Core::sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncResult {
    /// Spaces that synced, in id order.
    pub spaces: Vec<SpaceSync>,
    /// E2EE Spaces have no Hub-visible DAG; their catch-up runs on the MLS
    /// ciphertext sequence in `passband-crypto` (RFC 003 §2.3), not here.
    pub skipped_e2ee: Vec<SpaceId>,
    /// Spaces that failed, with the reason. One broken Space does not stop
    /// the others: a Space that fails deterministically (a parent the Hub no
    /// longer serves, an adapter bug) would otherwise starve every Space
    /// behind it on every retry.
    pub failures: Vec<(SpaceId, String)>,
}

/// The client engine.
pub struct Core {
    cache: SpaceCache,
    signer: Arc<dyn NodeSigner>,
    env: Arc<dyn Environment>,
}

impl Core {
    /// Opens (or creates) the database at `path` and runs migrations.
    ///
    /// # Errors
    /// As [`SpaceCache::open`].
    pub fn open(
        path: &Path,
        signer: Arc<dyn NodeSigner>,
        env: Arc<dyn Environment>,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            cache: SpaceCache::open(path)?,
            signer,
            env,
        })
    }

    /// A throwaway in-memory engine.
    ///
    /// # Errors
    /// As [`SpaceCache::open_in_memory`].
    pub fn open_in_memory(
        signer: Arc<dyn NodeSigner>,
        env: Arc<dyn Environment>,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            cache: SpaceCache::open_in_memory()?,
            signer,
            env,
        })
    }

    /// The underlying cache, for reads the engine does not wrap.
    #[must_use]
    pub fn cache(&self) -> &SpaceCache {
        &self.cache
    }

    /// The underlying cache, mutably, for the few writes the engine does not
    /// wrap (a test seeding a mirror, an archive import).
    #[must_use]
    pub fn cache_mut(&mut self) -> &mut SpaceCache {
        &mut self.cache
    }

    /// Registers a Space. Idempotent.
    ///
    /// # Errors
    /// As [`SpaceCache::register_space`].
    pub fn register_space(&self, cfg: SpaceConfig) -> Result<(), CoreError> {
        self.cache.register_space(cfg)
    }

    /// Signs a draft and queues it. The returned write is already visible in
    /// [`Core::timeline`].
    ///
    /// # Errors
    /// - [`CoreError::UnknownSpace`] for an unregistered Space.
    /// - [`CoreError::E2eeSpace`] for an E2EE Space (those go through MLS).
    /// - [`CoreError::InvalidDraft`] for a target/kind mismatch, a duplicate
    ///   parent, a parent that is neither mirrored nor a queued draft, or any
    ///   envelope the wire decoder would refuse (more than `MAX_PARENTS`, an
    ///   encoded node above `MAX_NODE_BYTES`, ...).
    // r[impl req-syn-03] Optimistic render: one local write, no network wait.
    // r[impl req-dag-09] No node is ever stored before it passed admission.
    pub fn enqueue(&mut self, draft: Draft) -> Result<PendingWrite, CoreError> {
        let space = draft.space_id;
        match self.cache.visibility(space)? {
            None => return Err(CoreError::UnknownSpace(space)),
            Some(SpaceVisibility::E2eePrivate) => return Err(CoreError::E2eeSpace(space)),
            Some(_) => {},
        }
        if draft.kind.is_annotation() != draft.target.is_some() {
            return Err(CoreError::InvalidDraft(format!(
                "{:?} {} a target",
                draft.kind,
                if draft.kind.is_annotation() {
                    "requires"
                } else {
                    "must not carry"
                }
            )));
        }
        let unique: BTreeSet<NodeId> = draft.parents.iter().copied().collect();
        if unique.len() != draft.parents.len() {
            return Err(CoreError::InvalidDraft("duplicate parent".to_owned()));
        }
        let queued: BTreeSet<NodeId> = self
            .cache
            .outbox()?
            .iter()
            .filter(|write| write.space_id == space && write.refusal.is_none())
            .filter_map(PendingWrite::node_id)
            .collect();
        for parent in &draft.parents {
            if !queued.contains(parent) && self.cache.node(space, *parent)?.is_none() {
                return Err(CoreError::InvalidDraft(format!(
                    "parent {parent} is neither mirrored nor queued"
                )));
            }
        }
        if let Ok(payload) =
            passband_proto::canonical_decode::<passband_proto::NodePayload>(&draft.payload)
            && payload.kind() != draft.kind
        {
            return Err(CoreError::InvalidDraft(format!(
                "payload is a {:?} but the draft is a {:?}",
                payload.kind(),
                draft.kind
            )));
        }
        // The `target_topic` is a Layer 2 request field, so the reply rules of
        // RFC 001 §2.4 are checkable here against the local partition: a reply
        // must name a topic that owns one of its parents, and only a root may
        // ask to open a new topic. Catching it now is what keeps a draft that a
        // real Hub would refuse (`UnattachedReply`) out of the outbox.
        if let Some(target) = &draft.target_topic {
            self.check_post_target(space, &draft, target)?;
        }
        let payload_len = u32::try_from(draft.payload.len())
            .map_err(|_| CoreError::InvalidDraft("payload exceeds u32".to_owned()))?;

        let author = self.signer.author();
        let client_nonce = self.env.nonce();
        let authored_at_ms = self.env.now_ms();
        let mut envelope = Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            parents: draft.parents.clone(),
            author,
            device_seq: self.signer.device_seq(),
            authored_at_ms,
            kind: draft.kind,
            target: draft.target,
            payload_digest: payload_digest(&draft.payload),
            payload_len,
            client_nonce,
            signature: Signature::Ed25519([0; 64]),
        };
        // Validate with the decoder's own function, before anything is signed
        // or written (#94). `Node::validate` is exactly what `Node::decode`
        // calls, so the outbox can never hold a draft the wire refuses:
        // `MAX_PARENTS`, a duplicate parent, a negative timestamp, or an
        // annotation whose parents/target disagree. Doing it before signing
        // also keeps a refused draft away from the device key.
        envelope
            .validate()
            .map_err(|error| CoreError::InvalidDraft(error.to_string()))?;
        // The signed digest is the content address, which excludes the
        // signature, so signing over the placeholder is signing the node.
        envelope.signature = self
            .signer
            .sign(&envelope.signing_message())
            .map_err(CoreError::Signer)?;
        let wire = WireNode {
            envelope,
            payload: Some(draft.payload.clone()),
        };
        // `MAX_NODE_BYTES` bounds the encoded node, not the payload, and the
        // decoder enforces it on the wire bytes (RFC 001 §2.5 rule 4). The
        // signature's width is only known now (Ed25519 or hybrid), so the size
        // check runs on the exact bytes the outbox would persist and every
        // retry would resubmit — decoded by the same function a Hub and the
        // cache's own read path use.
        passband_proto::decode_wire_node(&canonical_cbor(&wire))
            .map_err(|error| CoreError::InvalidDraft(error.to_string()))?;
        let write = PendingWrite::new(space, author, client_nonce, draft.parents).with_body(
            draft.kind,
            draft.target,
            draft.payload,
            authored_at_ms,
        );
        let write = PendingWrite {
            wire: Some(wire),
            target_topic: draft.target_topic,
            ..write
        };
        if !self.cache.enqueue(&write)? {
            // A repeated nonce from the environment would alias two drafts.
            return Err(CoreError::Corrupt(
                "the environment returned a client nonce already queued".to_owned(),
            ));
        }
        Ok(write)
    }

    /// Checks a draft's `target_topic` against the local partition
    /// (RFC 001 §2.4).
    ///
    /// A reply must name the home of its parents: `UnattachedReply` when they
    /// share one topic and the request names a different one, or when a merge
    /// reply names a topic that owns none of its parents. Only a root may ask
    /// to open a new topic. These are the Hub's rules, so checking them here
    /// refuses nothing a Hub would accept and spares the user a draft that
    /// would sit in the outbox until it was refused.
    // r[impl req-dag-09] A reply naming the wrong topic is refused, not queued.
    fn check_post_target(
        &self,
        space: SpaceId,
        draft: &Draft,
        target: &PostTarget,
    ) -> Result<(), CoreError> {
        let state = self.cache.space_state(space)?;
        if draft.parents.is_empty() {
            // A root: opening a topic is legal, refilling an emptied top-level
            // one is legal, naming a topic that does not exist is not.
            if let PostTarget::Topic(topic) = target
                && !state.topics.contains_key(topic)
            {
                return Err(CoreError::InvalidDraft(format!(
                    "target topic {topic} does not exist in this Space"
                )));
            }
            return Ok(());
        }
        // A reply can never open a topic: only a root does that (§2.4).
        let PostTarget::Topic(topic) = target else {
            return Err(CoreError::InvalidDraft(
                "a reply must continue an existing topic, not open a new one".to_owned(),
            ));
        };
        let topic = *topic;
        if !state.topics.contains_key(&topic) {
            return Err(CoreError::InvalidDraft(format!(
                "target topic {topic} does not exist in this Space"
            )));
        }
        let ownership = passband_dag::ownership::resolve(&state);
        let homes: BTreeSet<TopicId> = draft
            .parents
            .iter()
            .filter_map(|parent| ownership.home.get(parent).copied())
            .collect();
        if homes.len() == 1 && !homes.contains(&topic) {
            return Err(CoreError::InvalidDraft(format!(
                "UnattachedReply: every parent is homed in {}, not {topic}",
                homes.iter().next().expect("one home")
            )));
        }
        if homes.len() > 1
            && !draft
                .parents
                .iter()
                .any(|parent| ownership.home.get(parent).copied() == Some(topic))
        {
            return Err(CoreError::InvalidDraft(format!(
                "UnattachedReply: target topic {topic} owns none of the parents of this merge"
            )));
        }
        Ok(())
    }

    /// Applies one naming operation to the local mirror (RFC 001 §3.3).
    ///
    /// The operation is checked with the same pure function `Name`/`Move`/
    /// `Rename`/`Unname` use, so a refusal is the exact `RefusalCode` (with the
    /// offending `NodeId` where the code carries one) and touches nothing
    /// (`REQ-DAG-08`). An accepted operation is signed with the injected
    /// `NodeSigner` and stored through the same replay path a synced naming op
    /// takes, so a live apply and a recovered replay cannot diverge
    /// (`REQ-DAG-13`).
    ///
    /// `op` is `passband_proto::NamingOpKind`, the same type the signed log
    /// carries — there is no second description of a naming operation here.
    /// The `topic_id` of a `Name` is the caller's (a UUIDv7 it chose), because
    /// replay must derive the same id from the signed op alone.
    ///
    /// # Errors
    /// [`CoreError::Refused`] when the operation is refused, plus the cache and
    /// signer errors. This is a **local** apply: the Hub has no live naming-op
    /// admission yet (#78), so the resulting partition is this device's derived
    /// one until the op syncs.
    pub fn apply_naming_op(
        &mut self,
        space: SpaceId,
        op: NamingOpKind,
    ) -> Result<Option<TopicId>, CoreError> {
        Ok(self.apply_naming_op_expecting(space, op, None)?.topic)
    }

    /// Applies one naming op, optionally requiring that its effect on the live
    /// graph is exactly `expected` (#134-5), and returns whatever topic the op
    /// removed (a whole-topic `Move` consuming a carved source, or an `Unname`
    /// dissolving one) as a captured restoration request (#134-7, #134-10).
    ///
    /// The check, the foreign signer callback, the ingest, and the resulting
    /// postcondition all run inside one IMMEDIATE database transaction, against
    /// the state that transaction holds — never against a shell's cached view,
    /// and never against a snapshot another handle can rewrite mid-commit. A
    /// reply or naming op that landed after Preview makes the commit refuse
    /// with [`CoreError::Stale`] before anything is written; a failure of any
    /// later step rolls the whole transaction back instead of leaving a
    /// committed op that does not match its own check (#134-5).
    ///
    /// The commit applies the signed op incrementally through the same single
    /// pure transition (`passband_dag::apply_one`) the check simulated, in Hub
    /// `seq` order, inside that same transaction — no stored op is re-run — so
    /// the partition persisted is exactly the one the check simulated
    /// (`REQ-DAG-13`).
    ///
    /// # Errors
    /// As [`Self::apply_naming_op`], plus [`CoreError::Stale`] when `expected`
    /// does not match the live effect.
    pub fn apply_naming_op_expecting(
        &mut self,
        space: SpaceId,
        op: NamingOpKind,
        expected: Option<&ApplyExpectation>,
    ) -> Result<AppliedNaming, CoreError> {
        let ctx = passband_dag::OpContext::new(self.signer.author(), self.env.now_ms());
        let signer = Arc::clone(&self.signer);
        let device_seq = signer.device_seq();
        let cache = &mut self.cache;
        cache.immediately(|cache| {
            let prepared = prepare_naming_op(
                cache,
                space,
                &op,
                expected,
                ctx,
                device_seq,
                signer.as_ref(),
            )?;
            commit_prepared_naming_op(cache, space, prepared)
        })
    }

    /// Signs one naming op, submits it to a live Hub, and applies the exact
    /// signed record locally only after the Hub accepts it.
    ///
    /// The direct-write path for a connected shell: the Hub is the authority for
    /// naming writes (RFC 005 §2.1, `REQ-AGT-01`), so a refusal leaves the local
    /// partition untouched, a stale verdict fails the `REQ-SYN-09` fence before
    /// anything is mirrored, and an accepted write is ingested as the same
    /// signed bytes the Hub sequenced — not a second locally minted op.
    ///
    /// The checks and the signature are [`Self::apply_naming_op_expecting`]'s
    /// own ([`prepare_naming_op`]); a transport with no live naming path returns
    /// [`TransportError::Unavailable`].
    ///
    /// # Errors
    /// [`CoreError::Refused`] when the local check or the Hub refuses,
    /// [`CoreError::Transport`] when the Hub is unreachable or the verdict fails
    /// the fence, [`CoreError::Stale`] when `expected` no longer matches.
    pub fn apply_naming_op_via(
        &mut self,
        transport: &dyn HubTransport,
        space: SpaceId,
        op: NamingOpKind,
        expected: Option<&ApplyExpectation>,
    ) -> Result<AppliedNaming, CoreError> {
        let ctx = passband_dag::OpContext::new(self.signer.author(), self.env.now_ms());
        let signer = Arc::clone(&self.signer);
        let device_seq = signer.device_seq();
        // Phase one: check and sign against the state the cache holds now. The
        // transaction commits nothing: only the signed bytes leave it.
        let prepared = {
            let cache = &mut self.cache;
            cache.immediately(|cache| {
                prepare_naming_op(
                    cache,
                    space,
                    &op,
                    expected,
                    ctx,
                    device_seq,
                    signer.as_ref(),
                )
            })?
        };
        // Phase two: the Hub judges the op. Nothing local has changed yet, so a
        // refusal or a failed connection leaves this device exactly as it was.
        let responder = transport.origin();
        let expected_id = NodeId(*prepared.record.op_id);
        let governance_head = match transport.submit_naming_op(&prepared.record) {
            Ok(SubmitOutcome::Accepted {
                node_id,
                governance_head,
                ..
            }) if node_id == expected_id => governance_head,
            Ok(SubmitOutcome::Accepted { node_id, .. }) => {
                return Err(TransportError::Protocol(format!(
                    "hub acknowledged naming op {expected_id} as {node_id}"
                ))
                .into());
            },
            Ok(SubmitOutcome::Refused(code)) => return Err(CoreError::Refused(code)),
            Err(error) => return Err(error.into()),
        };
        let governance = self.cache.stored_governance(space)?;
        if !governance.accepts_ack(governance_head, responder.as_deref()) {
            return Err(TransportError::Protocol(format!(
                "hub acknowledged naming op {expected_id} with governance head \
                 {governance_head:?} from {}, not the verified head {} naming {:?}",
                responder.as_deref().unwrap_or("an unnamed origin"),
                governance
                    .head_id()
                    .map(|id| id.to_hex())
                    .unwrap_or_else(|| "none".to_owned()),
                governance.active_hubs()
            ))
            .into());
        }
        // Phase three: ingest the identical signed record, inside one
        // transaction, and require the partition to match what phase one
        // predicted.
        let cache = &mut self.cache;
        cache.immediately(|cache| commit_prepared_naming_op(cache, space, prepared))
    }

    /// Restores a topic a whole-topic `Move` consumed or `Unname` dissolved:
    /// exact `TopicId`, slug, `original_origin`, and every run's nodes
    /// (#134-7, #134-10).
    ///
    /// Planning is pure (`passband_dag::plan_restore`) and searches legal
    /// sequences of the existing ops — a whole-topic run may need parking or a
    /// `CreateTopic` around the recorded original origin — and only a sequence
    /// whose simulated end state is the exact requested partition is accepted.
    /// The accepted sequence is then signed and applied in **one** savepoint:
    /// if any step does not apply or the resulting partition is not exact, the
    /// whole savepoint rolls back and nothing changed.
    ///
    /// # Errors
    /// [`CoreError::UnknownSpace`] for an unregistered Space, plus the cache
    /// and signer errors. A refusal, drift or unsupported state is an
    /// [`RestoreOutcome`], not an error.
    pub fn restore_topic(
        &mut self,
        space: SpaceId,
        request: &passband_dag::RestoreRequest,
    ) -> Result<RestoreOutcome, CoreError> {
        if self.cache.visibility(space)?.is_none() {
            return Err(CoreError::UnknownSpace(space));
        }
        let request = request.clone();
        let signer = Arc::clone(&self.signer);
        let at_ms = self.env.now_ms();
        let cache = &mut self.cache;
        // Planning and applying happen inside ONE IMMEDIATE transaction: the
        // plan is computed against the state this transaction holds, and no
        // other handle can commit between the plan's check and its writes.
        cache.immediately(move |cache| {
            // A waiting earlier op means Layer 2 is incomplete (strict seq
            // barrier); any plan computed against it would not survive the
            // apply, and the honest answer is that the graph changed.
            if cache.has_waiting_ops(space)? {
                return Ok(RestoreOutcome::Changed);
            }
            let before = cache.space_state(space)?;
            let plan = match passband_dag::plan_restore(&before, &request) {
                Ok(plan) => plan,
                Err(passband_dag::RestorePlanError::Refused(code)) => {
                    return Ok(RestoreOutcome::Refused(code));
                },
                Err(passband_dag::RestorePlanError::Drift) => {
                    return Ok(RestoreOutcome::Changed);
                },
                Err(passband_dag::RestorePlanError::Unsupported) => {
                    return Ok(RestoreOutcome::Unsupported);
                },
            };
            apply_restore_plan(cache, signer.as_ref(), at_ms, space, &request, &plan)?;
            Ok(RestoreOutcome::Restored(request.topic_id))
        })
    }

    /// Signs and applies a verified restoration plan inside one savepoint.
    ///
    /// Any step that does not apply, or a postcondition that does not hold,
    /// returns an error out of the closure so the savepoint rolls back every
    /// earlier step: a failed restoration never partially mutates the store.
    #[cfg(test)]
    fn apply_restore_plan(
        &mut self,
        space: SpaceId,
        request: &passband_dag::RestoreRequest,
        plan: &passband_dag::RestorePlan,
    ) -> Result<(), CoreError> {
        let at_ms = self.env.now_ms();
        let signer = Arc::clone(&self.signer);
        let cache = &mut self.cache;
        cache.immediately(|cache| {
            apply_restore_plan(cache, signer.as_ref(), at_ms, space, request, plan)
        })
    }

    /// The frontier of one topic: its leaves, derived from the partition
    /// (`REQ-DAG-03`).
    ///
    /// A shell names these as the parents of the next message in the topic, so
    /// a plain send continues the exact frontier instead of guessing the newest
    /// row it can see (RFC 001 §2.5: empty parents on a non-empty topic are
    /// refused).
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] on a failed read.
    // r[impl req-dag-03] Leaves come from the one pure resolver, never stored.
    pub fn topic_leaves(&self, space: SpaceId, topic: TopicId) -> Result<Vec<NodeId>, CoreError> {
        Ok(self.cache.topic_leaves(space, topic)?.into_iter().collect())
    }

    /// Every named topic of a Space, in id order, as `(topic, slug)`.
    ///
    /// A shell needs the slug to label a send's destination and the id to name
    /// it; both are already in Layer 2.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] on a failed read.
    pub fn topics(&self, space: SpaceId) -> Result<Vec<(TopicId, String)>, CoreError> {
        Ok(self
            .cache
            .space_state(space)?
            .topics
            .into_values()
            .map(|topic| (topic.topic_id, topic.slug))
            .collect())
    }

    /// The raw liveness inputs of one topic (RFC 001 §4.1), from the state the
    /// cache already rebuilds.
    ///
    /// This is [`passband_dag::rhythm`] and nothing else: the same function a
    /// Hub or Mirror would run, so a shell cannot drift from the protocol's
    /// definition of a topic's pace by computing its own. `now_ms` is the
    /// **caller's** clock — this crate never reads one (`rhythm` takes it as a
    /// parameter for exactly that reason) — and it is recorded beside the result
    /// rather than folded into history: a liveness read must depend on authored
    /// content only, or the same topic would answer differently at two moments.
    ///
    /// A topic with no topology nodes answers with zeros and no histogram; a
    /// topic with exactly one answers `gap_count == 0` and an empty (not absent)
    /// histogram, because it has been measured and has no gaps yet.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] on a failed read. An unknown topic is not an
    /// error: it has no evidence, which is a fact and not a failure.
    pub fn topic_rhythm(
        &self,
        space: SpaceId,
        topic: TopicId,
        now_ms: i64,
    ) -> Result<TopicRhythm, CoreError> {
        let state = self.cache.space_state(space)?;
        Ok(passband_dag::rhythm(&state, topic, now_ms))
    }

    /// Signs and queues a detached annotation: `Edit`, `Redact`, `Reaction`,
    /// or `Vote` (RFC 001 §2.3, `REQ-DAG-11`).
    ///
    /// `payload` is canonical CBOR of the matching `NodePayload` variant. The
    /// annotation has no parents and no target topic: it rides its target's
    /// home, which is exactly why `post` seats annotations by target rather
    /// than by a request field.
    ///
    /// # Errors
    /// [`CoreError::InvalidDraft`] when `kind` is not an annotation, the target
    /// is not a mirrored or queued non-annotation node, or the payload kind
    /// disagrees; otherwise as [`Core::enqueue`].
    pub fn enqueue_annotation(
        &mut self,
        space: SpaceId,
        kind: NodeKind,
        target: NodeId,
        payload: Vec<u8>,
    ) -> Result<PendingWrite, CoreError> {
        if !kind.is_annotation() {
            return Err(CoreError::InvalidDraft(format!(
                "{kind:?} is not a detached annotation"
            )));
        }
        // An annotation targets a node that is not itself an annotation
        // (§2.3): replying to an edit with a reaction has no meaning, and a
        // target whose home cannot be resolved could never be placed.
        let target_wire = match self.cache.node(space, target)? {
            Some(wire) => Some(wire),
            None => self
                .cache
                .outbox()?
                .into_iter()
                .find(|write| {
                    write.space_id == space
                        && write.refusal.is_none()
                        && write.node_id() == Some(target)
                })
                .and_then(|write| write.wire),
        };
        let Some(target_wire) = target_wire else {
            return Err(CoreError::InvalidDraft(format!(
                "annotation target {target} is neither mirrored nor queued"
            )));
        };
        if target_wire.envelope.kind.is_annotation() {
            return Err(CoreError::InvalidDraft(format!(
                "annotation target {target} is itself an annotation"
            )));
        }
        self.enqueue(Draft::annotation(space, kind, target, payload))
    }

    /// Confirmed nodes in causal order, then queued and refused drafts in
    /// authoring order.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a bad cache.
    pub fn timeline(&self, space: SpaceId) -> Result<Vec<TimelineEntry>, CoreError> {
        let order = self.cache.linear_stream(space)?;
        let mut rows = self.cache.nodes(space)?;
        let mut out = Vec::with_capacity(order.len());
        for id in order {
            let Some(wire) = rows.remove(&id) else {
                return Err(CoreError::Corrupt(format!("ordered node {id} has no row")));
            };
            out.push(entry(id, wire, EntryStatus::Confirmed));
        }
        let confirmed: std::collections::BTreeSet<NodeId> =
            out.iter().map(|entry| entry.node_id).collect();
        for pending in self.pending(space)? {
            // Acknowledged but not yet dropped (a crash between the two
            // writes): the confirmed row already renders it.
            if confirmed.contains(&pending.node_id) {
                continue;
            }
            out.push(pending);
        }
        Ok(out)
    }

    /// Only the queued and refused drafts of a Space, in authoring order.
    ///
    /// This is the optimistic-render query: it reads the outbox alone, so its
    /// cost does not grow with the size of the mirrored history.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a bad row.
    pub fn pending(&self, space: SpaceId) -> Result<Vec<TimelineEntry>, CoreError> {
        let mut out = Vec::new();
        for write in self.cache.outbox()? {
            if write.space_id != space {
                continue;
            }
            let (Some(id), Some(wire)) = (write.node_id(), write.wire) else {
                continue;
            };
            let status = match write.refusal {
                Some(code) => EntryStatus::Refused(code),
                None => EntryStatus::Pending {
                    attempts: write.attempts,
                },
            };
            out.push(entry(id, wire, status));
        }
        Ok(out)
    }

    /// Nodes homed in `topic`, every parent before its children
    /// (RFC 001 §4.2). Detached annotations ride their target's topic.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a bad cache.
    pub fn linear_stream(&self, space: SpaceId, topic: TopicId) -> Result<Vec<NodeId>, CoreError> {
        let ownership = self.cache.ownership(space)?;
        Ok(self
            .cache
            .linear_stream(space)?
            .into_iter()
            .filter(|id| ownership.home_of(id) == Some(topic))
            .collect())
    }

    /// Nodes the local mirror cannot place in any topic, with the reason.
    ///
    /// The one that happens in practice is [`passband_dag::ownership::OwnershipDefect::SplitWithoutMergeHome`]:
    /// a node whose parents span two topics is placed by the anchor the
    /// posting client chose, and that choice is not on the wire (the Hub
    /// stores it at post time; the sync contract carries naming ops only —
    /// see #88). The engine reports the defect instead of guessing a
    /// topic, so a shell can show an unplaced message rather than lose it.
    ///
    /// # Errors
    /// [`CoreError`] from a failed cache read.
    pub fn ownership_defects(
        &self,
        space: SpaceId,
    ) -> Result<Vec<passband_dag::ownership::OwnershipDefect>, CoreError> {
        let state = self.cache.space_state(space)?;
        Ok(passband_dag::ownership::resolve_with_defects(&state).defects)
    }

    /// Full-text search over mirrored public bodies (`REQ-ECO-09`).
    ///
    /// # Errors
    /// As [`SpaceCache::search`].
    pub fn search(&self, space: SpaceId, q: &str, limit: u32) -> Result<Vec<SearchHit>, CoreError> {
        self.cache.search(space, q, limit)
    }

    /// Submits every queued, unrefused draft in authoring order.
    ///
    /// An acknowledged draft is mirrored into the DAG cache and then dropped
    /// from the outbox, but only after the acknowledgement passes the governance
    /// fence: a verdict naming a different head than the newest one this client
    /// verified, or answered by an origin that head does not name as an Active
    /// Hub, is refused and the draft stays queued (`REQ-SYN-09`, RFC 003
    /// §1.3). A refused draft is marked refused and kept. The first transport
    /// failure stops the pass with [`CoreError::Transport`]; the failed row's
    /// attempt count goes up, and everything acknowledged before it is already
    /// durable, so calling `flush_outbox` again is always safe.
    ///
    /// # Errors
    /// [`CoreError::Transport`] on a transport failure or an acknowledgement
    /// for a different `NodeId` than the one submitted (`REQ-SYN-07`: a Hub
    /// must never ack a nonce with somebody else's node). Cache errors as
    /// usual.
    pub fn flush_outbox(&mut self, transport: &dyn HubTransport) -> Result<FlushReport, CoreError> {
        let mut report = FlushReport::default();
        for write in self.cache.outbox()? {
            if write.refusal.is_some() {
                continue;
            }
            // A bare draft queued through `SpaceCache::enqueue` was never
            // signed and cannot be submitted.
            let Some(wire) = &write.wire else {
                continue;
            };
            let expected = node_id(&wire.envelope);
            let (space, author, nonce) = write.key();
            // The Layer 2 request field rides beside the signed bytes
            // (RFC 001 §2.4): without it a Hub cannot seat the node in the
            // topic the user wrote it for.
            let post = SignedPost {
                node: wire.clone(),
                target: write.target_topic.clone(),
            };
            match transport.submit(&post) {
                Ok(SubmitOutcome::Accepted {
                    node_id,
                    seq,
                    governance_head,
                }) if node_id == expected => {
                    // The fence runs before the mirror and the outbox row: a
                    // verdict that fails it must leave the draft queued for a
                    // retry against the Hub the client has verified. Both
                    // halves are checked: the head the verdict names must be
                    // the newest one verified, and the origin this transport
                    // dialed must be an Active Hub that head names.
                    let governance = self.cache.stored_governance(space)?;
                    let responder = transport.origin();
                    if !governance.accepts_ack(governance_head, responder.as_deref()) {
                        self.cache.record_attempt(space, author, nonce)?;
                        return Err(TransportError::Protocol(format!(
                            "hub acknowledged {expected} with governance head {governance_head:?} \
                             from {}, not the verified head {} naming {:?}",
                            responder.as_deref().unwrap_or("an unnamed origin"),
                            governance
                                .head_id()
                                .map(|id| id.to_hex())
                                .unwrap_or_else(|| "none".to_owned()),
                            governance.active_hubs()
                        ))
                        .into());
                    }
                    // Mirror first, then drop the row. A crash in between
                    // leaves a row whose node is already mirrored: the
                    // timeline hides it, and the next flush resubmits the same
                    // bytes, which the Hub dedupes.
                    if let Err(error) = self
                        .cache
                        .ingest_node(&Verified::locally_signed(wire.clone()))
                    {
                        // The Hub holds it but the mirror cannot store it
                        // yet: leave the row (the next flush retries the same
                        // bytes), but count the failure so the shell shows
                        // something instead of a silent stall.
                        self.cache.record_attempt(space, author, nonce)?;
                        return Err(error);
                    }
                    self.cache.acknowledge(space, author, nonce)?;
                    report.acked.push(Ack {
                        space_id: space,
                        client_nonce: nonce,
                        node_id,
                        seq,
                    });
                },
                Ok(SubmitOutcome::Accepted { node_id, .. }) => {
                    self.cache.record_attempt(space, author, nonce)?;
                    return Err(TransportError::Protocol(format!(
                        "hub acknowledged {expected} as {node_id}"
                    ))
                    .into());
                },
                Ok(SubmitOutcome::Refused(code)) => {
                    self.cache.refuse(space, author, nonce, &code)?;
                    report.refused.push((nonce, code));
                },
                Err(error) => {
                    self.cache.record_attempt(space, author, nonce)?;
                    return Err(error.into());
                },
            }
        }
        Ok(report)
    }

    /// Syncs every registered public Space.
    ///
    /// # Errors
    /// The first Space that fails stops the pass; Spaces synced before it keep
    /// their new cursors.
    pub fn sync(&mut self, transport: &dyn HubTransport) -> Result<SyncResult, CoreError> {
        let mut result = SyncResult::default();
        for cfg in self.cache.spaces()? {
            if cfg.visibility == SpaceVisibility::E2eePrivate {
                result.skipped_e2ee.push(cfg.space_id);
                continue;
            }
            match self.sync_space(transport, cfg.space_id) {
                Ok(synced) => result.spaces.push(synced),
                Err(error) => result.failures.push((cfg.space_id, error.to_string())),
            }
        }
        Ok(result)
    }

    /// Runs one Space through the Hub's recovery plan (RFC 003 §2.3).
    ///
    /// The frames and the cursor that covers them commit in one savepoint, so
    /// a crash leaves either the old state and old cursor or the new state and
    /// new cursor, never a prefix.
    ///
    /// # Errors
    /// [`CoreError::Transport`] for a failed request or a reply outside the
    /// protocol (a delta batch that does not cover the gap exactly, a cursor
    /// that moves backwards); cache errors when a frame cannot be applied.
    // r[impl req-syn-02] Exact deltas or a causal frontier diff, one apply path.
    pub fn sync_space(
        &mut self,
        transport: &dyn HubTransport,
        space: SpaceId,
    ) -> Result<SpaceSync, CoreError> {
        if self.cache.visibility(space)?.is_none() {
            return Err(CoreError::UnknownSpace(space));
        }
        let cursor = self.cache.cursor(space)?;
        match transport.plan_sync(space, cursor.clone())? {
            SyncReply::UpToDate => Ok(SpaceSync {
                space_id: space,
                path: SyncPath::UpToDate,
                outcome: SyncOutcome {
                    cursor: cursor.clone(),
                    ..SyncOutcome::default()
                },
                cursor,
                heal_candidates: Vec::new(),
            }),
            SyncReply::Deltas { frames, current } => {
                let Some(from) = cursor else {
                    return Err(protocol("deltas offered to a client with no cursor"));
                };
                if from.epoch != current.epoch || current.seq < from.seq {
                    return Err(protocol("delta cursor does not extend the client cursor"));
                }
                // Exactness: one frame per missed sequence number. A batch
                // short by one would leave a silent hole a later delta can
                // never fill, since the cursor would already be past it.
                if u64::try_from(frames.len()).ok() != Some(current.seq - from.seq) {
                    return Err(protocol("delta batch does not cover the gap exactly"));
                }
                let log = FrameLog {
                    space: Some(space),
                    frames,
                    cursor: Some(current.clone()),
                    seqs: Some((from.seq + 1..=current.seq).collect()),
                    governance: Vec::new(),
                    merge_anchors: Vec::new(),
                };
                let logs = Self::prefetch_key_logs(transport, &log)?;
                let outcome = self.cache.atomically(|cache| {
                    let outcome = crate::sync::apply_prefetched(cache, &log, None, &logs)?;
                    cache.set_cursor(space, current.clone())?;
                    Ok(outcome)
                })?;
                Ok(SpaceSync {
                    space_id: space,
                    path: SyncPath::Deltas,
                    outcome,
                    cursor: Some(current),
                    heal_candidates: Vec::new(),
                })
            },
            SyncReply::FrontierDiff { current } => {
                // A frontier reply says what the Hub believes the client is
                // missing. That belief can be wrong or truncated (a partial
                // batch, a bug in a shell's adapter), and `apply_log` cannot
                // tell a short batch from a complete one because the nodes it
                // does contain apply cleanly. So the cursor is recorded only
                // after an exchange comes back with nothing left to send; and
                // a reply that keeps sending is a protocol error, not a sync.
                let mut cursor = current;
                let mut outcome = SyncOutcome::default();
                let mut heal_candidates = Vec::new();
                let mut rounds = 0;
                loop {
                    rounds += 1;
                    let request = FrontierRequest {
                        client_leaves: self.client_leaves(space)?,
                    };
                    let reply = transport.frontier(space, &request)?;
                    if reply.current.epoch != cursor.epoch || reply.current.seq < cursor.seq {
                        return Err(protocol("frontier cursor is older than the plan's"));
                    }
                    heal_candidates.extend(reply.missing_from_hub.iter().copied());
                    // A frontier reply that carries the Hub's shared `seq` is a
                    // stream: nodes and ops at the positions the Hub minted for
                    // both, so applying it in that order is applying the live
                    // writes (RFC 001 §3.6). A reply that carries no positions
                    // is the legacy two-list shape, and re-sorting it is the only
                    // honest thing left (RFC 003 §1.4).
                    //
                    // A positional stream must agree with the lists the reply
                    // also carries (#227 finding 4): a truncated or duplicated
                    // stream would otherwise insert a prefix and then end on
                    // `progress == 0`, persisting the cursor over missing
                    // history.
                    let (frames, stream_ordered, seqs) =
                        crate::transport::checked_frontier_frames(&reply)?;
                    cursor = reply.current;
                    if frames.is_empty()
                        && reply.governance.is_empty()
                        && reply.merge_anchors.is_empty()
                    {
                        break;
                    }
                    let log = if stream_ordered {
                        // Already in the Hub's order — `causal_order` would emit
                        // every node before every naming op, which is the
                        // recovery shape and can place a node in the wrong room.
                        FrameLog {
                            space: Some(space),
                            frames,
                            cursor: None,
                            seqs: Some(seqs),
                            governance: reply.governance.clone(),
                            merge_anchors: reply.merge_anchors.clone(),
                        }
                    } else {
                        FrameLog {
                            space: Some(space),
                            frames: reply
                                .records
                                .iter()
                                .cloned()
                                .map(passband_proto::Frame::Record)
                                .chain(causal_order(&self.cache, &frames[reply.records.len()..])?)
                                .collect(),
                            cursor: None,
                            seqs: None,
                            governance: reply.governance.clone(),
                            merge_anchors: reply.merge_anchors.clone(),
                        }
                    };
                    // A frontier reply is the cold path: it is where an empty
                    // cache first learns the Space's authority. Install the
                    // governance chain and fetch any principal's key log the
                    // stream mentions — including refreshing a known principal
                    // whose log has since been extended (a device rotation
                    // changes which device a later frame was signed by).
                    let logs = Self::prefetch_key_logs(transport, &log)?;
                    // The admission anchors ride on the log and are staged as
                    // each node lands inside this one apply (never read back
                    // as the live projection, #227).
                    let applied = self.cache.atomically(|cache| {
                        crate::sync::apply_prefetched(cache, &log, Some(&cursor), &logs)
                    })?;
                    // A reply that inserts nothing new has nothing left to
                    // teach us: the Hub re-sends the full naming log every
                    // time, and it can legitimately keep offering nodes that
                    // are outside the client's leaf closure (a post not yet
                    // named into a topic) which we already mirror. "Nothing
                    // new" — not "nothing sent" — is what ends the exchange,
                    // otherwise the loop could never converge.
                    //
                    // "Nothing new" means *no row was newly stored*: a
                    // `Skipped` op is a brand-new row this reply carried (an
                    // `UnknownNode` op that waits for its root, round 11),
                    // not a confirmation round. Its root may be in the next
                    // reply of a partial frontier exchange, so treating it as
                    // "nothing new" would break the loop early and settle a
                    // temporary gap permanently. Only `duplicates` (rows
                    // already mirrored) means the reply taught us nothing.
                    let progress = applied.nodes + applied.naming_ops + applied.skipped_ops;

                    merge_outcome(&mut outcome, applied);
                    if progress == 0 {
                        break;
                    }
                    if rounds >= MAX_FRONTIER_ROUNDS {
                        return Err(protocol(
                            "the frontier diff never converged: the Hub keeps sending nodes it already sent",
                        ));
                    }
                }
                // Everything the Hub has is mirrored: the loop only ends on a
                // round that sent nothing new, so every node the Hub holds up
                // to `cursor` is in the cache. An op still waiting on an
                // `UnknownNode` is therefore one the Hub skipped too (round
                // 10): settle it and keep walking, or it would wedge every
                // later op and local naming action forever. Each round's
                // `apply_log` ran with no cursor (a partial batch may have
                // nodes still on the way), so this is the one complete pass.
                let (settled, cursor) = self.cache.atomically(|cache| {
                    let settled = cache.settle_terminal_waiting_ops(space)?;
                    cache.set_cursor(space, cursor.clone())?;
                    Ok((settled, cursor.clone()))
                })?;
                let settled = usize::try_from(settled).unwrap_or(usize::MAX);
                outcome.naming_ops = outcome.naming_ops.saturating_add(settled);
                outcome.skipped_ops = outcome.skipped_ops.saturating_sub(settled);
                outcome.cursor = Some(cursor.clone());
                Ok(SpaceSync {
                    space_id: space,
                    path: SyncPath::FrontierDiff,
                    outcome,
                    cursor: Some(cursor),
                    heal_candidates,
                })
            },
        }
    }

    /// Fetches the key log of every principal that appears in `log` (a node's
    /// author, a naming op's actor, a record's signer) so [`apply_log`] can
    /// check each frame's device (#191).
    ///
    /// The log is fetched for every mentioned principal, not only for those the
    /// cache has not certified yet: a principal's log can be *extended* — a new
    /// device issued, a device revoked — and a frame signed by the new device
    /// would otherwise be refused. Installing an unchanged log is a no-op
    /// (`IntakeVerifier::install_key_log` merges prefixes), so a re-fetch costs
    /// one round trip and never rewrites state. A transport that supplies `None`
    /// leaves the principal's log as the cache has it; a frame it cannot
    /// resolve is refused by `apply_log`, never assumed valid.
    ///
    /// # Errors
    /// [`CoreError::Transport`] when the request failed, and the key-log
    /// verification error when a fetched log does not replay.
    fn prefetch_key_logs(
        transport: &dyn HubTransport,
        log: &FrameLog,
    ) -> Result<Vec<passband_proto::PrincipalKeyLog>, CoreError> {
        use passband_proto::{Frame, SignedRecord};
        let mut wanted = BTreeSet::new();
        for entry in &log.governance {
            wanted.insert(entry.wire.envelope.author);
            wanted.extend(entry.approvals.iter().map(|approval| approval.steward));
        }
        for frame in &log.frames {
            match frame {
                Frame::Node(wire) => {
                    wanted.insert(wire.envelope.author);
                },
                Frame::NamingOp(op) => {
                    wanted.insert(op.actor);
                },
                Frame::Record(record) => {
                    wanted.insert(record.signer());
                    if let SignedRecord::OperatorAttestation { attestation } = record {
                        wanted.insert(attestation.agent);
                    }
                },
                _ => {},
            }
        }
        let mut logs = Vec::new();
        for principal in wanted {
            if let Some(log) = transport.author_key_log(principal)? {
                if log.principal_id() != principal {
                    return Err(protocol("wrong principal in fetched key log"));
                }
                logs.push(log);
            }
        }
        Ok(logs)
    }

    /// Applies a recorded frame log (an archive, a test capture, a peer's
    /// export) through the same path a delta sync uses.
    ///
    /// The frames and, when the log carries one, its cursor commit in one
    /// savepoint, exactly as in [`Core::sync_space`], so a replayed engine and
    /// a synced engine hold the same rows (`REQ-SYN-02`).
    ///
    /// # Errors
    /// [`CoreError::InvalidDraft`] when the log names no Space (a cursor
    /// without a Space has nowhere to be recorded), [`CoreError::UnknownSpace`]
    /// for an unregistered Space, and the errors of [`apply_log`].
    pub fn replay(&mut self, log: &FrameLog) -> Result<SyncOutcome, CoreError> {
        let Some(space) = log.space else {
            return Err(CoreError::InvalidDraft(
                "a replayed log must name its Space".to_owned(),
            ));
        };
        if self.cache.visibility(space)?.is_none() {
            return Err(CoreError::UnknownSpace(space));
        }
        // Stream positions and authority transitions are ordering barriers.
        let mut log = log.clone();
        if log.seqs.is_none()
            && !log
                .frames
                .iter()
                .any(|f| matches!(f, passband_proto::Frame::Record(_)))
        {
            log.frames = causal_order(&self.cache, &log.frames)?;
        }
        self.cache.atomically(|cache| {
            let outcome = apply_log(cache, &log)?;
            if let Some(cursor) = &log.cursor {
                cache.set_cursor(space, cursor.clone())?;
            }
            Ok(outcome)
        })
    }

    /// `(topic, leaf)` pairs for every named topic, from the pure resolver.
    fn client_leaves(&self, space: SpaceId) -> Result<Vec<(TopicId, NodeId)>, CoreError> {
        let state = self.cache.space_state(space)?;
        let ownership = resolve(&state);
        let mut out = Vec::new();
        for topic in state.topics.keys() {
            for leaf in leaves_for(&ownership, *topic, &state) {
                out.push((*topic, leaf));
            }
        }
        Ok(out)
    }
}

/// Adds one applied batch's counts to a sync's running totals.
fn merge_outcome(total: &mut SyncOutcome, applied: SyncOutcome) {
    total.nodes += applied.nodes;
    total.duplicates += applied.duplicates;
    total.naming_ops += applied.naming_ops;
    total.skipped_ops += applied.skipped_ops;
    total.cursor = applied.cursor;
}

fn protocol(message: &str) -> CoreError {
    CoreError::Transport(TransportError::Protocol(message.to_owned()))
}

/// Runs one naming operation against `state`, returning the topic it created or
/// landed on (RFC 001 §3.3).
///
/// This is the check-then-apply the engine does before signing, and it is the
/// same set of pure functions `passband_dag::replay` runs — so a live apply and
/// a replayed one produce the same partition by construction (`REQ-DAG-13`),
/// and a refusal is the common `RefusalCode` (`REQ-DAG-08`).
/// Everything a local naming commit checked and signed before touching the
/// cache: the signed record, the state it was judged against, the partition it
/// predicts, and the topic it touches.
struct PreparedNamingOp {
    record: passband_proto::SignedNamingOp,
    predicted: passband_dag::SpaceState,
    touched: Option<TopicId>,
}

/// Runs the checks, expectation and signature of a naming commit without
/// writing anything (RFC 001 §3.3, `REQ-DAG-07`, `REQ-DAG-13`). Shared by the
/// local apply and the live-Hub path so their checks cannot drift apart.
fn prepare_naming_op(
    cache: &SpaceCache,
    space: SpaceId,
    op: &NamingOpKind,
    expected: Option<&ApplyExpectation>,
    ctx: passband_dag::OpContext,
    device_seq: u32,
    signer: &dyn NodeSigner,
) -> Result<PreparedNamingOp, CoreError> {
    // A local op is sequenced after everything already in the Space's naming
    // log, so if an earlier stored op is still `Waiting` for a prerequisite
    // node the live Layer 2 is incomplete and a prediction made on it is not
    // the Hub's state.
    if cache.has_waiting_ops(space)? {
        return Err(CoreError::Stale(
            "an earlier naming op is still waiting for a node; sync before applying".to_owned(),
        ));
    }
    let before = cache.space_state(space)?;
    // Check first, on a copy: a refusal must leave the cache untouched, and
    // the same pure function decides what `Name` would do, so the preview a
    // shell showed and the outcome here cannot disagree (`REQ-DAG-07`).
    let (touched, predicted) = {
        let mut probe = before.clone();
        let touched = apply_naming(&mut probe, op, ctx)?;
        (touched, probe)
    };
    // #134-5: if the effect the Preview promised no longer matches what this op
    // would do to the graph core actually holds, nothing is signed or stored.
    if let Some(expected) = expected
        && !expected.matches(&before, &predicted)
    {
        return Err(CoreError::Stale(
            "the live graph no longer matches the previewed effect".to_owned(),
        ));
    }
    let prev_op_id = cache
        .last_applied_naming_op_id(space)?
        .map(minicbor::bytes::ByteArray::from);
    let mut record = passband_proto::SignedNamingOp {
        op_id: minicbor::bytes::ByteArray::from([0_u8; 32]),
        space_id: space,
        actor: ctx.actor,
        device_seq,
        prev_op_id,
        authored_at_ms: ctx.at_ms,
        op: op.clone(),
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    record.op_id = minicbor::bytes::ByteArray::from(record.compute_op_id());
    record.signature = signer
        .sign(&record.signing_message())
        .map_err(CoreError::Signer)?;
    Ok(PreparedNamingOp {
        record,
        predicted,
        touched,
    })
}

/// Stores and applies a prepared signed naming op inside the caller's
/// transaction, requiring the resulting partition to be the one the check
/// predicted, and captures any topic the op removed.
fn commit_prepared_naming_op(
    cache: &mut SpaceCache,
    space: SpaceId,
    prepared: PreparedNamingOp,
) -> Result<AppliedNaming, CoreError> {
    if cache.has_waiting_ops(space)? {
        return Err(CoreError::Stale(
            "an earlier naming op is still waiting for a node; sync before applying".to_owned(),
        ));
    }
    let before = cache.space_state(space)?;
    // Stored, verified-by-construction, and applied through whole-log replay
    // from the nodes baseline inside this transaction.
    let _ = cache.ingest_naming_op(&Verified::locally_signed(prepared.record))?;
    let after = cache.space_state(space)?;
    if after.topics != prepared.predicted.topics
        || after.move_ledger != prepared.predicted.move_ledger
        || after.merge_homes != prepared.predicted.merge_homes
    {
        return Err(CoreError::Corrupt(
            "the signed naming op does not reproduce the partition it was checked against"
                .to_owned(),
        ));
    }
    let removed = before
        .topics
        .keys()
        .find(|topic_id| !after.topics.contains_key(topic_id))
        .and_then(|topic_id| passband_dag::capture_removed(&before, &after, *topic_id));
    Ok(AppliedNaming {
        topic: prepared.touched,
        removed,
    })
}

fn apply_naming(
    state: &mut passband_dag::SpaceState,
    op: &NamingOpKind,
    ctx: passband_dag::OpContext,
) -> Result<Option<TopicId>, CoreError> {
    match op {
        NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug,
            default_lens,
        } => {
            // One implementation of the op, shared with replay (REQ-DAG-13):
            // the checks (taken id, unknown/annotation root, duplicate slug) and
            // the rows it writes cannot drift between a live apply and a
            // recovered log.
            passband_dag::create_topic(state, *topic_id, *root, slug, *default_lens)
                .map_err(CoreError::Refused)?;
            Ok(Some(*topic_id))
        },
        NamingOpKind::Name {
            topic_id,
            tops,
            slug,
            default_lens,
        } => {
            let created = passband_dag::name(state, tops, slug, *default_lens, ctx, *topic_id)
                .map_err(CoreError::Refused)?;
            Ok(Some(created))
        },
        NamingOpKind::Move { tops, dest_topic } => {
            passband_dag::move_run(state, tops, *dest_topic, ctx).map_err(CoreError::Refused)?;
            Ok(Some(*dest_topic))
        },
        NamingOpKind::Rename { topic_id, slug } => {
            passband_dag::rename(state, *topic_id, slug).map_err(CoreError::Refused)?;
            Ok(Some(*topic_id))
        },
        NamingOpKind::Unname { topic_id } => {
            passband_dag::unname(state, *topic_id).map_err(CoreError::Refused)?;
            Ok(None)
        },
    }
}

/// Signs and applies a verified restoration plan against `cache`, assuming
/// the caller already holds the database transaction (`SpaceCache::immediately`).
///
/// Every write goes through `ingest_naming_op` inside that transaction, so the
/// replay baseline is the same one the plan was computed on, and any failure
/// rolls every earlier step back.
fn apply_restore_plan(
    cache: &mut SpaceCache,
    signer: &dyn NodeSigner,
    at_ms: i64,
    space: SpaceId,
    request: &passband_dag::RestoreRequest,
    plan: &passband_dag::RestorePlan,
) -> Result<(), CoreError> {
    let author = signer.author();
    let device_seq = signer.device_seq();
    let mut prev_op_id = cache
        .last_applied_naming_op_id(space)?
        .map(minicbor::bytes::ByteArray::from);
    let mut records = Vec::with_capacity(plan.ops.len());
    for op in &plan.ops {
        let mut record = passband_proto::SignedNamingOp {
            op_id: minicbor::bytes::ByteArray::from([0_u8; 32]),
            space_id: space,
            actor: author,
            device_seq,
            prev_op_id,
            authored_at_ms: at_ms,
            op: op.clone(),
            proposal_ref: None,
            signature: Signature::Ed25519([0; 64]),
        };
        record.op_id = minicbor::bytes::ByteArray::from(record.compute_op_id());
        record.signature = signer
            .sign(&record.signing_message())
            .map_err(CoreError::Signer)?;
        prev_op_id = Some(record.op_id);
        records.push(record);
    }
    for record in &records {
        match cache.ingest_naming_op(&Verified::locally_signed(record.clone()))? {
            Ingest::Inserted => {},
            other => {
                return Err(CoreError::Corrupt(format!(
                    "restore step was not applied by replay: {other:?}"
                )));
            },
        }
    }
    let after = cache.space_state(space)?;
    if !passband_dag::verify_restored(&after, request, plan) {
        return Err(CoreError::Corrupt(
            "restored state does not match the verified plan".to_owned(),
        ));
    }
    if resolve(&after).home != plan.expected_homes || !after.topics.contains_key(&request.topic_id)
    {
        return Err(CoreError::Corrupt(
            "restored partition does not match the verified plan".to_owned(),
        ));
    }
    Ok(())
}

fn entry(node_id: NodeId, wire: WireNode, status: EntryStatus) -> TimelineEntry {
    let quotes = wire.payload.as_deref().map(quotes_of).unwrap_or_default();
    TimelineEntry {
        node_id,
        author: wire.envelope.author,
        authored_at_ms: wire.envelope.authored_at_ms,
        kind: wire.envelope.kind,
        parents: wire.envelope.parents,
        quotes,
        payload: wire.payload,
        status,
    }
}

/// The partial quotes a text payload carries, or none for any other payload.
///
/// This decodes what the signer encoded (RFC 001 §2.2) rather than keeping a
/// second copy beside the node: the payload is what the signature commits to.
fn quotes_of(payload: &[u8]) -> Vec<passband_proto::PartialQuote> {
    match passband_proto::canonical_decode::<passband_proto::NodePayload>(payload) {
        Ok(passband_proto::NodePayload::Message(message)) => message.quotes,
        Ok(passband_proto::NodePayload::Post(post)) => post.quotes,
        Ok(passband_proto::NodePayload::Edit(passband_proto::EditPayload::Message(message))) => {
            message.quotes
        },
        Ok(passband_proto::NodePayload::Edit(passband_proto::EditPayload::Post(post))) => {
            post.quotes
        },
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passband_dag::ownership::resolve;
    use passband_proto::{LensKind, SignedNamingOp, SpaceVisibility};
    use std::path::PathBuf;
    use std::sync::Arc;

    struct FixedSigner;

    impl NodeSigner for FixedSigner {
        fn author(&self) -> PrincipalId {
            PrincipalId([0x44; 32])
        }
        fn device_seq(&self) -> u32 {
            1
        }
        fn sign(&self, _message: &[u8]) -> Result<Signature, String> {
            Ok(Signature::Ed25519([0xAB; 64]))
        }
    }

    struct FixedEnv;

    impl Environment for FixedEnv {
        fn now_ms(&self) -> i64 {
            9_000
        }
        fn nonce(&self) -> [u8; 16] {
            [0x11; 16]
        }
    }

    const SPACE: SpaceId = SpaceId([0x11; 32]);

    /// A unique temp directory for a SQLite file, without the `tempfile` crate:
    /// `browser/core` compiles this file for wasm with no dev-dependencies, so
    /// the unit tests must not name a crate that workspace does not link.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let serial = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "passband-engine-{tag}-{}-{nanos}-{serial}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("tempdir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fresh_core(path: &Path) -> Core {
        let core = Core::open(path, Arc::new(FixedSigner), Arc::new(FixedEnv)).expect("open");
        core.register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register");
        core
    }

    /// Test fixture nodes carry placeholder signatures; this is the
    /// crate-internal "locally signed" door (#191). Real signature verification
    /// is exercised by the integration suites in `tests/`.
    fn ingest(cache: &mut SpaceCache, wire: &WireNode) {
        cache
            .ingest_node(&Verified::locally_signed(wire.clone()))
            .expect("node");
    }

    fn ingest_op(cache: &mut SpaceCache, op: &SignedNamingOp) {
        cache
            .ingest_naming_op(&Verified::locally_signed(op.clone()))
            .expect("naming op");
    }

    fn node(parents: Vec<NodeId>, nonce: u8, at_ms: i64) -> WireNode {
        let payload = canonical_cbor(&passband_proto::NodePayload::Message(
            passband_proto::MessagePayload {
                body: format!("node {nonce}"),
                quotes: Vec::new(),
                cross_posts: Vec::new(),
                attachments: Vec::new(),
                emote_refs: Vec::new(),
            },
        ));
        WireNode {
            envelope: Node {
                version: PROTOCOL_VERSION,
                space_id: SPACE,
                parents,
                author: PrincipalId([0x44; 32]),
                device_seq: u32::from(nonce),
                authored_at_ms: at_ms,
                kind: NodeKind::Message,
                target: None,
                payload_digest: payload_digest(&payload),
                payload_len: u32::try_from(payload.len()).expect("small"),
                client_nonce: [nonce; 16],
                signature: Signature::Ed25519([nonce; 64]),
            },
            payload: Some(payload),
        }
    }

    fn topic(byte: u8) -> TopicId {
        let mut bytes = [byte; 16];
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        TopicId::from_bytes(bytes)
    }

    /// Builds a state with a consumed carved topic moved into an empty
    /// top-level destination, the #134-7 shape, and returns the restoration
    /// request core captured at the consuming commit.
    fn consumed_move_fixture(core: &mut Core) -> (TopicId, NodeId, passband_dag::RestoreRequest) {
        let general = topic(0x10);
        let dest = topic(0x20);
        let a = topic(0x30);
        let root = node(Vec::new(), 1, 1_000);
        let root_id = node_id(&root.envelope);
        let r1 = node(vec![root_id], 2, 1_100);
        let r1_id = node_id(&r1.envelope);
        let d_root = node(Vec::new(), 3, 1_200);
        let d_root_id = node_id(&d_root.envelope);
        ingest(core.cache_mut(), &root);
        ingest(core.cache_mut(), &r1);
        ingest(core.cache_mut(), &d_root);
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: general,
                root: root_id,
                slug: "general".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("general");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: dest,
                root: d_root_id,
                slug: "dest".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("dest");
        // Empty the top-level destination.
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Move {
                tops: vec![d_root_id],
                dest_topic: general,
            },
        )
        .expect("empty dest");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: a,
                tops: vec![r1_id],
                slug: "a".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("name a");
        let applied = core
            .apply_naming_op_expecting(
                SPACE,
                NamingOpKind::Move {
                    tops: vec![r1_id],
                    dest_topic: dest,
                },
                None,
            )
            .expect("move a into dest");
        let request = applied
            .removed
            .expect("the consuming move captures the removed topic");
        (a, r1_id, request)
    }

    // #134-10 atomicity: a restoration that fails its postcondition inside the
    // savepoint must roll back every earlier step, leaving the persisted store
    // byte-identical to before.
    #[test]
    fn restore_topic_returns_changed_when_a_run_drifted_and_leaves_store_untouched() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let (a, r1, request) = consumed_move_fixture(&mut core);
        // A reply joins the moved run after the move (intervening edit).
        let late = node(vec![r1], 9, 5_000);
        ingest(core.cache_mut(), &late);
        let before = core.cache().snapshot(SPACE).expect("snapshot");
        let outcome = core.restore_topic(SPACE, &request).expect("restore");
        assert_eq!(
            outcome,
            RestoreOutcome::Changed,
            "drift is Changed, not an error"
        );
        assert_eq!(
            core.cache().snapshot(SPACE).expect("snapshot"),
            before,
            "a drifted restoration must not touch the persisted store"
        );
        assert!(
            !core
                .topics(SPACE)
                .expect("topics")
                .iter()
                .any(|(t, _)| *t == a),
            "nothing was recreated"
        );
    }

    #[test]
    fn restore_plan_rolls_back_all_steps_when_the_postcondition_fails() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let (a, r1, request) = consumed_move_fixture(&mut core);
        let before = core.cache().snapshot(SPACE).expect("snapshot");
        let state = core.cache().space_state(SPACE).expect("state");
        let dest = resolve(&state).home.get(&r1).copied().expect("home");
        let mut plan = passband_dag::plan_restore(&state, &request).expect("plan");
        // Corrupt the expected partition so the in-savepoint postcondition fails
        // after every planned step has already applied.
        plan.expected_homes.insert(r1, dest);

        let err = core
            .apply_restore_plan(SPACE, &request, &plan)
            .expect_err("postcondition must fail");
        assert!(matches!(err, CoreError::Corrupt(_)), "{err:?}");
        let after = core.cache().snapshot(SPACE).expect("snapshot");
        assert_eq!(
            after, before,
            "a failed restoration must roll back every planned step"
        );
        assert!(
            !core
                .topics(SPACE)
                .expect("topics")
                .iter()
                .any(|(t, _)| *t == a),
            "no partially restored topic survives the rollback"
        );
    }

    /// #134-5: the commit boundary checks the expected effect against the LIVE
    /// graph inside the same locked step. A reply that arrived after Preview
    /// making the run bigger is refused with `Stale`, and nothing moves.
    #[test]
    fn expecting_the_previewed_effect_refuses_an_unseen_reply_added_after_preview() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let (a, r1, request) = consumed_move_fixture(&mut core);
        // Undo the consuming move first so the topic exists again for a second
        // commit to test against.
        let restored = core
            .restore_topic(SPACE, &request)
            .expect("restore the consumed topic");
        assert_eq!(restored, RestoreOutcome::Restored(a));

        let general = topic(0x10);
        let state = core.cache().space_state(SPACE).expect("state");
        let owns = resolve(&state);
        let before_nodes: std::collections::BTreeSet<NodeId> = owns.members(a);
        assert_eq!(before_nodes, [r1].into_iter().collect());

        // Preview promised moving exactly `r1` from `a` into general. Then an
        // unseen reply joins the run directly in core's mirror (no reloadAll
        // equivalent needed: this IS the live graph).
        let late = node(vec![r1], 7, 4_000);
        let late_id = node_id(&late.envelope);
        ingest(core.cache_mut(), &late);
        let expected = crate::ApplyExpectation::Move {
            destination: general,
            source: a,
            nodes: before_nodes.clone(),
            source_consumed: true,
        };
        let outcome = core.apply_naming_op_expecting(
            SPACE,
            NamingOpKind::Move {
                tops: vec![r1],
                dest_topic: general,
            },
            Some(&expected),
        );
        assert!(
            matches!(outcome, Err(CoreError::Stale(_))),
            "a run that grew after preview must be refused: {outcome:?}"
        );
        let after = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(
            after.home.get(&r1),
            Some(&a),
            "the previewed member stayed put"
        );
        assert_eq!(
            after.home.get(&late_id),
            Some(&a),
            "the unseen reply stayed put and was not swept along"
        );
    }

    /// #134-5 (review round 5 item 1): a later ordinary reply must not brick a
    /// subsequent Rename/Move/Unname. Replaying the whole applied naming log
    /// from a nodes-only baseline would re-run the historical `Name X` over
    /// the grown node set (now containing `late`), rewrite its
    /// `MoveEntry.node_ids` to `[a, late]`, and fail the exact postcondition
    /// with `Corrupt`. Replay must apply only the still-pending op on top of
    /// the stored partition, leaving historical move effects intact.
    #[test]
    fn a_later_reply_does_not_brick_a_subsequent_naming_op() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        // G with root g and reply a.
        let g = topic(0x10);
        let x = topic(0x20);
        let g_root = node(Vec::new(), 1, 1_000);
        let g_root_id = node_id(&g_root.envelope);
        let a = node(vec![g_root_id], 2, 1_100);
        let a_id = node_id(&a.envelope);
        ingest(core.cache_mut(), &g_root);
        ingest(core.cache_mut(), &a);
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: g,
                root: g_root_id,
                slug: "g".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("create g");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: x,
                tops: vec![a_id],
                slug: "x".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("name x");
        let stored_ledger = core.cache().space_state(SPACE).expect("state").move_ledger;
        assert!(
            stored_ledger.iter().any(|entry| entry.run_root == a_id
                && entry.node_ids == vec![a_id]
                && entry.from_topic == g
                && entry.to_topic == x),
            "Name X recorded node_ids=[a]: {stored_ledger:?}"
        );

        // An ordinary reply `late` whose parent is `a` lands in X.
        let late = node(vec![a_id], 3, 1_200);
        let late_id = node_id(&late.envelope);
        ingest(core.cache_mut(), &late);
        assert_eq!(
            resolve(&core.cache().space_state(SPACE).expect("state"))
                .home
                .get(&late_id),
            Some(&x),
            "the late reply inherits X through its parent"
        );

        // A plain apply path must not fail Corrupt. A stale Rename expectation
        // would be `Stale`; an exact one commits.
        let expected = crate::ApplyExpectation::Rename { topic_id: x };
        let outcome = core.apply_naming_op_expecting(
            SPACE,
            NamingOpKind::Rename {
                topic_id: x,
                slug: "x-renamed".to_owned(),
            },
            Some(&expected),
        );
        assert!(
            outcome.is_ok(),
            "a valid Rename after a late reply must not be rolled back as Corrupt: {outcome:?}"
        );
        let state = core.cache().space_state(SPACE).expect("state");
        assert_eq!(state.topics[&x].slug, "x-renamed");
        let ledger_after = &state.move_ledger;
        assert!(
            ledger_after
                .iter()
                .any(|entry| entry.run_root == a_id && entry.node_ids == vec![a_id]),
            "historical Name X kept node_ids=[a], never rewritten to include late: {ledger_after:?}"
        );
        // And plain `apply_naming_op` (the unguarded path) also stays healthy.
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Move {
                tops: vec![late_id],
                dest_topic: g,
            },
        )
        .expect("Move after a late reply");
        core.apply_naming_op(SPACE, NamingOpKind::Unname { topic_id: x })
            .expect("Unname X after a late reply");
        let homes = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(homes.home.get(&a_id), Some(&g));
        assert_eq!(homes.home.get(&late_id), Some(&g));
    }

    /// #134-5: an expectation that matches the live graph commits normally.
    #[test]
    fn expecting_the_previewed_effect_commits_when_the_graph_matches() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let (a, r1, request) = consumed_move_fixture(&mut core);
        let restored = core
            .restore_topic(SPACE, &request)
            .expect("restore the consumed topic");
        assert_eq!(restored, RestoreOutcome::Restored(a));
        let general = topic(0x10);
        let expected = crate::ApplyExpectation::Move {
            destination: general,
            source: a,
            nodes: [r1].into_iter().collect(),
            source_consumed: true,
        };
        let applied = core
            .apply_naming_op_expecting(
                SPACE,
                NamingOpKind::Move {
                    tops: vec![r1],
                    dest_topic: general,
                },
                Some(&expected),
            )
            .expect("matching expectation commits");
        assert_eq!(applied.topic, Some(general));
        let after = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(after.home.get(&r1), Some(&general));
        assert!(
            !core
                .topics(SPACE)
                .expect("topics")
                .iter()
                .any(|(t, _)| *t == a),
            "the emptied carved source was consumed by the whole-topic move"
        );
    }

    /// #134-5 (Dissolve destinations): Preview of Dissolve T promised each
    /// node's exact home.  A second-handle Dissolve of H between Preview and
    /// commit deletes the `H -> T` ledger row, so live Dissolve T would send
    /// the run to G through the parent fallback.  The expectation must refuse
    /// that with Stale before anything is signed.
    #[test]
    fn dissolve_expectation_refuses_a_redirected_destination() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let g = topic(0x10);
        let h = topic(0x20);
        let t = topic(0x30);
        let g_root = node(Vec::new(), 1, 1_000);
        let g_root_id = node_id(&g_root.envelope);
        let h_root = node(vec![g_root_id], 2, 1_100);
        let h_root_id = node_id(&h_root.envelope);
        let t_root = node(vec![h_root_id], 3, 1_200);
        let t_root_id = node_id(&t_root.envelope);
        ingest(core.cache_mut(), &g_root);
        ingest(core.cache_mut(), &h_root);
        ingest(core.cache_mut(), &t_root);
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: g,
                root: g_root_id,
                slug: "g".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("g");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: h,
                tops: vec![h_root_id],
                slug: "h".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("h");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: t,
                tops: vec![t_root_id],
                slug: "t".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("t");

        // Previewed Dissolve T promised t_root_id lands in H.
        let expected = crate::ApplyExpectation::Unname {
            topic_id: t,
            homes: [(t_root_id, h)].into_iter().collect(),
        };
        // Second-handle Dissolve H removes the H -> T ledger row.
        core.apply_naming_op(SPACE, NamingOpKind::Unname { topic_id: h })
            .expect("dissolve h through the live op");
        let before = core.cache().snapshot(SPACE).expect("snapshot");
        let outcome = core.apply_naming_op_expecting(
            SPACE,
            NamingOpKind::Unname { topic_id: t },
            Some(&expected),
        );
        assert!(
            matches!(outcome, Err(CoreError::Stale(_))),
            "redirected dissolve destination must be Stale: {outcome:?}"
        );
        assert_eq!(
            core.cache().snapshot(SPACE).expect("snapshot"),
            before,
            "a stale dissolve signs and stores nothing"
        );
        let after = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(
            after.home.get(&t_root_id),
            Some(&t),
            "the redirected run did not move"
        );
    }

    /// #134-5 (Move source consumption): Preview of Move A -> T said A is
    /// consumed (A owns exactly the run).  Before commit, an UNRELATED run
    /// (its own root, outside the previewed moved-node set) enters A from
    /// another topic.  The previewed moved-node set is unchanged — only A's
    /// consumption disposition flips from consumed to surviving — so the
    /// dedicated source_consumed clause is what must refuse with Stale.
    #[test]
    fn move_expectation_refuses_a_changed_source_consumption_disposition() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let general = topic(0x10);
        let outside = topic(0x18);
        let a = topic(0x20);
        let target = topic(0x30);
        let root = node(Vec::new(), 1, 1_000);
        let root_id = node_id(&root.envelope);
        let r1 = node(vec![root_id], 2, 1_100);
        let r1_id = node_id(&r1.envelope);
        let t_root = node(Vec::new(), 3, 1_200);
        let t_root_id = node_id(&t_root.envelope);
        let o_root = node(Vec::new(), 4, 1_250);
        let o_root_id = node_id(&o_root.envelope);
        ingest(core.cache_mut(), &root);
        ingest(core.cache_mut(), &r1);
        ingest(core.cache_mut(), &t_root);
        ingest(core.cache_mut(), &o_root);
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: general,
                root: root_id,
                slug: "general".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("general");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: outside,
                root: o_root_id,
                slug: "outside".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("outside");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: target,
                root: t_root_id,
                slug: "target".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("target");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: a,
                tops: vec![r1_id],
                slug: "a".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("name a");
        // A owns exactly r1, so moving r1 to target consumes A.
        let expected = crate::ApplyExpectation::Move {
            destination: target,
            source: a,
            nodes: [r1_id].into_iter().collect(),
            source_consumed: true,
        };
        // An unrelated existing run enters A: A now owns r1 AND o_root, so the
        // move of {r1} leaves A alive. The previewed moved-node set is still
        // exactly {r1}; only the source's consumption disposition changed.
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Move {
                tops: vec![o_root_id],
                dest_topic: a,
            },
        )
        .expect("unrelated run enters a");
        let live_homes = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(
            live_homes.members(a),
            [r1_id, o_root_id].into_iter().collect(),
            "A owns the previewed run plus the unrelated entrant"
        );
        let before = core.cache().snapshot(SPACE).expect("snapshot");
        let outcome = core.apply_naming_op_expecting(
            SPACE,
            NamingOpKind::Move {
                tops: vec![r1_id],
                dest_topic: target,
            },
            Some(&expected),
        );
        assert!(
            matches!(outcome, Err(CoreError::Stale(_))),
            "a move whose source would no longer be consumed must be Stale: {outcome:?}"
        );
        assert_eq!(
            core.cache().snapshot(SPACE).expect("snapshot"),
            before,
            "a stale move signs and stores nothing"
        );
        let after = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(after.home.get(&r1_id), Some(&a), "nothing moved");
        assert_eq!(
            after.home.get(&o_root_id),
            Some(&a),
            "the unrelated entrant stayed home"
        );
        assert!(
            core.topics(SPACE)
                .expect("topics")
                .iter()
                .any(|(t, _)| *t == a)
        );
    }

    /// #134-5 (review items 2, 6/1): a plain ingest applies the new op
    /// incrementally on the live Layer 2 in Hub `seq` order and never re-runs
    /// historical ops — neither against the current partition (replaying
    /// `Move a -> H` again would take `a` back out of X) nor against a grown
    /// node set (that would rewrite the recorded `node_ids`).
    #[test]
    fn checked_move_commits_the_simulated_partition_when_history_contains_moves() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        // G with g -> a, another top-level H, and empty-carved X elsewhere.
        let g = topic(0x10);
        let h = topic(0x20);
        let x = topic(0x30);
        let g_root = node(Vec::new(), 1, 1_000);
        let g_root_id = node_id(&g_root.envelope);
        let a = node(vec![g_root_id], 2, 1_100);
        let a_id = node_id(&a.envelope);
        let h_root = node(Vec::new(), 3, 1_200);
        let h_root_id = node_id(&h_root.envelope);
        for wire in [&g_root, &a, &h_root] {
            ingest(core.cache_mut(), wire);
        }
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: g,
                root: g_root_id,
                slug: "g".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("g");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: h,
                root: h_root_id,
                slug: "h".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("h");
        // Historical: Move a -> H, then Name X from a, then Move g -> X.
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Move {
                tops: vec![a_id],
                dest_topic: h,
            },
        )
        .expect("move a to h");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: x,
                tops: vec![a_id],
                slug: "x".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("name x");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Move {
                tops: vec![g_root_id],
                dest_topic: x,
            },
        )
        .expect("move g to x");
        let before = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(before.members(x), [g_root_id, a_id].into_iter().collect());
        assert!(before.members(g).is_empty());

        // Previewed: Move g -> G takes {g,a} and consumes X.
        let expected = crate::ApplyExpectation::Move {
            destination: g,
            source: x,
            nodes: [g_root_id, a_id].into_iter().collect(),
            source_consumed: true,
        };
        let applied = core
            .apply_naming_op_expecting(
                SPACE,
                NamingOpKind::Move {
                    tops: vec![g_root_id],
                    dest_topic: g,
                },
                Some(&expected),
            )
            .expect("checked move commits");
        assert_eq!(applied.topic, Some(g));
        let after = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(
            after.members(g),
            [g_root_id, a_id].into_iter().collect(),
            "both g and a are in G, not a left in H by replaying history"
        );
        assert_eq!(
            after.members(h),
            [h_root_id].into_iter().collect(),
            "a must not be taken back out into H; H keeps only its own root"
        );
        assert!(
            !core
                .topics(SPACE)
                .expect("topics")
                .iter()
                .any(|(t, _)| *t == x),
            "X was consumed"
        );
    }

    /// #134-5 (review item 1): the expectation check, signer callback, ingest
    /// and postcondition all run inside ONE IMMEDIATE database transaction.
    /// A second handle opened on the same database during the signer callback
    /// cannot commit a write until this transaction ends, so the redirected
    /// graph can never be committed before the postcondition notices.
    #[test]
    fn a_second_handle_cannot_commit_during_the_guarded_call() {
        use std::sync::Mutex;

        type HookSlot = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;
        type SecondOutcome = Result<Option<TopicId>, CoreError>;
        type OutcomeSlot = Arc<Mutex<Option<SecondOutcome>>>;

        struct HookSigner {
            hook: HookSlot,
        }
        impl NodeSigner for HookSigner {
            fn author(&self) -> PrincipalId {
                PrincipalId([0x44; 32])
            }
            fn device_seq(&self) -> u32 {
                1
            }
            fn sign(&self, _message: &[u8]) -> Result<Signature, String> {
                if let Some(hook) = self.hook.lock().expect("hook lock").take() {
                    hook();
                }
                Ok(Signature::Ed25519([0xAB; 64]))
            }
        }

        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let hook_slot: HookSlot = Arc::new(Mutex::new(None));
        let mut core = Core::open(
            &db,
            Arc::new(HookSigner {
                hook: Arc::clone(&hook_slot),
            }),
            Arc::new(FixedEnv),
        )
        .expect("open");
        core.register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register");

        let g = topic(0x10);
        let h = topic(0x20);
        let t = topic(0x30);
        let g_root = node(Vec::new(), 1, 1_000);
        let g_root_id = node_id(&g_root.envelope);
        let h_root = node(vec![g_root_id], 2, 1_100);
        let h_root_id = node_id(&h_root.envelope);
        let t_root = node(vec![h_root_id], 3, 1_200);
        let t_root_id = node_id(&t_root.envelope);
        for wire in [&g_root, &h_root, &t_root] {
            ingest(core.cache_mut(), wire);
        }
        for (topic_id, root_id, slug) in [(g, g_root_id, "g"), (t, t_root_id, "t")] {
            core.apply_naming_op(
                SPACE,
                NamingOpKind::CreateTopic {
                    topic_id,
                    root: root_id,
                    slug: slug.to_owned(),
                    default_lens: LensKind::Stream,
                },
            )
            .expect("create");
        }
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: h,
                tops: vec![h_root_id],
                slug: "h".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("name h");
        // Previewed Dissolve T promised t_root -> H.
        let expected = crate::ApplyExpectation::Unname {
            topic_id: t,
            homes: [(t_root_id, h)].into_iter().collect(),
        };
        // Arm the hook ONLY for the guarded call, so it fires during the signer
        // callback of that call and not during setup.
        let second_result: OutcomeSlot = Arc::new(Mutex::new(None));
        let second_clone = Arc::clone(&second_result);
        let db_for_hook = db.clone();
        *hook_slot.lock().expect("hook lock") = Some(Box::new(move || {
            // A REAL second handle on the same database, opened during the
            // signer callback of core1's guarded apply.
            let mut second =
                Core::open(&db_for_hook, Arc::new(FixedSigner), Arc::new(FixedEnv)).expect("open");
            let outcome = second.apply_naming_op(
                SPACE,
                NamingOpKind::Unname {
                    topic_id: topic(0x20),
                },
            );
            *second_clone.lock().expect("slot") = Some(outcome);
        }));
        let outcome = core.apply_naming_op_expecting(
            SPACE,
            NamingOpKind::Unname { topic_id: t },
            Some(&expected),
        );
        assert!(
            outcome.is_ok(),
            "the live graph still matched the preview at the commit boundary: {outcome:?}"
        );
        let observed = second_result
            .lock()
            .expect("slot")
            .take()
            .expect("hook fired");
        assert!(
            observed.is_err(),
            "a second handle must not commit while the guarded transaction is open: {observed:?}"
        );
        // The committed partition is the one the expectation was checked on:
        // t_root landed in H, and H still exists with its root.
        let after = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(after.home.get(&t_root_id), Some(&h));
        assert_eq!(after.home.get(&h_root_id), Some(&h));
        assert!(
            core.topics(SPACE)
                .expect("topics")
                .iter()
                .any(|(topic_id, _)| *topic_id == h),
            "H survived the guarded undissolve"
        );
        // Once the guarded call has returned, the second handle's own write
        // succeeds normally (the lock was released by commit, not leaked).
        let mut second = Core::open(&db, Arc::new(FixedSigner), Arc::new(FixedEnv)).expect("open");
        second
            .apply_naming_op(SPACE, NamingOpKind::Unname { topic_id: h })
            .expect("the second handle commits after the transaction ends");
        let after_second = resolve(&second.cache().space_state(SPACE).expect("state"));
        assert_eq!(
            after_second.home.get(&t_root_id),
            Some(&g),
            "now H is dissolved, so t_root falls back to G through its parent"
        );
    }

    /// #134-5 (review round 5 item 1): a same-slug `Rename` is legitimately
    /// effect-free and settles immediately. A later `Rename` changes the slug;
    /// a sync retry pass must NOT re-run the older effect-free op against the
    /// new slug and flip it back.
    #[test]
    fn a_same_slug_rename_settles_and_cannot_time_travel_on_retry() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let g = topic(0x10);
        let g_root = node(Vec::new(), 1, 1_000);
        let g_root_id = node_id(&g_root.envelope);
        ingest(core.cache_mut(), &g_root);
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: g,
                root: g_root_id,
                slug: "g".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("create g");

        // Rename G to the slug it already has: accepted, effect-free.
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Rename {
                topic_id: g,
                slug: "g".to_owned(),
            },
        )
        .expect("same-slug rename is accepted");
        assert_eq!(
            core.cache().unapplied_op_count(SPACE).expect("count"),
            0,
            "an effect-free op must not stay waiting forever"
        );

        // Then rename it to a genuinely different slug.
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Rename {
                topic_id: g,
                slug: "general".to_owned(),
            },
        )
        .expect("rename to general");
        assert_eq!(
            core.cache().space_state(SPACE).expect("state").topics[&g].slug,
            "general"
        );

        // A sync retry pass (the sync path calls this whenever it sees an op it
        // considers pending) must leave the slug at `general`, not flip it
        // back to `g` by re-running the old effect-free op.
        let _ = core.cache_mut().retry_unapplied_ops(SPACE).expect("retry");
        assert_eq!(
            core.cache().space_state(SPACE).expect("state").topics[&g].slug,
            "general",
            "the older same-slug Rename must never replay after the later Rename"
        );
        // And a subsequent unrelated local op must not fail `Corrupt` from a
        // stale baseline either.
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Rename {
                topic_id: g,
                slug: "general-two".to_owned(),
            },
        )
        .expect("subsequent rename commits");
        assert_eq!(
            core.cache().space_state(SPACE).expect("state").topics[&g].slug,
            "general-two"
        );
    }

    /// #134-5 (review round 6 item 1): a live Hub `seq` stream must be applied
    /// in `seq` order, never reordered by `authored_at_ms` (RFC 001 §3.6: "total
    /// order is fixed by space seq"; timestamp/topological ordering is only the
    /// post-hoc recovery rule for a union without an unbroken stream).
    ///
    /// Concrete race: two peers both Move reply `a` home, chaining onto the same
    /// `prev_op_id`. A's clock is 60s fast (still inside the allowed skew) so
    /// A's `authored_at_ms` is LATER than B's, but the Hub admitted A first
    /// (seq 10) and B second (seq 11). The active Hub ends with `a` in T2 (B's
    /// destination). A client that replays by timestamp would end with `a` in
    /// T1, violating `REQ-DAG-13`'s identical-partition rule.
    #[test]
    fn live_seq_order_is_preserved_for_racing_skew_timestamped_moves() {
        use passband_dag::SpaceState;
        use passband_proto::SignedNamingOp;
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let g = topic(0x10);
        let t1 = topic(0x20);
        let t2 = topic(0x30);
        let g_root = node(Vec::new(), 1, 1_000);
        let g_root_id = node_id(&g_root.envelope);
        let a = node(vec![g_root_id], 2, 1_100);
        let a_id = node_id(&a.envelope);
        let t1_root = node(Vec::new(), 3, 1_200);
        let t1_root_id = node_id(&t1_root.envelope);
        let t2_root = node(Vec::new(), 4, 1_300);
        let t2_root_id = node_id(&t2_root.envelope);
        for wire in [&g_root, &a, &t1_root, &t2_root] {
            ingest(core.cache_mut(), wire);
        }
        for (topic_id, root_id, slug) in [
            (g, g_root_id, "g"),
            (t1, t1_root_id, "t1"),
            (t2, t2_root_id, "t2"),
        ] {
            core.apply_naming_op(
                SPACE,
                NamingOpKind::CreateTopic {
                    topic_id,
                    root: root_id,
                    slug: slug.to_owned(),
                    default_lens: LensKind::Stream,
                },
            )
            .expect("create");
        }
        let create_head = core.cache().snapshot(SPACE).expect("snapshot").naming_ops;
        let head: [u8; 32] = create_head
            .iter()
            .map(|(_, body)| passband_proto::canonical_decode::<SignedNamingOp>(body).expect("op"))
            .max_by_key(|op| op.authored_at_ms)
            .expect("a create op")
            .op_id
            .as_slice()
            .try_into()
            .expect("32-byte id");
        // A: clock 60s fast (later timestamp), Hub admits it FIRST (seq 10).
        let mut a_move = SignedNamingOp {
            op_id: minicbor::bytes::ByteArray::from([0u8; 32]),
            space_id: SPACE,
            actor: PrincipalId([0x44; 32]),
            device_seq: 1,
            prev_op_id: Some(minicbor::bytes::ByteArray::from(head)),
            authored_at_ms: 70_000,
            op: NamingOpKind::Move {
                tops: vec![a_id],
                dest_topic: t1,
            },
            proposal_ref: None,
            signature: Signature::Ed25519([0xAB; 64]),
        };
        a_move.op_id = minicbor::bytes::ByteArray::from(a_move.compute_op_id());
        // B: honest clock (EARLIER timestamp), Hub admits it SECOND (seq 11).
        let mut b_move = SignedNamingOp {
            op_id: minicbor::bytes::ByteArray::from([0u8; 32]),
            space_id: SPACE,
            actor: PrincipalId([0x55; 32]),
            device_seq: 1,
            prev_op_id: Some(minicbor::bytes::ByteArray::from(head)),
            authored_at_ms: 10_000,
            op: NamingOpKind::Move {
                tops: vec![a_id],
                dest_topic: t2,
            },
            proposal_ref: None,
            signature: Signature::Ed25519([0xCD; 64]),
        };
        b_move.op_id = minicbor::bytes::ByteArray::from(b_move.compute_op_id());

        ingest_op(core.cache_mut(), &a_move);
        ingest_op(core.cache_mut(), &b_move);
        let homes = resolve(&core.cache().space_state(SPACE).expect("state"));
        assert_eq!(
            homes.home.get(&a_id),
            Some(&t2),
            "the Hub's seq order (A then B) leaves `a` in T2; timestamp order would wrongly leave it in T1"
        );

        // The post-hoc recovery rule (a union without a `seq` stream) still
        // orders by timestamp: `passband_dag::replay` over the same two ops
        // lands `a` in T1. The two paths are deliberately different per §3.6.
        let mut state = SpaceState::new();
        for wire in [&g_root, &a, &t1_root, &t2_root] {
            state.nodes.insert(
                node_id(&wire.envelope),
                passband_dag::NodeHeader::topology(
                    node_id(&wire.envelope),
                    wire.envelope.parents.clone(),
                    wire.envelope.kind,
                    wire.envelope.authored_at_ms,
                ),
            );
        }
        // Seed the recovery state with the three creates, then the two moves.
        let create_bodies: Vec<SignedNamingOp> = create_head
            .iter()
            .map(|(_, body)| passband_proto::canonical_decode(body).expect("op"))
            .collect();
        let mut log = create_bodies;
        log.push(a_move);
        log.push(b_move);
        let report = passband_dag::replay(&mut state, &log).expect("post-hoc replay");
        assert_eq!(report.skipped.len(), 0, "both moves applied: {report:?}");
        let recovered = resolve(&state);
        assert_eq!(
            recovered.home.get(&a_id),
            Some(&t1),
            "post-hoc recovery orders by timestamp, so B (earlier) applies before A and A wins"
        );
    }

    /// #134-5 (review round 6 item 2): a cache upgraded from the pre-watermark
    /// schema must not replay historical ops over replies that arrived later.
    /// Reproduces the reviewer's exact repro starting from a legacy
    /// `naming_ops` table (no `status`, no `node_watermark`): create G with
    /// `g -> a`; `Name X [a]`; ingest a late reply under `a`; upgrade the
    /// schema; then Rename X and Move/Unname must all commit, leaving the
    /// original Layer 2 and the historical `MoveEntry.node_ids = [a]` intact.
    #[test]
    fn upgraded_legacy_cache_does_not_rerun_history_over_later_replies() {
        let dir = TempDir::new("core");
        let db = dir.path().join("core.sqlite");
        let mut core = fresh_core(&db);
        let g = topic(0x10);
        let x = topic(0x20);
        let g_root = node(Vec::new(), 1, 1_000);
        let g_root_id = node_id(&g_root.envelope);
        let a = node(vec![g_root_id], 2, 1_100);
        let a_id = node_id(&a.envelope);
        ingest(core.cache_mut(), &g_root);
        ingest(core.cache_mut(), &a);
        core.apply_naming_op(
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: g,
                root: g_root_id,
                slug: "g".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("create g");
        core.apply_naming_op(
            SPACE,
            NamingOpKind::Name {
                topic_id: x,
                tops: vec![a_id],
                slug: "x".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("name x");
        // Ordinary reply `late` whose parent is `a` lands in X.
        let late = node(vec![a_id], 3, 1_200);
        let late_id = node_id(&late.envelope);
        ingest(core.cache_mut(), &late);
        assert_eq!(
            resolve(&core.cache().space_state(SPACE).expect("state"))
                .home
                .get(&late_id),
            Some(&x)
        );
        let ledger_before = core.cache().space_state(SPACE).expect("state").move_ledger;
        assert!(
            ledger_before
                .iter()
                .any(|e| e.run_root == a_id && e.node_ids == vec![a_id]),
            "historical Name X recorded node_ids=[a]: {ledger_before:?}"
        );
        drop(core);

        // Degrade the cache to the pre-watermark schema: no `status` column,
        // every legacy row carries only `applied = 1`.
        {
            let conn = rusqlite::Connection::open(&db).expect("raw open");
            conn.execute_batch("ALTER TABLE naming_ops DROP COLUMN status")
                .expect("degrade schema");
            let cols: Vec<String> = conn
                .prepare("SELECT name FROM pragma_table_info('naming_ops')")
                .expect("cols")
                .query_map([], |row| row.get(0))
                .expect("map")
                .collect::<Result<_, _>>()
                .expect("collect");
            assert!(
                !cols.iter().any(|c| c == "status" || c == "node_watermark"),
                "legacy schema has neither status nor watermark: {cols:?}"
            );
        }

        // Re-open: the migration runs and restores `status`, defaulting every
        // legacy row to Applied.
        let mut upgraded = fresh_core(&db);
        assert_eq!(
            upgraded.cache().space_state(SPACE).expect("state").topics[&x].slug,
            "x"
        );

        // Rename X, then a plain Move and Unname: none may fail `Corrupt`, and
        // the historical ledger row must keep node_ids=[a].
        let expected = crate::ApplyExpectation::Rename { topic_id: x };
        let outcome = upgraded.apply_naming_op_expecting(
            SPACE,
            NamingOpKind::Rename {
                topic_id: x,
                slug: "x-renamed".to_owned(),
            },
            Some(&expected),
        );
        assert!(
            outcome.is_ok(),
            "valid Rename after upgrading a legacy cache must not roll back as Corrupt: {outcome:?}"
        );
        let state = upgraded.cache().space_state(SPACE).expect("state");
        assert_eq!(state.topics[&x].slug, "x-renamed");
        assert!(
            state
                .move_ledger
                .iter()
                .any(|e| e.run_root == a_id && e.node_ids == vec![a_id]),
            "historical Name X kept node_ids=[a] after upgrade: {:?}",
            state.move_ledger
        );
        upgraded
            .apply_naming_op(
                SPACE,
                NamingOpKind::Move {
                    tops: vec![late_id],
                    dest_topic: g,
                },
            )
            .expect("Move after upgrade");
        upgraded
            .apply_naming_op(SPACE, NamingOpKind::Unname { topic_id: x })
            .expect("Unname after upgrade");
        let homes = resolve(&upgraded.cache().space_state(SPACE).expect("state"));
        assert_eq!(homes.home.get(&a_id), Some(&g));
        assert_eq!(homes.home.get(&late_id), Some(&g));
    }
}
