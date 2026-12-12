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

use std::collections::BTreeSet;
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
    FrontierRequest, HubTransport, PostTarget, SignedPost, SubmitOutcome, SyncReply,
    TransportError, frontier_frames_with_seqs,
};
use crate::{SpaceCache, SpaceConfig};

/// How many frontier exchanges one sync may take before it gives up. A
/// healthy Hub needs two (send what is missing, confirm nothing is), plus one
/// per concurrent writer that lands during the exchange.
const MAX_FRONTIER_ROUNDS: usize = 8;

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
        let ctx = passband_dag::OpContext::new(self.signer.author(), self.env.now_ms());
        // Check first, on a copy: a refusal must leave the cache untouched, and
        // the same pure function decides what `Name` would do, so the preview a
        // shell showed and the outcome here cannot disagree (`REQ-DAG-07`).
        // `ingest_naming_op` below replays the signed op through this same path,
        // so there is exactly one implementation of each operation.
        let before = self.cache.space_state(space)?;
        // `predicted` is the partition the checked op would produce. It is kept
        // so the effect of the *signed* op can be compared with it below.
        let (touched, predicted) = {
            let mut probe = before.clone();
            let touched = apply_naming(&mut probe, &op, ctx)?;
            (touched, probe)
        };

        let mut record = passband_proto::SignedNamingOp {
            op_id: minicbor::bytes::ByteArray::from([0_u8; 32]),
            space_id: space,
            actor: ctx.actor,
            device_seq: self.signer.device_seq(),
            prev_op_id: None,
            authored_at_ms: ctx.at_ms,
            op,
            proposal_ref: None,
            signature: Signature::Ed25519([0; 64]),
        };
        record.op_id = minicbor::bytes::ByteArray::from(record.compute_op_id());
        record.signature = self
            .signer
            .sign(&record.signing_message())
            .map_err(CoreError::Signer)?;
        // Stored, verified-by-construction, and applied through the cache's
        // replay. The Hub has not sequenced it, so it is a local op: the cache
        // runs it after everything it holds from the Hub, which is the state
        // `predicted` was computed on, whatever this device's clock says
        // (RFC 001 §3.6, #131). `AlreadyPresent`/`Skipped` both mean the
        // partition already reflects it, which is still the success the probe
        // predicted.
        //
        // One savepoint: a mismatch below must leave no row behind.
        self.cache.atomically(|cache| {
            let _ = cache.ingest_naming_op(&record, crate::NamingOrder::Local)?;
            // `ingest_naming_op` only says the op was stored: an op the replay
            // skipped reports `Skipped`, and replying `Applied` to one would be
            // the silent divergence this path exists to prevent. So the
            // resulting partition is compared with the one the check
            // predicted, exactly (REQ-DAG-13). A legitimately effect-free op —
            // renaming a topic to the slug it already has — predicts no change
            // and stays a success.
            let after = cache.space_state(space)?;
            if after.topics != predicted.topics
                || after.move_ledger != predicted.move_ledger
                || after.merge_homes != predicted.merge_homes
            {
                return Err(CoreError::Corrupt(
                    "the signed naming op does not reproduce the partition it was checked against"
                        .to_owned(),
                ));
            }
            Ok(())
        })?;
        Ok(touched)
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
    /// from the outbox. A refused draft is marked refused and kept. The first
    /// transport failure stops the pass with [`CoreError::Transport`]; the
    /// failed row's attempt count goes up, and everything acknowledged before
    /// it is already durable, so calling `flush_outbox` again is always safe.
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
                Ok(SubmitOutcome::Accepted { node_id, seq }) if node_id == expected => {
                    // Mirror first, then drop the row. A crash in between
                    // leaves a row whose node is already mirrored: the
                    // timeline hides it, and the next flush resubmits the same
                    // bytes, which the Hub dedupes.
                    if let Err(error) = self.cache.ingest_node_at(wire, seq) {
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
                // A delta batch is exactly the missed sequence numbers in order,
                // so frame `i` sits at `from.seq + 1 + i`.
                let start_seq = Some(from.seq.saturating_add(1));
                let log = FrameLog {
                    space: Some(space),
                    frames,
                    cursor: Some(current.clone()),
                    stream_ordered: true,
                    start_seq,
                    frame_seqs: Vec::new(),
                    // A delta batch is the Hub's own frames; a merge anchor is
                    // not in any of them (#69), so the cache keeps the rows it
                    // already has and none are claimed here.
                    merge_anchors: Vec::new(),
                };
                let outcome = self.cache.atomically(|cache| {
                    let outcome = apply_log(cache, &log)?;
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
                    let (frames, stream_ordered, frame_seqs) = frontier_frames_with_seqs(&reply);
                    cursor = reply.current;
                    if frames.is_empty() {
                        break;
                    }
                    let anchors = reply.merge_anchors.clone();
                    let log = if stream_ordered {
                        FrameLog {
                            space: Some(space),
                            frames,
                            cursor: None,
                            stream_ordered: true,
                            start_seq: frame_seqs.first().copied(),
                            frame_seqs: frame_seqs.clone(),
                            merge_anchors: anchors.clone(),
                        }
                    } else {
                        FrameLog {
                            space: Some(space),
                            frames: causal_order(&self.cache, &frames)?,
                            cursor: None,
                            stream_ordered: false,
                            start_seq: None,
                            frame_seqs: Vec::new(),
                            merge_anchors: anchors.clone(),
                        }
                    };
                    // Committed inside the same savepoint as the frames: a merge
                    // that spans two topics has no derivable home without its
                    // anchor (#69), so the rows and the nodes land together.
                    let applied = self.cache.atomically(|cache| {
                        let applied = apply_log(cache, &log)?;
                        Ok(applied)
                    })?;
                    // A reply that inserts nothing new has nothing left to
                    // teach us: the Hub re-sends the full naming log every
                    // time, and it can legitimately keep offering nodes that
                    // are outside the client's leaf closure (a post not yet
                    // named into a topic) which we already mirror. "Nothing
                    // new" — not "nothing sent" — is what ends the exchange,
                    // otherwise the loop could never converge.
                    let progress = applied.nodes + applied.naming_ops;
                    let shrunk = applied.duplicates + applied.skipped_ops;
                    merge_outcome(&mut outcome, applied);
                    if progress == 0 && shrunk > 0 {
                        break;
                    }
                    if rounds >= MAX_FRONTIER_ROUNDS {
                        return Err(protocol(
                            "the frontier diff never converged: the Hub keeps sending nodes it already sent",
                        ));
                    }
                }
                // Everything the Hub has is mirrored, so the cursor may move.
                self.cache.set_cursor(space, cursor.clone())?;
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
        // A log that says it is the Space's `seq` order is applied **as given**.
        // Re-sorting it would destroy exactly what makes it a stream: `seq` is
        // one counter for nodes and ops, so a node sequenced after a carve was
        // not present when that carve ran. `causal_order` emits every node
        // before every naming op, which is the recovery shape (RFC 003 §1.4) —
        // right for an archive whose order is whatever the exporter wrote, wrong
        // for a stream.
        //
        // An unordered log is re-sorted here, and the result is marked
        // not-stream-ordered in the same step: `FrameLog::new` defaults the flag
        // to `true`, so carrying it through a re-sort would have `apply_log`
        // replay an arbitrary exporter order as if the Hub had minted it
        // (`NamingOrder::Stream`, `sync.rs`).
        let log = if log.stream_ordered {
            log.clone()
        } else {
            FrameLog {
                frames: causal_order(&self.cache, &log.frames)?,
                stream_ordered: false,
                ..log.clone()
            }
        };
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
