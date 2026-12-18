//! Tier 1 public reader wire shapes (RFC 008 §4.1.1, `REQ-RDR-01..10`).
//!
//! These are the bytes a credential-free `GET` returns to `apps/web` and to any
//! other Tier 1 reader. They live in the wire crate, not in the Hub, because a
//! reader has to decode them without linking an AGPL server — the same reason
//! every other frame is here.
//!
//! Two rules shape every type below.
//!
//! * **Entries are exact signed bytes.** A [`BoardEntry`] carries the stored
//!   canonical `WireNode` CBOR rather than decomposed display fields, because a
//!   signature covers exact bytes. Title, tags, summary and body are decoded
//!   *out of* the verified payload by the reader, never beside it as a second
//!   representation that could disagree (`REQ-RDR-03`, `REQ-WIRE-02`).
//! * **Verified and advisory are different types.** [`BoardEntry::advisory_reply_count`]
//!   and [`TopicIndex::rhythm`] are computed by a Hub and cannot be recomputed by
//!   a reader from what the response contains, so a reader must not put a
//!   verification mark on them (`REQ-RDR-03`, `REQ-RDR-08`). Nothing here carries
//!   a "verified" flag at all: verification is something the reader does, and a
//!   Hub has no standing to assert it.

use minicbor::{Decode, Decoder, Encode, Encoder};

use crate::wire_macros::{expect_array, type_error};
use crate::{
    GovernanceApproval, KeyLogEntry, LensKind, NodeId, PrincipalId, SignedLabel, SpaceId, TopicId,
    TopicRhythm,
};

/// Maximum entries one page may carry (`MAX_PAGE_POSTS`, RFC 008 §4.1.1).
///
/// A request above this is refused rather than silently clamped down to
/// something the caller did not ask for (`REQ-RDR-01`).
pub const MAX_PAGE_POSTS: u32 = 50;
/// Default page size when a request names no `limit`.
pub const DEFAULT_PAGE_POSTS: u32 = MAX_PAGE_POSTS;

/// Maximum ancestor chain a thread read returns (RFC 008 §4.1.1).
///
/// Proposed 64 in the RFC; the cap exists so one deep reply cannot unbound the
/// response.
pub const MAX_THREAD_DEPTH: usize = 64;

/// Whether a `BoardEntry`'s payload is still present (RFC 008 §4.1.1
/// `PayloadState`).
///
/// A purged entry keeps its envelope, signature, `NodeId`, parents and topic
/// ownership, and its place in the thread — it is marked removed rather than
/// dropped or renumbered (`REQ-RDR-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayloadState {
    /// `[0]`: the payload is served.
    Present,
    /// `[1]`: the payload was purged; `wire_node` carries `payload: null`.
    Purged,
}

impl PayloadState {
    const fn tag(self) -> u8 {
        match self {
            Self::Present => 0,
            Self::Purged => 1,
        }
    }
}

impl<C> Encode<C> for PayloadState {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(1)?;
        e.u8(self.tag())?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for PayloadState {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        expect_array(d, 1)?;
        match d.u8()? {
            0 => Ok(Self::Present),
            1 => Ok(Self::Purged),
            _ => type_error("unknown PayloadState tag", d).map_err(|e| e.at(p)),
        }
    }
}

/// An opaque resume point, strictly descending by `seq` then `NodeId`
/// (RFC 008 §4.1.1 `Cursor`).
///
/// Ordering by the Space's own `seq` and breaking ties by `NodeId` is what makes
/// a resumed page reproducible: it can neither repeat nor skip an entry while new
/// posts arrive (`REQ-RDR-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReaderCursor {
    /// Space stream sequence of the last entry on the page.
    pub seq: u64,
    /// Node id of that entry, the tie-breaker.
    pub node: NodeId,
}

impl ReaderCursor {
    /// A cursor at `(seq, node)`.
    #[must_use]
    pub const fn new(seq: u64, node: NodeId) -> Self {
        Self { seq, node }
    }
}

impl<C> Encode<C> for ReaderCursor {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(2)?;
        e.u64(self.seq)?;
        e.encode(self.node)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for ReaderCursor {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 2)?;
        let seq = d.u64()?;
        let node = d.decode()?;
        Ok(Self { seq, node })
    }
}

/// One author's key-log head, referenced rather than inlined (RFC 008 §4.1.1
/// `EvidenceRef`).
///
/// Inlining a key log (~9 KiB) would make every page pay for every author, so a
/// page names the `(principal, head_log_seq)` pair and the reader fetches
/// `/v1/keylogs/{principal}/{head_log_seq}` only for authors it does not already
/// hold (`REQ-RDR-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceRef {
    /// The author.
    pub principal: PrincipalId,
    /// The key-log head the author's entry was signed under.
    pub head_log_seq: u64,
}

impl<C> Encode<C> for EvidenceRef {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(2)?;
        e.encode(self.principal)?;
        e.u64(self.head_log_seq)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for EvidenceRef {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 2)?;
        let principal = d.decode()?;
        let head_log_seq = d.u64()?;
        Ok(Self {
            principal,
            head_log_seq,
        })
    }
}

/// `AuthorEvidence`: exactly `PrincipalKeyLog` with its head named, nothing more
/// (RFC 008 §4.1.1).
///
/// No handle, no memberships, no Spaces. A reader replays the log from `Genesis`,
/// refuses one that does not replay, resolves `device_seq`, and only then
/// verifies `passband:v1:node`. Because the key log is public by construction,
/// serving it leaks nothing about which Spaces the principal is in — and anything
/// more would be an out-of-band membership claim (`REQ-RDR-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorEvidence {
    /// Whose log this is.
    pub principal: PrincipalId,
    /// The head `entries` ends at.
    pub head_log_seq: u64,
    /// The log, `Genesis` first.
    pub entries: Vec<KeyLogEntry>,
}

impl AuthorEvidence {
    /// The entry count as the log's head.
    #[must_use]
    pub fn head_of(entries: &[KeyLogEntry]) -> u64 {
        entries.last().map_or(0, |entry| entry.log_seq)
    }
}

impl<C> Encode<C> for AuthorEvidence {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(3)?;
        e.encode(self.principal)?;
        e.u64(self.head_log_seq)?;
        e.encode(&self.entries)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for AuthorEvidence {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 3)?;
        let principal = d.decode()?;
        let head_log_seq = d.u64()?;
        let entries = d.decode()?;
        Ok(Self {
            principal,
            head_log_seq,
            entries,
        })
    }
}

/// One topic in a board index (RFC 008 §4.1.1 `TopicIndex`).
///
/// `rhythm` is raw, advisory input: a Tier 1 reader cannot observe per-node
/// receipt times, so it cannot recompute the block and must never treat it as
/// evidence about a node the reader also verifies (`REQ-RDR-08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicIndex {
    /// The topic.
    pub topic: TopicId,
    /// Human-readable slug.
    pub slug: String,
    /// Presentation lens the topic opens with.
    pub default_lens: LensKind,
    /// Current frontier leaves.
    pub leaves: Vec<NodeId>,
    /// Raw liveness inputs; **advisory**.
    pub rhythm: TopicRhythm,
}

impl<C> Encode<C> for TopicIndex {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(5)?;
        e.encode(self.topic)?;
        e.str(&self.slug)?;
        e.encode(self.default_lens)?;
        e.encode(&self.leaves)?;
        e.encode(&self.rhythm)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for TopicIndex {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 5)?;
        let topic = d.decode()?;
        let slug = d.str()?.to_owned();
        let default_lens = d.decode()?;
        let leaves = d.decode()?;
        let rhythm = d.decode()?;
        Ok(Self {
            topic,
            slug,
            default_lens,
            leaves,
            rhythm,
        })
    }
}

/// One post in a page (RFC 008 §4.1.1 `BoardEntry`).
///
/// `wire_node` is the **canonical CBOR of the stored `WireNode`**, never a
/// re-encoding: a hub that picked fields apart and re-serialised them would hand
/// out bytes no reader could verify, and `REQ-WIRE-02` forbids normalising a node
/// in transit. `home_topic` is the one field a reader cannot recompute (it needs
/// the whole Space's origins, `merge_homes` and move ledger), so it is the Hub's
/// claim about placement and `parents` rides beside it inside `wire_node` so a
/// client holding the same partition can disagree loudly (`REQ-RDR-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardEntry {
    /// The node this entry is about.
    pub node: NodeId,
    /// Canonical `WireNode` CBOR: envelope plus payload, or `payload: null`.
    pub wire_node: Vec<u8>,
    /// The resolved home topic, from `passband_dag::ownership::resolve`.
    pub home_topic: TopicId,
    /// Present or purged.
    pub payload_state: PayloadState,
    /// Signed labels targeting this node, as whole records; **the reader
    /// resolves severities itself** (`REQ-RDR-06`).
    pub labels: Vec<SignedLabel>,
    /// Hub-computed reply count; **advisory**, never evidence.
    pub advisory_reply_count: Option<u32>,
}

impl<C> Encode<C> for BoardEntry {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(6)?;
        e.encode(self.node)?;
        e.bytes(&self.wire_node)?;
        e.encode(self.home_topic)?;
        e.encode(self.payload_state)?;
        e.encode(&self.labels)?;
        match self.advisory_reply_count {
            Some(count) => {
                e.u32(count)?;
            },
            None => {
                e.null()?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for BoardEntry {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 6)?;
        let node = d.decode()?;
        let wire_node = d.bytes()?.to_vec();
        let home_topic = d.decode()?;
        let payload_state = d.decode()?;
        let labels = d.decode()?;
        let advisory_reply_count = d.decode::<Option<u32>>()?;
        Ok(Self {
            node,
            wire_node,
            home_topic,
            payload_state,
            labels,
            advisory_reply_count,
        })
    }
}

/// One bounded page of post entries (RFC 008 §4.1.1 `BoardPage`).
///
/// `next` is present exactly when more entries exist, so hydrating `n` posts
/// costs `ceil(n / MAX_PAGE_POSTS)` page requests and never one request per post
/// (`REQ-RDR-01`). `evidence` names one `(principal, head)` per distinct signer
/// among the served entries' authors and the labelers of the labels embedded in
/// those entries, so the per-signer term is paid once and shared across every
/// page and every reader behind the same cache. A signer who both authored an
/// entry and labelled one on the same page appears once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPage {
    /// The Space this page belongs to.
    pub space: SpaceId,
    /// The Space's stream epoch at read time, so a reader can tell its outer
    /// index is stale.
    pub epoch: u64,
    /// The Space's stream sequence at read time.
    pub seq: u64,
    /// The topic this page is scoped to, or `None` for a whole-board index.
    pub topic: Option<TopicId>,
    /// Resume point, present exactly when more entries exist.
    pub next: Option<ReaderCursor>,
    /// The board index, empty on a topic-scoped page.
    pub topics: Vec<TopicIndex>,
    /// This page's entries.
    pub entries: Vec<BoardEntry>,
    /// References to the evidence for `entries`' authors and the labelers of
    /// the labels embedded in `entries`.
    pub evidence: Vec<EvidenceRef>,
    /// `policy_seq` the labels were resolved against.
    pub policy_seq: u64,
    /// The Space `seq` the label feed had reached, the resume point for
    /// `/labels?after=`.
    pub labels_seq: u64,
}

impl BoardPage {
    /// Whether the page is within `MAX_PAGE_POSTS`.
    #[must_use]
    pub fn is_bounded(&self) -> bool {
        self.entries.len() <= MAX_PAGE_POSTS as usize
    }
}

impl<C> Encode<C> for BoardPage {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(10)?;
        e.encode(self.space)?;
        e.u64(self.epoch)?;
        e.u64(self.seq)?;
        e.encode(self.topic)?;
        e.encode(self.next)?;
        e.encode(&self.topics)?;
        e.encode(&self.entries)?;
        e.encode(&self.evidence)?;
        e.u64(self.policy_seq)?;
        e.u64(self.labels_seq)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for BoardPage {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 10)?;
        let space = d.decode()?;
        let epoch = d.u64()?;
        let seq = d.u64()?;
        let topic = d.decode::<Option<TopicId>>()?;
        let next = d.decode::<Option<ReaderCursor>>()?;
        let topics = d.decode()?;
        let entries = d.decode()?;
        let evidence = d.decode()?;
        let policy_seq = d.u64()?;
        let labels_seq = d.u64()?;
        Ok(Self {
            space,
            epoch,
            seq,
            topic,
            next,
            topics,
            entries,
            evidence,
            policy_seq,
            labels_seq,
        })
    }
}

/// A thread read: the permalink's causal chain plus a bounded reply page
/// (RFC 008 §4.1.1).
///
/// `ancestors` is in causal order, capped at [`MAX_THREAD_DEPTH`], so one deep
/// reply cannot unbound the response; `replies` is an ordinary bounded page, so a
/// long thread pages exactly like a board. A permalink that resolves to a purged
/// node still returns its ancestors and its position (`REQ-RDR-05`).
///
/// `evidence` is the union a reader needs for the whole permalink result: the
/// target's author, every ancestor's author, every served reply author, the
/// labelers of labels embedded in `ancestors` and `replies`, and the labelers
/// of labels targeting the target itself. The target's author is named even
/// when that author signed no ancestor or reply, and the target's moderation
/// labelers are named even when those labelers signed no ancestor or reply,
/// which is what makes a cold permalink (including a purged target's
/// moderation) verifiable without a board scan (`REQ-RDR-02`, `REQ-RDR-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadView {
    /// The node the permalink named.
    pub root: NodeId,
    /// The causal chain, parents before children.
    pub ancestors: Vec<BoardEntry>,
    /// First page of replies.
    pub replies: BoardPage,
    /// References to the evidence for the target, its ancestors, its served
    /// replies, the labels embedded in those entries, and the labelers of
    /// labels targeting the target itself.
    pub evidence: Vec<EvidenceRef>,
}

impl<C> Encode<C> for ThreadView {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(4)?;
        e.encode(self.root)?;
        e.encode(&self.ancestors)?;
        e.encode(&self.replies)?;
        e.encode(&self.evidence)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for ThreadView {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 4)?;
        let root = d.decode()?;
        let ancestors = d.decode()?;
        let replies = d.decode()?;
        let evidence = d.decode()?;
        Ok(Self {
            root,
            ancestors,
            replies,
            evidence,
        })
    }
}

/// Whether a served policy carries verifiable steward authority
/// (RFC 008 §4.1.1 `PolicyAuthority`).
///
/// A reader applies `defaults` only when the authority is
/// [`PolicyAuthority::StewardSigned`] and the approvals reach the prior threshold
/// under RFC 002 §4. Otherwise it applies **no** community defaults, honours only
/// labels whose own `labeler` signature verifies, and still enforces a `Hide` it
/// can verify (`REQ-RDR-06`). Failing closed here means a missing policy never
/// silently un-hides content and never silently hides it either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAuthority {
    /// `[0]`: Hub-local defaults only; a reader must apply no community defaults.
    Unverified,
    /// `[1, approvals]`: steward-signed over the governance head.
    StewardSigned {
        /// The approvals consenting to the served head.
        approvals: Vec<GovernanceApproval>,
    },
}

impl<C> Encode<C> for PolicyAuthority {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Unverified => {
                e.array(1)?;
                e.u8(0)?;
            },
            Self::StewardSigned { approvals } => {
                e.array(2)?;
                e.u8(1)?;
                e.encode(approvals)?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for PolicyAuthority {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        let len = d.array()?;
        match (len, d.u8()?) {
            (Some(1), 0) => Ok(Self::Unverified),
            (Some(2), 1) => Ok(Self::StewardSigned {
                approvals: d.decode()?,
            }),
            _ => type_error("invalid PolicyAuthority shape", d).map_err(|e| e.at(p)),
        }
    }
}

/// One governance node of a Space's chain plus the detached steward approvals
/// consenting to it (RFC 008 §4.1.1 `PolicyChainEntry`).
///
/// A guest verifying `/policy`'s authority walks the chain from the genesis
/// anchor forward: each node's approvals are counted against the **prior**
/// keyset — the genesis payload's own keyset for the anchor, and the payload of
/// the node it supersedes for every successor (RFC 002 §4). The prior keyset is
/// therefore derived from the chain itself and never asserted by a caller.
///
/// `wire_node` is the exact signed `WireNode` CBOR (never re-encoded), and
/// `approvals` are whole `GovernanceApproval` records; the reader counts them.
/// `evidence` names the key-log head of every principal this entry needs to be
/// checked — the node's author and each approval's steward — so a guest fetches
/// `/v1/keylogs/{principal}/{head_log_seq}` exactly as it does for a board page,
/// and no key log is inlined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyChainEntry {
    /// The exact canonical `WireNode` CBOR as the steward signed it.
    pub wire_node: Vec<u8>,
    /// Detached steward approvals consenting to this node's `NodeId`.
    pub approvals: Vec<GovernanceApproval>,
    /// `(principal, head_log_seq)` for each signer this entry is checked against.
    pub evidence: Vec<EvidenceRef>,
}

impl<C> Encode<C> for PolicyChainEntry {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(3)?;
        e.bytes(&self.wire_node)?;
        e.encode(&self.approvals)?;
        e.encode(&self.evidence)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for PolicyChainEntry {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 3)?;
        let wire_node = d.bytes()?.to_vec();
        let approvals = d.decode()?;
        let evidence = d.decode()?;
        Ok(Self {
            wire_node,
            approvals,
            evidence,
        })
    }
}

/// The served moderation policy document (RFC 008 §4.1.1 `BoardPolicy`).
///
/// `defaults` are community severity defaults keyed by label code. A reader
/// applies them only under a verifiable authority, and the Hub must never serve a
/// pre-resolved severity in place of the signed label records (`REQ-RDR-06`).
///
/// `governance_chain` is what makes `authority` independently checkable: it
/// carries every node from the genesis anchor through `governance_head` with its
/// detached approvals, so a guest can verify each prior-threshold quorum itself
/// (RFC 002 §4). When the chain does not verify, `authority` is `[0]` and the
/// chain is still served verbatim as the evidence a reader rejects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPolicy {
    /// The Space this policy is for.
    pub space: SpaceId,
    /// Bumped whenever the policy document changes; a page names the one it used.
    pub policy_seq: u64,
    /// The governance head the approvals consent to.
    pub governance_head: NodeId,
    /// Community default labelers.
    pub labelers: Vec<PrincipalId>,
    /// `(label code, severity)` community defaults.
    pub defaults: Vec<(String, crate::LabelSeverity)>,
    /// Whether the defaults carry verifiable authority.
    pub authority: PolicyAuthority,
    /// The governance chain from its genesis anchor to `governance_head`,
    /// genesis first, each node with its detached steward approvals.
    pub governance_chain: Vec<PolicyChainEntry>,
}

impl<C> Encode<C> for BoardPolicy {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(7)?;
        e.encode(self.space)?;
        e.u64(self.policy_seq)?;
        e.encode(self.governance_head)?;
        e.encode(&self.labelers)?;
        e.array(self.defaults.len() as u64)?;
        for (code, severity) in &self.defaults {
            e.array(2)?;
            e.str(code)?;
            e.encode(*severity)?;
        }
        e.encode(&self.authority)?;
        e.encode(&self.governance_chain)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for BoardPolicy {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 7)?;
        let space = d.decode()?;
        let policy_seq = d.u64()?;
        let governance_head = d.decode()?;
        let labelers = d.decode()?;
        let count = d
            .array()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite defaults array"))?;
        let mut defaults = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for _ in 0..count {
            expect_array(d, 2)?;
            let code = d.str()?.to_owned();
            let severity = d.decode()?;
            defaults.push((code, severity));
        }
        let authority = d.decode()?;
        let governance_chain = d.decode()?;
        Ok(Self {
            space,
            policy_seq,
            governance_head,
            labelers,
            defaults,
            authority,
            governance_chain,
        })
    }
}

/// The signed label feed for a Space, resumed from the Space's own `seq`
/// (RFC 008 §4.1.1 `/labels?after=`).
///
/// Filtering on the Space's global `seq` — the value `BoardPage::seq` and
/// `ReaderCursor::seq` are drawn from — is deliberate: one counter means a reader
/// can resume a label feed with the `seq` it last saw from either a page or a
/// previous label poll, and a label issued between two page reads is not skipped
/// because its `seq` was never compared against a different sequence space
/// (`REQ-RDR-09`).
///
/// Labels are whole signed records, never pre-resolved severities: the reader
/// resolves layering itself, newest `issued_at_ms` per `(labeler, target, code)`,
/// with `neg` withdrawing and expiry dropping (`REQ-RDR-06`). `entries` is a
/// tagged list so a label carries the Space `seq` it was sequenced at, which is
/// what makes `after=` an exact resume point rather than a timestamp comparison.
///
/// `evidence` names one `(labeler, head_log_seq)` per distinct labeler in
/// `entries` — for a delta, only the signers of records newer than `after` — so
/// a guest verifies independent labelers from HTTP responses alone without a
/// board scan (`REQ-RDR-02`, `REQ-RDR-06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelFeed {
    /// The Space whose labels these are.
    pub space: SpaceId,
    /// The Space `seq` this feed has reached.
    pub seq: u64,
    /// Labels sequenced after the requested `after`, in ascending `seq`.
    pub entries: Vec<SequencedLabel>,
    /// References to the evidence for the labelers of `entries`.
    pub evidence: Vec<EvidenceRef>,
}

/// One label plus the Space `seq` it was sequenced at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedLabel {
    /// The Space stream sequence that carries this label.
    pub seq: u64,
    /// The signed label record.
    pub label: SignedLabel,
}

impl<C> Encode<C> for SequencedLabel {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(2)?;
        e.u64(self.seq)?;
        e.encode(&self.label)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for SequencedLabel {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 2)?;
        let seq = d.u64()?;
        let label = d.decode()?;
        Ok(Self { seq, label })
    }
}

impl<C> Encode<C> for LabelFeed {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(4)?;
        e.encode(self.space)?;
        e.u64(self.seq)?;
        e.encode(&self.entries)?;
        e.encode(&self.evidence)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for LabelFeed {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 4)?;
        let space = d.decode()?;
        let seq = d.u64()?;
        let entries = d.decode()?;
        let evidence = d.decode()?;
        Ok(Self {
            space,
            seq,
            entries,
            evidence,
        })
    }
}
