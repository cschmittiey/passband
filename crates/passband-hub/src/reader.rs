// SPDX-License-Identifier: AGPL-3.0-only

//! The Tier 1 public reader endpoints (RFC 008 §4.1.1, `REQ-RDR-01..10`).
//!
//! Everything a credential-free reader receives is assembled here, from the
//! signed stream the store holds. Three rules govern the whole module.
//!
//! * **Exact signed bytes.** An entry's `wire_node` is the stored
//!   `envelope_cbor` and `payload_cbor` re-wrapped into the two-element
//!   `WireNode` array — never a decode-then-re-encode. A signature covers exact
//!   bytes, so a Hub that picked a node apart and re-serialised it would hand out
//!   something no reader could verify (`REQ-WIRE-02`, `REQ-RDR-03`).
//! * **One page, one query per job.** A page is served by a bounded number of
//!   statements, none of which fans out per post: the entries are one ordered
//!   scan by `(seq, node)`, the labels are one join over the page's targets, and
//!   the authorship evidence is referenced rather than inlined (`REQ-RDR-01`).
//! * **Nothing signed is presented as fact.** `home_topic` is the Hub's claim,
//!   derived from `passband_dag::ownership::resolve`; `advisory_reply_count` and
//!   `rhythm` are advisory by construction. Nothing here carries a "verified"
//!   flag, because verification is what the reader does (`REQ-RDR-03`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use passband_dag::SpaceState;
use passband_proto::{
    BoardEntry, BoardPage, BoardPolicy, EvidenceRef, GovernanceApproval, LabelTarget,
    MAX_PAGE_POSTS, MAX_THREAD_DEPTH, NodeId, PayloadState, PolicyAuthority, PrincipalId,
    ReaderCursor, SignedLabel, SpaceId, SpaceVisibility, ThreadView, TopicId, TopicIndex,
    canonical_decode,
};

use crate::store::{
    EntryBytes, GovernanceChainNode, HubStore, KeyLogDevices, KeyLogHeads, StoreError,
    distinct_authors, labels_for, wire_node_cbor,
};

/// How a reader request failed.
///
/// The variants are deliberately few: RFC 008 `REQ-RDR-07` requires a non-public
/// Space, an unknown Space, and an unparsable identifier to answer **identically**,
/// so a caller cannot learn which one it hit from this type either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderError {
    /// Absent, forbidden, or unparsable. One `404` with an empty body.
    NotFound,
    /// `limit` above [`MAX_PAGE_POSTS`], or a malformed `after` cursor
    /// (`REQ-RDR-01`).
    BadRequest,
    /// A storage failure, or a required signer's key-log head being absent.
    /// Distinct from `NotFound` on purpose: neither an outage nor a missing
    /// evidence head is a hiding decision, and neither may be cached as one.
    Unavailable,
}

impl From<StoreError> for ReaderError {
    fn from(error: StoreError) -> Self {
        match error {
            // A Space that is not there, or one this read may not serve, is the
            // same answer (REQ-RDR-07).
            StoreError::UnknownSpace(_) | StoreError::UnknownTopic(_) => Self::NotFound,
            _ => Self::Unavailable,
        }
    }
}

/// One resolved board query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageQuery {
    /// Scope to one topic, or `None` for the whole board.
    pub topic: Option<TopicId>,
    /// Resume strictly after this cursor.
    pub after: Option<ReaderCursor>,
    /// Page size, already validated against [`MAX_PAGE_POSTS`].
    pub limit: u32,
}

impl PageQuery {
    /// Parses `topic`, `after` and `limit` from a raw query string.
    ///
    /// `limit` above [`MAX_PAGE_POSTS`] is refused rather than clamped
    /// (`REQ-RDR-01`), and an unparsable identifier is [`ReaderError::NotFound`]
    /// — a decode failure must never be distinguishable from absence
    /// (RFC 008 §4.1.1).
    ///
    /// # Errors
    /// [`ReaderError::BadRequest`] for a `limit` above the cap or a value that
    /// does not parse, [`ReaderError::NotFound`] for an unparsable `topic`.
    pub fn parse(raw: Option<&str>) -> Result<Self, ReaderError> {
        let mut query = Self {
            topic: None,
            after: None,
            limit: passband_proto::DEFAULT_PAGE_POSTS,
        };
        for pair in raw.unwrap_or("").split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            match key {
                "topic" => {
                    // An unparsable topic is absence, not a 400: the Space may
                    // simply not have it (REQ-RDR-07).
                    query.topic =
                        Some(TopicId::from_hex(value).map_err(|_| ReaderError::NotFound)?);
                },
                "after" => query.after = Some(parse_cursor(value)?),
                "limit" => {
                    let limit: u32 = value.parse().map_err(|_| ReaderError::BadRequest)?;
                    if limit == 0 || limit > MAX_PAGE_POSTS {
                        return Err(ReaderError::BadRequest);
                    }
                    query.limit = limit;
                },
                _ => {},
            }
        }
        Ok(query)
    }
}

/// `Cursor = [seq, node]`, encoded as `seq:node` in the query string.
///
/// Opaque on the wire: a reader echoes back what a page handed it and never
/// assembles one itself (`REQ-RDR-01`).
fn parse_cursor(value: &str) -> Result<ReaderCursor, ReaderError> {
    let Some((seq, node)) = value.split_once(':') else {
        return Err(ReaderError::BadRequest);
    };
    let seq = seq.parse().map_err(|_| ReaderError::BadRequest)?;
    let node = NodeId::from_hex(node).map_err(|_| ReaderError::BadRequest)?;
    Ok(ReaderCursor::new(seq, node))
}

/// One node's bytes plus whether its payload survived a purge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedNode {
    /// The Space the node lives in.
    pub space: SpaceId,
    /// Canonical `WireNode` CBOR.
    pub wire_node: Vec<u8>,
    /// Whether the payload is absent (purged, or requested header-only).
    pub purged: bool,
}

/// The server half of the reader contract.
///
/// Holds the store and nothing else: every derived value is recomputed per read
/// from the signed stream, so there is no second copy of ownership or rhythm to
/// drift (AGENTS.md rule 2).
#[derive(Debug, Clone)]
pub struct Reader {
    store: HubStore,
}

impl Reader {
    /// A reader over `store`.
    #[must_use]
    pub const fn new(store: HubStore) -> Self {
        Self { store }
    }

    /// The store this reader reads.
    #[must_use]
    pub const fn store(&self) -> &HubStore {
        &self.store
    }

    /// Resolves a Space for a credential-free read.
    ///
    /// Every non-public tier, and every unknown identifier, is
    /// [`ReaderError::NotFound`]: a guest cannot tell "exists but forbidden" from
    /// "does not exist" (`REQ-RDR-07`).
    ///
    /// # Errors
    /// [`ReaderError::NotFound`] or [`ReaderError::Unavailable`].
    // r[impl req-rdr-07]
    pub async fn public_space(&self, space: SpaceId) -> Result<(), ReaderError> {
        match self.store.space_visibility(space).await {
            Ok(SpaceVisibility::PublicSigned) => Ok(()),
            Ok(_) => Err(ReaderError::NotFound),
            Err(error) => Err(error.into()),
        }
    }

    /// One board page: the index on the first read, then entries by cursor
    /// (`REQ-RDR-01`).
    ///
    /// # Errors
    /// As [`Self::public_space`], plus [`ReaderError::BadRequest`].
    // r[impl req-rdr-01+3]
    // r[impl req-rdr-04]
    // r[impl req-rdr-08]
    pub async fn board_page(
        &self,
        space: SpaceId,
        query: &PageQuery,
    ) -> Result<BoardPage, ReaderError> {
        self.public_space(space).await?;
        self.page(space, query).await
    }

    /// A permalink: the causal chain plus a bounded page of the node's own
    /// replies (`REQ-RDR-05`).
    ///
    /// `replies` is scoped to the requested node's **descendants**, not to the
    /// topic that happens to contain it. A whole-topic page would serve the root's
    /// ancestors, the root itself, and unrelated posts from the same topic as if
    /// they were replies, which is not what the thread shape says (RFC 008 §4.1.1,
    /// the `[root, ancestors, replies]` triple). The descendant set is intersected
    /// with the ownership partition, so a node that `resolve` did not place is
    /// still not served and no second ownership rule appears here
    /// (`REQ-RDR-04`).
    ///
    /// # Errors
    /// As [`Self::board_page`].
    // r[impl req-rdr-05+2]
    // r[impl req-rdr-04]
    pub async fn thread(
        &self,
        space: SpaceId,
        node: NodeId,
        query: &PageQuery,
    ) -> Result<ThreadView, ReaderError> {
        self.public_space(space).await?;
        let state = self.space_state(space).await?;
        let Some(header) = state.nodes.get(&node) else {
            return Err(ReaderError::NotFound);
        };
        // The ancestors are the permalink's causal chain, parents before
        // children. Walking parent pointers back from the root and ordering that
        // set causally is what makes that true without a second topological sort
        // (REQ-RDR-04).
        let mut chain: Vec<NodeId> = Vec::new();
        let mut seen: BTreeSet<NodeId> = BTreeSet::new();
        let mut pending: VecDeque<NodeId> = header.parents.iter().copied().collect();
        while let Some(parent) = pending.pop_front() {
            if !seen.insert(parent) {
                continue;
            }
            if let Some(parent_header) = state.nodes.get(&parent) {
                for grandparent in &parent_header.parents {
                    pending.push_back(*grandparent);
                }
            }
            chain.push(parent);
        }
        let ordered: Vec<NodeId> = {
            let chain = causal_chain(&state, &chain);
            // Cap at `MAX_THREAD_DEPTH`, keeping the **nearest** ancestors (the
            // tail of causal order) so a deep permalink still carries the
            // parents the root hangs off; dropping the tail instead would leave
            // a deep node with a chain that never reaches its own parents.
            let skip = chain.len().saturating_sub(MAX_THREAD_DEPTH);
            chain.into_iter().skip(skip).collect()
        };
        // One statement for the whole chain, never one per ancestor
        // (REQ-RDR-01).
        let entries = self.by_ids(space, &ordered).await?;
        let ownership = passband_dag::ownership::resolve(&state);
        // A reply is a node whose ancestor chain contains this one, so the set is
        // `descendants(node) - {node}`, already bounded by the Space.
        let descendants: Vec<NodeId> = descendants_of(&state, node)
            .into_iter()
            .filter(|candidate| ownership.home_of(candidate).is_some())
            .collect();
        let replies = self
            .store
            .page_rows(
                space,
                Some(&descendants),
                query.after,
                query.limit.saturating_add(1),
            )
            .await?;
        // The evidence a permalink needs is the union over the whole result:
        // the target's own author (`REQ-RDR-02` — the target need not sign any
        // ancestor or reply), the ancestors' authors and label signers, the
        // reply page's served evidence, and the labelers of labels targeting
        // the root itself — the target's moderation, which the thread result
        // must still resolve even for a purged target (`REQ-RDR-05`). One
        // key-log-heads statement serves the whole union, so this is per
        // signer, never per post or per label.
        let target_author = self
            .store
            .entry_row(space, node)
            .await?
            .map(|row| row.author);
        let ancestor_authors: Vec<PrincipalId> = entries.iter().map(|row| row.author).collect();
        let ancestors = self.decorate(space, entries, &state).await?;
        // The reply page's own `evidence` names only signers its served reply
        // rows need (their authors and embedded label signers); the thread-level
        // `evidence` below is the union over target, ancestors, and replies.
        let reply_page = self.build_page(space, &state, query, replies).await?;
        let mut principals = ancestor_authors;
        for entry in &ancestors {
            principals.extend(entry.labels.iter().map(|label| label.labeler));
        }
        principals.extend(
            reply_page
                .evidence
                .iter()
                .map(|reference| reference.principal),
        );
        if let Some(author) = target_author {
            principals.push(author);
        }
        // The target's own moderation: labels targeting the root are not
        // embedded on `ThreadView` (the root is a `NodeId`, not a
        // `BoardEntry`), but their labelers must be named so a guest reading
        // the root's labels from `/labels` — or a purged target's surviving
        // moderation — can verify them from this response's evidence union
        // without a board scan (`REQ-RDR-05`).
        let target_labels = labels_for(&self.store, space, &[node]).await?;
        if let Some(labels) = target_labels.get(&node) {
            principals.extend(labels.iter().map(|label| label.labeler));
        }
        let evidence = self.evidence_for_principals(&principals).await?;
        Ok(ThreadView {
            root: node,
            ancestors,
            replies: reply_page,
            evidence,
        })
    }

    /// The canonical `WireNode` CBOR for one node, or `None` when it is absent or
    /// its Space is not public (`REQ-RDR-07`).
    ///
    /// The bytes are the **stored** envelope re-wrapped with the stored payload,
    /// never a re-encoding of a decoded node (`REQ-WIRE-02`).
    ///
    /// # Errors
    /// [`ReaderError::Unavailable`] for a storage failure.
    // r[impl req-rdr-03]
    pub async fn node_bytes(&self, node: NodeId) -> Result<Option<ServedNode>, ReaderError> {
        let Some((space, envelope, payload)) = self.store.stored_wire(node).await? else {
            // A governance-chain node is stored apart from `dag_nodes`; serve
            // its exact bytes so a reader can verify the `/policy` chain.
            let Some((space, wire)) = self.store.governance_node_wire(node).await? else {
                return Ok(None);
            };
            match self.public_space(space).await {
                Ok(()) => {},
                Err(ReaderError::NotFound) => return Ok(None),
                Err(other) => return Err(other),
            }
            return Ok(Some(ServedNode {
                space,
                wire_node: wire,
                purged: false,
            }));
        };
        // Only a non-public / unknown Space means absence. An outage while
        // reading the Space's visibility is a storage failure, not a hiding
        // decision: propagating `Unavailable` is what keeps it from being
        // cached as the constant 404 (`REQ-RDR-07` fail-closed must not turn
        // into fail-cached-absent).
        match self.public_space(space).await {
            Ok(()) => {},
            Err(ReaderError::NotFound) => return Ok(None),
            Err(other) => return Err(other),
        }
        Ok(Some(ServedNode {
            space,
            wire_node: wire_node_cbor(&envelope, payload.as_deref()),
            purged: payload.is_none(),
        }))
    }

    /// Header-only `WireNode` CBOR: `payload: null`, envelope untouched
    /// (`REQ-RDR-09`).
    ///
    /// Splitting this off is what lets the header-only bytes be immutable while
    /// the purged state stays correct.
    ///
    /// # Errors
    /// As [`Self::node_bytes`].
    pub async fn envelope_bytes(&self, node: NodeId) -> Result<Option<ServedNode>, ReaderError> {
        let stored = self.store.stored_wire(node).await?;
        if let Some((space, envelope, _)) = stored {
            match self.public_space(space).await {
                Ok(()) => {},
                Err(ReaderError::NotFound) => return Ok(None),
                Err(other) => return Err(other),
            }
            return Ok(Some(ServedNode {
                space,
                wire_node: wire_node_cbor(&envelope, None),
                // Always present-or-purged: the header-only form never varies.
                purged: true,
            }));
        }
        // A governance-chain node is stored apart from `dag_nodes`; serve its
        // header-only form too, so `/v1/nodes/{node}` and its `/envelope` pair
        // agree on which public nodes exist (RFC 008 §4.1.1, REQ-RDR-03/09).
        let Some((space, envelope)) = self.store.governance_node_envelope(node).await? else {
            return Ok(None);
        };
        match self.public_space(space).await {
            Ok(()) => {},
            Err(ReaderError::NotFound) => return Ok(None),
            Err(other) => return Err(other),
        }
        Ok(Some(ServedNode {
            space,
            wire_node: wire_node_cbor(&envelope, None),
            purged: true,
        }))
    }

    /// `AuthorEvidence`: exactly the principal's replayed key log at one head
    /// (`REQ-RDR-02`).
    ///
    /// The head is in the path precisely so it is in the cache key: a key log is
    /// only immutable *per head*, so a URL keyed by principal alone could let an
    /// edge serve a pre-rotation log for the whole `max-age` (`REQ-RDR-09`).
    ///
    /// # Errors
    /// [`ReaderError::NotFound`] for an unknown principal, or a head this Hub does
    /// not hold.
    // r[impl req-rdr-02+3]
    pub async fn evidence(
        &self,
        principal: passband_proto::PrincipalId,
        head_log_seq: u64,
    ) -> Result<passband_proto::AuthorEvidence, ReaderError> {
        let entries = self
            .store
            .key_log_at(principal, head_log_seq)
            .await?
            .ok_or(ReaderError::NotFound)?;
        Ok(passband_proto::AuthorEvidence {
            principal,
            head_log_seq,
            entries,
        })
    }

    /// The label feed for a public Space (`REQ-RDR-06`, `REQ-RDR-09`).
    ///
    /// `evidence` names one `(labeler, head_log_seq)` per distinct labeler in
    /// the returned `entries` — for a delta, only the records newer than
    /// `after` — so an independent labeler is verifiable from HTTP alone
    /// (`REQ-RDR-02`).
    ///
    /// # Errors
    /// As [`Self::public_space`].
    // r[impl req-rdr-06+3]
    pub async fn labels(
        &self,
        space: SpaceId,
        after: u64,
    ) -> Result<passband_proto::LabelFeed, ReaderError> {
        self.public_space(space).await?;
        let (seq, entries) = self.store.label_feed(space, after).await?;
        let labelers: Vec<PrincipalId> = entries.iter().map(|entry| entry.label.labeler).collect();
        let evidence = self.evidence_for_principals(&labelers).await?;
        Ok(passband_proto::LabelFeed {
            space,
            seq,
            entries,
            evidence,
        })
    }

    /// The served policy document (`REQ-RDR-06`).
    ///
    /// `authority` is `[1, approvals]` only when this Hub holds a governance
    /// chain that verifies from its genesis anchor (RFC 002 §4) through the
    /// stored head, and the head's approvals reach the prior threshold. The
    /// prior keyset is **derived**: the genesis's own payload for the genesis,
    /// and the payload of the node each successor supersedes. Otherwise the
    /// answer is `[0]`, which is the fail-closed one: a reader applies no
    /// community defaults, and still honors every label it can verify itself.
    ///
    /// `governance_chain` is the stored chain from its genesis anchor through
    /// the head, each node with its detached approvals, so a guest can verify
    /// every prior-threshold quorum itself rather than trusting this Hub's
    /// `[1]` (RFC 008 §4.1.1, `REQ-RDR-06`).
    ///
    /// `GovernancePayload` carries no default-labeler list (OQ-RDR-1), so
    /// `labelers` and `defaults` are empty; the approvals alone carry authority.
    ///
    /// # Errors
    /// As [`Self::public_space`], or [`ReaderError::NotFound`] for a Space with no
    /// governance head.
    // r[impl req-rdr-06+3]
    pub async fn policy(&self, space: SpaceId) -> Result<BoardPolicy, ReaderError> {
        self.public_space(space).await?;
        let head = self
            .store
            .governance_head(space)
            .await?
            .ok_or(ReaderError::NotFound)?;
        let chain = self.store.governance_chain(space).await?;
        let authority = match self
            .verified_policy_approvals(space, &chain, head.node_id)
            .await?
        {
            Some(approvals) => PolicyAuthority::StewardSigned { approvals },
            None => PolicyAuthority::Unverified,
        };
        let governance_chain = self.policy_chain(&chain).await?;
        Ok(BoardPolicy {
            space,
            policy_seq: self.store.space_cursor(space).await?.seq,
            governance_head: head.node_id,
            // OQ-RDR-1: no on-chain default-labeler list, so the honest answer is
            // an empty list plus an authority a reader can check.
            labelers: Vec::new(),
            defaults: Vec::new(),
            authority,
            governance_chain,
        })
    }

    /// The served governance chain: each stored node's exact signed bytes, its
    /// detached approvals, and the key-log heads of every signer it is checked
    /// against (the node's author and each approval's steward), so a guest
    /// verifies the chain the way it verifies a board page (`REQ-RDR-06`).
    // r[impl req-rdr-06+3]
    async fn policy_chain(
        &self,
        chain: &[GovernanceChainNode],
    ) -> Result<Vec<passband_proto::PolicyChainEntry>, ReaderError> {
        let mut principals: Vec<passband_proto::PrincipalId> = Vec::new();
        for node in chain {
            principals.push(node.wire.envelope.author);
            for approval in &node.approvals {
                principals.push(approval.steward);
            }
        }
        let heads = self.required_heads(&principals).await?;
        let mut entries = Vec::with_capacity(chain.len());
        for node in chain {
            let mut signers = vec![node.wire.envelope.author];
            signers.extend(node.approvals.iter().map(|approval| approval.steward));
            let mut evidence: Vec<passband_proto::EvidenceRef> = Vec::new();
            for principal in signers {
                // `required_heads` already proved every signer has a head; a
                // missing one is refused there rather than dropped here
                // (`REQ-RDR-02`).
                let head_log_seq = heads
                    .get(&principal)
                    .copied()
                    .ok_or(ReaderError::Unavailable)?;
                let reference = passband_proto::EvidenceRef {
                    principal,
                    head_log_seq,
                };
                if !evidence.contains(&reference) {
                    evidence.push(reference);
                }
            }
            entries.push(passband_proto::PolicyChainEntry {
                wire_node: passband_proto::canonical_cbor(&node.wire),
                approvals: node.approvals.clone(),
                evidence,
            });
        }
        Ok(entries)
    }

    /// The approvals consenting to `head` when the stored chain verifies from
    /// genesis through `head` (RFC 002 §4), or `None` when it does not.
    ///
    /// The prior keyset is never taken from the caller: the genesis is checked
    /// against its own payload's keyset, and each successor against the payload
    /// of the node it supersedes. That is what makes `[1]` a proven quorum
    /// rather than signature arithmetic over an asserted keyset.
    ///
    /// A storage failure reading the device table propagates as
    /// [`ReaderError::Unavailable`] instead of being swallowed into `[0]`: an
    /// outage is not a statement about the policy's authority, and a caller
    /// should see `503` rather than a cacheable "unverified" answer.
    async fn verified_policy_approvals(
        &self,
        space: SpaceId,
        chain: &[GovernanceChainNode],
        head: NodeId,
    ) -> Result<Option<Vec<GovernanceApproval>>, ReaderError> {
        let identities = self.store.device_table().await?;
        Ok(verify_governance_chain(space, chain, head, &identities))
    }

    async fn space_state(&self, space: SpaceId) -> Result<SpaceState, ReaderError> {
        self.store.space_state(space).await.map_err(Into::into)
    }

    /// A whole-board page, with the topic index on top.
    async fn page(&self, space: SpaceId, query: &PageQuery) -> Result<BoardPage, ReaderError> {
        let state = self.space_state(space).await?;
        let mut page = self.page_in(space, &state, query.topic, query).await?;
        page.topics = self.topic_indexes(space, &state, query.topic).await?;
        Ok(page)
    }

    /// One page of entries for `scope`, with evidence and labels attached.
    async fn page_in(
        &self,
        space: SpaceId,
        state: &SpaceState,
        scope: Option<TopicId>,
        query: &PageQuery,
    ) -> Result<BoardPage, ReaderError> {
        let ownership = passband_dag::ownership::resolve(state);
        // `home.keys()` is the node set the partition actually assigned a home to.
        // A governance node has no home by construction: it is not a post and never
        // joins a topic, so it belongs to no page (RFC 001 §3.2).
        let candidates: Vec<NodeId> = match scope {
            Some(topic) => ownership.members(topic).into_iter().collect(),
            None => ownership.home.keys().copied().collect(),
        };
        // One extra row answers "is there another page" without a second query
        // shape, so `next` is exact rather than a guess (REQ-RDR-01).
        let rows = self
            .store
            .page_rows(
                space,
                Some(&candidates),
                query.after,
                query.limit.saturating_add(1),
            )
            .await?;
        self.build_page(space, state, query, rows).await
    }

    /// Truncates an over-fetched row set into a page, computes the page's
    /// evidence from the rows it actually **serves** (authors and the labelers
    /// of labels embedded in those entries), and decorates them.
    ///
    /// Split out because a thread's reply page is drawn from a descendant set
    /// rather than a topic's members but is otherwise an ordinary page: same
    /// cursor exactness, same evidence, same decoration (`REQ-RDR-01`).
    ///
    /// Evidence is computed **after** truncation. The extra row exists only to
    /// answer "is there another page"; an author who appears solely on that
    /// unserved row must not appear in `evidence`, because a reader would
    /// otherwise pay a key-log request for an author it never sees. One
    /// key-log-heads statement serves the whole set, so the labelers add at
    /// most one reference each, never one per label.
    ///
    /// A `BoardPage` and a thread's reply page name only the signers they
    /// serve: their entries' authors and the labelers of labels embedded in
    /// those entries. The thread's top-level `evidence` is the union over the
    /// target, ancestors, and replies (`REQ-RDR-02`).
    async fn build_page(
        &self,
        space: SpaceId,
        state: &SpaceState,
        query: &PageQuery,
        mut rows: Vec<EntryBytes>,
    ) -> Result<BoardPage, ReaderError> {
        let more = rows.len() > query.limit as usize;
        rows.truncate(query.limit as usize);
        // Descending order means the resume point is the *oldest* entry served.
        let next = if more {
            rows.last().map(|row| ReaderCursor::new(row.seq, row.node))
        } else {
            None
        };
        let mut principals: Vec<PrincipalId> = rows.iter().map(|row| row.author).collect();
        let entries = self.decorate(space, rows, state).await?;
        // Labelers of labels actually embedded in the served entries: the
        // independent-labeler term that `REQ-RDR-02` requires to be
        // discoverable without a board scan.
        for entry in &entries {
            principals.extend(entry.labels.iter().map(|label| label.labeler));
        }
        let evidence = self.evidence_for_principals(&principals).await?;
        let cursor = self.store.space_cursor(space).await?;
        Ok(BoardPage {
            space,
            epoch: cursor.epoch,
            seq: cursor.seq,
            // A thread's reply page is not scoped to a topic, and the RFC's
            // `topic` field is the filter the caller asked for; a descendant page
            // is neither, so it says so rather than naming the root's home.
            topic: query.topic,
            next,
            topics: Vec::new(),
            entries,
            evidence,
            policy_seq: cursor.seq,
            labels_seq: cursor.seq,
        })
    }

    /// The board index: one entry per topic, with raw rhythm (`REQ-RDR-08`).
    ///
    /// `rhythm` is the raw `TopicRhythm` block, never a pre-computed score, and it
    /// is advisory: a Tier 1 reader cannot see per-node receipt times, so it
    /// cannot recompute the block (`REQ-RDR-08`).
    async fn topic_indexes(
        &self,
        space: SpaceId,
        state: &SpaceState,
        only: Option<TopicId>,
    ) -> Result<Vec<TopicIndex>, ReaderError> {
        let (_, topics) = self.store.board(space, only).await?;
        let mut out = Vec::with_capacity(topics.len());
        for topic in topics {
            out.push(TopicIndex {
                topic: topic.topic_id,
                slug: topic.slug.clone(),
                default_lens: state
                    .topics
                    .get(&topic.topic_id)
                    .map_or(passband_proto::LensKind::Stream, |row| row.default_lens),
                leaves: topic.leaves.iter().copied().collect(),
                rhythm: passband_dag::rhythm(state, topic.topic_id, 0),
            });
        }
        Ok(out)
    }

    /// Reads specific nodes in the given order, for a thread's ancestors.
    ///
    /// One statement for the whole chain: the ancestor walk is up to
    /// `MAX_THREAD_DEPTH` nodes, and a query per ancestor is the per-edge fan-out
    /// `REQ-RDR-01` forbids. The store returns rows in its own order, so they are
    /// re-keyed onto the caller's causal order here.
    async fn by_ids(&self, space: SpaceId, ids: &[NodeId]) -> Result<Vec<EntryBytes>, ReaderError> {
        let rows = self.store.entries_by_ids(space, ids).await?;
        let mut by_id: BTreeMap<NodeId, EntryBytes> =
            rows.into_iter().map(|row| (row.node, row)).collect();
        // A parent the Space no longer holds cannot be rendered, but its absence
        // must not remove the child that named it.
        Ok(ids
            .iter()
            .filter_map(|id| by_id.remove(id))
            .collect::<Vec<_>>())
    }

    /// One `(principal, head_log_seq)` per distinct principal among
    /// `principals`, at that principal's current key-log head. Used for every
    /// evidence set the Tier 1 responses name: entry authors, embedded label
    /// signers, the permalink target's author, and the label feed's labelers
    /// (`REQ-RDR-01`, `REQ-RDR-02`, `REQ-RDR-06`).
    ///
    /// One statement serves the whole set, because a key-log head is per
    /// principal and never per post or per label — the cost term
    /// `REQ-RDR-01` forbids is the one that scales with posts or labels, not
    /// the one that scales with distinct signers. `head_log_seq` is read from
    /// the store per read, so a rotation or new `DeviceCertIssue` is named on
    /// the first response after it happens (`REQ-RDR-09`); no relationship
    /// between `device_seq` and the head is assumed.
    ///
    /// If any required principal has no stored key log, the whole set is
    /// refused as [`ReaderError::Unavailable`]: a response that silently
    /// omitted that signer would be an incomplete `200`, and an HTTP-only
    /// guest would then be unable to verify a label or entry the response
    /// still serves (`REQ-RDR-02`).
    async fn evidence_for_principals(
        &self,
        principals: &[PrincipalId],
    ) -> Result<Vec<EvidenceRef>, ReaderError> {
        let heads = self.required_heads(principals).await?;
        let mut pairs: Vec<(PrincipalId, u64)> = Vec::with_capacity(principals.len());
        for principal in principals {
            if pairs.iter().any(|(existing, _)| existing == principal) {
                continue;
            }
            let head = heads
                .get(principal)
                .copied()
                .ok_or(ReaderError::Unavailable)?;
            pairs.push((*principal, head));
        }
        Ok(distinct_authors(&pairs)
            .into_iter()
            .map(|(principal, head_log_seq)| EvidenceRef {
                principal,
                head_log_seq,
            })
            .collect())
    }

    /// The current key-log head of every principal in `principals`, failing
    /// closed when any of them has no stored log.
    ///
    /// A signer this Hub cannot produce a head for cannot be verified by a
    /// reader, so a response cannot name the evidence it requires. Omitting
    /// the signer instead would serve a `200` with an incomplete evidence set
    /// — the shape that lets an HTTP-only guest drop a moderation label and
    /// render a hidden post as visible (`REQ-RDR-02`). The read is therefore
    /// refused as [`ReaderError::Unavailable`] (`503`, `no-store`), never
    /// silently narrowed. One statement serves the whole set, keeping the
    /// cost per distinct signer rather than per post or per label.
    async fn required_heads(&self, principals: &[PrincipalId]) -> Result<KeyLogHeads, ReaderError> {
        let heads = self.store.key_log_heads(principals).await?;
        for principal in principals {
            if !heads.contains_key(principal) {
                return Err(ReaderError::Unavailable);
            }
        }
        Ok(heads)
    }

    /// Fills in the labels and the advisory reply count for a page.
    ///
    /// Labels arrive as whole signed records, never resolved severities: the
    /// reader does its own layering (`REQ-RDR-06`).
    async fn decorate(
        &self,
        space: SpaceId,
        entries: Vec<EntryBytes>,
        state: &SpaceState,
    ) -> Result<Vec<BoardEntry>, ReaderError> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let ownership = passband_dag::ownership::resolve(state);
        let targets: Vec<NodeId> = entries.iter().map(|entry| entry.node).collect();
        let mut labels = labels_for(&self.store, space, &targets).await?;
        let mut out = Vec::with_capacity(entries.len());
        for row in entries {
            // A node the partition did not place is not a board entry: serving it
            // with a synthesised topic would invent a placement the contract
            // forbids (`REQ-RDR-04`).
            let Some(home_topic) = ownership.home_of(&row.node) else {
                continue;
            };
            let node_labels = labels.remove(&row.node).unwrap_or_default();
            out.push(BoardEntry {
                node: row.node,
                wire_node: row.wire_node,
                home_topic,
                payload_state: if row.purged {
                    PayloadState::Purged
                } else {
                    PayloadState::Present
                },
                labels: node_labels,
                advisory_reply_count: row.advisory_reply_count,
            });
        }
        Ok(out)
    }
}

/// Verifies a stored governance chain from its genesis anchor through `head`
/// and returns the head's approvals when quorum actually verifies (RFC 002 §4).
///
/// The prior keyset is **derived**, never asserted by a caller: the genesis is
/// checked against its own payload's keyset and the requirement that its
/// `NodeId` is the Space identity (`REQ-CRY-12`), and every successor against
/// the payload of the node it supersedes. A chain that does not start at a
/// sentinel-space genesis, does not link by parent, does not carry a payload
/// matching its envelope's commitment, or does not reach `head` returns `None`
/// — the caller then serves `authority: [0]`.
fn verify_governance_chain(
    space: SpaceId,
    chain: &[GovernanceChainNode],
    head: NodeId,
    identities: &KeyLogDevices,
) -> Option<Vec<GovernanceApproval>> {
    let genesis = chain.first()?;
    let genesis_id = passband_proto::node_id(&genesis.wire.envelope);
    // RFC 002 §4 / REQ-CRY-12: the anchor is a parentless Governance node in
    // the all-zero sentinel Space, and its NodeId *is* the Space's identity.
    if genesis.wire.envelope.kind != passband_proto::NodeKind::Governance
        || genesis.wire.envelope.space_id != SpaceId([0; 32])
        || !genesis.wire.envelope.parents.is_empty()
        || SpaceId(genesis_id.0) != space
    {
        return None;
    }
    let mut prior = verified_governance_payload(&genesis.wire)?;
    passband_crypto::verify_governance(
        &genesis.wire.envelope,
        &genesis.approvals,
        passband_crypto::PriorKeyset::of(&prior),
        identities,
        &passband_crypto::NoAdmissionEvidence,
    )
    .ok()?;
    let mut previous_id = genesis_id;
    let mut last_approvals = &genesis.approvals;
    for node in chain.iter().skip(1) {
        let id = passband_proto::node_id(&node.wire.envelope);
        if node.wire.envelope.kind != passband_proto::NodeKind::Governance
            || node.wire.envelope.space_id != space
            || node.wire.envelope.parents != vec![previous_id]
        {
            return None;
        }
        let payload = verified_governance_payload(&node.wire)?;
        passband_crypto::verify_governance(
            &node.wire.envelope,
            &node.approvals,
            passband_crypto::PriorKeyset::of(&prior),
            identities,
            &passband_crypto::NoAdmissionEvidence,
        )
        .ok()?;
        prior = payload;
        previous_id = id;
        last_approvals = &node.approvals;
    }
    // The chain must actually reach the head the policy names, and the head's
    // own approvals are the ones a reader counts.
    if previous_id != head {
        return None;
    }
    Some(last_approvals.clone())
}

/// A governance node's payload only after it matches its envelope's
/// commitment: a tampered copy shares the genuine `NodeId` and would otherwise
/// let an uploader choose the next keyset (RFC 002 §4).
fn verified_governance_payload(
    wire: &passband_proto::WireNode,
) -> Option<passband_proto::GovernancePayload> {
    wire.verify_payload().ok()?;
    let bytes = wire.payload.as_deref()?;
    match canonical_decode::<passband_proto::NodePayload>(bytes).ok()? {
        passband_proto::NodePayload::Governance(payload) => Some(payload),
        _ => None,
    }
}

/// Every topology node whose ancestor chain contains `root`, excluding `root`
/// itself.
///
/// A thread's replies are exactly this set: a node is a reply if some parent
/// chain reaches `root`. Annotations are skipped for the same reason they are
/// skipped on a page — an `Edit` or a `Reaction` is not a post — and a node that
/// names `root` only through a dangling parent is not a reply, because the
/// parent edge has to be the stored graph's, not a claim.
///
/// The walk is bounded by the Space's node count: each node is visited once, so a
/// dense 500-post board costs one pass rather than a query per node.
fn descendants_of(state: &SpaceState, root: NodeId) -> Vec<NodeId> {
    // Children index, built from the stored graph rather than a second query.
    let mut children: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for (id, header) in state.topology_nodes() {
        for parent in &header.parents {
            children.entry(*parent).or_default().push(*id);
        }
    }
    let mut found: BTreeSet<NodeId> = BTreeSet::new();
    let mut pending: VecDeque<NodeId> = children.get(&root).cloned().unwrap_or_default().into();
    while let Some(node) = pending.pop_front() {
        if node == root || !found.insert(node) {
            continue;
        }
        if let Some(next) = children.get(&node) {
            pending.extend(next.iter().copied());
        }
    }
    found.into_iter().collect()
}

/// Orders a set of ancestor ids so parents precede children, ties by id.
///
/// The `state` is the authority for parent edges, so this reads the stored graph
/// rather than deriving a second one (`REQ-RDR-04`).
fn causal_chain(state: &SpaceState, ids: &[NodeId]) -> Vec<NodeId> {
    let mut remaining: BTreeSet<NodeId> = ids.iter().copied().collect();
    let mut emitted: BTreeSet<NodeId> = BTreeSet::new();
    let mut ordered = Vec::with_capacity(remaining.len());
    while let Some(node) = remaining.iter().copied().find(|candidate| {
        state.nodes.get(candidate).is_some_and(|header| {
            header
                .parents
                .iter()
                .all(|parent| !remaining.contains(parent) || emitted.contains(parent))
        })
    }) {
        remaining.remove(&node);
        emitted.insert(node);
        ordered.push(node);
    }
    // A cycle cannot exist in a verified DAG; anything left is appended
    // deterministically rather than dropped.
    ordered.extend(remaining);
    ordered
}

/// Whether a label targets `node`, for a fixture assertion.
#[must_use]
pub fn targets_node(label: &SignedLabel, node: NodeId) -> bool {
    matches!(label.target, LabelTarget::Node { id } if id == node)
}

/// Whether an entry's bytes decode to the node the entry names.
///
/// The fixture test's "exact signed bytes" assertion: an entry whose `wire_node`
/// was rebuilt from parts would not carry the signature over the stored envelope.
#[must_use]
pub fn entry_matches_node(entry: &BoardEntry) -> bool {
    canonical_decode::<passband_proto::WireNode>(&entry.wire_node)
        .is_ok_and(|wire| passband_proto::node_id(&wire.envelope) == entry.node)
}

/// Groups labels by their target node, which is what a page needs.
#[must_use]
pub fn by_target(labels: Vec<SignedLabel>) -> BTreeMap<NodeId, Vec<SignedLabel>> {
    let mut out: BTreeMap<NodeId, Vec<SignedLabel>> = BTreeMap::new();
    for label in labels {
        if let LabelTarget::Node { id } = label.target {
            out.entry(id).or_default().push(label);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cursor round-trips through its query-string form, which is the only
    /// shape a reader ever assembles.
    #[test]
    fn a_cursor_parses_from_its_query_form() {
        let cursor = ReaderCursor::new(42, NodeId([7; 32]));
        let encoded = format!("{}:{}", cursor.seq, cursor.node.to_hex());
        assert_eq!(parse_cursor(&encoded), Ok(cursor));
        assert_eq!(parse_cursor("nope"), Err(ReaderError::BadRequest));
    }

    #[test]
    fn a_limit_above_the_cap_is_refused_not_clamped() {
        assert_eq!(
            PageQuery::parse(Some("limit=51")),
            Err(ReaderError::BadRequest)
        );
        assert_eq!(PageQuery::parse(Some("limit=50")).map(|q| q.limit), Ok(50));
        assert_eq!(
            PageQuery::parse(Some("limit=0")),
            Err(ReaderError::BadRequest)
        );
    }

    #[test]
    fn the_default_page_is_the_cap() {
        assert_eq!(PageQuery::parse(None).map(|q| q.limit), Ok(MAX_PAGE_POSTS));
    }

    #[test]
    fn an_unparsable_topic_is_absence_not_a_bad_request() {
        assert_eq!(
            PageQuery::parse(Some("topic=nothex")),
            Err(ReaderError::NotFound)
        );
    }
}
