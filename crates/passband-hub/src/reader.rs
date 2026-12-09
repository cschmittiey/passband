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
    BoardEntry, BoardPage, BoardPolicy, EvidenceRef, LabelTarget, MAX_PAGE_POSTS, MAX_THREAD_DEPTH,
    NodeId, PayloadState, PolicyAuthority, ReaderCursor, SignedLabel, SpaceId, SpaceVisibility,
    ThreadView, TopicId, TopicIndex, canonical_decode,
};

use crate::store::{
    EntryBytes, HubStore, StoreError, distinct_authors, labels_for, wire_node_cbor,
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
    /// A storage failure. Distinct from `NotFound` on purpose: an outage is not a
    /// hiding decision and must not be cached as one.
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
    // r[impl req-rdr-01]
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

    /// A permalink: the causal chain plus a bounded first page of replies
    /// (`REQ-RDR-05`).
    ///
    /// # Errors
    /// As [`Self::board_page`].
    // r[impl req-rdr-05]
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
        let ordered: Vec<NodeId> = causal_chain(&state, &chain)
            .into_iter()
            .take(MAX_THREAD_DEPTH)
            .collect();
        let entries = self.by_ids(space, &ordered).await?;
        // A thread's reply page is scoped to the root's own home, which is the
        // placement the Hub claims and the reader can check (REQ-RDR-04).
        let ownership = passband_dag::ownership::resolve(&state);
        let replies = self
            .page_in(space, &state, ownership.home_of(&node), query)
            .await?;
        // The ancestors are not a page, so their own authors need evidence too.
        let mut authorship = self.authorship(&entries).await?;
        for evidence in replies.evidence {
            if !authorship.contains(&evidence) {
                authorship.push(evidence);
            }
        }
        Ok(ThreadView {
            root: node,
            ancestors: self.decorate(space, entries, &state).await?,
            replies: BoardPage {
                evidence: authorship,
                ..replies
            },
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
            return Ok(None);
        };
        if self.public_space(space).await.is_err() {
            return Ok(None);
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
        let Some((space, envelope, _)) = self.store.stored_wire(node).await? else {
            return Ok(None);
        };
        if self.public_space(space).await.is_err() {
            return Ok(None);
        }
        Ok(Some(ServedNode {
            space,
            wire_node: wire_node_cbor(&envelope, None),
            // Always present-or-purged: the header-only form never varies.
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
    // r[impl req-rdr-02]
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
    /// # Errors
    /// As [`Self::public_space`].
    // r[impl req-rdr-06]
    pub async fn labels(
        &self,
        space: SpaceId,
        after: u64,
    ) -> Result<passband_proto::LabelFeed, ReaderError> {
        self.public_space(space).await?;
        let (seq, entries) = self.store.label_feed(space, after).await?;
        Ok(passband_proto::LabelFeed {
            space,
            seq,
            entries,
        })
    }

    /// The served policy document (`REQ-RDR-06`).
    ///
    /// `authority` is `[0]` unless this Hub holds steward approvals that reach the
    /// governance head's prior threshold, because `GovernancePayload` carries no
    /// default-labeler list (OQ-RDR-1). A reader applies no community defaults
    /// under `[0]`, which is the fail-closed answer.
    ///
    /// # Errors
    /// As [`Self::public_space`], or [`ReaderError::NotFound`] for a Space with no
    /// governance head.
    pub async fn policy(&self, space: SpaceId) -> Result<BoardPolicy, ReaderError> {
        self.public_space(space).await?;
        let head = self
            .store
            .governance_head(space)
            .await?
            .ok_or(ReaderError::NotFound)?;
        Ok(BoardPolicy {
            space,
            policy_seq: self.store.space_cursor(space).await?.seq,
            governance_head: head.node_id,
            // OQ-RDR-1: no on-chain default-labeler list, so the honest answer is
            // an empty list plus an authority a reader can check.
            labelers: Vec::new(),
            defaults: Vec::new(),
            authority: PolicyAuthority::Unverified,
        })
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
        let cursor = self.store.space_cursor(space).await?;
        // One extra row answers "is there another page" without a second query
        // shape, so `next` is exact rather than a guess (REQ-RDR-01).
        let mut rows = self
            .store
            .page_rows(
                space,
                Some(&candidates),
                query.after,
                query.limit.saturating_add(1),
            )
            .await?;
        let more = rows.len() > query.limit as usize;
        rows.truncate(query.limit as usize);
        let next = if more {
            rows.last().map(|row| ReaderCursor::new(row.seq, row.node))
        } else {
            None
        };
        let evidence = self.authorship(&rows).await?;
        Ok(BoardPage {
            space,
            epoch: cursor.epoch,
            seq: cursor.seq,
            topic: scope,
            next,
            topics: Vec::new(),
            entries: self.decorate(space, rows, state).await?,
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
    async fn by_ids(&self, space: SpaceId, ids: &[NodeId]) -> Result<Vec<EntryBytes>, ReaderError> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            // A parent the Space no longer holds cannot be rendered, but its
            // absence must not remove the child that named it.
            if let Some(row) = self.store.entry_row(space, *id).await? {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// One `(principal, head_log_seq)` per distinct author among `entries`: the
    /// `d` in `ceil(n / limit) + 2 + d` (`REQ-RDR-01`, `REQ-RDR-02`).
    ///
    /// One statement serves every distinct author on the page, because a key-log
    /// head is per author and never per post — the cost term `REQ-RDR-01` forbids
    /// is the one that scales with posts, not the one that scales with authors.
    async fn authorship(&self, entries: &[EntryBytes]) -> Result<Vec<EvidenceRef>, ReaderError> {
        let principals: Vec<passband_proto::PrincipalId> =
            entries.iter().map(|entry| entry.author).collect();
        let heads = self.store.key_log_heads(&principals).await?;
        let mut pairs: Vec<(passband_proto::PrincipalId, u64)> = Vec::new();
        for principal in principals {
            if pairs.iter().any(|(existing, _)| *existing == principal) {
                continue;
            }
            let head = heads
                .get(&principal)
                .copied()
                .ok_or(ReaderError::NotFound)?;
            pairs.push((principal, head));
        }
        Ok(distinct_authors(&pairs)
            .into_iter()
            .map(|(principal, head_log_seq)| EvidenceRef {
                principal,
                head_log_seq,
            })
            .collect())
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
