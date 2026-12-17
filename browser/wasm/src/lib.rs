//! Read-only browser reader over the real `SpaceCache` (#89, #14).
//!
//! This crate is the `wasm-bindgen` adapter only. Every storage statement,
//! migration, FTS query and ownership derivation ran before it: the cache is
//! `passband_core::SpaceCache` compiled from the exact
//! `crates/passband-core/src/lib.rs` source by `passband-core-browser` (see
//! `browser/core/Cargo.toml`). The adapter adds no SQL, no partition logic and
//! no second storage semantics.
//!
//! # Exported surface
//!
//! The default build (`--features ""`) exports exactly the read-only #14
//! surface plus the OPFS setup call:
//!
//! * [`install_opfs`] — await once per dedicated worker, before opening a
//!   cache. OPFS sync-access handles exist only in a dedicated worker in a
//!   secure context; the platform refuses them elsewhere and so do we.
//! * [`open_space`] — opens an OPFS-backed cache and a [`Reader`] scoped to
//!   one `PublicSigned` Space. Unknown, unlisted and E2EE Spaces are refused
//!   with the same message (fail-closed, `REQ-RDR-07`).
//! * [`list_board_posts`] (and [`Reader::list_board_posts`]) — the Board lens
//!   feed, sorted `new`, `top`, `unanswered` or `hot`, from
//!   `passband_dag::ownership::resolve` plus `passband_dag::rhythm`. Advisory
//!   counts and liveness inputs are labelled as derived locally, never as
//!   verified Hub facts.
//! * [`get_thread`] (and [`Reader::get_thread`]) — a permalink's causal ancestor
//!   chain (nearest `MAX_THREAD_DEPTH` entries) and its placed descendants.
//! * [`search`] (and [`Reader::search`]) — the cache's FTS5 `snippet()` +
//!   `bm25()` query.
//!
//! The free functions are the `#14` contract's own names; the `Reader` methods
//! call the same implementation so either call style works.
//!
//! No authoring, no E2EE, no outbox mutator, no naming-op writer. The
//! `test-ingest` feature adds write hooks used only by the browser test
//! harness; `scripts/check-exports.py` fails if any of them reach the default
//! reader artifact.
//!
//! # What this surface does *not* do
//!
//! * It does not fetch. Ingestion of verified #106 Tier 1 bytes is the host's
//!   job (`Core::replay`/frame batches through production code); this crate
//!   reads what the cache already holds.
//! * It does not resolve `SignedLabel` blur/collapse: `SpaceCache` has no
//!   labels table and this adapter invents none. `apps/web` (#14) must feed
//!   verified label records from `/labels` and `/policy` through its own
//!   resolver; until then the board feed carries no label fields.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use passband_core::{CoreError, SpaceCache};
use passband_dag::ownership::{OwnershipDefect, resolve_with_defects};
use passband_dag::rhythm as compute_rhythm;
use passband_dag::state::SpaceState;
use passband_proto::{
    NodeId, NodeKind, NodePayload, SpaceId, SpaceVisibility, TopicId, TopicRhythm,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[cfg(feature = "test-ingest")]
mod test_hooks;

/// Search result cap for the read-only `search(q)` surface (`#14`).
const SEARCH_LIMIT: u32 = 50;
/// Body preview length in a board row. The full body is on `get_thread`.
const PREVIEW_CHARS: usize = 240;

/// Installs the OPFS sync-access-handle pool as SQLite's default VFS.
///
/// Must be awaited once per dedicated worker before opening a database:
/// OPFS sync-access handles are unavailable on a page's main thread and outside
/// a secure context.
///
/// `directory` (an OPFS-root-relative path) and `capacity` (initial slot
/// count, covering a database and its journal) are optional; omitting them
/// uses the pool's defaults (`.opfs-sahpool`, 6 slots).
///
/// # Errors
/// The platform's message, as a JavaScript exception.
#[wasm_bindgen]
pub async fn install_opfs(directory: Option<String>, capacity: Option<u32>) -> Result<(), JsError> {
    let mut builder = sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfgBuilder::new();
    if let Some(directory) = directory {
        builder = builder.directory(&directory);
    }
    if let Some(capacity) = capacity {
        let capacity = usize::try_from(capacity).unwrap_or(usize::MAX);
        builder = builder.initial_capacity(capacity);
    }
    install_pool_with(&builder.build()).await
}

async fn install_pool_with(cfg: &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg) -> Result<(), JsError> {
    sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(cfg, true)
        .await
        .map_err(|error| JsError::new(&format!("OPFS pool: {error}")))?;
    Ok(())
}

/// Opens the cache at `path` (an OPFS file name) and a read-only reader for
/// `space` (lowercase hex `SpaceId`).
///
/// The Space must already be registered with `PublicSigned` visibility by
/// ingestion; an unknown, unlisted or E2EE Space is refused without saying
/// which (`REQ-RDR-07`).
///
/// # Errors
/// A JS exception when the cache cannot be opened, the Space id is not a
/// 32-byte hex id, or the Space is not a registered public Space.
#[wasm_bindgen]
pub fn open_space(path: &str, space: &str) -> Result<Reader, JsError> {
    let cache = SpaceCache::open(Path::new(path)).map_err(core_error)?;
    // A malformed id, an unknown Space, an unlisted Space and an E2EE Space
    // all get the same refusal: a reader caller cannot tell which it hit
    // (`REQ-RDR-07`'s fail-closed rule applied at the client boundary too).
    let Some(space_id) = SpaceId::from_hex(space).ok() else {
        return Err(refuse_non_public());
    };
    match cache.visibility(space_id) {
        Ok(Some(SpaceVisibility::PublicSigned)) => Ok(Reader {
            cache,
            space: space_id,
        }),
        Ok(_) => Err(refuse_non_public()),
        Err(error) => Err(core_error(error)),
    }
}

fn refuse_non_public() -> JsError {
    JsError::new("space is not a public Space in this cache")
}

/// A read-only view of one `PublicSigned` Space in the local cache.
///
/// Holds one SQLite connection; the OPFS VFS coordinates no locks between
/// connections, so keep one `Reader` per database at a time.
#[wasm_bindgen]
pub struct Reader {
    cache: SpaceCache,
    space: SpaceId,
}

#[wasm_bindgen]
impl Reader {
    /// The Board lens feed, as a JSON object string.
    ///
    /// `sort` is `"new"` (authored time, newest first), `"top"` (local reply
    /// count, then recency), `"unanswered"` (zero local replies), or `"hot"`
    /// (the home topic's latest activity, then recency). Reply counts and
    /// rhythm blocks are derived locally from the cached signed records, not
    /// fetched from a Hub; they are advisory and carry no verification mark.
    ///
    /// Rows are limited to nodes `passband_dag::ownership::resolve` placed in
    /// a home topic. Nodes that resolve to a defect (#88: a cross-topic merge
    /// whose anchor is not on the wire, and its descendants) are counted in
    /// `counts.defects` and never given a guessed topic.
    ///
    /// # Errors
    /// Invalid sort name, or a cache read failure.
    pub fn list_board_posts(&self, sort: &str) -> Result<String, JsError> {
        list_board_posts(self, sort)
    }

    /// A permalink's causal ancestor chain and placed replies, as JSON.
    ///
    /// # Errors
    /// A malformed or uncached node id, or a cache read failure.
    pub fn get_thread(&self, node: &str) -> Result<String, JsError> {
        get_thread(self, node)
    }

    /// Runs the cache's FTS5 query over public bodies, as a JSON array.
    ///
    /// # Errors
    /// An FTS5 syntax error or a cache read failure.
    pub fn search(&self, q: &str) -> Result<String, JsError> {
        search(self, q)
    }
}

/// The Board lens feed for `reader`'s Space, as a JSON object string.
///
/// A free function under the `#14` contract's own name; it is the same
/// implementation [`Reader::list_board_posts`] calls, so a prototype can be
/// written either `reader.list_board_posts(sort)` or
/// `list_board_posts(reader, sort)`.
///
/// # Errors
/// Invalid sort name, or a cache read failure.
#[wasm_bindgen]
pub fn list_board_posts(reader: &Reader, sort: &str) -> Result<String, JsError> {
    let sort = Sort::parse(sort)?;
    let board = reader.build_board()?;
    let posts = board.sorted(sort);
    let out = BoardFeed {
        space: reader.space.to_hex(),
        sort: sort.name(),
        counts: board.counts.clone(),
        topics: board.topics.clone(),
        posts,
    };
    to_json(&out)
}

/// A permalink's causal ancestor chain and placed replies, as JSON.
///
/// `ancestors` is parents-before-children in the cache's causal order
/// (`SpaceCache::linear_stream`), capped to the nearest
/// `MAX_THREAD_DEPTH` (64) entries so a deep chain stays bounded. Only
/// placed entries are decorated: a node the ownership pass did not place
/// is not rendered with a synthesised home (`REQ-RDR-04`).
///
/// `root` reports whether the permalink node itself is placed
/// (`placed`/`home_topic`), its `payload_state` (`"purged"` when the
/// cached row has no payload), and its full display entry when placed.
/// Replies are the node's placed descendants, newest first.
///
/// # Errors
/// A malformed or uncached node id, or a cache read failure.
#[wasm_bindgen]
pub fn get_thread(reader: &Reader, node: &str) -> Result<String, JsError> {
    let node_id =
        NodeId::from_hex(node).map_err(|error| JsError::new(&format!("node id: {error}")))?;
    let board = reader.build_board()?;
    let wire = board
        .nodes
        .get(&node_id)
        .ok_or_else(|| JsError::new("node is not in this cache"))?;
    let order = reader
        .cache
        .linear_stream(reader.space)
        .map_err(core_error)?;
    let position: BTreeMap<NodeId, usize> =
        order.iter().enumerate().map(|(i, id)| (*id, i)).collect();

    // Ancestors: walk parents back from the node, then keep the causal
    // order the cache already computes and the nearest 64 entries.
    let mut ancestor_set: BTreeSet<NodeId> = BTreeSet::new();
    let mut stack: Vec<NodeId> = wire.envelope.parents.clone();
    while let Some(id) = stack.pop() {
        if !ancestor_set.insert(id) {
            continue;
        }
        if let Some(parent) = board.nodes.get(&id) {
            stack.extend(parent.envelope.parents.iter().copied());
        }
    }
    let mut chain: Vec<NodeId> = order
        .iter()
        .copied()
        .filter(|id| ancestor_set.contains(id))
        .collect();
    let skip = chain.len().saturating_sub(passband_proto::MAX_THREAD_DEPTH);
    chain.drain(..skip);
    let ancestors: Vec<ThreadEntry> = chain
        .iter()
        .filter_map(|id| board.thread_entry(*id))
        .collect();

    // Replies: placed descendants of the node, newest first.
    let descendants = descendants_of(&board.state, node_id);
    let mut replies: Vec<NodeId> = order
        .iter()
        .copied()
        .filter(|id| descendants.contains(id) && board.ownership.home_of(id).is_some())
        .collect();
    replies.sort_by(|a, b| {
        board
            .authored(b)
            .cmp(&board.authored(a))
            .then_with(|| b.cmp(a))
    });
    let reply_entries: Vec<ThreadEntry> = replies
        .iter()
        .filter_map(|id| board.thread_entry(*id))
        .collect();

    let home = board.ownership.home_of(&node_id);
    let view = ThreadView {
        space: reader.space.to_hex(),
        root: RootView {
            node_id: node_id.to_hex(),
            placed: home.is_some(),
            home_topic: home.map(|topic| topic.to_hex()),
            payload_state: payload_state(wire.payload.is_some()),
            parents: wire.envelope.parents.iter().map(NodeId::to_hex).collect(),
            reply_count: board.reply_count(node_id),
            entry: board.thread_entry(node_id),
        },
        ancestors,
        replies: Replies {
            count: reply_entries.len(),
            entries: reply_entries,
        },
        order_of_root: position.get(&node_id).copied(),
    };
    to_json(&view)
}

/// Runs the cache's FTS5 query over public bodies, as a JSON array.
///
/// Returns up to 50 hits ordered by `bm25(nodes_fts)`; each hit carries the
/// FTS5 snippet with `<b>` around matched terms. A malformed FTS5 query is
/// an error, not an empty result (`search.rs` surfaces it for the shell).
///
/// # Errors
/// An FTS5 syntax error or a cache read failure.
#[wasm_bindgen]
pub fn search(reader: &Reader, q: &str) -> Result<String, JsError> {
    let hits = reader
        .cache
        .search(reader.space, q, SEARCH_LIMIT)
        .map_err(core_error)?;
    let nodes = reader.cache.nodes(reader.space).map_err(core_error)?;
    let rows: Vec<SearchRow> = hits
        .into_iter()
        .map(|hit| {
            let (title, author) = nodes.get(&hit.node_id).map_or((None, None), |wire| {
                (
                    payload_view(wire.payload.as_deref()).title,
                    Some(wire.envelope.author.to_hex()),
                )
            });
            SearchRow {
                node_id: hit.node_id.to_hex(),
                snippet: hit.snippet,
                rank: hit.rank,
                title,
                author,
            }
        })
        .collect();
    to_json(&rows)
}

impl Reader {
    fn build_board(&self) -> Result<BoardData, JsError> {
        let state = self.cache.space_state(self.space).map_err(core_error)?;
        let nodes = self.cache.nodes(self.space).map_err(core_error)?;
        let resolution = resolve_with_defects(&state);
        let ownership = resolution.ownership;

        // Local reply counts mirror the Hub's advisory query shape: children
        // with no target (annotations excluded), over the cached graph.
        let mut reply_counts: BTreeMap<NodeId, u32> = BTreeMap::new();
        for wire in nodes.values() {
            if wire.envelope.kind.is_annotation() {
                continue;
            }
            for parent in &wire.envelope.parents {
                let counter = reply_counts.entry(*parent).or_insert(0);
                *counter = counter.saturating_add(1);
            }
        }

        let now_ms = current_time_ms();
        let mut topics = Vec::new();
        let mut topic_rhythm: BTreeMap<TopicId, TopicRhythmView> = BTreeMap::new();
        for (topic_id, topic) in &state.topics {
            let block = compute_rhythm(&state, *topic_id, now_ms);
            let view = TopicRhythmView::from(block);
            topic_rhythm.insert(*topic_id, view.clone());
            topics.push(TopicView {
                topic: topic_id.to_hex(),
                slug: topic.slug.clone(),
                default_lens: topic.default_lens.as_str().to_owned(),
                leaves: topic.leaves.iter().map(NodeId::to_hex).collect(),
                rhythm: view,
            });
        }
        topics.sort_by(|a, b| a.slug.cmp(&b.slug));

        let mut defect_counts = DefectCounts::default();
        for defect in &resolution.defects {
            match defect {
                OwnershipDefect::Unreachable { .. } => defect_counts.unreachable += 1,
                OwnershipDefect::SplitWithoutMergeHome { .. } => {
                    defect_counts.split_without_merge_home += 1;
                },
                OwnershipDefect::DuplicateOrigin { .. } => defect_counts.duplicate_origin += 1,
                OwnershipDefect::DanglingAnnotation { .. } => {
                    defect_counts.dangling_annotation += 1;
                },
            }
        }
        let placed = ownership.home.len();
        let unplaced = nodes.len().saturating_sub(placed);

        let mut posts = Vec::with_capacity(placed);
        for (node_id, wire) in &nodes {
            let Some(home) = ownership.home.get(node_id).copied() else {
                continue;
            };
            let payload = payload_view(wire.payload.as_deref());
            let replies = reply_counts.get(node_id).copied().unwrap_or(0);
            posts.push(BoardPost {
                node_id: node_id.to_hex(),
                author: wire.envelope.author.to_hex(),
                authored_at_ms: wire.envelope.authored_at_ms,
                kind: kind_name(wire.envelope.kind),
                title: payload.title,
                tags: payload.tags,
                summary: payload.summary,
                body_preview: payload.body.map(|body| preview(&body)),
                home_topic: home.to_hex(),
                reply_count: replies,
                payload_state: payload_state(wire.payload.is_some()),
                parents: wire.envelope.parents.iter().map(NodeId::to_hex).collect(),
                rhythm: topic_rhythm.get(&home).cloned().unwrap_or_default(),
            });
        }

        Ok(BoardData {
            state,
            nodes,
            ownership,
            reply_counts,
            counts: BoardCounts {
                placed,
                unplaced,
                defects: defect_counts,
            },
            topics,
            posts,
        })
    }
}

/// Everything the board/thread builders share.
struct BoardData {
    state: SpaceState,
    nodes: BTreeMap<NodeId, passband_proto::WireNode>,
    ownership: passband_dag::Ownership,
    reply_counts: BTreeMap<NodeId, u32>,
    counts: BoardCounts,
    topics: Vec<TopicView>,
    posts: Vec<BoardPost>,
}

impl BoardData {
    fn authored(&self, id: &NodeId) -> i64 {
        self.nodes
            .get(id)
            .map_or(0, |wire| wire.envelope.authored_at_ms)
    }

    fn reply_count(&self, id: NodeId) -> u32 {
        self.reply_counts.get(&id).copied().unwrap_or(0)
    }

    fn sorted(&self, sort: Sort) -> Vec<BoardPost> {
        let mut rows = self.posts.clone();
        match sort {
            Sort::New => rows.sort_by(|a, b| {
                b.authored_at_ms
                    .cmp(&a.authored_at_ms)
                    .then_with(|| b.node_id.cmp(&a.node_id))
            }),
            Sort::Top => rows.sort_by(|a, b| {
                b.reply_count
                    .cmp(&a.reply_count)
                    .then_with(|| b.authored_at_ms.cmp(&a.authored_at_ms))
                    .then_with(|| a.node_id.cmp(&b.node_id))
            }),
            Sort::Unanswered => {
                rows.retain(|post| post.reply_count == 0);
                rows.sort_by(|a, b| {
                    b.authored_at_ms
                        .cmp(&a.authored_at_ms)
                        .then_with(|| b.node_id.cmp(&a.node_id))
                });
            },
            Sort::Hot => rows.sort_by(|a, b| {
                b.rhythm
                    .last_authored_ms
                    .cmp(&a.rhythm.last_authored_ms)
                    .then_with(|| b.authored_at_ms.cmp(&a.authored_at_ms))
                    .then_with(|| a.node_id.cmp(&b.node_id))
            }),
        }
        rows
    }

    fn thread_entry(&self, id: NodeId) -> Option<ThreadEntry> {
        let wire = self.nodes.get(&id)?;
        let home = self.ownership.home_of(&id)?;
        let payload = payload_view(wire.payload.as_deref());
        Some(ThreadEntry {
            node_id: id.to_hex(),
            author: wire.envelope.author.to_hex(),
            authored_at_ms: wire.envelope.authored_at_ms,
            kind: kind_name(wire.envelope.kind),
            title: payload.title,
            tags: payload.tags,
            summary: payload.summary,
            body: payload.body,
            home_topic: home.to_hex(),
            reply_count: self.reply_count(id),
            payload_state: payload_state(wire.payload.is_some()),
            parents: wire.envelope.parents.iter().map(NodeId::to_hex).collect(),
        })
    }
}

/// Every topology node whose ancestor chain contains `root`, excluding `root`.
fn descendants_of(state: &SpaceState, root: NodeId) -> BTreeSet<NodeId> {
    let mut children: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for (id, header) in &state.nodes {
        if header.kind.is_annotation() {
            continue;
        }
        for parent in &header.parents {
            children.entry(*parent).or_default().push(*id);
        }
    }
    let mut found = BTreeSet::new();
    let mut stack: Vec<NodeId> = children.get(&root).cloned().unwrap_or_default();
    while let Some(node) = stack.pop() {
        if node == root || !found.insert(node) {
            continue;
        }
        if let Some(next) = children.get(&node) {
            stack.extend(next.iter().copied());
        }
    }
    found
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sort {
    New,
    Top,
    Unanswered,
    Hot,
}

impl Sort {
    fn parse(name: &str) -> Result<Self, JsError> {
        match name {
            "new" => Ok(Self::New),
            "top" => Ok(Self::Top),
            "unanswered" => Ok(Self::Unanswered),
            "hot" => Ok(Self::Hot),
            other => Err(JsError::new(&format!(
                "unknown sort {other:?}; expected new, top, unanswered or hot"
            ))),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Top => "top",
            Self::Unanswered => "unanswered",
            Self::Hot => "hot",
        }
    }
}

/// Decoded view of a node payload for display out of verified bytes.
#[derive(Default)]
struct PayloadView {
    title: Option<String>,
    tags: Vec<String>,
    summary: Option<String>,
    body: Option<String>,
}

fn payload_view(payload: Option<&[u8]>) -> PayloadView {
    let Some(bytes) = payload else {
        return PayloadView::default();
    };
    match passband_proto::canonical_decode::<NodePayload>(bytes) {
        Ok(NodePayload::Post(post)) => PayloadView {
            title: Some(post.title),
            tags: post.tags,
            summary: post.summary,
            body: Some(post.body),
        },
        Ok(NodePayload::Message(message)) => PayloadView {
            title: None,
            tags: Vec::new(),
            summary: None,
            body: Some(message.body),
        },
        Ok(NodePayload::Edit(passband_proto::EditPayload::Post(post))) => PayloadView {
            title: Some(post.title),
            tags: post.tags,
            summary: post.summary,
            body: Some(post.body),
        },
        Ok(NodePayload::Edit(passband_proto::EditPayload::Message(message))) => PayloadView {
            title: None,
            tags: Vec::new(),
            summary: None,
            body: Some(message.body),
        },
        Ok(NodePayload::SystemEvent(event)) => PayloadView {
            title: None,
            tags: Vec::new(),
            summary: None,
            body: Some(passband_core::search::system_event_text(&event)),
        },
        _ => PayloadView::default(),
    }
}

fn preview(body: &str) -> String {
    let mut out: String = body.chars().take(PREVIEW_CHARS).collect();
    if body.chars().count() > PREVIEW_CHARS {
        out.push('…');
    }
    out
}

fn payload_state(present: bool) -> &'static str {
    if present { "present" } else { "purged" }
}

fn kind_name(kind: NodeKind) -> String {
    format!("{kind:?}").to_lowercase()
}

/// Milliseconds since the epoch from the browser clock.
///
/// `std::time::SystemTime::now` has no clock on `wasm32-unknown-unknown`, so
/// this reads `Date.now()` through `js-sys`.
fn current_time_ms() -> i64 {
    let now = js_sys::Date::now();
    if now.is_finite() && now >= 0.0 {
        now as i64
    } else {
        0
    }
}

fn core_error(error: CoreError) -> JsError {
    JsError::new(&error.to_string())
}

fn to_json<T: Serialize>(value: &T) -> Result<String, JsError> {
    serde_json::to_string(value).map_err(|error| JsError::new(&format!("json: {error}")))
}

#[derive(Serialize)]
struct BoardFeed {
    space: String,
    sort: &'static str,
    counts: BoardCounts,
    topics: Vec<TopicView>,
    posts: Vec<BoardPost>,
}

#[derive(Serialize, Clone, Default)]
struct BoardCounts {
    /// Nodes the ownership pass placed in a home topic.
    placed: usize,
    /// Cached nodes with no home (see `defects`).
    unplaced: usize,
    defects: DefectCounts,
}

#[derive(Serialize, Clone, Default)]
struct DefectCounts {
    unreachable: usize,
    split_without_merge_home: usize,
    duplicate_origin: usize,
    dangling_annotation: usize,
}

#[derive(Serialize, Clone)]
struct TopicView {
    topic: String,
    slug: String,
    default_lens: String,
    leaves: Vec<String>,
    rhythm: TopicRhythmView,
}

#[derive(Serialize, Clone, Default)]
struct TopicRhythmView {
    last_authored_ms: i64,
    median_gap_ms: i64,
    gap_count: u32,
    /// Empty when the topic has no measured gaps yet.
    histogram: Vec<(u8, u32)>,
    window: String,
    basis: String,
}

impl From<TopicRhythm> for TopicRhythmView {
    fn from(block: TopicRhythm) -> Self {
        Self {
            last_authored_ms: block.last_authored_ms,
            median_gap_ms: block.median_gap_ms,
            gap_count: block.gap_count,
            histogram: block.log_gap_histogram.unwrap_or_default(),
            window: match block.window {
                passband_proto::RhythmWindow::AllGaps => "all_gaps".to_owned(),
                passband_proto::RhythmWindow::LastN(_) => "last_n".to_owned(),
            },
            basis: match block.basis {
                passband_proto::RhythmBasis::HubReceipt => "hub_receipt".to_owned(),
                passband_proto::RhythmBasis::AuthorClamped => "author_clamped".to_owned(),
            },
        }
    }
}

#[derive(Serialize, Clone)]
struct BoardPost {
    node_id: String,
    author: String,
    authored_at_ms: i64,
    kind: String,
    title: Option<String>,
    tags: Vec<String>,
    summary: Option<String>,
    body_preview: Option<String>,
    home_topic: String,
    reply_count: u32,
    payload_state: &'static str,
    parents: Vec<String>,
    rhythm: TopicRhythmView,
}

#[derive(Serialize)]
struct ThreadView {
    space: String,
    root: RootView,
    ancestors: Vec<ThreadEntry>,
    replies: Replies,
    /// Index of the root in the cache's causal stream, when cached.
    order_of_root: Option<usize>,
}

#[derive(Serialize)]
struct RootView {
    node_id: String,
    placed: bool,
    home_topic: Option<String>,
    payload_state: &'static str,
    parents: Vec<String>,
    reply_count: u32,
    /// The placed root's display entry; absent when the node has no home.
    entry: Option<ThreadEntry>,
}

#[derive(Serialize)]
struct Replies {
    count: usize,
    entries: Vec<ThreadEntry>,
}

#[derive(Serialize)]
struct ThreadEntry {
    node_id: String,
    author: String,
    authored_at_ms: i64,
    kind: String,
    title: Option<String>,
    tags: Vec<String>,
    summary: Option<String>,
    body: Option<String>,
    home_topic: String,
    reply_count: u32,
    payload_state: &'static str,
    parents: Vec<String>,
}

#[derive(Serialize)]
struct SearchRow {
    node_id: String,
    snippet: String,
    rank: f64,
    title: Option<String>,
    author: Option<String>,
}

#[cfg(feature = "test-ingest")]
pub use test_hooks::{
    test_atomically_rollback, test_core_timeline, test_cursor, test_ingest_fixture,
    test_journal_mode, test_outbox, test_outbox_enqueue, test_register_space,
};
