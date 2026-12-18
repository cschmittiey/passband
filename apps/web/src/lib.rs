// SPDX-License-Identifier: AGPL-3.0-only
//! Tier 1 guest client. Network entrypoints are GET-only and all projection
//! passes through the same signature and moderation boundary.

mod http;
mod trust;
mod view;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
};

use futures_util::try_join;
use js_sys::Function;
use passband_proto::{
    BoardEntry, BoardPage, BoardPolicy, EvidenceRef, LabelFeed, LabelTarget, MAX_PAGE_POSTS,
    MAX_THREAD_DEPTH, NodeId, PayloadState, ReaderCursor, Signature, SpaceId, ThreadView, TopicId,
    TopicIndex,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;

use http::{Client, NOT_FOUND, Refs, named, references};
use trust::{Checked, Identities, Received};
use view::{Atom, Post, Record, Topic};

#[wasm_bindgen]
pub struct Reader {
    client: Client,
    space: Option<SpaceId>,
    topic: Option<TopicId>,
    board: RefCell<Option<Snapshot>>,
    busy: Cell<bool>,
}

/// Opens a public board or topic. With no space, the reader resolves a node
/// permalink's space from its exact envelope on the same origin.
#[wasm_bindgen]
pub fn open_space(space: Option<String>, topic: Option<String>) -> Result<Reader, JsError> {
    let space = space
        .as_deref()
        .map(parse_space)
        .transpose()
        .map_err(error)?;
    let topic = topic
        .as_deref()
        .map(parse_topic)
        .transpose()
        .map_err(error)?;
    if space.is_none() && topic.is_some() {
        return Err(error(NOT_FOUND));
    }
    Ok(Reader {
        client: Client::default(),
        space,
        topic,
        board: RefCell::default(),
        busy: Cell::new(false),
    })
}

#[wasm_bindgen]
impl Reader {
    /// On the first New-board read, the callback receives verified append-only
    /// batches; the promise resolves with the complete, independently checked
    /// snapshot. Subsequent reads poll label deltas before returning a projection.
    pub async fn list_board_posts(
        &self,
        sort: &str,
        notify: Option<Function>,
    ) -> Result<String, JsError> {
        let _busy = self.lock().map_err(error)?;
        self.board(sort, notify.as_ref()).await.map_err(|message| {
            *self.board.borrow_mut() = None;
            error(message)
        })
    }

    pub async fn get_thread(&self, node_id: &str) -> Result<String, JsError> {
        let _busy = self.lock().map_err(error)?;
        let target = NodeId::from_hex(node_id).map_err(|_| error(NOT_FOUND))?;
        self.thread(target).await.map_err(error)
    }

    /// Searches verified, visible posts already loaded in this reader. No Hub
    /// search, network request, or match on hidden/wrapped body text.
    pub fn search(&self, q: &str) -> Result<String, JsError> {
        let q = q.trim().to_lowercase();
        let board = self.board.borrow();
        let rows = board
            .as_ref()
            .map_or(&[][..], |board| board.rows.as_slice());
        let mut posts = Vec::new();
        if !q.is_empty() {
            for row in rows {
                if (board.as_ref().is_some_and(|b| b.stream) || row.board_post())
                    && let Some(post) = row.project(&self.client, now()).map_err(error)?
                    && post.moderation == "visible"
                    && !post.purged
                    && row.matches(&q)
                {
                    posts.push(post);
                }
            }
        }
        json(&posts).map_err(error)
    }
}

struct Busy<'a>(&'a Cell<bool>);
impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

#[derive(Serialize)]
struct Projection {
    space: String,
    topics: Vec<Topic>,
    posts: Vec<Post>,
    verified: usize,
    policy_verified: bool,
    label_schemes: [usize; 2],
    stream: bool,
    partial: bool,
    target: Option<String>,
    target_hidden: bool,
}

struct Snapshot {
    space: SpaceId,
    topics: Vec<TopicIndex>,
    rows: Vec<Record>,
    stream: bool,
    label_seq: u64,
    epoch: u64,
    loaded_at: i64,
    policy_verified: bool,
    partial: bool,
}

impl Snapshot {
    fn project(&self, client: &Client, sort: &str, target: Option<NodeId>) -> Checked<Projection> {
        let at = now();
        let mut posts = Vec::new();
        let records = if self.stream {
            view::causal(&self.rows)?
        } else {
            self.rows.iter().collect()
        };
        for record in records {
            if (self.stream || record.board_post())
                && let Some(post) = record.project(client, at)?
            {
                posts.push(post);
            }
        }
        if !self.stream {
            view::sort(&mut posts, sort, &self.topics);
        }
        let target = target.map(|id| id.to_hex());
        let target_hidden = target
            .as_ref()
            .is_some_and(|id| !posts.iter().any(|post| &post.id == id));
        Ok(Projection {
            space: self.space.to_hex(),
            topics: self.topics.iter().map(Topic::from).collect(),
            posts,
            verified: self.rows.len(),
            policy_verified: self.policy_verified,
            label_schemes: schemes(&self.rows),
            stream: self.stream,
            partial: self.partial,
            target,
            target_hidden,
        })
    }
}

impl Reader {
    fn lock(&self) -> Checked<Busy<'_>> {
        if self.busy.replace(true) {
            return Err("A public read is already in progress".into());
        }
        Ok(Busy(&self.busy))
    }

    async fn policy(&self, base: &str) -> Checked<Option<BoardPolicy>> {
        match self.client.get(&format!("{base}/policy")).await {
            Ok(policy) => Ok(Some(policy)),
            Err(error) if error == NOT_FOUND => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn verified_policy(&self, space: SpaceId, policy: Option<&BoardPolicy>) -> bool {
        let Some(policy) = policy else { return false };
        let states = policy
            .governance_chain
            .iter()
            .map(|entry| {
                let refs = references(&entry.evidence)?;
                refs.into_iter()
                    .map(|(principal, reference)| {
                        Ok((principal, self.client.identity(reference)?.as_ref().clone()))
                    })
                    .collect::<Checked<_>>()
                    .map(Identities)
            })
            .collect::<Checked<Vec<_>>>();
        // OQ-RDR-1: the governance payload does not commit to the sidecar's
        // labeler/default values. Do not treat those unsigned values as signed.
        policy.labelers.is_empty()
            && policy.defaults.is_empty()
            && states.is_ok_and(|states| trust::verifies_policy(space, policy, &states))
    }

    // r[impl req-rdr-01+3] Consume bounded pages with their returned cursor;
    // only fetch signer heads needed for the next visible slice.
    async fn board(&self, sort: &str, notify: Option<&Function>) -> Checked<String> {
        if !matches!(sort, "new" | "liveness" | "top" | "unanswered") {
            return Err("Unknown board sort".into());
        }
        let space = self.space.ok_or(NOT_FOUND)?;
        let base = space_path(space);
        // Re-load the snapshot (including its purgable payloads) before the
        // payload TTL, leaving time for a slow reload and the polling interval.
        // Keep the verified snapshot searchable while an HTTP read is pending.
        let cached_seq = self
            .board
            .borrow()
            .as_ref()
            .filter(|b| now() - b.loaded_at < 180_000)
            .map(|b| b.label_seq);
        if let Some(after) = cached_seq {
            return self.refresh(&base, space, after, sort).await;
        }
        let path = format!("{base}/board");
        let first_page = page_path(&path, self.topic, None);
        let (mut page, policy): (BoardPage, _) =
            try_join!(self.client.get(&first_page), self.policy(&base))?;
        check_page(&page, space, self.topic, page.epoch, None)?;
        let stream = self.topic.is_some() && page.topics.iter().any(|t| Topic::from(t).stream);
        let mut snapshot = Snapshot {
            space,
            topics: std::mem::take(&mut page.topics),
            rows: Vec::new(),
            stream,
            label_seq: page.labels_seq,
            epoch: page.epoch,
            loaded_at: now(),
            policy_verified: false,
            partial: false,
        };
        let mut seen = BTreeSet::new();
        let mut first = true;
        let mut delta = BTreeMap::new();
        loop {
            let refs = references(&page.evidence)?;
            let mut entries = page.entries.into_iter();
            loop {
                // One small verification batch before the rest of the page's
                // key logs compete with it on a cell link.
                let chunk: Vec<_> = entries.by_ref().take(if first { 6 } else { 22 }).collect();
                if chunk.is_empty() && !first {
                    break;
                }
                let mut pending = self.pending(chunk, &refs, space)?;
                if first {
                    let delta_path = format!("{base}/labels?after={}", snapshot.label_seq);
                    let keys = pending
                        .iter()
                        .flat_map(Pending::keys)
                        .chain(policy_refs(policy.as_ref()));
                    let (feed, ()) =
                        try_join!(self.client.get(&delta_path), self.client.ensure(keys))?;
                    let (seq, atoms) = feed_atoms(feed, space, snapshot.label_seq)?;
                    snapshot.label_seq = seq;
                    delta = atoms;
                    snapshot.policy_verified = self.verified_policy(space, policy.as_ref());
                    first = false;
                }
                for item in &mut pending {
                    if !seen.insert(item.received.id) {
                        return Err("Board repeated a post".into());
                    }
                    if let Some(atoms) = delta.get(&item.received.id) {
                        item.atoms.extend_from_slice(atoms);
                    }
                }
                let records = self.finish(pending).await?;
                if let Some(notify) = notify.filter(|_| sort == "new" && !stream) {
                    let mut posts = Vec::new();
                    for record in &records {
                        if record.board_post()
                            && let Some(post) = record.project(&self.client, now())?
                        {
                            posts.push(post);
                        }
                    }
                    let batch = json(&(
                        posts,
                        snapshot.topics.iter().map(Topic::from).collect::<Vec<_>>(),
                    ))?;
                    notify
                        .call1(&JsValue::UNDEFINED, &JsValue::from_str(&batch))
                        .map_err(|_| "Could not display the verified board")?;
                }
                snapshot.rows.extend(records);
            }
            let Some(cursor) = page.next else { break };
            page = self
                .client
                .get(&page_path(&path, self.topic, Some(cursor)))
                .await?;
            check_page(&page, space, self.topic, snapshot.epoch, Some(cursor))?;
        }
        let output = json(&snapshot.project(&self.client, sort, None)?)?;
        *self.board.borrow_mut() = Some(snapshot);
        Ok(output)
    }

    // r[impl req-rdr-09] Resume using the Space sequence, never a local count.
    async fn refresh(&self, base: &str, space: SpaceId, after: u64, sort: &str) -> Checked<String> {
        let path = format!("{base}/labels?after={after}");
        let (feed, policy) = try_join!(self.client.get(&path), self.policy(base))?;
        let (seq, delta) = feed_atoms(feed, space, after)?;
        let keys: Vec<_> = self
            .board
            .borrow()
            .as_ref()
            .ok_or("No board snapshot")?
            .rows
            .iter()
            .filter_map(|r| delta.get(&r.id()))
            .flatten()
            .map(|(_, r)| *r)
            .collect();
        self.client
            .ensure(keys.into_iter().chain(policy_refs(policy.as_ref())))
            .await?;
        let mut snapshot = self.board.borrow_mut();
        let board = snapshot.as_mut().ok_or("No board snapshot")?;
        for row in &mut board.rows {
            if let Some(atoms) = delta.get(&row.id()) {
                row.atoms.extend_from_slice(atoms);
            }
        }
        board.label_seq = seq;
        board.policy_verified = self.verified_policy(board.space, policy.as_ref());
        json(&board.project(&self.client, sort, None)?)
    }

    async fn thread(&self, target: NodeId) -> Checked<String> {
        let bytes = self
            .client
            .bytes(&format!("/v1/nodes/{target}"), false)
            .await?;
        let received = Received::decode(&bytes)?;
        let space = received.wire.envelope.space_id;
        if received.id != target || self.space.is_some_and(|expected| expected != space) {
            return Err("Permalink does not match its signed envelope".into());
        }
        let base = space_path(space);
        let path = format!("{base}/threads/{target}");
        let first_page = page_path(&path, None, None);
        let labels = format!("{base}/labels?after=0");
        let (thread, feed, policy): (ThreadView, _, _) = try_join!(
            self.client.get(&first_page),
            self.client.get(&labels),
            self.policy(&base),
        )?;
        if thread.root != target || thread.ancestors.len() > MAX_THREAD_DEPTH {
            return Err("Unbounded or mismatched permalink history".into());
        }
        let epoch = thread.replies.epoch;
        check_page(&thread.replies, space, None, epoch, None)?;
        let (label_seq, delta) = feed_atoms(feed, space, 0)?;
        let refs = references(&thread.evidence)?;
        let mut entries = thread.ancestors;
        entries.extend(thread.replies.entries);
        let mut pending = self.pending(entries, &refs, space)?;
        let author = named(&refs, received.wire.envelope.author)?;
        pending.push(Pending {
            received,
            bytes,
            author,
            topic: None,
            replies: None,
            atoms: Vec::new(),
        });
        append_labels(&mut pending, &delta);
        self.client
            .ensure(
                pending
                    .iter()
                    .flat_map(Pending::keys)
                    .chain(policy_refs(policy.as_ref())),
            )
            .await?;
        let mut rows = self.finish(pending).await?;
        let mut after = thread.replies.next;
        while let Some(cursor) = after {
            let thread: ThreadView = self
                .client
                .get(&page_path(&path, None, Some(cursor)))
                .await?;
            if thread.root != target {
                return Err("Wrong permalink reply page".into());
            }
            let page = thread.replies;
            check_page(&page, space, None, epoch, Some(cursor))?;
            let mut pending = self.pending(page.entries, &references(&page.evidence)?, space)?;
            append_labels(&mut pending, &delta);
            rows.extend(self.finish(pending).await?);
            after = page.next;
        }
        let ids: BTreeSet<_> = rows.iter().map(Record::id).collect();
        let partial = rows.iter().any(|record| {
            record
                .received
                .wire
                .envelope
                .parents
                .iter()
                .any(|id| !ids.contains(id))
        });
        let snapshot = Snapshot {
            space,
            topics: Vec::new(),
            rows,
            stream: true,
            label_seq,
            epoch,
            loaded_at: now(),
            policy_verified: self.verified_policy(space, policy.as_ref()),
            partial,
        };
        json(&snapshot.project(&self.client, "new", Some(target))?)
    }

    fn pending(
        &self,
        entries: Vec<BoardEntry>,
        refs: &Refs,
        space: SpaceId,
    ) -> Checked<Vec<Pending>> {
        entries
            .into_iter()
            .map(|entry| {
                let received = Received::decode(&entry.wire_node)?;
                if received.id != entry.node
                    || received.wire.envelope.space_id != space
                    || received.wire.payload.is_none()
                        != (entry.payload_state == PayloadState::Purged)
                {
                    return Err("Entry disagrees with its signed envelope or payload".into());
                }
                let author = named(refs, received.wire.envelope.author)?;
                let atoms = entry
                    .labels
                    .into_iter()
                    .map(|label| {
                        let reference = named(refs, label.labeler)?;
                        Ok((label, reference))
                    })
                    .collect::<Checked<_>>()?;
                Ok(Pending {
                    received,
                    bytes: entry.wire_node,
                    author,
                    topic: Some(entry.home_topic),
                    replies: entry.advisory_reply_count,
                    atoms,
                })
            })
            .collect()
    }

    async fn finish(&self, pending: Vec<Pending>) -> Checked<Vec<Record>> {
        self.client
            .ensure(pending.iter().flat_map(Pending::keys))
            .await?;
        pending
            .into_iter()
            .map(|entry| {
                let state = self.client.identity(entry.author)?;
                let payload = entry.received.verify(&entry.bytes, state.as_ref())?;
                Ok(Record {
                    received: entry.received,
                    payload,
                    topic: entry.topic,
                    replies: entry.replies,
                    atoms: entry.atoms,
                })
            })
            .collect()
    }
}

struct Pending {
    received: Received,
    bytes: Vec<u8>,
    author: EvidenceRef,
    atoms: Vec<Atom>,
    topic: Option<TopicId>,
    replies: Option<u32>,
}

impl Pending {
    fn keys(&self) -> impl Iterator<Item = EvidenceRef> + '_ {
        std::iter::once(self.author).chain(self.atoms.iter().map(|(_, reference)| *reference))
    }
}

fn policy_refs(policy: Option<&BoardPolicy>) -> impl Iterator<Item = EvidenceRef> + '_ {
    policy.into_iter().flat_map(|p| {
        p.governance_chain
            .iter()
            .flat_map(|e| e.evidence.iter().copied())
    })
}

fn feed_atoms(
    feed: LabelFeed,
    space: SpaceId,
    after: u64,
) -> Checked<(u64, BTreeMap<NodeId, Vec<Atom>>)> {
    if feed.space != space || feed.seq < after {
        return Err("Mismatched or stale label feed".into());
    }
    let refs = references(&feed.evidence)?;
    let mut atoms = BTreeMap::<_, Vec<_>>::new();
    for item in feed.entries {
        if item.seq <= after || item.seq > feed.seq {
            return Err("Label outside its cursor range".into());
        }
        if let LabelTarget::Node { id } = item.label.target {
            let reference = named(&refs, item.label.labeler)?;
            atoms.entry(id).or_default().push((item.label, reference));
        }
    }
    Ok((feed.seq, atoms))
}

fn append_labels(pending: &mut [Pending], delta: &BTreeMap<NodeId, Vec<Atom>>) {
    for record in pending {
        if let Some(atoms) = delta.get(&record.received.id) {
            record.atoms.extend_from_slice(atoms);
        }
    }
}

fn schemes(rows: &[Record]) -> [usize; 2] {
    let mut seen = BTreeSet::new();
    let mut result = [0, 0];
    for (label, _) in rows.iter().flat_map(|record| &record.atoms) {
        if seen.insert(label.label_digest()) {
            let index = usize::from(matches!(label.signature, Signature::Hybrid { .. }));
            result[index] += 1;
        }
    }
    result
}

fn check_page(
    page: &BoardPage,
    space: SpaceId,
    topic: Option<TopicId>,
    epoch: u64,
    after: Option<ReaderCursor>,
) -> Checked<()> {
    if page.space != space
        || page.topic != topic
        || page.epoch != epoch
        || !page.is_bounded()
        || page.next.is_some_and(|next| {
            after.is_some_and(|prev| next >= prev)
                || page.entries.last().is_none_or(|e| e.node != next.node)
        })
    {
        return Err("Unbounded, mismatched or stale page".into());
    }
    Ok(())
}

fn space_path(space: SpaceId) -> String {
    format!("/v1/spaces/{space}")
}

fn page_path(path: &str, topic: Option<TopicId>, after: Option<ReaderCursor>) -> String {
    let mut url = format!("{path}?limit={MAX_PAGE_POSTS}");
    if let Some(topic) = topic {
        url.push_str(&format!("&topic={}", topic.to_hex()));
    }
    if let Some(cursor) = after {
        url.push_str(&format!("&after={}:{}", cursor.seq, cursor.node));
    }
    url
}

fn now() -> i64 {
    js_sys::Date::now() as i64
}
fn json(value: &impl Serialize) -> Checked<String> {
    serde_json::to_string(value).map_err(|e| e.to_string())
}
fn error(message: impl AsRef<str>) -> JsError {
    JsError::new(message.as_ref())
}
fn parse_space(s: &str) -> Checked<SpaceId> {
    SpaceId::from_hex(s).map_err(|_| NOT_FOUND.into())
}
fn parse_topic(s: &str) -> Checked<TopicId> {
    TopicId::from_hex(s).map_err(|_| NOT_FOUND.into())
}
