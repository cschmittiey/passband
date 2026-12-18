// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use passband_core::search::{payload_text, system_event_text};
use passband_proto::{
    EvidenceRef, LabelSeverity, NodeId, NodeKind, NodePayload, SignedLabel, TopicId, TopicIndex,
};
use serde::Serialize;

use crate::{
    http::Client,
    trust::{self, Checked, Received},
};

pub type Atom = (SignedLabel, EvidenceRef);

pub struct Record {
    pub received: Received,
    pub payload: Option<NodePayload>,
    pub topic: Option<TopicId>,
    pub replies: Option<u32>,
    pub atoms: Vec<Atom>,
}

#[derive(Clone, Serialize)]
pub struct Post {
    pub id: String,
    pub parents: Vec<String>,
    pub author: String,
    pub topic: Option<String>,
    pub replies: Option<u32>,
    pub timestamp: i64,
    pub content: Option<Content>,
    pub purged: bool,
    pub moderation: &'static str,
    pub labels: Vec<Badge>,
}

#[derive(Clone, Serialize)]
pub struct Content {
    pub title: Option<String>,
    pub body: String,
    pub summary: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Serialize)]
pub struct Badge {
    pub code: String,
    pub reason: Option<String>,
    pub issuer: String,
    pub severity: &'static str,
}

#[derive(Clone, Serialize)]
pub struct Topic {
    pub id: String,
    pub slug: String,
    pub shape: Vec<u32>,
    pub stream: bool,
}

// r[impl req-rdr-08] The wire codec validates the typed rhythm. Only the
// histogram shape reaches the DOM, presented explicitly as Hub advisory.
impl From<&TopicIndex> for Topic {
    fn from(topic: &TopicIndex) -> Self {
        let mut shape = vec![0_u32; usize::from(passband_proto::LOG_GAP_BUCKET_COUNT)];
        for &(bucket, count) in topic
            .rhythm
            .log_gap_histogram
            .as_deref()
            .unwrap_or_default()
        {
            if let Some(value) = shape.get_mut(usize::from(bucket)) {
                *value = count;
            }
        }
        Self {
            id: topic.topic.to_hex(),
            slug: topic.slug.clone(),
            shape,
            stream: topic.default_lens != passband_proto::LensKind::Board,
        }
    }
}

impl Record {
    pub fn id(&self) -> NodeId {
        self.received.id
    }

    pub fn board_post(&self) -> bool {
        matches!(
            self.received.wire.envelope.kind,
            NodeKind::Post | NodeKind::Crystallize
        )
    }

    pub fn project(&self, client: &Client, now: i64) -> Checked<Option<Post>> {
        let identities: Vec<_> = self
            .atoms
            .iter()
            .map(|(_, reference)| client.identity(*reference))
            .collect::<Result<_, _>>()?;
        let labels = trust::resolved_labels(
            self.id(),
            self.atoms
                .iter()
                .map(|(label, _)| label)
                .zip(identities.iter().map(|id| id.as_ref())),
            now,
        );
        let moderation = match trust::strongest(&labels) {
            Some(LabelSeverity::Hide) => return Ok(None),
            Some(LabelSeverity::Blur) => "blur",
            Some(LabelSeverity::Collapse) => "collapse",
            _ => "visible",
        };
        let env = &self.received.wire.envelope;
        Ok(Some(Post {
            id: self.id().to_hex(),
            parents: env.parents.iter().map(NodeId::to_hex).collect(),
            author: env.author.to_hex(),
            // r[impl req-rdr-04] No placement computation in the thin client.
            topic: self.topic.map(|id| id.to_hex()),
            replies: self.replies,
            timestamp: env.authored_at_ms,
            content: self.payload.as_ref().map(Content::from),
            // r[impl req-rdr-05+2] Keep the verified envelope, never invent body text.
            purged: self.payload.is_none(),
            moderation,
            labels: labels
                .into_iter()
                .map(|label| Badge {
                    code: label.code.clone(),
                    reason: label.reason.clone(),
                    issuer: label.labeler.to_hex(),
                    severity: match label.severity {
                        LabelSeverity::Inform => "inform",
                        LabelSeverity::Warn => "warn",
                        LabelSeverity::Blur => "blur",
                        LabelSeverity::Collapse => "collapse",
                        LabelSeverity::Hide => "hide",
                    },
                })
                .collect(),
        }))
    }

    pub fn matches(&self, query: &str) -> bool {
        self.received
            .wire
            .payload
            .as_deref()
            .and_then(payload_text)
            .is_some_and(|text| text.to_lowercase().contains(query))
            || matches!(&self.payload, Some(NodePayload::Post(post)) if
                post.tags.iter().any(|tag| tag.to_lowercase().contains(query)) ||
                post.summary.as_deref().is_some_and(|s| s.to_lowercase().contains(query)))
    }
}

impl From<&NodePayload> for Content {
    fn from(payload: &NodePayload) -> Self {
        match payload {
            NodePayload::Post(post) => Self {
                title: Some(post.title.clone()),
                body: post.body.clone(),
                summary: post.summary.clone(),
                tags: post.tags.clone(),
            },
            NodePayload::Message(msg) => Self::body(msg.body.clone()),
            NodePayload::SystemEvent(event) => Self::body(system_event_text(event)),
            NodePayload::Crystallize(value) => Self::body(format!("Source post: {}", value.post)),
            _ => Self::body(String::new()),
        }
    }
}

impl Content {
    fn body(body: String) -> Self {
        Self {
            title: None,
            tags: Vec::new(),
            summary: None,
            body,
        }
    }
}

// r[impl req-rdr-04]
// Topological ordering of the served subgraph only: an absent parent is a
// bounded-history edge, not an invented root or an excuse to fetch per edge.
pub fn causal(records: &[Record]) -> Checked<Vec<&Record>> {
    let positions: BTreeMap<_, _> = records
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id(), i))
        .collect();
    if positions.len() != records.len() {
        return Err("Duplicate node in causal history".into());
    }
    let mut children = vec![Vec::new(); records.len()];
    let mut in_degree = vec![0; records.len()];
    let mut ready = BTreeSet::new();
    for (i, record) in records.iter().enumerate() {
        for parent in &record.received.wire.envelope.parents {
            if let Some(&p) = positions.get(parent) {
                children[p].push(i);
                in_degree[i] += 1;
            }
        }
        if in_degree[i] == 0 {
            ready.insert(key(records, i));
        }
    }
    let mut ordered = Vec::new();
    while let Some((_, _, index)) = ready.pop_first() {
        ordered.push(&records[index]);
        for &child in &children[index] {
            in_degree[child] -= 1;
            if in_degree[child] == 0 {
                ready.insert(key(records, child));
            }
        }
    }
    if ordered.len() != records.len() {
        return Err("Cyclic partial history".into());
    }
    Ok(ordered)
}

fn key(rows: &[Record], i: usize) -> (i64, NodeId, usize) {
    (
        rows[i].received.wire.envelope.authored_at_ms,
        rows[i].id(),
        i,
    )
}

pub fn sort(posts: &mut Vec<Post>, mode: &str, topics: &[TopicIndex]) {
    match mode {
        "liveness" => {
            // A topic's tempo is its recency in units of its own median gap,
            // not the numeric thing the user sees. No fixed half-life or vote.
            let now = js_sys::Date::now() as i64;
            let ages: BTreeMap<_, _> = topics
                .iter()
                .map(|topic| {
                    let r = &topic.rhythm;
                    let age = now.saturating_sub(r.last_authored_ms).max(0) as f64;
                    let relative = if r.gap_count == 0 {
                        f64::INFINITY
                    } else {
                        age / r.median_gap_ms.max(1) as f64
                    };
                    (topic.topic.to_hex(), relative)
                })
                .collect();
            let age = |post: &Post| {
                post.topic
                    .as_ref()
                    .and_then(|id| ages.get(id))
                    .copied()
                    .unwrap_or(f64::INFINITY)
            };
            posts.sort_by(|a, b| {
                age(a)
                    .total_cmp(&age(b))
                    .then(b.timestamp.cmp(&a.timestamp))
            });
        },
        "top" => posts.sort_by_key(|p| Reverse(p.replies)),
        "unanswered" => posts.retain(|p| p.replies == Some(0)),
        _ => {}, // New uses the Hub's stable, descending resume order.
    }
}
