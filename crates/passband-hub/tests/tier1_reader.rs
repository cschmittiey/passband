// SPDX-License-Identifier: AGPL-3.0-only
#![allow(clippy::too_many_lines)]

//! RFC 008 §4.1.1 acceptance tests (RFC 008 L206–214), against a real
//! Postgres-backed Hub loaded from the sealed fixture.
//!
//! Every test in the RFC's table exists here by name. The fixture is the one
//! `REQ-RDR-10` requires: 500 posts across 3 topics, a cross-topic merge, a purged
//! payload, 38 authors (one two-device, one revoked, one whose head advances), and
//! `Inform`/`Warn`/`Blur`/`Collapse`/`Hide` labels including a retracted, an
//! expired, and a hybrid-signed one — plus an unlisted Space with the same slugs
//! and one identical body, and an E2EE Space with ciphertext only.
//!
//! The tests drive the Hub the way a credential-free reader does: through
//! `passband_hub::http::router`, over real requests, decoding real CBOR. Nothing
//! here reads a private API a client could not reach, because the contract is
//! about what a guest can see.

mod common;
mod tier1;

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use passband_hub::http::{
    BOARD_CACHE_CONTROL, IMMUTABLE_CACHE_CONTROL, LABEL_CACHE_CONTROL, PURGEABLE_CACHE_CONTROL,
};
use passband_hub::labels::{LabelDenial, admit_label_without_evidence};
use passband_hub::reader::{PageQuery, Reader};
use passband_hub::store::PurgeReason;
use passband_proto::{
    AuthorEvidence, BoardEntry, BoardPage, BoardPolicy, LabelFeed, LabelTarget, MAX_PAGE_POSTS,
    NodeId, PayloadState, PrincipalId, ReaderCursor, RhythmBasis, RhythmWindow, SpaceId,
    ThreadView, canonical_cbor, canonical_decode,
};
use sqlx::PgPool;
use tier1::fixture;
use tier1::hub::{app, before_rotation, finish_rotation, loaded};
use tower::ServiceExt;

/// One refusal response, reduced to the parts `REQ-RDR-07` says must match.
type Observed = (u16, Vec<u8>, Vec<(String, String)>);

/// One request, with an optional `If-None-Match`.
async fn get(app: &axum::Router, uri: &str, etag: Option<&str>) -> axum::response::Response {
    let mut request = Request::get(uri);
    if let Some(etag) = etag {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn body<T: for<'b> minicbor::Decode<'b, ()>>(response: axum::response::Response) -> T {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    canonical_decode(&bytes).expect("the Hub serves canonical CBOR")
}

fn header_of(response: &axum::response::Response, name: header::HeaderName) -> String {
    let wanted = name.clone();
    response
        .headers()
        .get(name)
        .unwrap_or_else(|| panic!("missing header {wanted}"))
        .to_str()
        .unwrap()
        .to_owned()
}

/// A client that counts the requests it makes, so a budget claim is measured
/// rather than computed.
///
/// `REQ-RDR-01` bounds *requests*, and the previous round's assertion was
/// arithmetic over the RFC's formula — which a Hub that fanned out per post would
/// still satisfy. Counting at the client is the only way for the test to know.
///
/// It also tracks the evidence a reader has fetched, because "one key-log fetch
/// per author" is a claim about how many *distinct* key logs the reader needed,
/// not about how many times it asked.
struct Counting<'a> {
    app: &'a axum::Router,
    requests: std::cell::Cell<usize>,
    /// Evidence the client already holds, keyed by `(principal, head_log_seq)`.
    /// A client seeded with a non-empty set is the **warm** reader: it fetches
    /// only the key logs it does not already have, so an oracle that silently
    /// skipped evidence fetching altogether would be caught by the count.
    evidence: std::cell::RefCell<BTreeSet<(passband_proto::PrincipalId, u64)>>,
}

impl<'a> Counting<'a> {
    fn new(app: &'a axum::Router) -> Self {
        Self {
            app,
            requests: std::cell::Cell::new(0),
            evidence: std::cell::RefCell::new(BTreeSet::new()),
        }
    }

    /// A client that already holds `evidence` (the warm cache).
    fn with_evidence(
        app: &'a axum::Router,
        evidence: impl IntoIterator<Item = (passband_proto::PrincipalId, u64)>,
    ) -> Self {
        Self {
            app,
            requests: std::cell::Cell::new(0),
            evidence: std::cell::RefCell::new(evidence.into_iter().collect()),
        }
    }

    async fn get(&self, uri: &str, etag: Option<&str>) -> axum::response::Response {
        self.requests.set(self.requests.get() + 1);
        get(self.app, uri, etag).await
    }

    async fn body<T: for<'b> minicbor::Decode<'b, ()>>(&self, uri: &str) -> T {
        let response = self.get(uri, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        body(response).await
    }

    fn count(&self) -> usize {
        self.requests.get()
    }

    fn known_evidence(&self) -> std::cell::Ref<'_, BTreeSet<(passband_proto::PrincipalId, u64)>> {
        self.evidence.borrow()
    }

    /// Pages the whole board, fetching each evidence reference the reader does
    /// not already hold. Returns `(pages, distinct authors named)`.
    async fn walk_board(&self, board: &str) -> (usize, BTreeSet<passband_proto::PrincipalId>) {
        let mut authors = BTreeSet::new();
        let mut pages = 0;
        let mut cursor: Option<ReaderCursor> = None;
        loop {
            let uri = match cursor {
                Some(next) => format!("{board}?after={}:{}&limit=50", next.seq, next.node.to_hex()),
                None => format!("{board}?limit=50"),
            };
            let page: BoardPage = self.body(&uri).await;
            pages += 1;
            for reference in &page.evidence {
                let key = (reference.principal, reference.head_log_seq);
                authors.insert(reference.principal);
                let already_held = self.evidence.borrow().contains(&key);
                if already_held {
                    continue;
                }
                // A cold reader fetches the key log; a warm one already has it.
                let evidence_uri = format!(
                    "/v1/keylogs/{}/{}",
                    reference.principal.to_hex(),
                    reference.head_log_seq
                );
                let response = self.get(&evidence_uri, None).await;
                assert_eq!(response.status(), StatusCode::OK, "{evidence_uri}");
                let served: AuthorEvidence = body(response).await;
                assert_eq!(served.principal, reference.principal);
                assert_eq!(served.head_log_seq, reference.head_log_seq);
                self.evidence.borrow_mut().insert(key);
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        (pages, authors)
    }
}

/// Reduce a response to the parts `REQ-RDR-07`/`REQ-RDR-09` say must match:
/// status, body, and every header.
async fn observe(response: axum::response::Response) -> Observed {
    let status = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.to_string(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, body, headers)
}

/// Every topology node whose ancestor chain contains `root`, computed here from
/// the stored graph rather than from the reader's helper.
///
/// An independent oracle: the reader has its own walk, and a test that reused it
/// would agree with itself. This one reads `SpaceState::topology_nodes` and the
/// stored parents, so a bug in the reader's walk shows up as a disagreement.
fn expected_descendants(state: &passband_dag::SpaceState, root: NodeId) -> BTreeSet<NodeId> {
    let mut out = BTreeSet::new();
    for (id, header) in state.topology_nodes() {
        if *id == root {
            continue;
        }
        // Walk up until the root is found or the chain leaves the stored graph.
        let mut pending: Vec<NodeId> = header.parents.clone();
        let mut seen: BTreeSet<NodeId> = BTreeSet::new();
        while let Some(parent) = pending.pop() {
            if parent == root {
                out.insert(*id);
                break;
            }
            if !seen.insert(parent) {
                continue;
            }
            if let Some(parent_header) = state.nodes.get(&parent) {
                pending.extend(parent_header.parents.iter().copied());
            }
        }
    }
    out
}

/// Every board entry, paged, for a whole-Space assertion.
async fn page_entries(reader: &Reader, space: SpaceId) -> Vec<BoardEntry> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = reader
            .board_page(
                space,
                &PageQuery {
                    topic: None,
                    after: cursor,
                    limit: MAX_PAGE_POSTS,
                },
            )
            .await
            .unwrap();
        out.extend(page.entries);
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    out
}

/// A reader's device table built **only** from evidence references a response
/// named over HTTP: for each `(principal, head)` the reader requests
/// `/v1/keylogs/{principal}/{head}`, decodes the served `AuthorEvidence`, and
/// replays the key log into an `IdentityState`. Nothing here reads the store or
/// any fixture index — a head that a response failed to name is a head the
/// guest cannot fetch, which is the bug these tests exist to catch.
async fn fetch_named_evidence(
    app: &axum::Router,
    refs: &BTreeSet<(passband_proto::PrincipalId, u64)>,
) -> passband_hub::store::KeyLogDevices {
    let mut states = Vec::new();
    for (principal, head) in refs {
        let uri = format!("/v1/keylogs/{}/{head}", principal.to_hex());
        let response = get(app, &uri, None).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "an evidence reference must resolve over HTTP: {uri}"
        );
        let evidence: AuthorEvidence = body(response).await;
        assert_eq!(evidence.principal, *principal);
        assert_eq!(evidence.head_log_seq, *head);
        let log = passband_proto::PrincipalKeyLog::new(evidence.entries)
            .expect("the served key log is well-formed");
        let state = passband_crypto::replay_key_log(&log).expect("the served log replays");
        assert_eq!(state.principal_id(), *principal);
        states.push(state);
    }
    passband_hub::store::KeyLogDevices::new(states)
}

/// The `(principal, head)` pairs a [`LabelFeed`] names.
fn feed_refs(feed: &LabelFeed) -> BTreeSet<(passband_proto::PrincipalId, u64)> {
    feed.evidence
        .iter()
        .map(|reference| (reference.principal, reference.head_log_seq))
        .collect()
}

/// The `(principal, head)` pairs a [`BoardPage`] names.
fn page_refs(page: &BoardPage) -> BTreeSet<(passband_proto::PrincipalId, u64)> {
    page.evidence
        .iter()
        .map(|reference| (reference.principal, reference.head_log_seq))
        .collect()
}

/// The `(principal, head)` pairs a [`ThreadView`] names.
fn thread_refs(thread: &ThreadView) -> BTreeSet<(passband_proto::PrincipalId, u64)> {
    thread
        .evidence
        .iter()
        .map(|reference| (reference.principal, reference.head_log_seq))
        .collect()
}

/// A guest's independent verification of a `/policy` document's authority
/// (RFC 002 §4, RFC 008 §4.1.1 `REQ-RDR-06`).
///
/// This uses nothing but what the guest received over HTTP: the `BoardPolicy`
/// itself, plus an `IdentityLookup` built from key logs fetched at the
/// `evidence` references each `PolicyChainEntry` names. It re-derives the prior
/// keyset at every link — the genesis payload's own keyset for the anchor, and
/// the payload of the node superseded for each successor — and refuses a chain
/// that does not start at a sentinel-space genesis whose `NodeId` is the SpaceId,
/// does not link parent to child, does not end at `governance_head`, or whose
/// approvals do not reach the derived threshold.
///
/// Returns the head's approved `NodeId` (the `governance_head` the walk proved
/// quorate) and the number of links walked, or a `String` naming the first
/// failure. Deliberately mirrors the Hub's own `verify_governance_chain` in
/// `reader.rs` without calling it: a guest cannot call a Hub function.
fn verify_served_policy_chain(
    policy: &BoardPolicy,
    identities: &passband_hub::store::KeyLogDevices,
) -> Result<(NodeId, usize), String> {
    use passband_crypto::IdentityLookup;
    use passband_proto::{
        NodeKind, NodePayload, SpaceId, canonical_decode, decode_wire_node, node_id,
    };

    let chain = &policy.governance_chain;
    let first = chain.first().ok_or_else(|| "empty chain".to_owned())?;
    let genesis_wire =
        decode_wire_node(&first.wire_node).map_err(|e| format!("genesis wire: {e}"))?;
    let genesis_id = node_id(&genesis_wire.envelope);
    if genesis_wire.envelope.kind != NodeKind::Governance
        || genesis_wire.envelope.space_id != SpaceId([0; 32])
        || !genesis_wire.envelope.parents.is_empty()
        || SpaceId(genesis_id.0) != policy.space
    {
        return Err("genesis is not the Space's sentinel-space anchor".to_owned());
    }
    let genesis_payload = match canonical_decode::<NodePayload>(
        &genesis_wire
            .payload
            .clone()
            .ok_or("genesis has no payload")?,
    )
    .map_err(|e| format!("genesis payload: {e}"))?
    {
        NodePayload::Governance(payload) => payload,
        _ => return Err("genesis payload is not Governance".to_owned()),
    };
    let mut prior = genesis_payload;
    let mut previous_id = genesis_id;
    for (index, entry) in chain.iter().enumerate() {
        let wire =
            decode_wire_node(&entry.wire_node).map_err(|e| format!("link {index} wire: {e}"))?;
        wire.verify_payload()
            .map_err(|e| format!("link {index} payload commitment: {e}"))?;
        let id = node_id(&wire.envelope);
        if index == 0 {
            // Re-check nothing here: genesis was validated above.
        } else if wire.envelope.kind != NodeKind::Governance
            || wire.envelope.space_id != policy.space
            || wire.envelope.parents != vec![previous_id]
        {
            return Err(format!("link {index} does not link to its predecessor"));
        }
        // Every principal this link is checked against must be resolvable from
        // the evidence the entry named over HTTP.
        for reference in &entry.evidence {
            if identities.identity(&reference.principal).is_none() {
                return Err(format!(
                    "link {index} names evidence for {} which was not fetched",
                    reference.principal.to_hex()
                ));
            }
        }
        passband_crypto::verify_governance(
            &wire.envelope,
            &entry.approvals,
            passband_crypto::PriorKeyset::of(&prior),
            identities,
            &passband_crypto::NoAdmissionEvidence,
        )
        .map_err(|e| format!("link {index} quorum: {e}"))?;
        // The next link's prior keyset is this node's own payload.
        if index + 1 < chain.len() {
            let payload = match canonical_decode::<NodePayload>(
                wire.payload.as_deref().ok_or("link has no payload")?,
            )
            .map_err(|e| format!("link {index} payload: {e}"))?
            {
                NodePayload::Governance(payload) => payload,
                _ => return Err(format!("link {index} payload is not Governance")),
            };
            prior = payload;
        }
        previous_id = id;
    }
    if previous_id != policy.governance_head {
        return Err("chain does not end at governance_head".to_owned());
    }
    Ok((previous_id, chain.len()))
}

// r[verify req-rdr-10]
#[sqlx::test(migrations = false)]
async fn tier1_fixture_imports_cleanly(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    // RFC 008 §4.1.1's composition is exactly 500 posts. The rotation is not an
    // extra entry: it is a head advance a later test performs, so the board stays
    // the size the request arithmetic and the byte table describe.
    assert_eq!(fixture.posts.len(), 500);
    assert_eq!(fixture.posts.len(), fixture::POSTS);
    let ids: BTreeSet<NodeId> = fixture
        .posts
        .iter()
        .map(|post| passband_proto::node_id(&post.envelope))
        .collect();
    assert_eq!(
        ids.len(),
        500,
        "content addressing gives 500 distinct nodes"
    );
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM dag_nodes WHERE space_id = $1")
        .bind(fixture.space.0.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    // The 500 posts only: the governance chain is kept apart from `dag_nodes`
    // (its genesis lives in the all-zero sentinel Space, so neither its `space_id`
    // column nor a `dag_edges` row can hold it).
    assert_eq!(count, 500);

    let tampered = fixture::drift_probe(fixture).expect("copy fixture and corrupt one post");
    let error = fixture::load_from(tampered.path())
        .err()
        .expect("corrupted post must not load");
    assert!(error.to_string().contains("not canonical CBOR"), "{error}");

    // A missing artifact is a loud, named load failure, not a silent empty fixture.
    let missing_root = tempfile::tempdir().expect("a scratch dir");
    let missing = missing_root.path().join("tier1-does-not-exist");
    let error = fixture::load_from(&missing)
        .err()
        .expect("an absent fixture directory must not load");
    let message = error.to_string();
    assert!(
        message.contains("sealed Tier 1 fixture is absent"),
        "{message}"
    );
    assert!(
        message.contains("seal_tier1_fixture"),
        "the error names the regeneration command: {message}"
    );

    // An existing but empty directory fails on the first expected artifact file.
    let empty = tempfile::tempdir().expect("an empty scratch dir");
    let error = fixture::load_from(empty.path())
        .err()
        .expect("an empty directory is not a sealed fixture");
    assert!(
        error.to_string().contains("space_public/space_id.hex"),
        "{error}"
    );

    // Every derived home equals `passband_dag::ownership::resolve` output: the
    // fixture test's whole point is that there is no second resolver.
    let state = store.space_state(fixture.space).await.unwrap();
    let ownership = passband_dag::ownership::resolve(&state);
    let reader = Reader::new(store.clone());
    let entries = page_entries(&reader, fixture.space).await;
    assert_eq!(entries.len(), 500, "every post is reachable through pages");
    for entry in &entries {
        assert_eq!(
            Some(entry.home_topic),
            ownership.home_of(&entry.node),
            "served home topics must be the resolver's"
        );
    }

    // 38 distinct authors, one with two devices, one revoked, one rotating, one
    // whose device carries an ML-DSA-65 key for the hybrid label.
    assert_eq!(fixture.authors.len(), 38);
    assert_eq!(fixture.authors.len(), fixture::AUTHORS);
    assert!(
        fixture
            .authors
            .iter()
            .any(|author| author.device_seqs.len() == 2 && author.revoked.is_none()),
        "one principal has two live devices"
    );
    assert_eq!(
        fixture
            .authors
            .iter()
            .filter(|author| author.revoked.is_some())
            .count(),
        1,
        "one principal has a revoked device"
    );
    // The rotating principal's *stored* head is short of the device the rotation
    // adds — that is what makes the advance a real event rather than a truncation
    // of a log that already contained it.
    let rotating = fixture.rotating().expect("one principal rotates");
    assert_eq!(
        rotating.head(),
        2,
        "the stored log ends before the mid-fixture DeviceCertIssue"
    );
    assert_eq!(
        rotating.rotated_head(),
        Some(3),
        "the artifact also ships the longer log the rotation appends"
    );
    assert!(
        rotating.device_seqs.contains(&fixture::DEVICE_SEQ)
            && rotating.device_seqs.contains(&fixture::THIRD_DEVICE_SEQ),
        "both sides of the rotation are certified devices by the end"
    );
    assert!(
        !fixture::certifies(&rotating.log, fixture::THIRD_DEVICE_SEQ)
            && fixture::certifies(
                rotating.rotated_log.as_ref().expect("the longer log"),
                fixture::THIRD_DEVICE_SEQ
            ),
        "the third device appears only in the post-rotation log"
    );
    // One principal's device carries an ML-DSA-65 key, which is what makes the
    // hybrid label admissible at all (RFC 004 §3.3).
    assert_eq!(
        fixture
            .label_schemes()
            .get(&fixture::LabelScheme::Hybrid)
            .copied()
            .unwrap_or(0),
        1,
        "the sealed set carries exactly one hybrid-signed label"
    );

    // The label mix: the RFC's pinned 150, carrying every severity, a retraction,
    // an expiry, and a hybrid-signed record.
    assert_eq!(
        fixture.labels.len(),
        fixture::LABELS,
        "the sealed fixture carries the pinned label count"
    );
    assert_eq!(fixture::LABELS, 150);
    let mut severities = BTreeSet::new();
    for entry in &fixture.labels {
        severities.insert(entry.label.severity);
    }
    for severity in [
        passband_proto::LabelSeverity::Inform,
        passband_proto::LabelSeverity::Warn,
        passband_proto::LabelSeverity::Blur,
        passband_proto::LabelSeverity::Collapse,
        passband_proto::LabelSeverity::Hide,
    ] {
        assert!(
            severities.contains(&severity),
            "fixture carries {severity:?}"
        );
    }
    assert!(
        fixture.labels.iter().any(|entry| entry.retracted),
        "one label is retracted"
    );
    assert!(
        fixture.labels.iter().any(|entry| entry.expired),
        "one label is expired"
    );
    // A hybrid label is 3,309 bytes of ML-DSA-65 over an Ed25519 one, so it
    // measures ~22x an Ed25519 label — the assumption RFC 008 §4.1.1 tabulates
    // rather than absorbs.
    let hybrid_bytes = fixture
        .labels
        .iter()
        .find(|entry| entry.scheme == fixture::LabelScheme::Hybrid)
        .map(|entry| canonical_cbor(&entry.label).len())
        .expect("a hybrid label");
    let ed25519_bytes = fixture
        .labels
        .iter()
        .find(|entry| entry.scheme == fixture::LabelScheme::Ed25519)
        .map(|entry| canonical_cbor(&entry.label).len())
        .expect("an Ed25519 label");
    assert!(
        hybrid_bytes > ed25519_bytes + 3_000,
        "a hybrid label carries the 3,309-byte signature ({hybrid_bytes} vs {ed25519_bytes})"
    );

    // The policy: the genesis anchor (the Space's identity, `REQ-CRY-12`), the
    // in-Space head parented on it, and the approval that reaches quorum.
    let (genesis, genesis_approvals) = &fixture.policy_genesis;
    assert_eq!(genesis.envelope.kind, passband_proto::NodeKind::Governance);
    assert_eq!(
        genesis.envelope.space_id,
        SpaceId([0; 32]),
        "the genesis anchor is signed in the all-zero sentinel Space"
    );
    assert!(genesis.envelope.parents.is_empty());
    assert_eq!(
        SpaceId(passband_proto::node_id(&genesis.envelope).0),
        fixture.space,
        "the genesis anchor's NodeId derives the public Space identity"
    );
    assert_eq!(genesis_approvals.len(), 1);
    let (head, approvals) = &fixture.policy_signed;
    assert_eq!(head.envelope.kind, passband_proto::NodeKind::Governance);
    assert_eq!(
        head.envelope.space_id, fixture.space,
        "the head is already signed for the Space it is the policy of"
    );
    assert_eq!(
        head.envelope.parents,
        vec![passband_proto::node_id(&genesis.envelope)],
        "the head is parented on the genesis anchor"
    );
    assert_eq!(approvals.len(), 1);
    let reader = app(&store);
    let response = get(
        &reader,
        &format!(
            "/v1/nodes/{}",
            passband_proto::node_id(&head.envelope).to_hex()
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        fixture.governance_bytes()
    );
    let genesis_response = get(
        &reader,
        &format!(
            "/v1/nodes/{}",
            passband_proto::node_id(&genesis.envelope).to_hex()
        ),
        None,
    )
    .await;
    assert_eq!(genesis_response.status(), StatusCode::OK);
    assert_eq!(
        genesis_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        fixture.genesis_bytes()
    );
    let approval = fixture::approvals(approvals)[0];
    assert_eq!(
        approval.governance_node,
        passband_proto::node_id(&head.envelope),
        "the approval consents to the head's exact NodeId"
    );

    // ...and the unsigned counterpart: the same signed head, no approvals. That is
    // what `authority: [0]` looks like on the wire, and it is what the fixture
    // hands a test proving a reader applies no community defaults.
    let (unsigned_head, unsigned_approvals) = &fixture.policy_unsigned;
    assert_eq!(
        unsigned_head.envelope, head.envelope,
        "the unsigned policy names the same governance head"
    );
    assert!(
        unsigned_approvals.is_empty(),
        "and carries no approvals, which is what makes its authority [0]"
    );
}

// r[verify req-rdr-01+3]
#[sqlx::test(migrations = false)]
async fn board_page_is_bounded_and_cursor_stable(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let board = format!("/v1/spaces/{}/board", fixture.space.to_hex());
    let client = Counting::new(&app);

    // `limit > MAX_PAGE_POSTS` is refused, never silently clamped.
    let refused = get(&app, &format!("{board}?limit=51"), None).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(refused.headers()[header::CACHE_CONTROL], "no-store");

    // The fixture's post order *is* stream order: it was inserted in that order and
    // `seq` is allocated per append. So the descending contract says the served
    // board is exactly that order reversed — an assertion the fixture can state
    // without the Hub telling it any sequence numbers.
    let expected: Vec<NodeId> = fixture
        .posts
        .iter()
        .rev()
        .map(|post| passband_proto::node_id(&post.envelope))
        .collect();

    let mut served: Vec<NodeId> = Vec::new();
    let mut cursors: Vec<ReaderCursor> = Vec::new();
    let mut pages = 0;
    let mut cursor: Option<ReaderCursor> = None;
    loop {
        let uri = match cursor {
            Some(cursor) => format!(
                "{board}?after={}:{}&limit=50",
                cursor.seq,
                cursor.node.to_hex()
            ),
            None => format!("{board}?limit=50"),
        };
        let response = client.get(&uri, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            BOARD_CACHE_CONTROL
        );
        let etag = header_of(&response, header::ETAG);
        // A follow-up revalidation is a `304` on the very same URL — the short TTL
        // costs a conditional request, not a transfer (`REQ-RDR-09`).
        assert_eq!(
            client.get(&uri, Some(&etag)).await.status(),
            StatusCode::NOT_MODIFIED
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let page: BoardPage = canonical_decode(&bytes).expect("canonical page");
        assert!(page.entries.len() <= MAX_PAGE_POSTS as usize);

        // A resumed page starts strictly *below* the cursor that requested it. Under
        // the ascending order this replaces, it would start above it — so this is
        // the assertion that pins the direction the RFC requires.
        if let Some(after) = cursor {
            let first = page
                .entries
                .first()
                .expect("a resumed page is non-empty while next was set");
            assert!(
                (
                    store
                        .cursor_of(fixture.space, first.node)
                        .await
                        .unwrap()
                        .seq,
                    first.node
                ) < (after.seq, after.node),
                "a resumed page must start below its cursor"
            );
        }

        // Replaying the same cursor against unchanged state is byte-identical.
        let replay = get(&app, &uri, None).await;
        let replay_bytes = replay.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(replay_bytes.to_vec(), bytes.to_vec(), "replay is stable");

        for entry in &page.entries {
            served.push(entry.node);
        }
        pages += 1;
        match page.next {
            Some(next) => {
                assert_eq!(
                    page.entries.len(),
                    MAX_PAGE_POSTS as usize,
                    "only a full page has next"
                );
                // `next` must name the last entry of the page it closes.
                assert_eq!(
                    next.node,
                    *served.last().expect("the page had entries"),
                    "next is the page's own resume point"
                );
                cursors.push(next);
                cursor = Some(next);
            },
            None => break,
        }
    }
    // 500 posts at 50 a page is `ceil(500 / 50) = 10` pages, which is the term
    // `REQ-RDR-01` pins. The board is exactly the RFC's composition; the rotation
    // is a *later* event a test performs (see `every_entry_authorship_…`), not two
    // extra entries that would move this arithmetic.
    assert_eq!(fixture.posts.len(), fixture::POSTS);
    assert_eq!(fixture::POSTS, 500);
    let expected_pages = expected.len().div_ceil(MAX_PAGE_POSTS as usize);
    assert_eq!(pages, expected_pages);
    assert_eq!(pages, 10, "500 posts at 50 a page is ten pages");
    assert_eq!(served.len(), expected.len());
    let distinct: BTreeSet<NodeId> = served.iter().copied().collect();
    assert_eq!(
        distinct.len(),
        expected.len(),
        "no entry repeats across pages"
    );
    // **The direction, exactly.** Every post once, newest first, which is what
    // "strictly descending" means for a board whose order is known.
    assert_eq!(
        served, expected,
        "the served board is the stream in strictly descending order"
    );
    // Cursors descend strictly, too: each is the previous page's last entry.
    for pair in cursors.windows(2) {
        assert!(
            (pair[1].seq, pair[1].node) < (pair[0].seq, pair[0].node),
            "each cursor is strictly below the last"
        );
    }

    // ---- The request budget, counted rather than computed ----
    //
    // `REQ-RDR-01` is a claim about *requests a reader makes*, so it is asserted by
    // a client that counts them. Asserting `request_budget(500, 38) == 50` would
    // only re-check the RFC's own arithmetic, and would pass against a Hub that
    // fanned out per post.
    assert_eq!(
        fixture::distinct_authors_of(&fixture.posts).len(),
        38,
        "the board has 38 distinct authors"
    );

    // Cold: one index read, every page, one policy read, and exactly one key-log
    // fetch per distinct author — the `d` term, and the only term that depends on
    // *who* wrote. `REQ-RDR-01` writes that budget as
    // `ceil(n/limit) + 2 + d` and spells out the two: one board index and one
    // policy. So the test takes the index as its own request, not as page one.
    let cold = Counting::new(&app);
    // RFC 008 §4.1.1's `/board` row is "index + first page of posts per topic", and
    // `REQ-RDR-01` counts the index separately from the pages, so it is read once
    // here and its topic index is asserted to be present (`REQ-RDR-08`).
    let index: BoardPage = cold.body(&board).await;
    assert_eq!(
        cold.count(),
        1,
        "the index is one request, not the first page plus a header"
    );
    assert!(!index.topics.is_empty(), "the index carries the topic list");
    let (cold_pages, authors) = cold.walk_board(&board).await;
    // The policy read `REQ-RDR-01` counts as one of the `+ 2`, taken once.
    let _: BoardPolicy = cold
        .body(&format!("/v1/spaces/{}/policy", fixture.space.to_hex()))
        .await;
    let evidence: Vec<(passband_proto::PrincipalId, u64)> =
        cold.known_evidence().iter().copied().collect();
    assert_eq!(cold_pages, expected_pages);
    assert_eq!(authors.len(), 38, "every author appears on the board");
    assert_eq!(
        evidence.len(),
        authors.len(),
        "one key-log fetch per author, never one per post"
    );
    // The concrete total the RFC states for this fixture: 10 pages + 1 index +
    // 1 policy + 38 evidence = 50 cold.
    assert_eq!(
        cold.count(),
        1 + expected_pages + 1 + authors.len(),
        "cold: 1 index + {expected_pages} pages + 1 policy + {} key logs",
        authors.len()
    );
    assert_eq!(cold.count(), 50, "RFC 008 §4.1.1's cold figure is 50");
    assert_eq!(
        fixture::request_budget(fixture.posts.len(), authors.len()),
        cold.count(),
        "the counted total is the budget the contract states"
    );

    // Warm: a second client that **already holds the cold evidence** — the same
    // `(principal, head)` set the cold walk fetched, not an empty cache. The
    // index, the pages and the policy are the only requests; nothing is
    // re-fetched per author.
    let warm = Counting::with_evidence(&app, evidence.iter().copied());
    let _: BoardPage = warm.body(&board).await;
    let (warm_pages, warm_authors) = warm.walk_board(&board).await;
    let _: BoardPolicy = warm
        .body(&format!("/v1/spaces/{}/policy", fixture.space.to_hex()))
        .await;
    assert_eq!(warm_pages, expected_pages);
    assert_eq!(warm_authors.len(), 38);
    assert_eq!(
        warm.count(),
        1 + expected_pages + 1,
        "warm: 1 index + {expected_pages} pages + 1 policy, with no key-log fetch"
    );
    assert_eq!(warm.count(), 12, "RFC 008 §4.1.1's warm figure is 12");
    assert_eq!(
        fixture::warm_request_budget(fixture.posts.len()),
        warm.count()
    );
    assert_eq!(
        warm.known_evidence().len(),
        evidence.len(),
        "warm reused the cold evidence set instead of fetching anything new"
    );
    assert!(
        warm.count() < cold.count(),
        "the per-author term is what caching evidence removes"
    );

    // Evidence is deduplicated by author, so one key-log fetch serves every post
    // that author wrote on the page.
    let page: BoardPage = body(get(&app, &format!("{board}?limit=50"), None).await).await;
    let mut principals: Vec<_> = page.evidence.iter().map(|e| e.principal).collect();
    let before = principals.len();
    principals.sort_unstable();
    principals.dedup();
    assert_eq!(
        principals.len(),
        before,
        "evidence is deduplicated by author"
    );
    assert!(before <= 38, "one name per author at most");
}
// r[verify req-rdr-02+3]
#[sqlx::test(migrations = false)]
async fn every_entry_authorship_verifies_from_evidence(pool: PgPool) {
    let (store, fixture) = before_rotation(&pool).await;
    let app = app(&store);

    let board = format!("/v1/spaces/{}/board?limit=50", fixture.space.to_hex());
    let rotating = fixture.rotating().unwrap();
    let old: BoardPage = body(get(&app, &board, None).await).await;
    assert!(
        old.entries
            .iter()
            .any(|entry| entry.node == fixture.pre_rotation)
    );
    let old_ref = old
        .evidence
        .iter()
        .find(|item| item.principal == rotating.id)
        .unwrap();
    assert_eq!(old_ref.head_log_seq, rotating.head());
    let old_uri = format!(
        "/v1/keylogs/{}/{}",
        old_ref.principal.to_hex(),
        old_ref.head_log_seq
    );
    let old_response = get(&app, &old_uri, None).await;
    assert_eq!(old_response.status(), StatusCode::OK);
    let old_bytes = old_response.into_body().collect().await.unwrap().to_bytes();
    let future_uri = format!(
        "/v1/keylogs/{}/{}",
        rotating.id.to_hex(),
        rotating.rotated_head().unwrap()
    );
    assert_eq!(
        get(&app, &future_uri, None).await.status(),
        StatusCode::NOT_FOUND
    );
    finish_rotation(&store, fixture).await;
    assert_eq!(
        store.key_log_head(rotating.id).await.unwrap(),
        rotating.rotated_head()
    );
    let old_again = get(&app, &old_uri, None).await;
    assert_eq!(
        old_again.into_body().collect().await.unwrap().to_bytes(),
        old_bytes
    );
    let rotated = fixture.posts.last().unwrap();
    assert_eq!(rotated.envelope.device_seq, fixture::THIRD_DEVICE_SEQ);

    // Every entry's signature verifies via `/v1/keylogs/{principal}/{head}`
    // replay, for the whole board.
    let mut verified = 0;
    let mut cursor: Option<ReaderCursor> = None;
    let mut evidence_seen = std::collections::BTreeMap::new();
    loop {
        let uri = cursor.map_or_else(
            || board.clone(),
            |after| format!("{board}&after={}:{}", after.seq, after.node.to_hex()),
        );
        let page: BoardPage = body(get(&app, &uri, None).await).await;
        if cursor.is_none() {
            let first = &page.entries[0];
            assert_eq!(first.node, passband_proto::node_id(&rotated.envelope));
            assert_eq!(
                canonical_decode::<passband_proto::WireNode>(&first.wire_node).unwrap(),
                *rotated
            );
            let reference = page
                .evidence
                .iter()
                .find(|item| item.principal == rotating.id)
                .unwrap();
            assert_eq!(Some(reference.head_log_seq), rotating.rotated_head());
        }
        for reference in &page.evidence {
            let key = (reference.principal, reference.head_log_seq);
            if evidence_seen.contains_key(&key) {
                continue;
            }
            let uri = format!(
                "/v1/keylogs/{}/{}",
                reference.principal.to_hex(),
                reference.head_log_seq
            );
            let response = get(&app, &uri, None).await;
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let evidence: AuthorEvidence = body(response).await;
            assert_eq!(evidence.principal, reference.principal);
            assert_eq!(evidence.head_log_seq, reference.head_log_seq);
            // The served evidence is exactly a replayable `PrincipalKeyLog`.
            let log = passband_proto::PrincipalKeyLog::new(evidence.entries.clone())
                .expect("well formed");
            let state = passband_crypto::replay_key_log(&log).expect("the log replays");
            assert_eq!(state.principal_id(), reference.principal);
            evidence_seen.insert(key, state);
        }
        for entry in &page.entries {
            let wire: passband_proto::WireNode =
                canonical_decode(&entry.wire_node).expect("canonical WireNode");
            assert_eq!(
                passband_proto::node_id(&wire.envelope),
                entry.node,
                "wire_node hashes to its NodeId"
            );
            // A purged entry has no payload but still verifies (REQ-RDR-05).
            wire.verify_payload().expect("payload commitment holds");
            let reference = page
                .evidence
                .iter()
                .find(|e| e.principal == wire.envelope.author)
                .expect("the page names its author's evidence");
            let state = &evidence_seen[&(reference.principal, reference.head_log_seq)];
            let device = passband_crypto::DeviceResolver::device(
                state,
                &wire.envelope.author,
                wire.envelope.device_seq,
            )
            .expect("the device is issued");
            passband_crypto::verify_signature(
                passband_proto::SignatureContext::Node,
                &entry.node.0,
                &device.signer.ed25519,
                device.signer.ml_dsa_65.as_deref(),
                &wire.envelope.signature,
            )
            .expect("passband:v1:node verifies from public evidence");
            verified += 1;
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(
        verified,
        fixture::POSTS,
        "every served post verifies from evidence"
    );

    // A tampered `device_seq` is rejected. `NodeId` covers the envelope *without*
    // its signature, so tampering moves the id: the stored entry can no longer be
    // named by the id it was served under, and the old signature no longer covers
    // the new preimage.
    let sample = &fixture.posts[20];
    let id = passband_proto::node_id(&sample.envelope);
    let mut tampered: passband_proto::Node = sample.envelope.clone();
    tampered.device_seq = 99;
    assert_ne!(passband_proto::node_id(&tampered), id);
    let author = fixture
        .authors
        .iter()
        .find(|author| author.id == sample.envelope.author)
        .expect("fixture author");
    let device =
        passband_crypto::DeviceResolver::device(&author.state, &author.id, fixture::DEVICE_SEQ)
            .expect("issued");
    assert!(
        passband_crypto::verify_signature(
            passband_proto::SignatureContext::Node,
            &passband_proto::node_id(&tampered).0,
            &device.signer.ed25519,
            None,
            &sample.envelope.signature,
        )
        .is_err(),
        "a record whose device_seq was tampered cannot present its old signature"
    );

    // A revoked device is rejected at a timestamp after its revocation.
    let revoked_author = fixture
        .authors
        .iter()
        .find(|author| author.revoked.is_some())
        .expect("one principal has a revoked device");
    let revoked_seq = revoked_author.revoked.expect("some device");
    let record = passband_crypto::DeviceResolver::device(
        &revoked_author.state,
        &revoked_author.id,
        revoked_seq,
    )
    .expect("the device is still known");
    let revoked_at = record.revoked_at_ms.expect("it is revoked");
    assert!(
        passband_crypto::authorize_device_at(
            &revoked_author.state,
            &passband_crypto::NoAdmissionEvidence,
            revoked_author.id,
            revoked_seq,
            revoked_at,
        )
        .is_err(),
        "a revoked device cannot sign at or after its revocation"
    );

    // A truncated key log cannot resolve the signing device, which is the failure
    // a reader sees on an incomplete chain.
    let full: AuthorEvidence = canonical_decode(&old_bytes).unwrap();
    let truncated = passband_proto::AuthorEvidence {
        principal: full.principal,
        head_log_seq: full.head_log_seq,
        entries: full.entries[..1].to_vec(),
    };
    let log = passband_proto::PrincipalKeyLog::new(truncated.entries).unwrap();
    let state = passband_crypto::replay_key_log(&log).unwrap();
    assert!(
        passband_crypto::DeviceResolver::device(&state, &full.principal, fixture::DEVICE_SEQ)
            .is_none(),
        "a Genesis-only log cannot resolve the signing device"
    );
}
// r[verify req-rdr-03]
#[sqlx::test(migrations = false)]
async fn advisory_fields_are_not_verified(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let reader = Reader::new(store.clone());

    // A `BoardEntry` has `advisory_reply_count` and nothing that claims a
    // verification mark. The type is the enforcement: there is no "verified"
    // field to set.
    let page = reader
        .board_page(
            fixture.space,
            &PageQuery {
                topic: None,
                after: None,
                limit: 10,
            },
        )
        .await
        .unwrap();
    let entry: &BoardEntry = &page.entries[0];
    assert!(
        entry.advisory_reply_count.is_some(),
        "the Hub does compute the aggregate"
    );

    // The advisory value never travels inside the signed bytes, so a reader that
    // shows it cannot have got it from the signature: a `Node` envelope carries
    // exactly the ten or eleven keys of its map, and none of them is a reply
    // count.
    let wire: passband_proto::WireNode = canonical_decode(&entry.wire_node).unwrap();
    let signed = canonical_cbor(&wire);
    assert!(
        !signed.is_empty(),
        "the signed bytes exist, so the advisory value sits beside them"
    );
    assert_eq!(
        wire.envelope.payload_digest,
        passband_proto::payload_digest(wire.payload.as_deref().unwrap_or_default()),
        "the envelope commits only to the payload"
    );

    // `rhythm` is advisory too, and the response carries the *inputs* only: there
    // is no score field to mistake for a verdict.
    for topic in &page.topics {
        assert_eq!(topic.rhythm.window, RhythmWindow::AllGaps);
        assert_eq!(topic.rhythm.basis, RhythmBasis::AuthorClamped);
    }

    // A Hub that lies about the advisory count cannot produce a different
    // signature: the two are independent by construction.
    let mut lying = entry.clone();
    lying.advisory_reply_count = Some(u32::MAX);
    assert_eq!(
        lying.node, entry.node,
        "a tampered advisory value changes no verified bytes"
    );
    assert_eq!(
        passband_hub::reader::entry_matches_node(&lying),
        passband_hub::reader::entry_matches_node(entry)
    );
}

// r[verify req-rdr-04]
#[sqlx::test(migrations = false)]
async fn merge_and_causal_order(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let reader = Reader::new(store.clone());

    // The merge entry carries both parents and its served home topic.
    let state = store.space_state(fixture.space).await.unwrap();
    let ownership = passband_dag::ownership::resolve(&state);
    let served_home = ownership
        .home_of(&fixture.merge)
        .expect("the merge is placed");

    let entries = page_entries(&reader, fixture.space).await;
    let merge = entries
        .iter()
        .find(|entry| entry.node == fixture.merge)
        .expect("the merge is on the board");
    let wire: passband_proto::WireNode = canonical_decode(&merge.wire_node).unwrap();
    assert_eq!(wire.envelope.parents.len(), 2, "a merge has two parents");
    assert_eq!(
        wire.envelope.parents,
        vec![fixture.merge_parents.0, fixture.merge_parents.1]
    );
    assert_eq!(merge.home_topic, served_home);

    // A reader that recomputes ownership gets the Hub's `home_topic`, for every
    // entry on the board.
    for entry in &entries {
        assert_eq!(Some(entry.home_topic), ownership.home_of(&entry.node));
    }

    // Thread renders parents before children, for the merge's own permalink.
    let thread: ThreadView = body(
        get(
            &app,
            &format!(
                "/v1/spaces/{}/threads/{}",
                fixture.space.to_hex(),
                fixture.merge.to_hex()
            ),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(thread.root, fixture.merge);
    // The permalink's causal chain is bounded by `MAX_THREAD_DEPTH`, so one deep
    // reply cannot unbound the response.
    assert!(
        thread.ancestors.len() <= passband_proto::MAX_THREAD_DEPTH,
        "capped at MAX_THREAD_DEPTH"
    );
    for (index, ancestor) in thread.ancestors.iter().enumerate() {
        let wire: passband_proto::WireNode = canonical_decode(&ancestor.wire_node).unwrap();
        // Every ancestor's parents precede it in the chain.
        for parent in &wire.envelope.parents {
            if let Some(position) = thread
                .ancestors
                .iter()
                .position(|candidate| candidate.node == *parent)
            {
                assert!(
                    position < index,
                    "parents are emitted before their children"
                );
            }
        }
    }
    // At least the merge's first parent is on the chain.
    assert!(
        thread
            .ancestors
            .iter()
            .any(|ancestor| ancestor.node == fixture.merge_parents.0),
        "the merge's first parent is its nearest ancestor"
    );

    // ---- `replies` is the node's *descendants*, not its whole topic ----
    //
    // This is the assertion the previous round got wrong: it only checked
    // `thread.replies.topic`, which a whole-topic page satisfies. A reply set has
    // to be derived from the graph, so the expected set is computed here from the
    // stored edges and compared by membership.
    let descendants = expected_descendants(&state, fixture.merge);
    assert!(
        !descendants.is_empty(),
        "the merge is a leaf of its chain only if it has no children; the fixture \
         appends later posts onto its topic, so it must have one"
    );
    let served: Vec<NodeId> = thread.replies.entries.iter().map(|e| e.node).collect();
    for id in &served {
        assert!(
            descendants.contains(id),
            "{} is not a descendant of the merge, so it must not appear as a reply",
            id.to_hex()
        );
    }
    // The root itself, its ancestors, and same-topic-but-unrelated posts are all
    // excluded. Each of those would appear in a whole-topic page, so asserting
    // their absence is what distinguishes the two implementations.
    assert!(
        !served.contains(&fixture.merge),
        "the root is not one of its own replies"
    );
    for ancestor in &thread.ancestors {
        assert!(
            !served.contains(&ancestor.node),
            "an ancestor must not be served as a reply"
        );
    }
    // A same-topic post that is *not* a descendant: for the merge's own thread
    // there is none, because its topic is a linear chain and every earlier post is
    // an ancestor. So exclusion is exercised from a topic root instead, which is
    // where unrelated same-Space posts really do exist.
    let topic_root = passband_proto::node_id(&fixture.posts[0].envelope);
    let root_thread: ThreadView = body(
        get(
            &app,
            &format!(
                "/v1/spaces/{}/threads/{}",
                fixture.space.to_hex(),
                topic_root.to_hex()
            ),
            None,
        )
        .await,
    )
    .await;
    let root_descendants = expected_descendants(&state, topic_root);
    let root_served: Vec<NodeId> = root_thread.replies.entries.iter().map(|e| e.node).collect();
    for id in &root_served {
        assert!(
            root_descendants.contains(id),
            "{} is not a descendant of the topic root",
            id.to_hex()
        );
    }
    // The other two topics' roots are unrelated work in the same Space, and a
    // whole-topic page would have served them (they share the Space, and one of them
    // is an ancestor of the merge).
    for other in [
        passband_proto::node_id(&fixture.posts[1].envelope),
        passband_proto::node_id(&fixture.posts[2].envelope),
    ] {
        assert!(
            !root_served.contains(&other),
            "{} belongs to another topic and must not be a reply",
            other.to_hex()
        );
    }
    // An ancestor of the merge that lives in the merge's own topic: post 171 is
    // above the merge in the chain, and must not appear as a reply of the topic
    // root's thread (it is a descendant there, so use the merge thread instead to
    // prove ancestry alone is never enough).
    assert!(
        !served.contains(&topic_root) || topic_root == fixture.merge,
        "the topic root is an ancestor of the merge, never one of its replies"
    );

    // The chain is a real chain: for each served reply, at least one ancestor of
    // it is served too or is the root, so nothing is orphaned in the response.
    for id in &served {
        let mut reachable = false;
        let mut pending = vec![*id];
        while let Some(current) = pending.pop() {
            let Some(header) = state.nodes.get(&current) else {
                continue;
            };
            for parent in &header.parents {
                if *parent == fixture.merge {
                    reachable = true;
                }
                pending.push(*parent);
            }
        }
        assert!(
            reachable,
            "{} is served as a reply but its chain never reaches the root",
            id.to_hex()
        );
    }
}

// r[verify req-rdr-05+2]
#[sqlx::test(migrations = false)]
async fn purged_payload_keeps_its_place(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let reader = Reader::new(store.clone());

    // The purged entry serves `payload: null`, verifies, and keeps its position.
    let entry = page_entries(&reader, fixture.space)
        .await
        .into_iter()
        .find(|entry| entry.node == fixture.purged)
        .expect("the purged entry is still on the board");
    assert_eq!(entry.payload_state, PayloadState::Purged);
    let wire: passband_proto::WireNode = canonical_decode(&entry.wire_node).unwrap();
    assert!(wire.payload.is_none(), "payload: null");
    wire.verify_payload().expect("a purged node still commits");
    assert_eq!(passband_proto::node_id(&wire.envelope), fixture.purged);

    // Its causal role survives: the parents it named are unchanged, and no
    // placeholder prose is substituted.
    let original = fixture
        .posts
        .iter()
        .find(|post| passband_proto::node_id(&post.envelope) == fixture.purged)
        .expect("the fixture built it");
    assert_eq!(wire.envelope.parents, original.envelope.parents);
    assert!(wire.payload.is_none());

    // The thread keeps its position and causal role.
    let thread: ThreadView = body(
        get(
            &app,
            &format!(
                "/v1/spaces/{}/threads/{}",
                fixture.space.to_hex(),
                fixture.purged.to_hex()
            ),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(thread.root, fixture.purged);
    assert!(
        !thread.ancestors.is_empty(),
        "the ancestor chain survives the purge"
    );
    assert!(
        thread.ancestors.len() <= passband_proto::MAX_THREAD_DEPTH,
        "the chain is capped at MAX_THREAD_DEPTH"
    );
    assert!(
        thread
            .ancestors
            .iter()
            .all(|ancestor| ancestor.node != fixture.purged),
        "the root is not its own ancestor"
    );

    // A purge after a cached read is visible within `max-age`: the payload URL's
    // ETag changes, and the new body is the purged form.
    let live = fixture
        .posts
        .iter()
        .map(|post| passband_proto::node_id(&post.envelope))
        .find(|id| *id != fixture.purged)
        .expect("another node exists");
    let uri = format!("/v1/nodes/{}", live.to_hex());
    let before = get(&app, &uri, None).await;
    assert_eq!(before.status(), StatusCode::OK);
    assert_eq!(
        before.headers()[header::CACHE_CONTROL],
        PURGEABLE_CACHE_CONTROL,
        "a payload-bearing node is never immutable"
    );
    let old_etag = header_of(&before, header::ETAG);
    store
        .purge_payload(live, PurgeReason::LegalTakedown)
        .await
        .unwrap();
    let after = get(&app, &uri, Some(&old_etag)).await;
    assert_eq!(
        after.status(),
        StatusCode::OK,
        "the old ETag no longer matches, so the purge is visible"
    );
    assert_eq!(
        after.headers()[header::CACHE_CONTROL],
        PURGEABLE_CACHE_CONTROL,
        "the full-node URL stays revalidating after a purge (RFC 008 §4.1.1, REQ-RDR-09); only /envelope is immutable"
    );
    let purged: passband_proto::WireNode = body(after).await;
    assert!(purged.payload.is_none());

    // The envelope URL was already immutable and still is.
    let envelope = get(&app, &format!("{uri}/envelope"), None).await;
    assert_eq!(
        envelope.headers()[header::CACHE_CONTROL],
        IMMUTABLE_CACHE_CONTROL
    );
}
// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn labels_honor_and_fail_closed(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let labels_uri = format!("/v1/spaces/{}/labels?after=0", fixture.space.to_hex());

    // The feed serves whole signed records, not resolved severities.
    let feed: LabelFeed = body(get(&app, &labels_uri, None).await).await;
    assert_eq!(feed.space, fixture.space);
    assert_eq!(
        feed.entries.len(),
        fixture::LABELS,
        "every admitted label is on the feed"
    );
    for entry in &feed.entries {
        // Each record carries its own signature, and the digest a reader recomputes
        // is the one the signature covers — not a copy of itself.
        let recomputed: [u8; 32] = blake3::hash(&entry.label.unsigned_cbor()).into();
        assert_eq!(
            recomputed,
            entry.label.label_digest(),
            "the served record's digest is recomputable from its own bytes"
        );
        assert!(!entry.label.code.is_empty());
        // The feed is a feed of records: the severity is on the record, and nothing
        // on the wire claims a resolved answer.
        assert!(
            entry.label.severity != passband_proto::LabelSeverity::Inform
                || entry.label.code == "informative"
                || entry.label.code == "context",
            "a severity rides on the record that asserted it"
        );
    }
    // Resume is on the Space's own `seq`: `after = seq` returns only newer labels.
    let last = feed.entries.last().expect("a label").seq;
    let resumed: LabelFeed = body(
        get(
            &app,
            &format!("/v1/spaces/{}/labels?after={last}", fixture.space.to_hex()),
            None,
        )
        .await,
    )
    .await;
    assert!(
        resumed.entries.is_empty(),
        "after the last label, nothing is newer"
    );
    // ...and resuming from a mid-feed position returns exactly the tail, which is
    // what makes the feed resumable rather than restartable.
    let middle = feed.entries[10].seq;
    let tail: LabelFeed = body(
        get(
            &app,
            &format!(
                "/v1/spaces/{}/labels?after={middle}",
                fixture.space.to_hex()
            ),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(
        tail.entries.len(),
        feed.entries.len() - 11,
        "a resumed feed returns exactly what was not yet seen"
    );
    assert!(
        tail.entries.iter().all(|entry| entry.seq > middle),
        "and nothing at or below the resume point"
    );

    // ---- Real verification from the *served* records and served evidence ----
    //
    // A reader holds only what it fetched over HTTP: the `LabelFeed` bytes and
    // the key logs for the labelers. It replays each served key log into a
    // device table, verifies each served label against it, then layers the
    // verified records. Nothing below touches `store.device_table()` or
    // `fixture.labels_for(...)` — every outcome comes from the served bytes.
    let now = fixture::T0 + 1_000_000;
    let labelers: BTreeSet<_> = feed
        .entries
        .iter()
        .map(|entry| entry.label.labeler)
        .collect();
    // HTTP-only discovery: the guest reads heads from the served `LabelFeed`
    // itself, never from `store.key_log_head`. Every labeler must be named or
    // the reference-only guest below could not verify its records.
    let refs = feed_refs(&feed);
    for labeler in &labelers {
        assert!(
            refs.iter().any(|(principal, _)| principal == labeler),
            "the served label feed must name every labeler's evidence"
        );
    }
    assert_eq!(
        refs.len(),
        labelers.len(),
        "one evidence reference per distinct labeler, not one per label"
    );
    let served_devices = fetch_named_evidence(&app, &refs).await;

    // Every label on the served feed verifies from served evidence.
    for entry in &feed.entries {
        passband_hub::moderation::verify_from_evidence(&entry.label, &served_devices)
            .unwrap_or_else(|denial| {
                panic!(
                    "served label {} failed verification: {denial:?}",
                    entry.label.code
                )
            });
    }

    // Labels the HTTP feed served for `node`.
    let served_labels_for = |node: NodeId| -> Vec<passband_proto::SignedLabel> {
        feed.entries
            .iter()
            .filter(|entry| matches!(entry.label.target, LabelTarget::Node { id } if id == node))
            .map(|entry| entry.label.clone())
            .collect()
    };

    let hidden_target = fixture.merge;
    let served_labels: Vec<passband_proto::SignedLabel> = served_labels_for(hidden_target);
    assert!(
        !served_labels.is_empty(),
        "the served feed labels the merge, so hiding it is exercisable"
    );
    let moderation = passband_hub::moderation::resolve(&served_labels, &served_devices, now);
    assert_eq!(
        moderation.outcome,
        passband_hub::moderation::RenderOutcome::Hidden,
        "a verified Hide never reaches the render tree"
    );
    assert_eq!(
        moderation.strongest(),
        Some(passband_proto::LabelSeverity::Hide),
        "and the outcome names the severity that produced it"
    );
    for label in &moderation.applied {
        passband_hub::moderation::verify_from_evidence(label, &served_devices)
            .expect("every applied label verifies from served evidence");
    }

    // `Blur` and `Collapse` surface as their severities, not as a Hide. The
    // targets are read off the *served* feed, not the fixture.
    let blurred = feed
        .entries
        .iter()
        .find(|entry| {
            entry.label.severity == passband_proto::LabelSeverity::Blur
                && entry.label.expires_at_ms.is_none()
                && !entry.label.neg
        })
        .expect("a live Blur is served");
    let target = match blurred.label.target {
        LabelTarget::Node { id } => id,
        _ => panic!("the feed labels nodes"),
    };
    let outcome =
        passband_hub::moderation::resolve(&served_labels_for(target), &served_devices, now);
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Blurred
    );
    let collapsed = feed
        .entries
        .iter()
        .find(|entry| entry.label.severity == passband_proto::LabelSeverity::Collapse)
        .expect("a Collapse is served");
    let target = match collapsed.label.target {
        LabelTarget::Node { id } => id,
        _ => panic!("the feed labels nodes"),
    };
    let outcome =
        passband_hub::moderation::resolve(&served_labels_for(target), &served_devices, now);
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Collapsed
    );

    // Layering: newest `issued_at_ms` per `(labeler, target, code)` wins; `neg`
    // withdraws; expiry drops. The fixture's withdrawn `Warn` must not apply.
    let retracted = feed
        .entries
        .iter()
        .find(|entry| entry.label.neg)
        .expect("a retracted label is served");
    let target = match retracted.label.target.clone() {
        LabelTarget::Node { id } => id,
        _ => panic!("the feed labels nodes"),
    };
    let (outcome, dropped) = passband_hub::moderation::resolve_with_denials(
        &served_labels_for(target),
        &served_devices,
        now,
    );
    assert!(
        outcome.applied.is_empty(),
        "a withdrawn label applies nothing: the `neg` superseded it"
    );
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Visible,
        "so the entry renders"
    );
    assert!(
        dropped.is_empty(),
        "both records verified; only layering removed one"
    );

    // An expired `Blur` drops rather than downgrading to something weaker.
    let expired = feed
        .entries
        .iter()
        .find(|entry| {
            entry.label.severity == passband_proto::LabelSeverity::Blur
                && entry
                    .label
                    .expires_at_ms
                    .is_some_and(|expires| expires <= now)
        })
        .expect("an expired label is served");
    let target = match expired.label.target.clone() {
        LabelTarget::Node { id } => id,
        _ => panic!("the feed labels nodes"),
    };
    let outcome =
        passband_hub::moderation::resolve(&served_labels_for(target), &served_devices, now);
    assert!(
        outcome.applied.is_empty(),
        "expiry drops the record rather than keeping a weaker severity"
    );
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Visible
    );

    // Two labelers on one target: the strongest surviving verified severity wins.
    // Append the sealed layering pair through the live write boundary, then read
    // them back off the served feed so the resolution works from served records.
    for entry in &fixture.layering.1 {
        store
            .append_label(fixture.space, &entry.label)
            .await
            .expect("the sealed layering record is admitted");
    }
    let after_last: LabelFeed = body(
        get(
            &app,
            &format!("/v1/spaces/{}/labels?after={last}", fixture.space.to_hex()),
            None,
        )
        .await,
    )
    .await;
    let layered_target = fixture.layering.0;
    let layered: Vec<passband_proto::SignedLabel> = after_last
        .entries
        .iter()
        .filter(
            |entry| matches!(entry.label.target, LabelTarget::Node { id } if id == layered_target),
        )
        .map(|entry| entry.label.clone())
        .collect();
    assert_eq!(layered.len(), 2, "both layering records are served");
    assert!(
        layered
            .iter()
            .any(|label| label.severity == passband_proto::LabelSeverity::Hide)
            && layered
                .iter()
                .any(|label| label.severity == passband_proto::LabelSeverity::Blur),
        "the layered pair is a Hide and a Blur from different labelers"
    );
    assert_eq!(
        layered
            .iter()
            .map(|label| label.labeler)
            .collect::<BTreeSet<_>>()
            .len(),
        2,
        "the pair comes from two distinct labelers"
    );
    let outcome = passband_hub::moderation::resolve(&layered, &served_devices, now);
    assert_eq!(
        outcome.applied.len(),
        2,
        "both labelers' records layer independently"
    );
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Hidden,
        "a verified Hide from one labeler hides the entry a second labeler blurred"
    );

    // ---- The policy authority, both ways, through `/policy` ----
    //
    // With the sealed genesis-anchored chain stored, the head's approvals reach
    // the prior threshold (the genesis keyset, RFC 002 §4), so `/policy` serves
    // `[1, approvals]`. A reader applies community defaults only under `[1]`.
    let policy_uri = format!("/v1/spaces/{}/policy", fixture.space.to_hex());
    let policy: BoardPolicy = body(get(&app, &policy_uri, None).await).await;
    assert_eq!(policy.space, fixture.space);
    assert_eq!(
        policy.governance_head,
        passband_proto::node_id(&fixture.policy_signed.0.envelope)
    );
    match &policy.authority {
        passband_proto::PolicyAuthority::StewardSigned { approvals } => {
            assert_eq!(approvals.len(), 1, "the head's quorum approvals are served");
            let sealed: Vec<_> = fixture::approvals(&fixture.policy_signed.1)
                .into_iter()
                .cloned()
                .collect();
            assert_eq!(
                approvals, &sealed,
                "the served approvals are the sealed ones consenting to the head"
            );
            for approval in approvals {
                assert_eq!(
                    approval.governance_node, policy.governance_head,
                    "each approval consents to the served head's exact NodeId"
                );
            }
        },
        passband_proto::PolicyAuthority::Unverified => {
            panic!("a genesis-anchored chain with a quorate head must serve StewardSigned")
        },
    }
    // OQ-RDR-1 is still open: `GovernancePayload` has no default-labeler list, so
    // the document carries none even when it is steward-signed.
    assert!(policy.labelers.is_empty());
    assert!(policy.defaults.is_empty());

    // Fail closed: with the same head but no approvals on the chain, quorum does
    // not verify, so `/policy` serves `[0]` — and a reader applies no community
    // defaults.
    let signed_chain = store.governance_chain(fixture.space).await.unwrap();
    let mut bare_chain = signed_chain.clone();
    bare_chain.last_mut().expect("a head").approvals.clear();
    store
        .store_governance_chain(fixture.space, &bare_chain)
        .await
        .unwrap();
    let unsigned: BoardPolicy = body(get(&app, &policy_uri, None).await).await;
    assert_eq!(
        unsigned.authority,
        passband_proto::PolicyAuthority::Unverified,
        "no verifiable approvals means no community defaults"
    );
    assert!(unsigned.defaults.is_empty());
    assert_eq!(
        passband_hub::moderation::resolve(&[], &served_devices, now).outcome,
        passband_hub::moderation::RenderOutcome::Visible,
        "a policy with authority [0] contributes no severity"
    );
    // Restore the signed chain for anything that follows.
    store
        .store_governance_chain(fixture.space, &signed_chain)
        .await
        .unwrap();

    // ---- A forged label is dropped by the reader, and refused by the Hub ----
    let devices = store.device_table().await.unwrap();
    let mut forged = fixture.labels[0].label.clone();
    forged.code = "forged".to_owned();
    // Replacing the code changes the digest, so the old signature no longer fits.
    assert!(
        matches!(
            admit_label_without_evidence(&forged, &devices),
            Err(LabelDenial::Signature(_))
        ),
        "a forged label is refused"
    );
    // And the *reader* drops it rather than failing the board: one bad label cannot
    // break a page.
    let (outcome, dropped) =
        passband_hub::moderation::resolve_with_denials(&[forged.clone()], &devices, now);
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Visible,
        "a forged Hide cannot hide anything"
    );
    assert_eq!(
        dropped.len(),
        1,
        "and it is reported as dropped, not applied"
    );
    assert!(matches!(dropped[0].1, LabelDenial::Signature(_)));

    // A label naming a device the principal never issued is refused too.
    let mut wrong_device = fixture.labels[0].label.clone();
    wrong_device.labeler_device_seq = 77;
    assert!(matches!(
        admit_label_without_evidence(&wrong_device, &devices),
        Err(LabelDenial::Device(_))
    ));
    let (outcome, dropped) =
        passband_hub::moderation::resolve_with_denials(&[wrong_device], &devices, now);
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Visible
    );
    assert!(matches!(dropped[0].1, LabelDenial::Device(_)));

    // The production write path enforces the same rule: `append_label` verifies, so
    // forged-label protection is not reachable only from a test helper.
    assert!(
        matches!(
            store.append_label(fixture.space, &forged).await,
            Err(passband_hub::store::StoreError::LabelRejected(_))
        ),
        "the Hub's own append boundary refuses a label that does not verify"
    );
    // The *locked* write path is the other door into the same insert, so it must
    // refuse too: otherwise a governance frame holding the lock could store a
    // label no reader would ever apply. This is the door round 1's finding 7 was
    // about — protection that exists only on one call site is not protection.
    let devices = store.device_table().await.expect("the device table loads");
    let mut held = store
        .lock_one(fixture.space, fixture::T0 + 60)
        .await
        .expect("the lock opens");
    assert!(
        matches!(
            held.append_label(&devices, &forged).await,
            Err(passband_hub::store::StoreError::LabelRejected(_))
        ),
        "a locked write refuses a forged label at the same boundary"
    );
    assert!(
        held.append_label(&devices, &fixture.labels[0].label)
            .await
            .is_ok(),
        "and still appends a genuine one under the lock"
    );
    held.commit().await.expect("the held write commits");
    // ...and still accepts a real one, so the check is a gate and not a wall.
    // Sealed, not signed here: the point is that the boundary accepts a *record*,
    // and a signature this test just produced would only prove the test can sign.
    let extra = fixture.extra_label.label.clone();
    assert!(
        store.append_label(fixture.space, &extra).await.is_ok(),
        "a genuine label still appends through the same boundary"
    );
}
// r[verify req-rdr-07]
#[sqlx::test(migrations = false)]
async fn non_public_reads_are_indistinguishable(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);

    // A node that really lives in the unlisted Space, so "hidden" is not "absent".
    let unlisted_node = passband_proto::node_id(&fixture.unlisted[0].envelope);
    let public_node = passband_proto::node_id(&fixture.posts[0].envelope);
    assert_ne!(unlisted_node, public_node);

    let spaces = [
        fixture::UNLISTED_SPACE,
        fixture::E2EE_SPACE,
        SpaceId([0xEE; 32]), // unknown
    ];
    // Every path, for every non-public Space, must be byte-identical.
    let mut observed: Option<Observed> = None;
    for space in spaces {
        for uri in [
            format!("/v1/spaces/{}/board", space.to_hex()),
            format!("/v1/spaces/{}/board?limit=50", space.to_hex()),
            format!(
                "/v1/spaces/{}/threads/{}",
                space.to_hex(),
                public_node.to_hex()
            ),
            format!("/v1/spaces/{}/labels?after=0", space.to_hex()),
            format!("/v1/spaces/{}/policy", space.to_hex()),
        ] {
            let response = get(&app, &uri, None).await;
            let status = response.status().as_u16();
            let headers: Vec<(String, String)> = response
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.to_string(),
                        value.to_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect();
            let body = response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec();
            assert_eq!(status, 404, "{uri}");
            assert!(body.is_empty(), "{uri} has an empty body");
            // No hint headers.
            for (name, _) in &headers {
                assert!(
                    !matches!(name.as_str(), "vary" | "allow" | "www-authenticate"),
                    "{uri} must not carry {name}"
                );
            }
            match &observed {
                None => observed = Some((status, body, headers)),
                Some((want_status, want_body, want_headers)) => {
                    assert_eq!(*want_status, status, "{uri}");
                    assert_eq!(want_body, &body, "{uri}");
                    assert_eq!(want_headers, &headers, "{uri}");
                },
            }
        }
    }

    // The node permalink for a node in a hidden Space is the same 404.
    let hidden = get(&app, &format!("/v1/nodes/{}", unlisted_node.to_hex()), None).await;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        hidden.headers()[header::CACHE_CONTROL],
        BOARD_CACHE_CONTROL,
        "the refusal is the same cacheable 404 as every other"
    );
    // ... and so is its envelope.
    assert_eq!(
        get(
            &app,
            &format!("/v1/nodes/{}/envelope", unlisted_node.to_hex()),
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    // An unparsable identifier answers identically to an absent one.
    for uri in [
        "/v1/spaces/nothex/board".to_owned(),
        "/v1/spaces/nothex/labels".to_owned(),
        "/v1/spaces/nothex/policy".to_owned(),
        "/v1/nodes/nothex".to_owned(),
        "/v1/keylogs/nothex/1".to_owned(),
        format!("/v1/spaces/{}/threads/nothex", fixture.space.to_hex()),
    ] {
        let response = get(&app, &uri, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }

    // A `TopicId` in a public Space that does not exist is the same 404.
    let missing_topic = passband_proto::TopicId::from_bytes([
        0x01, 0x9A, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x7F,
    ]);
    let missing_uri = format!(
        "/v1/spaces/{}/board?topic={}",
        fixture.space.to_hex(),
        missing_topic.to_hex()
    );
    let missing = observe(get(&app, &missing_uri, None).await).await;
    assert_eq!(missing.0, 404);

    // **A malformed topic is the same 404, byte for byte.** This is the case the
    // previous round answered with a `400`: a parse error must not be distinguishable
    // from absence (`REQ-RDR-07`), and a `400` with a different body would tell a
    // guest that `?topic=nothex` is a different kind of thing than a topic that
    // simply does not exist.
    for malformed in [
        "nothex".to_owned(),
        // Right length, wrong case: also a decode failure, also absence.
        "0".repeat(32),
    ] {
        let uri = format!(
            "/v1/spaces/{}/board?topic={malformed}",
            fixture.space.to_hex()
        );
        let observed_malformed = observe(get(&app, &uri, None).await).await;
        assert_eq!(
            observed_malformed, missing,
            "a malformed topic must be byte-identical to an absent one ({uri})"
        );
    }
    // The thread path has the same rule for its query.
    let thread_uri = format!(
        "/v1/spaces/{}/threads/{}?topic=nothex",
        fixture.space.to_hex(),
        public_node.to_hex()
    );
    let observed_thread = observe(get(&app, &thread_uri, None).await).await;
    assert_eq!(
        observed_thread, missing,
        "a malformed topic on a thread is the same 404"
    );

    // **A refusal answers `304` to its own `ETag`.** `REQ-RDR-09` requires a `304`
    // on every Tier 1 path, and a refusal is one: otherwise a CDN edge re-fetches
    // the same empty body forever. The headers of the `304` are the `404`'s, so the
    // refusal stays indistinguishable.
    let refusal_etag = missing
        .2
        .iter()
        .find(|(name, _)| name == "etag")
        .map(|(_, value)| value.clone())
        .expect("a refusal carries an ETag");
    for uri in [
        missing_uri.clone(),
        format!("/v1/spaces/{}/board", fixture::E2EE_SPACE.to_hex()),
        format!("/v1/nodes/{}", "ab".repeat(32)),
        format!("/v1/spaces/{}/labels", fixture::UNLISTED_SPACE.to_hex()),
    ] {
        let response = get(&app, &uri, Some(&refusal_etag)).await;
        assert_eq!(
            response.status(),
            StatusCode::NOT_MODIFIED,
            "{uri} must revalidate a refusal it already served"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            BOARD_CACHE_CONTROL
        );
        assert_eq!(response.headers()[header::ETAG], refusal_etag);
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty(),
            "a 304 carries no body"
        );
    }

    // A label or policy feed for a non-public Space is not served even though its
    // labels would target public nodes — the label set reveals membership.
    for uri in [
        format!(
            "/v1/spaces/{}/labels?after=0",
            fixture::UNLISTED_SPACE.to_hex()
        ),
        format!("/v1/spaces/{}/policy", fixture::E2EE_SPACE.to_hex()),
    ] {
        assert_eq!(get(&app, &uri, None).await.status(), StatusCode::NOT_FOUND);
    }
}

// r[verify req-rdr-08]
#[sqlx::test(migrations = false)]
async fn rhythm_is_advisory_and_typed(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let reader = Reader::new(store.clone());

    let index = reader
        .board_page(
            fixture.space,
            &PageQuery {
                topic: None,
                after: None,
                limit: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(index.topics.len(), 3, "three topics on the board index");
    for topic in &index.topics {
        // `window` and `basis` are both present and explicit.
        assert_eq!(topic.rhythm.window, RhythmWindow::AllGaps);
        // **The basis has to be true, not merely one of the variants.** Every value
        // is `min(authored_at_ms, receipt)` (RFC 001 §4.1), computed from the
        // `received_at` the Hub stores, so `AuthorClamped` is the honest label and
        // `HubReceipt` would be a lie about which clock produced the numbers.
        assert_eq!(
            topic.rhythm.basis,
            RhythmBasis::AuthorClamped,
            "the served rhythm is clamped, and says so"
        );
        // Raw inputs only: no score field exists to read as a verdict.
        assert!(topic.rhythm.gap_count >= 1, "the fixture has gaps");
        assert!(topic.rhythm.log_gap_histogram.is_some());
    }

    // The clamp is real, not a relabel: the fixture's first three posts are authored
    // at `T0`, long in the past, so every clamped value equals the authored value and
    // nothing is presented as though the Hub invented a time. A server that clamped
    // to *receipt* instead (dropping the authored time entirely) would report the
    // import instant here, which is precisely the "imported history reads as a burst"
    // failure RFC 001 §4.1 warns about.
    for topic in &index.topics {
        assert!(
            topic.rhythm.last_authored_ms >= fixture::T0,
            "a clamped time can never precede the authored one"
        );
        assert!(topic.rhythm.median_gap_ms >= 0, "gaps are non-negative");
    }

    // The six-element form decodes; a five-element one is a decode error, not a
    // silent default.
    let valid = {
        let mut e = minicbor::Encoder::new(Vec::new());
        e.array(6).unwrap();
        e.i64(1).unwrap();
        e.i64(1).unwrap();
        e.u32(1).unwrap();
        e.null().unwrap();
        e.array(1).unwrap().u8(0).unwrap();
        e.array(1).unwrap().u8(1).unwrap();
        e.into_writer()
    };
    assert!(
        passband_proto::canonical_decode::<passband_proto::TopicRhythm>(&valid).is_ok(),
        "the six-element form decodes"
    );
    let short = {
        let mut e = minicbor::Encoder::new(Vec::new());
        e.array(5).unwrap();
        e.i64(1).unwrap();
        e.i64(1).unwrap();
        e.u32(1).unwrap();
        e.null().unwrap();
        e.null().unwrap();
        e.into_writer()
    };
    assert!(
        passband_proto::canonical_decode::<passband_proto::TopicRhythm>(&short).is_err(),
        "a wrong-arity rhythm block is a decode error"
    );

    // An unknown `RhythmWindow` or `RhythmBasis` tag is a decode error.
    let unknown_window = {
        let mut e = minicbor::Encoder::new(Vec::new());
        e.array(6).unwrap();
        e.i64(1).unwrap();
        e.i64(1).unwrap();
        e.u32(1).unwrap();
        e.null().unwrap();
        e.array(1).unwrap().u8(9).unwrap();
        e.array(1).unwrap().u8(1).unwrap();
        e.into_writer()
    };
    assert!(
        passband_proto::canonical_decode::<passband_proto::TopicRhythm>(&unknown_window).is_err(),
        "an unknown RhythmWindow tag is a decode error"
    );
    let unknown_basis = {
        let mut e = minicbor::Encoder::new(Vec::new());
        e.array(6).unwrap();
        e.i64(1).unwrap();
        e.i64(1).unwrap();
        e.u32(1).unwrap();
        e.null().unwrap();
        e.array(1).unwrap().u8(0).unwrap();
        e.array(1).unwrap().u8(9).unwrap();
        e.into_writer()
    };
    assert!(
        passband_proto::canonical_decode::<passband_proto::TopicRhythm>(&unknown_basis).is_err(),
        "an unknown RhythmBasis tag is a decode error"
    );

    // A reader never treats it as evidence about a node it verifies: the rhythm
    // block rides on `TopicIndex`, and no `BoardEntry` carries one.
    for entry in page_entries(&reader, fixture.space).await {
        let wire: passband_proto::WireNode = canonical_decode(&entry.wire_node).unwrap();
        let signed = canonical_cbor(&wire);
        for topic in &index.topics {
            let rhythm = canonical_cbor(&topic.rhythm);
            assert!(
                !signed
                    .windows(rhythm.len())
                    .any(|window| window == rhythm.as_slice()),
                "a rhythm block is never inside a signed node"
            );
        }
    }
}

// r[verify req-rdr-09]
#[sqlx::test(migrations = false)]
async fn cache_headers_match_purge_and_moderation(pool: PgPool) {
    let (store, fixture) = before_rotation(&pool).await;
    let app = app(&store);

    let board = format!("/v1/spaces/{}/board", fixture.space.to_hex());
    let page = get(&app, &board, None).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()[header::CACHE_CONTROL], BOARD_CACHE_CONTROL);
    assert_eq!(page.headers()[header::CONTENT_TYPE], "application/cbor");
    let page_etag = header_of(&page, header::ETAG);
    assert_eq!(
        get(&app, &board, Some(&page_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(
        get(&app, &board, Some("*")).await.status(),
        StatusCode::NOT_MODIFIED
    );

    // A thread is short-live too, and 304s.
    let thread_uri = format!(
        "/v1/spaces/{}/threads/{}",
        fixture.space.to_hex(),
        fixture.merge.to_hex()
    );
    let thread = get(&app, &thread_uri, None).await;
    assert_eq!(thread.headers()[header::CACHE_CONTROL], BOARD_CACHE_CONTROL);
    let thread_etag = header_of(&thread, header::ETAG);
    assert_eq!(
        get(&app, &thread_uri, Some(&thread_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );

    // A payload-bearing node is never immutable; the envelope always is.
    let node_id = passband_proto::node_id(&fixture.posts[5].envelope);
    let node = format!("/v1/nodes/{}", node_id.to_hex());
    let live = get(&app, &node, None).await;
    assert_eq!(
        live.headers()[header::CACHE_CONTROL],
        PURGEABLE_CACHE_CONTROL
    );
    assert_ne!(
        live.headers()[header::CACHE_CONTROL],
        IMMUTABLE_CACHE_CONTROL,
        "a payload can be purged, so its URL must revalidate"
    );
    let live_etag = header_of(&live, header::ETAG);
    assert_eq!(
        get(&app, &node, Some(&live_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );
    let envelope = format!("{node}/envelope");
    let envelope_response = get(&app, &envelope, None).await;
    assert_eq!(
        envelope_response.headers()[header::CACHE_CONTROL],
        IMMUTABLE_CACHE_CONTROL
    );
    let envelope_etag = header_of(&envelope_response, header::ETAG);
    assert_eq!(
        get(&app, &envelope, Some(&envelope_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );
    let header_only: passband_proto::WireNode = body(envelope_response).await;
    assert!(header_only.payload.is_none());

    // A new ETag after a purge, and the purge body is the purged form.
    store
        .purge_payload(node_id, PurgeReason::Redaction)
        .await
        .unwrap();
    let purged = get(&app, &node, Some(&live_etag)).await;
    assert_eq!(
        purged.status(),
        StatusCode::OK,
        "the ETag moved with the purge"
    );
    let purged_etag = header_of(&purged, header::ETAG);
    assert_ne!(purged_etag, live_etag);
    assert_eq!(
        purged.headers()[header::CACHE_CONTROL],
        PURGEABLE_CACHE_CONTROL,
        "RFC 008 §4.1.1 calls /v1/nodes/{{node}} revalidating; the immutable copy is /envelope"
    );
    let body_wire: passband_proto::WireNode = body(purged).await;
    assert!(body_wire.payload.is_none());

    // Label TTL is 60 s, and `/labels` 304s.
    let labels_uri = format!("/v1/spaces/{}/labels?after=0", fixture.space.to_hex());
    let labels = get(&app, &labels_uri, None).await;
    assert_eq!(labels.headers()[header::CACHE_CONTROL], LABEL_CACHE_CONTROL);
    assert_eq!(
        labels.headers()[header::CACHE_CONTROL],
        "public, max-age=60, must-revalidate"
    );
    let labels_etag = header_of(&labels, header::ETAG);
    assert_eq!(
        get(&app, &labels_uri, Some(&labels_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );

    // Policy TTL is the same 60 s, and `/policy` 304s.
    let policy_uri = format!("/v1/spaces/{}/policy", fixture.space.to_hex());
    let policy = get(&app, &policy_uri, None).await;
    assert_eq!(policy.headers()[header::CACHE_CONTROL], LABEL_CACHE_CONTROL);
    let policy_etag = header_of(&policy, header::ETAG);
    assert_eq!(
        get(&app, &policy_uri, Some(&policy_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );

    // A key log is served at `/v1/keylogs/{principal}/{head_log_seq}` and is
    // immutable only there. The head is read **first**, then advanced through the
    // store, then read again — the URL-keyed cache argument only means something if
    // the second head is a new representation rather than bytes that were already
    // there.
    let rotating = fixture.rotating().expect("a rotating principal");
    let old_head = rotating.head();
    assert_eq!(old_head, 2, "the stored log ends at the second device");
    let old_uri = format!("/v1/keylogs/{}/{old_head}", rotating.id.to_hex());
    let old_response = get(&app, &old_uri, None).await;
    assert_eq!(old_response.status(), StatusCode::OK);
    assert_eq!(
        old_response.headers()[header::CACHE_CONTROL],
        IMMUTABLE_CACHE_CONTROL,
        "immutability is per head, and the old head is its own URL"
    );
    let old_etag = header_of(&old_response, header::ETAG);
    let old_bytes = old_response.into_body().collect().await.unwrap().to_bytes();
    let old: AuthorEvidence = canonical_decode(&old_bytes).unwrap();
    let old_length = old.entries.len();
    assert_eq!(
        old_length,
        usize::try_from(old_head).unwrap() + 1,
        "a log at head n holds n + 1 entries"
    );
    // Revalidating the old head is a 304 — the short-TTL rule applies to every path
    // (`REQ-RDR-09`), even the ones a cache may keep forever.
    assert_eq!(
        get(&app, &old_uri, Some(&old_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );

    // Advance the stored head for real, then read the new head's URL.
    finish_rotation(&store, fixture).await;
    let head = store
        .key_log_head(rotating.id)
        .await
        .expect("the head reads")
        .expect("a head exists");
    assert_eq!(head, 3, "genesis, two device issues, then the rotation");
    assert_eq!(head, old_head + 1, "the advance added exactly one entry");
    let keylog_uri = format!("/v1/keylogs/{}/{head}", rotating.id.to_hex());
    let keylog = get(&app, &keylog_uri, None).await;
    assert_eq!(keylog.status(), StatusCode::OK);
    assert_eq!(
        keylog.headers()[header::CACHE_CONTROL],
        IMMUTABLE_CACHE_CONTROL
    );
    let keylog_etag = header_of(&keylog, header::ETAG);
    assert_eq!(
        get(&app, &keylog_uri, Some(&keylog_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );
    let served: AuthorEvidence = body(keylog).await;
    assert_eq!(served.head_log_seq, head);
    assert_ne!(keylog_etag, old_etag);
    let old_again = get(&app, &old_uri, None).await;
    assert_eq!(header_of(&old_again, header::ETAG), old_etag);
    assert_eq!(
        old_again.into_body().collect().await.unwrap().to_bytes(),
        old_bytes
    );
    let new_length = served.entries.len();
    assert!(
        new_length > old_length,
        "the new head's URL holds the longer log ({new_length} vs {old_length})"
    );

    // A principal-only key-log URL is not a path this Hub serves at all, so it
    // cannot be marked immutable.
    assert_eq!(
        get(&app, &format!("/v1/keylogs/{}", rotating.id.to_hex()), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    // The board ETag is a function of the board, not of cache state: two reads of
    // unchanged state agree, and the page's entries are what moved it.
    let first: BoardPage = body(get(&app, &board, None).await).await;
    let second: BoardPage = body(get(&app, &board, None).await).await;
    assert_eq!(
        first.entries, second.entries,
        "an unchanged board serves the same entries"
    );
    let current_etag = header_of(&get(&app, &board, None).await, header::ETAG);
    assert_eq!(
        get(&app, &board, Some(&current_etag)).await.status(),
        StatusCode::NOT_MODIFIED,
        "the board 304s against its own current ETag"
    );
    // Purging a node that is **on the first page** moves the page's ETag, because
    // the entry's `wire_node` becomes the purged form. (Descending order means the
    // first page holds the *newest* posts, so this has to pick one of those — the
    // purge of an old post legitimately leaves page 1 byte-identical.)
    let first_page_node = first.entries[0].node;
    let before_etag = header_of(&get(&app, &board, None).await, header::ETAG);
    store
        .purge_payload(first_page_node, PurgeReason::Redaction)
        .await
        .unwrap();
    let after = get(&app, &board, Some(&before_etag)).await;
    assert_eq!(
        after.status(),
        StatusCode::OK,
        "a purge on the first page is visible on the next revalidation"
    );
    assert_ne!(
        header_of(&after, header::ETAG),
        before_etag,
        "the purged entry changed the page's bytes"
    );
}

// r[verify req-rdr-01+3]
#[sqlx::test(migrations = false)]
async fn page_evidence_names_only_the_served_rows(pool: PgPool) {
    // A board whose 51st row (in descending page order) is by a new author:
    // page 1 serves 50 entries all by author A, while the over-fetched 51st row
    // is by author B. `evidence` must name only A — an entry the reader never
    // receives must not cost it a key-log request.
    //
    // Built on a tiny fresh Space so the row composition is exact rather than
    // mined out of the 500-post fixture.
    use passband_hub::store::{PostPlan, RefChanges, VerifiedNamingOp, VerifiedNode};
    let store = passband_hub::store::HubStore::new(pool.clone());
    store.migrate().await.unwrap();

    let author_a = tier1::generator::Author::new(0x41, false, false, false);
    let author_b = tier1::generator::Author::new(0x42, false, false, false);
    let space = SpaceId([0xC7; 32]);
    store
        .create_space(space, passband_proto::SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    for author in [&author_a, &author_b] {
        store
            .store_key_log(&author.state, &author.log)
            .await
            .unwrap();
    }
    let devices = tier1::hub::StoreVerifier::load(&store).await;

    // A helper that admits one `WireNode` through the live Post path.
    async fn admit_post(
        store: &passband_hub::store::HubStore,
        devices: &tier1::hub::StoreVerifier,
        space: SpaceId,
        wire: &passband_proto::WireNode,
    ) -> NodeId {
        let bytes = canonical_cbor(wire);
        let verified = VerifiedNode::verify(&bytes, devices).unwrap();
        let state = store.space_state(space).await.unwrap();
        let admission = passband_hub::layer2::admit(
            &state,
            verified.node_id(),
            wire.envelope.parents.clone(),
            wire.envelope.kind,
            None,
            wire.envelope.authored_at_ms,
        )
        .unwrap();
        let base = store.space_cursor(space).await.unwrap();
        store
            .append_post(
                space,
                &verified,
                PostPlan {
                    base,
                    refs: &admission.refs,
                    create_topic: None,
                },
            )
            .await
            .unwrap();
        verified.node_id()
    }

    // Root post opens the topic (author A).
    let root = author_a.post(
        space,
        0,
        vec![],
        fixture::DEVICE_SEQ,
        fixture::T0,
        "root",
        "root",
    );
    let bytes = canonical_cbor(&root);
    let verified = VerifiedNode::verify(&bytes, &devices).unwrap();
    let root_id = verified.node_id();
    let topic_id = passband_proto::TopicId::from_bytes([
        0x01, 0x9A, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x77,
    ]);
    let create = tier1::generator::create_topic(space, topic_id, root_id, "general", &author_a);
    let create_bytes = canonical_cbor(&create);
    let signed = VerifiedNamingOp::verify(&create_bytes, &devices).unwrap();
    let refs = RefChanges {
        topics: [(
            topic_id,
            Some(passband_proto::Topic {
                topic_id,
                slug: "general".into(),
                default_lens: passband_proto::LensKind::Board,
                original_origin: root_id,
                origins: [root_id].into(),
                leaves: [root_id].into(),
            }),
        )]
        .into(),
        ..Default::default()
    };
    let base = store.space_cursor(space).await.unwrap();
    store
        .append_post(
            space,
            &verified,
            PostPlan {
                base,
                refs: &refs,
                create_topic: Some(&signed),
            },
        )
        .await
        .unwrap();

    // B's reply is **older** (created before the 50 A replies) so descending
    // page order puts the 50 A replies on page 1 and B on the over-fetched
    // 51st row. Ascending seqs: root(1), B(2), A(3..52).
    let b_wire = author_b.post(
        space,
        1,
        vec![root_id],
        fixture::DEVICE_SEQ,
        fixture::T0 + 1,
        "b reply",
        "body",
    );
    let mut parent = admit_post(&store, &devices, space, &b_wire).await;
    for nonce in 2..=51u32 {
        let wire = author_a.post(
            space,
            nonce,
            vec![parent],
            fixture::DEVICE_SEQ,
            fixture::T0 + i64::from(nonce),
            &format!("a {nonce}"),
            "body",
        );
        parent = admit_post(&store, &devices, space, &wire).await;
    }

    let reader = Reader::new(store.clone());
    let first = reader
        .board_page(
            space,
            &PageQuery {
                topic: None,
                after: None,
                limit: 50,
            },
        )
        .await
        .unwrap();
    assert_eq!(first.entries.len(), 50);
    assert!(first.next.is_some(), "there is an over-fetched 51st row");
    let served_authors: BTreeSet<_> = first
        .entries
        .iter()
        .map(|entry| {
            let wire: passband_proto::WireNode = canonical_decode(&entry.wire_node).unwrap();
            wire.envelope.author
        })
        .collect();
    let evidence_authors: BTreeSet<_> = first
        .evidence
        .iter()
        .map(|reference| reference.principal)
        .collect();
    assert_eq!(
        evidence_authors, served_authors,
        "evidence names exactly the authors of the returned entries"
    );
    assert_eq!(served_authors, BTreeSet::from([author_a.id]));
    assert!(
        !evidence_authors.contains(&author_b.id),
        "the over-fetched 51st row's author must not appear in evidence"
    );

    // The next page holds B; now B is among the served entries and its evidence
    // must be present (the root's author A too).
    let second = reader
        .board_page(
            space,
            &PageQuery {
                topic: None,
                after: first.next,
                limit: 50,
            },
        )
        .await
        .unwrap();
    let served_authors: BTreeSet<_> = second
        .entries
        .iter()
        .map(|entry| {
            let wire: passband_proto::WireNode = canonical_decode(&entry.wire_node).unwrap();
            wire.envelope.author
        })
        .collect();
    assert!(
        served_authors.contains(&author_b.id),
        "the 51st row (author B) is now served"
    );
    let evidence_authors: BTreeSet<_> = second
        .evidence
        .iter()
        .map(|reference| reference.principal)
        .collect();
    assert_eq!(
        evidence_authors, served_authors,
        "the second page's evidence names exactly its served authors"
    );
}

// r[verify req-rdr-07]
#[sqlx::test(migrations = false)]
async fn storage_outage_is_503_not_a_cacheable_404(pool: PgPool) {
    // A storage failure must not collapse into the fail-closed `404` refusal:
    // the refusal is a *hiding decision* and is deliberately cacheable, while an
    // outage is neither. Both node paths must surface `503` + `no-store` and
    // never the constant absence ETag.
    let (store, _fixture) = loaded(&pool).await;
    let app = app(&store);
    let node = passband_proto::node_id(&_fixture.posts[5].envelope);
    let node_uri = format!("/v1/nodes/{}", node.to_hex());
    let envelope_uri = format!("{node_uri}/envelope");

    // Healthy baseline: the node serves 200 with a payload-bearing cache policy.
    let baseline = get(&app, &node_uri, None).await;
    assert_eq!(baseline.status(), StatusCode::OK);
    let absence_etag = {
        let missing = get(&app, &format!("/v1/nodes/{}", "ab".repeat(32)), None).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        header_of(&missing, header::ETAG)
    };

    // Inject an outage: make the visibility lookup fail by renaming the table
    // the reader reads (`spaces`), leaving `dag_nodes` (the node's stored bytes)
    // reachable so the failure is specifically the visibility read.
    sqlx::query("ALTER TABLE spaces RENAME TO spaces_unavailable")
        .execute(&pool)
        .await
        .unwrap();

    for uri in [&node_uri, &envelope_uri] {
        let response = get(&app, uri, None).await;
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{uri} must answer 503 during a storage outage"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store",
            "{uri} must not be cached during an outage"
        );
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .len(),
            0,
            "{uri} 503 carries no body"
        );
        // Not the absence ETag: the cache cannot mistake the outage for absence.
        assert_eq!(
            get(&app, uri, Some(&absence_etag)).await.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{uri} must not 304 against the absence ETag during an outage"
        );
    }

    // Restore so the pool's teardown has a clean schema.
    sqlx::query("ALTER TABLE spaces_unavailable RENAME TO spaces")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        get(&app, &node_uri, None).await.status(),
        StatusCode::OK,
        "the same read succeeds once the outage clears"
    );
}

// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn imported_governance_chain_is_what_policy_serves(pool: PgPool) {
    // End to end through the production seeding path: a surviving client's
    // `ImportSeed` carries the genesis anchor and a successor, `accept_import`
    // verifies and stores them, and `/policy` serves `[1, approvals]` derived
    // from that stored chain — not from a fixture loader or a test-built keyset.
    // A seed that fails to reach quorum on the successor leaves `[0]`.
    use common::seed::{Identity, LogVerifier, governance_seed, governance_successor};
    use passband_hub::agents::GrantBook;
    use passband_hub::http::{HttpState, router};
    use passband_hub::seed::{GrantAdmission, NoBlobs, accept_import};
    use passband_hub::version::BuildInfo;
    use passband_proto::{Capability, ImportSeed};

    let store = passband_hub::store::HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    let identity = Identity::new(11);
    let verifier = LogVerifier::new(vec![identity.state.clone()]);
    let genesis = governance_seed(&identity);
    let space = genesis.space;
    store
        .create_space(space, passband_proto::SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let (successor, approval) = governance_successor(&identity, &genesis);
    let successor_id = passband_proto::node_id(&successor.envelope);

    let mut book = GrantBook::new(space, [identity.id()]);
    book.admit(
        common::capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            space,
            &[Capability::Post, Capability::ManageCapabilities],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        common::T0 + 10,
    )
    .unwrap();
    let authors = common::Authors(Default::default());
    let admission = GrantAdmission::new(&book, &authors, common::T0 + 1_000);

    // Unquorate successor first: the genesis anchor is stored, but no in-space
    // governance node reaches quorum, so no head installs and `/policy` has
    // nothing verified to serve — the fail-closed 404.
    let unquorate = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![identity.log().clone()],
        records: vec![genesis.approvals[0].clone()],
        governance_nodes: vec![genesis.nodes[0].clone(), successor.clone()],
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &unquorate, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(outcome.governance_chain, vec![genesis.genesis]);
    assert_eq!(
        outcome.governance_head, None,
        "no in-space governance node reached quorum"
    );
    let http = router(HttpState {
        store: store.clone(),
        build: BuildInfo {
            version: "test",
            commit: "0".repeat(40),
        },
        source: None,
    });
    let policy_uri = format!("/v1/spaces/{}/policy", space.to_hex());
    assert_eq!(
        get(&http, &policy_uri, None).await.status(),
        StatusCode::NOT_FOUND,
        "no verified head means no policy document"
    );

    // Now the same successor with its approval reaches quorum against the
    // genesis keyset, and the stored chain is served as [1, approvals].
    let quorate = ImportSeed {
        records: vec![genesis.approvals[0].clone(), approval],
        ..unquorate
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &quorate, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(
        outcome.governance_head,
        Some(successor_id),
        "the quorate successor installs as head: {outcome:?}"
    );
    let policy: BoardPolicy = body(get(&http, &policy_uri, None).await).await;
    assert_eq!(policy.governance_head, successor_id);
    match policy.authority {
        passband_proto::PolicyAuthority::StewardSigned { approvals } => {
            assert_eq!(approvals.len(), 1);
            assert_eq!(approvals[0].governance_node, successor_id);
            assert_eq!(approvals[0].steward, identity.id());
        },
        passband_proto::PolicyAuthority::Unverified => {
            panic!("a genesis-anchored, quorate stored chain must serve StewardSigned")
        },
    }
}

/// Fetch, over HTTP only, the evidence each `PolicyChainEntry` names, and
/// replay it into an `IdentityLookup` the guest walk can use.
async fn fetch_policy_evidence(
    app: &axum::Router,
    policy: &BoardPolicy,
) -> passband_hub::store::KeyLogDevices {
    let mut refs: BTreeSet<(passband_proto::PrincipalId, u64)> = BTreeSet::new();
    for entry in &policy.governance_chain {
        for reference in &entry.evidence {
            refs.insert((reference.principal, reference.head_log_seq));
        }
    }
    let mut states = Vec::new();
    for (principal, head) in refs {
        let uri = format!("/v1/keylogs/{}/{head}", principal.to_hex());
        let response = get(app, &uri, None).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a policy chain evidence ref must resolve: {uri}"
        );
        let evidence: AuthorEvidence = body(response).await;
        assert_eq!(evidence.principal, principal);
        assert_eq!(evidence.head_log_seq, head);
        let log = passband_proto::PrincipalKeyLog::new(evidence.entries)
            .expect("the served key log is well-formed");
        let state = passband_crypto::replay_key_log(&log).expect("the served log replays");
        assert_eq!(state.principal_id(), principal);
        states.push(state);
    }
    passband_hub::store::KeyLogDevices::new(states)
}

// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn policy_chain_is_independently_verifiable_by_a_guest(pool: PgPool) {
    // Round-1 review blocker: `/policy` used to serve only the head's approvals,
    // so a guest could not establish the prior keyset RFC 002 §4 counts them
    // against. Now the document carries the chain from its genesis anchor, and
    // this test is the guest: HTTP only, its own walk, its own quorum checks.
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let policy_uri = format!("/v1/spaces/{}/policy", fixture.space.to_hex());
    let policy: BoardPolicy = body(get(&app, &policy_uri, None).await).await;

    // The served chain is the sealed chain: genesis first, then the head, exact
    // signed bytes (never re-encoded by the Hub).
    assert_eq!(policy.governance_chain.len(), 2, "genesis + head");
    assert_eq!(
        policy.governance_chain[0].wire_node,
        fixture.genesis_bytes(),
        "the genesis anchor's exact signed bytes are served"
    );
    assert_eq!(
        policy.governance_chain[1].wire_node,
        fixture.governance_bytes(),
        "the head's exact signed bytes are served"
    );
    let genesis_id = passband_proto::node_id(&fixture.policy_genesis.0.envelope);
    let head_id = passband_proto::node_id(&fixture.policy_signed.0.envelope);
    assert_eq!(genesis_id, NodeId(fixture.space.0));
    assert_eq!(policy.governance_head, head_id);

    // Each entry's evidence refs are the fixture head for the signer, and they
    // resolve over `/v1/keylogs/{principal}/{head}`.
    let evidence = fetch_policy_evidence(&app, &policy).await;
    assert!(!evidence.is_empty(), "the chain names resolvable evidence");

    // The guest walk: head to genesis, every prior-threshold quorum verified.
    let (walked_head, links) = verify_served_policy_chain(&policy, &evidence)
        .expect("the served chain must verify from its genesis anchor");
    assert_eq!(walked_head, policy.governance_head);
    assert_eq!(links, 2);
    assert!(matches!(
        policy.authority,
        passband_proto::PolicyAuthority::StewardSigned { .. }
    ));

    // A missing ancestor approval: drop the genesis's approvals from the served
    // document (the shape a Hub with a partial chain would serve) and the walk
    // must fail on the anchor instead of accepting the head's approvals on faith.
    let mut missing_ancestor = policy.clone();
    missing_ancestor.governance_chain[0].approvals.clear();
    assert!(
        verify_served_policy_chain(&missing_ancestor, &evidence).is_err(),
        "an anchor with no approvals must not verify"
    );

    // A forged ancestor approval: perturb the genesis approval's signature. The
    // signature no longer verifies under the genesis keyset, so the walk must
    // reject it and never reach the head.
    let mut forged_ancestor = policy.clone();
    let forged = &mut forged_ancestor.governance_chain[0].approvals[0];
    let mut signature = match &forged.signature {
        passband_proto::Signature::Ed25519(bytes) => *bytes,
        other => panic!("expected an Ed25519 approval signature, got {other:?}"),
    };
    signature[0] ^= 0x01;
    forged.signature = passband_proto::Signature::Ed25519(signature);
    assert!(
        verify_served_policy_chain(&forged_ancestor, &evidence).is_err(),
        "a forged ancestor approval must not verify"
    );

    // A broken parent link: swap the head's bytes for a copy whose parent names
    // something else can't happen without re-signing (the NodeId moves), so the
    // structural attack is dropping the anchor entirely — the chain then starts
    // at an in-Space node, not the sentinel-space genesis.
    let mut unanchored = policy.clone();
    unanchored.governance_chain.remove(0);
    assert!(
        verify_served_policy_chain(&unanchored, &evidence).is_err(),
        "a chain that does not start at the sentinel-space genesis must not verify"
    );

    // And the fail-closed shape: if the Hub answers `[0]` (no approvals on the
    // head), the chain is still served verbatim and the guest walk fails at the
    // head's quorum rather than at a missing document.
    let signed_chain = store.governance_chain(fixture.space).await.unwrap();
    let mut bare_chain = signed_chain.clone();
    bare_chain.last_mut().expect("a head").approvals.clear();
    store
        .store_governance_chain(fixture.space, &bare_chain)
        .await
        .unwrap();
    let bare: BoardPolicy = body(get(&app, &policy_uri, None).await).await;
    assert_eq!(
        bare.authority,
        passband_proto::PolicyAuthority::Unverified,
        "an unquorate head is answered [0]"
    );
    assert_eq!(
        bare.governance_chain.len(),
        2,
        "the evidence is still served"
    );
    assert!(
        verify_served_policy_chain(&bare, &evidence).is_err(),
        "a guest must reject a chain whose head quorum does not verify"
    );
    store
        .store_governance_chain(fixture.space, &signed_chain)
        .await
        .unwrap();
}

// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn policy_chain_walks_a_rotated_steward_keyset(pool: PgPool) {
    // A depth-three chain where the **prior** keyset changes at every link:
    // genesis 2-of-2 → successor 1-of-1 (approved by both founding stewards,
    // so it is judged against the 2-of-2) → head 1-of-1 (approved by the single
    // steward the successor seated, so it is judged against the successor's
    // 1-of-1, NOT the genesis's 2-of-2). A guest that reused the genesis keyset
    // for every link, or trusted the Hub's `[1]`, could not satisfy this.
    use common::seed::{
        GovernanceLink, Identity, LogVerifier, governance_genesis, governance_link,
    };
    use passband_hub::agents::GrantBook;
    use passband_hub::http::{HttpState, router};
    use passband_hub::seed::{GrantAdmission, NoBlobs, accept_import};
    use passband_hub::version::BuildInfo;
    use passband_proto::{Capability, ImportSeed};

    let store = passband_hub::store::HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    let alice = Identity::new(21);
    let bob = Identity::new(22);
    let verifier = LogVerifier::new(vec![alice.state.clone(), bob.state.clone()]);
    let genesis = governance_genesis(&[&alice, &bob], 2);
    let space = genesis.space;
    store
        .create_space(space, passband_proto::SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();

    // Successor: Bob only at threshold 1, approved by BOTH founding stewards
    // (prior keyset is the genesis 2-of-2).
    let (successor, successor_approvals) = governance_link(GovernanceLink {
        author: &alice,
        space,
        parent: genesis.genesis,
        stewards: &[&bob],
        threshold: 1,
        nonce: 0x91,
        active_hub: "https://hub2.example",
        approvers: &[&alice, &bob],
    });
    let successor_id = passband_proto::node_id(&successor.envelope);
    // Head: Bob only at threshold 1, approved by Bob alone (prior keyset is
    // the successor's 1-of-1 — Alice no longer holds a seat).
    let (head, head_approvals) = governance_link(GovernanceLink {
        author: &bob,
        space,
        parent: successor_id,
        stewards: &[&bob],
        threshold: 1,
        nonce: 0x92,
        active_hub: "https://hub3.example",
        approvers: &[&bob],
    });
    let head_id = passband_proto::node_id(&head.envelope);

    let mut book = GrantBook::new(space, [alice.id()]);
    book.admit(
        common::capability_grant(
            alice.id(),
            &alice.device,
            alice.id(),
            space,
            &[Capability::Post, Capability::ManageCapabilities],
        ),
        &common::seed::device_resolver(&alice.state),
        &passband_crypto::NoAdmissionEvidence,
        common::T0 + 10,
    )
    .unwrap();
    let authors = common::Authors(Default::default());
    let admission = GrantAdmission::new(&book, &authors, common::T0 + 1_000);

    let mut records = genesis.approvals.clone();
    records.extend(successor_approvals);
    records.extend(head_approvals);
    let seed = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![alice.log().clone(), bob.log().clone()],
        records,
        governance_nodes: vec![genesis.nodes[0].clone(), successor.clone(), head.clone()],
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(
        outcome.governance_chain,
        vec![genesis.genesis, successor_id, head_id],
        "all three links verified against their derived prior keysets: {outcome:?}"
    );
    assert_eq!(outcome.governance_head, Some(head_id));

    let http = router(HttpState {
        store: store.clone(),
        build: BuildInfo {
            version: "test",
            commit: "0".repeat(40),
        },
        source: None,
    });
    let policy_uri = format!("/v1/spaces/{}/policy", space.to_hex());
    let policy: BoardPolicy = body(get(&http, &policy_uri, None).await).await;
    assert_eq!(
        policy.governance_chain.len(),
        3,
        "genesis → successor → head"
    );
    assert_eq!(policy.governance_head, head_id);
    match &policy.authority {
        passband_proto::PolicyAuthority::StewardSigned { approvals } => {
            assert_eq!(approvals.len(), 1, "only Bob's approval is on the head");
            assert_eq!(approvals[0].steward, bob.id());
        },
        passband_proto::PolicyAuthority::Unverified => {
            panic!("a rotated, quorate chain must serve StewardSigned")
        },
    }

    // HTTP-only evidence for every signer the chain names: Alice (genesis author
    // and approver, successor approver) and Bob (approver at every link).
    let evidence = fetch_policy_evidence(&http, &policy).await;
    assert!(
        passband_crypto::IdentityLookup::identity(&evidence, &alice.id()).is_some(),
        "Alice's key log is referenced and fetched"
    );
    assert!(
        passband_crypto::IdentityLookup::identity(&evidence, &bob.id()).is_some(),
        "Bob's key log is referenced and fetched"
    );
    let (walked_head, links) = verify_served_policy_chain(&policy, &evidence)
        .expect("the guest walk must verify every prior-threshold quorum");
    assert_eq!(walked_head, head_id);
    assert_eq!(links, 3);

    // The prior-keyset derivation is load-bearing: if the guest kept counting
    // the head's approval against the GENESIS 2-of-2, Bob alone would be one
    // short of quorum. Assert that directly by checking the head against the
    // genesis keyset — it must fail, proving the walk genuinely uses the
    // successor's keyset.
    let head_wire =
        passband_proto::decode_wire_node(&policy.governance_chain[2].wire_node).unwrap();
    let genesis_wire =
        passband_proto::decode_wire_node(&policy.governance_chain[0].wire_node).unwrap();
    let genesis_payload = match passband_proto::canonical_decode::<passband_proto::NodePayload>(
        genesis_wire.payload.as_deref().unwrap(),
    )
    .unwrap()
    {
        passband_proto::NodePayload::Governance(payload) => payload,
        _ => panic!("genesis is a Governance node"),
    };
    assert!(
        passband_crypto::verify_governance(
            &head_wire.envelope,
            &policy.governance_chain[2].approvals,
            passband_crypto::PriorKeyset::of(&genesis_payload),
            &evidence,
            &passband_crypto::NoAdmissionEvidence,
        )
        .is_err(),
        "the head's single approval does not reach the genesis 2-of-2 quorum"
    );

    // A broken parent link, exercised through the guest walk rather than the
    // anonymous-copy anchor check: drop the MIDDLE link (the successor) while
    // keeping the genesis anchor and the head. The remaining chain is
    // [genesis, head], where the head still names the successor as its parent,
    // so the walk must fail specifically on the link check ("does not link"),
    // not on the anchor check and not on a missing approval.
    let mut broken_link = policy.clone();
    broken_link.governance_chain.remove(1);
    assert_eq!(broken_link.governance_chain.len(), 2);
    let error = verify_served_policy_chain(&broken_link, &evidence)
        .expect_err("a chain whose parent link is broken must not verify");
    assert!(
        error.contains("does not link"),
        "expected the parent-link failure, got: {error}"
    );

    // Dropping the anchor is the *other* failure the round-2 test already
    // covered; keep it distinct from the broken link.
    let mut unanchored = policy.clone();
    unanchored.governance_chain.remove(0);
    let error = verify_served_policy_chain(&unanchored, &evidence)
        .expect_err("a chain that does not start at the sentinel-space genesis must not verify");
    assert!(
        error.contains("genesis is not the Space's sentinel-space anchor"),
        "expected the anchor failure, got: {error}"
    );
}

// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn accepted_governance_chain_persists_the_verified_wire_bytes(pool: PgPool) {
    // Round-2 finding 1: verification rejects an invalid-signature clone and
    // accepts the genuine same-ID successor (NodeId excludes the signature), but
    // storage used to re-select by NodeId and persist the clone. The bytes
    // `/policy` serves must be the verified candidate's, for both a duplicated
    // successor and a duplicated genesis anchor.
    use common::seed::{Identity, LogVerifier, governance_seed, governance_successor};
    use passband_hub::agents::GrantBook;
    use passband_hub::http::{HttpState, router};
    use passband_hub::seed::{GrantAdmission, NoBlobs, accept_import};
    use passband_hub::version::BuildInfo;
    use passband_proto::{Capability, ImportSeed};

    let store = passband_hub::store::HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    let identity = Identity::new(31);
    let verifier = LogVerifier::new(vec![identity.state.clone()]);
    let genesis = governance_seed(&identity);
    let space = genesis.space;
    store
        .create_space(space, passband_proto::SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let (successor, approval) = governance_successor(&identity, &genesis);
    let successor_id = passband_proto::node_id(&successor.envelope);

    // Clones with a corrupted author signature but the SAME NodeId (NodeId
    // covers the signature-independent envelope + payload digest, not the
    // signature bytes themselves), placed before the genuine nodes so a
    // re-lookup by id would pick them.
    let mut bad_genesis = genesis.nodes[0].clone();
    let mut sig = match bad_genesis.envelope.signature {
        passband_proto::Signature::Ed25519(bytes) => bytes,
        other => panic!("expected Ed25519 genesis signature, got {other:?}"),
    };
    sig[0] ^= 0x01;
    bad_genesis.envelope.signature = passband_proto::Signature::Ed25519(sig);
    let mut bad_successor = successor.clone();
    let mut sig = match bad_successor.envelope.signature {
        passband_proto::Signature::Ed25519(bytes) => bytes,
        other => panic!("expected Ed25519 successor signature, got {other:?}"),
    };
    sig[0] ^= 0x01;
    bad_successor.envelope.signature = passband_proto::Signature::Ed25519(sig);
    assert_eq!(
        passband_proto::node_id(&bad_successor.envelope),
        successor_id
    );
    assert_eq!(
        passband_proto::node_id(&bad_genesis.envelope),
        genesis.genesis
    );
    assert_ne!(
        canonical_cbor(&bad_successor),
        canonical_cbor(&successor),
        "the forged copy carries different signed bytes"
    );

    let mut book = GrantBook::new(space, [identity.id()]);
    book.admit(
        common::capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            space,
            &[Capability::Post, Capability::ManageCapabilities],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        common::T0 + 10,
    )
    .unwrap();
    let authors = common::Authors(Default::default());
    let admission = GrantAdmission::new(&book, &authors, common::T0 + 1_000);

    let seed = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![identity.log().clone()],
        records: vec![genesis.approvals[0].clone(), approval],
        // Forged clones first: bad genesis, then the genuine anchor; bad
        // successor, then the genuine successor.
        governance_nodes: vec![
            bad_genesis,
            genesis.nodes[0].clone(),
            bad_successor,
            successor.clone(),
        ],
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(
        outcome.governance_chain,
        vec![genesis.genesis, successor_id]
    );
    assert_eq!(outcome.governance_head, Some(successor_id));

    let http = router(HttpState {
        store: store.clone(),
        build: BuildInfo {
            version: "test",
            commit: "0".repeat(40),
        },
        source: None,
    });
    let policy: BoardPolicy = body(
        get(
            &http,
            &format!("/v1/spaces/{}/policy", space.to_hex()),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(policy.governance_chain.len(), 2);

    // The served genesis bytes are the genuine anchor's, and the served head
    // bytes are the genuine successor's — not either same-ID forged clone.
    let served_genesis =
        passband_proto::decode_wire_node(&policy.governance_chain[0].wire_node).unwrap();
    let served_head =
        passband_proto::decode_wire_node(&policy.governance_chain[1].wire_node).unwrap();
    assert_eq!(
        served_genesis.envelope.signature, genesis.nodes[0].envelope.signature,
        "the served genesis carries the verified signature, not the clone's"
    );
    assert_eq!(
        served_head.envelope.signature, successor.envelope.signature,
        "the served head carries the verified signature, not the clone's"
    );

    // And the authority is StewardSigned, not a `[0]` produced by the clone.
    match &policy.authority {
        passband_proto::PolicyAuthority::StewardSigned { approvals } => {
            assert_eq!(approvals.len(), 1);
            assert_eq!(approvals[0].steward, identity.id());
        },
        passband_proto::PolicyAuthority::Unverified => {
            panic!("verified bytes must yield StewardSigned, not [0]")
        },
    }
    let evidence = fetch_policy_evidence(&http, &policy).await;
    let (walked_head, links) = verify_served_policy_chain(&policy, &evidence)
        .expect("the served chain must verify from its genesis anchor");
    assert_eq!(walked_head, successor_id);
    assert_eq!(links, 2);
}

// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn a_retried_seed_repairs_a_missing_head_and_an_atomic_import_lands_both(pool: PgPool) {
    // Round-2 finding 2: chain and head installation must be atomic, and an
    // ordinary retry of the identical seed must repair a chain-only state
    // (chain stored, head pointer missing) so `/policy` recovers.
    use common::seed::{Identity, LogVerifier, governance_seed, governance_successor};
    use passband_hub::agents::GrantBook;
    use passband_hub::http::{HttpState, router};
    use passband_hub::seed::{GrantAdmission, NoBlobs, accept_import};
    use passband_hub::version::BuildInfo;
    use passband_proto::{Capability, ImportSeed};

    let store = passband_hub::store::HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    let identity = Identity::new(41);
    let verifier = LogVerifier::new(vec![identity.state.clone()]);
    let genesis = governance_seed(&identity);
    let space = genesis.space;
    store
        .create_space(space, passband_proto::SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let (successor, approval) = governance_successor(&identity, &genesis);
    let successor_id = passband_proto::node_id(&successor.envelope);

    let mut book = GrantBook::new(space, [identity.id()]);
    book.admit(
        common::capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            space,
            &[Capability::Post, Capability::ManageCapabilities],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        common::T0 + 10,
    )
    .unwrap();
    let authors = common::Authors(Default::default());
    let admission = GrantAdmission::new(&book, &authors, common::T0 + 1_000);

    let seed = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![identity.log().clone()],
        records: vec![genesis.approvals[0].clone(), approval],
        governance_nodes: vec![genesis.nodes[0].clone(), successor.clone()],
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(outcome.governance_head, Some(successor_id));

    // Simulate the pre-atomicity failure state: the chain committed but the
    // head pointer never installed (chain-only).
    sqlx::query("UPDATE spaces SET governance_head = NULL WHERE space_id = $1")
        .bind(space.0.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let http = router(HttpState {
        store: store.clone(),
        build: BuildInfo {
            version: "test",
            commit: "0".repeat(40),
        },
        source: None,
    });
    let policy_uri = format!("/v1/spaces/{}/policy", space.to_hex());
    assert_eq!(
        get(&http, &policy_uri, None).await.status(),
        StatusCode::NOT_FOUND,
        "chain-only state has no policy document yet"
    );

    // Retrying the identical seed repairs the head from the stored chain and
    // `/policy` recovers both authority and the served chain.
    let retried = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(
        retried.governance_head,
        Some(successor_id),
        "an ordinary retry repairs the missing head: {retried:?}"
    );
    assert_eq!(
        store.governance_chain(space).await.unwrap().len(),
        2,
        "the repair does not duplicate the chain"
    );
    let policy: BoardPolicy = body(get(&http, &policy_uri, None).await).await;
    assert_eq!(policy.governance_head, successor_id);
    assert_eq!(policy.governance_chain.len(), 2);
    assert!(matches!(
        policy.authority,
        passband_proto::PolicyAuthority::StewardSigned { .. }
    ));

    // A longer chain extending the stored one installs the newer head.
    let mut book2 = GrantBook::new(space, [identity.id()]);
    book2
        .admit(
            common::capability_grant(
                identity.id(),
                &identity.device,
                identity.id(),
                space,
                &[Capability::Post, Capability::ManageCapabilities],
            ),
            &common::seed::device_resolver(&identity.state),
            &passband_crypto::NoAdmissionEvidence,
            common::T0 + 10,
        )
        .unwrap();
    let admission2 = GrantAdmission::new(&book2, &authors, common::T0 + 1_000);
    let (head2, head2_approvals) = common::seed::governance_link(common::seed::GovernanceLink {
        author: &identity,
        space,
        parent: successor_id,
        stewards: &[&identity],
        threshold: 1,
        nonce: 0xAB,
        active_hub: "https://hub2.example",
        approvers: &[&identity],
    });
    let head2_id = passband_proto::node_id(&head2.envelope);
    let longer = ImportSeed {
        records: vec![
            genesis.approvals[0].clone(),
            seed.records[1].clone(),
            head2_approvals[0].clone(),
        ],
        governance_nodes: vec![genesis.nodes[0].clone(), successor.clone(), head2.clone()],
        ..seed.clone()
    };
    let outcome = accept_import(&store, space, &verifier, &admission2, &longer, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(outcome.governance_head, Some(head2_id));
    let policy: BoardPolicy = body(get(&http, &policy_uri, None).await).await;
    assert_eq!(policy.governance_head, head2_id);
    assert_eq!(policy.governance_chain.len(), 3);
}

// Governance-node permalink/envelope agreement (RFC 008 §4.1.1 endpoint pair).
#[sqlx::test(migrations = false)]
async fn governance_node_permalink_and_envelope_agree(pool: PgPool) {
    // Round-2 finding 3: `/v1/nodes/{node}` served a chain node (200) while
    // `/v1/nodes/{node}/envelope` answered the cacheable absence 404. The pair
    // must agree for both the genesis anchor and an in-space successor, and the
    // envelope must be the immutable header-only `WireNode` of the exact bytes.
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let genesis_id = NodeId(fixture.space.0);
    let head_id = passband_proto::node_id(&fixture.policy_signed.0.envelope);
    for (label, id, full_bytes) in [
        ("genesis", genesis_id, fixture.genesis_bytes()),
        ("head", head_id, fixture.governance_bytes()),
    ] {
        let node = get(&app, &format!("/v1/nodes/{}", id.to_hex()), None).await;
        assert_eq!(
            node.status(),
            StatusCode::OK,
            "{label}: /v1/nodes/{{node}} must serve a governance chain node"
        );
        assert_eq!(
            node.headers()[header::CACHE_CONTROL],
            PURGEABLE_CACHE_CONTROL,
            "{label}: the full-node URL stays revalidating"
        );
        let node_bytes = node.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(node_bytes.as_ref(), full_bytes.as_slice());

        let envelope = get(&app, &format!("/v1/nodes/{}/envelope", id.to_hex()), None).await;
        assert_eq!(
            envelope.status(),
            StatusCode::OK,
            "{label}: /v1/nodes/{{node}}/envelope must agree with the full-node URL"
        );
        assert_eq!(
            envelope.headers()[header::CACHE_CONTROL],
            IMMUTABLE_CACHE_CONTROL,
            "{label}: the envelope URL is immutable"
        );
        let etag = header_of(&envelope, header::ETAG);
        let envelope_bytes = envelope.into_body().collect().await.unwrap().to_bytes();
        let wire: passband_proto::WireNode =
            passband_proto::decode_wire_node(&envelope_bytes).expect("header-only wire node");
        assert!(
            wire.payload.is_none(),
            "{label}: envelope has payload: null"
        );
        let full: passband_proto::WireNode =
            passband_proto::decode_wire_node(&full_bytes).expect("full wire node");
        assert_eq!(
            wire.envelope, full.envelope,
            "{label}: the envelope is the full node's exact signed envelope"
        );
        assert_eq!(
            passband_proto::node_id(&wire.envelope),
            id,
            "{label}: node id round-trips"
        );
        // The immutable envelope answers 304 to its own ETag.
        let again = get(
            &app,
            &format!("/v1/nodes/{}/envelope", id.to_hex()),
            Some(&etag),
        )
        .await;
        assert_eq!(
            again.status(),
            StatusCode::NOT_MODIFIED,
            "{label}: envelope revalidates to 304"
        );
    }
}

// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn a_quorate_governance_fork_is_not_resolved_by_node_id(pool: PgPool) {
    // Round-3 finding: two distinct threshold-signed successors of one parent
    // are an unresolved OQ-CRY-4(a) fork (RFC 002 §4, RFC 000 §7). The Hub must
    // fail closed — never pick the lower NodeId, never install or change a head
    // on an arbitrary branch, and never report an uncommitted branch as the
    // installed chain. The single-valid/bad-clone case above stays the only
    // path that advances.
    use common::seed::{GovernanceLink, Identity, LogVerifier, governance_link, governance_seed};
    use passband_hub::agents::GrantBook;
    use passband_hub::http::{HttpState, router};
    use passband_hub::seed::{GrantAdmission, NoBlobs, accept_import};
    use passband_hub::version::BuildInfo;
    use passband_proto::{Capability, ImportSeed};

    let store = passband_hub::store::HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    let identity = Identity::new(51);
    let verifier = LogVerifier::new(vec![identity.state.clone()]);
    let genesis = governance_seed(&identity);
    let space = genesis.space;
    store
        .create_space(space, passband_proto::SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let mut book = GrantBook::new(space, [identity.id()]);
    book.admit(
        common::capability_grant(
            identity.id(),
            &identity.device,
            identity.id(),
            space,
            &[Capability::Post, Capability::ManageCapabilities],
        ),
        &common::seed::device_resolver(&identity.state),
        &passband_crypto::NoAdmissionEvidence,
        common::T0 + 10,
    )
    .unwrap();
    let authors = common::Authors(Default::default());
    let admission = GrantAdmission::new(&book, &authors, common::T0 + 1_000);
    let http = router(HttpState {
        store: store.clone(),
        build: BuildInfo {
            version: "test",
            commit: "0".repeat(40),
        },
        source: None,
    });
    let policy_uri = format!("/v1/spaces/{}/policy", space.to_hex());

    // Two distinct, independently quorate successors of the same parent.
    let (sibling_a, approvals_a) = governance_link(GovernanceLink {
        author: &identity,
        space,
        parent: genesis.genesis,
        stewards: &[&identity],
        threshold: 1,
        nonce: 0x81,
        active_hub: "https://hub-a.example",
        approvers: &[&identity],
    });
    let (sibling_b, approvals_b) = governance_link(GovernanceLink {
        author: &identity,
        space,
        parent: genesis.genesis,
        stewards: &[&identity],
        threshold: 1,
        nonce: 0x82,
        active_hub: "https://hub-b.example",
        approvers: &[&identity],
    });
    let id_a = passband_proto::node_id(&sibling_a.envelope);
    let id_b = passband_proto::node_id(&sibling_b.envelope);
    assert_ne!(id_a, id_b);

    for (order, siblings) in [
        ("a-then-b", [sibling_a.clone(), sibling_b.clone()]),
        ("b-then-a", [sibling_b.clone(), sibling_a.clone()]),
    ] {
        // An empty Hub given both branches: no winner, no head, [0] policy.
        let seed = ImportSeed {
            nodes: vec![],
            naming_ops: vec![],
            key_logs: vec![identity.log().clone()],
            records: vec![
                genesis.approvals[0].clone(),
                approvals_a[0].clone(),
                approvals_b[0].clone(),
            ],
            governance_nodes: vec![
                genesis.nodes[0].clone(),
                siblings[0].clone(),
                siblings[1].clone(),
            ],
            blobs: vec![],
        };
        let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
            .await
            .unwrap();
        assert_eq!(
            outcome.governance_chain,
            vec![genesis.genesis],
            "{order}: the fork must stop at the last unambiguous node"
        );
        assert_eq!(
            outcome.governance_head, None,
            "{order}: no arbitrary branch may install a head"
        );
        for id in [id_a, id_b] {
            assert!(
                outcome.rejected_governance.iter().any(|(node, reason)| {
                    *node == id
                        && matches!(reason, passband_hub::seed::ImportRejection::Governance(msg) if msg.contains("unresolved OQ-CRY-4(a) fork"))
                }),
                "{order}: both siblings must be reported as the unresolved fork: {:?}",
                outcome.rejected_governance
            );
        }
        assert_eq!(
            get(&http, &policy_uri, None).await.status(),
            StatusCode::NOT_FOUND,
            "{order}: a forked chain yields no policy document"
        );
        assert!(
            store.governance_head(space).await.unwrap().is_none(),
            "{order}: the stored head stays empty"
        );
        // Leave nothing stored between the two orders: an earlier attempt's
        // chain cannot make the reversed order look like a deterministic
        // extension instead of the same fork.
        sqlx::query("DELETE FROM governance_nodes WHERE space_id = $1")
            .bind(space.0.as_slice())
            .execute(&pool)
            .await
            .unwrap();
    }

    // Now the stored-chain shape: install [g, A], then a later seed carrying a
    // valid sibling B of A plus a valid successor A2 of A. The hub must keep
    // [g, A] with head A, and must not report B as installed.
    let first = ImportSeed {
        nodes: vec![],
        naming_ops: vec![],
        key_logs: vec![identity.log().clone()],
        records: vec![genesis.approvals[0].clone(), approvals_a[0].clone()],
        governance_nodes: vec![genesis.nodes[0].clone(), sibling_a.clone()],
        blobs: vec![],
    };
    let outcome = accept_import(&store, space, &verifier, &admission, &first, &NoBlobs)
        .await
        .unwrap();
    assert_eq!(outcome.governance_head, Some(id_a));
    let (child_a, approvals_a2) = governance_link(GovernanceLink {
        author: &identity,
        space,
        parent: id_a,
        stewards: &[&identity],
        threshold: 1,
        nonce: 0x83,
        active_hub: "https://hub-a2.example",
        approvers: &[&identity],
    });
    // In both input orders the seed carries A and B as quorate siblings of g,
    // plus A2 as a valid child of A. The walk stops at g — the last unambiguous
    // node — reports both siblings as the unresolved fork, and leaves the
    // already-stored [g, A] chain and its head A exactly where they were. In
    // particular it never takes B (which would be a non-extension and report a
    // branch that is not installed) and never takes A2 in preference to the
    // competing B.
    for (order, fork_nodes) in [
        ("b-first", [sibling_b.clone(), child_a.clone()]),
        ("a2-first", [child_a.clone(), sibling_b.clone()]),
    ] {
        let seed = ImportSeed {
            nodes: vec![],
            naming_ops: vec![],
            key_logs: vec![identity.log().clone()],
            records: vec![
                genesis.approvals[0].clone(),
                approvals_a[0].clone(),
                approvals_b[0].clone(),
                approvals_a2[0].clone(),
            ],
            governance_nodes: vec![
                genesis.nodes[0].clone(),
                sibling_a.clone(),
                fork_nodes[0].clone(),
                fork_nodes[1].clone(),
            ],
            blobs: vec![],
        };
        let outcome = accept_import(&store, space, &verifier, &admission, &seed, &NoBlobs)
            .await
            .unwrap();
        assert_eq!(
            outcome.governance_chain,
            vec![genesis.genesis],
            "{order}: the walk must stop at the last unambiguous node g and never report a fork branch as the verified chain"
        );
        assert_eq!(
            outcome.governance_head,
            Some(id_a),
            "{order}: the installed head stays A"
        );
        for id in [id_a, id_b] {
            assert!(
                outcome.rejected_governance.iter().any(|(node, reason)| {
                    *node == id
                        && matches!(reason, passband_hub::seed::ImportRejection::Governance(msg) if msg.contains("unresolved OQ-CRY-4(a) fork"))
                }),
                "{order}: {id:?} must be reported as the unresolved fork: {:?}",
                outcome.rejected_governance
            );
        }
        assert_eq!(
            store.governance_head(space).await.unwrap().unwrap().node_id,
            id_a,
            "{order}: stored head must not move off A"
        );
        let stored: Vec<NodeId> = store
            .governance_chain(space)
            .await
            .unwrap()
            .iter()
            .map(|node| passband_proto::node_id(&node.wire.envelope))
            .collect();
        assert_eq!(
            stored,
            vec![genesis.genesis, id_a],
            "{order}: no fork branch may be stored"
        );
        let policy: BoardPolicy = body(get(&http, &policy_uri, None).await).await;
        assert_eq!(policy.governance_head, id_a);
        assert_eq!(policy.governance_chain.len(), 2);
    }
}

/// A small public Space built through the real write paths, for the two
/// evidence-discovery cases the sealed fixture does not isolate: an
/// independent labeler (neither post author nor policy signer) and a permalink
/// target whose author signed no ancestor or reply.
struct DiscoveryProbe {
    app: axum::Router,
    space: SpaceId,
    topic: passband_proto::TopicId,
    root: NodeId,
    mid: NodeId,
    target: NodeId,
    purged_target: NodeId,
    author_a: PrincipalId,
    author_b: PrincipalId,
    target_author: PrincipalId,
    labeler: PrincipalId,
    /// A principal who only labels an ancestor (`mid`), never the target or a
    /// reply: proves `ThreadView.evidence` carries ancestor labelers
    /// independently of the target's own moderation signer.
    ancestor_labeler: PrincipalId,
    /// A principal who only labels the purged target: proves a purged target's
    /// own moderation signer is named by the thread response itself, not
    /// masked by an ancestor's or reply's labeler.
    target_labeler: PrincipalId,
    /// The labeler's next key-log entry and replayed state, for the refresh
    /// control: appending this moves the labeler's head from 2 to 3.
    labeler_rotation: Option<(
        passband_crypto::IdentityState,
        passband_proto::PrincipalKeyLog,
    )>,
    /// The labeler's original stored head (`2`: genesis + two devices), which
    /// differs from its `device_seq` (`1`) so the evidence reference cannot be
    /// derived from `labeler_device_seq`.
    labeler_head: u64,
    /// The labeler's head after the rotation is stored (`3`).
    labeler_rotated_head: Option<u64>,
}

impl DiscoveryProbe {
    async fn build(pool: &PgPool) -> Self {
        use passband_hub::store::{PostPlan, RefChanges, VerifiedNamingOp, VerifiedNode};
        use passband_proto::{
            GovernancePayload, LabelSeverity, LabelTarget, NodeKind, NodePayload, SpaceVisibility,
            Topic, WireNode, node_id, wire_node,
        };

        let store = passband_hub::store::HubStore::new(pool.clone());
        store.migrate().await.unwrap();

        // Three post authors plus one principal who only ever labels.
        // `target_author` and `labeler` each have two devices, so their
        // stored head is 2 while their signing device is `device_seq = 1`:
        // the evidence head must come from the response, never from
        // `device_seq`/`labeler_device_seq`. The labeler also ships a longer
        // log so a test can advance its head for real.
        let author_a = tier1::generator::Author::new(0x61, false, false, false);
        let author_b = tier1::generator::Author::new(0x62, false, false, false);
        let target_author = tier1::generator::Author::new(0x63, true, false, false);
        let labeler = tier1::generator::Author::with_rotation(0x64);
        let ancestor_labeler = tier1::generator::Author::new(0x65, false, false, false);
        let target_labeler = tier1::generator::Author::new(0x66, false, false, false);
        for author in [
            &author_a,
            &author_b,
            &target_author,
            &labeler,
            &ancestor_labeler,
            &target_labeler,
        ] {
            store
                .store_key_log(&author.state, &author.log)
                .await
                .unwrap();
        }
        let labeler_head = labeler.head();
        let labeler_rotated_head = labeler
            .rotated_log
            .as_ref()
            .and_then(|log| log.entries().last())
            .map(|entry| entry.log_seq);
        let labeler_rotation = labeler
            .rotated_state
            .clone()
            .zip(labeler.rotated_log.clone());
        let devices = tier1::hub::StoreVerifier::load(&store).await;

        // The Space identity is derived from a governance genesis signed by
        // author_a (the policy signer), so the labeler is independent of the
        // policy too.
        let governance_payload = NodePayload::Governance(GovernancePayload {
            visibility: SpaceVisibility::PublicSigned,
            steward_threshold: 1,
            stewards: vec![author_a.id],
            active_hubs: vec!["https://probe.example".to_owned()],
            mirror_hubs: vec![],
            forked_from: None,
        });
        let mut genesis = wire_node(
            passband_proto::Node {
                version: passband_proto::PROTOCOL_VERSION,
                space_id: SpaceId([0; 32]),
                author: author_a.id,
                parents: vec![],
                device_seq: fixture::DEVICE_SEQ,
                authored_at_ms: fixture::T0,
                kind: NodeKind::Governance,
                target: None,
                payload_digest: [0; 32],
                payload_len: 0,
                client_nonce: [0x44; 16],
                signature: passband_proto::Signature::Ed25519([0; 64]),
            },
            &governance_payload,
        )
        .expect("valid governance genesis");
        genesis.envelope.signature = author_a.sign_node(&genesis.envelope, fixture::DEVICE_SEQ);
        let space = SpaceId(node_id(&genesis.envelope).0);
        store
            .create_space(space, SpaceVisibility::PublicSigned, 1)
            .await
            .unwrap();

        let topic_id = passband_proto::TopicId::from_bytes([
            0x01, 0x9A, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x88,
        ]);

        async fn admit_wire(
            store: &passband_hub::store::HubStore,
            devices: &tier1::hub::StoreVerifier,
            space: SpaceId,
            wire: &WireNode,
        ) -> NodeId {
            let bytes = canonical_cbor(wire);
            let verified = VerifiedNode::verify(&bytes, devices).unwrap();
            let state = store.space_state(space).await.unwrap();
            let admission = passband_hub::layer2::admit(
                &state,
                verified.node_id(),
                wire.envelope.parents.clone(),
                wire.envelope.kind,
                None,
                wire.envelope.authored_at_ms,
            )
            .unwrap();
            let base = store.space_cursor(space).await.unwrap();
            store
                .append_post(
                    space,
                    &verified,
                    PostPlan {
                        base,
                        refs: &admission.refs,
                        create_topic: None,
                    },
                )
                .await
                .unwrap();
            verified.node_id()
        }

        // Root post opens the topic (author A).
        let root_wire = author_a.post(
            space,
            0,
            vec![],
            fixture::DEVICE_SEQ,
            fixture::T0,
            "root",
            "root body",
        );
        let root_bytes = canonical_cbor(&root_wire);
        let root_verified = VerifiedNode::verify(&root_bytes, &devices).unwrap();
        let root = root_verified.node_id();
        let create = tier1::generator::create_topic(space, topic_id, root, "general", &author_a);
        let signed = VerifiedNamingOp::verify(&canonical_cbor(&create), &devices).unwrap();
        let refs = RefChanges {
            topics: [(
                topic_id,
                Some(Topic {
                    topic_id,
                    slug: "general".into(),
                    default_lens: passband_proto::LensKind::Board,
                    original_origin: root,
                    origins: [root].into(),
                    leaves: [root].into(),
                }),
            )]
            .into(),
            ..Default::default()
        };
        let base = store.space_cursor(space).await.unwrap();
        store
            .append_post(
                space,
                &root_verified,
                PostPlan {
                    base,
                    refs: &refs,
                    create_topic: Some(&signed),
                },
            )
            .await
            .unwrap();

        // A reply by author B (so the chain has a second author).
        let mid_wire = author_b.post(
            space,
            1,
            vec![root],
            fixture::DEVICE_SEQ,
            fixture::T0 + 1,
            "mid",
            "mid body",
        );
        let mid = admit_wire(&store, &devices, space, &mid_wire).await;

        // The sole-author target: authored by `target_author`, parented on
        // `mid`, with no replies of its own.
        let target_wire = target_author.post(
            space,
            2,
            vec![mid],
            fixture::DEVICE_SEQ,
            fixture::T0 + 2,
            "target",
            "target body",
        );
        let target = admit_wire(&store, &devices, space, &target_wire).await;

        // A purged target, authored by `target_author`, parented on `mid`,
        // with a reply by `author_b`.
        let purged_wire = target_author.post(
            space,
            3,
            vec![mid],
            fixture::DEVICE_SEQ,
            fixture::T0 + 3,
            "to be purged",
            "purged body",
        );
        let purged_target = admit_wire(&store, &devices, space, &purged_wire).await;
        let purged_reply_wire = author_b.post(
            space,
            4,
            vec![purged_target],
            fixture::DEVICE_SEQ,
            fixture::T0 + 4,
            "reply to purged",
            "reply body",
        );
        let _purged_reply = admit_wire(&store, &devices, space, &purged_reply_wire).await;

        // A reply on the target so the target's thread has a non-empty reply
        // page whose author differs from the target's author.
        let reply_wire = author_b.post(
            space,
            5,
            vec![target],
            fixture::DEVICE_SEQ,
            fixture::T0 + 5,
            "reply",
            "reply body",
        );
        let _reply = admit_wire(&store, &devices, space, &reply_wire).await;

        // Purge the purged target.
        store
            .purge_payload(purged_target, PurgeReason::Redaction)
            .await
            .unwrap();

        // Independent labeler applies a Hide to the purged target and a Blur
        // to the target. Neither author_a, author_b, nor target_author is this
        // principal, and it signs no policy. The purged target's Hide is
        // signed by `target_labeler`, a separate principal who labels nothing
        // else — so the thread response must name its own moderation signer,
        // not inherit one from an ancestor or reply. `ancestor_labeler` signs
        // only a Collapse on `mid`, an ancestor.
        let hide = target_labeler.label(
            fixture::DEVICE_SEQ,
            LabelTarget::Node { id: purged_target },
            "abuse",
            LabelSeverity::Hide,
            fixture::T0 + 10,
            None,
            false,
        );
        let blur = labeler.label(
            fixture::DEVICE_SEQ,
            LabelTarget::Node { id: target },
            "spoiler",
            LabelSeverity::Blur,
            fixture::T0 + 11,
            None,
            false,
        );
        store.append_label(space, &hide).await.unwrap();
        store.append_label(space, &blur).await.unwrap();
        let collapse = ancestor_labeler.label(
            fixture::DEVICE_SEQ,
            LabelTarget::Node { id: mid },
            "long",
            LabelSeverity::Collapse,
            fixture::T0 + 14,
            None,
            false,
        );
        store.append_label(space, &collapse).await.unwrap();
        // A label from author B too, so a single delta carries two labelers
        // when the resumed feed is read.
        let warn = author_b.label(
            fixture::DEVICE_SEQ,
            LabelTarget::Node { id: target },
            "off-topic",
            LabelSeverity::Warn,
            fixture::T0 + 12,
            None,
            false,
        );
        store.append_label(space, &warn).await.unwrap();
        // A second label from the independent labeler on the same target, so
        // dedupe by principal is exercised (the feed must name it once, not
        // twice) without placing that labeler on any ancestor: the target
        // thread's reference to this labeler can then come only from the
        // target's own moderation.
        let note = labeler.label(
            fixture::DEVICE_SEQ,
            LabelTarget::Node { id: target },
            "context",
            LabelSeverity::Inform,
            fixture::T0 + 13,
            None,
            false,
        );
        store.append_label(space, &note).await.unwrap();

        let app = app(&store);
        Self {
            app,
            space,
            topic: topic_id,
            root,
            mid,
            target,
            purged_target,
            author_a: author_a.id,
            author_b: author_b.id,
            target_author: target_author.id,
            labeler: labeler.id,
            ancestor_labeler: ancestor_labeler.id,
            target_labeler: target_labeler.id,
            labeler_rotation,
            labeler_head,
            labeler_rotated_head,
        }
    }
}

// r[verify req-rdr-02+3]
// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn independent_labelers_are_discoverable_over_http_alone(pool: PgPool) {
    // The defect this pins: an independent labeler (neither post author nor
    // policy signer) applied a Hide, and the snapshot / delta embedded it with
    // no evidence reference. A reference-only guest could not verify it and saw
    // the entry as Visible, while an out-of-band head turned the same record
    // into Hidden. This test's guest reads ONLY HTTP responses — no
    // `store.key_log_head`, no fixture label index — so an omitted reference is
    // a failed assertion, not a verification that silently skips the labeler.
    let probe = DiscoveryProbe::build(&pool).await;
    let space_hex = probe.space.to_hex();
    let now = fixture::T0 + 1_000_000;

    // ---- A topic-limited snapshot names the independent labeler ----
    let topic_uri = format!(
        "/v1/spaces/{space_hex}/board?topic={}&limit=50",
        probe.topic.to_hex()
    );
    let snapshot_response = get(&probe.app, &topic_uri, None).await;
    assert_eq!(
        snapshot_response.status(),
        StatusCode::OK,
        "topic page: {topic_uri}"
    );
    let snapshot: BoardPage = body(snapshot_response).await;
    let target_entry = snapshot
        .entries
        .iter()
        .find(|entry| entry.node == probe.target)
        .expect("the target is on the topic page");
    assert!(
        target_entry
            .labels
            .iter()
            .any(|label| label.labeler == probe.labeler
                && label.severity == passband_proto::LabelSeverity::Blur),
        "the snapshot embeds the independent labeler's Blur"
    );
    let snapshot_refs = page_refs(&snapshot);
    assert!(
        snapshot_refs
            .iter()
            .any(|(principal, _)| *principal == probe.labeler),
        "the snapshot must name the independent labeler's evidence head"
    );
    let labeler_head_in_snapshot = snapshot_refs
        .iter()
        .find(|(principal, _)| *principal == probe.labeler)
        .map(|(_, head)| *head)
        .expect("the labeler is named");
    assert_eq!(
        labeler_head_in_snapshot, probe.labeler_head,
        "the named head is the labeler's key-log head, not its device_seq"
    );
    assert_ne!(
        labeler_head_in_snapshot,
        u64::from(fixture::DEVICE_SEQ),
        "head 2 != device_seq 1: a reader must not infer one from the other"
    );

    // A reference-only guest — nothing but HTTP — resolves the snapshot's Blur.
    let snapshot_devices = fetch_named_evidence(&probe.app, &snapshot_refs).await;
    let blur = passband_hub::moderation::resolve(&target_entry.labels, &snapshot_devices, now);
    assert_eq!(
        blur.outcome,
        passband_hub::moderation::RenderOutcome::Blurred,
        "a guest holding only the named evidence resolves the independent labeler's Blur"
    );

    // Negative control: drop the labeler's reference and the same records no
    // longer constrain the render tree. If the snapshot had not named the
    // labeler, this is the Visible outcome the guest would have gotten.
    let without_labeler: BTreeSet<_> = snapshot_refs
        .iter()
        .copied()
        .filter(|(principal, _)| *principal != probe.labeler)
        .collect();
    let blind_devices = fetch_named_evidence(&probe.app, &without_labeler).await;
    let blind = passband_hub::moderation::resolve(&target_entry.labels, &blind_devices, now);
    assert_eq!(
        blind.outcome,
        passband_hub::moderation::RenderOutcome::Visible,
        "without the labeler's reference the Blur is unverifiable — the exact gap this contract closes"
    );

    // ---- Forged evidence is rejected even when the response names it ----
    // Mutating the signed label's severity changes its digest, so the served
    // signature no longer fits: verification fails and moderation drops it.
    let mut forged = target_entry
        .labels
        .iter()
        .find(|label| label.labeler == probe.labeler)
        .expect("the labeler's Blur")
        .clone();
    forged.severity = passband_proto::LabelSeverity::Warn;
    let (forged_outcome, dropped) =
        passband_hub::moderation::resolve_with_denials(&[forged], &snapshot_devices, now);
    assert_eq!(
        forged_outcome.outcome,
        passband_hub::moderation::RenderOutcome::Visible,
        "a forged severity cannot apply even with valid evidence for its labeler"
    );
    assert_eq!(dropped.len(), 1, "the forged record is dropped");
    assert!(matches!(dropped[0].1, LabelDenial::Signature(_)));

    // A labeler's device_seq tampered on the served record is refused too.
    let mut wrong_device = target_entry
        .labels
        .iter()
        .find(|label| label.labeler == probe.labeler)
        .expect("the labeler's Blur")
        .clone();
    wrong_device.labeler_device_seq = 77;
    let (wrong_outcome, dropped) =
        passband_hub::moderation::resolve_with_denials(&[wrong_device], &snapshot_devices, now);
    assert_eq!(
        wrong_outcome.outcome,
        passband_hub::moderation::RenderOutcome::Visible,
        "an unissued device_seq cannot apply a label"
    );
    assert!(matches!(dropped[0].1, LabelDenial::Device(_)));

    // ---- The full feed and a delta both name their own labelers ----
    let labels_uri = format!("/v1/spaces/{space_hex}/labels?after=0");
    let labels_response = get(&probe.app, &labels_uri, None).await;
    assert_eq!(
        labels_response.status(),
        StatusCode::OK,
        "labels: {labels_uri}"
    );
    let feed: LabelFeed = body(labels_response).await;
    let feed_set = feed_refs(&feed);
    assert!(
        feed_set.iter().any(|(p, _)| *p == probe.labeler),
        "the label feed names the independent labeler"
    );
    assert_eq!(
        feed_set.len(),
        feed.entries
            .iter()
            .map(|entry| entry.label.labeler)
            .collect::<BTreeSet<_>>()
            .len(),
        "one evidence reference per distinct labeler, not one per label"
    );
    let feed_devices = fetch_named_evidence(&probe.app, &feed_set).await;
    let hide_entry = feed
        .entries
        .iter()
        .find(|entry| {
            entry.label.labeler == probe.target_labeler
                && entry.label.severity == passband_proto::LabelSeverity::Hide
        })
        .expect("the target-only labeler's Hide is served");
    let hidden = passband_hub::moderation::resolve(
        std::slice::from_ref(&hide_entry.label),
        &feed_devices,
        now,
    );
    assert_eq!(
        hidden.outcome,
        passband_hub::moderation::RenderOutcome::Hidden,
        "Hide never reaches the render tree"
    );

    // A delta resumed before the two labels the independent labeler issued
    // must name the labeler and nothing whose contribution it does not serve.
    let before_new = feed
        .entries
        .iter()
        .find(|entry| entry.label.labeler == probe.labeler)
        .map(|entry| entry.seq)
        .unwrap()
        - 1;
    let delta_uri = format!("/v1/spaces/{space_hex}/labels?after={before_new}");
    let delta_response = get(&probe.app, &delta_uri, None).await;
    assert_eq!(
        delta_response.status(),
        StatusCode::OK,
        "delta: {delta_uri}"
    );
    let delta: LabelFeed = body(delta_response).await;
    assert!(!delta.entries.is_empty(), "the delta carries newer labels");
    let delta_set = feed_refs(&delta);
    let delta_labelers: BTreeSet<_> = delta
        .entries
        .iter()
        .map(|entry| entry.label.labeler)
        .collect();
    assert!(
        delta_labelers.contains(&probe.labeler),
        "the delta names the independent labeler"
    );
    assert_eq!(
        delta_set
            .iter()
            .map(|(principal, _)| *principal)
            .collect::<BTreeSet<_>>(),
        delta_labelers,
        "delta evidence names exactly the labelers of its returned records"
    );
    let delta_devices = fetch_named_evidence(&probe.app, &delta_set).await;
    let delta_labels = delta
        .entries
        .iter()
        .filter(|entry| entry.label.labeler == probe.labeler)
        .map(|entry| entry.label.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        delta_labels.len(),
        2,
        "the delta carries both of the independent labeler's target labels"
    );
    let delta_outcome = passband_hub::moderation::resolve(&delta_labels, &delta_devices, now);
    assert_eq!(
        delta_outcome.outcome,
        passband_hub::moderation::RenderOutcome::Blurred,
        "a reference-only guest resolves the delta's independent labeler labels"
    );

    // ---- The independent labeler is not a post author or policy signer ----
    assert_ne!(probe.labeler, probe.author_a);
    assert_ne!(probe.labeler, probe.author_b);
    assert_ne!(probe.labeler, probe.target_author);
    // And the probe installs no governance head, so no `/policy` path exists to
    // name the labeler: the board and label routes are the only discovery path.
    assert_eq!(
        get(&probe.app, &format!("/v1/spaces/{space_hex}/policy"), None)
            .await
            .status(),
        StatusCode::NOT_FOUND,
        "no governance head is installed in this probe"
    );

    // ---- A key-log refresh (DeviceCertIssue) moves the named head ----
    // The labeler's next response must name the new head; a reader holding the
    // old head cannot resolve a label signed by the newly issued device, while
    // the old head's URL still serves the old bytes immutably.
    let old_head = probe.labeler_head;
    let old_uri = format!("/v1/keylogs/{}/{old_head}", probe.labeler.to_hex());
    let old_response = get(&probe.app, &old_uri, None).await;
    assert_eq!(old_response.status(), StatusCode::OK);
    assert_eq!(
        old_response.headers()[header::CACHE_CONTROL],
        IMMUTABLE_CACHE_CONTROL
    );
    let old_bytes = old_response.into_body().collect().await.unwrap().to_bytes();
    let new_head = probe
        .labeler_rotated_head
        .expect("the probe labeler ships a rotated log");
    let future_uri = format!("/v1/keylogs/{}/{new_head}", probe.labeler.to_hex());
    assert_eq!(
        get(&probe.app, &future_uri, None).await.status(),
        StatusCode::NOT_FOUND,
        "the rotated head is not served before the refresh is stored"
    );
    // Store the rotation through the store's own write path (producer setup).
    let store = passband_hub::store::HubStore::new(pool.clone());
    let (rotated_state, rotated_log) = probe
        .labeler_rotation
        .as_ref()
        .expect("the probe labeler ships a rotated log");
    store
        .store_key_log(rotated_state, rotated_log)
        .await
        .unwrap();
    // The next responses name the new head, not the cached old one.
    let refreshed_feed: LabelFeed = body(get(&probe.app, &labels_uri, None).await).await;
    let refreshed_ref = refreshed_feed
        .evidence
        .iter()
        .find(|reference| reference.principal == probe.labeler)
        .expect("the labeler is named after rotation");
    assert_eq!(
        refreshed_ref.head_log_seq, new_head,
        "the feed names the rotated head on the first read after the refresh"
    );
    let refreshed_snapshot: BoardPage = body(get(&probe.app, &topic_uri, None).await).await;
    let snapshot_ref = refreshed_snapshot
        .evidence
        .iter()
        .find(|reference| reference.principal == probe.labeler)
        .expect("the labeler is named after rotation");
    assert_eq!(snapshot_ref.head_log_seq, new_head);
    // The new head's URL serves the longer log; the old head's URL still serves
    // the old bytes.
    let new_response = get(&probe.app, &future_uri, None).await;
    assert_eq!(new_response.status(), StatusCode::OK);
    let new_bytes = new_response.into_body().collect().await.unwrap().to_bytes();
    let new_evidence: AuthorEvidence = canonical_decode(&new_bytes).unwrap();
    assert_eq!(new_evidence.head_log_seq, new_head);
    let old_evidence: AuthorEvidence = canonical_decode(&old_bytes).unwrap();
    assert!(
        new_evidence.entries.len() > old_evidence.entries.len(),
        "the new head's log is longer than the old head's"
    );
    let old_again = get(&probe.app, &old_uri, None).await;
    assert_eq!(
        old_again.into_body().collect().await.unwrap().to_bytes(),
        old_bytes,
        "the old head's URL still serves the old bytes"
    );

    // Evidence is per head: the old head cannot resolve the newly issued
    // device (seq 3), the rotated head can — so a reader must fetch the URL the
    // response names rather than reuse the head it already cached.
    let old_devices =
        fetch_named_evidence(&probe.app, &BTreeSet::from([(probe.labeler, old_head)])).await;
    let new_devices =
        fetch_named_evidence(&probe.app, &BTreeSet::from([(probe.labeler, new_head)])).await;
    assert!(
        passband_crypto::DeviceResolver::device(
            &old_devices,
            &probe.labeler,
            fixture::THIRD_DEVICE_SEQ
        )
        .is_none(),
        "the old head cannot resolve the new device"
    );
    assert!(
        passband_crypto::DeviceResolver::device(
            &new_devices,
            &probe.labeler,
            fixture::THIRD_DEVICE_SEQ
        )
        .is_some(),
        "the rotated head resolves the newly issued device"
    );
}

// r[verify req-rdr-02+3]
// r[verify req-rdr-05+2]
#[sqlx::test(migrations = false)]
async fn sole_author_and_purged_permalinks_name_the_target_over_http(pool: PgPool) {
    // The defect this pins: `ThreadView` filled `evidence` from ancestors and
    // replies, so a permalink target whose author signed neither got a 200
    // with no reference for its own author. A cold guest had to fetch the
    // board to find it. This guest reads only the thread response.
    let probe = DiscoveryProbe::build(&pool).await;
    let space_hex = probe.space.to_hex();
    let now = fixture::T0 + 1_000_000;

    // ---- Sole-author target: its author signed no ancestor or reply ----
    let thread_uri = format!(
        "/v1/spaces/{space_hex}/threads/{}?limit=50",
        probe.target.to_hex()
    );
    let thread: ThreadView = body(get(&probe.app, &thread_uri, None).await).await;
    assert_eq!(thread.root, probe.target);
    let ancestor_authors: BTreeSet<_> = thread
        .ancestors
        .iter()
        .map(|entry| {
            canonical_decode::<passband_proto::WireNode>(&entry.wire_node)
                .unwrap()
                .envelope
                .author
        })
        .collect();
    assert!(
        !ancestor_authors.contains(&probe.target_author),
        "the target's author signed none of its ancestors"
    );
    let reply_authors: BTreeSet<_> = thread
        .replies
        .entries
        .iter()
        .map(|entry| {
            canonical_decode::<passband_proto::WireNode>(&entry.wire_node)
                .unwrap()
                .envelope
                .author
        })
        .collect();
    assert!(
        !reply_authors.contains(&probe.target_author),
        "the target's author signed none of its returned replies"
    );
    let refs = thread_refs(&thread);
    let target_author_head = refs
        .iter()
        .find(|(principal, _)| *principal == probe.target_author)
        .map(|(_, head)| *head)
        .expect(
            "the thread's evidence names the target's own author even though it signed no other thread entry",
        );
    assert_eq!(
        target_author_head, 2,
        "the named head is the target author's key-log head (genesis + two devices), not device_seq 1"
    );
    assert_ne!(
        target_author_head,
        u64::from(fixture::DEVICE_SEQ),
        "head 2 != device_seq 1: the reference cannot be derived from device_seq"
    );
    // A reference-only guest verifies the target's signature from the thread
    // response's evidence plus its `/v1/nodes/{node}` bytes.
    let devices = fetch_named_evidence(&probe.app, &refs).await;
    let node_response = get(
        &probe.app,
        &format!("/v1/nodes/{}", probe.target.to_hex()),
        None,
    )
    .await;
    assert_eq!(node_response.status(), StatusCode::OK);
    let node_wire: passband_proto::WireNode = body(node_response).await;
    let device = passband_crypto::DeviceResolver::device(
        &devices,
        &node_wire.envelope.author,
        node_wire.envelope.device_seq,
    )
    .expect("the thread's evidence resolves the target's signing device");
    passband_crypto::verify_signature(
        passband_proto::SignatureContext::Node,
        &probe.target.0,
        &device.signer.ed25519,
        device.signer.ml_dsa_65.as_deref(),
        &node_wire.envelope.signature,
    )
    .expect("the target's signature verifies from the thread's named evidence");

    // Negative control: without the target author's reference the guest cannot
    // resolve its device, which is what the old response left it with.
    let without_target: BTreeSet<_> = refs
        .iter()
        .copied()
        .filter(|(principal, _)| *principal != probe.target_author)
        .collect();
    let blind = fetch_named_evidence(&probe.app, &without_target).await;
    assert!(
        passband_crypto::DeviceResolver::device(
            &blind,
            &node_wire.envelope.author,
            node_wire.envelope.device_seq
        )
        .is_none(),
        "without the thread naming the target's author, no device resolves — the permalink gap"
    );

    // The thread's evidence also names the labelers the root's own moderation
    // needs — the Blur signer — and the ancestor labeler who signed `mid`'s
    // Collapse. A reference-only guest with just `thread.evidence` resolves
    // both from the same response, and the target's own moderation signer is
    // named even though it signed no ancestor or reply.
    assert!(
        refs.iter()
            .any(|(principal, _)| *principal == probe.labeler),
        "the thread's evidence names the independent labeler for the target's own labels"
    );
    assert!(
        refs.iter()
            .any(|(principal, _)| *principal == probe.ancestor_labeler),
        "the thread's evidence names the ancestor labeler"
    );
    // The Blur signer labels only the target (no ancestor, no reply), so the
    // thread's reference to it can come only from the target's own moderation.
    assert_ne!(
        probe.labeler, probe.ancestor_labeler,
        "the target Blur signer labels no ancestor"
    );
    assert_ne!(
        probe.labeler, probe.author_b,
        "the target Blur signer is not a reply author"
    );
    let thread_feed: LabelFeed = body(
        get(
            &probe.app,
            &format!("/v1/spaces/{space_hex}/labels?after=0"),
            None,
        )
        .await,
    )
    .await;
    let target_labels: Vec<_> = thread_feed
        .entries
        .iter()
        .filter(
            |entry| matches!(entry.label.target, LabelTarget::Node { id } if id == probe.target),
        )
        .map(|entry| entry.label.clone())
        .collect();
    let thread_outcome = passband_hub::moderation::resolve(&target_labels, &devices, now);
    assert_eq!(
        thread_outcome.outcome,
        passband_hub::moderation::RenderOutcome::Blurred,
        "the same HTTP-only evidence table resolves the target's Blur"
    );
    // And a thread-evidence-only guest (no `/labels`-named evidence) can
    // resolve the target's Blur too.
    let refs_only = fetch_named_evidence(&probe.app, &refs).await;
    let refs_outcome = passband_hub::moderation::resolve(&target_labels, &refs_only, now);
    assert_eq!(
        refs_outcome.outcome,
        passband_hub::moderation::RenderOutcome::Blurred,
        "the thread response alone names the Blur signer"
    );

    // ---- Purged target: position, ancestors, envelope evidence, moderation ----
    let purged_uri = format!(
        "/v1/spaces/{space_hex}/threads/{}?limit=50",
        probe.purged_target.to_hex()
    );
    let purged: ThreadView = body(get(&probe.app, &purged_uri, None).await).await;
    assert_eq!(purged.root, probe.purged_target);
    // Position and causal ancestor order: root -> mid -> purged_target.
    let ancestor_nodes: Vec<NodeId> = purged.ancestors.iter().map(|entry| entry.node).collect();
    assert_eq!(
        ancestor_nodes,
        vec![probe.root, probe.mid],
        "a purged target keeps its causal ancestor order"
    );
    // Envelope still verifies, payload is null, and the purged state is explicit.
    let purged_node_uri = format!("/v1/nodes/{}", probe.purged_target.to_hex());
    let purged_node: passband_proto::WireNode =
        body(get(&probe.app, &purged_node_uri, None).await).await;
    assert!(purged_node.payload.is_none(), "payload: null after purge");
    assert_eq!(
        passband_proto::node_id(&purged_node.envelope),
        probe.purged_target
    );
    purged_node
        .verify_payload()
        .expect("a purged envelope still commits");
    assert_eq!(purged_node.envelope.author, probe.target_author);
    let purged_thread_refs = thread_refs(&purged);
    assert!(
        purged_thread_refs
            .iter()
            .any(|(p, _)| *p == probe.target_author),
        "the purged target's thread names its envelope author's evidence"
    );
    assert!(
        purged_thread_refs
            .iter()
            .any(|(p, _)| *p == probe.target_labeler),
        "the purged target's thread names the Hide signer — a labeler distinct from every ancestor and reply labeler"
    );
    assert_ne!(
        probe.target_labeler, probe.labeler,
        "the target moderation signer is distinct from the Blur signer"
    );
    assert_ne!(
        probe.target_labeler, probe.ancestor_labeler,
        "the target moderation signer labels no ancestor or reply"
    );
    let purged_devices = fetch_named_evidence(&probe.app, &purged_thread_refs).await;
    let purged_device = passband_crypto::DeviceResolver::device(
        &purged_devices,
        &purged_node.envelope.author,
        purged_node.envelope.device_seq,
    )
    .expect("the purged target's envelope author resolves from HTTP evidence");
    passband_crypto::verify_signature(
        passband_proto::SignatureContext::Node,
        &probe.purged_target.0,
        &purged_device.signer.ed25519,
        purged_device.signer.ml_dsa_65.as_deref(),
        &purged_node.envelope.signature,
    )
    .expect("a purged target's envelope signature still verifies from evidence");

    // Moderation of the purged target: its Hide targets the root itself and is
    // signed by `target_labeler`, which labels nothing else. The thread
    // response names that signer, so a guest holding only the thread's
    // evidence resolves the Hide to Hidden — without reading `/labels`, and
    // without the signer being masked by an ancestor's or reply's labeler.
    let feed_response = get(
        &probe.app,
        &format!("/v1/spaces/{space_hex}/labels?after=0"),
        None,
    )
    .await;
    assert_eq!(feed_response.status(), StatusCode::OK);
    let feed: LabelFeed = body(feed_response).await;
    assert!(
        feed_refs(&feed)
            .iter()
            .any(|(principal, _)| *principal == probe.target_labeler),
        "the label feed names the target moderation signer for the purged target's Hide"
    );
    let purged_labels: Vec<_> = feed
        .entries
        .iter()
        .filter(|entry| {
            matches!(entry.label.target, LabelTarget::Node { id } if id == probe.purged_target)
        })
        .map(|entry| entry.label.clone())
        .collect();
    let outcome = passband_hub::moderation::resolve(&purged_labels, &purged_devices, now);
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Hidden,
        "moderation of a purged target resolves from the thread's HTTP-only evidence alone"
    );
    // Negative control: without the target moderation signer in the thread
    // evidence, the Hide cannot be verified and the purged target renders
    // Visible — so the assertion above depends on the thread naming it.
    let without_target_labeler: BTreeSet<_> = purged_thread_refs
        .iter()
        .copied()
        .filter(|(p, _)| *p != probe.target_labeler)
        .collect();
    let blind_thread = fetch_named_evidence(&probe.app, &without_target_labeler).await;
    let blind_outcome = passband_hub::moderation::resolve(&purged_labels, &blind_thread, now);
    assert_eq!(
        blind_outcome.outcome,
        passband_hub::moderation::RenderOutcome::Visible,
        "without the thread naming the target moderation signer, the purged target's Hide is unverifiable"
    );

    // ---- Non-public / unknown Spaces stay indistinguishable ----
    // The same thread path for a non-public Space answers the identical 404;
    // no evidence reference is ever produced for it.
    let mut observed: Option<Observed> = None;
    for uri in [
        format!(
            "/v1/spaces/{}/threads/{}",
            fixture::UNLISTED_SPACE.to_hex(),
            probe.target.to_hex()
        ),
        format!(
            "/v1/spaces/{}/threads/{}",
            fixture::E2EE_SPACE.to_hex(),
            probe.target.to_hex()
        ),
        format!(
            "/v1/spaces/{}/threads/{}",
            SpaceId([0xEE; 32]).to_hex(),
            probe.target.to_hex()
        ),
        format!(
            "/v1/spaces/{space_hex}/threads/{}",
            NodeId([0xAB; 32]).to_hex()
        ),
    ] {
        let seen = observe(get(&probe.app, &uri, None).await).await;
        assert_eq!(seen.0, 404, "{uri}");
        assert!(seen.1.is_empty(), "{uri} has an empty body");
        match &observed {
            None => observed = Some(seen),
            Some(want) => assert_eq!(*want, seen, "{uri} must be indistinguishable"),
        }
    }
    // A non-public Space's labels path is the same refusal too, so no labeler
    // evidence reference leaks for it.
    for uri in [
        format!(
            "/v1/spaces/{}/labels?after=0",
            fixture::UNLISTED_SPACE.to_hex()
        ),
        format!("/v1/spaces/{}/labels?after=0", fixture::E2EE_SPACE.to_hex()),
    ] {
        let seen = observe(get(&probe.app, &uri, None).await).await;
        assert_eq!(seen.0, 404, "{uri}");
        assert_eq!(
            seen,
            observed.clone().unwrap(),
            "{uri} must be indistinguishable"
        );
    }
}

// r[verify req-rdr-02+3]
#[sqlx::test(migrations = false)]
async fn missing_required_key_log_fails_closed_on_every_evidence_path(pool: PgPool) {
    // Round-1 review defect: `Reader::evidence_for_principals` used to skip a
    // required signer whose key-log head the Hub did not hold, still answering
    // `200` with an incomplete evidence set. An HTTP-only guest would then be
    // unable to verify that signer's label and could render a verified `Hide`
    // as `Visible`. The read must fail closed as unavailable (`REQ-RDR-02`):
    // `503`, `no-store`, empty body — never a narrowed `200`, and never a
    // cacheable absence or a `304` against a previously valid ETag.
    let probe = DiscoveryProbe::build(&pool).await;
    let space_hex = probe.space.to_hex();
    let topic_board = format!(
        "/v1/spaces/{space_hex}/board?topic={}&limit=50",
        probe.topic.to_hex()
    );
    let labels_uri = format!("/v1/spaces/{space_hex}/labels?after=0");
    let target_thread = format!(
        "/v1/spaces/{space_hex}/threads/{}?limit=50",
        probe.target.to_hex()
    );
    let purged_thread = format!(
        "/v1/spaces/{space_hex}/threads/{}?limit=50",
        probe.purged_target.to_hex()
    );

    // Healthy baseline, and the ETag a cache would hold for the target thread.
    let baseline_thread = get(&probe.app, &target_thread, None).await;
    assert_eq!(baseline_thread.status(), StatusCode::OK);
    let thread_etag = header_of(&baseline_thread, header::ETAG);
    for uri in [&topic_board, &labels_uri, &target_thread, &purged_thread] {
        assert_eq!(
            get(&probe.app, uri, None).await.status(),
            StatusCode::OK,
            "{uri} is healthy before the key log is removed"
        );
    }

    // Producer-side setup: drop the independent labeler's key log. It signs
    // the target's Blur and the note on the target, so the snapshot, the label
    // feed, and the target's thread all require its head; the purged target's
    // thread requires none of its labels, so that read stays healthy.
    sqlx::query("DELETE FROM principal_key_log WHERE principal_id = $1")
        .bind(probe.labeler.0.as_slice())
        .execute(&pool)
        .await
        .unwrap();

    for uri in [&topic_board, &labels_uri, &target_thread] {
        let response = get(&probe.app, uri, None).await;
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{uri} must fail closed when a required signer has no key-log head"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store",
            "{uri} unavailable must not be cached"
        );
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty(),
            "{uri} unavailable carries no body"
        );
        // Not a 304 against the ETag from when the response was complete, and
        // not the cacheable absence 404.
        assert_eq!(
            get(&probe.app, uri, Some(&thread_etag)).await.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{uri} must not revalidate to 304 while a required signer is missing"
        );
        assert_ne!(
            get(&probe.app, uri, None).await.status(),
            StatusCode::NOT_FOUND,
            "{uri} must not collapse into a hiding decision"
        );
    }
    // The purged target's thread does not serve the missing labeler's records,
    // so it is unaffected: the failure is tied to the read that requires it.
    assert_eq!(
        get(&probe.app, &purged_thread, None).await.status(),
        StatusCode::OK,
        "a read that does not require the missing signer stays healthy"
    );

    // Now drop the purged target's own moderation signer: its thread requires
    // that signer, so the purged permalink fails closed too.
    sqlx::query("DELETE FROM principal_key_log WHERE principal_id = $1")
        .bind(probe.target_labeler.0.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let purged_response = get(&probe.app, &purged_thread, None).await;
    assert_eq!(
        purged_response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the purged permalink fails closed when its moderation signer has no head"
    );
    assert_eq!(purged_response.headers()[header::CACHE_CONTROL], "no-store");
}

// r[verify req-rdr-02+3]
// r[verify req-rdr-06+3]
#[sqlx::test(migrations = false)]
async fn missing_policy_signer_head_fails_closed_at_policy_and_board(pool: PgPool) {
    // Same rule on the sealed fixture: `/policy` names the governance chain's
    // author and approving steward (authors[0]); if the Hub holds no key-log
    // head for that steward, the policy fails closed as unavailable instead of
    // serving a chain whose evidence is incomplete (`REQ-RDR-02`,
    // `REQ-RDR-06`).
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let policy_uri = format!("/v1/spaces/{}/policy", fixture.space.to_hex());
    let board_uri = format!("/v1/spaces/{}/board?limit=50", fixture.space.to_hex());
    assert_eq!(
        get(&app, &policy_uri, None).await.status(),
        StatusCode::OK,
        "the policy is healthy before the steward key log is removed"
    );
    // The governance chain names its own author and approving steward; read
    // that principal from the stored chain rather than assuming an index.
    let chain = store.governance_chain(fixture.space).await.unwrap();
    let steward = chain
        .first()
        .expect("a stored governance chain")
        .wire
        .envelope
        .author;
    let deleted = sqlx::query("DELETE FROM principal_key_log WHERE principal_id = $1")
        .bind(steward.0.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        deleted.rows_affected() > 0,
        "the steward's log rows are deleted"
    );
    let policy = get(&app, &policy_uri, None).await;
    assert_eq!(
        policy.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "/policy must fail closed when a governance signer has no key-log head"
    );
    assert_eq!(policy.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        policy
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    // The same steward authored fixture posts, so the board that requires its
    // head fails closed too rather than serving an incomplete evidence set.
    assert_eq!(
        get(&app, &board_uri, None).await.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the board must fail closed when an entry author has no key-log head"
    );
}

/// #191: verified intake accepts the sealed Tier 1 fixture. Every one of the
/// 500 posts and three naming ops passes `IntakeVerifier` against the fixture's
/// own key logs (the rotating principal's longer log included), under the
/// Tier 1 evidence-free fallback (RFC 002 §2.5.4) a guest with no ordered
/// stream uses. The unlisted Space's nodes pass the same check.
#[test]
fn the_tier1_fixture_passes_verified_intake() {
    let fixture = tier1::fixture::load().expect("the sealed fixture loads");
    let mut cache = passband_core::SpaceCache::open_in_memory().expect("cache");
    cache
        .register_space(passband_core::SpaceConfig {
            space_id: fixture.space,
            visibility: passband_proto::SpaceVisibility::PublicSigned,
        })
        .expect("register");
    let mut verifier =
        passband_core::IntakeVerifier::load(&cache, fixture.space).expect("verifier");
    // The guest has no ordered stream, so the evidence-free fallback applies
    // (RFC 002 §2.5.4), and it verifies the governance chain and the steward's
    // grants itself before accepting any naming op (#191 review round 1).
    verifier.allow_evidence_free();
    for author in &fixture.authors {
        verifier
            .install_key_log(&author.log)
            .expect("key log installs");
        if let Some(longer) = &author.rotated_log {
            verifier
                .install_key_log(longer)
                .expect("rotated key log installs");
        }
    }
    let chain: Vec<passband_core::GovernanceChainEntry> =
        [&fixture.policy_genesis, &fixture.policy_signed]
            .iter()
            .map(|(wire, records)| passband_core::GovernanceChainEntry {
                wire: wire.clone(),
                approvals: tier1::fixture::approvals(records)
                    .into_iter()
                    .cloned()
                    .collect(),
            })
            .collect();
    verifier
        .install_governance_chain(&chain)
        .expect("fixture governance chain verifies");
    for record in &fixture.grants {
        verifier
            .verify_record(record, None)
            .expect("fixture grant verifies");
    }
    for wire in &fixture.posts {
        verifier
            .ingest_node(&mut cache, wire, None)
            .unwrap_or_else(|error| panic!("a fixture post failed intake: {error}"));
    }
    for op in &fixture.naming {
        verifier
            .ingest_naming_op(&mut cache, op, None)
            .unwrap_or_else(|error| panic!("a fixture naming op failed intake: {error}"));
    }
    assert_eq!(
        cache.linear_stream(fixture.space).expect("stream").len(),
        fixture.posts.len()
    );

    let mut unlisted = passband_core::SpaceCache::open_in_memory().expect("cache");
    unlisted
        .register_space(passband_core::SpaceConfig {
            space_id: fixture::UNLISTED_SPACE,
            visibility: passband_proto::SpaceVisibility::UnlistedAuthGated,
        })
        .expect("register");
    let mut unlisted_verifier =
        passband_core::IntakeVerifier::load(&unlisted, fixture::UNLISTED_SPACE).expect("verifier");
    unlisted_verifier.allow_evidence_free();
    for author in &fixture.authors {
        unlisted_verifier
            .install_key_log(&author.log)
            .expect("key log installs");
        if let Some(longer) = &author.rotated_log {
            unlisted_verifier
                .install_key_log(longer)
                .expect("rotated key log installs");
        }
    }
    let (wire, approvals) = &fixture.unlisted_genesis;
    unlisted_verifier
        .install_governance_chain(&[passband_core::GovernanceChainEntry {
            wire: wire.clone(),
            approvals: fixture::approvals(approvals).into_iter().cloned().collect(),
        }])
        .unwrap();
    for record in &fixture.unlisted_grants {
        unlisted_verifier.verify_record(record, None).unwrap();
    }
    for wire in &fixture.unlisted {
        unlisted_verifier
            .ingest_node(&mut unlisted, wire, None)
            .unwrap_or_else(|error| panic!("an unlisted fixture post failed intake: {error}"));
    }
}
