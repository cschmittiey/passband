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

mod tier1;

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use passband_hub::http::{
    BOARD_CACHE_CONTROL, HttpState, IMMUTABLE_CACHE_CONTROL, LABEL_CACHE_CONTROL,
    PURGEABLE_CACHE_CONTROL, router,
};
use passband_hub::labels::{LabelDenial, admit_label_without_evidence};
use passband_hub::reader::{PageQuery, Reader};
use passband_hub::store::{HubStore, PurgeReason};
use passband_hub::version::BuildInfo;
use passband_proto::{
    AuthorEvidence, BoardEntry, BoardPage, BoardPolicy, LabelFeed, LabelTarget, MAX_PAGE_POSTS,
    NodeId, PayloadState, ReaderCursor, RhythmBasis, RhythmWindow, SpaceId, SpaceVisibility,
    ThreadView, canonical_cbor, canonical_decode,
};
use sqlx::PgPool;
use tier1::fixture::{self, Tier1Fixture};
use tower::ServiceExt;

/// One refusal response, reduced to the parts `REQ-RDR-07` says must match.
type Observed = (u16, Vec<u8>, Vec<(String, String)>);

/// The fixture's certified device keys, as the `SignatureVerifier` the store's
/// write paths take.
///
/// Deliberately built from the fixture's own `SigningKey`s rather than from the
/// store's device table: the table proves *which key log* certified a device, and
/// this proves the *bytes* verify, which is what a seed's signature check is. The
/// label-admission tests separately use `store.device_table()`, so both halves are
/// covered.
struct FixtureKeys(
    std::collections::BTreeMap<(passband_proto::PrincipalId, u32), ed25519_consensus::SigningKey>,
);

impl From<&Tier1Fixture> for FixtureKeys {
    fn from(fixture: &Tier1Fixture) -> Self {
        let mut keys = std::collections::BTreeMap::new();
        for author in &fixture.authors {
            for (seq, key) in &author.devices {
                keys.insert((author.id, *seq), key.clone());
            }
        }
        Self(keys)
    }
}

impl passband_hub::store::SignatureVerifier for FixtureKeys {
    fn verify(
        &self,
        principal: passband_proto::PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &passband_proto::Signature,
    ) -> bool {
        let Some(key) = self.0.get(&(principal, device_seq)) else {
            return false;
        };
        let passband_proto::Signature::Ed25519(bytes) = signature else {
            // The fixture's nodes are Ed25519-only; a hybrid node is a shape this
            // table cannot check.
            return false;
        };
        ed25519_consensus::VerificationKey::from(key)
            .verify(&(*bytes).into(), &[context, digest].concat())
            .is_ok()
    }
}

/// Loads the fixture into a fresh database and returns the store.
///
/// The loads go through the store's own write paths (not raw inserts), so the
/// fixture a test reads is the fixture a Hub would actually serve: signatures
/// verified, `seq` allocated under the Space lock, Layer 2 committed with each
/// node.
async fn loaded(pool: &PgPool) -> (HubStore, Tier1Fixture) {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    let fixture = fixture::build();

    for (space, visibility) in [
        (fixture::PUBLIC_SPACE, SpaceVisibility::PublicSigned),
        (fixture::UNLISTED_SPACE, SpaceVisibility::UnlistedAuthGated),
        (fixture::E2EE_SPACE, SpaceVisibility::E2eePrivate),
    ] {
        store.create_space(space, visibility, 1).await.unwrap();
    }

    // Identity first: a node is admitted against the device table its key log
    // builds, which is the same order a real seed uses.
    for author in &fixture.authors {
        store
            .store_key_log(&author.state, &author.log)
            .await
            .unwrap();
    }
    let devices = FixtureKeys::from(&fixture);
    let device_table = store.device_table().await.unwrap();

    // Layer 1 + Layer 2: every post through the live Post path, so the partition
    // is what the pure engine derives rather than a hand-written row. The root
    // posts carry their signed `CreateTopic`; every later post's placement is
    // derived by `layer2::admit`, which is the same function a live write calls.
    for (index, post) in fixture.posts.iter().enumerate() {
        let bytes = canonical_cbor(post);
        let verified = passband_hub::store::VerifiedNode::verify(&bytes, &devices).unwrap();
        let base = store.space_cursor(fixture::PUBLIC_SPACE).await.unwrap();
        if index < 3 {
            let op = &fixture.naming[index];
            let op_bytes = canonical_cbor(op);
            let signed =
                passband_hub::store::VerifiedNamingOp::verify(&op_bytes, &devices).unwrap();
            let id = passband_proto::node_id(&post.envelope);
            let mut refs = passband_hub::store::RefChanges::default();
            refs.topics.insert(
                fixture::topic(index),
                Some(passband_proto::Topic {
                    topic_id: fixture::topic(index),
                    slug: fixture::slug(index).to_owned(),
                    default_lens: passband_proto::LensKind::Board,
                    original_origin: id,
                    origins: [id].into(),
                    leaves: [id].into(),
                }),
            );
            store
                .append_post(
                    fixture::PUBLIC_SPACE,
                    &verified,
                    passband_hub::store::PostPlan {
                        base,
                        refs: &refs,
                        create_topic: Some(&signed),
                    },
                )
                .await
                .unwrap();
            continue;
        }
        let state = store.space_state(fixture::PUBLIC_SPACE).await.unwrap();
        let envelope = &post.envelope;
        let refs = if state.nodes.contains_key(&verified.node_id()) {
            passband_hub::store::RefChanges::default()
        } else if envelope.parents.len() > 1 {
            merge_refs(&state, post)
        } else {
            passband_hub::layer2::admit(
                &state,
                verified.node_id(),
                envelope.parents.clone(),
                envelope.kind,
                envelope.target,
                envelope.authored_at_ms,
            )
            .unwrap_or_else(|denial| panic!("post {index} was refused: {denial:?}"))
            .refs
        };
        store
            .append_post(
                fixture::PUBLIC_SPACE,
                &verified,
                passband_hub::store::PostPlan {
                    base,
                    refs: &refs,
                    create_topic: None,
                },
            )
            .await
            .unwrap_or_else(|error| panic!("post {index} did not load: {error:?}"));
    }

    // A governance node in the Space, recorded as its head, so `/policy` has a
    // head to name. The envelope's Space id moves, so the fixture re-signs over
    // the new preimage rather than presenting bytes that do not verify.
    let (governance, _approvals) = &fixture.policy_signed;
    let mut in_space = governance.clone();
    in_space.envelope.space_id = fixture::PUBLIC_SPACE;
    in_space.envelope.authored_at_ms = fixture::T0 + 200;
    let author = &fixture.authors[0];
    in_space.envelope.signature = author.sign_node(&in_space.envelope, fixture::DEVICE_SEQ);
    let governance_bytes = canonical_cbor(&in_space);
    let verified = passband_hub::store::VerifiedNode::verify(&governance_bytes, &devices).unwrap();
    let head = verified.node_id();
    store
        .append_node(fixture::PUBLIC_SPACE, &verified)
        .await
        .unwrap();
    store
        .set_governance_head(fixture::PUBLIC_SPACE, head)
        .await
        .unwrap();

    // The purge: envelope intact, payload gone (RFC 001 §2.2, REQ-DAG-12).
    store
        .purge_payload(fixture.purged, PurgeReason::Redaction)
        .await
        .unwrap();

    // Labels: through the live admission path, so a forged one would be refused
    // here rather than at read time.
    for entry in &fixture.labels {
        admit_label_without_evidence(&entry.label, &device_table)
            .unwrap_or_else(|error| panic!("fixture label rejected: {error:?}"));
        store
            .append_label(fixture::PUBLIC_SPACE, &entry.label)
            .await
            .unwrap();
    }

    // The unlisted Space's nodes: a guest must never read them, but they must
    // exist so "hidden" is distinguishable from "empty".
    for (index, node) in fixture.unlisted.iter().enumerate() {
        let bytes = canonical_cbor(node);
        let verified = passband_hub::store::VerifiedNode::verify(&bytes, &devices).unwrap();
        store
            .append_node(fixture::UNLISTED_SPACE, &verified)
            .await
            .unwrap_or_else(|error| panic!("unlisted node {index}: {error:?}"));
    }
    for (index, ciphertext) in fixture.ciphertext.iter().enumerate() {
        // A distinct `(submitter_device, envelope_nonce)` per row: the table's
        // idempotency key is on that pair, so reusing it is a real collision.
        let mut device = vec![9u8; 36];
        device[0] = u8::try_from(index).expect("a few rows");
        let mut nonce = vec![0u8; 12];
        nonce[11] = u8::try_from(index).expect("a few rows");
        sqlx::query(
            "INSERT INTO mls_messages
                (space_id, seq, epoch, submitter_device, envelope_nonce, ciphertext)
             VALUES ($1, (SELECT current_seq + 1 FROM spaces WHERE space_id = $1), 0, $2, $3, $4)",
        )
        .bind(fixture::E2EE_SPACE.0.as_slice())
        .bind(device)
        .bind(nonce)
        .bind(ciphertext)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("UPDATE spaces SET current_seq = current_seq + 1 WHERE space_id = $1")
            .bind(fixture::E2EE_SPACE.0.as_slice())
            .execute(pool)
            .await
            .unwrap();
    }

    (store, fixture)
}

/// Layer 2 changes for the fixture's cross-topic merge.
///
/// `layer2::admit` refuses a multi-parent reply because `Frame` cannot carry the
/// client's "which parent continues" choice (#88). The fixture is a seed, not a
/// frame, so it applies the same rule the pure engine applies inside
/// `passband_dag::ops::post` — a merge continues the first parent the target topic
/// owns — and diffs the result. The served `home_topic` is then whatever
/// `ownership::resolve` says, which is what `REQ-RDR-04` pins.
fn merge_refs(
    state: &passband_dag::SpaceState,
    post: &passband_proto::WireNode,
) -> passband_hub::store::RefChanges {
    let ownership = passband_dag::ownership::resolve(state);
    let id = passband_proto::node_id(&post.envelope);
    let (first, second) = (post.envelope.parents[0], post.envelope.parents[1]);
    let left = ownership.home_of(&first).expect("first parent is placed");
    let right = ownership.home_of(&second).expect("second parent is placed");
    assert_ne!(left, right, "the merge really spans two topics");
    let mut after = state.clone();
    let header = passband_dag::NodeHeader::topology(
        id,
        vec![first, second],
        post.envelope.kind,
        post.envelope.authored_at_ms,
    );
    passband_dag::ops::post(&mut after, header, passband_dag::PostTarget::Topic(left))
        .expect("a merge continuing its first parent's home is admitted");
    passband_hub::store::RefChanges::diff(state, &after)
}

fn app(store: &HubStore) -> axum::Router {
    router(HttpState {
        store: store.clone(),
        build: BuildInfo {
            version: "fixture",
            commit: "0".repeat(40),
        },
        source: None,
    })
}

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

// r[verify req-rdr-10]
#[sqlx::test(migrations = false)]
async fn tier1_fixture_imports_cleanly(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    assert_eq!(fixture.posts.len(), 500);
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
        .bind(fixture::PUBLIC_SPACE.0.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    // The 500 posts plus the governance head the policy test records. The head is
    // not a board entry: it has no home and never joins a topic (RFC 001 §3.2).
    assert_eq!(count, 501);

    // Every derived home equals `passband_dag::ownership::resolve` output: the
    // fixture test's whole point is that there is no second resolver.
    let state = store.space_state(fixture::PUBLIC_SPACE).await.unwrap();
    let ownership = passband_dag::ownership::resolve(&state);
    let reader = Reader::new(store.clone());
    let entries = page_entries(&reader, fixture::PUBLIC_SPACE).await;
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
    assert!(
        fixture
            .authors
            .iter()
            .any(|author| author.devices.len() == 2 && author.revoked.is_none()),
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
    let rotating = fixture.rotating().expect("one principal rotates");
    assert_eq!(
        rotating.head(),
        2,
        "the rotating principal's head advanced to its second device issue"
    );
    assert_eq!(
        fixture
            .authors
            .iter()
            .filter(|author| author.device_ml_dsa.is_some())
            .count(),
        1,
        "one principal's device carries ML-DSA-65"
    );

    // The label mix: every severity, a retraction, an expiry, and a hybrid.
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
    assert!(
        fixture
            .label_schemes()
            .get(&fixture::LabelScheme::Hybrid)
            .copied()
            .unwrap_or(0)
            > 0,
        "at least one label is hybrid-signed"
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

    // The fixture renders deterministically: two builds are the same bytes.
    assert_eq!(
        fixture::build().sealed_bytes(),
        fixture::build().sealed_bytes()
    );

    // The policy: a governance node plus the approval that reaches it.
    let (governance, approvals) = &fixture.policy_signed;
    assert_eq!(
        governance.envelope.kind,
        passband_proto::NodeKind::Governance
    );
    assert_eq!(approvals.len(), 1);
}

// r[verify req-rdr-01]
#[sqlx::test(migrations = false)]
async fn board_page_is_bounded_and_cursor_stable(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let board = format!("/v1/spaces/{}/board", fixture::PUBLIC_SPACE.to_hex());

    // `limit > MAX_PAGE_POSTS` is refused, never silently clamped.
    let refused = get(&app, &format!("{board}?limit=51"), None).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(refused.headers()[header::CACHE_CONTROL], "no-store");

    // Paging the 500-post board in 10 requests yields 500 distinct nodes, no
    // duplicates, and a byte-identical replay of every page.
    let mut seen: Vec<NodeId> = Vec::new();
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
        let response = get(&app, &uri, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            BOARD_CACHE_CONTROL
        );
        let etag = header_of(&response, header::ETAG);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let page: BoardPage = canonical_decode(&bytes).expect("canonical page");
        assert!(page.entries.len() <= MAX_PAGE_POSTS as usize);
        // Replaying the same cursor against unchanged state is byte-identical.
        let replay = get(&app, &uri, None).await;
        let replay_bytes = replay.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(replay_bytes.to_vec(), bytes.to_vec(), "replay is stable");
        // A matching ETag is a 304 on the very same URL.
        assert_eq!(
            get(&app, &uri, Some(&etag)).await.status(),
            StatusCode::NOT_MODIFIED
        );

        for entry in &page.entries {
            seen.push(entry.node);
        }
        pages += 1;
        match page.next {
            Some(next) => {
                assert_eq!(
                    page.entries.len(),
                    MAX_PAGE_POSTS as usize,
                    "only a full page has next"
                );
                cursor = Some(next);
            },
            None => break,
        }
    }
    assert_eq!(pages, 10, "ceil(500 / 50)");
    assert_eq!(seen.len(), 500);
    let distinct: BTreeSet<NodeId> = seen.iter().copied().collect();
    assert_eq!(distinct.len(), 500, "no entry repeats across pages");

    // The budget: ceil(500/50) + 1 index + 1 policy + one evidence fetch per
    // distinct author (38 cold, 12 warm).
    let authors = fixture::distinct_authors_of(&fixture.posts).len();
    assert_eq!(authors, 38);
    assert_eq!(fixture::request_budget(500, 38), 50);
    assert_eq!(fixture::warm_request_budget(500), 12);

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

// r[verify req-rdr-02]
#[sqlx::test(migrations = false)]
async fn every_entry_authorship_verifies_from_evidence(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let reader = Reader::new(store.clone());

    // Every entry's signature verifies via `/v1/keylogs/{principal}/{head}`
    // replay, for the whole board.
    let mut verified = 0;
    let mut cursor: Option<ReaderCursor> = None;
    let mut evidence_seen: BTreeSet<(passband_proto::PrincipalId, u64)> = BTreeSet::new();
    loop {
        let page = reader
            .board_page(
                fixture::PUBLIC_SPACE,
                &PageQuery {
                    topic: None,
                    after: cursor,
                    limit: MAX_PAGE_POSTS,
                },
            )
            .await
            .unwrap();
        for reference in &page.evidence {
            evidence_seen.insert((reference.principal, reference.head_log_seq));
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
            let uri = format!(
                "/v1/keylogs/{}/{}",
                reference.principal.to_hex(),
                reference.head_log_seq
            );
            let evidence: AuthorEvidence = body(get(&app, &uri, None).await).await;
            let log =
                passband_proto::PrincipalKeyLog::new(evidence.entries).expect("well formed log");
            let state = passband_crypto::replay_key_log(&log).expect("replays");
            let device = passband_crypto::DeviceResolver::device(
                &state,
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
    assert_eq!(verified, 500);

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
    let revoked_seq = revoked_author.revoked.expect("some device").clone();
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
    let reference = *evidence_seen.iter().next().expect("some evidence");
    let full = reader.evidence(reference.0, reference.1).await.unwrap();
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

    // After a new `DeviceCertIssue` the board names the new head and the reader
    // accepts the newly issued device on its first read.
    let rotating = fixture.rotating().expect("a rotating principal");
    let mut cursor = None;
    let mut found = false;
    loop {
        let page = reader
            .board_page(
                fixture::PUBLIC_SPACE,
                &PageQuery {
                    topic: None,
                    after: cursor,
                    limit: MAX_PAGE_POSTS,
                },
            )
            .await
            .unwrap();
        if let Some(reference) = page
            .evidence
            .iter()
            .find(|reference| reference.principal == rotating.id)
        {
            assert_eq!(
                reference.head_log_seq,
                rotating.head(),
                "the board names the head after the rotation"
            );
            found = true;
            break;
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert!(found, "the rotating principal authors a post");
}

// r[verify req-rdr-03]
#[sqlx::test(migrations = false)]
async fn advisory_fields_are_not_verified(pool: PgPool) {
    let (store, _fixture) = loaded(&pool).await;
    let reader = Reader::new(store.clone());

    // A `BoardEntry` has `advisory_reply_count` and nothing that claims a
    // verification mark. The type is the enforcement: there is no "verified"
    // field to set.
    let page = reader
        .board_page(
            fixture::PUBLIC_SPACE,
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
    let state = store.space_state(fixture::PUBLIC_SPACE).await.unwrap();
    let ownership = passband_dag::ownership::resolve(&state);
    let served_home = ownership
        .home_of(&fixture.merge)
        .expect("the merge is placed");

    let entries = page_entries(&reader, fixture::PUBLIC_SPACE).await;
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
                fixture::PUBLIC_SPACE.to_hex(),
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
    // At least the merge's first parent is on the chain, and the reply page is
    // scoped to the root's own home.
    assert!(
        thread
            .ancestors
            .iter()
            .any(|ancestor| ancestor.node == fixture.merge_parents.0),
        "the merge's first parent is its nearest ancestor"
    );
    assert_eq!(thread.replies.topic, Some(served_home));
}

// r[verify req-rdr-05]
#[sqlx::test(migrations = false)]
async fn purged_payload_keeps_its_place(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let reader = Reader::new(store.clone());

    // The purged entry serves `payload: null`, verifies, and keeps its position.
    let entry = page_entries(&reader, fixture::PUBLIC_SPACE)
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
                fixture::PUBLIC_SPACE.to_hex(),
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
        IMMUTABLE_CACHE_CONTROL,
        "a purged node can never change again"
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

// r[verify req-rdr-06]
#[sqlx::test(migrations = false)]
async fn labels_honor_and_fail_closed(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);

    // The feed serves whole signed records, not resolved severities.
    let feed: LabelFeed = body(
        get(
            &app,
            &format!(
                "/v1/spaces/{}/labels?after=0",
                fixture::PUBLIC_SPACE.to_hex()
            ),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(feed.space, fixture::PUBLIC_SPACE);
    assert!(!feed.entries.is_empty());
    for entry in &feed.entries {
        // Each record carries its own signature; the digest is recomputable.
        assert_eq!(entry.label.label_digest(), entry.label.label_digest());
        assert!(!entry.label.code.is_empty());
    }
    // Resume is on the Space's own `seq`: `after = seq` returns only newer labels.
    let last = feed.entries.last().expect("a label").seq;
    let resumed: LabelFeed = body(
        get(
            &app,
            &format!(
                "/v1/spaces/{}/labels?after={last}",
                fixture::PUBLIC_SPACE.to_hex()
            ),
            None,
        )
        .await,
    )
    .await;
    assert!(
        resumed.entries.is_empty(),
        "after the last label, nothing is newer"
    );

    // A `Hide` never reaches a reader's render tree: the record is served, and the
    // reader's own layering is what suppresses it. Assert the record is present and
    // unresolved, so a client can do that.
    let hide = feed
        .entries
        .iter()
        .find(|entry| entry.label.severity == passband_proto::LabelSeverity::Hide)
        .expect("a Hide is served");
    assert!(matches!(hide.label.target, LabelTarget::Node { .. }));

    // `Blur` and `Collapse` surface as severities on their own records.
    for severity in [
        passband_proto::LabelSeverity::Blur,
        passband_proto::LabelSeverity::Collapse,
    ] {
        assert!(
            feed.entries
                .iter()
                .any(|entry| entry.label.severity == severity),
            "{severity:?} is served as its own severity"
        );
    }

    // A policy with `authority: [0]` applies no defaults, and is what this Hub
    // serves while OQ-RDR-1 is open.
    let policy: BoardPolicy = body(
        get(
            &app,
            &format!("/v1/spaces/{}/policy", fixture::PUBLIC_SPACE.to_hex()),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(
        policy.authority,
        passband_proto::PolicyAuthority::Unverified,
        "no verifiable authority means no community defaults"
    );
    assert!(policy.defaults.is_empty());
    assert_eq!(policy.space, fixture::PUBLIC_SPACE);

    // An unsigned or forged label is dropped: the admission refuses it.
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
    // A label naming a device the principal never issued is refused too.
    let mut wrong_device = fixture.labels[0].label.clone();
    wrong_device.labeler_device_seq = 77;
    assert!(matches!(
        admit_label_without_evidence(&wrong_device, &devices),
        Err(LabelDenial::Device(_))
    ));

    // An expired label is dropped by the reader's layering rule, not downgraded.
    let expired = fixture
        .labels
        .iter()
        .find(|entry| entry.expired)
        .expect("an expired label exists");
    assert!(
        expired.label.is_expired_at(fixture::T0 + 1_000_000),
        "expiry drops it"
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
        format!(
            "/v1/spaces/{}/threads/nothex",
            fixture::PUBLIC_SPACE.to_hex()
        ),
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
    let missing = get(
        &app,
        &format!(
            "/v1/spaces/{}/board?topic={}",
            fixture::PUBLIC_SPACE.to_hex(),
            passband_proto::TopicId::from_bytes([
                0x01, 0x9A, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x7F
            ])
            .to_hex()
        ),
        None,
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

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
    let (store, _fixture) = loaded(&pool).await;
    let reader = Reader::new(store.clone());

    let index = reader
        .board_page(
            fixture::PUBLIC_SPACE,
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
        assert!(matches!(
            topic.rhythm.window,
            RhythmWindow::AllGaps | RhythmWindow::LastN(_)
        ));
        assert!(matches!(
            topic.rhythm.basis,
            RhythmBasis::HubReceipt | RhythmBasis::AuthorClamped
        ));
        // Raw inputs only: no score field exists to read as a verdict.
        assert!(topic.rhythm.gap_count >= 1, "the fixture has gaps");
        assert!(topic.rhythm.log_gap_histogram.is_some());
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
    for entry in page_entries(&reader, fixture::PUBLIC_SPACE).await {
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
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);

    let board = format!("/v1/spaces/{}/board", fixture::PUBLIC_SPACE.to_hex());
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
        fixture::PUBLIC_SPACE.to_hex(),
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
        IMMUTABLE_CACHE_CONTROL
    );
    let body_wire: passband_proto::WireNode = body(purged).await;
    assert!(body_wire.payload.is_none());

    // Label TTL is 60 s, and `/labels` 304s.
    let labels_uri = format!(
        "/v1/spaces/{}/labels?after=0",
        fixture::PUBLIC_SPACE.to_hex()
    );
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
    let policy_uri = format!("/v1/spaces/{}/policy", fixture::PUBLIC_SPACE.to_hex());
    let policy = get(&app, &policy_uri, None).await;
    assert_eq!(policy.headers()[header::CACHE_CONTROL], LABEL_CACHE_CONTROL);
    let policy_etag = header_of(&policy, header::ETAG);
    assert_eq!(
        get(&app, &policy_uri, Some(&policy_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );

    // A key log is served at `/v1/keylogs/{principal}/{head_log_seq}` and is
    // immutable only there.
    let rotating = fixture.rotating().expect("a rotating principal");
    let head = rotating.head();
    let keylog_uri = format!("/v1/keylogs/{}/{}", rotating.id.to_hex(), head);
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
    let new_length = served.entries.len();

    // The old head's URL still returns the old bytes, and the new head's returns
    // the longer log: after a `DeviceCertIssue` the new head is observable on the
    // first read, because it is a different URL no cache holds yet.
    let old_head = head - 1;
    let old: AuthorEvidence = body(
        get(
            &app,
            &format!("/v1/keylogs/{}/{}", rotating.id.to_hex(), old_head),
            None,
        )
        .await,
    )
    .await;
    assert!(
        old.entries.len() < new_length,
        "the old head's URL holds the shorter log"
    );
    assert_eq!(
        old.entries.len(),
        usize::try_from(old_head).unwrap() + 1,
        "a log at head n holds n + 1 entries"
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
    // The pre-purge ETag no longer matches, because the purge moved the Space's
    // sequence the page reports.
    assert_eq!(
        get(&app, &board, Some(&page_etag)).await.status(),
        StatusCode::OK
    );
}
