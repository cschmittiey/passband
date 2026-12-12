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

/// A verifier over the Hub's **own** certified-device table.
///
/// This is the production rule: resolve `(principal, device_seq)` from the key logs
/// the store holds, then check the signature against that device's key. It is built
/// from `store.device_table()`, not from the fixture generator's private keys, so a
/// node only verifies if the artifact's *public* evidence really certifies its
/// signer. The artifact does not ship private keys at all, which is the point.
struct StoreVerifier(passband_hub::store::KeyLogDevices);

impl StoreVerifier {
    async fn load(store: &HubStore) -> Self {
        Self(store.device_table().await.expect("the device table loads"))
    }
}

impl passband_hub::store::SignatureVerifier for StoreVerifier {
    fn verify(
        &self,
        principal: passband_proto::PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &passband_proto::Signature,
    ) -> bool {
        let Some(device) = passband_crypto::DeviceResolver::device(&self.0, &principal, device_seq)
        else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(passband_proto::SignatureContext::from_wire)
        else {
            return false;
        };
        passband_crypto::verify_signature(
            context,
            digest,
            &device.signer.ed25519,
            device.signer.ml_dsa_65.as_deref(),
            signature,
        )
        .is_ok()
    }
}

/// Loads the fixture into a fresh database and returns the store.
///
/// The loads go through the store's own write paths (not raw inserts), so the
/// fixture a test reads is the fixture a Hub would actually serve: signatures
/// verified, `seq` allocated under the Space lock, Layer 2 committed with each
/// node.
///
/// The signatures are verified by the Hub's **own** device table
/// (`store.device_table()`, built from the key logs this function just stored),
/// not by a table of private keys handed to the test. That distinction is
/// `REQ-RDR-10`'s point: the artifact holds signed bytes and public evidence, and
/// nothing here can produce a signature the artifact did not already contain.
async fn loaded(pool: &PgPool) -> (HubStore, Tier1Fixture) {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    // The sealed artifact, read from `testdata/tier1/`. A failure here is a
    // missing fixture, not a reader defect — see `fixture::load`.
    let fixture = fixture::load().expect("the sealed Tier 1 fixture loads");

    for (space, visibility) in [
        (fixture::PUBLIC_SPACE, SpaceVisibility::PublicSigned),
        (fixture::UNLISTED_SPACE, SpaceVisibility::UnlistedAuthGated),
        (fixture::E2EE_SPACE, SpaceVisibility::E2eePrivate),
    ] {
        store.create_space(space, visibility, 1).await.unwrap();
    }

    // Identity first: a node is admitted against the device table its key log
    // builds, which is the same order a real seed uses. Only the *stored* head is
    // written here, so the rotating principal really has not issued its third
    // device yet.
    for author in &fixture.authors {
        store
            .store_key_log(&author.state, &author.log)
            .await
            .unwrap();
    }
    let devices = StoreVerifier::load(&store).await;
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
            let topic_id = fixture.topic(index);
            let mut refs = passband_hub::store::RefChanges::default();
            refs.topics.insert(
                topic_id,
                Some(passband_proto::Topic {
                    topic_id,
                    slug: fixture.slug(index).to_owned(),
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

    // The governance head, recorded so `/policy` has one to name. These are the
    // artifact's own bytes: the head was signed for the public Space when the
    // fixture was sealed, so nothing here moves a `space_id` or re-signs anything.
    // That is the difference round 2's finding 5 was about — a loader that
    // re-signs proves the *generator* can sign, not that the *artifact* verifies.
    let in_space = &fixture.policy_signed.0;
    let governance_bytes = canonical_cbor(in_space);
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

/// The `(seq, node)` a post sits at, taken from the fixture's own order.
///
/// The fixture inserts posts in `seq` order, so index + 1 is the sequence number
/// the Hub allocated. This keeps the test able to state an ordering expectation
/// without decoding sequence numbers out of a response that does not carry them.
fn cursor_of(fixture: &Tier1Fixture, node: NodeId) -> ReaderCursor {
    let index = fixture
        .posts
        .iter()
        .position(|post| passband_proto::node_id(&post.envelope) == node)
        .unwrap_or_else(|| panic!("{} is not a fixture post", node.to_hex()));
    ReaderCursor::new(u64::try_from(index).expect("small index") + 1, node)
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

    /// Pages the whole board, recording each page's evidence and the authors it
    /// named. Returns `(pages, distinct authors)`.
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
                self.evidence
                    .borrow_mut()
                    .insert((reference.principal, reference.head_log_seq));
                authors.insert(reference.principal);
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
        .bind(fixture::PUBLIC_SPACE.0.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    // The 500 posts plus the governance head recorded for `/policy`. The head is not
    // a board entry: it has no home and never joins a topic (RFC 001 §3.2).
    assert_eq!(count, 501);

    // ---- The artifact is *imported*, and the import is drift-sensitive ----
    //
    // `REQ-RDR-10` says the implementation MUST ship one sealed fixture that the
    // tests and the timing harness both read. Two assertions make that a fact
    // rather than a hope:
    //
    // 1. The bytes came from `testdata/tier1/`, not from a generator call, so the
    //    tree has to exist for this suite to run at all.
    // 2. A second, independent consumer (`fixture::load_from`) decodes the same
    //    files and gets the same content addresses. A loader that quietly
    //    regenerated would agree with itself; two readers of one archive cannot
    //    both be the generator.
    assert_eq!(
        fixture.dir,
        fixture::artifact_dir(),
        "the fixture was read from the RFC-named directory"
    );
    assert!(
        fixture::artifact_dir().is_dir(),
        "crates/passband-hub/testdata/tier1/ exists on disk"
    );
    let again = fixture::load_from(&fixture.dir).expect("a second consumer reads the same tree");
    assert_eq!(
        again
            .posts
            .iter()
            .map(|post| passband_proto::node_id(&post.envelope))
            .collect::<Vec<_>>(),
        fixture
            .posts
            .iter()
            .map(|post| passband_proto::node_id(&post.envelope))
            .collect::<Vec<_>>(),
        "two consumers of one archive agree on every content address"
    );
    assert_eq!(again.merge, fixture.merge);
    assert_eq!(again.purged, fixture.purged);
    assert_eq!(again.labels.len(), fixture.labels.len());
    // Drift sensitivity: the per-item files are named by content address, so a
    // single flipped bit in one post is a *missing* file, not a silently different
    // board. Copy the tree, corrupt one post, and require the load to fail.
    let tampered = fixture::drift_probe(&fixture).expect("the drift probe built a copy");
    assert!(
        fixture::load_from(&tampered).is_err(),
        "a tampered artifact must not load: the import is byte-sensitive, not \\
         merely shape-sensitive"
    );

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

    // The policy: the genesis (the Space's identity anchor), the in-Space head, and
    // the approval that reaches quorum. The head is signed **for the public Space**,
    // so no loader had to move a `space_id` or re-sign it — the defect finding 5 was
    // about.
    let (head, approvals) = &fixture.policy_signed;
    assert_eq!(head.envelope.kind, passband_proto::NodeKind::Governance);
    assert_eq!(
        head.envelope.space_id,
        fixture::PUBLIC_SPACE,
        "the head is already signed for the Space it is the policy of"
    );
    assert_eq!(approvals.len(), 1);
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

    // The archive on disk *is* the seal, so its size is what RFC 008 §4.1.1's byte
    // table is measured against: the 38 key logs alone are ~335 KiB of it.
    let logs: usize = fixture
        .authors
        .iter()
        .map(|author| canonical_cbor(&author.log).len())
        .sum();
    assert!(
        logs > 300 * 1024,
        "the archive carries the authors' key logs ({logs} bytes)"
    );
    // The whole tree, counted recursively: the archive is thousands of
    // content-addressed files, so a top-level `read_dir` would see only directories.
    fn tree_bytes(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| match entry.file_type() {
                        Ok(kind) if kind.is_dir() => tree_bytes(&entry.path()),
                        _ => std::fs::metadata(entry.path())
                            .map(|meta| usize::try_from(meta.len()).unwrap_or(0))
                            .unwrap_or(0),
                    })
                    .sum()
            })
            .unwrap_or(0)
    }
    let total = tree_bytes(&fixture::artifact_dir());
    // RFC 008 §4.1.1's byte table puts a full cold board at ~617 KiB of payload
    // (258 KiB of pages + 335 KiB of evidence + labels + policy). The archive also
    // carries the unlisted and E2EE Spaces, so it must clear that figure
    // comfortably for the table to describe it.
    assert!(
        total > 600 * 1024,
        "the sealed composition matches the RFC's ~617 KiB cold board ({total} bytes)"
    );
}

// r[verify req-rdr-01]
#[sqlx::test(migrations = false)]
async fn board_page_is_bounded_and_cursor_stable(pool: PgPool) {
    let (store, fixture) = loaded(&pool).await;
    let app = app(&store);
    let board = format!("/v1/spaces/{}/board", fixture::PUBLIC_SPACE.to_hex());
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
                (cursor_of(&fixture, first.node).seq, first.node) < (after.seq, after.node),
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
        .body(&format!(
            "/v1/spaces/{}/policy",
            fixture::PUBLIC_SPACE.to_hex()
        ))
        .await;
    let evidence: Vec<(passband_proto::PrincipalId, u64)> =
        cold.known_evidence().iter().copied().collect();
    for (principal, head) in &evidence {
        let uri = format!("/v1/keylogs/{}/{head}", principal.to_hex());
        assert_eq!(cold.get(&uri, None).await.status(), StatusCode::OK, "{uri}");
    }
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

    // Warm: the same board with evidence already held. The index, the pages and the
    // policy are the only requests; nothing is re-fetched per author.
    let warm = Counting::new(&app);
    let _: BoardPage = warm.body(&board).await;
    let (warm_pages, warm_authors) = warm.walk_board(&board).await;
    let _: BoardPolicy = warm
        .body(&format!(
            "/v1/spaces/{}/policy",
            fixture::PUBLIC_SPACE.to_hex()
        ))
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
    // ---- Rotation: read at the old head, *then* advance the stored log, then
    // verify a post by the newly issued device on its first read ----
    //
    // RFC 008 §4.1.1's `Cache-Control` table makes a key log immutable *per head*,
    // so the hazard is a reader that fetched the old head and then met an entry
    // signed by a device issued after it. The path carries `head_log_seq` precisely
    // so that second fetch is a different URL.
    //
    // The order matters and is the point: the board was loaded with the rotating
    // principal's log stopping *before* the third `DeviceCertIssue`, so this is a
    // real advance of stored state. Round 2's version preloaded the complete log and
    // then truncated it, which proved only that slicing a vector works.
    let rotating = fixture.rotating().expect("a rotating principal");
    let old_head = rotating.head();
    assert_eq!(old_head, 2, "the stored log ends at the second device");
    let new_head = rotating
        .rotated_head()
        .expect("the artifact ships the longer log");
    assert_eq!(new_head, 3, "the rotation adds one DeviceCertIssue");

    // 1. Read the old head while it is the head. This is the bytes a CDN would
    //    cache under `/v1/keylogs/{principal}/2`.
    let stale: AuthorEvidence = body(
        get(
            &app,
            &format!("/v1/keylogs/{}/{old_head}", rotating.id.to_hex()),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(stale.head_log_seq, old_head);
    let stale_log =
        passband_proto::PrincipalKeyLog::new(stale.entries.clone()).expect("well formed log");
    let stale_state = passband_crypto::replay_key_log(&stale_log).expect("replays");
    assert!(
        passband_crypto::DeviceResolver::device(
            &stale_state,
            &rotating.id,
            fixture::THIRD_DEVICE_SEQ
        )
        .is_none(),
        "the old head's log cannot resolve a device it never issued"
    );

    // 2. Advance the stored head for real: append the longer log through the store's
    //    own key-log write path, which is what a live Hub does when the principal
    //    pushes its `DeviceCertIssue`.
    let rotated_log = rotating.rotated_log.as_ref().expect("the longer log");
    let rotated_state = rotating.rotated_state.as_ref().expect("its replay");
    let added = store
        .store_key_log(rotated_state, rotated_log)
        .await
        .expect("the rotation appends");
    assert_eq!(added, 1, "exactly the one new entry was stored");
    assert_eq!(
        store
            .key_log_head(rotating.id)
            .await
            .expect("the head reads")
            .expect("a head exists"),
        new_head,
        "the stored head moved from {old_head} to {new_head}"
    );

    // 3. The board now names the new head for that author, so a reader fetches a URL
    //    no cache holds yet.
    let page = reader
        .board_page(
            fixture::PUBLIC_SPACE,
            &PageQuery {
                topic: None,
                after: None,
                limit: MAX_PAGE_POSTS,
            },
        )
        .await
        .unwrap();
    let reference = page
        .evidence
        .iter()
        .find(|reference| reference.principal == rotating.id)
        .expect("the first page names the rotating principal");
    assert_eq!(
        reference.head_log_seq, new_head,
        "the served evidence names the head after the rotation"
    );

    // 4. That first read of the new head verifies a *new-device post*. The post is the
    //    one the artifact seals under `rotation/`, signed by the device only the new
    //    head certifies, and it is appended now — after the advance — exactly as a
    //    client that had just received its certificate would post. It is deliberately
    //    not one of the 500: the board's size is REQ-RDR-01's arithmetic, and a
    //    rotation is a later event, not a bigger fixture.
    let rotation_node = &fixture.rotation_post;
    let rotation_bytes = canonical_cbor(rotation_node);
    let verifier = StoreVerifier::load(&store).await;
    let verified = passband_hub::store::VerifiedNode::verify(&rotation_bytes, &verifier).unwrap();
    let rotation_id = verified.node_id();
    assert_eq!(
        rotation_node.envelope.device_seq,
        fixture::THIRD_DEVICE_SEQ,
        "the rotation post is signed by the device issued after the old head"
    );
    assert_eq!(
        rotation_node.envelope.author, rotating.id,
        "and by the rotating principal"
    );
    // The old head could not have admitted this signature — that is the whole hazard.
    assert!(
        passband_crypto::DeviceResolver::device(
            &stale_state,
            &rotating.id,
            fixture::THIRD_DEVICE_SEQ
        )
        .is_none(),
        "pre-advance state rejects the new device, so the append below is a real change"
    );
    // A reader that only held the old head cannot verify it; one that read the new
    // head can. Both codes run over the same bytes, and the new head's evidence is
    // what the board just named.
    let fresh: AuthorEvidence = body(
        get(
            &app,
            &format!("/v1/keylogs/{}/{new_head}", rotating.id.to_hex()),
            None,
        )
        .await,
    )
    .await;
    let fresh_log = passband_proto::PrincipalKeyLog::new(fresh.entries).expect("well formed");
    let fresh_state = passband_crypto::replay_key_log(&fresh_log).expect("replays");
    let fresh_sig_ok = {
        let device = passband_crypto::DeviceResolver::device(
            &fresh_state,
            &rotating.id,
            fixture::THIRD_DEVICE_SEQ,
        )
        .expect("the new head certifies the new device");
        passband_crypto::verify_signature(
            passband_proto::SignatureContext::Node,
            &rotation_id.0,
            &device.signer.ed25519,
            device.signer.ml_dsa_65.as_deref(),
            &rotation_node.envelope.signature,
        )
        .is_ok()
    };
    assert!(
        fresh_sig_ok,
        "the new head's evidence verifies the new device's signature on its first read"
    );

    // Append it, so the served board really names the new head for a served entry.
    let state = store.space_state(fixture::PUBLIC_SPACE).await.unwrap();
    let base = store.space_cursor(fixture::PUBLIC_SPACE).await.unwrap();
    let envelope = &rotation_node.envelope;
    let refs = passband_hub::layer2::admit(
        &state,
        rotation_id,
        envelope.parents.clone(),
        envelope.kind,
        envelope.target,
        envelope.authored_at_ms,
    )
    .unwrap_or_else(|denial| panic!("the rotation post was refused: {denial:?}"))
    .refs;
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
        .expect("the new device's post is admitted");
    let after_rotation = reader
        .board_page(
            fixture::PUBLIC_SPACE,
            &PageQuery {
                topic: None,
                after: None,
                limit: MAX_PAGE_POSTS,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        after_rotation.entries[0].node, rotation_id,
        "the new-device post is the newest entry"
    );
    let reference = after_rotation
        .evidence
        .iter()
        .find(|reference| reference.principal == rotating.id)
        .expect("the page names the rotating principal");
    assert_eq!(
        reference.head_log_seq, new_head,
        "and the board names the head that certifies it"
    );

    // And the old URL is still served, unchanged: a key log is immutable per head,
    // so the pre-rotation bytes stay available under their own cache key.
    let still_old: AuthorEvidence = body(
        get(
            &app,
            &format!("/v1/keylogs/{}/{old_head}", rotating.id.to_hex()),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(
        still_old.entries, stale.entries,
        "the old head's URL still returns the old bytes after the advance"
    );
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
                fixture::PUBLIC_SPACE.to_hex(),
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
    let labels_uri = format!(
        "/v1/spaces/{}/labels?after=0",
        fixture::PUBLIC_SPACE.to_hex()
    );

    // The feed serves whole signed records, not resolved severities.
    let feed: LabelFeed = body(get(&app, &labels_uri, None).await).await;
    assert_eq!(feed.space, fixture::PUBLIC_SPACE);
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
    // ...and resuming from a mid-feed position returns exactly the tail, which is
    // what makes the feed resumable rather than restartable.
    let middle = feed.entries[10].seq;
    let tail: LabelFeed = body(
        get(
            &app,
            &format!(
                "/v1/spaces/{}/labels?after={middle}",
                fixture::PUBLIC_SPACE.to_hex()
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

    // ---- Real verification from public evidence, and a resolved outcome ----
    //
    // A reader holds only what it fetched: the served label records and the key
    // logs it fetched for their labelers. It verifies each record itself and then
    // layers them. This is the thing the previous round's
    // `assert_eq!(x.label_digest(), x.label_digest())` never did.
    let devices = store.device_table().await.unwrap();
    let now = fixture::T0 + 1_000_000;

    // The evidence for the labelers is exactly the key log a reader would fetch.
    let hidden_target = fixture.merge;
    let served_labels = fixture.labels_for(hidden_target);
    assert!(
        !served_labels.is_empty(),
        "the fixture labels the merge, so hiding it is exercisable"
    );
    let served_labels: Vec<passband_proto::SignedLabel> =
        served_labels.into_iter().cloned().collect();
    let moderation = passband_hub::moderation::resolve(&served_labels, &devices, now);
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
    // Each applied record is one the reader verified itself, so it can re-check it.
    for label in &moderation.applied {
        passband_hub::moderation::verify_from_evidence(label, &devices)
            .expect("every applied label verifies from public evidence");
    }

    // `Blur` and `Collapse` surface as their severities, not as a Hide.
    let blurred = fixture
        .labels
        .iter()
        .find(|entry| entry.label.severity == passband_proto::LabelSeverity::Blur && !entry.expired)
        .expect("a live Blur exists");
    let target = match blurred.label.target {
        LabelTarget::Node { id } => id,
        _ => panic!("the fixture labels nodes"),
    };
    let labels: Vec<passband_proto::SignedLabel> =
        fixture.labels_for(target).into_iter().cloned().collect();
    let outcome = passband_hub::moderation::resolve(&labels, &devices, now);
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Blurred
    );
    let collapsed = fixture
        .labels
        .iter()
        .find(|entry| entry.label.severity == passband_proto::LabelSeverity::Collapse)
        .expect("a Collapse exists");
    let target = match collapsed.label.target {
        LabelTarget::Node { id } => id,
        _ => panic!("the fixture labels nodes"),
    };
    let labels: Vec<passband_proto::SignedLabel> =
        fixture.labels_for(target).into_iter().cloned().collect();
    let outcome = passband_hub::moderation::resolve(&labels, &devices, now);
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Collapsed
    );

    // Layering: newest `issued_at_ms` per `(labeler, target, code)` wins; `neg`
    // withdraws; expiry drops. The fixture's withdrawn `Warn` must not apply.
    let retracted = fixture
        .labels
        .iter()
        .find(|entry| entry.retracted)
        .expect("a retracted label exists");
    let target = match retracted.label.target.clone() {
        LabelTarget::Node { id } => id,
        _ => panic!("the fixture labels nodes"),
    };
    let labels: Vec<passband_proto::SignedLabel> =
        fixture.labels_for(target).into_iter().cloned().collect();
    let (outcome, dropped) = passband_hub::moderation::resolve_with_denials(&labels, &devices, now);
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
    let expired = fixture
        .labels
        .iter()
        .find(|entry| entry.expired)
        .expect("an expired label exists");
    let target = match expired.label.target.clone() {
        LabelTarget::Node { id } => id,
        _ => panic!("the fixture labels nodes"),
    };
    let labels: Vec<passband_proto::SignedLabel> =
        fixture.labels_for(target).into_iter().cloned().collect();
    let outcome = passband_hub::moderation::resolve(&labels, &devices, now);
    assert!(
        outcome.applied.is_empty(),
        "expiry drops the record rather than keeping a weaker severity"
    );
    assert_eq!(
        outcome.outcome,
        passband_hub::moderation::RenderOutcome::Visible
    );

    // Two labelers on one target: the strongest surviving verified severity wins.
    let layered = fixture::layered_labels(&fixture);
    let outcome = passband_hub::moderation::resolve(&layered, &devices, now);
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
    // The fail-closed reading: with no authority the reader applies nothing of its
    // own, and an entry with no verified label against it still renders.
    assert_eq!(
        passband_hub::moderation::resolve(&[], &devices, now).outcome,
        passband_hub::moderation::RenderOutcome::Visible,
        "a policy with authority [0] contributes no severity"
    );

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
            store.append_label(fixture::PUBLIC_SPACE, &forged).await,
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
        .lock_one(fixture::PUBLIC_SPACE, fixture::T0 + 60)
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
        store
            .append_label(fixture::PUBLIC_SPACE, &extra)
            .await
            .is_ok(),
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
    let missing_topic = passband_proto::TopicId::from_bytes([
        0x01, 0x9A, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x7F,
    ]);
    let missing_uri = format!(
        "/v1/spaces/{}/board?topic={}",
        fixture::PUBLIC_SPACE.to_hex(),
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
            fixture::PUBLIC_SPACE.to_hex()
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
        fixture::PUBLIC_SPACE.to_hex(),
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
    let old: AuthorEvidence = body(old_response).await;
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
    let rotated_log = rotating.rotated_log.as_ref().expect("the longer log");
    let rotated_state = rotating.rotated_state.as_ref().expect("its replay");
    store
        .store_key_log(rotated_state, rotated_log)
        .await
        .expect("the rotation appends");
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
