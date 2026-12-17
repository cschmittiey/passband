// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 1 guest reads and the AGPL endpoints over plain HTTP (RFC 008 §4.1,
//! §4.1.1, RFC 003 §5). These responses are built to be cached at a CDN edge, so
//! a link-click spike on a public board does not reach the Hub.
//!
//! # Cache headers are part of the contract
//!
//! RFC 008 §4.1.1 pins one `Cache-Control` value per response shape, because a
//! stale cache would otherwise break two promises: a purge would never be seen,
//! and a moderation change would never land. The rule that carries the most
//! weight is that a **payload-bearing node is never `immutable`** — a purge is
//! invisible to a cache that already holds an immutable copy, so the payload URL
//! has to revalidate within 300 s (`REQ-RDR-09`). Splitting `/envelope` off is
//! what lets the header-only bytes be immutable while the purged state stays
//! correct.
//!
//! # Fail-closed non-public reads
//!
//! Every Tier 1 path answers a non-public Space, an unknown Space, and an
//! unparsable identifier with the **same** `404`, the same empty body, and the
//! same headers, and none of them carries `Vary`, `Allow` or `WWW-Authenticate` —
//! those would be a hint (`REQ-RDR-07`). The contract deliberately does not
//! promise timing equalisation: constant-time refusal is not achievable through a
//! CDN and would be a false claim, so existence must not be observable through
//! content.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use passband_proto::{NodeId, PrincipalId, SpaceId, canonical_cbor};

use crate::reader::{PageQuery, Reader, ReaderError, ServedNode};
use crate::source_git::SourceMirror;
use crate::store::HubStore;
use crate::version::BuildInfo;

/// Short shared-cache lifetime for live board indexes.
pub const BOARD_CACHE_CONTROL: &str = "public, max-age=5, stale-while-revalidate=30";
/// A header-only node (payload absent or purged) can never change again.
pub const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
/// A node that still carries its payload is content-addressed, but the
/// payload can be purged later (RFC 001 §2.2, `REQ-DAG-12`), after which the
/// Hub must serve `payload: None`. Shared caches may keep it only briefly, and
/// never immutably (`REQ-RDR-09`).
pub const PURGEABLE_CACHE_CONTROL: &str = "public, max-age=300, must-revalidate";
/// A moderation change must land within the label TTL (RFC 008 §4.1.1).
pub const LABEL_CACHE_CONTROL: &str = "public, max-age=60, must-revalidate";

/// Shared state for the HTTP routes.
#[derive(Clone)]
pub struct HttpState {
    pub store: HubStore,
    pub build: BuildInfo,
    pub source: Option<SourceMirror>,
}

/// Router for `/version`, `/source.git/*`, and the Tier 1 read endpoints.
///
/// The paths are exactly RFC 008 §4.1.1's table: `/board`, `/threads/{node}`,
/// `/nodes/{node}`, `/nodes/{node}/envelope`, `/keylogs/{principal}/{head}`,
/// `/labels`, `/policy`.
pub fn router(state: HttpState) -> Router {
    Router::new()
        .route("/version", get(get_version))
        .route("/source.git/{*path}", get(get_source_git))
        .route("/v1/spaces/{space}/board", get(get_board_snapshot))
        .route("/v1/spaces/{space}/threads/{node}", get(get_thread))
        .route("/v1/spaces/{space}/labels", get(get_labels))
        .route("/v1/spaces/{space}/policy", get(get_policy))
        .route("/v1/nodes/{node}", get(get_node_by_hash))
        .route("/v1/nodes/{node}/envelope", get(get_envelope))
        .route("/v1/keylogs/{principal}/{head}", get(get_key_log))
        .with_state(Arc::new(state))
}

impl HttpState {
    /// The reader over this state's store.
    fn reader(&self) -> Reader {
        Reader::new(self.store.clone())
    }
}

async fn get_version(State(state): State<Arc<HttpState>>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        state.build.to_json(),
    )
        .into_response()
}

async fn get_source_git(State(state): State<Arc<HttpState>>, Path(path): Path<String>) -> Response {
    let Some(mirror) = &state.source else {
        return (
            StatusCode::NOT_FOUND,
            "no verified source mirror is configured on this Hub\n",
        )
            .into_response();
    };
    let mirror = mirror.clone();
    let read = tokio::task::spawn_blocking(move || mirror.read(&path)).await;
    match read.ok().flatten() {
        Some(bytes) => {
            ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response()
        },
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `/v1/spaces/{space}/board`, and its `?topic&after&limit` paging form
/// (RFC 008 §4.1.1).
///
/// `limit` above `MAX_PAGE_POSTS` is refused, never silently clamped
/// (`REQ-RDR-01`).
// r[impl req-eco-01]
// r[impl req-rdr-01+2]
// r[impl req-rdr-07]
async fn get_board_snapshot(
    State(state): State<Arc<HttpState>>,
    Path(space): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(space) = SpaceId::from_hex(&space) else {
        return not_found(&headers);
    };
    // The parse error is propagated rather than flattened to `BadRequest`: an
    // unparsable `topic` is absence (`ReaderError::NotFound`), and a decode
    // failure must be byte-identical to a missing topic — otherwise `?topic=bad`
    // tells a guest something `?topic=<absent>` does not (`REQ-RDR-07`).
    let query = match PageQuery::parse(query.as_deref()) {
        Ok(query) => query,
        Err(error) => return reader_error(&headers, error),
    };
    match state.reader().board_page(space, &query).await {
        Ok(page) => cacheable(&headers, canonical_cbor(&page), BOARD_CACHE_CONTROL),
        Err(error) => reader_error(&headers, error),
    }
}

/// `/v1/spaces/{space}/threads/{node}`: ancestors plus a bounded reply page
/// (RFC 008 §4.1.1). A permalink that resolves to a purged node still returns its
/// ancestors and its position (`REQ-RDR-05`).
// r[impl req-rdr-05+2]
// r[impl req-rdr-07]
async fn get_thread(
    State(state): State<Arc<HttpState>>,
    Path((space, node)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (Ok(space), Ok(node)) = (SpaceId::from_hex(&space), NodeId::from_hex(&node)) else {
        return not_found(&headers);
    };
    let query = match PageQuery::parse(query.as_deref()) {
        Ok(query) => query,
        Err(error) => return reader_error(&headers, error),
    };
    match state.reader().thread(space, node, &query).await {
        Ok(thread) => cacheable(&headers, canonical_cbor(&thread), BOARD_CACHE_CONTROL),
        Err(error) => reader_error(&headers, error),
    }
}

/// `/v1/spaces/{space}/labels?after={seq}`: the signed label feed
/// (RFC 008 §4.1.1).
///
/// Resume is on the **Space's own global `seq`**, the same counter a board page
/// and its cursor use, so a label issued between two page reads is never skipped
/// (`REQ-RDR-09`).
// r[impl req-rdr-06+3]
// r[impl req-rdr-07]
async fn get_labels(
    State(state): State<Arc<HttpState>>,
    Path(space): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(space) = SpaceId::from_hex(&space) else {
        return not_found(&headers);
    };
    let after = match after_param(query.as_deref()) {
        Ok(after) => after,
        Err(error) => return reader_error(&headers, error),
    };
    match state.reader().labels(space, after).await {
        Ok(feed) => cacheable(&headers, canonical_cbor(&feed), LABEL_CACHE_CONTROL),
        Err(error) => reader_error(&headers, error),
    }
}

/// `/v1/spaces/{space}/policy`: the served moderation policy document
/// (RFC 008 §4.1.1).
// r[impl req-rdr-06+3]
// r[impl req-rdr-07]
async fn get_policy(
    State(state): State<Arc<HttpState>>,
    Path(space): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(space) = SpaceId::from_hex(&space) else {
        return not_found(&headers);
    };
    match state.reader().policy(space).await {
        Ok(policy) => cacheable(&headers, canonical_cbor(&policy), LABEL_CACHE_CONTROL),
        Err(error) => reader_error(&headers, error),
    }
}

/// A signed node by content hash, as canonical `WireNode` CBOR.
///
/// A payload-bearing node is `revalidating`, never `immutable`, so a purge is
/// observable within 300 s (`REQ-RDR-09`).
// r[impl req-eco-01]
// r[impl req-rdr-03]
// r[impl req-rdr-09]
async fn get_node_by_hash(
    State(state): State<Arc<HttpState>>,
    Path(node): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(node) = NodeId::from_hex(&node) else {
        return not_found(&headers);
    };
    match state.reader().node_bytes(node).await {
        Ok(Some(served)) => node_response(&headers, served),
        Ok(None) => not_found(&headers),
        Err(error) => reader_error(&headers, error),
    }
}

/// `/v1/nodes/{node}/envelope`: header-only `WireNode` (`payload: null`),
/// always immutable (RFC 008 §4.1.1).
// r[impl req-rdr-09]
async fn get_envelope(
    State(state): State<Arc<HttpState>>,
    Path(node): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(node) = NodeId::from_hex(&node) else {
        return not_found(&headers);
    };
    match state.reader().envelope_bytes(node).await {
        Ok(Some(served)) => cacheable(&headers, served.wire_node, IMMUTABLE_CACHE_CONTROL),
        Ok(None) => not_found(&headers),
        Err(error) => reader_error(&headers, error),
    }
}

/// `/v1/keylogs/{principal}/{head_log_seq}`: `AuthorEvidence` at one head.
///
/// The head is in the path so it is in the cache key: a key log is only immutable
/// *per head*, and a URL keyed by principal alone could let an edge keep serving a
/// pre-rotation log for a year (`REQ-RDR-02`, `REQ-RDR-09`).
// r[impl req-rdr-02+2]
// r[impl req-rdr-09]
async fn get_key_log(
    State(state): State<Arc<HttpState>>,
    Path((principal, head)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let (Ok(principal), Ok(head)) = (PrincipalId::from_hex(&principal), head.parse::<u64>()) else {
        return not_found(&headers);
    };
    match state.reader().evidence(principal, head).await {
        Ok(evidence) => cacheable(&headers, canonical_cbor(&evidence), IMMUTABLE_CACHE_CONTROL),
        Err(error) => reader_error(&headers, error),
    }
}

/// `after` from a raw query string, defaulting to `0` (the whole feed).
fn after_param(query: Option<&str>) -> Result<u64, ReaderError> {
    let Some(query) = query else {
        return Ok(0);
    };
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("after=") {
            return value.parse().map_err(|_| ReaderError::BadRequest);
        }
    }
    Ok(0)
}

/// A node response whose cache policy is the same whether the payload survives
/// or was purged.
///
/// RFC 008 §4.1.1's endpoint table calls `/v1/nodes/{node}` "revalidating", and
/// `REQ-RDR-09` allows only the header-only `/envelope` URL to be `immutable`.
/// A purged payload can never come back, so an immutable purged response would
/// have been safe, but serving it would silently diverge from the contract's
/// stated row — so the full-node URL stays revalidating for both forms and the
/// immutable copy lives at `/envelope`.
fn node_response(headers: &HeaderMap, served: ServedNode) -> Response {
    cacheable(headers, served.wire_node, PURGEABLE_CACHE_CONTROL)
}

/// The one `404` a non-public, absent, or unparsable read produces.
///
/// Identical status, body and headers for every case, with no `Vary`/`Allow`/
/// `WWW-Authenticate` hint, and cacheable briefly so a CDN edge can answer the
/// probe rather than the Hub (`REQ-RDR-07`).
///
/// `If-None-Match` is honoured here too. `REQ-RDR-09` requires `304` on
/// **every** Tier 1 path, and a refusal is one of them: a client that already saw
/// this `404` must be able to revalidate it for free, or a CDN edge pays for the
/// same empty body forever. The `304` carries exactly the headers the `404`
/// would, so a refusal stays indistinguishable from a refusal
/// (`REQ-RDR-07`).
fn not_found(headers: &HeaderMap) -> Response {
    // The hash of the empty body. Constant, because the body is always empty:
    // that is what makes the refusal byte-identical for every cause.
    let etag = "\"6b48e1cf53c4b7d2\"";
    let status = if matches_etag(headers, etag) {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::NOT_FOUND
    };
    let mut response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/cbor")
        .header(header::CACHE_CONTROL, BOARD_CACHE_CONTROL)
        .header(header::ETAG, etag)
        .body(Body::empty())
        .expect("static response");
    // `304` must not carry a body or a content type (RFC 9110 §15.4.5), and
    // dropping the type is what keeps the two responses' header *sets* equal.
    if status == StatusCode::NOT_MODIFIED {
        response.headers_mut().remove(header::CONTENT_TYPE);
    }
    response
}

/// Whether an `If-None-Match` value list covers `etag`.
///
/// `*` matches anything, a weak validator (`W/"…"`) matches the strong one for
/// this purpose, and several tags may arrive comma-separated or in repeated
/// headers.
fn matches_etag(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|tag| tag == "*" || tag == etag || tag.strip_prefix("W/") == Some(etag))
}

/// Maps a reader failure to a response.
///
/// `NotFound` is byte-identical to [`not_found`], because that is the point
/// (`REQ-RDR-07`). `BadRequest` is distinct on purpose: a `limit` above the cap is
/// a caller error the RFC says to refuse, not a hiding decision, so it carries no
/// existence information. `Unavailable` is a `503` so an outage is never cached as
/// a `404`.
fn reader_error(headers: &HeaderMap, error: ReaderError) -> Response {
    match error {
        ReaderError::NotFound => not_found(headers),
        ReaderError::BadRequest => (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store")],
            "limit above MAX_PAGE_POSTS\n",
        )
            .into_response(),
        ReaderError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CACHE_CONTROL, "no-store")],
            "",
        )
            .into_response(),
    }
}

/// Strong `ETag` over the body; `304` when the client already has it.
fn cacheable(headers: &HeaderMap, body: Vec<u8>, cache_control: &'static str) -> Response {
    let hash = blake3::hash(&body);
    let etag = format!("\"{}\"", &hash.to_hex()[..32]);
    let etag_value = HeaderValue::from_str(&etag).expect("hex is a valid header");
    let mut response = if matches_etag(headers, &etag) {
        Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .expect("static response")
    } else {
        Response::builder()
            .header(header::CONTENT_TYPE, "application/cbor")
            .body(Body::from(body))
            .expect("static response")
    };
    let h = response.headers_mut();
    h.insert(header::ETAG, etag_value);
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    response
}
