// SPDX-License-Identifier: AGPL-3.0-only

//! Tier 1 guest reads and the AGPL endpoints over plain HTTP (RFC 008 §4.1,
//! RFC 003 §5). These responses are built to be cached at a CDN edge, so a
//! link-click spike on a public board does not reach the Hub.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use passband_proto::{NodeId, SpaceId, SpaceVisibility, TopicId, canonical_cbor};

use crate::source_git::SourceMirror;
use crate::store::{BoardTopic, HubStore, StoreError};
use crate::version::BuildInfo;

/// Short shared-cache lifetime for live board indexes.
pub const BOARD_CACHE_CONTROL: &str = "public, max-age=5, stale-while-revalidate=30";
/// A header-only node (payload absent or purged) can never change again.
pub const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
/// A node that still carries its payload is content-addressed, but the
/// payload can be purged later (RFC 001 §2.2, `REQ-DAG-12`), after which the
/// Hub must serve `payload: None`. Shared caches may keep it only briefly.
pub const PURGEABLE_CACHE_CONTROL: &str = "public, max-age=300, must-revalidate";

/// Shared state for the HTTP routes.
#[derive(Clone)]
pub struct HttpState {
    pub store: HubStore,
    pub build: BuildInfo,
    pub source: Option<SourceMirror>,
}

/// Router for `/version`, `/source.git/*`, and the Tier 1 read endpoints.
pub fn router(state: HttpState) -> Router {
    Router::new()
        .route("/version", get(get_version))
        .route("/source.git/{*path}", get(get_source_git))
        .route("/v1/spaces/{space}/board", get(get_board_snapshot))
        .route("/v1/nodes/{node}", get(get_node_by_hash))
        .with_state(Arc::new(state))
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

/// Anonymous Tier 1 board index of a `PublicSigned` Space (or one topic of
/// it), cacheable at a CDN edge. Any other tier, and an unknown Space, answer
/// the same `404`: a guest cannot probe which unlisted Space IDs exist.
// r[impl req-eco-01]
// r[related req-eco-04] Guest read of a public Space; the non-public refusal
// is a 404 here, not the `PermissionDenied` refusal code.
async fn get_board_snapshot(
    State(state): State<Arc<HttpState>>,
    Path(space): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(space) = SpaceId::from_hex(&space) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let topic = query
        .as_deref()
        .unwrap_or("")
        .split('&')
        .find_map(|pair| pair.strip_prefix("topic="));
    let topic = match topic.map(TopicId::from_hex).transpose() {
        Ok(topic) => topic,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    match state.store.space_visibility(space).await {
        Ok(SpaceVisibility::PublicSigned) => {},
        Ok(_) | Err(StoreError::UnknownSpace(_)) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let (cursor, topics) = match state.store.board(space, topic).await {
        Ok(board) => board,
        Err(StoreError::UnknownTopic(_)) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    cacheable(&headers, encode_board(cursor, &topics), BOARD_CACHE_CONTROL)
}

/// A signed node by content hash, as canonical `WireNode` CBOR.
// r[impl req-eco-01]
async fn get_node_by_hash(
    State(state): State<Arc<HttpState>>,
    Path(node): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(node) = NodeId::from_hex(&node) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (space, wire) = match state.store.wire_node(node).await {
        Ok(Some(found)) => found,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    match state.store.space_visibility(space).await {
        Ok(SpaceVisibility::PublicSigned) => {},
        Ok(_) | Err(StoreError::UnknownSpace(_)) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let policy = if wire.payload.is_some() {
        PURGEABLE_CACHE_CONTROL
    } else {
        IMMUTABLE_CACHE_CONTROL
    };
    cacheable(&headers, canonical_cbor(&wire), policy)
}

/// Board index body: CBOR `[epoch, seq, [[topic_id, slug, [leaf, ...]], ...]]`.
/// RFC 008 §4.1 does not pin this shape yet; it is Hub-local until it does.
fn encode_board(cursor: crate::StreamCursor, topics: &[BoardTopic]) -> Vec<u8> {
    let mut e = minicbor::Encoder::new(Vec::new());
    let write = (|| -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
        e.array(3)?.u64(cursor.epoch)?.u64(cursor.seq)?;
        e.array(topics.len() as u64)?;
        for topic in topics {
            e.array(3)?
                .encode(topic.topic_id)?
                .str(&topic.slug)?
                .encode(topic.leaves.iter().copied().collect::<Vec<_>>())?;
        }
        Ok(())
    })();
    write.expect("writing CBOR into a Vec cannot fail");
    e.into_writer()
}

/// Strong `ETag` over the body; `304` when the client already has it.
fn cacheable(headers: &HeaderMap, body: Vec<u8>, cache_control: &'static str) -> Response {
    let hash = blake3::hash(&body);
    let etag = format!("\"{}\"", &hash.to_hex()[..32]);
    let etag_value = HeaderValue::from_str(&etag).expect("hex is a valid header");
    let matches = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|tag| tag == "*" || tag == etag || tag.strip_prefix("W/") == Some(etag.as_str()));
    let mut response = if matches {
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
