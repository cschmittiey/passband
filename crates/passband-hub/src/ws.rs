// SPDX-License-Identifier: AGPL-3.0-only

//! WebSocket transport — the TCP fallback (RFC 003 §2.1).
//!
//! One route serves both WebSocket over HTTP/1.1 (RFC 6455) and over HTTP/2
//! (RFC 8441 extended `CONNECT`): `axum`'s `WebSocketUpgrade` accepts either, and
//! past the handshake the two are indistinguishable. That is the point for a
//! client behind a network that drops UDP: the same frames arrive on the same
//! stream over TCP.
//!
//! # TLS exporter
//!
//! `Hello::Authenticated` binds its possession signature to the connection's TLS
//! exporter (`REQ-SYN-08`). HTTP/1.1 upgrade and HTTP/2 `CONNECT` both lose the
//! `TlsStream` by the time a handler runs, so the listener that accepted the
//! connection computes the exporter once and puts it in the request extensions.
//! The key material never leaves the process; only the derived 32 bytes travel.
//!
//! A WS session therefore only has an exporter when the TCP listener put one
//! there. Without it a guest stream still works and a member `Hello` is refused,
//! which is the honest outcome: an unbound possession proof is not a proof.

use std::net::SocketAddr;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Extension, Router};

use crate::conn::ConnectionLease;
use crate::pump::{self, FrameService, FrameSocket, SessionEnd, SocketError};
use crate::session::CloseReason;

/// Per-connection facts the frame handler needs.
///
/// Carried as one request extension: the peer address (for per-IP accounting,
/// including the `REQ-SYN-08` attempt limit) and the TLS exporter (which binds a
/// possession signature to this connection). Bundled so a handler cannot pick up
/// one without the other, and `Clone` so axum can hand it to each request on a
/// keep-alive connection.
#[derive(Debug, Clone)]
pub struct ConnectionMeta {
    pub peer: std::net::SocketAddr,
    /// `None` when the connection could not derive one, in which case a member
    /// `Hello` is refused rather than admitted unbound.
    pub exporter: Option<Vec<u8>>,
}

/// Router for the frame endpoint.
///
/// The method filter is `any`, not `get`: HTTP/1.1 WebSocket upgrades arrive as
/// `GET`, but HTTP/2 WebSocket (RFC 8441) arrives as `CONNECT`. Axum's
/// `WebSocketUpgrade` extractor then enforces the right method for the request
/// version, so `any` here is not a loosening — with `get` the HTTP/2 half of
/// RFC 003 §2.1's fallback is answered `405` before the extractor ever runs.
pub fn router<H: FrameService>(hub: H) -> Router {
    Router::new()
        .route("/v1/frames", any(upgrade::<H>))
        .route("/v1/hello-nonce", get(nonce::<H>))
        .with_state(hub)
}

/// Issues the nonce a `Hello::Authenticated` has to sign (`REQ-SYN-08`).
///
/// `REQ-SYN-08` requires a signature over a **Hub-issued** nonce bound to the
/// connection, and `Frame` has no "here is your nonce" variant (#69), so the
/// issue has to happen out of band. This is the HTTP call that does it: the
/// client fetches a nonce here, computes the possession digest over it and this
/// connection's TLS exporter, and sends that in its `Hello`. Both ends derive
/// the exporter from the same handshake, so a nonce is good on exactly one
/// connection and a captured `Hello` cannot be replayed onto another.
///
/// The response is `text/plain` hex, `no-store`: it is single-use and bound to
/// this connection, so caching it anywhere would be a bug.
async fn nonce<H: FrameService>(
    State(hub): State<H>,
    meta: Option<Extension<ConnectionMeta>>,
) -> Response {
    let Some(Extension(meta)) = meta else {
        // No connection metadata means the listener did not run the handshake —
        // a configuration this route cannot serve honestly.
        return (StatusCode::SERVICE_UNAVAILABLE, "no connection metadata").into_response();
    };
    let Some(exporter) = meta.exporter else {
        // Without an exporter the nonce would bind to nothing, and `REQ-SYN-08`
        // refuses an unbound proof anyway: say so now rather than after the
        // client has signed something unusable.
        return (
            StatusCode::CONFLICT,
            "this transport exposes no TLS exporter; a possession proof cannot be bound",
        )
            .into_response();
    };
    let nonce = hub.issue_nonce(&exporter);
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        passband_proto::encode_hex(&nonce),
    )
        .into_response()
}

/// The upgrade handler. Both HTTP/1.1 `Upgrade: websocket` and HTTP/2 `CONNECT`
/// arrive here.
async fn upgrade<H: FrameService>(
    State(hub): State<H>,
    meta: Option<Extension<ConnectionMeta>>,
    lease: Option<Extension<ConnectionLease>>,
    ConnectInfo(fallback_peer): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> Response {
    // Until the upgrade completes this is an ordinary request with an ordinary
    // age limit: a peer that never reads the `101` must not count as a session.
    let pending = lease.map(|Extension(lease)| (lease.request(), lease));
    let (peer, exporter) = match meta.map(|Extension(meta)| meta) {
        Some(meta) => (meta.peer, meta.exporter),
        None => (fallback_peer, None),
    };
    ws.max_message_size(passband_proto::MAX_FRAME_BYTES + 4)
        .max_frame_size(passband_proto::MAX_FRAME_BYTES + 4)
        .on_upgrade(move |socket| async move {
            // After an HTTP/1 upgrade this is all that still holds the
            // connection's slots.
            let _live = pending.map(|(_request, lease)| lease.session());
            let mut socket = WsSocket { socket };
            pump::serve(&mut socket, hub, peer.ip(), exporter.as_deref()).await;
        })
}

/// `FrameSocket` over an axum `WebSocket`.
struct WsSocket {
    socket: WebSocket,
}

impl FrameSocket for WsSocket {
    async fn read_batch(&mut self) -> Result<Vec<u8>, SocketError> {
        loop {
            let Some(message) = self.socket.recv().await else {
                return Err(SocketError::PeerGone);
            };
            match message {
                Ok(Message::Binary(bytes)) => return Ok(bytes.to_vec()),
                // The protocol is binary CBOR only; a text frame is a peer
                // that is not speaking it.
                Ok(Message::Text(_)) => return Err(SocketError::Malformed),
                // Ping/pong are transport-level and never reach here as data.
                Ok(Message::Ping(_) | Message::Pong(_)) => continue,
                Ok(Message::Close(_)) | Err(_) => return Err(SocketError::PeerGone),
            }
        }
    }

    async fn write_batch(&mut self, batch: Vec<u8>) -> Result<(), SocketError> {
        self.socket
            .send(Message::Binary(batch.into()))
            .await
            .map_err(|_| SocketError::PeerGone)
    }

    async fn close(&mut self, reason: CloseReason) {
        // The close frame carries no reason the client acts on: the reaction it
        // already received says what happened (`GuestStreamShed`, a `Refusal`, or
        // nothing at all for a protocol violation).
        let _ = reason;
        let _ = self.socket.send(Message::Close(None)).await;
    }
}

/// Attaches the TLS exporter to a request that arrived on `tls`.
///
/// Called by the TCP listener, which still holds the `TlsStream`, so the exporter
/// is derived from the *actual* handshake rather than recomputed later.
#[must_use]
pub fn exporter_for(
    tls: &tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Option<Vec<u8>> {
    // The label is a protocol constant, not a secret. Both ends use the same one;
    // adding context binds it to this use.
    let mut output = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut output[..], EXPORTER_LABEL, Some(EXPORTER_CONTEXT))
        .ok()?;
    Some(output.to_vec())
}

/// `tls-exporter` label (RFC 9266 §2).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// Context mixed into the exporter so it cannot be reused for another purpose.
pub const EXPORTER_CONTEXT: &[u8] = b"passband:v1:hello-possession";

/// Runs the frame session for one already-upgraded connection.
///
/// Exposed so a test can drive the pump with a real socket without a router.
pub async fn serve_socket<H: FrameService>(
    socket: WebSocket,
    hub: H,
    peer: SocketAddr,
    exporter: Option<Vec<u8>>,
) -> SessionEnd {
    let mut socket = WsSocket { socket };
    pump::serve(&mut socket, hub, peer.ip(), exporter.as_deref()).await
}
