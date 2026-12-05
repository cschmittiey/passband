// SPDX-License-Identifier: AGPL-3.0-only

//! WebTransport session listener (RFC 003 §2.1 primary transport).
//!
//! A WebTransport session is one bidirectional stream carrying length-prefixed
//! batches: exactly the framing the WS listener uses, on the transport the spec
//! prefers. So this module is small on purpose — it accepts a session, computes
//! the QUIC TLS exporter for `Hello` binding, and hands the stream to
//! [`crate::pump`].
//!
//! # The exporter
//!
//! `REQ-SYN-08` binds the possession signature to the connection (RFC 9266
//! `tls-exporter`). QUIC exports it through `quinn::Connection::export_keying_material`
//! with the same label the TCP side uses, so a client that knows the RFC derives
//! the same bytes with no extra round trip.
//!
//! # Path
//!
//! Only `/v1/frames` is accepted. A session on any other path is answered with
//! `404` and never reaches admission, so a probe cannot spend Hub capacity.

use std::net::SocketAddr;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use wtransport::{Connection, Endpoint, RecvStream, SendStream};

use crate::pump::{self, CapacityPermit, FrameService, FrameSocket, SessionEnd, SocketError};
use crate::session::CloseReason;
use crate::tls::{KeyExchangePolicy, TlsSetupError};
use crate::ws::{EXPORTER_CONTEXT, EXPORTER_LABEL};

/// The only WebTransport path this Hub serves.
pub const FRAMES_PATH: &str = "/v1/frames";

/// Builds a WebTransport server config that uses the **same** hybrid-forcing QUIC
/// crypto as [`crate::quic`], so `REQ-CRY-02` holds identically on both QUIC
/// entry points instead of being re-implemented here.
///
/// # Errors
/// A TLS or QUIC configuration error.
pub fn server_config(
    addr: SocketAddr,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    policy: KeyExchangePolicy,
) -> Result<wtransport::ServerConfig, TlsSetupError> {
    let crypto = crate::quic::crypto(cert_chain, key, policy)?;
    let quic = quinn::ServerConfig::with_crypto(crypto);
    Ok(wtransport::ServerConfig::builder()
        .with_bind_address(addr)
        .build_with_quic_config(quic))
}

/// Binds and serves WebTransport sessions until the endpoint is dropped.
///
/// # Errors
/// A bind or configuration failure.
pub async fn bind(
    addr: SocketAddr,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    policy: KeyExchangePolicy,
    hub: impl FrameService,
) -> Result<tokio::task::JoinHandle<()>, TlsSetupError> {
    let endpoint = Endpoint::server(server_config(addr, cert_chain, key, policy)?)
        .map_err(|error| TlsSetupError::Io(error.to_string()))?;
    Ok(tokio::spawn(serve(endpoint, hub)))
}

/// Serves WebTransport sessions until the endpoint is closed.
pub async fn serve<H: FrameService>(
    endpoint: Endpoint<wtransport::endpoint::endpoint_side::Server>,
    hub: H,
) {
    loop {
        let incoming = endpoint.accept().await;
        let request = match incoming.await {
            Ok(request) => request,
            // A failed incoming connection costs nothing and must not stop the
            // listener.
            Err(_) => continue,
        };
        if request.path() != FRAMES_PATH {
            request.not_found().await;
            continue;
        }
        let peer = request.remote_address();
        let hub = hub.clone();
        tokio::spawn(async move {
            let Ok(connection) = request.accept().await else {
                return;
            };
            serve_connection(connection, hub, peer).await;
        });
    }
}

/// Runs one accepted WebTransport connection.
///
/// A client may open several bidirectional streams on one QUIC connection (and
/// for multi-identity isolation it should open separate connections, RFC 008
/// §3.1). Each stream is its own session, so one stream's close does not take
/// the others down.
pub async fn serve_connection<H: FrameService>(connection: Connection, hub: H, peer: SocketAddr) {
    let exporter = quic_exporter(&connection);
    loop {
        let Ok((send, recv)) = connection.accept_bi().await else {
            // The connection is closing; every stream on it goes with it.
            return;
        };
        let hub = hub.clone();
        let exporter = exporter.clone();
        let _permit: CapacityPermit = hub.track(peer.ip());
        tokio::spawn(async move {
            let mut socket = WtSocket { send, recv };
            pump::serve(&mut socket, hub, peer.ip(), exporter.as_deref()).await;
        });
    }
}

/// The connection's TLS exporter, or `None` when the handshake has not finished.
#[must_use]
pub fn quic_exporter(connection: &Connection) -> Option<Vec<u8>> {
    let mut output = [0u8; 32];
    connection
        .export_keying_material(&mut output[..], EXPORTER_LABEL, EXPORTER_CONTEXT)
        .ok()?;
    Some(output.to_vec())
}

/// `FrameSocket` over one WebTransport bidirectional stream.
struct WtSocket {
    send: SendStream,
    recv: RecvStream,
}

impl FrameSocket for WtSocket {
    async fn read_batch(&mut self) -> Result<Vec<u8>, SocketError> {
        // The stream carries the same [u32 length][body] batch as WS, so a
        // WebTransport client and a WS client speak identical bytes.
        let mut prefix = [0u8; 4];
        match tokio::io::AsyncReadExt::read_exact(&mut self.recv, &mut prefix).await {
            Ok(_) => {},
            // A clean end of stream between batches is a normal close.
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(SocketError::PeerGone);
            },
            Err(_) => return Err(SocketError::PeerGone),
        }
        let len = u32::from_be_bytes(prefix) as usize;
        if len > passband_proto::MAX_FRAME_BYTES {
            return Err(SocketError::Malformed);
        }
        let mut body = vec![0u8; len];
        tokio::io::AsyncReadExt::read_exact(&mut self.recv, &mut body)
            .await
            .map_err(|_| SocketError::PeerGone)?;
        let mut batch = Vec::with_capacity(4 + body.len());
        batch.extend_from_slice(&prefix);
        batch.extend_from_slice(&body);
        Ok(batch)
    }

    async fn write_batch(&mut self, batch: Vec<u8>) -> Result<(), SocketError> {
        tokio::io::AsyncWriteExt::write_all(&mut self.send, &batch)
            .await
            .map_err(|_| SocketError::PeerGone)?;
        tokio::io::AsyncWriteExt::flush(&mut self.send)
            .await
            .map_err(|_| SocketError::PeerGone)
    }

    async fn close(&mut self, reason: CloseReason) {
        let _ = reason;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut self.send).await;
    }
}

/// The outcome of one stream, for a test that wants to assert on it.
#[must_use]
pub fn ended(end: SessionEnd) -> SessionEnd {
    end
}
