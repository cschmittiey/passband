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
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use wtransport::{Connection, Endpoint, RecvStream, SendStream};

use crate::conn::{ConnectionGate, ConnectionLease};
use crate::pump::{self, FrameService, FrameSocket, SessionEnd, SocketError};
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

/// Bounds on what a WebTransport peer may hold.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Concurrent QUIC connections, including ones still in setup.
    pub max_connections: usize,
    /// Concurrent connections from one peer (an IPv4 address or an IPv6 /64).
    /// `0` turns the cap off.
    pub max_connections_per_ip: usize,
    /// How long a peer may take over the QUIC handshake, the HTTP/3 SETTINGS and
    /// the CONNECT request. Generous, because a slow path is not a failure.
    pub setup_timeout: Duration,
    /// A connection with no stream open for this long is closed. QUIC keep-alives
    /// would otherwise hold it forever.
    pub idle_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 4096,
            max_connections_per_ip: 128,
            setup_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(30),
        }
    }
}

/// [`serve_with`] under the default [`Limits`].
pub async fn serve<H: FrameService>(
    endpoint: Endpoint<wtransport::endpoint::endpoint_side::Server>,
    hub: H,
) {
    serve_with(endpoint, hub, Limits::default()).await;
}

/// Serves WebTransport sessions until the endpoint is closed.
///
/// Accepting a WebTransport session is not cheap: `IncomingSession::into_future`
/// awaits the full QUIC handshake, the peer's HTTP/3 SETTINGS and the CONNECT
/// request before a `SessionRequest` exists. Awaiting that inside the accept loop
/// lets one idle peer (or one that only sends keep-alives) block every other
/// WebTransport client indefinitely, before Passband admission has seen
/// anything. So the loop only does `endpoint.accept().await` (a packet-bound
/// event) and spawns; the whole per-session setup, handshake included, runs on
/// its own task under [`Limits::setup_timeout`].
///
/// Spawning needs its own bound, so a connection takes a global slot and a slot for
/// its address from the first packet. Charging it only after the handshake would
/// let one peer hold every global slot with handshake-only connections. A UDP
/// source can be forged, so the cost of charging early is that an unproven peer at
/// its cap is sent a Retry rather than refused: it must then answer at the address
/// it claimed, and comes back counted as validated. A forged peer holds a slot for
/// at most `setup_timeout`.
pub async fn serve_with<H: FrameService>(
    endpoint: Endpoint<wtransport::endpoint::endpoint_side::Server>,
    hub: H,
    limits: Limits,
) {
    let gate = ConnectionGate::new(limits.max_connections, limits.max_connections_per_ip);
    loop {
        let incoming = endpoint.accept().await;
        let validated = incoming.remote_address_validated();
        let addr = incoming.remote_address().ip();
        // Under load, make the peer prove its address before it costs a slot, so
        // forged packets cannot fill the listener.
        if gate.is_busy() && !validated {
            incoming.retry();
            continue;
        }
        let Some(slot) = gate.try_slot() else {
            if validated {
                incoming.refuse();
            } else {
                incoming.retry();
            }
            continue;
        };
        let Some(lease) = gate.lease(slot, addr) else {
            if validated {
                incoming.refuse();
            } else {
                incoming.retry();
            }
            continue;
        };
        let hub = hub.clone();
        tokio::spawn(async move {
            // The whole setup is bounded, handshake included: a peer that opens
            // a QUIC connection and then sends nothing (or only keep-alives)
            // must not hold a task or a listener forever.
            let request = match tokio::time::timeout(limits.setup_timeout, incoming).await {
                Ok(Ok(request)) => request,
                // A failed incoming connection costs nothing and must not stop
                // the listener.
                _ => return,
            };
            let peer = request.remote_address();
            if request.path() != FRAMES_PATH {
                // Bounded like everything else before admission: wtransport's
                // rejection waits for the peer to finish reading the response,
                // and a peer that withholds acknowledgement would hold the slot.
                let _ = tokio::time::timeout(limits.setup_timeout, request.not_found()).await;
                return;
            }
            let accepted = tokio::time::timeout(limits.setup_timeout, request.accept()).await;
            let Ok(Ok(connection)) = accepted else {
                return;
            };
            serve_connection(connection, hub, peer, lease, limits.idle_timeout).await;
        });
    }
}

/// Runs one accepted WebTransport connection.
///
/// A client may open several bidirectional streams on one QUIC connection (and
/// for multi-identity isolation it should open separate connections, RFC 008
/// §3.1). Each stream is its own session, so one stream's close does not take
/// the others down.
///
/// A connection with no stream open for `idle` is closed.
pub async fn serve_connection<H: FrameService>(
    connection: Connection,
    hub: H,
    peer: SocketAddr,
    lease: ConnectionLease,
    idle: Duration,
) {
    let exporter = quic_exporter(&connection);
    loop {
        let accepted = tokio::select! {
            accepted = connection.accept_bi() => accepted,
            () = lease.quiet(idle, idle) => {
                connection.close(wtransport::VarInt::from_u32(0), b"idle");
                return;
            },
        };
        let Ok((send, recv)) = accepted else {
            // The connection is closing; every stream on it goes with it.
            return;
        };
        let live = lease.session();
        let hub = hub.clone();
        let exporter = exporter.clone();
        // `pump::serve` claims the capacity permit for the stream's whole life,
        // so tracking here too would count each stream twice and the permit would
        // still be the stream task's (not the accept loop's) to hold.
        tokio::spawn(async move {
            let _live = live;
            let mut socket = WtSocket::new(send, recv);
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
///
/// The pump `select!`s a read against fan-out deliveries, so `read_batch` must
/// be cancellation-safe: if a delivery wins the race, the half-read batch has to
/// survive into the next call. A fresh `read_exact` into a stack buffer does not
/// — the bytes already consumed from the QUIC stream are gone, and the next call
/// reads them as a length prefix, desynchronising the stream. So the partial
/// prefix and body are kept here and resumed.
struct WtSocket {
    send: SendStream,
    recv: RecvStream,
    /// Batch framing state, kept across calls so a cancelled read resumes.
    reader: BatchReader,
}

impl WtSocket {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            reader: BatchReader::new(),
        }
    }
}

/// Incremental reader for one `[u32 length][body]` batch.
///
/// Split out from [`WtSocket`] so the cancellation-safety property can be tested
/// against any `AsyncRead` (a duplex pipe in the test) instead of a live QUIC
/// stream. The pump `select!`s a read against fan-out deliveries, so a read that
/// is dropped mid-batch must resume, not restart: the bytes already taken from
/// the stream are not given back, and re-reading a length prefix over them would
/// desynchronise everything after.
struct BatchReader {
    /// Largest batch accepted. Small until the session is admitted.
    limit: usize,
    /// Bytes of the 4-byte length prefix read so far.
    prefix: Vec<u8>,
    /// The announced body length, once the prefix is complete.
    announced: Option<usize>,
    /// Body bytes read so far.
    body: Vec<u8>,
}

impl BatchReader {
    fn new() -> Self {
        Self {
            limit: crate::session::MAX_PRE_ADMISSION_BATCH_BYTES,
            prefix: Vec::new(),
            announced: None,
            body: Vec::new(),
        }
    }

    async fn read_batch<R>(&mut self, recv: &mut R) -> Result<Vec<u8>, SocketError>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        // Read into what is already buffered rather than from scratch: this is
        // what makes a lost `select!` race harmless.
        while self.prefix.len() < 4 {
            let want = 4 - self.prefix.len();
            let mut chunk = [0u8; 4];
            match tokio::io::AsyncReadExt::read(recv, &mut chunk[..want]).await {
                // A clean end of stream between batches is a normal close.
                Ok(0) => return Err(SocketError::PeerGone),
                Ok(n) => self.prefix.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(SocketError::PeerGone);
                },
                Err(_) => return Err(SocketError::PeerGone),
            }
        }
        let len = u32::from_be_bytes(self.prefix[..4].try_into().expect("4 bytes")) as usize;
        // The length is checked before any body byte is buffered, so a peer
        // announcing an oversized batch cannot make the Hub allocate for it.
        if len > self.limit {
            return Err(SocketError::Malformed);
        }
        let len = *self.announced.get_or_insert(len);
        while self.body.len() < len {
            let want = len - self.body.len();
            let mut chunk = vec![0u8; want.min(16 * 1024)];
            match tokio::io::AsyncReadExt::read(recv, &mut chunk).await {
                Ok(0) => return Err(SocketError::PeerGone),
                Ok(n) => self.body.extend_from_slice(&chunk[..n]),
                Err(_) => return Err(SocketError::PeerGone),
            }
        }
        let mut batch = Vec::with_capacity(4 + len);
        batch.extend_from_slice(&self.prefix[..4]);
        batch.extend_from_slice(&self.body);
        // Reset for the next batch only once this one is whole.
        self.prefix.clear();
        self.announced = None;
        self.body.clear();
        Ok(batch)
    }
}

impl FrameSocket for WtSocket {
    async fn read_batch(&mut self) -> Result<Vec<u8>, SocketError> {
        self.reader.read_batch(&mut self.recv).await
    }

    fn admitted(&mut self) {
        self.reader.limit = passband_proto::MAX_FRAME_BYTES;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A read that is cancelled mid-batch must resume where it left off.
    ///
    /// This is the exact shape of the pump's `select!`: a fan-out delivery can
    /// win while a batch is half consumed. With a fresh `read_exact` per call the
    /// remainder of this batch would be read as the next length prefix.
    ///
    /// The test drives `BatchReader` directly. That keeps the property pinned to
    /// the code that implements it; `WtSocket::read_batch` must therefore call
    /// this same reader rather than construct one per call, and it does so from a
    /// field that outlives the call.
    #[tokio::test]
    async fn a_cancelled_read_resumes_the_same_batch() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let body = b"hello in two pieces";
        let mut wire = (u32::try_from(body.len()).unwrap()).to_be_bytes().to_vec();
        wire.extend_from_slice(body);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            // Two writes with a pause, so the reader is guaranteed to be parked
            // in the middle of the batch when the first poll is dropped.
            client.write_all(&wire[..6]).await.unwrap();
            client.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            client.write_all(&wire[6..]).await.unwrap();
            client.flush().await.unwrap();
            // Hold the pipe open so the reader does not see EOF first.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let mut reader = BatchReader::new();
        // First attempt: cancel it as soon as it has consumed some bytes.
        let first = tokio::time::timeout(
            std::time::Duration::from_millis(5),
            reader.read_batch(&mut server),
        )
        .await;
        assert!(
            first.is_err(),
            "the first attempt must be cancelled mid-batch"
        );

        let batch = reader.read_batch(&mut server).await.expect("the batch");
        assert_eq!(batch.len(), 4 + body.len());
        assert_eq!(
            &batch[4..],
            body,
            "the batch is not corrupted by the cancel"
        );
    }

    /// A peer that announces more than its limit is refused from the prefix
    /// alone, before the Hub buffers a body it cannot afford. Before admission
    /// that limit is the small `Hello` one.
    #[tokio::test]
    async fn an_oversized_announcement_is_refused_before_the_body() {
        for limit in [
            crate::session::MAX_PRE_ADMISSION_BATCH_BYTES,
            passband_proto::MAX_FRAME_BYTES,
        ] {
            let (mut client, mut server) = tokio::io::duplex(16);
            let announced = u32::try_from(limit).unwrap() + 1;
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                client.write_all(&announced.to_be_bytes()).await.unwrap();
                client.flush().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            });
            let mut reader = BatchReader::new();
            if limit == passband_proto::MAX_FRAME_BYTES {
                reader.limit = limit;
            }
            assert_eq!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    reader.read_batch(&mut server)
                )
                .await
                .expect("refused from the prefix, not after waiting for a body"),
                Err(SocketError::Malformed)
            );
        }
    }
}
