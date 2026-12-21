// SPDX-License-Identifier: AGPL-3.0-only

//! The socket pump shared by every live frame listener (RFC 003 §2.1).
//!
//! This is the byte-moving half of a session. All protocol state lives in
//! [`crate::session::Session`] and all admission in [`crate::hub`]; here there is
//! only "read a batch, hand it over, write what comes back" plus one stream per
//! subscribed Space.
//!
//! # One writer
//!
//! A WebSocket is not `Sync`, and interleaving two writers would corrupt frames
//! under load. So the pump runs inbound handling and fan-out delivery on one
//! task, `select!`ing between them, and the transport is only ever written from
//! inside that loop. Cancellation safety is why: `tokio::sync::mpsc::Receiver`
//! and a socket read are both cancel-safe, so a `select!` that loses a race
//! drops no work.
//!
//! # Zero-RTT
//!
//! Nothing here can accept early data: [`crate::tls::HubTls`] sets
//! `max_early_data_size = 0` on every config it hands out, so a TLS 1.3 or QUIC
//! client cannot send application data before the handshake completes.
//! `REQ-SYN-06` is therefore enforced where the data would be, and
//! [`crate::admission`] never even sees a 0-RTT write to refuse.

use std::net::IpAddr;

use passband_proto::{Frame, Hello, RefusalCode, SpaceId};

use crate::fanout::{Delivery, GuestRefusal};
use crate::ratelimit::AttemptLimiter;
use crate::session::{
    CloseReason, DeliveryStream, Outgoing, Reaction, Session, decode_batch_capped, encode_batch,
    encode_batches,
};

/// How long an unauthenticated connection may take to deliver its `Hello`.
///
/// A TLS handshake alone is cheap to complete and says nothing about intent;
/// without a deadline on the first batch, one peer can hold a connection slot
/// (and its task) forever by sending nothing. [`crate::server`] caps the
/// handshake, this caps what comes after it.
pub const HELLO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long one batch may take to write before the peer is taken for gone. A
/// disconnected client re-syncs from its cursor, so being strict loses nothing.
pub const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a closing handshake may take.
pub const CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// A held capacity slot, released when it is dropped.
///
/// The release is what makes [`AttemptLimiter::claim`]'s concurrent cap usable:
/// without it the count only ever grows, so a Hub configured with
/// `max_concurrent` would shed every new stream from then on. `None` means this
/// stream was not counted (no cap configured, or the claim was refused).
pub struct CapacityPermit {
    limiter: AttemptLimiter,
    peer: IpAddr,
    counted: bool,
}

impl CapacityPermit {
    /// Wraps a claim; dropping this releases the slot.
    #[must_use]
    pub fn new(limiter: AttemptLimiter, peer: IpAddr, counted: bool) -> Self {
        Self {
            limiter,
            peer,
            counted,
        }
    }
}

impl Drop for CapacityPermit {
    fn drop(&mut self) {
        if self.counted {
            self.limiter.release(self.peer);
        }
    }
}

/// The Hub side of one live session.
///
/// A trait, implemented once in [`crate::hub`], so the pump holds no store,
/// transport, or router and the WS and WebTransport listeners cannot drift
/// apart.
pub trait FrameService: Clone + Send + Sync + 'static {
    /// Issues the nonce a `Hello::Authenticated` must sign, bound to this
    /// connection's TLS exporter (`REQ-SYN-08`).
    ///
    /// On the surface rather than the session, because the client has to fetch
    /// it before it can send a `Hello` at all.
    fn issue_nonce(&self, exporter: &[u8]) -> [u8; 32];

    /// Admits a `Hello` and plans its Spaces.
    fn hello(
        &self,
        peer: IpAddr,
        hello: &Hello,
        exporter: Option<&[u8]>,
    ) -> impl Future<Output = Result<(Session, Reaction), Reaction>> + Send;

    /// Handles one already-authorized inbound frame.
    fn dispatch(
        &self,
        session: &mut Session,
        frame: Frame,
    ) -> impl Future<Output = Reaction> + Send;

    /// Tracks a connection for capacity accounting; the returned permit is
    /// dropped when the session ends.
    fn track(&self, peer: IpAddr) -> CapacityPermit;
}

/// One batch in, one batch out: a WebSocket, a WebTransport stream, or a pair
/// of channels in a test.
pub trait FrameSocket {
    /// Reads the next complete batch.
    fn read_batch(&mut self) -> impl Future<Output = Result<Vec<u8>, SocketError>> + Send;

    /// Writes one batch.
    fn write_batch(
        &mut self,
        batch: Vec<u8>,
    ) -> impl Future<Output = Result<(), SocketError>> + Send;

    /// Called once the session is admitted. Until then a transport that can
    /// should refuse a batch over
    /// [`crate::session::MAX_PRE_ADMISSION_BATCH_BYTES`] without buffering it.
    fn admitted(&mut self) {}

    /// Closes the transport, best effort: the peer may already be gone.
    fn close(&mut self, reason: CloseReason) -> impl Future<Output = ()> + Send;
}

/// Why a socket read or write failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketError {
    /// The peer closed, or the transport broke under us.
    PeerGone,
    /// A frame the transport itself rejects (for example a WebSocket text
    /// frame, where the protocol is binary-only).
    Malformed,
}

/// Why a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    PeerGone,
    HubClosed(CloseReason),
}

/// Runs one live session to completion.
///
/// The first inbound batch must be a `Hello` and nothing else; until it is
/// admitted nothing is subscribed and no frame is written, so an
/// unauthenticated socket cannot reach the fan-out.
pub async fn serve<H: FrameService, S: FrameSocket>(
    socket: &mut S,
    hub: H,
    peer: IpAddr,
    exporter: Option<&[u8]>,
) -> SessionEnd {
    // Every per-peer limit below counts an IPv6 host by its /64.
    let peer = crate::conn::peer_key(peer);
    let _permit = hub.track(peer);
    let hello_bytes = match tokio::time::timeout(HELLO_TIMEOUT, socket.read_batch()).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(SocketError::Malformed)) => {
            close(socket, CloseReason::ProtocolViolation).await;
            return SessionEnd::HubClosed(CloseReason::ProtocolViolation);
        },
        Ok(Err(SocketError::PeerGone)) => return SessionEnd::PeerGone,
        // A peer that connected and went quiet (or drips bytes below a frame)
        // does not get to hold a connection slot: close it.
        Err(_) => {
            close(socket, CloseReason::ProtocolViolation).await;
            return SessionEnd::HubClosed(CloseReason::ProtocolViolation);
        },
    };
    let Some(hello) = decode_hello(&hello_bytes) else {
        close(socket, CloseReason::ProtocolViolation).await;
        return SessionEnd::HubClosed(CloseReason::ProtocolViolation);
    };
    let (session, reaction) = match hub.hello(peer, &hello, exporter).await {
        Ok(admitted) => admitted,
        Err(reaction) => {
            return shut(socket, reaction).await;
        },
    };
    socket.admitted();
    if send(socket, &reaction.frames).await.is_err() {
        return SessionEnd::PeerGone;
    }
    if let Some(reason) = reaction.close {
        close(socket, reason).await;
        return SessionEnd::HubClosed(reason);
    }
    pump(socket, hub, session).await
}

/// Writes a terminal reaction if it has frames, then closes.
async fn shut<S: FrameSocket>(socket: &mut S, reaction: Reaction) -> SessionEnd {
    let _ = send(socket, &reaction.frames).await;
    let reason = reaction.close.unwrap_or(CloseReason::ProtocolViolation);
    close(socket, reason).await;
    SessionEnd::HubClosed(reason)
}

/// Writes `frames`, giving up on a peer that stops reading.
///
/// A peer controls how fast it reads (over HTTP/2 it can announce a zero-byte
/// window), so an unbounded write is a way to hold a session open without ever
/// being admitted.
async fn send<S: FrameSocket>(socket: &mut S, frames: &[Outgoing]) -> Result<(), SocketError> {
    for batch in encode_batches(frames) {
        tokio::time::timeout(WRITE_TIMEOUT, socket.write_batch(batch))
            .await
            .unwrap_or(Err(SocketError::PeerGone))?;
    }
    Ok(())
}

/// Closes the transport under the same bound as [`send`].
async fn close<S: FrameSocket>(socket: &mut S, reason: CloseReason) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, socket.close(reason)).await;
}

/// A batch holding exactly one `Hello`, within the pre-admission size cap.
///
/// The cap is what stops an unauthenticated peer from making the Hub decompress
/// and decode a 16 MiB batch before admission: a single `Hello` is small, so
/// anything larger is refused before the zstd decoder runs.
fn decode_hello(bytes: &[u8]) -> Option<Hello> {
    let mut frames = decode_batch_capped(bytes, crate::session::MAX_PRE_ADMISSION_BATCH_BYTES)
        .ok()?
        .into_iter();
    let first = frames.next()?;
    // Anything after the `Hello` would be dispatched before the session exists.
    if frames.next().is_some() {
        return None;
    }
    match first {
        Frame::Hello(hello) => Some(hello),
        _ => None,
    }
}

/// The steady-state loop: inbound frames and fan-out deliveries, one writer.
async fn pump<H: FrameService, S: FrameSocket>(
    socket: &mut S,
    hub: H,
    mut session: Session,
) -> SessionEnd {
    // The session already subscribed during `hello`, before it planned, so a
    // commit that landed mid-plan is queued here instead of lost.
    let mut streams: Vec<(SpaceId, DeliveryStream)> = session.take_streams();

    loop {
        let delivery = next_delivery(&mut streams);
        tokio::pin!(delivery);
        tokio::select! {
            biased;
            inbound = socket.read_batch() => {
                let bytes = match inbound {
                    Ok(bytes) => bytes,
                    Err(SocketError::Malformed) => {
                        close(socket, CloseReason::ProtocolViolation).await;
                        return SessionEnd::HubClosed(CloseReason::ProtocolViolation);
                    }
                    Err(SocketError::PeerGone) => return SessionEnd::PeerGone,
                };
                let frames = match session.accept(&bytes) {
                    Ok(frames) => frames,
                    Err(reaction) => {
                        // A refusal with `close: None` is non-terminal: a guest
                        // that tries to write is told why and keeps its read
                        // stream (RFC 008 §4.1). Treating it as a protocol
                        // violation would end the session and take the reads
                        // with it, which is the opposite of what the requirement
                        // says.
                        if reaction.close.is_some() {
                            return shut(socket, reaction).await;
                        }
                        if send(socket, &reaction.frames).await.is_err() {
                            return SessionEnd::PeerGone;
                        }
                        continue;
                    }
                };
                for frame in frames {
                    let reaction = hub.dispatch(&mut session, frame).await;
                    if reaction.close.is_some() {
                        return shut(socket, reaction).await;
                    }
                    if send(socket, &reaction.frames).await.is_err() {
                        return SessionEnd::PeerGone;
                    }
                }
            }
            delivered = &mut delivery => {
                let (space, delivery) = delivered;
                let Some(outgoing) = session.deliver(space, delivery) else {
                    // A delivery for a Space this session no longer reads.
                    continue;
                };
                if send(socket, std::slice::from_ref(&outgoing)).await.is_err() {
                    return SessionEnd::PeerGone;
                }
                // The cursor only advances once the peer actually has the
                // frame, or a reconnect would skip it.
                if let (Some(space), Some(cursor)) = (outgoing.space, outgoing.cursor) {
                    session.commit(space, cursor);
                }
            }
        }
    }
}

/// Waits on every subscribed Space at once, yielding `(space, delivery)`.
///
/// With no subscriptions this parks forever, so the `select!` branch simply
/// never completes rather than spinning.
async fn next_delivery(streams: &mut [(SpaceId, DeliveryStream)]) -> (SpaceId, Delivery) {
    if streams.is_empty() {
        return std::future::pending().await;
    }
    let futures = streams.iter_mut().map(|(space, stream)| {
        let space = *space;
        Box::pin(async move {
            match stream.recv().await {
                Some(delivery) => (space, delivery),
                // A closed stream must not remove an element mid-iteration, so
                // it parks instead.
                None => std::future::pending().await,
            }
        })
    });
    futures_util::future::select_all(futures).await.0
}

/// Maps a guest admission failure onto the reaction a listener must send.
#[must_use]
pub fn guest_denial(reason: GuestRefusal) -> Reaction {
    match reason {
        // Shed with the retry hint, so the client falls back to Tier 1 polling
        // instead of retrying the stream (RFC 008 §4.1).
        GuestRefusal::Shed(shed) => Reaction::shed(shed.retry_after_s),
        // A guest asking for a Space it may not read gets the same answer as a
        // write, so it learns nothing about which unlisted Space IDs exist.
        GuestRefusal::NotReadable { .. } | GuestRefusal::TooManySpaces | GuestRefusal::NotGuest => {
            Reaction::refuse(RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::Invite,
            })
        },
        GuestRefusal::Store(_) => Reaction::shed(30),
    }
}

/// The batch for one frame, for a listener that has exactly one to write.
#[must_use]
pub fn single(outgoing: &Outgoing) -> Vec<u8> {
    encode_batch(std::slice::from_ref(outgoing))
}
