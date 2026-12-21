// SPDX-License-Identifier: AGPL-3.0-only

//! What the shared socket pump does with a peer that stalls or lies before it is
//! admitted (security review 2026-12-21, S1 and S2). Time is paused, so the real
//! deadlines run without waiting for them.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use passband_hub::pump::{
    CLOSE_TIMEOUT, CapacityPermit, FrameService, FrameSocket, HELLO_TIMEOUT, SessionEnd,
    SocketError, WRITE_TIMEOUT, serve,
};
use passband_hub::ratelimit::{AttemptLimiter, AttemptLimits};
use passband_hub::session::{
    CloseReason, MAX_PRE_ADMISSION_BATCH_BYTES, Outgoing, Reaction, Session, encode_batch,
};
use passband_proto::{Frame, Hello, RefusalCode, SpaceId, StreamCursor};
use tokio::time::Instant;

/// A Hub that refuses every `Hello` and counts how many reached it.
#[derive(Clone, Default)]
struct RefusingHub {
    hellos: Arc<AtomicUsize>,
}

impl FrameService for RefusingHub {
    fn issue_nonce(&self, _exporter: &[u8]) -> [u8; 32] {
        [0; 32]
    }

    async fn hello(
        &self,
        _peer: IpAddr,
        _hello: &Hello,
        _exporter: Option<&[u8]>,
    ) -> Result<(Session, Reaction), Reaction> {
        self.hellos.fetch_add(1, Ordering::SeqCst);
        Err(Reaction::refuse(RefusalCode::DisconnectedRun))
    }

    async fn dispatch(&self, _session: &mut Session, _frame: Frame) -> Reaction {
        unreachable!("nothing is admitted")
    }

    fn track(&self, peer: IpAddr) -> CapacityPermit {
        CapacityPermit::new(AttemptLimiter::new(AttemptLimits::default()), peer, false)
    }
}

/// A peer that sends at most one batch and then goes quiet.
struct Peer {
    sends: Option<Vec<u8>>,
    reads: bool,
}

impl FrameSocket for Peer {
    async fn read_batch(&mut self) -> Result<Vec<u8>, SocketError> {
        match self.sends.take() {
            Some(batch) => Ok(batch),
            None => std::future::pending().await,
        }
    }

    async fn write_batch(&mut self, _batch: Vec<u8>) -> Result<(), SocketError> {
        if self.reads {
            Ok(())
        } else {
            std::future::pending().await
        }
    }

    async fn close(&mut self, _reason: CloseReason) {
        if !self.reads {
            std::future::pending().await
        }
    }
}

/// A guest `Hello` naming `spaces` Spaces whose IDs do not compress.
fn hello(spaces: u64) -> Vec<u8> {
    let space_cursors = (0..spaces)
        .map(|i| {
            (
                SpaceId(*blake3::hash(&i.to_be_bytes()).as_bytes()),
                StreamCursor { epoch: 1, seq: 0 },
            )
        })
        .collect();
    encode_batch(&[Outgoing {
        space: None,
        cursor: None,
        frame: Box::new(Frame::Hello(Hello::Guest { space_cursors })),
    }])
}

async fn run(hub: &RefusingHub, mut peer: Peer) -> SessionEnd {
    serve(&mut peer, hub.clone(), "192.0.2.1".parse().unwrap(), None).await
}

const VIOLATION: SessionEnd = SessionEnd::HubClosed(CloseReason::ProtocolViolation);

#[tokio::test(start_paused = true)]
async fn a_peer_that_never_says_hello_is_closed() {
    let start = Instant::now();
    let peer = Peer {
        sends: None,
        reads: true,
    };
    assert_eq!(run(&RefusingHub::default(), peer).await, VIOLATION);
    assert_eq!(start.elapsed(), HELLO_TIMEOUT);
}

/// Over HTTP/2 a peer can announce a zero-byte window, so the refusal itself can
/// block. It must not hold the session.
#[tokio::test(start_paused = true)]
async fn a_peer_that_never_reads_its_refusal_is_dropped() {
    let start = Instant::now();
    let peer = Peer {
        sends: Some(hello(1)),
        reads: false,
    };
    assert_eq!(run(&RefusingHub::default(), peer).await, VIOLATION);
    assert_eq!(start.elapsed(), WRITE_TIMEOUT + CLOSE_TIMEOUT);
}

/// The pre-admission cap is applied by the pump, not only offered by the codec.
#[tokio::test(start_paused = true)]
async fn an_oversized_hello_never_reaches_admission() {
    let hub = RefusingHub::default();
    let big = hello(2_000);
    assert!(big.len() > MAX_PRE_ADMISSION_BATCH_BYTES);
    let send = |batch| Peer {
        sends: Some(batch),
        reads: true,
    };
    assert_eq!(run(&hub, send(big)).await, VIOLATION);
    assert_eq!(hub.hellos.load(Ordering::SeqCst), 0, "refused by size");
    run(&hub, send(hello(64))).await;
    assert_eq!(hub.hellos.load(Ordering::SeqCst), 1, "a real one gets in");
}
