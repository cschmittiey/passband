// SPDX-License-Identifier: AGPL-3.0-only

//! Connection accounting shared by the TCP and WebTransport listeners.
//!
//! Two bounds keep an unauthenticated peer from taking a listener down:
//!
//! 1. **How many** connections exist, in total and per peer ([`ConnectionGate`]).
//! 2. **How long** one may exist without doing anything
//!    ([`ConnectionLease::quiet`]).
//!
//! Protocol-level timeouts are not enough for the second one. hyper has a header
//! deadline for HTTP/1 and nothing equivalent for HTTP/2, and keep-alive pings do
//! not help: a peer that answers them stays connected. So idleness is judged on
//! what this Hub is actually doing for the connection (requests in flight, live
//! frame sessions), which means the same rule covers HTTP/1, HTTP/2 and QUIC.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;

/// The key a peer is counted under: the address for IPv4, the /64 for IPv6.
///
/// One IPv6 host is routinely handed a whole /64, so counting full addresses
/// gives a single machine 2^64 separate budgets. An IPv4-mapped address counts as
/// the IPv4 address it is.
#[must_use]
pub fn peer_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            },
        },
    }
}

/// Live connections, bounded in total and per peer.
#[derive(Clone)]
pub struct ConnectionGate {
    slots: Arc<Semaphore>,
    max: usize,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    /// `0` turns the per-peer cap off.
    per_ip_limit: usize,
}

/// One of the listener's global slots.
pub struct Slot(#[allow(dead_code)] OwnedSemaphorePermit);

/// One of a peer's slots, given back on drop.
struct IpSlot {
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    key: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut counts = self.per_ip.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

impl ConnectionGate {
    #[must_use]
    pub fn new(max: usize, per_ip_limit: usize) -> Self {
        let max = max.max(1);
        Self {
            slots: Arc::new(Semaphore::new(max)),
            max,
            per_ip: Arc::default(),
            per_ip_limit,
        }
    }

    /// Waits for a global slot.
    ///
    /// # Panics
    /// Never: the semaphore is not closed.
    pub async fn slot(&self) -> Slot {
        Slot(
            self.slots
                .clone()
                .acquire_owned()
                .await
                .expect("semaphore is never closed"),
        )
    }

    /// Takes a global slot if one is free.
    #[must_use]
    pub fn try_slot(&self) -> Option<Slot> {
        self.slots.clone().try_acquire_owned().ok().map(Slot)
    }

    /// Whether more than half of the global slots are taken.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.slots.available_permits() < self.max.div_ceil(2)
    }

    /// Charges `slot` to `ip`, or `None` (giving the slot back) when that peer is
    /// already at its cap.
    #[must_use]
    pub fn lease(&self, slot: Slot, ip: IpAddr) -> Option<ConnectionLease> {
        let key = peer_key(ip);
        let ip_slot = if self.per_ip_limit == 0 {
            None
        } else {
            let mut counts = self.per_ip.lock().unwrap_or_else(PoisonError::into_inner);
            let held = counts.entry(key).or_insert(0);
            if *held >= self.per_ip_limit {
                return None;
            }
            *held += 1;
            Some(IpSlot {
                per_ip: self.per_ip.clone(),
                key,
            })
        };
        Some(ConnectionLease(Arc::new(Lease {
            load: watch::Sender::new(Load::default()),
            _slot: slot,
            _ip_slot: ip_slot,
        })))
    }
}

/// What a connection is doing right now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Load {
    /// HTTP requests whose response body has not been fully handed over.
    requests: usize,
    /// Live frame sessions (a WebSocket, or a WebTransport stream).
    sessions: usize,
}

struct Lease {
    load: watch::Sender<Load>,
    _slot: Slot,
    _ip_slot: Option<IpSlot>,
}

/// One connection's hold on its slots.
///
/// The slots are released when the last clone goes, and every [`Activity`] holds
/// one. That matters for an HTTP/1 WebSocket: hyper's connection future finishes
/// at the upgrade, so slots tied to that future would be released while the
/// socket lives on uncounted.
#[derive(Clone)]
pub struct ConnectionLease(Arc<Lease>);

/// A request or session in progress. Dropping it ends the activity.
pub struct Activity {
    lease: ConnectionLease,
    session: bool,
}

impl Drop for Activity {
    fn drop(&mut self) {
        self.lease.0.load.send_modify(|load| {
            if self.session {
                load.sessions -= 1;
            } else {
                load.requests -= 1;
            }
        });
    }
}

impl ConnectionLease {
    fn begin(&self, session: bool) -> Activity {
        self.0.load.send_modify(|load| {
            if session {
                load.sessions += 1;
            } else {
                load.requests += 1;
            }
        });
        Activity {
            lease: self.clone(),
            session,
        }
    }

    /// Marks one HTTP request as in flight.
    #[must_use]
    pub fn request(&self) -> Activity {
        self.begin(false)
    }

    /// Marks one live frame session as running.
    #[must_use]
    pub fn session(&self) -> Activity {
        self.begin(true)
    }

    /// Resolves when the connection has outstayed its welcome: nothing at all in
    /// progress for `idle`, or no live session for `max_age`.
    ///
    /// The second bound is for a peer that keeps a request open without reading
    /// the response. A live session is exempt from both, because an open stream on
    /// a quiet Space is the normal case; [`crate::pump`] bounds what a session may
    /// do before it is admitted, and how long one write may stall.
    pub async fn quiet(&self, idle: Duration, max_age: Duration) {
        let mut load = self.0.load.subscribe();
        let mut without_session = Instant::now();
        loop {
            let now = *load.borrow_and_update();
            if now.sessions > 0 {
                // `self` holds the sender, so this cannot fail.
                let _ = load.changed().await;
                without_session = Instant::now();
                continue;
            }
            let aged = without_session + max_age;
            let deadline = if now.requests == 0 {
                aged.min(Instant::now() + idle)
            } else {
                aged
            };
            if tokio::time::timeout_at(deadline, load.changed())
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

/// Middleware that counts a request as in flight until its response body is done,
/// and lets the handler reach the lease (the WebSocket upgrade needs it).
pub async fn count_request(
    State(lease): State<ConnectionLease>,
    mut request: Request,
    next: Next,
) -> Response {
    let activity = lease.request();
    request.extensions_mut().insert(lease);
    next.run(request).await.map(|inner| {
        Body::new(CountedBody {
            inner,
            _activity: activity,
        })
    })
}

/// A response body that keeps its request in flight until it is dropped.
struct CountedBody {
    inner: Body,
    _activity: Activity,
}

impl hyper::body::Body for CountedBody {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDLE: Duration = Duration::from_secs(30);
    const AGE: Duration = Duration::from_secs(600);

    fn lease() -> ConnectionLease {
        let gate = ConnectionGate::new(1, 1);
        let slot = gate.try_slot().unwrap();
        gate.lease(slot, "192.0.2.1".parse().unwrap()).unwrap()
    }

    #[test]
    fn an_ipv6_host_is_counted_by_its_64() {
        let key = |ip: &str| peer_key(ip.parse().unwrap());
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
        assert_ne!(key("192.0.2.1"), key("192.0.2.2"));

        let gate = ConnectionGate::new(8, 1);
        let first = gate.lease(gate.try_slot().unwrap(), "2001:db8::1".parse().unwrap());
        assert!(first.is_some());
        let second = gate.lease(gate.try_slot().unwrap(), "2001:db8::2".parse().unwrap());
        assert!(second.is_none(), "the same /64 is the same peer");
    }

    #[test]
    fn slots_come_back_only_when_the_last_activity_ends() {
        let gate = ConnectionGate::new(1, 1);
        let ip = "192.0.2.1".parse().unwrap();
        let lease = gate.lease(gate.try_slot().unwrap(), ip).unwrap();
        let session = lease.session();
        drop(lease);
        assert!(
            gate.try_slot().is_none(),
            "the session still holds the slot"
        );
        drop(session);
        let slot = gate.try_slot().expect("the global slot is free again");
        assert!(gate.lease(slot, ip).is_some(), "and so is the peer's");
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_is_quiet_after_the_idle_limit() {
        let start = Instant::now();
        lease().quiet(IDLE, AGE).await;
        assert_eq!(start.elapsed(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_never_finishes_is_bounded_by_age() {
        let lease = lease();
        let _request = lease.request();
        let start = Instant::now();
        lease.quiet(IDLE, AGE).await;
        assert_eq!(start.elapsed(), AGE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_live_session_is_never_quiet_and_restarts_the_clock() {
        let lease = lease();
        let session = lease.session();
        assert!(
            tokio::time::timeout(AGE * 10, lease.quiet(IDLE, AGE))
                .await
                .is_err(),
            "an open stream on a quiet Space must not be closed"
        );
        let start = Instant::now();
        let ending = async {
            tokio::time::sleep(AGE * 2).await;
            drop(session);
        };
        tokio::join!(ending, lease.quiet(IDLE, AGE));
        assert_eq!(start.elapsed(), AGE * 2 + IDLE);
    }
}
