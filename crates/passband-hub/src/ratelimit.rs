// SPDX-License-Identifier: AGPL-3.0-only

//! Per-IP attempt limiting, before any admission database work
//! (RFC 008 §4.1).
//!
//! The point of counting *attempts* rather than successful streams is that the
//! expensive thing is the admission query, not the stream: a client that opens
//! a connection per second and gets refused still costs a `space_visibility`
//! round trip each time. So the limiter is consulted first, and its answer is
//! `Shed` — the same shape a guest gets when Tier 2 capacity is full, which
//! tells the client to fall back to Tier 1 HTTP polling instead of retrying.
//!
//! Two counters, because they answer different questions:
//!
//! * a **burst** window (short) catches a client that hammers the endpoint,
//! * a **sustained** window (long) catches a slow flood that stays under the
//!   burst limit forever.
//!
//! Both are token buckets over a fixed window, which is cheap and has no
//! background task. The windows are wall-clock and deliberately coarse: this is
//! abuse control, not billing.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Per-IP limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptLimits {
    /// Attempts allowed inside [`Self::burst`].
    pub burst_attempts: u32,
    pub burst: Duration,
    /// Attempts allowed inside [`Self::sustained`].
    pub sustained_attempts: u32,
    pub sustained: Duration,
    /// Guests currently holding a permit, over the whole Hub. `0` disables the
    /// concurrent cap here (the fan-out's `GuestGate` still applies).
    pub max_concurrent: usize,
    /// How long a shed client is told to wait before retrying.
    pub retry_after_s: u32,
}

impl Default for AttemptLimits {
    fn default() -> Self {
        Self {
            burst_attempts: 10,
            burst: Duration::from_secs(10),
            sustained_attempts: 120,
            sustained: Duration::from_secs(600),
            max_concurrent: 0,
            retry_after_s: 30,
        }
    }
}

/// One window's counter.
#[derive(Debug, Clone, Copy)]
struct Window {
    start: Instant,
    count: u32,
}

#[derive(Debug, Clone)]
struct Bucket {
    burst: Window,
    sustained: Window,
    concurrent: usize,
}

impl Bucket {
    fn new(now: Instant) -> Self {
        Self {
            burst: Window {
                start: now,
                count: 0,
            },
            sustained: Window {
                start: now,
                count: 0,
            },
            concurrent: 0,
        }
    }

    fn roll(&mut self, limits: &AttemptLimits, now: Instant) {
        if now.duration_since(self.burst.start) >= limits.burst {
            self.burst = Window {
                start: now,
                count: 0,
            };
        }
        if now.duration_since(self.sustained.start) >= limits.sustained {
            self.sustained = Window {
                start: now,
                count: 0,
            };
        }
    }
}

/// Why an attempt was shed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shed {
    pub retry_after_s: u32,
}

/// Attempt accounting keyed by peer address.
///
/// Cheap to clone. Nothing here reads a clock: `now` is passed in, so a test
/// can move time without sleeping.
#[derive(Clone)]
pub struct AttemptLimiter {
    limits: AttemptLimits,
    buckets: Arc<Mutex<HashMap<IpAddr, Bucket>>>,
}

impl AttemptLimiter {
    #[must_use]
    pub fn new(limits: AttemptLimits) -> Self {
        Self {
            limits,
            buckets: Arc::default(),
        }
    }

    /// Records one attempt from `peer` and refuses it if either window is
    /// exhausted.
    ///
    /// A refused attempt still counts: a client that is over the limit and
    /// keeps trying extends nothing (the window it is in is already full) but
    /// also does not get a free pass on the next window boundary.
    ///
    /// # Errors
    /// [`Shed`] with the retry hint the client should act on.
    pub fn attempt(&self, peer: IpAddr) -> Result<(), Shed> {
        self.attempt_at(peer, Instant::now())
    }

    /// [`Self::attempt`] with an explicit clock, for tests.
    ///
    /// # Errors
    /// [`Shed`] when either window is exhausted.
    pub fn attempt_at(&self, peer: IpAddr, now: Instant) -> Result<(), Shed> {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let limits = &self.limits;
        let bucket = buckets.entry(peer).or_insert_with(|| Bucket::new(now));
        bucket.roll(limits, now);
        let shed = bucket.burst.count >= limits.burst_attempts
            || bucket.sustained.count >= limits.sustained_attempts;
        if shed {
            return Err(Shed {
                retry_after_s: limits.retry_after_s,
            });
        }
        bucket.burst.count += 1;
        bucket.sustained.count += 1;
        Ok(())
    }

    /// Claims a concurrent permit for `peer`, if the cap allows one.
    ///
    /// The permit is released by [`AttemptLimiter::release`]; nothing here owns
    /// the stream, so this cannot be a RAII guard without handing out a type
    /// the listener would have to keep next to its own.
    ///
    /// # Errors
    /// [`Shed`] when [`AttemptLimits::max_concurrent`] is reached.
    pub fn claim(&self, peer: IpAddr) -> Result<(), Shed> {
        let limits = &self.limits;
        if limits.max_concurrent == 0 {
            return Ok(());
        }
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let total: usize = buckets.values().map(|bucket| bucket.concurrent).sum();
        if total >= limits.max_concurrent {
            return Err(Shed {
                retry_after_s: limits.retry_after_s,
            });
        }
        buckets
            .entry(peer)
            .or_insert_with(|| Bucket::new(Instant::now()))
            .concurrent += 1;
        Ok(())
    }

    /// Releases a permit claimed by [`Self::claim`].
    pub fn release(&self, peer: IpAddr) {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bucket) = buckets.get_mut(&peer) {
            bucket.concurrent = bucket.concurrent.saturating_sub(1);
        }
    }

    /// Drops buckets whose windows have both rolled over and that hold no
    /// permit, so a scan of many addresses does not grow the map forever.
    pub fn prune(&self, now: Instant) {
        let limits = self.limits;
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        buckets.retain(|_, bucket| {
            bucket.concurrent > 0
                || now.duration_since(bucket.burst.start) < limits.burst
                || now.duration_since(bucket.sustained.start) < limits.sustained
        });
    }

    /// Tracked peer count, for tests and metrics.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(max_concurrent: usize) -> AttemptLimits {
        AttemptLimits {
            burst_attempts: 100,
            burst: Duration::from_secs(10),
            sustained_attempts: 1_000,
            sustained: Duration::from_secs(600),
            max_concurrent,
            retry_after_s: 7,
        }
    }

    fn peer(last: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, last))
    }

    #[test]
    fn a_slot_is_reusable_after_release() {
        let limiter = AttemptLimiter::new(limits(1));
        let now = Instant::now();
        assert!(limiter.attempt_at(peer(1), now).is_ok());
        assert!(limiter.claim(peer(1)).is_ok());
        assert_eq!(
            limiter.claim(peer(2)),
            Err(Shed { retry_after_s: 7 }),
            "the cap is global, not per IP"
        );
        limiter.release(peer(1));
        assert!(
            limiter.claim(peer(2)).is_ok(),
            "a released slot must be claimable, or the cap would only ever tighten"
        );
    }

    #[test]
    fn a_held_claim_is_not_pruned() {
        let limiter = AttemptLimiter::new(limits(4));
        let now = Instant::now();
        limiter.attempt_at(peer(3), now).unwrap();
        limiter.claim(peer(3)).unwrap();
        // Both windows roll over.
        limiter.prune(now + Duration::from_secs(601));
        assert_eq!(
            limiter.tracked(),
            1,
            "a peer holding a permit must not be forgotten"
        );
        limiter.release(peer(3));
        limiter.prune(now + Duration::from_secs(602));
        assert_eq!(limiter.tracked(), 0);
    }

    #[test]
    fn a_refused_attempt_reports_the_configured_retry() {
        let limiter = AttemptLimiter::new(AttemptLimits {
            burst_attempts: 1,
            ..limits(0)
        });
        let now = Instant::now();
        assert!(limiter.attempt_at(peer(4), now).is_ok());
        assert_eq!(
            limiter.attempt_at(peer(4), now),
            Err(Shed { retry_after_s: 7 })
        );
        // The next window lets it through again.
        assert!(
            limiter
                .attempt_at(peer(4), now + Duration::from_secs(11))
                .is_ok()
        );
    }
}
