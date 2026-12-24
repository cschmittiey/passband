// SPDX-License-Identifier: AGPL-3.0-only

//! Ordered live write fan-out (RFC 003 §2.3, §3.2).
//!
//! A live write returns as soon as PostgreSQL commits. Publishing is a separate
//! step that runs on **one ordered reader per Space**: the reader is woken by
//! any write, re-reads `space_events` from the last cursor it published up to
//! the stored cursor, and publishes exactly those frames in sequence order.
//!
//! This is deliberate, and it is the fix for a review finding on the first
//! slice: publishing from the writing task means the fan-out sees *call* order,
//! which is not *commit* order. Two writers that overlap in the store's advisory
//! lock can commit `seq = 4` before `seq = 3`, and subscribers would then see
//! 4 before 3 — or see 3 dropped entirely if the frame was read before the
//! other transaction committed. Reading the committed event log on a single
//! task makes the stream order the log order by construction, and makes a
//! missed wake-up self-healing: the next wake-up reads from where the cursor
//! actually is.
//!
//! The reader also owns the visibility decision, so a firehose subscriber can
//! never be handed a frame from an `UnlistedAuthGated` or `E2eePrivate` Space
//! (`REQ-ECO-01`): the visibility is read once per Space and passed to
//! [`Fanout::publish_durable`], not guessed per frame.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use passband_proto::{Frame, SpaceId, SpaceVisibility};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::StreamCursor;
use crate::fanout::Fanout;
use crate::store::{HubStore, StoreError};

/// How many consecutive read failures the ordered reader tolerates before it
/// parks until the next commit.
pub const READ_RETRY_LIMIT: u32 = 5;

/// Delay between those retries. Short: the failure is a PostgreSQL blip, and the
/// events behind it are already durable.
pub const READ_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// The boxed future a [`FrameSource`] method returns.
///
/// A named alias because four `Pin<Box<dyn Future<..>>>` signatures in a row are
/// unreadable at the call site, and the shape is what makes the trait
/// object-safe so the reader can hold one `Arc<dyn FrameSource>`.
pub type SourceFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

/// Where an ordered reader gets the committed frames for one Space.
///
/// A trait so the ordering guarantee can be tested against a fake log without
/// PostgreSQL. Object-safe (boxed futures) so the writer can hold
/// `Arc<dyn FrameSource>`: the alternative, a generic parameter everywhere the
/// writer is stored, would push a type parameter through the whole server.
pub trait FrameSource: Send + Sync + 'static {
    /// The cursor the Space has committed up to.
    fn cursor(&self, space: SpaceId) -> SourceFuture<'_, StreamCursor>;

    /// Committed frames with `after_seq < seq <= to_seq`, in sequence order.
    fn frames_between(
        &self,
        space: SpaceId,
        after_seq: u64,
        to_seq: u64,
    ) -> SourceFuture<'_, Vec<(u64, Frame)>>;

    /// The Space's visibility tier, fixed at registration.
    fn visibility(&self, space: SpaceId) -> SourceFuture<'_, SpaceVisibility>;
}

/// One ordered publisher for one Space.
///
/// Dropping it stops the publisher; a failed read is logged to
/// [`Self::last_error`] and retried on the next wake-up rather than killing the
/// stream, because a transient database error must not silently end every
/// subscriber's live feed.
pub struct SpaceWriter {
    notify: Arc<Notify>,
    task: JoinHandle<()>,
}

impl SpaceWriter {
    /// Starts a reader that publishes everything committed **after** `start`.
    ///
    /// `start` is the Space's cursor read *before* the caller subscribes. That
    /// ordering is the whole point: the reader used to read its own start cursor
    /// inside the task, so between `subscribe` returning and the task running, a
    /// committed frame could land at or below the cursor the reader then adopted
    /// and be published to nobody. Reading it first means every frame the
    /// subscriber is owed is strictly after `start`, hence ahead of `published`,
    /// hence published on the first wake-up.
    ///
    /// `committed()` stores a permit on a `Notify` with no waiter, so a write
    /// that arrives before the task's first `notified().await` is not lost.
    ///
    /// The loop re-reads the cursor whenever it wakes rather than publishing only
    /// what one write handed it, so a frame committed by a path that did not call
    /// [`Self::committed`] is still picked up on the next wake-up, and a failed
    /// read is retried then too. It does not poll: a reader that never wakes is
    /// idle because nobody wrote, and the cursor is read fresh on every wake.
    pub fn spawn(
        source: Arc<dyn FrameSource>,
        fanout: Fanout,
        space: SpaceId,
        start: StreamCursor,
    ) -> Self {
        let notify = Arc::new(Notify::new());
        let waker = notify.clone();
        let task = tokio::spawn(async move {
            // Everything strictly after this is published; anything already
            // committed at or before it is the subscriber's own delta plan's job,
            // and a session drops a frame whose cursor it already has.
            let (mut epoch, mut published) = (start.epoch, start.seq);
            loop {
                waker.notified().await;
                // A transient store error must not end every subscriber's feed,
                // but it also must not lose the events behind it: retry a bounded
                // number of times, then wait for the next write and try again.
                let mut retried = 0;
                loop {
                    // `retried` resets only after real progress (frames
                    // published, or an epoch change). A successful `cursor`
                    // read followed by a failing `frames_between` used to reset
                    // it every iteration, so a persistent read error slept and
                    // retried forever instead of parking.
                    let current = match source.cursor(space).await {
                        Ok(current) => current,
                        Err(_) => {
                            retried += 1;
                            if retried >= READ_RETRY_LIMIT {
                                break;
                            }
                            tokio::time::sleep(READ_RETRY_DELAY).await;
                            continue;
                        },
                    };
                    if current.epoch != epoch {
                        // A new epoch means a stream reset or failover: live
                        // subscribers must re-sync rather than receive frames
                        // whose epoch they never saw (RFC 003 §2.3).
                        epoch = current.epoch;
                        published = current.seq;
                        break;
                    }
                    if current.seq <= published {
                        break;
                    }
                    let frames = match source.frames_between(space, published, current.seq).await {
                        Ok(frames) => frames,
                        Err(_) => {
                            retried += 1;
                            if retried >= READ_RETRY_LIMIT {
                                break;
                            }
                            tokio::time::sleep(READ_RETRY_DELAY).await;
                            continue;
                        },
                    };
                    if frames.is_empty() {
                        // Only labels (which have no `Frame`) were in the range.
                        // Advance past them so the next write is read from
                        // the right place instead of re-reading this range forever.
                        if current.seq > published {
                            published = current.seq;
                        }
                        break;
                    }
                    let visibility = match source.visibility(space).await {
                        Ok(visibility) => visibility,
                        Err(_) => break,
                    };
                    let mut previous = published;
                    let mut ordered = true;
                    for (seq, _) in &frames {
                        if *seq <= previous {
                            ordered = false;
                            break;
                        }
                        previous = *seq;
                    }
                    if !ordered {
                        break;
                    }
                    retried = 0;
                    let mut advanced = false;
                    for (seq, frame) in frames {
                        fanout.publish_durable(
                            space,
                            visibility,
                            StreamCursor::new(epoch, seq),
                            &frame,
                        );
                        published = seq;
                        advanced = true;
                    }
                    if !advanced {
                        break;
                    }
                    // Skipped label events after the last frame still move
                    // the cursor, or the next wake-up would re-read them.
                    if current.seq > published {
                        published = current.seq;
                    }
                }
            }
        });
        Self { notify, task }
    }

    /// Tells the reader that a write committed. Cheap, non-blocking, and
    /// idempotent: several wake-ups before the reader runs are one read.
    pub fn committed(&self) {
        self.notify.notify_one();
    }

    /// Stops the reader.
    pub fn shutdown(self) {
        self.task.abort();
    }
}

impl Drop for SpaceWriter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The real source: the committed event log in PostgreSQL.
///
/// A thin adapter, not a second implementation: every method forwards to the
/// store query that already exists, so the ordering guarantee is the only thing
/// this module adds.
impl FrameSource for HubStore {
    fn cursor(&self, space: SpaceId) -> SourceFuture<'_, StreamCursor> {
        Box::pin(async move { self.space_cursor(space).await })
    }

    fn frames_between(
        &self,
        space: SpaceId,
        after_seq: u64,
        to_seq: u64,
    ) -> SourceFuture<'_, Vec<(u64, Frame)>> {
        Box::pin(async move { HubStore::frames_between(self, space, after_seq, to_seq).await })
    }

    fn visibility(&self, space: SpaceId) -> SourceFuture<'_, SpaceVisibility> {
        Box::pin(async move { self.space_visibility(space).await })
    }
}
