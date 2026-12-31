// SPDX-License-Identifier: AGPL-3.0-only

//! `passband_core::net::HubSession`, the client every native app, the MCP server and
//! the agent bridge share, against the real listener (issue #137).
//!
//! Each client is a whole `passband_core::Core` with an empty cache, a real key log and
//! a real TLS connection.

mod common;
mod live_hub;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::seed::Identity;
use live_hub::{Hub, Link, NOW, Signer, blocking, cert, register, topic};
use passband_core::net::{HubConfig, HubSession};
use passband_core::{Core, Draft, Environment, HubTransport, PostTarget, SpaceConfig, SyncPath};
use passband_proto::{
    Capability, LensKind, NodeId, NodePayload, RefusalCode, SpaceId, SpaceVisibility, TopicId,
    canonical_decode,
};
use sqlx::PgPool;

impl Hub {
    /// A client that has never seen anything.
    fn client(&self, who: &Identity) -> Client {
        self.client_of(who, &[self.space])
    }

    /// A client whose clock reads `now_ms`, for a message whose date has to sit
    /// before or after a grant's window (#241).
    fn client_at(&self, who: &Identity, now_ms: i64) -> Client {
        self.client_of_at(who, &[self.space], now_ms)
    }

    fn client_of(&self, who: &Identity, spaces: &[SpaceId]) -> Client {
        self.client_of_at(who, spaces, NOW)
    }

    fn client_of_at(&self, who: &Identity, spaces: &[SpaceId], now_ms: i64) -> Client {
        let core = Core::open_in_memory(
            Arc::new(Signer::of(who)),
            Arc::new(Clock {
                now: now_ms,
                next: AtomicU64::new(1),
            }),
        )
        .unwrap();
        for space in spaces {
            core.register_space(SpaceConfig {
                space_id: *space,
                visibility: SpaceVisibility::PublicSigned,
            })
            .unwrap();
        }
        let session = HubSession::new(self.config(who, spaces.to_vec())).unwrap();
        Client {
            core,
            session,
            space: self.space,
        }
    }
}

/// A pinned clock, and nonces that count up.
struct Clock {
    now: i64,
    next: AtomicU64,
}

impl Environment for Clock {
    fn now_ms(&self) -> i64 {
        self.now
    }

    fn nonce(&self) -> [u8; 16] {
        let mut nonce = [0; 16];
        nonce[8..].copy_from_slice(&self.next.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        nonce
    }
}

struct Client {
    core: Core,
    session: HubSession,
    space: SpaceId,
}

impl Client {
    fn sync(&mut self) -> SyncPath {
        let result = self.core.sync(&self.session).unwrap();
        assert_eq!(result.failures, vec![]);
        result.spaces[0].path
    }

    /// Queues a message that opens `topic`.
    fn open_topic(&mut self, topic: TopicId, slug: &str, body: &str) -> NodeId {
        let draft = Draft::text(self.space, vec![], body).with_target_topic(PostTarget::NewTopic {
            topic_id: topic,
            slug: slug.into(),
            default_lens: LensKind::Stream,
        });
        self.core.enqueue(draft).unwrap().node_id().unwrap()
    }

    /// Queues a reply to everything newest in `topic`.
    fn reply(&mut self, topic: TopicId, body: &str) -> NodeId {
        let leaves = self.core.topic_leaves(self.space, topic).unwrap();
        let draft = Draft::text(self.space, leaves, body).in_topic(topic);
        self.core.enqueue(draft).unwrap().node_id().unwrap()
    }

    /// Flushes the outbox, which must succeed completely.
    fn flush(&mut self) {
        let report = self.core.flush_outbox(&self.session).unwrap();
        assert_eq!(report.refused, vec![]);
        assert_eq!(self.core.pending(self.space).unwrap().len(), 0);
    }

    fn bodies(&self) -> Vec<String> {
        let entries = self.core.timeline(self.space).unwrap();
        entries
            .iter()
            .filter_map(|entry| entry.payload.as_deref())
            .map(|bytes| match canonical_decode(bytes).unwrap() {
                NodePayload::Message(message) => message.body,
                other => panic!("not a message: {other:?}"),
            })
            .collect()
    }
}

/// Two people talk through a real Hub. Each one verifies everything against key logs
/// fetched over the same session.
// r[verify req-syn-11]
#[sqlx::test(migrations = false)]
async fn two_clients_hold_a_conversation(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let (ana, ben) = (Identity::new(2), Identity::new(3));
    hub.admit(&ana, &[Capability::Post]).await;
    hub.admit(&ben, &[Capability::Post]).await;
    let (mut a, mut b) = (hub.client(&ana), hub.client(&ben));

    let (a, b) = blocking(move || {
        assert_eq!(
            a.sync(),
            SyncPath::FrontierDiff,
            "an empty client has no cursor"
        );
        a.open_topic(topic(1), "general", "hello");
        a.flush();

        assert_eq!(b.sync(), SyncPath::FrontierDiff);
        assert_eq!(b.bodies(), ["hello"]);
        assert!(!b.session.wait_for_change(Duration::ZERO), "nothing is new");

        // Ana's reply reaches Ben without Ben asking.
        assert_eq!(a.sync(), SyncPath::Deltas);
        a.reply(topic(1), "anyone here?");
        a.flush();
        assert!(b.session.wait_for_change(Duration::from_secs(20)));
        assert_eq!(b.sync(), SyncPath::Deltas);
        assert_eq!(b.bodies(), ["hello", "anyone here?"]);

        b.reply(topic(1), "yes!");
        b.flush();
        assert_eq!(b.sync(), SyncPath::Deltas);
        assert_eq!(b.sync(), SyncPath::UpToDate);
        a.sync();
        (a, b)
    })
    .await;

    // Both hold the Hub's exact Layer 2, not just the same text.
    let stored = hub.store.space_state(hub.space).await.unwrap();
    for client in [&a, &b] {
        assert_eq!(client.bodies(), ["hello", "anyone here?", "yes!"]);
        let held = client.core.cache().space_state(hub.space).unwrap();
        assert_eq!(held.topics, stored.topics);
        assert_eq!(held.merge_homes, stored.merge_homes);
        assert!(held.nodes.keys().eq(stored.nodes.keys()));
        let cursor = client.core.cache().cursor(hub.space).unwrap().unwrap();
        assert_eq!(
            cursor.seq,
            hub.store.space_cursor(hub.space).await.unwrap().seq
        );
    }
}

/// The Hub commits a post and the acknowledgement is lost. The client keeps the post,
/// reconnects, and sends the same bytes again; the Hub stores it once.
// r[verify req-syn-07]
#[sqlx::test(migrations = false)]
async fn a_lost_acknowledgement_never_duplicates_a_post(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    hub.admit(&ana, &[Capability::Post]).await;
    let mut a = hub.client(&ana);
    let mut a = blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "hello");
        a
    })
    .await;
    let before = hub.seq().await;

    hub.link.send(Link::Deaf).unwrap();
    let flushing = tokio::task::spawn_blocking(move || {
        let error = a.core.flush_outbox(&a.session).expect_err("no answer came");
        (a, error)
    });
    // The Hub has the topic and its root. The client cannot know.
    while hub.seq().await < before + 2 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    hub.link.send(Link::Down).unwrap();
    let (mut a, error) = flushing.await.unwrap();
    assert!(error.to_string().contains("transport"), "{error}");
    assert_eq!(a.core.pending(hub.space).unwrap().len(), 1, "still queued");
    assert!(
        !a.session.wait_for_change(Duration::ZERO),
        "the caller already has the error, so a loop around this must not spin"
    );

    // Still down: the post waits.
    let mut a = blocking(move || {
        a.core
            .flush_outbox(&a.session)
            .expect_err("the Hub is down");
        assert_eq!(a.core.pending(a.space).unwrap().len(), 1);
        a
    })
    .await;

    hub.link.send(Link::Up).unwrap();
    let a = blocking(move || {
        a.flush();
        a.sync();
        a
    })
    .await;
    assert_eq!(a.bodies(), ["hello"]);
    assert_eq!(hub.seq().await, before + 2, "the retry wrote nothing");
}

/// A dropped connection wakes a waiting client, and the next sync fetches only what it
/// missed.
// r[verify req-syn-02]
#[sqlx::test(migrations = false)]
async fn a_client_catches_up_after_the_connection_drops(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let (ana, ben) = (Identity::new(2), Identity::new(3));
    hub.admit(&ana, &[Capability::Post]).await;
    hub.admit(&ben, &[]).await;
    let (mut a, mut b) = (hub.client(&ana), hub.client(&ben));
    let (mut a, mut b) = blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "before");
        a.flush();
        a.sync();
        b.sync();
        let _ = b.session.wait_for_change(Duration::ZERO);
        (a, b)
    })
    .await;

    hub.link.send(Link::Down).unwrap();
    let b = blocking(move || {
        assert!(
            b.session.wait_for_change(Duration::from_secs(20)),
            "a lost connection is a reason to sync"
        );
        let failed = b.core.sync(&b.session).unwrap();
        assert_eq!(failed.failures.len(), 1, "the Hub is unreachable");
        assert!(
            !b.session.wait_for_change(Duration::ZERO),
            "a failed call must not wake the loop that made it"
        );
        b
    })
    .await;

    hub.link.send(Link::Up).unwrap();
    let mut b = b;
    blocking(move || {
        a.reply(topic(1), "during");
        a.flush();
        assert_eq!(
            b.sync(),
            SyncPath::Deltas,
            "one missed frame, not a full diff"
        );
        assert_eq!(b.bodies(), ["before", "during"]);
    })
    .await;
}

/// A refusal comes back typed, stays on the post it belongs to, and leaves the
/// connection usable.
#[sqlx::test(migrations = false)]
async fn a_refused_post_is_reported_and_the_session_goes_on(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let (ana, ben) = (Identity::new(2), Identity::new(3));
    hub.admit(&ana, &[Capability::Post]).await;
    hub.admit(&ben, &[]).await;
    let (mut a, mut b) = (hub.client(&ana), hub.client(&ben));
    let before = blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "hello");
        a.flush();
        b.sync();
        // Two frames, two refusals, one verdict.
        b.open_topic(topic(2), "mine", "let me in");
        b.reply(topic(1), "me too");
        let report = b.core.flush_outbox(&b.session).unwrap();
        let denied = RefusalCode::PermissionDenied {
            capability: Capability::Post,
        };
        let codes: Vec<_> = report.refused.into_iter().map(|(_, code)| code).collect();
        assert_eq!(codes, [denied.clone(), denied]);
        assert_eq!(b.sync(), SyncPath::UpToDate, "answers are still in step");
        b
    })
    .await;
    assert_eq!(
        before.bodies().len(),
        3,
        "refused posts stay visible to their author"
    );
    let stored = hub.store.space_state(hub.space).await.unwrap();
    assert_eq!(stored.nodes.len(), 1);
}

/// A Space this Hub does not host fails alone. The other Space keeps working, and
/// nothing about the missing one is confirmed.
// r[verify req-syn-11]
#[sqlx::test(migrations = false)]
async fn an_unknown_space_does_not_take_the_others_down(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    hub.admit(&ana, &[Capability::Post]).await;
    let second = register(&hub.store, &Identity::new(9)).await;
    let elsewhere = SpaceId([0xee; 32]);
    let mut a = hub.client_of(&ana, &[hub.space, elsewhere, second]);
    let hosted = [hub.space, second];
    blocking(move || {
        let result = a.core.sync(&a.session).unwrap();
        let synced: Vec<_> = result.spaces.iter().map(|space| space.space_id).collect();
        assert_eq!(synced.len(), 2);
        assert!(hosted.iter().all(|space| synced.contains(space)));
        assert_eq!(result.failures.len(), 1);
        assert_eq!(result.failures[0].0, elsewhere);
        a.open_topic(topic(1), "general", "hello");
        a.flush();
    })
    .await;
}

/// Who may connect: the certificate has to be the one in the key log, held by the
/// device that signs, over a TLS connection the client trusts.
// r[verify req-cry-02]
#[sqlx::test(migrations = false)]
async fn a_session_needs_the_real_device_and_the_real_hub(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let (ana, eve) = (Identity::new(2), Identity::new(3));
    hub.admit(&ana, &[Capability::Post]).await;
    let space = hub.space;
    let fails = |config: HubConfig| async move {
        blocking(move || {
            HubSession::new(config)
                .and_then(|session| session.plan_sync(space, None))
                .expect_err("this must not connect")
                .to_string()
        })
        .await
    };

    // A stranger to this Hub, with a valid identity of their own.
    let error = fails(hub.config(&eve, vec![space])).await;
    assert!(error.contains("permission_denied"), "{error}");

    // Ana's certificate with a changed expiry is not the one her root signed.
    let mut config = hub.config(&ana, vec![space]);
    config.device_cert.expires_at_ms -= 1;
    let error = fails(config).await;
    assert!(error.contains("permission_denied"), "{error}");

    // Ana's certificate in Eve's hands never leaves the machine.
    let mut config = hub.config(&eve, vec![space]);
    config.device_cert = cert(&ana);
    let error = fails(config).await;
    assert!(error.contains("different device"), "{error}");

    // Another authority's root.
    let mut config = hub.config(&ana, vec![space]);
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    config.roots = Some(other.cert.pem().into_bytes());
    let error = fails(config).await;
    assert!(error.contains("certificate"), "{error}");

    let mut config = hub.config(&ana, vec![space]);
    config.origin = config.origin.replace("https", "http");
    assert!(fails(config).await.contains("https"));

    // The same setup, unaltered, connects.
    let config = hub.config(&ana, vec![space]);
    blocking(move || {
        let session = HubSession::new(config).unwrap();
        session.plan_sync(space, None).unwrap();
        let log = session.author_key_log(ana.id()).unwrap().unwrap();
        assert_eq!(&log, ana.log());
        assert_eq!(session.author_key_log(eve.id()).unwrap(), None);
    })
    .await;
}

/// A long history arrives whole: many frames, several WebSocket messages.
#[sqlx::test(migrations = false)]
async fn a_long_history_arrives_whole(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let (ana, ben) = (Identity::new(2), Identity::new(3));
    hub.admit(&ana, &[Capability::Post]).await;
    hub.admit(&ben, &[]).await;
    let (mut a, mut b, mut cold) = (hub.client(&ana), hub.client(&ben), hub.client(&ben));
    blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "start");
        a.flush();
        a.sync();
        assert_eq!(b.sync(), SyncPath::FrontierDiff);
        // 40 posts of 60 kB are 2.4 MB, and one message carries about 1 MiB.
        for n in 0..40 {
            a.reply(topic(1), &format!("{n} {}", "x".repeat(60_000)));
            a.flush();
            a.sync();
        }
        assert_eq!(b.sync(), SyncPath::Deltas);
        assert_eq!(cold.sync(), SyncPath::FrontierDiff);
        assert_eq!(a.bodies().len(), 41);
        assert_eq!(b.bodies(), a.bodies());
        assert_eq!(cold.bodies(), a.bodies());
    })
    .await;
}

/// Being signed in is not being admitted: a session asks about a Space it did not
/// subscribe to and learns nothing, not even whether the Space is there.
// r[verify req-syn-11]
#[sqlx::test(migrations = false)]
async fn a_session_cannot_catch_up_on_a_space_it_was_not_admitted_to(pool: PgPool) {
    use passband_hub::hub::{LiveConfig, LiveHub};
    use passband_hub::pump::FrameService;
    use passband_hub::session::Reaction;
    use passband_proto::{Frame, FrontierRequest, Hello, StreamCursor, SyncPlan, SyncRequest};

    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    hub.admit(&ana, &[]).await;
    let hidden = register(&hub.store, &Identity::new(9)).await;

    let live = LiveHub::from_store(
        hub.store.clone(),
        passband_hub::fanout::Fanout::default(),
        LiveConfig {
            now_ms: Some(NOW),
            ..LiveConfig::default()
        },
    );
    let exporter = [5; 32];
    let nonce = live.issue_nonce(&exporter);
    let message = passband_proto::signing_message(
        passband_proto::SignatureContext::HelloPossession,
        &passband_crypto::possession_digest(&nonce, &exporter),
    );
    let hello = Hello::Authenticated {
        space_cursors: vec![(hub.space, StreamCursor { epoch: 0, seq: 0 })],
        device_cert: Box::new(cert(&ana)),
        hub_nonce: nonce,
        possession_signature: passband_core::NodeSigner::sign(&Signer::of(&ana), &message).unwrap(),
        tls_exporter: Some(exporter.to_vec()),
    };
    let peer = std::net::IpAddr::from([127, 0, 0, 1]);
    let (mut session, _) = live.hello(peer, &hello, Some(&exporter)).await.unwrap();

    let refused = Reaction::refuse(RefusalCode::PermissionDenied {
        capability: Capability::Invite,
    });
    for space_id in [hidden, SpaceId([0xee; 32])] {
        let sync = Frame::SyncRequest(SyncRequest {
            space_id,
            cursor: None,
        });
        assert_eq!(live.dispatch(&mut session, sync).await, refused);
        let frontier = Frame::FrontierRequest(FrontierRequest {
            space_id,
            leaves: vec![],
        });
        assert_eq!(live.dispatch(&mut session, frontier).await, refused);
    }

    // The Space it was admitted to: a cursor from another epoch gets a frontier plan,
    // and live frames wait until the exchange is done.
    let stale = Frame::SyncRequest(SyncRequest {
        space_id: hub.space,
        cursor: Some(StreamCursor { epoch: 99, seq: 0 }),
    });
    let reaction = live.dispatch(&mut session, stale.clone()).await;
    let [reply] = reaction.frames.as_slice() else {
        panic!("one frame: {reaction:?}");
    };
    assert!(
        matches!(&*reply.frame, Frame::SyncReply(reply) if reply.plan == SyncPlan::FrontierDiff)
    );
    assert!(session.awaiting_frontier(hub.space));
    let frontier = Frame::FrontierRequest(FrontierRequest {
        space_id: hub.space,
        leaves: vec![],
    });
    let reaction = live.dispatch(&mut session, frontier).await;
    assert!(matches!(
        &*reaction.frames[0].frame,
        Frame::FrontierReply(_)
    ));
    assert!(!session.awaiting_frontier(hub.space));

    // `Hello` left this Space waiting too, so ask again now that it is not.
    live.dispatch(&mut session, stale).await;
    assert!(session.awaiting_frontier(hub.space));
}

/// A deposed Hub's write acknowledgement must not clear a pending write, even
/// when it reports the newest governance head (RFC 003 §1.3, §2.3.2,
/// `REQ-SYN-09`, issue #244).
///
/// The client has verified a successor governance head naming a second Hub
/// (`hub2`) as the Space's Active Hub. The Hub it is still connected to is the
/// deposed one. Two cases are refused before mirroring or clearing the outbox:
///
/// 1. The deposed Hub still believes the genesis head. Its verdict fails the
///    head half of the fence.
/// 2. The deposed Hub has observed the rotation and reports the successor head
///    it knows, while the client's origin is still that deposed Hub. Its
///    verdict now names the verified head, and the origin half of the fence is
///    what refuses it: the successor head does not name this origin as an
///    Active Hub.
///
/// The retry then connects to `hub2`, the Hub the verified head names. The
/// identical pending bytes land exactly once, the outbox clears, and the node
/// is mirrored from that Hub's verdict.
//
// r[verify req-syn-09]
#[sqlx::test(migrations = false)]
async fn a_deposed_hub_cannot_clear_a_pending_write(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    hub.admit(&ana, &[Capability::Post]).await;

    // The successor head names a genuinely separate Hub (`hub2`, its own
    // database) as the Active Hub.
    let (promoted_pool, promoted_db) = live_hub::scratch_pool(&pool, "promoted").await;
    let successor = Hub::second(&promoted_pool, hub.genesis(), Some(NOW)).await;
    successor.admit(&ana, &[Capability::Post]).await;
    let steward = Identity::new(1);
    let (wire, approval) =
        common::seed::governance_successor_at(&steward, hub.genesis(), &successor.origin());
    let passband_proto::SignedRecord::GovernanceApproval { approval } = approval else {
        panic!("expected a signed successor approval");
    };
    let successor_id = passband_proto::node_id(&wire.envelope);
    // Both Hubs hold the successor node in their chain; only the promoted Hub
    // names itself as the successor head's Active Hub. The deposed Hub also
    // reports the head later (case 2), simulating an operator who saw the
    // rotation on the old box without the origin changing.
    let mut chain = hub.store.governance_chain(hub.space).await.unwrap();
    chain.push(passband_hub::store::GovernanceChainNode {
        wire: wire.clone(),
        approvals: vec![approval.clone()],
    });
    hub.store
        .store_governance_chain(hub.space, &chain)
        .await
        .unwrap();
    let mut promoted_chain = successor
        .store
        .governance_chain(successor.space)
        .await
        .unwrap();
    promoted_chain.push(passband_hub::store::GovernanceChainNode {
        wire,
        approvals: vec![approval],
    });
    successor
        .store
        .store_governance_chain(successor.space, &promoted_chain)
        .await
        .unwrap();
    successor
        .store
        .set_governance_head(successor.space, successor_id)
        .await
        .unwrap();

    let mut a = hub.client(&ana);
    let mut a = blocking(move || {
        a.sync();
        a.sync();
        a.open_topic(topic(1), "general", "hello");
        a
    })
    .await;
    assert_eq!(
        a.core
            .cache()
            .stored_governance(hub.space)
            .unwrap()
            .head_id(),
        Some(successor_id),
        "the client verified the successor as the newest governance head"
    );
    assert_eq!(
        a.core
            .cache()
            .stored_governance(hub.space)
            .unwrap()
            .active_hubs(),
        [successor.origin()],
        "the verified head names hub2, not the deposed Hub"
    );

    let before = hub.seq().await;

    // Case 1: the deposed Hub still believes the genesis head.
    let (mut a, error) = blocking(move || {
        let error = a
            .core
            .flush_outbox(&a.session)
            .expect_err("a deposed Hub's stale verdict is not an acknowledgement");
        assert_eq!(
            a.core.pending(a.space).unwrap().len(),
            1,
            "the pending row stays queued"
        );
        let timeline = a.core.timeline(a.space).unwrap();
        assert_eq!(timeline.len(), 1, "still just the pending draft");
        assert!(
            matches!(
                timeline[0].status,
                passband_core::EntryStatus::Pending { .. }
            ),
            "not confirmed: {:?}",
            timeline[0].status
        );
        assert!(
            a.core
                .cache()
                .space_state(a.space)
                .unwrap()
                .nodes
                .is_empty(),
            "no confirmed node was mirrored from the refused acknowledgement"
        );
        assert_eq!(
            a.core.cache().stored_governance(a.space).unwrap().head_id(),
            Some(successor_id),
            "the verified head is unchanged"
        );
        (a, error)
    })
    .await;
    assert!(
        error.to_string().contains("governance head"),
        "the refusal names the fence: {error}"
    );
    assert_eq!(
        hub.seq().await,
        before + 2,
        "the deposed Hub still stored the root pair"
    );

    // Case 2: the deposed Hub observes the rotation and reports the successor
    // head it now knows. The head half matches; the origin half must refuse it.
    hub.store
        .set_governance_head(hub.space, successor_id)
        .await
        .unwrap();
    let (a, error) = blocking(move || {
        let error = a
            .core
            .flush_outbox(&a.session)
            .expect_err("a deposed origin cannot acknowledge its own write");
        assert_eq!(
            a.core.pending(a.space).unwrap().len(),
            1,
            "the pending row stays queued"
        );
        assert!(
            a.core
                .cache()
                .space_state(a.space)
                .unwrap()
                .nodes
                .is_empty(),
            "nothing was mirrored from the deposed origin's verdict"
        );
        assert_eq!(
            a.core.cache().stored_governance(a.space).unwrap().head_id(),
            Some(successor_id),
            "the verified head is unchanged"
        );
        (a, error)
    })
    .await;
    let text = error.to_string();
    assert!(
        text.contains("from https://localhost:")
            && text.contains(&format!("from {}", hub.origin()))
            && text.contains("not the verified head")
            && text.contains(&successor_id.to_hex()),
        "the refusal names the deposed origin and the verified head: {text}"
    );
    assert_eq!(
        hub.seq().await,
        before + 2,
        "the dedupe returned the same position, nothing new was written"
    );

    // Retry through the Hub the verified head names: the promoted `hub2`, a
    // separate Hub in its own database. Keep the client's already-verified
    // cache and pending row; only the session is new, dialing `hub2`.
    let promoted_before = successor.seq().await;
    let mut retry = Client {
        core: a.core,
        session: successor.client(&ana).session,
        space: hub.space,
    };
    let retry = blocking(move || {
        let report = retry
            .core
            .flush_outbox(&retry.session)
            .expect("the Hub the verified head names accepts");
        assert_eq!(report.refused, vec![]);
        assert_eq!(report.acked.len(), 1);
        assert_eq!(
            retry.core.pending(retry.space).unwrap().len(),
            0,
            "outbox cleared"
        );
        retry
    })
    .await;
    assert_eq!(retry.bodies(), ["hello"]);
    assert_eq!(
        successor.seq().await,
        promoted_before + 2,
        "the retry landed exactly once on the Hub the verified head names"
    );
    assert_eq!(
        hub.seq().await,
        before + 2,
        "the deposed Hub wrote nothing new"
    );
    drop(successor);
    live_hub::drop_scratch_pool(&pool, &promoted_db).await;
}

/// A batch whose first write is refused still gets one answer per write frame,
/// and the client reads all of them so the session stays in step.
///
/// The Hub pump dispatches every frame in a batch even when an earlier one was
/// refused. A client that stopped reading at the first `Refusal` would leave
/// the second answer queued and hand it to the next request.
#[sqlx::test(migrations = false)]
async fn a_refused_batch_reads_one_answer_per_write_frame(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    hub.admit(&ana, &[Capability::Post]).await;
    let mut a = hub.client(&ana);
    let a = blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "hello");
        // Two forged nodes in one batch: each fails signature verification and
        // is refused, and the batch still owes the client two answers.
        let post = a.core.cache().outbox().unwrap().remove(0);
        let wire = post.wire.unwrap();
        let mut forged = wire.clone();
        forged.envelope.signature = passband_proto::Signature::Ed25519([0; 64]);
        let answers = a
            .session
            .submit_frames(
                a.space,
                vec![
                    passband_proto::Frame::Node(forged.clone()),
                    passband_proto::Frame::Node(forged),
                ],
            )
            .unwrap();
        assert_eq!(answers.len(), 2, "one answer per write frame");
        assert!(
            answers.iter().all(|answer| answer.refusal.is_some()),
            "both frames were refused"
        );
        // The next request sees its own answer, not a leftover refusal: sync
        // asks SyncRequest and reads SyncReply.
        assert_eq!(a.sync(), SyncPath::UpToDate);
        a
    })
    .await;
    let _ = a;
}

// ---------------------------------------------------------------------------
// #241: a permission is judged at the Hub's admission position, not the
// message's authored_at_ms
// ---------------------------------------------------------------------------

/// #241 "Done when" 1 and 2, first grant. The Hub judges a write at its
/// admission clock, so it accepts a message dated before its author's first
/// grant when the grant is in force by admission time. A fresh client
/// syncing that stream must accept it too — judged at the frame's Hub stream
/// position, where the grant is in force — instead of refusing the whole batch
/// and never getting past that frame.
// r[verify req-agt-10]
#[sqlx::test(migrations = false)]
async fn a_message_dated_before_its_authors_first_grant_syncs(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    // Issued after the message's date (T0 + 40_000) and live on the Hub's
    // clock (NOW = T0 + 60_000) when the Hub admits the message.
    hub.admit_windowed(&ana, &[Capability::Post], common::T0 + 50_000, None)
        .await;
    let mut a = hub.client_at(&ana, common::T0 + 40_000);
    let mut b = hub.client(&ana);
    blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "dated before my grant");
        a.flush();
        assert_eq!(b.sync(), SyncPath::FrontierDiff);
        assert_eq!(b.bodies(), ["dated before my grant"]);
    })
    .await;
}

/// #241 "Done when" 2, renewal. Only the newest grant per `(subject, scope)`
/// is kept, so a renewal hides the older grant that covered the message. A
/// message dated inside the older grant's window, admitted after the renewal
/// (which still carries `Post`), must be judged by the grant in force at its
/// position and accepted by a fresh client.
// r[verify req-agt-10]
#[sqlx::test(migrations = false)]
async fn a_message_dated_before_a_renewal_syncs(pool: PgPool) {
    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    hub.admit_windowed(&ana, &[Capability::Post], common::T0 + 10_000, None)
        .await;
    // The renewal is issued at T0 + 50_000, after the message's date. The Hub
    // keeps only this grant for ana; at its clock (NOW) it is live.
    hub.admit_windowed(&ana, &[Capability::Post], common::T0 + 50_000, None)
        .await;
    let mut a = hub.client_at(&ana, common::T0 + 40_000);
    let mut b = hub.client(&ana);
    blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "dated before the renewal");
        a.flush();
        assert_eq!(b.sync(), SyncPath::FrontierDiff);
        assert_eq!(b.bodies(), ["dated before the renewal"]);
    })
    .await;
}

/// #241 "Done when" 2, just before expiry. A grant that lapses at `E` still
/// covers a write the Hub admits at `E - 1` (its own clock), even when the
/// message is dated before the grant's issue; the fresh client judges it at
/// its stream position (in force there, and within the positioned expiry bound
/// `expires + MAX_FUTURE_SKEW_MS`) and accepts it.
// r[verify req-agt-10]
#[sqlx::test(migrations = false)]
async fn a_message_just_before_grant_expiry_syncs(pool: PgPool) {
    let expires = common::T0 + 60_050;
    let hub = Hub::start_at(&pool, Some(expires - 1)).await;
    let ana = Identity::new(2);
    // Issued at T0 + 50_000, after the message's date (T0 + 40_000), and
    // lapses at `expires`. The Hub admits at `expires - 1`, where it is live.
    hub.admit_windowed(
        &ana,
        &[Capability::Post],
        common::T0 + 50_000,
        Some(expires),
    )
    .await;
    let message_at = common::T0 + 40_000;
    assert!(
        message_at < common::T0 + 50_000,
        "the message date must predate the grant issue for this regression"
    );
    let mut a = hub.client_at(&ana, message_at);
    let mut b = hub.client(&ana);
    blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "one ms before the grant lapses");
        a.flush();
        assert_eq!(b.sync(), SyncPath::FrontierDiff);
        assert_eq!(b.bodies(), ["one ms before the grant lapses"]);
    })
    .await;
}

/// #241 "Done when" 2, just before expiry. A grant that lapses at `E` cannot
/// cover a frame dated at or after `E`: the client refuses it at its position,
/// and the Hub refuses a write admitted at or past `E` even when the message
/// is dated inside the old window. One answer on both sides, so a backdated
/// message cannot revive a lapsed grant.
// r[verify req-agt-10]
#[sqlx::test(migrations = false)]
async fn a_message_at_or_after_expiry_is_refused_by_both_sides(pool: PgPool) {
    let expires = common::T0 + 60_000; // == the Hub's pinned clock NOW
    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    hub.admit_windowed(
        &ana,
        &[Capability::Post],
        common::T0 + 10_000,
        Some(expires),
    )
    .await;
    let mut a = hub.client_at(&ana, common::T0 + 50_000);
    let mut b = hub.client(&ana);
    blocking(move || {
        a.sync();
        a.open_topic(topic(1), "general", "backdated past expiry");
        // The Hub judges at NOW == expires, where the grant is no longer live,
        // and refuses both the CreateTopic-held root pair.
        let report = a.core.flush_outbox(&a.session).unwrap();
        let codes: Vec<_> = report.refused.into_iter().map(|(_, code)| code).collect();
        assert!(
            codes.contains(&RefusalCode::PermissionDenied {
                capability: Capability::Post,
            }),
            "the Hub refuses a lapsed grant even for a backdated message: {codes:?}"
        );
        assert_eq!(a.core.pending(a.space).unwrap().len(), 1, "nothing acked");
        assert_eq!(b.sync(), SyncPath::FrontierDiff);
        assert_eq!(b.bodies(), Vec::<String>::new());
    })
    .await;
}

/// #241 "Done when" 3, naming ops. A rename op dated before its actor's grant
/// is accepted by the Hub at its clock and must be accepted by a fresh client
/// judging it at its stream position.
// r[verify req-agt-10]
#[sqlx::test(migrations = false)]
async fn a_naming_op_dated_before_its_authors_grant_syncs(pool: PgPool) {
    use passband_proto::{NamingOpKind, Signature, SignedNamingOp};
    let hub = Hub::start(&pool).await;
    let ana = Identity::new(2);
    hub.admit_windowed(
        &ana,
        &[Capability::Post, Capability::RenameTopic],
        common::T0 + 50_000,
        None,
    )
    .await;
    let mut a = hub.client_at(&ana, common::T0 + 40_000);
    let mut b = hub.client(&ana);
    let space = hub.space;
    let renamed = topic(1);
    blocking(move || {
        a.sync();
        a.open_topic(renamed, "general", "hello");
        a.flush();
        // A rename dated T0 + 40_000, before the grant's issued_at_ms, admitted
        // by the Hub at its clock (NOW) where the grant is live.
        let mut op = SignedNamingOp {
            op_id: [0u8; 32].into(),
            space_id: space,
            actor: ana.id(),
            device_seq: common::DEVICE_SEQ,
            prev_op_id: None,
            authored_at_ms: common::T0 + 40_000,
            op: NamingOpKind::Rename {
                topic_id: renamed,
                slug: "renamed".into(),
            },
            proposal_ref: None,
            signature: Signature::Ed25519([0u8; 64]),
        };
        op.op_id = op.compute_op_id().into();
        op.signature = ana.sign_naming(&op);
        let outcome = a.session.submit_naming_op(&op).unwrap();
        assert!(
            matches!(outcome, passband_core::SubmitOutcome::Accepted { .. }),
            "the Hub accepts a naming op dated before its actor's grant: {outcome:?}"
        );
        assert_eq!(b.sync(), SyncPath::FrontierDiff);
        assert_eq!(
            b.core.topics(space).unwrap(),
            vec![(renamed, "renamed".to_owned())]
        );
    })
    .await;
}
