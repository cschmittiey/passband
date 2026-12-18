// SPDX-License-Identifier: AGPL-3.0-only

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{key, message, sign_op, store, submit, topic};
use http_body_util::BodyExt;
use passband_hub::fanout::{
    Delivery, EphemeralFrame, Fanout, GuestConfig, GuestGate, GuestRefusal, LaneConfig,
    PresenceState, SessionRole, admit_guest_stream, authorize_inbound,
};
use passband_hub::http::{BOARD_CACHE_CONTROL, HttpState, PURGEABLE_CACHE_CONTROL, router};
use passband_hub::source_git::{SourceMirror, SourceMirrorError};
use passband_hub::store::{HubStore, PurgeReason};
use passband_hub::version::BuildInfo;
use passband_proto::{
    Capability, Frame, Hello, NamingOpKind, NodeKind, RefusalCode, SpaceId, SpaceVisibility,
    StreamCursor as WireCursor, node_id,
};
use sqlx::PgPool;
use tower::ServiceExt;

const PUBLIC: SpaceId = SpaceId([0x61; 32]);
const UNLISTED: SpaceId = SpaceId([0x62; 32]);
const PRIVATE: SpaceId = SpaceId([0x63; 32]);

async fn spaces(pool: &PgPool) -> HubStore {
    let store = store(pool).await;
    for (space, vis) in [
        (PUBLIC, SpaceVisibility::PublicSigned),
        (UNLISTED, SpaceVisibility::UnlistedAuthGated),
        (PRIVATE, SpaceVisibility::E2eePrivate),
    ] {
        store.create_space(space, vis, 3).await.unwrap();
    }
    store
}

fn frame_of(delivery: Option<Delivery>) -> Option<Frame> {
    match delivery? {
        Delivery::Durable { frame, .. } => Some(*frame),
        other => panic!("expected a durable frame, got {other:?}"),
    }
}

fn guest_hello(space: SpaceId) -> Hello {
    Hello::Guest {
        space_cursors: vec![(space, WireCursor { epoch: 3, seq: 0 })],
    }
}

fn ip(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, n))
}

fn http(store: &HubStore) -> axum::Router {
    router(HttpState {
        store: store.clone(),
        build: BuildInfo {
            version: "test",
            commit: "0".repeat(40),
        },
        source: None,
    })
}

async fn get(app: &axum::Router, uri: &str, etag: Option<&str>) -> axum::response::Response {
    let mut req = Request::get(uri);
    if let Some(etag) = etag {
        req = req.header(header::IF_NONE_MATCH, etag);
    }
    app.clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

// r[verify req-eco-01]
#[sqlx::test(migrations = false)]
async fn unlisted_and_private_spaces_refuse_guests_and_never_reach_the_firehose(pool: PgPool) {
    let store = spaces(&pool).await;
    let (gate, fanout) = (GuestGate::default(), Fanout::default());
    for space in [UNLISTED, PRIVATE, SpaceId([0x64; 32])] {
        let refused = admit_guest_stream(&store, &gate, &fanout, ip(1), &guest_hello(space)).await;
        assert!(
            matches!(refused, Err(GuestRefusal::NotReadable { space: s }) if s == space),
            "guest read of {space:?} must be refused"
        );
    }
    assert_eq!(
        fanout.subscriber_count(),
        0,
        "a refused guest holds nothing"
    );

    // An event written to the unlisted Space reaches its members, never the
    // firehose; the same event shape in the public Space does reach it.
    let mut firehose = fanout.subscribe_firehose();
    let mut member = fanout.subscribe_member(UNLISTED);
    let wire = message(UNLISTED, 1, vec![], "members only");
    let ack = submit(&store, UNLISTED, &wire).await.unwrap();
    let cur = passband_hub::StreamCursor::new(3, ack.seq);
    let r = fanout.publish_durable(
        UNLISTED,
        SpaceVisibility::UnlistedAuthGated,
        cur,
        &Frame::Node(wire.clone()),
    );
    assert_eq!(r.delivered, 1, "only the member");
    fanout.publish_durable(
        PRIVATE,
        SpaceVisibility::E2eePrivate,
        cur,
        &Frame::Node(wire.clone()),
    );
    let public = message(PUBLIC, 1, vec![], "public");
    fanout.publish_durable(
        PUBLIC,
        SpaceVisibility::PublicSigned,
        cur,
        &Frame::Node(public.clone()),
    );
    assert_eq!(frame_of(member.recv().await), Some(Frame::Node(wire)));
    assert_eq!(frame_of(firehose.recv().await), Some(Frame::Node(public)));
    drop(fanout);
    assert_eq!(
        firehose.recv().await,
        None,
        "firehose saw only the public event"
    );

    // Tier 1 HTTP refuses the unlisted board the same way as an unknown one.
    let app = http(&store);
    for space in [UNLISTED, PRIVATE, SpaceId([0x64; 32])] {
        let resp = get(&app, &format!("/v1/spaces/{}/board", space.to_hex()), None).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
    let resp = get(&app, &format!("/v1/nodes/{}", ack.node_id.to_hex()), None).await;
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "unlisted node by hash"
    );
}

// r[related req-eco-04] Writes are refused with PermissionDenied and public
// reads are served; the non-public read refusal is NotReadable / 404.
#[sqlx::test(migrations = false)]
async fn guest_tier1_is_cacheable_and_tier2_sheds_to_it(pool: PgPool) {
    let store = spaces(&pool).await;
    // A real identity with a stored key log: the Tier 1 board names each
    // served entry's author as an evidence reference, and a principal with no
    // key-log head makes the read fail closed (`REQ-RDR-02`).
    let identity = common::seed::Identity::new(7);
    store
        .store_key_log(&identity.state, identity.log())
        .await
        .unwrap();
    let root = identity.message(PUBLIC, 0, vec![], "hello world");
    let root_id = node_id(&root.envelope);
    let root_verifier = common::seed::LogVerifier::new(vec![identity.state.clone()]);
    let root_bytes = passband_proto::canonical_cbor(&root);
    let verified = passband_hub::store::VerifiedNode::verify(&root_bytes, &root_verifier).unwrap();
    let create = identity.naming(
        PUBLIC,
        NamingOpKind::CreateTopic {
            topic_id: topic(1),
            root: root_id,
            slug: "general".into(),
            default_lens: passband_proto::LensKind::Stream,
        },
    );
    let signed = passband_hub::store::VerifiedNamingOp::verify(
        &passband_proto::canonical_cbor(&create),
        &common::seed::LogVerifier::new(vec![identity.state.clone()]),
    )
    .unwrap();
    let refs = passband_hub::store::RefChanges {
        topics: [(
            topic(1),
            Some(passband_proto::Topic {
                topic_id: topic(1),
                slug: "general".into(),
                default_lens: passband_proto::LensKind::Stream,
                original_origin: root_id,
                origins: [root_id].into(),
                leaves: [root_id].into(),
            }),
        )]
        .into(),
        ..Default::default()
    };
    let base = store.space_cursor(PUBLIC).await.unwrap();
    store
        .append_post(
            PUBLIC,
            &verified,
            passband_hub::store::PostPlan {
                base,
                refs: &refs,
                create_topic: Some(&signed),
            },
        )
        .await
        .unwrap();
    let app = http(&store);

    // Tier 1: ETag + short Cache-Control, then 304 on revalidation.
    let uri = format!("/v1/spaces/{}/board", PUBLIC.to_hex());
    let first = get(&app, &uri, None).await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(first.headers()[header::CACHE_CONTROL], BOARD_CACHE_CONTROL);
    let etag = first.headers()[header::ETAG].to_str().unwrap().to_owned();
    let body = first.into_body().collect().await.unwrap().to_bytes();
    assert!(!body.is_empty());
    let again = get(&app, &uri, Some(&etag)).await;
    assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(again.headers()[header::ETAG], etag.as_str());
    let topic_uri = format!("{uri}?topic={}", topic(1).to_hex());
    assert_eq!(get(&app, &topic_uri, None).await.status(), StatusCode::OK);
    // A new event changes the board, so the old ETag no longer matches.
    // A Layer 1 reply by the same identity: moves the cursor so the old ETag
    // no longer matches, verified against the identity's own key log.
    let reply = identity.message(PUBLIC, 1, vec![node_id(&root.envelope)], "reply");
    let reply_bytes = passband_proto::canonical_cbor(&reply);
    let reply_verified =
        passband_hub::store::VerifiedNode::verify(&reply_bytes, &root_verifier).unwrap();
    store.append_node(PUBLIC, &reply_verified).await.unwrap();
    // Leaves are Layer 2 refs, unchanged by a Layer 1-only append, but the
    // cursor in the index moved.
    assert_eq!(get(&app, &uri, Some(&etag)).await.status(), StatusCode::OK);

    // Content-addressed nodes are immutable.
    let node_uri = format!("/v1/nodes/{}", node_id(&root.envelope).to_hex());
    let node = get(&app, &node_uri, None).await;
    assert_eq!(node.status(), StatusCode::OK);
    // It still carries a purgeable payload, so caches must revalidate.
    assert_eq!(
        node.headers()[header::CACHE_CONTROL],
        PURGEABLE_CACHE_CONTROL
    );
    let node_etag = node.headers()[header::ETAG].to_str().unwrap().to_owned();
    assert_eq!(
        get(&app, &node_uri, Some(&node_etag)).await.status(),
        StatusCode::NOT_MODIFIED
    );
    // After a purge the header-only node can never change again.
    store
        .purge_payload(node_id(&root.envelope), PurgeReason::LegalTakedown)
        .await
        .unwrap();
    let purged = get(&app, &node_uri, Some(&node_etag)).await;
    assert_eq!(
        purged.status(),
        StatusCode::OK,
        "old ETag no longer matches"
    );
    assert_eq!(
        purged.headers()[header::CACHE_CONTROL],
        PURGEABLE_CACHE_CONTROL,
        "the full-node URL stays revalidating; /envelope is the immutable form"
    );

    // Tier 2: admitted up to the cap, then shed with retry_after_s.
    let gate = GuestGate::new(GuestConfig {
        max_streams: 2,
        max_per_ip: 1,
        retry_after_s: 17,
    });
    let fanout = Fanout::default();
    let a = admit_guest_stream(&store, &gate, &fanout, ip(1), &guest_hello(PUBLIC))
        .await
        .unwrap();
    let per_ip = admit_guest_stream(&store, &gate, &fanout, ip(1), &guest_hello(PUBLIC)).await;
    assert!(matches!(per_ip, Err(GuestRefusal::Shed(s)) if s.retry_after_s == 17));
    let b = admit_guest_stream(&store, &gate, &fanout, ip(2), &guest_hello(PUBLIC))
        .await
        .unwrap();
    let shed = admit_guest_stream(&store, &gate, &fanout, ip(3), &guest_hello(PUBLIC)).await;
    assert!(matches!(shed, Err(GuestRefusal::Shed(s)) if s.retry_after_s == 17));
    // The shed guest still reads through Tier 1.
    assert_eq!(get(&app, &uri, None).await.status(), StatusCode::OK);
    drop(a);
    admit_guest_stream(&store, &gate, &fanout, ip(3), &guest_hello(PUBLIC))
        .await
        .expect("a released slot is reusable");
    drop(b);

    // A guest session is read-only.
    let denied = |frame: Frame| authorize_inbound(SessionRole::Guest, &frame);
    assert_eq!(denied(Frame::Hello(guest_hello(PUBLIC))), Ok(()));
    let mut write = message(PUBLIC, 9, vec![], "guest write");
    assert_eq!(
        denied(Frame::Node(write.clone())),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::Post
        })
    );
    write.envelope.kind = NodeKind::Proposal;
    assert_eq!(
        denied(Frame::Node(write.clone())),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::Propose
        })
    );
    write.envelope.kind = NodeKind::Vote;
    assert_eq!(
        denied(Frame::Node(write)),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::DecideProposals
        })
    );
    let op = sign_op(
        PUBLIC,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "x".into(),
        },
        &key(),
    );
    assert_eq!(
        denied(Frame::NamingOp(op)),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::RenameTopic
        })
    );
}

// r[verify req-eco-08]
#[sqlx::test(migrations = false)]
async fn ephemeral_burst_persists_nothing_and_drops_without_stalling_durable(pool: PgPool) {
    let store = spaces(&pool).await;
    let root = message(PUBLIC, 0, vec![], "root");
    submit(&store, PUBLIC, &root).await.unwrap();
    let count = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT (SELECT count(*) FROM dag_nodes), (SELECT count(*) FROM space_events)",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = count().await;

    let fanout = Fanout::new(LaneConfig {
        durable_capacity: 64,
        ephemeral_capacity: 4,
    });
    let mut stalled = fanout.subscribe_member(PUBLIC);
    let mut firehose = fanout.subscribe_firehose();
    let mut dropped = 0;
    for n in 0..300u32 {
        let frame = match n % 3 {
            0 => EphemeralFrame::Typing { topic_id: topic(1) },
            1 => EphemeralFrame::Presence {
                state: PresenceState::Online,
                custom_status: Some("hi".into()),
            },
            _ => EphemeralFrame::ActiveViewers {
                topic_id: topic(1),
                count: n,
            },
        };
        dropped += fanout.publish_ephemeral(PUBLIC, &frame).dropped;
    }
    assert_eq!(
        dropped, 296,
        "a full ephemeral queue drops, it does not queue"
    );
    assert_eq!(count().await, before, "no row written for presence");

    // Durable frames still arrive, ahead of the queued presence.
    let wire = message(PUBLIC, 1, vec![node_id(&root.envelope)], "durable");
    let ack = submit(&store, PUBLIC, &wire).await.unwrap();
    let r = fanout.publish_durable(
        PUBLIC,
        SpaceVisibility::PublicSigned,
        passband_hub::StreamCursor::new(3, ack.seq),
        &Frame::Node(wire.clone()),
    );
    assert_eq!((r.delivered, r.resynced), (2, 0));
    assert_eq!(
        frame_of(stalled.recv().await),
        Some(Frame::Node(wire.clone()))
    );
    assert!(matches!(stalled.recv().await, Some(Delivery::Ephemeral(_))));
    // Presence never goes to the firehose.
    assert_eq!(frame_of(firehose.recv().await), Some(Frame::Node(wire)));
    drop(fanout);
    assert_eq!(firehose.recv().await, None);
}

#[tokio::test]
async fn stalled_reader_gets_resync_required_while_healthy_reader_keeps_up() {
    let fanout = Fanout::new(LaneConfig {
        durable_capacity: 8,
        ephemeral_capacity: 4,
    });
    let mut stalled = fanout.subscribe_member(PUBLIC);
    let mut healthy = fanout.subscribe_member(PUBLIC);
    let mut resynced = 0;
    for seq in 1..=20u64 {
        let frame = Frame::Node(message(PUBLIC, seq as u32, vec![], "x"));
        let cur = passband_hub::StreamCursor::new(3, seq);
        resynced += fanout
            .publish_durable(PUBLIC, SpaceVisibility::PublicSigned, cur, &frame)
            .resynced;
        assert_eq!(
            healthy.recv().await,
            Some(Delivery::Durable {
                cursor: cur,
                frame: Box::new(frame)
            })
        );
    }
    assert_eq!(resynced, 1, "cut off once, never blocks the publisher");
    assert_eq!(fanout.subscriber_count(), 1);
    // The frames queued before the cut-off still arrive, each with the
    // cursor it was committed at.
    for seq in 1..=8 {
        assert!(matches!(
            stalled.recv().await,
            Some(Delivery::Durable { cursor, .. }) if cursor.seq == seq
        ));
    }
    assert_eq!(
        stalled.recv().await,
        Some(Delivery::ResyncRequired(passband_hub::StreamCursor::new(
            3, 9
        )))
    );
    assert_eq!(stalled.recv().await, None);
    drop(healthy);
    assert_eq!(
        fanout.subscriber_count(),
        0,
        "a dropped session unregisters"
    );
}

fn git(dir: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .expect("git is installed");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[tokio::test]
async fn source_git_is_cloneable_at_the_build_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir(&src).unwrap();
    git(&src, &["init", "-q"]);
    std::fs::write(src.join("README"), "passband hub source\n").unwrap();
    git(&src, &["add", "README"]);
    git(&src, &["commit", "-q", "-m", "build"]);
    let sha = git(&src, &["rev-parse", "HEAD"]);
    let bare = tmp.path().join("mirror.git");
    git(tmp.path(), &["clone", "-q", "--bare", "src", "mirror.git"]);
    git(&bare, &["update-server-info"]);

    assert!(matches!(
        SourceMirror::open(&bare, &"a".repeat(40)),
        Err(SourceMirrorError::WrongCommit { .. })
    ));
    let mirror = SourceMirror::open(&bare, &sha).unwrap();
    assert!(mirror.read("../src/README").is_none());
    assert!(mirror.read("config").is_none(), "only dumb-HTTP paths");
    // A symlink planted inside the mirror must not expose files outside it.
    std::fs::write(tmp.path().join("secret"), "outside").unwrap();
    std::os::unix::fs::symlink(tmp.path().join("secret"), bare.join("objects/leak")).unwrap();
    std::os::unix::fs::symlink(tmp.path(), bare.join("refs/outside")).unwrap();
    assert!(mirror.read("objects/leak").is_none(), "file symlink");
    assert!(
        mirror.read("refs/outside/secret").is_none(),
        "directory symlink"
    );
    // A shallow repository cannot be cloned over dumb HTTP, so it is refused.
    std::fs::write(bare.join("shallow"), format!("{sha}\n")).unwrap();
    assert!(matches!(
        SourceMirror::open(&bare, &sha),
        Err(SourceMirrorError::NotPrepared(_))
    ));
    std::fs::remove_file(bare.join("shallow")).unwrap();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    let app = router(HttpState {
        store: HubStore::new(pool),
        build: BuildInfo {
            version: "test",
            commit: sha.clone(),
        },
        source: Some(mirror),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let version = reqwest_like_get(addr, "/version").await;
    assert!(
        version.contains(&format!("\"commit\":\"{sha}\"")),
        "{version}"
    );

    let out = tmp.path().to_owned();
    let url = format!("http://{addr}/source.git");
    let cloned = tokio::task::spawn_blocking(move || {
        git(&out, &["clone", "-q", &url, "clone"]);
        git(&out.join("clone"), &["rev-parse", "HEAD"])
    })
    .await
    .unwrap();
    assert_eq!(
        cloned, sha,
        "HEAD of /source.git is the running build commit"
    );
}

async fn reqwest_like_get(addr: std::net::SocketAddr, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}
