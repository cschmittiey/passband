// SPDX-License-Identifier: AGPL-3.0-only

//! Live transport tests: the QUIC/WebTransport listener and the WS listener, with
//! real handshakes (RFC 003 §2.1, §2.3; `REQ-CRY-02` for QUIC).

#[path = "common/posting.rs"]
mod posting;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::admission::{ClaimedDevice, sign_possession};
use passband_hub::fanout::{Delivery, Fanout};
use passband_hub::hub::{LiveConfig, LiveHub, StaticDevices};
use passband_hub::quic;
use passband_hub::session::{Outgoing, Session, SessionHost, encode_batch};
use passband_hub::store::HubStore;
use passband_hub::tls::KeyExchangePolicy;
use passband_hub::ws::ConnectionMeta;
use passband_proto::{
    DeviceCert, Frame, Hello, MessagePayload, Node, NodeId, NodeKind, NodePayload,
    PROTOCOL_VERSION, PrincipalId, Signature, SpaceId, SpaceVisibility, StreamCursor as WireCursor,
    TopicId, WireNode, wire_node,
};
use rustls::NamedGroup;
use sqlx::PgPool;

const SPACE: SpaceId = SpaceId([0x51; 32]);
const AUTHOR: PrincipalId = PrincipalId([0x52; 32]);
const DEVICE_SEQ: u32 = 3;
const EXPORTER: &[u8] = b"the connection's exporter";

fn device_key() -> SigningKey {
    SigningKey::from([0x53; 32])
}

fn claimed_device() -> ClaimedDevice {
    ClaimedDevice {
        principal: AUTHOR,
        device_seq: DEVICE_SEQ,
        ed25519: VerificationKey::from(&device_key()).to_bytes(),
        ml_dsa_65: None,
    }
}

fn devices() -> StaticDevices {
    let mut devices = StaticDevices::default();
    devices.insert(claimed_device());
    devices
}

fn signed_message(space: SpaceId, nonce: u32, parents: Vec<NodeId>, body: &str) -> WireNode {
    let payload = NodePayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    });
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            author: AUTHOR,
            parents,
            device_seq: DEVICE_SEQ,
            authored_at_ms: 1_700_000_000_000 + i64::from(nonce),
            kind: NodeKind::Message,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: u128::from(nonce).to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .unwrap();
    wire.envelope.signature = Signature::Ed25519(
        device_key()
            .sign(
                &[
                    b"passband:v1:node".as_slice(),
                    passband_proto::node_id(&wire.envelope).as_bytes(),
                ]
                .concat(),
            )
            .to_bytes(),
    );
    wire
}

async fn store(pool: &PgPool) -> HubStore {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 3)
        .await
        .unwrap();
    store
}

fn hub(store: HubStore) -> LiveHub {
    LiveHub::with_devices(store, Fanout::default(), LiveConfig::default(), devices())
}

fn cert() -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(generated.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        generated.signing_key.serialize_der(),
    ));
    (vec![der], key)
}

fn member_hello(nonce: [u8; 32], exporter: &[u8]) -> Hello {
    Hello::Authenticated {
        space_cursors: vec![(SPACE, WireCursor { epoch: 3, seq: 0 })],
        device_cert: Box::new(DeviceCert {
            principal: AUTHOR,
            device_seq: DEVICE_SEQ,
            device_ed25519: minicbor::bytes::ByteArray::from(claimed_device().ed25519),
            device_ml_dsa_65: None,
            expires_at_ms: i64::MAX,
        }),
        hub_nonce: nonce,
        possession_signature: sign_possession(&nonce, exporter, |message| {
            Signature::Ed25519(device_key().sign(message).to_bytes())
        }),
        tls_exporter: Some(exporter.to_vec()),
    }
}

fn batch(frame: Frame) -> Vec<u8> {
    encode_batch(&[Outgoing {
        space: None,
        cursor: None,
        frame: Box::new(frame),
    }])
}

fn frames_of(bytes: &[u8]) -> Vec<Frame> {
    passband_hub::session::decode_batch(bytes).expect("the hub's batch decodes")
}

/// Node signature verification against the test's certified-device table.
struct DeviceSignatures(StaticDevices);

impl passband_hub::store::SignatureVerifier for DeviceSignatures {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool {
        let Some(device) =
            passband_hub::hub::DeviceResolver::resolve(&self.0, principal, device_seq)
        else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(passband_proto::SignatureContext::from_wire)
        else {
            return false;
        };
        passband_crypto::verify_signature(
            context,
            digest,
            &device.ed25519,
            device.ml_dsa_65.as_deref(),
            signature,
        )
        .is_ok()
    }
}

/// A topic with a root, committed the way the naming path commits one.
///
/// The transport tests are about delivery, so they start from a topic that already
/// exists and an author allowed to reply in it.
async fn seeded_topic(store: &HubStore, nonce: u32) -> NodeId {
    use passband_hub::store::{PostPlan, RefChanges, VerifiedNamingOp};
    use passband_proto::{LensKind, NamingOpKind, SignedNamingOp, Topic};

    let topic_id = TopicId::from_bytes([
        0x01,
        0x9A,
        0,
        0,
        0,
        0,
        0x70,
        0,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        nonce as u8,
    ]);
    let root = signed_message(SPACE, 900 + nonce, vec![], "a seeded root");
    let root_id = passband_proto::node_id(&root.envelope);
    let bytes = passband_proto::canonical_cbor(&root);
    let verified =
        passband_hub::store::VerifiedNode::verify(&bytes, &DeviceSignatures(devices())).unwrap();

    let mut op = SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: SPACE,
        actor: AUTHOR,
        device_seq: DEVICE_SEQ,
        prev_op_id: None,
        authored_at_ms: 1_700_000_000_000 + i64::from(nonce),
        op: NamingOpKind::CreateTopic {
            topic_id,
            root: root_id,
            slug: format!("seeded-{nonce}"),
            default_lens: LensKind::Stream,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    let digest = op.compute_op_id();
    op.op_id = digest.into();
    op.signature = Signature::Ed25519(
        device_key()
            .sign(&[b"passband:v1:naming-op".as_slice(), &digest].concat())
            .to_bytes(),
    );
    let op_bytes = passband_proto::canonical_cbor(&op);
    let signed = VerifiedNamingOp::verify(&op_bytes, &DeviceSignatures(devices()))
        .expect("the CreateTopic verifies");

    let base = store.space_cursor(SPACE).await.unwrap();
    let refs = RefChanges {
        topics: [(
            topic_id,
            Some(Topic {
                topic_id,
                slug: format!("seeded-{nonce}"),
                default_lens: LensKind::Stream,
                original_origin: root_id,
                origins: [root_id].into(),
                leaves: [root_id].into(),
            }),
        )]
        .into(),
        ..Default::default()
    };
    store
        .append_post(
            SPACE,
            &verified,
            PostPlan {
                base,
                refs: &refs,
                create_topic: Some(&signed),
            },
        )
        .await
        .expect("the seeded topic commits");
    posting::allow_posting(store, SPACE, AUTHOR, DEVICE_SEQ, &device_key()).await;
    root_id
}

// r[verify req-cry-02]
#[tokio::test]
async fn the_quic_listener_forces_the_hybrid_group_when_it_is_offered() {
    let (chain, key) = cert();
    let crypto = quic::crypto(chain, key, KeyExchangePolicy::PreferHybrid).unwrap();

    // A client that offers the hybrid group gets the hybrid-only config, so
    // rustls cannot keep the classical key share it sent first (RFC 002
    // REQ-CRY-02 applies to QUIC too).
    assert_eq!(
        crypto.groups_for(true),
        [NamedGroup::X25519MLKEM768],
        "offering the hybrid group must select a hybrid-only config"
    );
    // A client without ML-KEM still connects when PQC is only preferred.
    // A classical-only client gets the fallback list: the hybrid group first,
    // then a classical group it can actually use.
    let fallback = crypto.groups_for(false).to_vec();
    assert_eq!(fallback[0], NamedGroup::X25519MLKEM768);
    assert!(
        fallback.contains(&NamedGroup::X25519),
        "a classical-only client needs a group it can negotiate: {fallback:?}"
    );
}

// r[verify req-cry-02]
#[tokio::test]
async fn a_hub_that_requires_pqc_refuses_a_classical_only_quic_client() {
    let (chain, key) = cert();
    let crypto = quic::crypto(chain, key, KeyExchangePolicy::RequireHybrid).unwrap();
    assert_eq!(
        crypto.groups_for(false),
        [NamedGroup::X25519MLKEM768],
        "RequireHybrid must not leave a classical group reachable"
    );
}

/// QUIC is TLS 1.3 only (RFC 9001 §4.2), so a TLS 1.2 client cannot even build a
/// QUIC config. That is the strongest form of "refuse TLS < 1.3 on every
/// listener".
// r[verify req-cry-02]
#[test]
fn quic_refuses_a_tls12_client_config() {
    let tls12 = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .expect("a TLS 1.2 client config")
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    // QUIC's check is `check_quic`/`quic_initial`, not the conversion: a QUIC
    // endpoint must refuse to start a connection with a TLS 1.2-only config.
    assert!(
        tls12.check_quic().is_err(),
        "QUIC cannot run a TLS 1.2-only client config"
    );
}

/// The ClientHello parser is what makes the deferred QUIC decision possible, so
/// its inputs are pinned: unknown input must mean "not complete yet", never a
/// wrong answer.
// r[verify req-cry-02]
#[test]
fn the_client_hello_parser_waits_for_a_complete_message() {
    assert_eq!(quic::client_hello_groups(&[]), None);
    assert_eq!(
        quic::client_hello_groups(&[2, 0, 0, 0]),
        None,
        "not a ClientHello"
    );
    assert_eq!(
        quic::client_hello_groups(&[1, 0, 0, 4, 3, 3]),
        None,
        "a truncated body is not an answer"
    );
}

/// A member `Hello` over a real WS socket is admitted, its post is stored, and a
/// guest subscribed to the same Space receives the frame with the store's cursor
/// (RFC 003 §2.3 end to end).
// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_member_ws_session_is_admitted_and_a_guest_receives_its_post(pool: PgPool) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let hub = hub(store(&pool).await);
    let app = passband_hub::ws::router(hub.clone()).layer(axum::Extension(ConnectionMeta {
        peer: "127.0.0.1:4444".parse().unwrap(),
        exporter: Some(EXPORTER.to_vec()),
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });

    // A live Post must be a reply, so the topic is seeded first.
    let root = seeded_topic(hub.store(), 3).await;
    // Subscribed before the write, so the post cannot land before it is listening.
    let mut guest = SessionHost::subscribe(&hub, SPACE)
        .await
        .expect("the Space's cursor is readable");

    let nonce = hub.issue_nonce(EXPORTER);
    let hello = member_hello(nonce, EXPORTER);
    let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/frames"))
        .await
        .expect("websocket upgrade");
    socket
        .send(Message::Binary(batch(Frame::Hello(hello)).into()))
        .await
        .unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("an ack")
        .expect("a frame")
        .expect("a binary frame");
    let Message::Binary(bytes) = ack else {
        panic!("expected a binary batch, got {ack:?}");
    };
    assert!(
        matches!(frames_of(&bytes)[0], Frame::HelloAck(_)),
        "the first frame on the wire is the ack"
    );

    let wire = signed_message(SPACE, 1, vec![root], "posted over ws");
    socket
        .send(Message::Binary(batch(Frame::Node(wire.clone())).into()))
        .await
        .unwrap();

    // The guest's subscription sees the commit at the store's own cursor.
    let delivery = tokio::time::timeout(Duration::from_secs(5), guest.recv())
        .await
        .expect("a delivery")
        .expect("the stream is open");
    let Delivery::Durable { cursor, frame } = delivery else {
        panic!("expected a durable delivery");
    };
    assert_eq!(
        cursor.seq, 4,
        "the seeded root (1), its CreateTopic (2) and the grant (3) came first"
    );
    match *frame {
        Frame::Node(node) => assert_eq!(
            passband_proto::node_id(&node.envelope),
            passband_proto::node_id(&wire.envelope)
        ),
        other => panic!("expected a Node frame, got {other:?}"),
    }

    // The member reads the same frame back from the stream: that is its ack.
    let echoed = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("the member's frame")
        .expect("a frame")
        .expect("a binary frame");
    let Message::Binary(bytes) = echoed else {
        panic!("expected a binary batch, got {echoed:?}");
    };
    assert!(
        matches!(frames_of(&bytes)[0], Frame::Node(_)),
        "the member's own write comes back on its stream"
    );
}

/// Over WS, a `Hello` that presents a certificate but no valid possession proof
/// is refused and the socket stays unsubscribed (RFC 003 §2.3 step 1).
// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_ws_hello_with_a_forged_proof_is_refused(pool: PgPool) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let hub = hub(store(&pool).await);
    let app = passband_hub::ws::router(hub.clone()).layer(axum::Extension(ConnectionMeta {
        peer: "127.0.0.1:4445".parse().unwrap(),
        exporter: Some(EXPORTER.to_vec()),
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });

    let nonce = hub.issue_nonce(EXPORTER);
    let mut hello = member_hello(nonce, EXPORTER);
    if let Hello::Authenticated {
        possession_signature,
        ..
    } = &mut hello
    {
        *possession_signature = Signature::Ed25519([0; 64]);
    }
    let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/frames"))
        .await
        .unwrap();
    socket
        .send(Message::Binary(batch(Frame::Hello(hello)).into()))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("a reply")
        .expect("a frame")
        .expect("a binary frame");
    let Message::Binary(bytes) = reply else {
        panic!("expected a refusal batch, got {reply:?}");
    };
    assert!(
        matches!(frames_of(&bytes)[0], Frame::Refusal(_)),
        "the client is told why it was refused"
    );
    assert_eq!(hub.fanout().subscriber_count(), 0);
}

/// A WebTransport client speaks the same batches as a WS client: `Hello`, ack,
/// then the write's frame with its cursor (RFC 003 §2.1).
// r[verify req-syn-02]
#[sqlx::test(migrations = false)]
async fn a_webtransport_session_streams_a_post_to_a_guest(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let identity = wtransport::Identity::self_signed(["localhost"]).unwrap();
    // The WebTransport listener uses the same hybrid-forcing QUIC crypto as
    // every other entry point, so this is the hub's real posture, not a test
    // config.
    let endpoint = wtransport::Endpoint::server(
        passband_hub::webtransport::server_config(
            "127.0.0.1:0".parse().unwrap(),
            identity
                .certificate_chain()
                .as_slice()
                .iter()
                .map(|cert| rustls::pki_types::CertificateDer::from(cert.der().to_vec()))
                .collect(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                identity.private_key().secret_der().to_vec(),
            )),
            KeyExchangePolicy::PreferHybrid,
        )
        .expect("the WebTransport listener builds"),
    )
    .unwrap();
    let port = endpoint.local_addr().unwrap().port();
    tokio::spawn(passband_hub::webtransport::serve(endpoint, hub.clone()));

    let root = seeded_topic(hub.store(), 4).await;
    let mut guest = SessionHost::subscribe(&hub, SPACE)
        .await
        .expect("the Space's cursor is readable");

    let client_config = wtransport::ClientConfig::builder()
        .with_bind_default()
        // Loopback test against a self-signed certificate; the certificate
        // posture itself is covered by the TLS tests.
        .with_no_cert_validation()
        .build();
    let client = wtransport::Endpoint::client(client_config).unwrap();
    // The path is part of the CONNECT request, so it is part of the URL: a
    // client that connects to `/` is answered 404 and never reaches admission.
    let connecting = client.connect(
        // `127.0.0.1`, not `localhost`: the endpoint binds IPv4, and a client
        // that resolves `localhost` to `::1` would wait forever rather than get
        // a refusal it could read.
        wtransport::endpoint::ConnectOptions::builder(format!(
            "https://127.0.0.1:{port}{}",
            passband_hub::webtransport::FRAMES_PATH
        ))
        .build(),
    );
    let connection = match tokio::time::timeout(Duration::from_secs(5), connecting).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) => panic!("connect failed: {error:?}"),
        Err(_) => panic!("connect timed out after 5s"),
    };
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .expect("a bidirectional stream")
        .await
        .expect("the stream opens");

    // A member, because a guest may not write: the guest below only reads.
    //
    // The possession proof is bound to *this* connection's QUIC TLS exporter, so
    // the client derives it from the open connection rather than assuming a
    // value. A fixed constant would be exactly the replay a proof exists to stop.
    let mut exporter = [0u8; 32];
    connection
        .export_keying_material(
            &mut exporter[..],
            passband_hub::ws::EXPORTER_LABEL,
            passband_hub::ws::EXPORTER_CONTEXT,
        )
        .expect("the QUIC handshake yields an exporter");
    let nonce = hub.issue_nonce(&exporter);
    send.write_all(&batch(Frame::Hello(member_hello(nonce, &exporter))))
        .await
        .unwrap();
    let ack = read_batch(&mut recv).await;
    assert!(
        matches!(frames_of(&ack)[0], Frame::HelloAck(_)),
        "the first frame is the ack, got {:?}",
        passband_hub::session::decode_batch(&ack)
    );

    let wire = signed_message(SPACE, 2, vec![root], "posted over webtransport");
    send.write_all(&batch(Frame::Node(wire.clone())))
        .await
        .unwrap();

    // The guest's subscription sees the commit.
    let delivery = tokio::time::timeout(Duration::from_secs(5), guest.recv())
        .await
        .expect("a delivery")
        .expect("the stream is open");
    let Delivery::Durable { cursor, frame } = delivery else {
        panic!("expected a durable delivery");
    };
    assert_eq!(
        cursor.seq, 4,
        "seeded root 1, CreateTopic 2, grant 3, this reply 4"
    );
    match *frame {
        Frame::Node(node) => assert_eq!(
            passband_proto::node_id(&node.envelope),
            passband_proto::node_id(&wire.envelope)
        ),
        other => panic!("expected a Node frame, got {other:?}"),
    }

    // And the frame arrives on the client's own stream too.
    let streamed = tokio::time::timeout(Duration::from_secs(5), read_batch(&mut recv))
        .await
        .expect("the frame within the timeout");
    assert!(matches!(frames_of(&streamed)[0], Frame::Node(_)));
}

/// One `[u32 length][body]` batch from a WebTransport stream.
async fn read_batch(recv: &mut wtransport::RecvStream) -> Vec<u8> {
    let mut prefix = [0u8; 4];
    recv.read_exact(&mut prefix).await.expect("a batch prefix");
    let len = u32::from_be_bytes(prefix) as usize;
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await.expect("a batch body");
    let mut out = prefix.to_vec();
    out.extend_from_slice(&body);
    out
}

/// The pump is what both listeners drive; this proves the WS socket adapter and
/// the pump agree on "a session that does not start with Hello is closed".
// r[verify req-eco-04]
#[sqlx::test(migrations = false)]
async fn a_ws_session_that_does_not_start_with_hello_is_closed(pool: PgPool) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let hub = hub(store(&pool).await);
    let app = passband_hub::ws::router(hub.clone()).layer(axum::Extension(ConnectionMeta {
        peer: "127.0.0.1:4446".parse().unwrap(),
        exporter: Some(EXPORTER.to_vec()),
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });

    let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/frames"))
        .await
        .unwrap();
    let wire = signed_message(SPACE, 9, vec![], "no hello first");
    socket
        .send(Message::Binary(batch(Frame::Node(wire)).into()))
        .await
        .unwrap();
    // The Hub closes rather than admitting an unauthenticated write.
    let next = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("the hub reacts promptly");
    assert!(
        matches!(next, Some(Ok(Message::Close(_))) | None),
        "the socket is closed, got {next:?}"
    );
    assert_eq!(hub.fanout().subscriber_count(), 0);
}

/// A member's session survives a session-level round trip: the `Session` the pump
/// builds from a real `Hello` reads exactly the Space it asked for.
// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn an_admitted_member_session_reads_its_space(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let nonce = hub.issue_nonce(EXPORTER);
    let hello = member_hello(nonce, EXPORTER);
    let (session, reaction) = Session::hello(
        &hub,
        "127.0.0.1:1".parse::<SocketAddr>().unwrap().ip(),
        &hello,
        Some(EXPORTER),
        0,
    )
    .await
    .expect("the member is admitted");
    assert_eq!(session.role(), passband_hub::fanout::SessionRole::Member);
    assert!(session.reads(SPACE));
    assert_eq!(
        session.cursor(SPACE),
        Some(passband_hub::StreamCursor::new(3, 0))
    );
    assert!(matches!(
        reaction.frames[0].frame.as_ref(),
        Frame::HelloAck(_)
    ));
    // A replayed `Hello` is refused by the same entry point the pump uses.
    assert!(
        passband_hub::pump::FrameService::hello(
            &hub,
            "127.0.0.1:1".parse::<SocketAddr>().unwrap().ip(),
            &hello,
            Some(EXPORTER),
        )
        .await
        .is_err(),
        "the nonce was already redeemed"
    );
}

/// A raw QUIC handshake over the Hub's deferred crypto, to isolate whether the
/// deferral itself works before WebTransport layers on HTTP/3.
#[tokio::test]
async fn the_deferred_quic_crypto_completes_a_handshake() {
    use std::time::Duration;

    let (chain, key) = cert();
    let config = quic::server_config(chain.clone(), key, KeyExchangePolicy::PreferHybrid).unwrap();
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("an incoming connection");
        match incoming.await {
            Ok(connection) => {
                // Force the handshake to complete by opening a stream.
                let _ = connection.open_bi().await;
                tokio::time::sleep(Duration::from_millis(300)).await;
                connection.close(0u32.into(), b"done");
                "ok"
            },
            Err(error) => Box::leak(format!("{error:?}").into_boxed_str()) as &str,
        }
    });

    let mut roots = rustls::RootCertStore::empty();
    for cert in &chain {
        roots.add(cert.clone()).unwrap();
    }
    let mut client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_config.alpn_protocols = vec![quic::ALPN_WEBTRANSPORT.to_vec()];
    let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config).unwrap(),
    )));
    let connecting = client_endpoint.connect(addr, "localhost").unwrap();
    let connection = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .expect("the handshake completes within the timeout")
        .expect("the handshake succeeds");
    let _ = connection.open_bi().await;
    let outcome = server.await.unwrap();
    assert_eq!(outcome, "ok", "server side: {outcome}");
}

/// The QUIC/WebTransport listener refuses 0-RTT too (`REQ-SYN-06`).
///
/// `wtransport`'s server config is built from [`passband_hub::quic::crypto`],
/// which wraps the same rustls config the TCP listener uses. A QUIC 0-RTT stream
/// would reach the pump before the handshake proved anything, which is exactly
/// what the requirement forbids for a `Post`.
///
/// The assertion is on the rustls config that feeds the wtransport endpoint,
/// because `wtransport::ServerConfig` does not expose its TLS settings and a test
/// that cannot see the value cannot catch a regression in it.
// r[verify req-syn-06]
#[test]
fn the_quic_tls_config_offers_no_early_data() {
    let identity = wtransport::Identity::self_signed(["localhost"]).unwrap();
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> = identity
        .certificate_chain()
        .as_slice()
        .iter()
        .map(|cert| rustls::pki_types::CertificateDer::from(cert.der().to_vec()))
        .collect();
    let key = || {
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            identity.private_key().secret_der().to_vec(),
        ))
    };

    for policy in [
        KeyExchangePolicy::PreferHybrid,
        KeyExchangePolicy::RequireHybrid,
    ] {
        let tls = passband_hub::quic::hybrid_rustls_config(chain.clone(), key(), policy)
            .expect("the QUIC TLS config builds");
        assert_eq!(
            tls.max_early_data_size, 0,
            "the QUIC listener must not offer a 0-RTT slot under {policy:?}"
        );
        assert_eq!(
            tls.alpn_protocols,
            vec![passband_hub::quic::ALPN_WEBTRANSPORT.to_vec()],
            "and it only speaks HTTP/3 WebTransport"
        );
    }

    // The WebTransport endpoint builds from that same crypto, so it inherits the
    // posture rather than re-deciding it.
    let _ = passband_hub::webtransport::server_config(
        "127.0.0.1:0".parse().unwrap(),
        chain,
        key(),
        KeyExchangePolicy::PreferHybrid,
    )
    .expect("the WebTransport config builds");
}

/// One quiet QUIC peer must not block other WebTransport clients, and must not be
/// kept: the listener used to wait for each peer's HTTP/3 setup inside its accept
/// loop (security review 2026-12-21, S3).
#[tokio::test]
async fn a_quiet_quic_peer_neither_blocks_the_listener_nor_stays() {
    use passband_hub::webtransport::{FRAMES_PATH, Limits, serve_with, server_config};

    let (chain, key) = cert();
    let endpoint = wtransport::Endpoint::server(
        server_config(
            "127.0.0.1:0".parse().unwrap(),
            chain.clone(),
            key,
            KeyExchangePolicy::PreferHybrid,
        )
        .unwrap(),
    )
    .unwrap();
    let addr: SocketAddr = ([127, 0, 0, 1], endpoint.local_addr().unwrap().port()).into();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    let limits = Limits {
        setup_timeout: Duration::from_secs(4),
        idle_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    tokio::spawn(serve_with(endpoint, hub(HubStore::new(pool)), limits));

    // Completes the QUIC handshake, then never speaks HTTP/3.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![quic::ALPN_WEBTRANSPORT.to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_millis(100)));
    config.transport_config(Arc::new(transport));
    let mut quiet = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    quiet.set_default_client_config(config);
    let quiet = quiet.connect(addr, "localhost").unwrap().await.unwrap();

    let client = wtransport::Endpoint::client(
        wtransport::ClientConfig::builder()
            .with_bind_default()
            .with_no_cert_validation()
            .keep_alive_interval(Some(Duration::from_millis(100)))
            .build(),
    )
    .unwrap();
    let session = tokio::time::timeout(
        Duration::from_secs(2),
        client.connect(format!("https://{addr}{FRAMES_PATH}")),
    )
    .await
    .expect("a quiet peer blocked the listener")
    .expect("the session is accepted");

    // Neither is kept for free: the session opened no stream, and the quiet peer
    // never finished its setup. Keep-alives do not count.
    tokio::time::timeout(Duration::from_secs(3), session.closed())
        .await
        .expect("a session with no streams was kept");
    tokio::time::timeout(Duration::from_secs(6), quiet.closed())
        .await
        .expect("a peer that never finished setup was kept");
}

/// Charging a QUIC peer only after its handshake let one host hold every global
/// slot with handshake-only connections. The per-peer cap now applies from the
/// first packet (security review 2026-12-21, S2/S3).
#[tokio::test]
async fn one_host_cannot_hold_every_quic_setup_slot() {
    use passband_hub::webtransport::{Limits, serve_with, server_config};

    let (chain, key) = cert();
    let endpoint = wtransport::Endpoint::server(
        server_config(
            "127.0.0.1:0".parse().unwrap(),
            chain.clone(),
            key,
            KeyExchangePolicy::PreferHybrid,
        )
        .unwrap(),
    )
    .unwrap();
    let addr: SocketAddr = ([127, 0, 0, 1], endpoint.local_addr().unwrap().port()).into();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    let limits = Limits {
        max_connections: 8,
        max_connections_per_ip: 2,
        setup_timeout: Duration::from_secs(8),
        ..Limits::default()
    };
    tokio::spawn(serve_with(endpoint, hub(HubStore::new(pool)), limits));

    // Handshake-only peers that never speak HTTP/3.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![quic::ALPN_WEBTRANSPORT.to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_millis(100)));
    config.transport_config(Arc::new(transport));
    let mut quiet = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    quiet.set_default_client_config(config);
    let mut held = Vec::new();
    for _ in 0..8 {
        if let Ok(Ok(connection)) = tokio::time::timeout(
            Duration::from_secs(3),
            quiet.connect(addr, "localhost").unwrap(),
        )
        .await
        {
            held.push(connection);
        }
    }
    assert!(
        held.len() <= 2,
        "one peer held {} of 8 global slots with the per-peer cap at 2",
        held.len()
    );
    // The slots it did take are given back once setup times out.
    drop(held);
    let client = wtransport::Endpoint::client(
        wtransport::ClientConfig::builder()
            .with_bind_default()
            .with_no_cert_validation()
            .build(),
    )
    .unwrap();
    let mut connected = false;
    for _ in 0..40 {
        if tokio::time::timeout(
            Duration::from_secs(1),
            client.connect(format!("https://{addr}/v1/frames")),
        )
        .await
        .is_ok_and(|r| r.is_ok())
        {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        connected,
        "the listener never recovered after the quiet peers"
    );
}
