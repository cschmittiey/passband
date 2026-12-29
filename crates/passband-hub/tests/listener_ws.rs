// SPDX-License-Identifier: AGPL-3.0-only

//! The fallback transport, end to end over the **real** listener
//! (RFC 003 §2.1: WebSocket over HTTP/1.1 and, via RFC 8441, HTTP/2).
//!
//! The other transport tests drive `axum::serve` directly. That is convenient
//! but it hides the listener: `axum::serve` enables hyper's upgrade support and
//! the extended CONNECT protocol, while `BoundHub::run` has to do that itself.
//! Without it, `/v1/frames` answers a `101` that no client can complete, so a
//! Hub that claims a WS fallback has none.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::admission::{ClaimedDevice, sign_possession};
use passband_hub::fanout::Fanout;
use passband_hub::hub::{LiveConfig, LiveHub, StaticDevices};
use passband_hub::server::{HubServer, ServerConfig};
use passband_hub::session::{Outgoing, encode_batch};
use passband_hub::store::HubStore;
use passband_hub::tls::{HubTls, KeyExchangePolicy};
use passband_hub::version::BuildInfo;
use passband_proto::{
    DeviceCert, Frame, Hello, PrincipalId, Signature, SpaceId, SpaceVisibility,
    StreamCursor as WireCursor, WireNode,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use sqlx::PgPool;

const SPACE: SpaceId = SpaceId([0x71; 32]);
const AUTHOR: PrincipalId = PrincipalId([0x72; 32]);
const DEVICE_SEQ: u32 = 1;

fn device_key() -> SigningKey {
    SigningKey::from([0x73; 32])
}

fn devices() -> StaticDevices {
    let mut devices = StaticDevices::default();
    devices.insert(ClaimedDevice {
        principal: AUTHOR,
        device_seq: DEVICE_SEQ,
        ed25519: VerificationKey::from(&device_key()).to_bytes(),
        ml_dsa_65: None,
    });
    devices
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

/// A running `BoundHub` plus what a client needs to reach it.
struct Running {
    addr: SocketAddr,
    roots: RootCertStore,
    hub: LiveHub,
}

/// A listener over a pool that is never dialed.
///
/// Two tests here are about the *protocol* the listener speaks (an HTTP/2
/// extended CONNECT offer, a TLS 1.2 handshake), which is decided before any
/// handler runs. Requiring PostgreSQL for those would make a listener
/// regression look like a skipped test.
fn unreachable_store() -> HubStore {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    HubStore::new(pool)
}

async fn running(pool: &PgPool, require_pqc: bool) -> Running {
    run_listener(store(pool).await, require_pqc).await
}

async fn running_without_db(require_pqc: bool) -> Running {
    run_listener(unreachable_store(), require_pqc).await
}

async fn run_listener(store: HubStore, require_pqc: bool) -> Running {
    let cfg = ServerConfig::new(BuildInfo::current(), None);
    run_listener_with(store, require_pqc, cfg).await
}

async fn run_listener_with(store: HubStore, require_pqc: bool, cfg: ServerConfig) -> Running {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        generated.signing_key.serialize_der(),
    ));
    let mut roots = RootCertStore::empty();
    roots.add(der.clone()).unwrap();

    let live = LiveHub::with_devices(
        store.clone(),
        Fanout::default(),
        LiveConfig::default(),
        devices(),
    );
    let policy = if require_pqc {
        KeyExchangePolicy::RequireHybrid
    } else {
        KeyExchangePolicy::PreferHybrid
    };
    let server = HubServer::new(store, HubTls::new(vec![der], key, policy).unwrap(), cfg)
        .with_live(live.clone());
    let bound = server.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = bound.local_addr().unwrap();
    tokio::spawn(bound.run());
    Running {
        addr,
        roots,
        hub: live,
    }
}

/// A TLS client that offers exactly `alpn` and TLS 1.3.
fn tls_client(roots: &RootCertStore, alpn: &[u8], hybrid: bool) -> tokio_rustls::TlsConnector {
    let groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = if hybrid {
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]
    } else {
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519]
    };
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: groups,
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

async fn connect(
    hub: &Running,
    alpn: &[u8],
    hybrid: bool,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(hub.addr).await.unwrap();
    tls_client(&hub.roots, alpn, hybrid)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("the handshake completes")
}

/// The connection's TLS exporter, under the same label the Hub uses.
fn exporter(tls: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> Vec<u8> {
    let mut output = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(
            &mut output[..],
            passband_hub::ws::EXPORTER_LABEL,
            Some(passband_hub::ws::EXPORTER_CONTEXT),
        )
        .expect("the handshake yields an exporter");
    output.to_vec()
}

fn hello(nonce: [u8; 32], exporter: &[u8]) -> Hello {
    Hello::Authenticated {
        space_cursors: vec![(SPACE, WireCursor { epoch: 3, seq: 0 })],
        device_cert: Box::new(DeviceCert {
            principal: AUTHOR,
            device_seq: DEVICE_SEQ,
            device_ed25519: minicbor::bytes::ByteArray::from(
                VerificationKey::from(&device_key()).to_bytes(),
            ),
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

/// A member `Hello` over a **real WebSocket on the real TLS listener**, answered
/// with `HelloAck` carrying this Space's cursor.
///
/// This is the acceptance case the issue names, minus the write (which the
/// store-backed `live.rs` tests cover): it proves the listener serves the
/// fallback transport at all.
// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_member_hello_is_admitted_over_ws_on_the_real_listener(pool: PgPool) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let hub = running(&pool, false).await;
    let tls = connect(&hub, b"http/1.1", true).await;
    let exporter = exporter(&tls);
    let nonce = hub.hub.issue_nonce(&exporter);

    // `client_async` does the HTTP/1.1 `Upgrade: websocket` handshake over the
    // stream we already wrapped, so the exporter above is the one this socket
    // rides on, not a second connection's.
    let (mut socket, response) = tokio_tungstenite::client_async(
        format!("wss://localhost:{}/v1/frames", hub.addr.port()),
        tls,
    )
    .await
    .expect("the listener upgrades the connection");
    assert_eq!(response.status(), 101);

    socket
        .send(Message::Binary(
            batch(Frame::Hello(hello(nonce, &exporter))).into(),
        ))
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
    let frames = passband_hub::session::decode_batch(&bytes).expect("the batch decodes");
    match &frames[0] {
        Frame::HelloAck(ack) => {
            assert_eq!(ack.deltas_available.len(), 1);
            assert_eq!(ack.deltas_available[0].space_id, SPACE);
            assert_eq!(ack.deltas_available[0].hub_cursor.epoch, 3);
        },
        other => panic!("expected HelloAck, got {other:?}"),
    }
}

/// HTTP/2 WebSocket (RFC 8441 extended `CONNECT`) on the same listener.
///
/// Separate from the HTTP/1.1 case on purpose: hyper gates extended CONNECT
/// behind `http2().enable_connect_protocol()`, so a listener can serve one and
/// refuse the other. This test is what makes that flag load-bearing.
#[tokio::test]
async fn the_listener_accepts_http2_extended_connect() {
    let hub = running_without_db(false).await;
    let tls = connect(&hub, b"h2", true).await;

    // A raw h2 client: the point is the server's protocol settings, so the
    // assertion is on the response, not on a WebSocket library's abstraction.
    let (mut client, connection) = h2::client::handshake(tls).await.expect("h2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://localhost:{}/v1/frames", hub.addr.port()))
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-protocol", "passband")
        .extension(h2::ext::Protocol::from("websocket"))
        .body(())
        .unwrap();
    let (response, _send_stream) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("a response within the timeout")
        .expect("a response");
    assert_eq!(
        response.status(),
        http::StatusCode::OK,
        "extended CONNECT must be accepted, got {:?} (a 405/501 means \
         enable_connect_protocol is missing)",
        response.status()
    );
}

/// TLS 1.2 is refused on the listener that serves the fallback transport too
/// (RFC 003 §2.1: TLS 1.3 on every entry point).
// r[verify req-cry-02]
#[tokio::test]
async fn the_ws_listener_refuses_tls12() {
    let hub = running_without_db(false).await;
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .expect("a TLS 1.2 client config")
    .with_root_certificates(hub.roots.clone())
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect(hub.addr).await.unwrap();
    let handshake = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(handshake.is_err(), "a TLS 1.2 client must not connect");
}

/// A client that completed one handshake and tries to resume it with 0-RTT.
///
/// `REQ-SYN-06` is about *writes* not being accepted before the handshake, and
/// the way this Hub enforces it is structural: `HubTls` sets
/// `max_early_data_size = 0` on every config it hands out, so the server never
/// offers early data and there is no 0-RTT slot for a `Post` to arrive in. That
/// is stronger than refusing the frames after the fact — the bytes have nowhere
/// to go, and the listener has no code path that could dispatch them.
///
/// This drives the two observable halves: the server offers no early data, and
/// the resumption attempt still completes as a normal (post-handshake) session.
// r[verify req-syn-06]
#[tokio::test]
async fn the_listener_offers_no_zero_rtt_slot() {
    use std::sync::Arc as StdArc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let hub = running_without_db(false).await;
    let cache = StdArc::new(rustls::client::ClientSessionMemoryCache::new(4));

    let mut config = ClientConfig::builder_with_provider(StdArc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(hub.roots.clone())
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::store(cache);
    // The client says it is willing to send early data. The server still gets to
    // be the one that decides.
    config.enable_early_data = true;
    let connector = tokio_rustls::TlsConnector::from(StdArc::new(config));

    // First connection: populates the client's resumption cache. The ticket is
    // a post-handshake message, so the stream has to actually be driven (a full
    // request/response) before it arrives; dropping it straight away would leave
    // the cache empty and make the second handshake a full one, which would make
    // this test pass for the wrong reason.
    let mut first = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            tokio::net::TcpStream::connect(hub.addr).await.unwrap(),
        )
        .await
        .expect("the first handshake completes");
    first
        .write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("the first request");
    let mut body = Vec::new();
    first
        .read_to_end(&mut body)
        .await
        .expect("the first response");
    drop(first);
    // A tick for the server's ticket to be recorded client-side.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Second connection: the client believes it may resume.
    let tcp = tokio::net::TcpStream::connect(hub.addr).await.unwrap();
    let connecting = connector.connect(ServerName::try_from("localhost").unwrap(), tcp);
    let mut tls = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .expect("a handshake")
        .expect("it succeeds");
    // The Hub's answer to "may I send a `Post` as 0-RTT?": no slot exists.
    assert!(
        tls.get_mut().1.early_data().is_none(),
        "the Hub must not offer a 0-RTT slot: max_early_data_size is 0 on every config"
    );
    // And nothing was taken as early data, so a client cannot be told its write
    // was accepted and then have it silently dropped (the other 0-RTT failure).
    assert!(
        !tls.get_ref().1.is_early_data_accepted(),
        "no early data may be accepted on a Hub config"
    );
    // Refusing early data is not refusing the client: the session works.
    tls.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("the resumed session carries a request");
    let mut body = String::new();
    tls.read_to_string(&mut body).await.expect("a response");
    assert!(
        body.starts_with("HTTP/1.1 200"),
        "a resuming client is served normally: {body}"
    );
}

/// A guest that tries to write over a **real socket** gets a refusal and keeps
/// its read stream (RFC 008 §4.1).
///
/// The store-level test covers `Session::accept`; this covers the pump, which is
/// where the reaction's `close: None` has to be honoured. Sending a refusal down
/// the connect-close path would end the session and take the reads with it.
// r[verify req-eco-04]
#[sqlx::test(migrations = false)]
async fn a_guest_write_is_refused_without_closing_its_read_stream(pool: PgPool) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let hub = running(&pool, false).await;
    let tls = connect(&hub, b"http/1.1", true).await;
    let (mut socket, _) = tokio_tungstenite::client_async(
        format!("wss://localhost:{}/v1/frames", hub.addr.port()),
        tls,
    )
    .await
    .expect("the listener upgrades the connection");
    socket
        .send(Message::Binary(
            batch(Frame::Hello(Hello::Guest {
                space_cursors: vec![(SPACE, WireCursor { epoch: 3, seq: 0 })],
            }))
            .into(),
        ))
        .await
        .unwrap();
    let ack = next_binary(&mut socket).await;
    assert!(matches!(
        passband_hub::session::decode_batch(&ack).expect("a batch")[0],
        Frame::HelloAck(_)
    ));

    // A guest frame the role forbids.
    let write = encode_batch(&[Outgoing {
        space: None,
        cursor: None,
        frame: Box::new(Frame::Node(signed_message(&hub, 1))),
    }]);
    socket.send(Message::Binary(write.into())).await.unwrap();
    let refused = next_binary(&mut socket).await;
    assert!(
        matches!(
            passband_hub::session::decode_batch(&refused).expect("a batch")[0],
            Frame::Refusal(_)
        ),
        "the guest is told which capability it lacks"
    );

    // And the socket is still alive: a further Hello would be a protocol
    // violation, so the observable proof that it is open is that the Hub still
    // answers on it at all. Ask with something legal and unremarkable.
    assert_eq!(
        hub.hub.fanout().subscriber_count(),
        1,
        "the guest's read subscription survived the refusal"
    );
    socket
        .send(Message::Binary(
            batch(Frame::Hello(Hello::Guest {
                space_cursors: vec![(SPACE, WireCursor { epoch: 3, seq: 0 })],
            }))
            .into(),
        ))
        .await
        .unwrap();
    // A second `Hello` is a protocol violation, which the pump closes: the point
    // is that the socket was still readable and writable before this, i.e. the
    // refusal above did not already kill it.
    let closed = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("the hub reacts");
    assert!(
        matches!(closed, Some(Ok(Message::Close(_))) | None),
        "a second Hello closes the session, got {closed:?}"
    );
}

/// The next binary batch, or a panic naming the wait.
async fn next_binary<S>(socket: &mut tokio_tungstenite::WebSocketStream<S>) -> Vec<u8>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;

    let frame = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("a frame within the timeout")
        .expect("the socket is open")
        .expect("a binary frame");
    match frame {
        Message::Binary(bytes) => bytes.to_vec(),
        other => panic!("expected a binary batch, got {other:?}"),
    }
}

/// A signed message node from the test device.
fn signed_message(hub: &Running, nonce: u32) -> WireNode {
    use passband_proto::{
        MessagePayload, Node, NodeKind, NodePayload, PROTOCOL_VERSION, node_id, wire_node,
    };
    let payload = NodePayload::Message(MessagePayload {
        body: format!("guest cannot post {nonce}"),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    });
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: SPACE,
            author: AUTHOR,
            parents: vec![],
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
                    node_id(&wire.envelope).as_bytes(),
                ]
                .concat(),
            )
            .to_bytes(),
    );
    let _ = hub;
    wire
}

/// The whole member path a real client walks: fetch a nonce over the
/// connection, sign it, then `Hello` on a WebSocket.
///
/// This is the flow `REQ-SYN-08` describes, and it is the one the earlier tests
/// skipped by calling `hub.issue_nonce` in-process. If the nonce endpoint were
/// missing, a deployed client could never establish a member session at all,
/// however correct the verifier was.
// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_client_fetches_its_nonce_over_the_connection_and_signs_it(pool: PgPool) {
    use futures_util::SinkExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message;

    let hub = running(&pool, false).await;
    let mut tls = connect(&hub, b"http/1.1", true).await;
    let exporter = exporter(&tls);

    // 1. The nonce, over this exact connection.
    tls.write_all(
        b"GET /v1/hello-nonce HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
    )
    .await
    .expect("the request");
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let hex = loop {
        let n = tls.read(&mut chunk).await.expect("a response");
        assert!(n > 0, "the Hub answered");
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).to_string();
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            assert!(
                head.to_ascii_lowercase()
                    .contains("cache-control: no-store"),
                "a single-use nonce must not be cached: {head}"
            );
            break String::from_utf8_lossy(&buffer[end + 4..])
                .trim()
                .to_string();
        }
    };
    assert_eq!(hex.len(), 64, "32 bytes of hex, got {hex:?}");
    let nonce: [u8; 32] = passband_proto::decode_hex_into::<32>(&hex).expect("hex");

    // 2. The possession proof over that nonce and this connection's exporter.
    // 3. `Hello` on a WebSocket over the same connection (`client_async` reuses
    //    the TLS stream, so the exporter is the one the nonce was issued for).
    let (mut socket, response) = tokio_tungstenite::client_async(
        format!("wss://localhost:{}/v1/frames", hub.addr.port()),
        tls,
    )
    .await
    .expect("the upgrade");
    assert_eq!(response.status(), 101);
    socket
        .send(Message::Binary(
            batch(Frame::Hello(hello(nonce, &exporter))).into(),
        ))
        .await
        .unwrap();
    let ack = next_binary(&mut socket).await;
    assert!(
        matches!(
            passband_hub::session::decode_batch(&ack).expect("a batch")[0],
            Frame::HelloAck(_)
        ),
        "the member is admitted with only what the HTTP flow gave it"
    );
}

/// The nonce endpoint refuses where a bound proof is impossible, instead of
/// handing out a nonce that could only produce a refused `Hello`.
#[tokio::test]
async fn the_nonce_endpoint_refuses_without_an_exporter() {
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let hub = running_without_db(false).await;
    let app = passband_hub::ws::router(hub.hub.clone()).layer(axum::Extension(
        passband_hub::ws::ConnectionMeta {
            peer: "127.0.0.1:5555".parse().unwrap(),
            exporter: None,
        },
    ));
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri("/v1/hello-nonce")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("the route answers");
    assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body).contains("exporter"),
        "the reason names the missing binding: {:?}",
        String::from_utf8_lossy(&body)
    );
}

/// And it hands out a fresh nonce each time: two requests are two nonces.
#[tokio::test]
async fn the_nonce_endpoint_issues_a_fresh_nonce_per_request() {
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let hub = running_without_db(false).await;
    let fetch = || {
        let app = passband_hub::ws::router(hub.hub.clone()).layer(axum::Extension(
            passband_hub::ws::ConnectionMeta {
                peer: "127.0.0.1:5556".parse().unwrap(),
                exporter: Some(b"one connection's exporter".to_vec()),
            },
        ));
        async move {
            let response = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/v1/hello-nonce")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .expect("the route answers");
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8_lossy(&body).to_string()
        }
    };
    let first = fetch().await;
    let second = fetch().await;
    assert_eq!(first.len(), 64);
    assert_ne!(first, second, "a reused nonce would be a replayable one");
}

// ---------------------------------------------------------------------------
// What an unauthenticated peer may hold (security review 2026-12-21, S2, S11)
// ---------------------------------------------------------------------------

/// A listener with a short idle limit. The other deadlines stay at their long
/// defaults, so a connection that closes quickly was closed by the idle rule.
async fn impatient(max_connections_per_ip: usize) -> Running {
    let mut cfg = ServerConfig::new(BuildInfo::current(), None);
    cfg.idle_timeout = Duration::from_millis(300);
    cfg.max_connections_per_ip = max_connections_per_ip;
    run_listener_with(unreachable_store(), false, cfg).await
}

/// Reads until the Hub hangs up, or panics after three seconds.
async fn expect_hangup<S: tokio::io::AsyncRead + Unpin>(stream: &mut S, what: &str) {
    use tokio::io::AsyncReadExt;
    let mut sink = Vec::new();
    // A reset and a clean end of stream are both a hang-up.
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut sink))
        .await
        .unwrap_or_else(|_| panic!("the Hub kept {what} open"));
}

async fn upgraded(
    hub: &Running,
) -> tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let tls = connect(hub, b"http/1.1", true).await;
    let url = format!("wss://localhost:{}/v1/frames", hub.addr.port());
    tokio_tungstenite::client_async(url, tls)
        .await
        .expect("the listener upgrades the connection")
        .0
}

/// Idle sockets must not hold slots, whatever protocol they claim to speak. The
/// HTTP/2 cases are the ones hyper's header deadline does not cover.
#[tokio::test]
async fn an_idle_connection_is_closed_on_every_http_version() {
    use tokio::io::AsyncWriteExt;

    let hub = impatient(0).await;
    let preface: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let settings: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
    let cases: [(&str, &[u8], Vec<u8>); 5] = [
        ("a silent HTTP/1 connection", b"http/1.1", vec![]),
        ("a silent HTTP/2 connection", b"h2", vec![]),
        ("half an HTTP/2 preface", b"h2", preface[..10].to_vec()),
        ("an HTTP/2 preface", b"h2", preface.to_vec()),
        (
            "an idle HTTP/2 connection",
            b"h2",
            [preface, settings].concat(),
        ),
    ];
    for (what, alpn, sent) in cases {
        let mut tls = connect(&hub, alpn, true).await;
        tls.write_all(&sent).await.unwrap();
        expect_hangup(&mut tls, what).await;
    }
}

/// A well-behaved HTTP/2 client that answers pings is still closed once idle:
/// keep-alive traffic is not use.
#[tokio::test]
async fn a_responsive_but_idle_http2_client_is_closed() {
    let hub = impatient(0).await;
    let tls = connect(&hub, b"h2", true).await;
    let (_client, connection) = h2::client::handshake(tls).await.expect("h2 handshake");
    let _ = tokio::time::timeout(Duration::from_secs(3), connection)
        .await
        .expect("the Hub kept an idle HTTP/2 client open");
}

/// The idle rule must not touch a connection that carries a live stream.
#[tokio::test]
async fn a_live_http2_websocket_outlives_the_idle_limit() {
    let hub = impatient(0).await;
    let tls = connect(&hub, b"h2", true).await;
    let (mut client, connection) = h2::client::handshake(tls).await.expect("h2 handshake");
    let connection = tokio::spawn(connection);
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://localhost:{}/v1/frames", hub.addr.port()))
        .header("sec-websocket-version", "13")
        .extension(h2::ext::Protocol::from("websocket"))
        .body(())
        .unwrap();
    let (response, _stream) = client.send_request(request, false).unwrap();
    let response = response.await.expect("a response");
    assert_eq!(response.status(), http::StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        !connection.is_finished(),
        "an open stream on a quiet connection is not idleness"
    );
}

/// One peer cannot take every slot, and an upgraded socket still counts: hyper's
/// connection future ends at the upgrade, which must not hand the slot back.
#[tokio::test]
async fn one_peer_cannot_exceed_its_connection_cap() {
    let mut cfg = ServerConfig::new(BuildInfo::current(), None);
    cfg.max_connections_per_ip = 1;
    let hub = run_listener_with(unreachable_store(), false, cfg).await;

    let socket = upgraded(&hub).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let try_connect = || async {
        let tcp = tokio::net::TcpStream::connect(hub.addr).await.unwrap();
        tls_client(&hub.roots, b"http/1.1", true)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    };
    assert!(
        try_connect().await.is_err(),
        "a second connection is over the cap while the WebSocket lives"
    );

    drop(socket);
    for _ in 0..50 {
        if try_connect().await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the slot never came back after the WebSocket closed");
}

/// A WebSocket frame over the protocol limit is refused from its header, not
/// buffered first (RFC 003 §2.2).
#[tokio::test]
async fn an_oversized_websocket_frame_is_refused_from_its_header() {
    use tokio::io::AsyncWriteExt;

    let hub = running_without_db(false).await;
    let mut raw = upgraded(&hub).await.into_inner();
    // A final, masked binary frame that announces one byte too many and then
    // sends nothing. Tungstenite's own default limit would keep waiting for it.
    let mut header = vec![0x82, 0xff];
    header.extend_from_slice(&(passband_proto::MAX_FRAME_BYTES as u64 + 5).to_be_bytes());
    header.extend_from_slice(&[0; 4]);
    raw.write_all(&header).await.unwrap();
    expect_hangup(&mut raw, "an oversized WebSocket frame").await;
}

/// A fragmented message whose individual frames each fit but whose aggregate
/// exceeds the protocol limit. Tungstenite's default allowed a 64 MiB message,
/// so with only the old 16 MiB header check the Hub would wait for the whole
/// message; the limit is now enforced as fragments accumulate, so the socket
/// closes before the final frame is ever sent.
#[tokio::test]
async fn a_fragmented_websocket_message_over_the_message_limit_is_refused() {
    use tokio::io::AsyncWriteExt;

    let hub = running_without_db(false).await;
    let mut raw = upgraded(&hub).await.into_inner();
    // A masked frame: first byte is FIN (0x80) | opcode (0x2 binary, 0x0
    // continuation), then 0xFF = masked + 64-bit length, the length, a
    // zero mask key, and the body.
    let frame = |first: bool, fin: bool, payload: &[u8]| {
        let opcode = if first { 0x02 } else { 0x00 };
        let mut out = vec![opcode | if fin { 0x80 } else { 0 }, 0xff];
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(payload);
        out
    };
    // Each fragment is 32 KiB, far under `MAX_FRAME_BYTES`; the message total
    // crosses the limit with no FIN frame sent at all.
    let chunk = vec![0u8; 32 * 1024];
    let mut sent = 0usize;
    let mut refused_while_sending = false;
    while sent <= passband_proto::MAX_FRAME_BYTES + 4 {
        let first = sent == 0;
        if raw.write_all(&frame(first, false, &chunk)).await.is_err() {
            refused_while_sending = true;
            break;
        }
        sent += chunk.len();
    }
    if !refused_while_sending {
        // TLS may still hold the chunk that crosses the limit.
        let _ = raw.flush().await;
        expect_hangup(&mut raw, "a fragmented WebSocket message over the limit").await;
    }
}
