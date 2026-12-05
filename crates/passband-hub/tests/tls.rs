// SPDX-License-Identifier: AGPL-3.0-only

use std::net::SocketAddr;
use std::sync::Arc;

use passband_hub::server::{HubServer, ServerConfig};
use passband_hub::store::HubStore;
use passband_hub::tls::{HYBRID_GROUP, HubTls, KeyExchangePolicy};
use passband_hub::version::BuildInfo;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, NamedGroup, ProtocolVersion, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

struct Hub {
    addr: SocketAddr,
    roots: RootCertStore,
}

async fn start(policy: KeyExchangePolicy) -> Hub {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .unwrap();
    let server = HubServer::new(
        HubStore::new(pool),
        HubTls::new(vec![der], key, policy).unwrap(),
        ServerConfig::new(BuildInfo::current(), None),
    );
    let bound = server.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = bound.local_addr().unwrap();
    tokio::spawn(bound.run());
    Hub { addr, roots }
}

fn client(
    hub: &Hub,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> TlsConnector {
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(hub.roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

async fn handshake(
    hub: &Hub,
    connector: TlsConnector,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(hub.addr).await?;
    connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
}

// r[verify req-cry-02]
#[tokio::test]
async fn tls12_only_client_is_rejected() {
    let hub = start(KeyExchangePolicy::PreferHybrid).await;
    let tls12 = client(
        &hub,
        aws_lc_rs::default_provider().kx_groups,
        &[&rustls::version::TLS12],
    );
    let err = handshake(&hub, tls12).await.expect_err("TLS 1.2 must fail");
    assert!(
        err.to_string().contains("ProtocolVersion") || err.to_string().contains("protocol version"),
        "{err}"
    );
}

// r[verify req-cry-02]
#[tokio::test]
async fn hybrid_capable_client_negotiates_x25519mlkem768() {
    let hub = start(KeyExchangePolicy::PreferHybrid).await;
    // The client lists classical X25519 first and sends only that key share,
    // so the server has to ask for the hybrid share (HelloRetryRequest).
    let connector = client(
        &hub,
        vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::X25519MLKEM768,
        ],
        &[&rustls::version::TLS13],
    );
    let mut tls = handshake(&hub, connector).await.unwrap();
    let (_, conn) = tls.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(HYBRID_GROUP, NamedGroup::X25519MLKEM768);

    // The listener actually serves the Hub over this session.
    tls.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    tls.read_to_string(&mut body).await.unwrap();
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert!(body.contains(&BuildInfo::current().commit), "{body}");

    // A classical-only client still connects when PQC is preferred...
    let classical = client(
        &hub,
        vec![aws_lc_rs::kx_group::X25519],
        &[&rustls::version::TLS13],
    );
    let tls = handshake(&hub, classical).await.unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
}

// r[verify req-cry-02]
#[tokio::test]
async fn required_hybrid_refuses_classical_only_key_shares() {
    let hub = start(KeyExchangePolicy::RequireHybrid).await;
    let classical = client(
        &hub,
        vec![aws_lc_rs::kx_group::X25519],
        &[&rustls::version::TLS13],
    );
    assert!(handshake(&hub, classical).await.is_err());
    let hybrid = client(
        &hub,
        vec![aws_lc_rs::kx_group::X25519MLKEM768],
        &[&rustls::version::TLS13],
    );
    let tls = handshake(&hub, hybrid).await.unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
}
