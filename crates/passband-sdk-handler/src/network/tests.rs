use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::pending;

use super::*;
use crate::UrlRejection;

struct Script {
    replies: RefCell<VecDeque<Hop>>,
    connections: RefCell<Vec<(Url, Vec<SocketAddr>)>>,
    lookups: Cell<usize>,
    first: Vec<SocketAddr>,
    later: Vec<SocketAddr>,
}

impl Network for Script {
    async fn lookup(&self, _: &str, _: u16) -> Result<Vec<SocketAddr>, HandlerError> {
        let n = self.lookups.get();
        self.lookups.set(n + 1);
        Ok(if n == 0 { &self.first } else { &self.later }.clone())
    }

    async fn get(&self, pin: PinnedTarget<'_>, _: usize) -> Result<Hop, HandlerError> {
        self.connections
            .borrow_mut()
            .push((pin.url.clone(), pin.addrs));
        Ok(self
            .replies
            .borrow_mut()
            .pop_front()
            .expect("unexpected request"))
    }
}

fn script(replies: impl IntoIterator<Item = Hop>) -> Script {
    Script {
        first: vec!["8.8.8.8:443".parse().unwrap()],
        later: vec!["127.0.0.1:443".parse().unwrap()],
        lookups: Cell::new(0),
        replies: RefCell::new(replies.into_iter().collect()),
        connections: RefCell::default(),
    }
}

fn response(body: &[u8]) -> Hop {
    Hop::Body {
        content_type: None,
        body: body.to_vec(),
    }
}

fn redirect(location: &str) -> Hop {
    Hop::Redirect(location.to_owned())
}

fn entry() -> Url {
    Url::parse("https://fixture.example/post").unwrap()
}

fn fetch(net: &impl Network, url: &Url, limits: FetchLimits) -> Result<HttpResponse, HandlerError> {
    make_runtime()
        .unwrap()
        .block_on(guarded_fetch(url, net, limits))
}

// r[verify req-ext-03]
#[test]
fn connection_uses_only_the_validated_snapshot_and_next_hop_is_rechecked() {
    // The resolver has a different answer ready for any subsequent lookup.
    // No network packets are sent: we assert directly on the dial contract.
    let net = script([redirect("/moved")]);
    assert!(
        matches!(fetch(&net, &entry(), FetchLimits::default()), Err(HandlerError::BlockedAddress(ip)) if ip.is_loopback())
    );
    assert_eq!(net.lookups.get(), 2);
    assert_eq!(*net.connections.borrow(), [(entry(), net.first.clone())]);
}

// r[verify req-ext-03]
#[test]
fn refuses_all_mixed_answers_instead_of_picking_the_first_public_one() {
    for address in [
        "127.0.0.1:443",
        "[::1]:443",
        "10.0.0.1:443",
        "169.254.169.254:443",
        "100.64.0.1:443",
        "[::ffff:10.0.0.1]:443",
    ] {
        let mut net = script([]);
        let address: SocketAddr = address.parse().unwrap();
        net.first.push(address);
        assert!(
            matches!(fetch(&net, &entry(), FetchLimits::default()), Err(HandlerError::BlockedAddress(ip)) if ip == address.ip())
        );
        assert!(net.connections.borrow().is_empty());
    }
}

// r[verify req-ext-03]
#[test]
fn resolves_relative_redirects_but_blocks_private_locations_and_caps_the_chain() {
    let mut net = script([redirect("/near"), redirect("https://169.254.169.254/")]);
    net.later = net.first.clone();
    assert!(matches!(
        fetch(&net, &entry(), FetchLimits::default()),
        Err(HandlerError::Url(UrlRejection::PrivateHost { .. }))
    ));
    assert_eq!(net.connections.borrow().len(), 2);
    assert_eq!(net.connections.borrow()[1].0.path(), "/near");

    let mut net = script([redirect("/a"), redirect("/b"), response(b"too late")]);
    net.later = net.first.clone();
    let limits = FetchLimits {
        max_redirects: 1,
        ..FetchLimits::default()
    };
    assert!(matches!(
        fetch(&net, &entry(), limits),
        Err(HandlerError::RedirectLimit)
    ));
    assert_eq!(net.connections.borrow().len(), 2);
}

// r[verify req-ext-03]
#[test]
fn counts_chunks_before_copying_and_allows_the_exact_byte_limit() {
    let mut body = Vec::new();
    append_chunk(&mut body, b"12", 3).unwrap();
    append_chunk(&mut body, b"3", 3).unwrap();
    assert!(matches!(
        append_chunk(&mut body, b"4", 3),
        Err(HandlerError::ByteLimit)
    ));
    assert_eq!(body, b"123");
}

// r[verify req-ext-03]
#[test]
fn deadline_covers_dns_and_response_body_without_resetting() {
    struct Slow {
        dns: bool,
    }
    impl Network for Slow {
        async fn lookup(&self, _: &str, _: u16) -> Result<Vec<SocketAddr>, HandlerError> {
            if self.dns {
                pending::<()>().await;
            }
            Ok(vec!["8.8.8.8:443".parse().unwrap()])
        }
        async fn get(&self, _: PinnedTarget<'_>, _: usize) -> Result<Hop, HandlerError> {
            pending().await
        }
    }
    for dns in [true, false] {
        let limits = FetchLimits {
            timeout: Duration::from_millis(10),
            ..FetchLimits::default()
        };
        assert!(matches!(
            fetch(&Slow { dns }, &entry(), limits),
            Err(HandlerError::TimedOut)
        ));
    }
}

#[test]
fn connector_dns_can_only_return_the_checked_addresses_for_the_original_name() {
    let dns = PinnedDns {
        name: Some("fixture.example".into()),
        addrs: vec!["8.8.8.8:443".parse().unwrap()],
    };
    let rt = make_runtime().unwrap();
    let result = rt
        .block_on(dns.resolve("fixture.example".parse().unwrap()))
        .unwrap();
    assert_eq!(result.collect::<Vec<_>>(), dns.addrs);
    assert!(
        rt.block_on(dns.resolve("other.example".parse().unwrap()))
            .is_err()
    );
}

// Exercise the real TLS/HTTP connector against a local fixture. Only this
// unit test can construct a PinnedTarget directly: the public guard always
// refuses loopback before the connector, including after DNS and redirects.
fn tls_fixture(
    reply: &'static [u8],
) -> (SystemNetwork, SocketAddr, std::thread::JoinHandle<String>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["pinned.invalid".into()]).unwrap();
    let cert = generated.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.into())
    .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let net = SystemNetwork {
        dns_slots: Arc::new(Semaphore::new(DNS_SLOTS)),
        tls: tls_config(roots).unwrap(),
    };
    let session = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        let mut server = rustls::StreamOwned::new(conn, socket);
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut one = [0];
            if server.read_exact(&mut one).is_err() {
                return String::new(); // Expected for the mismatched name case.
            }
            request.push(one[0]);
        }
        assert_eq!(server.conn.server_name(), Some("pinned.invalid"));
        server.write_all(reply).unwrap();
        String::from_utf8(request).unwrap()
    });
    (net, addr, session)
}

// r[verify req-ext-03]
#[test]
fn real_https_connector_keeps_sni_disables_redirects_and_limits_chunked_bodies() {
    let rt = make_runtime().unwrap();
    let request = |url: &Url, net: &SystemNetwork, addr, limit| {
        rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(3),
                net.get(
                    PinnedTarget {
                        url,
                        addrs: vec![addr],
                    },
                    limit,
                ),
            )
            .await
            .unwrap()
        })
    };
    let url_for = |host: &str, addr: SocketAddr| {
        Url::parse(&format!("https://{host}:{}/article", addr.port())).unwrap()
    };
    let (net, addr, session) = tls_fixture(
        b"HTTP/1.1 301 Moved Permanently\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(
        matches!(request(&url_for("pinned.invalid", addr), &net, addr, 8), Ok(Hop::Redirect(location)) if location == "/new")
    );
    let headers = session.join().unwrap().to_ascii_lowercase();
    assert!(headers.starts_with("get /article http/1.1\r\n"));
    assert!(headers.contains(&format!("\r\nhost: pinned.invalid:{}\r\n", addr.port())));

    for limit in [6, 5] {
        let (net, addr, session) = tls_fixture(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/html\r\n\r\n3\r\n123\r\n3\r\n456\r\n0\r\n\r\n");
        let result = request(&url_for("pinned.invalid", addr), &net, addr, limit);
        if limit == 6 {
            assert!(matches!(result, Ok(Hop::Body { body, .. }) if body == b"123456"));
        } else {
            assert!(matches!(result, Err(HandlerError::ByteLimit)));
        }
        assert!(!session.join().unwrap().is_empty());
    }

    let (net, addr, session) = tls_fixture(b"");
    assert!(matches!(
        request(&url_for("other.invalid", addr), &net, addr, 8),
        Err(HandlerError::Http)
    ));
    assert!(session.join().unwrap().is_empty());
}

// r[verify req-ext-04]
#[test]
fn hub_does_not_even_construct_a_request_for_an_e2ee_link() {
    use passband_proto::SpaceVisibility;
    let net = SsrfGuard::new(FetchLimits::default()).unwrap();
    let registry = crate::Registry::builtin();
    for visibility in [
        SpaceVisibility::E2eePrivate,
        SpaceVisibility::UnlistedAuthGated,
    ] {
        let card =
            registry.unfurl_public(visibility, &net, || panic!("non-public URL read by Hub"));
        assert!(card.unwrap().is_none());
    }
    let card = registry.unfurl_public(SpaceVisibility::PublicSigned, &net, || {
        Some(Url::parse("https://127.0.0.1/").unwrap())
    });
    assert!(matches!(
        card,
        Err(HandlerError::Url(UrlRejection::PrivateHost { .. }))
    ));
}
