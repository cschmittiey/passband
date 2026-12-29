// SPDX-License-Identifier: AGPL-3.0-only

//! From an empty database to a first conversation, using the two programs people
//! run: `passband-hub` for the operator and `passband-founder` for the founder
//! (issue #229, `docs/first-space.md`).
//!
//! Each side is its own process. They share one file, `genesis.cbor`, and a TLS
//! connection. Nothing here writes to the database. The one use of Hub code is to
//! read the finished stream back, for `passband-core` to verify as a new client.

use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use passband_hub::store::HubStore;
use passband_proto::{NodePayload, SpaceId, SpaceVisibility, StreamCursor, canonical_decode};
use rustls::pki_types::{CertificateDer, ServerName};
use sqlx::{ConnectOptions, PgPool};

/// Builds `passband-founder` in this profile. Cargo only does that on its own for a
/// test's own package.
fn founder_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let mut build = Command::new(env!("CARGO"));
        // The whole workspace, so features resolve as they did for this test and the
        // dependencies are not built twice.
        build.args(["build", "--quiet", "--locked", "--workspace"]);
        build.args(["--bin", "passband-founder"]);
        if !cfg!(debug_assertions) {
            build.arg("--release");
        }
        assert!(build.status().unwrap().success(), "passband-founder builds");
        Path::new(env!("CARGO_BIN_EXE_passband-hub")).with_file_name("passband-founder")
    })
}

/// One operator's machine: a database, a certificate and an address.
struct Operator {
    dir: tempfile::TempDir,
    database_url: String,
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    serving: Option<Child>,
}

impl Drop for Operator {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Operator {
    fn new(pool: &PgPool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let generated =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
                .unwrap();
        fs::write(dir.path().join("cert.pem"), generated.cert.pem()).unwrap();
        fs::write(
            dir.path().join("key.pem"),
            generated.signing_key.serialize_pem(),
        )
        .unwrap();
        Self {
            database_url: pool.connect_options().to_url_lossy().to_string(),
            addr: TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap(),
            cert: generated.cert.der().clone(),
            serving: None,
            dir,
        }
    }

    fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    fn hub(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_passband-hub"));
        command.args(args).env("DATABASE_URL", &self.database_url);
        command
    }

    fn register(&self, bundle: &Path) -> Output {
        self.hub(&["space", "register", bundle.to_str().unwrap()])
            .output()
            .unwrap()
    }

    fn serve(&mut self) {
        let path = |name| self.dir.path().join(name).to_str().unwrap().to_owned();
        let child = self
            .hub(&["serve", "--require-pqc"])
            .args(["--listen", &self.addr.to_string()])
            .args(["--tls-cert", &path("cert.pem")])
            .args(["--tls-key", &path("key.pem")])
            .args(["--hub-url", &self.url()])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        self.serving = Some(child);
        let deadline = Instant::now() + Duration::from_secs(20);
        while TcpStream::connect(self.addr).is_err() {
            assert!(Instant::now() < deadline, "the Hub never listened");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Kills the process, as a crash would.
    fn stop(&mut self) {
        if let Some(mut child) = self.serving.take() {
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    /// `GET path` with no identity, over TLS.
    async fn guest_get(&self, path: &str) -> (String, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        let config =
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::CryptoProvider {
                kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
                ..rustls::crypto::aws_lc_rs::default_provider()
            }))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        tls.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let status = String::from_utf8_lossy(&response[9..12]).into_owned();
        (status, response[split + 4..].to_vec())
    }

    /// The topics and messages of a board as a guest reads them, oldest first.
    async fn guest_board(&self, space: &str) -> (Vec<String>, Vec<String>) {
        let (status, body) = self.guest_get(&format!("/v1/spaces/{space}/board")).await;
        assert_eq!(status, "200");
        let page: passband_proto::BoardPage = canonical_decode(&body).unwrap();
        let topics = page.topics.iter().map(|topic| topic.slug.clone()).collect();
        let mut posts: Vec<(i64, String)> = page
            .entries
            .iter()
            .map(|entry| {
                let wire = passband_proto::decode_wire_node(&entry.wire_node).unwrap();
                match canonical_decode(wire.payload.as_deref().unwrap()).unwrap() {
                    NodePayload::Message(post) => (wire.envelope.authored_at_ms, post.body),
                    other => panic!("not a message: {other:?}"),
                }
            })
            .collect();
        posts.sort();
        let bodies = posts.into_iter().map(|(_, body)| body).collect();
        (topics, bodies)
    }
}

/// One founder's machine.
struct Founder {
    dir: tempfile::TempDir,
}

impl Founder {
    fn new(operator: &Operator) -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("passphrase"), "correct horse\n").unwrap();
        fs::copy(
            operator.dir.path().join("cert.pem"),
            dir.path().join("ca.pem"),
        )
        .unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(founder_binary())
            .current_dir(self.dir.path())
            .args(["--passphrase-file", "passphrase", "--ca", "ca.pem"])
            .args(args)
            .output()
            .unwrap()
    }
}

/// The first line of a successful command's output.
#[track_caller]
fn ok(output: Output) -> String {
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout.lines().next().unwrap_or_default().to_owned()
}

#[track_caller]
fn fails_with(output: Output, expected: &str) {
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success(), "expected a failure: {expected}");
    assert!(stderr.contains(expected), "{expected:?} not in {stderr:?}");
}

/// Everything the Hub stored for `space`, verified and applied by a client that
/// starts with an empty cache. Returns its topics and how many messages it holds.
async fn cold_client(pool: &PgPool, space: &str) -> (Vec<String>, usize) {
    use passband_core::sync::{FrameLog, apply_log};

    let space = SpaceId(passband_proto::decode_hex_into(space).unwrap());
    let store = HubStore::new(pool.clone());
    let end = store.space_cursor(space).await.unwrap();
    let (seqs, frames) = store
        .frames_between(space, 0, end.seq)
        .await
        .unwrap()
        .into_iter()
        .unzip();
    let chain = store.governance_chain(space).await.unwrap();

    let mut cache = passband_core::SpaceCache::open_in_memory().unwrap();
    cache
        .register_space(passband_core::SpaceConfig {
            space_id: space,
            visibility: SpaceVisibility::PublicSigned,
        })
        .unwrap();
    let mut verifier = passband_core::IntakeVerifier::load(&cache, space).unwrap();
    for (_, log) in store.key_logs().await.unwrap() {
        verifier.install_key_log(&log).unwrap();
    }
    verifier.commit(&cache).unwrap();
    let log = FrameLog {
        space: Some(space),
        frames,
        cursor: Some(StreamCursor {
            epoch: end.epoch,
            seq: end.seq,
        }),
        seqs: Some(seqs),
        governance: chain
            .into_iter()
            .map(|node| passband_core::GovernanceChainEntry {
                wire: node.wire,
                approvals: node.approvals,
            })
            .collect(),
    };
    apply_log(&mut cache, &log).expect("a client accepts what the Hub accepted");
    let state = cache.space_state(space).unwrap();
    let topics = state.topics.values().map(|topic| topic.slug.clone());
    (topics.collect(), cache.node_homes(space).unwrap().len())
}

async fn event_kinds(pool: &PgPool) -> Vec<i16> {
    sqlx::query_scalar("SELECT event_kind FROM space_events ORDER BY space_id, seq")
        .fetch_all(pool)
        .await
        .unwrap()
}

// r[verify req-cry-12]
// r[verify req-dag-13]
// r[verify req-syn-08]
// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn an_empty_database_becomes_a_conversation_that_survives_a_restart(pool: PgPool) {
    let mut operator = Operator::new(&pool);
    let founder = Founder::new(&operator);

    ok(operator.hub(&["migrate"]).output().unwrap());
    ok(operator.hub(&["migrate"]).output().unwrap());
    let spaces: i64 = sqlx::query_scalar("SELECT count(*) FROM spaces")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(spaces, 0, "migrate creates no sample Space");

    let space = ok(founder.run(&["init", "club", &operator.url()]));
    let space = space.strip_prefix("Space ").unwrap();
    for key in ["root", "standby", "device"] {
        let sealed = fs::read(founder.path(&format!("club/keys/{key}.age"))).unwrap();
        assert!(sealed.starts_with(b"age-encryption.org/v1\n"), "{key}");
    }
    fails_with(
        founder.run(&["init", "club", &operator.url()]),
        "File exists",
    );

    // The Hub is already running when the Space is registered, and has not heard of
    // this founder before that.
    operator.serve();
    let start = ["start", "club", "general", "hello, is this thing on?"];
    fails_with(founder.run(&start), "refused this identity");
    fails_with(
        operator.register(&founder.path("club/grant.cbor")),
        "is not a Space registration",
    );

    let genesis = operator.dir.path().join("genesis.cbor");
    fs::copy(founder.path("club/genesis.cbor"), &genesis).unwrap();
    assert_eq!(
        ok(operator.register(&genesis)),
        format!("Registered Space {space}")
    );
    assert_eq!(
        ok(operator.register(&genesis)),
        format!("Already registered: Space {space}")
    );
    assert!(
        event_kinds(&pool).await.is_empty(),
        "registration alone starts no conversation"
    );

    let root = ok(founder.run(&start));
    // The grant, the root, and the CreateTopic that opened its topic.
    assert_eq!(event_kinds(&pool).await, [4, 0, 1]);
    fails_with(founder.run(&start), "duplicate_slug");
    assert_eq!(
        event_kinds(&pool).await,
        [4, 0, 1],
        "a refused topic writes nothing, and the same grant is recorded once"
    );
    let before = operator.guest_board(space).await;
    assert_eq!(
        before,
        (
            vec!["general".to_owned()],
            vec!["hello, is this thing on?".to_owned()]
        )
    );

    operator.stop();
    operator.serve();
    assert_eq!(operator.guest_board(space).await, before);
    // `reply` sends no grant, so this needs the stored identity and the stored grant.
    let reply = ok(founder.run(&["reply", "club", &root, "it is!"]));
    let (topics, posts) = operator.guest_board(space).await;
    assert_eq!(topics, ["general"]);
    assert_eq!(posts, ["hello, is this thing on?", "it is!"]);
    let (status, _) = operator.guest_get(&format!("/v1/nodes/{reply}")).await;
    assert_eq!(status, "200", "the printed message ID is a public link");
    assert_eq!(
        cold_client(&pool, space).await,
        (vec!["general".to_owned()], 2)
    );
}

/// The founder signs which Hub hosts the Space. Another Hub can store the
/// registration, but it may not take writes (`REQ-SYN-09`).
// r[verify req-syn-09]
#[sqlx::test(migrations = false)]
async fn a_hub_the_genesis_does_not_name_takes_no_posts(pool: PgPool) {
    let mut operator = Operator::new(&pool);
    let founder = Founder::new(&operator);
    // Reaches the same listener, but is not the URL it was given.
    let alias = format!("https://127.0.0.1:{}", operator.addr.port());
    ok(founder.run(&["init", "club", &alias]));
    ok(operator.register(&founder.path("club/genesis.cbor")));
    operator.serve();
    fails_with(
        founder.run(&["start", "club", "general", "hello?"]),
        "permission_denied",
    );
    assert!(event_kinds(&pool).await.is_empty());
}

#[sqlx::test(migrations = false)]
async fn the_wrong_passphrase_opens_nothing(pool: PgPool) {
    let operator = Operator::new(&pool);
    let founder = Founder::new(&operator);
    ok(founder.run(&["init", "club", &operator.url()]));
    fs::write(founder.path("passphrase"), "wrong").unwrap();
    fails_with(
        founder.run(&["start", "club", "general", "hello"]),
        "device.age",
    );
}

#[test]
fn operator_commands_explain_what_is_missing() {
    let hub = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_passband-hub"))
            .args(args)
            .env_remove("DATABASE_URL")
            .output()
            .unwrap()
    };
    fails_with(hub(&["migrate"]), "DATABASE_URL is not set");
    fails_with(hub(&["migrate", "now"]), "migrate takes no arguments");
    fails_with(hub(&["space"]), "space register <genesis.cbor>");
    fails_with(hub(&["space", "register", "/nonexistent"]), "/nonexistent");
}
