// SPDX-License-Identifier: AGPL-3.0-only

//! Two fresh profiles talk on a running self-hosted Hub (issue #230, M1a).
//!
//! One test drives the shipped programs and the shared client engine end to end:
//!
//! * `passband-hub migrate` + `space register` + `serve` (the #229 operator path),
//! * `passband-founder init` / `identity` / `invite` / `start` (offline identities,
//!   a founder-signed scoped invitation, and the Space's first message),
//! * `passband-hub space enroll` while `serve` is already listening (scoped
//!   enrollment: the identity's whole key log and the founder's grant),
//! * two independent `passband-core` profiles — the same engine + `HubSession` the
//!   macOS app links through UniFFI — posting and replying both ways, checking the
//!   remote node ids, authors and parent links rather than acknowledgements,
//! * a permission refusal (a `Post`+`NameTopic` invitee cannot `Rename`:
//!   `PermissionDenied{RenameTopic}`),
//! * a disconnected reader, a carved tangent, a reconnect that follows the old
//!   message id to its new topic exactly once,
//! * a Hub restart after which a queued reply is sent once and stored once, and
//! * a fresh cold profile replaying the finished stream to the same partition.
//!
//! Nothing in the test writes to the database: the clients only speak TLS to the
//! Hub, and the operator only runs the `passband-hub` CLI.

use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use passband_core::NodeSigner;
use passband_core::net::{HubConfig, HubSession};
use passband_core::{Core, Draft, Environment, SpaceConfig};
use passband_crypto::keyfile::{DeviceKey, read_passphrase};
use passband_crypto::{PrincipalKeyLog, replay_key_log};
use passband_proto::{
    Capability, LensKind, NamingOpKind, NodeId, NodePayload, PrincipalId, RefusalCode, SpaceId,
    SpaceVisibility, TopicId, canonical_decode,
};
use sqlx::{ConnectOptions, PgPool};

/// Builds `passband-founder` once for this test binary, and returns its path.
fn founder_bin() -> PathBuf {
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        let mut build = Command::new(env!("CARGO"));
        build.args(["build", "--quiet", "--locked", "-p", "passband-founder"]);
        if !cfg!(debug_assertions) {
            build.arg("--release");
        }
        assert!(build.status().unwrap().success(), "passband-founder builds");
    });
    Path::new(env!("CARGO_BIN_EXE_passband-hub")).with_file_name("passband-founder")
}

/// One operator's machine: a database, a certificate and an address.
struct Operator {
    dir: tempfile::TempDir,
    database_url: String,
    addr: SocketAddr,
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
            serving: None,
            dir,
        }
    }

    fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    fn ca(&self) -> PathBuf {
        self.dir.path().join("cert.pem")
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

    fn enroll(&self, identity: &Path, grant: &Path) -> Output {
        self.hub(&[
            "space",
            "enroll",
            identity.to_str().unwrap(),
            grant.to_str().unwrap(),
            "--hub-url",
            &self.url(),
        ])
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

    fn stop(&mut self) {
        if let Some(mut child) = self.serving.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// One person's machine: a passphrase file, a copy of the Hub's certificate and
/// directories made by `passband-founder`.
struct Machine {
    dir: tempfile::TempDir,
}

impl Machine {
    fn new(operator: &Operator) -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("passphrase"), "correct horse\n").unwrap();
        fs::copy(operator.ca(), dir.path().join("ca.pem")).unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(founder_bin())
            .current_dir(self.dir.path())
            .args(["--passphrase-file", "passphrase", "--ca", "ca.pem"])
            .args(args)
            .output()
            .unwrap()
    }
}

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
fn ok_all(output: Output) -> String {
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

#[track_caller]
fn fails_with(output: Output, expected: &str) {
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success(), "expected a failure: {expected}");
    assert!(stderr.contains(expected), "{expected:?} not in {stderr:?}");
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

/// A UUIDv7 topic id, as RFC 001 §3.6 requires for a naming op's new topic.
fn v7_topic(tag: u8) -> TopicId {
    let mut bytes = [0u8; 16];
    bytes[..6].copy_from_slice(&now_ms().to_be_bytes()[2..]);
    bytes[6] = 0x70 | (tag & 0x0f);
    bytes[8] = 0x80 | (tag & 0x3f);
    TopicId::from_bytes(bytes)
}

/// Real clock, counting nonces — the production [`Environment`].
struct Clock(AtomicU64);

impl Environment for Clock {
    fn now_ms(&self) -> i64 {
        now_ms()
    }

    fn nonce(&self) -> [u8; 16] {
        let mut nonce = [0u8; 16];
        nonce[8..].copy_from_slice(&self.0.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        nonce
    }
}

/// One fresh client profile: its own identity, its own cache, its own session.
struct Profile {
    core: Core,
    session: Option<HubSession>,
    signer: Arc<DeviceKey>,
    device_cert: passband_proto::DeviceCert,
    origin: String,
    roots: Vec<u8>,
    space: SpaceId,
    principal: PrincipalId,
}

impl Profile {
    /// Opens a profile from an identity directory (`identity.cbor` + `keys/device.age`)
    /// and the file holding its passphrase.
    fn open(
        identity_dir: &Path,
        passphrase_file: &Path,
        ca: &Path,
        origin: &str,
        space: SpaceId,
        database: &Path,
    ) -> Self {
        let log: PrincipalKeyLog =
            canonical_decode(&fs::read(identity_dir.join("identity.cbor")).unwrap()).unwrap();
        let state = replay_key_log(&log).unwrap();
        let principal = state.principal_id();
        let passphrase = read_passphrase(passphrase_file).unwrap();
        let key = Arc::new(
            DeviceKey::open(&identity_dir.join("keys/device.age"), &passphrase, &log).unwrap(),
        );
        let device_cert = state
            .device(key.device_seq())
            .filter(|device| device.revoked_at_ms().is_none())
            .map(|device| device.cert().clone())
            .expect("the identity certifies this device");
        let core_signer: Arc<dyn NodeSigner> = key.clone();
        let core = Core::open(database, core_signer, Arc::new(Clock(AtomicU64::new(1)))).unwrap();
        core.register_space(SpaceConfig {
            space_id: space,
            visibility: SpaceVisibility::PublicSigned,
        })
        .unwrap();
        let roots = fs::read(ca).unwrap();
        let session_signer: Arc<dyn NodeSigner> = key.clone();
        let session = HubSession::new(HubConfig {
            origin: origin.to_owned(),
            device_cert: device_cert.clone(),
            signer: session_signer,
            spaces: vec![space],
            roots: Some(roots.clone()),
        })
        .unwrap();
        Self {
            core,
            session: Some(session),
            signer: key,
            device_cert,
            origin: origin.to_owned(),
            roots,
            space,
            principal,
        }
    }

    /// Drops the connection without telling the Hub, as a reader going offline.
    fn disconnect(&mut self) {
        self.session = None;
    }

    /// Dials again from scratch, as a reader coming back would.
    fn reconnect(&mut self) {
        let signer: Arc<dyn NodeSigner> = self.signer.clone();
        self.session = Some(
            HubSession::new(HubConfig {
                origin: self.origin.clone(),
                device_cert: self.device_cert.clone(),
                signer,
                spaces: vec![self.space],
                roots: Some(self.roots.clone()),
            })
            .unwrap(),
        );
    }

    fn flush_outbox(
        &mut self,
    ) -> Result<passband_core::engine::FlushReport, passband_core::CoreError> {
        let Profile { core, session, .. } = self;
        core.flush_outbox(session.as_ref().expect("this profile is connected"))
    }

    fn apply_naming(
        &mut self,
        op: NamingOpKind,
    ) -> Result<passband_core::engine::AppliedNaming, passband_core::CoreError> {
        let Profile {
            core,
            session,
            space,
            ..
        } = self;
        core.apply_naming_op_via(
            session.as_ref().expect("this profile is connected"),
            *space,
            op,
            None,
        )
    }

    fn sync(&mut self) {
        let Profile { core, session, .. } = self;
        let result = core
            .sync(session.as_ref().expect("this profile is connected"))
            .unwrap();
        assert_eq!(result.failures, vec![], "sync failures");
    }

    /// One message as this profile's verified cache holds it.
    fn message(&self, id: NodeId) -> Message {
        self.messages()
            .into_iter()
            .find(|message| message.id == id)
            .unwrap_or_else(|| panic!("message {id} is not in this profile's timeline"))
    }

    fn messages(&self) -> Vec<Message> {
        self.core
            .timeline(self.space)
            .unwrap()
            .into_iter()
            .map(|entry| {
                let body = entry
                    .payload
                    .as_deref()
                    .map(|bytes| match canonical_decode(bytes).unwrap() {
                        NodePayload::Message(message) => message.body,
                        other => panic!("not a message: {other:?}"),
                    })
                    .unwrap_or_default();
                Message {
                    id: entry.node_id,
                    author: entry.author,
                    parents: entry.parents,
                    body,
                }
            })
            .collect()
    }

    fn topics(&self) -> Vec<(TopicId, String)> {
        self.core.topics(self.space).unwrap()
    }

    fn topic_named(&self, slug: &str) -> TopicId {
        self.topics()
            .into_iter()
            .find(|(_, name)| name == slug)
            .map(|(id, _)| id)
            .unwrap_or_else(|| panic!("no topic named {slug}"))
    }

    fn home(&self, id: NodeId) -> TopicId {
        self.core
            .cache()
            .node_homes(self.space)
            .unwrap()
            .get(&id)
            .copied()
            .unwrap_or_else(|| panic!("no home for {id}"))
    }

    fn reply(&mut self, topic: TopicId, body: &str) -> NodeId {
        let leaves = self.core.topic_leaves(self.space, topic).unwrap();
        let draft = Draft::text(self.space, leaves, body).in_topic(topic);
        self.core.enqueue(draft).unwrap().node_id().unwrap()
    }

    fn flush(&mut self) {
        let report = self.flush_outbox().unwrap();
        assert_eq!(report.refused, vec![], "no refusal");
        assert!(self.core.pending(self.space).unwrap().is_empty());
    }

    fn message_like(&self, body: &str) -> Vec<Message> {
        self.messages()
            .into_iter()
            .filter(|message| message.body == body)
            .collect()
    }
}

/// One message row, as the verified cache reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Message {
    id: NodeId,
    author: PrincipalId,
    parents: Vec<NodeId>,
    body: String,
}

/// The two-profile conversation against a running, self-hosted Hub.
// r[verify req-syn-11]
// r[verify req-agt-01]
// r[related req-syn-09] Only the happy path: live writes through the shared
// session carry and check the governance head (`Core::apply_naming_op_via` /
// `accepts_ack`). No failover happens in this test; the deposed-Hub refusals
// are verified in `fencing.rs` and `client_session.rs`.
// r[related req-syn-07] Same-bytes outbox retry after a Hub restart is
// idempotent recovery, not the nonce-reuse refusal (`NonceReuse { existing }`
// for different bytes under a used nonce is covered by `postgres.rs` and
// `passband-core/tests/cache.rs`).
#[sqlx::test(migrations = false)]
async fn two_fresh_profiles_talk_on_a_running_hub(pool: PgPool) {
    let mut operator = Operator::new(&pool);
    let founder = Machine::new(&operator);
    let member = Machine::new(&operator);

    ok(operator.hub(&["migrate"]).output().unwrap());

    // The founder makes the Space offline and registers the signed genesis.
    let space_hex = ok(founder.run(&["init", "club", &operator.url()]));
    let space_hex = space_hex.strip_prefix("Space ").unwrap().to_owned();
    let space = SpaceId(passband_proto::decode_hex_into(&space_hex).unwrap());
    let genesis = operator.dir.path().join("genesis.cbor");
    fs::copy(founder.path("club/genesis.cbor"), &genesis).unwrap();
    ok(operator.register(&genesis));
    operator.serve();

    // The founder opens the first topic on the running Hub.
    let root = NodeId::from_hex(&ok(founder.run(&[
        "start",
        "club",
        "general",
        "hello from the founder",
    ])))
    .unwrap();
    let founder_log: PrincipalKeyLog =
        canonical_decode(&fs::read(founder.path("club/identity.cbor")).unwrap()).unwrap();
    let founder_principal = replay_key_log(&founder_log).unwrap().principal_id();

    // A second person makes their own identity offline and hands its public
    // identity.cbor over; the founder signs a scoped invitation for it.
    let bob_principal_hex = ok(member.run(&["identity", "bob"]));
    let bob_principal = PrincipalId(passband_proto::decode_hex_into(&bob_principal_hex).unwrap());
    assert_ne!(bob_principal, founder_principal);
    let invite = founder.path("invite.cbor");
    let invitation_head = ok(founder.run(&[
        "invite",
        "club",
        member.path("bob/identity.cbor").to_str().unwrap(),
        invite.to_str().unwrap(),
        "--capability",
        "post",
        "--capability",
        "name-topic",
        "--expires-in-days",
        "7",
    ]));
    assert_eq!(invitation_head.len(), 64, "the grant id is 32 bytes of hex");

    // An invitation is for one principal: enrolling somebody else's identity
    // with it is refused and writes nothing.
    ok(member.run(&["identity", "eve"]));
    fails_with(
        operator.enroll(&member.path("eve/identity.cbor"), &invite),
        "but this identity is",
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM principal_key_log WHERE principal_id = $1"
        )
        .bind(&bob_principal.0[..])
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );

    // The operator enrolls the invited identity while the Hub stays up.
    let enrolled = ok_all(operator.enroll(&member.path("bob/identity.cbor"), &invite));
    assert!(
        enrolled.starts_with(&format!("Enrolled {}", bob_principal_hex)),
        "{enrolled}"
    );
    assert!(
        enrolled.contains("Post") && enrolled.contains("NameTopic"),
        "the invitation carries exactly its scoped capabilities: {enrolled}"
    );
    assert!(
        operator.serving.is_some(),
        "the Hub process stayed up across enrollment"
    );

    // Two fresh profiles: the founder's and the invited one's, each with its own
    // identity, cache and device key. Both speak to the Hub the app links.
    let origin = operator.url();
    let ca = operator.ca();
    let a = Profile::open(
        &founder.path("club"),
        &founder.path("passphrase"),
        &ca,
        &origin,
        space,
        &founder.path("a.sqlite"),
    );
    let b = Profile::open(
        &member.path("bob"),
        &member.path("passphrase"),
        &ca,
        &origin,
        space,
        &member.path("b.sqlite"),
    );
    assert_eq!(a.principal, founder_principal);
    assert_eq!(b.principal, bob_principal);

    // Phase 1: both profiles verify the history and talk both ways. Synchronous
    // client work runs off the async runtime, as the FFI calls do.
    let (a, b, ana_reply) = tokio::task::spawn_blocking(move || {
        let (mut a, mut b) = (a, b);
        // Cold profiles take the frontier path: history, governance chain, key
        // logs and the founder's invitation grant all verify from empty.
        a.sync();
        b.sync();
        let root_row = a.message(root);
        assert_eq!(root_row.author, a.principal);
        assert!(root_row.parents.is_empty());
        assert_eq!(root_row.body, "hello from the founder");
        // The second profile verifies the remote author, id and parents for
        // itself — not from the acknowledgement.
        assert_eq!(b.message(root), root_row);
        assert_eq!(b.topic_named("general"), a.topic_named("general"));

        // Bob replies; Ana's profile sees the remote id, author and parent.
        let general = b.topic_named("general");
        let bob_reply = b.reply(general, "reply from bob");
        b.flush();
        b.sync();
        a.sync();
        let seen = a.message(bob_reply);
        assert_eq!(seen.author, b.principal, "remote author");
        assert_eq!(
            seen.parents,
            vec![root],
            "parent link, not an acknowledgement"
        );
        assert_eq!(seen.body, "reply from bob");

        // Ana replies in turn; Bob sees it the same way.
        let ana_reply = a.reply(general, "reply from ana");
        a.flush();
        a.sync();
        b.sync();
        let seen = b.message(ana_reply);
        assert_eq!(seen.author, a.principal);
        assert_eq!(seen.parents, vec![bob_reply]);
        assert_eq!(seen.body, "reply from ana");
        (a, b, ana_reply)
    })
    .await
    .unwrap();

    // Phase 2: a scoped refusal, the reader's disconnect, and a live carve.
    let (a, b, tangent) = tokio::task::spawn_blocking(move || {
        let (mut a, mut b) = (a, b);
        let general = b.topic_named("general");
        let error = b
            .apply_naming(NamingOpKind::Rename {
                topic_id: general,
                slug: "renamed".into(),
            })
            .expect_err("a scoped invitation does not include RenameTopic");
        match error {
            passband_core::CoreError::Refused(RefusalCode::PermissionDenied { capability }) => {
                assert_eq!(capability, Capability::RenameTopic);
            },
            other => panic!("expected PermissionDenied{{RenameTopic}}, got {other:?}"),
        }
        assert_eq!(
            b.topic_named("general"),
            general,
            "the refused rename left the local partition untouched"
        );

        // The carver (Bob) carves Ana's message into a tangent through the live
        // Hub while Ana is gone: her connection is dropped and she does not sync.
        a.disconnect();
        let tangent = v7_topic(7);
        let applied = b
            .apply_naming(NamingOpKind::Name {
                topic_id: tangent,
                tops: vec![ana_reply],
                slug: "tangent".into(),
                default_lens: LensKind::Stream,
            })
            .expect("the NameTopic capability covers the carve");
        assert_eq!(applied.topic, Some(tangent));
        assert_eq!(b.topic_named("tangent"), tangent);
        assert_eq!(b.home(ana_reply), tangent);
        (a, b, tangent)
    })
    .await
    .unwrap();

    // Phase 3: the reader reconnects and follows the old id to its new topic,
    // where it is held exactly once.
    let (a, b) = tokio::task::spawn_blocking(move || {
        let (mut a, b) = (a, b);
        a.reconnect();
        a.sync();
        let old = a.message_like("reply from ana");
        assert_eq!(old.len(), 1, "the old id is held exactly once");
        assert_eq!(
            a.home(old[0].id),
            tangent,
            "the old id now lives in the tangent"
        );
        let moved = a.message(old[0].id);
        assert_eq!(moved.body, "reply from ana");
        assert_eq!(
            moved.parents.len(),
            1,
            "the parent link is unchanged by a carve"
        );
        (a, b)
    })
    .await
    .unwrap();

    // Phase 4: restart the Hub while a reply waits in the outbox.
    let seq_before = {
        let store = passband_hub::store::HubStore::new(pool.clone());
        store.space_cursor(space).await.unwrap()
    };
    operator.stop();
    let (a, b) = tokio::task::spawn_blocking(move || {
        let (a, mut b) = (a, b);
        let tangent = b.topic_named("tangent");
        let queued = b.reply(tangent, "queued while the Hub was down");
        assert_eq!(b.core.pending(b.space).unwrap().len(), 1);
        let error = b
            .flush_outbox()
            .expect_err("the Hub is down: no acknowledgement");
        assert!(
            error.to_string().contains("transport"),
            "the failure is a transport failure: {error}"
        );
        assert_eq!(b.core.pending(b.space).unwrap().len(), 1, "still queued");
        assert_eq!(
            b.message(queued).body,
            "queued while the Hub was down",
            "the queued row is the one the outbox holds"
        );
        (a, b)
    })
    .await
    .unwrap();

    operator.serve();
    let (a, b, queued_id) = tokio::task::spawn_blocking(move || {
        let (mut a, mut b) = (a, b);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match b.flush_outbox() {
                Ok(report) => {
                    assert_eq!(report.refused, vec![]);
                    break;
                },
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100));
                },
                Err(error) => panic!("the retry never reached the Hub: {error}"),
            }
        }
        assert!(b.core.pending(b.space).unwrap().is_empty());
        b.sync();
        a.reconnect();
        a.sync();
        let queued: Vec<_> = b.message_like("queued while the Hub was down");
        assert_eq!(queued.len(), 1, "the restarted Hub stores it once");
        let id = queued[0].id;
        assert_eq!(a.message(id), queued[0], "both profiles agree on the reply");
        (a, b, id)
    })
    .await
    .unwrap();

    let seq_after = {
        let store = passband_hub::store::HubStore::new(pool.clone());
        store.space_cursor(space).await.unwrap()
    };
    assert_eq!(
        (seq_after.epoch, seq_after.seq),
        (seq_before.epoch, seq_before.seq + 1),
        "one queued reply adds exactly one stream position"
    );
    assert_eq!(b.message(queued_id).body, "queued while the Hub was down");

    // Phase 5: a fresh cold profile replaying the finished stream reaches the
    // same topics and homes as the profiles that were live for it (#227 replay).
    let cold = Profile::open(
        &member.path("bob"),
        &member.path("passphrase"),
        &ca,
        &origin,
        space,
        &member.path("cold.sqlite"),
    );
    let (live_topic_names, live_bodies) = tokio::task::spawn_blocking(move || {
        let (mut live, mut cold) = (b, cold);
        live.sync();
        cold.sync();
        let mut live_topics = live.topics();
        let mut cold_topics = cold.topics();
        live_topics.sort();
        cold_topics.sort();
        assert_eq!(cold_topics, live_topics, "cold replay matches live topics");
        let live_messages = live.messages();
        for message in &live_messages {
            assert_eq!(
                cold.message(message.id),
                *message,
                "cold replay matches every message"
            );
            assert_eq!(
                cold.home(message.id),
                live.home(message.id),
                "cold replay places {} in the same topic",
                message.id
            );
        }
        (
            live_topics
                .into_iter()
                .map(|(_, slug)| slug)
                .collect::<Vec<_>>(),
            live_messages
                .into_iter()
                .map(|message| message.body)
                .collect::<Vec<_>>(),
        )
    })
    .await
    .unwrap();
    drop(a);
    assert!(live_topic_names.contains(&"tangent".to_owned()));
    assert!(live_bodies.contains(&"queued while the Hub was down".to_owned()));

    // Phase 6: an identity the founder never invited cannot even sign in.
    let mut eve = Profile::open(
        &member.path("eve"),
        &member.path("passphrase"),
        &ca,
        &origin,
        space,
        &member.path("eve.sqlite"),
    );
    let eve_error = tokio::task::spawn_blocking(move || {
        let Profile { core, session, .. } = &mut eve;
        let result = core.sync(session.as_ref().expect("connected"));
        match result {
            Err(error) => error.to_string(),
            Ok(outcome) => {
                assert!(
                    !outcome.failures.is_empty(),
                    "the Hub refuses an unknown principal: {outcome:?}"
                );
                format!("{:?}", outcome.failures)
            },
        }
    })
    .await
    .unwrap();
    assert!(
        eve_error.to_lowercase().contains("refus")
            || eve_error.to_lowercase().contains("permission")
            || eve_error.to_lowercase().contains("transport"),
        "unexpected refusal for an uninvited identity: {eve_error}"
    );
}
