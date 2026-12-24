//! Native E2EE rooms over core's Rust API (#168): the MLS group lifecycle and
//! verifiable history catch-up from `passband-crypto`, driven through
//! `Core`/`E2ee`. `tests/e2ee_ffi.rs` drives the same acceptance over the
//! UniFFI boundary the shells call; this file covers the layer beneath it, so
//! `cargo test --workspace` (without `--features uniffi`) still proves the E2EE
//! behaviour.
//!
//! Everything is real: hybrid-signed key logs replayed through
//! `passband-crypto`, real Ed25519 device keys, real MLS epochs, and real
//! history bundles. No mock stands in for acceptance.
#![cfg(feature = "e2ee")]

mod common;

use common::SPACE as PUBLIC_SPACE;
use common::e2ee_fixture::{EXPIRES, NOW, Principal};
use ed25519_consensus::SigningKey;
use passband_core::e2ee::E2eeError;
use passband_core::{Core, CoreError, Draft, E2ee, NodeSigner, SpaceCache, SpaceConfig};
use passband_crypto::{
    Ciphersuite, Commit, CryptoError, DeviceCert, DeviceIdentity, HistoryRecipientKey, MlsFault,
    MlsGroupConfig, RoomPolicy, RoomSecurityMode, SinceSpec,
};
use passband_proto::{
    AuthorEvidence, NodeId, NodePayload, PrincipalId, Signature, SpaceId, SpaceVisibility,
    WireNode, canonical_cbor,
};

fn space() -> SpaceId {
    SpaceId([0x5a; 32])
}

fn config() -> MlsGroupConfig {
    MlsGroupConfig {
        space_id: space(),
        ciphersuite: Ciphersuite::XWingChaCha20Poly1305Sha256Ed25519,
        room_policy: RoomPolicy::AnyMember,
        security_mode: RoomSecurityMode::VerifiableAuthorship,
    }
}

struct SigningEnv;

impl passband_core::Environment for SigningEnv {
    fn now_ms(&self) -> i64 {
        NOW
    }
    fn nonce(&self) -> [u8; 16] {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut out = [0u8; 16];
        out[8..].copy_from_slice(&n.to_be_bytes());
        out
    }
}

struct DeviceSigner {
    seed: [u8; 32],
    principal: PrincipalId,
}

impl NodeSigner for DeviceSigner {
    fn author(&self) -> PrincipalId {
        self.principal
    }
    fn device_seq(&self) -> u32 {
        common::e2ee_fixture::DEVICE_SEQ
    }
    fn sign(&self, message: &[u8]) -> Result<Signature, String> {
        Ok(Signature::Ed25519(
            SigningKey::from(self.seed).sign(message).to_bytes(),
        ))
    }
}

/// One device: its core, its identity, and its replayed key-log trust state.
struct Device {
    dir: std::path::PathBuf,
    principal: Principal,
    core: Core,
}

impl Device {
    fn open(name: &str, principal: Principal, known: &[&Principal]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "passband-e2ee-rs-{name}-{}-{NOW}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let signer = std::sync::Arc::new(DeviceSigner {
            seed: principal.seed,
            principal: principal.id,
        });
        let mut core = Core::open(
            &dir.join("core.sqlite"),
            signer,
            std::sync::Arc::new(SigningEnv),
        )
        .expect("open core");
        core.register_space(SpaceConfig {
            space_id: space(),
            visibility: SpaceVisibility::E2eePrivate,
        })
        .expect("register e2ee space");
        core.install_key_log(&principal.evidence).expect("own log");
        for other in known {
            if other.id != principal.id {
                core.install_key_log(&other.evidence).expect("peer log");
            }
        }
        Self {
            dir,
            principal,
            core,
        }
    }

    fn identity(&self) -> DeviceIdentity {
        self.core
            .e2ee()
            .device_identity(&self.cert(), self.principal.seed)
            .expect("certified device identity")
    }

    fn cert(&self) -> DeviceCert {
        self.principal.cert()
    }

    fn db_path(&self) -> std::path::PathBuf {
        self.dir.join("core.sqlite")
    }
}

/// Stages and sequences an `Add`; returns the joiner's group state.
fn add(adder: &mut Device, adder_state: &mut Vec<u8>, joiner: &Device) -> Vec<u8> {
    let (kp_bytes, pending) = joiner
        .core
        .e2ee()
        .new_key_package(&joiner.identity())
        .expect("key package");
    let adopter_identity = adder.identity();
    let staged = adder
        .core
        .e2ee()
        .add_member(adder_state, &kp_bytes, &adopter_identity, NOW)
        .expect("stage add");
    let merged = adder
        .core
        .e2ee()
        .commit_accepted(&staged.state, &adopter_identity)
        .expect("commit accepted");
    assert_eq!(merged.outcome.epoch, staged.commit.epoch + 1);
    *adder_state = merged.state;
    let (joined, invited_by) = joiner
        .core
        .e2ee()
        .join_group(
            &pending,
            &staged.welcome.bytes,
            config(),
            &joiner.identity(),
            NOW,
        )
        .expect("join");
    assert_eq!(
        invited_by.map(|leaf| leaf.principal),
        Some(adder.principal.id),
        "the joiner learns who signed the Welcome (#71)"
    );
    joined
}

fn send_and_receive(
    sender: &mut Device,
    sender_state: &mut Vec<u8>,
    receiver: &mut Device,
    receiver_state: &mut Vec<u8>,
    body: &str,
) -> (NodeId, Vec<u8>) {
    let node = sender
        .core
        .e2ee_draft(Draft::text(space(), vec![], body))
        .expect("draft");
    let sender_identity = sender.identity();
    let encrypted = sender
        .core
        .e2ee()
        .encrypt(sender_state, &node, &sender_identity)
        .expect("encrypt");
    *sender_state = encrypted.state;
    let receiver_identity = receiver.identity();
    let decrypted = receiver
        .core
        .e2ee()
        .decrypt(
            receiver.core.cache(),
            receiver_state,
            encrypted.envelope.space_id,
            encrypted.envelope.epoch,
            &encrypted.envelope.ciphertext_bytes,
            &receiver_identity,
        )
        .expect("decrypt");
    *receiver_state = decrypted.state;
    (decrypted.node_id, decrypted.bytes)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn group_lifecycle_over_core_rust_api() {
    let alice_p = Principal::new(0xa1);
    let bob_p = Principal::new(0xb0);
    let carol_p = Principal::new(0xc0);
    let all = [&alice_p, &bob_p, &carol_p];
    let mut alice = Device::open("alice", Principal::new(0xa1), &all);
    let mut bob = Device::open("bob", Principal::new(0xb0), &all);
    assert_eq!(alice.principal.id, alice_p.id);

    let alice_identity = alice.identity();
    let mut alice_state = alice
        .core
        .e2ee()
        .create_group(config(), &alice_identity)
        .expect("create");
    let info = alice
        .core
        .e2ee()
        .group_info(&alice_state, &alice_identity)
        .expect("info");
    assert_eq!(info.space_id, space(), "group id == space id (REQ-CRY-12)");
    assert_eq!(info.epoch, 0);
    assert_eq!(info.members.len(), 1);

    let mut bob_state = add(&mut alice, &mut alice_state, &bob);
    let a_info = alice
        .core
        .e2ee()
        .group_info(&alice_state, &alice.identity())
        .expect("a info");
    let b_info = bob
        .core
        .e2ee()
        .group_info(&bob_state, &bob.identity())
        .expect("b info");
    assert_eq!(a_info.epoch, 1);
    assert_eq!(b_info.epoch, 1);
    assert_eq!(
        a_info.members, b_info.members,
        "both agree on the member set"
    );

    let (id1, bytes1) = send_and_receive(
        &mut alice,
        &mut alice_state,
        &mut bob,
        &mut bob_state,
        "hi bob from alice",
    );
    let node1: WireNode = passband_proto::canonical_decode(&bytes1).expect("node");
    assert_eq!(node1.envelope.author, alice.principal.id);
    assert_eq!(id1, passband_proto::node_id(&node1.envelope));

    let (id2, bytes2) = send_and_receive(
        &mut bob,
        &mut bob_state,
        &mut alice,
        &mut alice_state,
        "hi alice from bob",
    );
    assert_ne!(id1, id2);
    assert_eq!(
        passband_proto::canonical_decode::<WireNode>(&bytes2)
            .expect("node")
            .envelope
            .author,
        bob.principal.id
    );

    // Removal: Bob's leaf leaves, and he learns it.
    let alice_identity = alice.identity();
    let rm = alice
        .core
        .e2ee()
        .remove_member(&alice_state, bob.principal.id, &alice_identity)
        .expect("stage remove");
    let rm_done = alice
        .core
        .e2ee()
        .commit_accepted(&rm.state, &alice_identity)
        .expect("merge");
    alice_state = rm_done.state;
    assert_eq!(rm_done.outcome.epoch, 2);
    let bob_identity = bob.identity();
    let bob_after = bob
        .core
        .e2ee()
        .process_commit(&bob_state, &rm.commit, &bob_identity, NOW)
        .expect("bob processes removal");
    assert!(bob_after.outcome.removed_self);
    bob_state = bob_after.state;
    // A removed device's state no longer restores (its leaf is gone).
    let gone = bob
        .core
        .e2ee()
        .group_info(&bob_state, &bob_identity)
        .expect_err("removed device cannot restore");
    assert!(
        matches!(
            gone,
            E2eeError::Crypto(CryptoError::Mls(MlsFault::StateCorrupt))
        ),
        "got {gone:?}"
    );

    // Restart: a fresh core on the same database restores Alice's state.
    let restarted = Device::open("alice-restart", Principal::new(0xa1), &all);
    let info = restarted
        .core
        .e2ee()
        .group_info(&alice_state, &restarted.identity())
        .expect("restore");
    assert_eq!(info.epoch, 2);
    assert_eq!(info.members.len(), 1, "bob gone after removal");
}

#[test]
fn core_e2ee_draft_never_enters_the_public_outbox_or_fts() {
    let alice_p = Principal::new(0xa1);
    let bob_p = Principal::new(0xb0);
    let all = [&alice_p, &bob_p];
    let mut alice = Device::open("leak-a", Principal::new(0xa1), &all);
    let bob = Device::open("leak-b", Principal::new(0xb0), &all);
    let alice_identity = alice.identity();
    let mut alice_state = alice
        .core
        .e2ee()
        .create_group(config(), &alice_identity)
        .expect("create");
    let mut bob_state = add(&mut alice, &mut alice_state, &bob);

    let secret = "the recovery phrase is amber harbour";
    let node = alice
        .core
        .e2ee_draft(Draft::text(space(), vec![], secret))
        .expect("draft");
    let encrypted = alice
        .core
        .e2ee()
        .encrypt(&alice_state, &node, &alice_identity)
        .expect("encrypt");
    assert!(
        !contains(&encrypted.envelope.ciphertext_bytes, secret.as_bytes()),
        "ciphertext must not contain the plaintext"
    );
    assert!(
        !contains(&encrypted.envelope.ciphertext_bytes, b"amber"),
        "nor any part of it"
    );

    // The public outbox has no row, and FTS has no row for the secret.
    let cache = SpaceCache::open(&alice.db_path()).expect("reopen");
    assert_eq!(cache.outbox_len().expect("outbox len"), 0);
    assert!(
        cache
            .search(space(), "amber", 10)
            .expect("search")
            .is_empty(),
        "an E2EE body must never reach the plaintext FTS index"
    );
    // `Core::enqueue` still refuses an E2EE space (public outbox is not the path).
    let err = alice
        .core
        .enqueue(Draft::text(space(), vec![], "plaintext must not leave"))
        .expect_err("enqueue refuses e2ee");
    assert!(
        matches!(err, CoreError::E2eeSpace(s) if s == space()),
        "got {err:?}"
    );

    // And Bob decrypts the exact secret: the round trip is real.
    let bob_identity = bob.identity();
    let decrypted = bob
        .core
        .e2ee()
        .decrypt(
            bob.core.cache(),
            &bob_state,
            encrypted.envelope.space_id,
            encrypted.envelope.epoch,
            &encrypted.envelope.ciphertext_bytes,
            &bob_identity,
        )
        .expect("decrypt");
    bob_state = decrypted.state;
    let received: WireNode = passband_proto::canonical_decode(&decrypted.bytes).expect("node");
    let payload = received.payload.as_deref().expect("payload");
    let payload: NodePayload = passband_proto::canonical_decode(payload).expect("payload");
    match payload {
        NodePayload::Message(message) => assert_eq!(message.body, secret),
        other => panic!("unexpected payload {other:?}"),
    }
    let _ = bob_state;
}

#[test]
fn history_flow_and_rejection_over_core_rust_api() {
    let alice_p = Principal::new(0xa1);
    let bob_p = Principal::new(0xb0);
    let carol_p = Principal::new(0xc0);
    let all = [&alice_p, &bob_p, &carol_p];
    let mut alice = Device::open("h-a", Principal::new(0xa1), &all);
    let mut bob = Device::open("h-b", Principal::new(0xb0), &all);
    let carol = Device::open("h-c", Principal::new(0xc0), &all);
    let alice_identity = alice.identity();
    let mut alice_state = alice
        .core
        .e2ee()
        .create_group(config(), &alice_identity)
        .expect("create");
    let mut bob_state = add(&mut alice, &mut alice_state, &bob);
    let (_, first) = send_and_receive(
        &mut alice,
        &mut alice_state,
        &mut bob,
        &mut bob_state,
        "the plan is on",
    );
    let (_, second) = send_and_receive(
        &mut bob,
        &mut bob_state,
        &mut alice,
        &mut alice_state,
        "bring snacks",
    );
    let _carol_state = add(&mut alice, &mut alice_state, &carol);
    assert_eq!(
        carol
            .core
            .e2ee()
            .group_info(&_carol_state, &carol.identity())
            .expect("carol info")
            .epoch,
        2
    );

    let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("recipient");
    let request = carol
        .core
        .e2ee()
        .sign_history_request(
            &carol.identity(),
            space(),
            SinceSpec::SinceMs(NOW - 1000),
            recipient.public().as_bytes(),
            NOW + 60,
        )
        .expect("sign request");
    let request_bytes = request.to_bytes();

    let approved = alice
        .core
        .e2ee()
        .approve_history_request(&alice_state, &alice.identity(), false, &request_bytes)
        .expect("approve");
    assert_eq!(approved, request);
    let sealed = alice
        .core
        .e2ee()
        .seal_history_bundle(
            &alice_state,
            &alice.identity(),
            false,
            &request_bytes,
            &[first.clone(), second.clone()],
        )
        .expect("seal");
    let bundle_bytes = carol
        .core
        .e2ee()
        .open_history_bundle_bytes(&sealed.ciphertext, &recipient, &request_bytes)
        .expect("open");
    let membership = passband_core::e2ee::membership_from_spans([
        (alice.principal.id, NOW - 10, None),
        (bob.principal.id, NOW - 10, None),
        (carol.principal.id, NOW + 50, None),
    ]);
    let nodes = carol
        .core
        .e2ee()
        .verify_history_bundle_bytes(carol.core.cache(), &bundle_bytes, &membership)
        .expect("verify");
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].bytes, first, "exact signed bytes");
    assert_eq!(nodes[1].bytes, second);

    // Tamper one byte of the declared NodeId of the second entry.
    let mut bundle = passband_crypto::HistoryBundle::from_bytes(&bundle_bytes).expect("bundle");
    let mut id = bundle.entries[1].node_id.0;
    id[0] ^= 1;
    bundle.entries[1].node_id = NodeId(id);
    let refused = carol
        .core
        .e2ee()
        .verify_history_bundle_bytes(carol.core.cache(), &bundle.to_bytes(), &membership)
        .expect_err("tampered");
    assert!(
        matches!(
            refused,
            E2eeError::Crypto(CryptoError::HistoryNodeRejected { index: 1, .. })
        ),
        "got {refused:?}"
    );
}

#[test]
fn typed_failures_over_core_rust_api() {
    let alice_p = Principal::new(0xa1);
    let bob_p = Principal::new(0xb0);
    let all = [&alice_p, &bob_p];
    let mut alice = Device::open("f-a", Principal::new(0xa1), &all);
    let bob = Device::open("f-b", Principal::new(0xb0), &all);
    let alice_identity = alice.identity();
    let alice_state = alice
        .core
        .e2ee()
        .create_group(config(), &alice_identity)
        .expect("create");

    // Unknown space is a typed E2ee error.
    let err = alice
        .core
        .e2ee_draft(Draft::text(SpaceId([0x44; 32]), vec![], "x"))
        .expect_err("unknown space");
    assert!(
        matches!(err, CoreError::E2ee(E2eeError::UnknownSpace(_))),
        "got {err:?}"
    );
    // A public space is refused for an E2EE draft.
    alice
        .core
        .register_space(SpaceConfig {
            space_id: PUBLIC_SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register public");
    let err = alice
        .core
        .e2ee_draft(Draft::text(PUBLIC_SPACE, vec![], "x"))
        .expect_err("public space");
    assert!(
        matches!(err, CoreError::E2ee(E2eeError::NotE2eeSpace(_))),
        "got {err:?}"
    );

    // NotAMember on removing someone with no leaf.
    let err = alice
        .core
        .e2ee()
        .remove_member(&alice_state, PrincipalId([0x77; 32]), &alice_identity)
        .expect_err("not a member");
    assert!(
        matches!(
            err,
            E2eeError::Crypto(CryptoError::Mls(MlsFault::NotAMember { .. }))
        ),
        "got {err:?}"
    );

    // WrongEpoch on a commit not for the current epoch.
    let bob_identity = bob.identity();
    let (kp_bytes, _pending) = bob.core.e2ee().new_key_package(&bob_identity).expect("kp");
    let staged = alice
        .core
        .e2ee()
        .add_member(&alice_state, &kp_bytes, &alice_identity, NOW)
        .expect("stage add");
    let stale = Commit {
        space_id: space(),
        epoch: staged.commit.epoch + 3,
        bytes: staged.commit.bytes.clone(),
    };
    let err = alice
        .core
        .e2ee()
        .process_commit(&alice_state, &stale, &alice_identity, NOW)
        .expect_err("wrong epoch");
    assert!(
        matches!(
            err,
            E2eeError::Crypto(CryptoError::Mls(MlsFault::WrongEpoch { .. }))
        ),
        "got {err:?}"
    );

    // State restored under another device is corrupt.
    let err = alice
        .core
        .e2ee()
        .group_info(&alice_state, &bob.identity())
        .expect_err("wrong device");
    assert!(
        matches!(
            err,
            E2eeError::Crypto(CryptoError::Mls(MlsFault::StateCorrupt))
        ),
        "got {err:?}"
    );

    // A relabelled key log is refused: principal disagrees with genesis.
    let bob2 = Principal::new(0xb0);
    let mut evidence: AuthorEvidence =
        passband_proto::canonical_decode(&bob2.evidence).expect("evidence");
    evidence.principal = PrincipalId([0xee; 32]);
    let raw = canonical_cbor(&evidence);
    let cache = SpaceCache::open_in_memory().expect("cache");
    let mut trust = E2ee::new();
    let err = trust
        .install_key_log(&cache, &raw)
        .expect_err("relabelled evidence");
    assert!(
        matches!(
            err,
            CoreError::E2ee(E2eeError::Crypto(CryptoError::WrongPrincipal { .. }))
        ),
        "got {err:?}"
    );

    // A device certificate that is not the certified one is refused, and a
    // seed that does not match the certified key is refused.
    let mut trust = E2ee::new();
    trust
        .install_key_log(&cache, &alice.principal.evidence)
        .expect("own log");
    let mut cert = alice.cert();
    cert.expires_at_ms = EXPIRES - 1;
    let err = trust
        .device_identity(&cert, alice.principal.seed)
        .expect_err("forged cert");
    assert!(
        matches!(err, E2eeError::DeviceCertMismatch { .. }),
        "got {err:?}"
    );
    let err = trust
        .device_identity(&alice.cert(), [0x11; 32])
        .expect_err("seed mismatch");
    assert!(
        matches!(
            err,
            E2eeError::Crypto(CryptoError::Mls(MlsFault::SecretKeyMismatch))
        ),
        "got {err:?}"
    );

    // An uncertified device is an UnknownDevice refusal.
    let stranger = Principal::new(0xcd);
    let err = trust
        .device_identity(&stranger.cert(), stranger.seed)
        .expect_err("unknown device");
    assert!(
        matches!(err, E2eeError::Crypto(CryptoError::UnknownDevice { .. })),
        "got {err:?}"
    );
}

#[test]
fn decrypt_refuses_a_relabelled_envelope_space_at_the_core_layer() {
    let alice_p = Principal::new(0xa1);
    let bob_p = Principal::new(0xb0);
    let all = [&alice_p, &bob_p];
    let mut alice = Device::open("space-a", Principal::new(0xa1), &all);
    let bob = Device::open("space-b", Principal::new(0xb0), &all);
    let alice_identity = alice.identity();
    let mut alice_state = alice
        .core
        .e2ee()
        .create_group(config(), &alice_identity)
        .expect("create");
    let mut bob_state = add(&mut alice, &mut alice_state, &bob);
    let node = alice
        .core
        .e2ee_draft(Draft::text(space(), vec![], "routed"))
        .expect("draft");
    let encrypted = alice
        .core
        .e2ee()
        .encrypt(&alice_state, &node, &alice_identity)
        .expect("encrypt");
    assert_eq!(encrypted.envelope.space_id, space());

    // A foreign space id in the envelope is GroupIdMismatch; the caller's
    // persisted state is unchanged and still decrypts the genuine envelope.
    let bob_identity = bob.identity();
    let refused = bob
        .core
        .e2ee()
        .decrypt(
            bob.core.cache(),
            &bob_state,
            SpaceId([0x77; 32]),
            encrypted.envelope.epoch,
            &encrypted.envelope.ciphertext_bytes,
            &bob_identity,
        )
        .expect_err("a relabelled space is refused");
    assert!(
        matches!(
            refused,
            E2eeError::Crypto(CryptoError::Mls(MlsFault::GroupIdMismatch))
        ),
        "got {refused:?}"
    );
    let ok = bob
        .core
        .e2ee()
        .decrypt(
            bob.core.cache(),
            &bob_state,
            space(),
            encrypted.envelope.epoch,
            &encrypted.envelope.ciphertext_bytes,
            &bob_identity,
        )
        .expect("the untouched state decrypts the genuine envelope");
    bob_state = ok.state;
    assert!(ok.entry.payload.as_deref().is_some());
    assert_eq!(ok.entry.parents.len(), 0);
    let _ = bob_state;
}

#[test]
fn e2ee_draft_refuses_unknown_parent_at_the_core_layer() {
    let alice_p = Principal::new(0xa1);
    let bob_p = Principal::new(0xb0);
    let all = [&alice_p, &bob_p];
    let alice = Device::open("parent-a", Principal::new(0xa1), &all);
    let err = {
        let mut core = Core::open(
            &alice.dir.join("fresh.sqlite"),
            std::sync::Arc::new(DeviceSigner {
                seed: alice.principal.seed,
                principal: alice.principal.id,
            }),
            std::sync::Arc::new(SigningEnv),
        )
        .expect("open");
        core.register_space(SpaceConfig {
            space_id: space(),
            visibility: SpaceVisibility::E2eePrivate,
        })
        .expect("register");
        core.install_key_log(&alice.principal.evidence)
            .expect("log");
        core.e2ee_draft(Draft::text(space(), vec![NodeId([0x11; 32])], "dangling"))
            .expect_err("dangling parent refused")
    };
    assert!(
        matches!(err, CoreError::InvalidDraft(ref message) if message.contains("parent")),
        "got {err:?}"
    );
}
