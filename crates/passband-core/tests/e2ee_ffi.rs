//! Native E2EE rooms over the UniFFI surface (#168): a real MLS group
//! lifecycle and a real history catch-up, driven through the same functions the
//! generated Swift bindings call (`PassbandCore`'s `ffi_e2ee` exports), with
//! real hybrid-signed key logs and real Ed25519 device keys — no mocks standing
//! in for acceptance. `tests/e2ee.rs` drives the same acceptance through the
//! Rust-level `Core`/`E2ee` API, so both layers are covered.
//!
//! What a passing run proves:
//!
//! * group creation, invite/join, send/receive, removal, and restart across the
//!   FFI return typed values and agree on epochs;
//! * every leaf and every history request is checked against a replayed key
//!   log, so an uncertified device, an expired device, and a revoked device are
//!   refused with typed faults;
//! * history authorization honours room policy and security mode, a sealed
//!   bundle opens only for its own signed request and key, and a tampered node
//!   is rejected naming its `NodeId`;
//! * no plaintext reaches the public outbox, the cache's FTS index, or the
//!   ciphertext that leaves the device.
#![cfg(feature = "uniffi")]

mod common;

use common::SPACE as PUBLIC_SPACE;
use ed25519_consensus::SigningKey;
use minicbor::bytes::ByteArray;
use ml_dsa::Keypair as _;
use passband_core::SpaceCache;
use passband_core::ffi::{FfiError, FfiSigner, FfiVisibility, PassbandCore};
use passband_core::ffi_e2ee::{
    FfiCommit, FfiDeviceCert, FfiDeviceFault, FfiDeviceIdentity, FfiE2eeError, FfiHistoryNodeFault,
    FfiHistoryRefusal, FfiHistorySpan, FfiMlsFault, FfiMlsGroupConfig, FfiRoomPolicy,
    FfiRoomSecurityMode, FfiSinceSpec,
};
use passband_proto::{
    AuthorEvidence, KeyLogEntry, KeyLogOp, MlDsa65PublicKey, PrincipalId, PrincipalKeyLog,
    RootPubKeys, Signature, SignedObject as _, SpaceId, WireNode, canonical_cbor,
    next_rotation_digest,
};

const NOW: i64 = 1_760_000_000_000;
const EXPIRES: i64 = 9_000_000_000_000;
const DEVICE_SEQ: u32 = 1;

fn space() -> SpaceId {
    SpaceId([0x5a; 32])
}

fn config(room_policy: FfiRoomPolicy, security_mode: FfiRoomSecurityMode) -> FfiMlsGroupConfig {
    FfiMlsGroupConfig {
        space_id: space().0.to_vec(),
        room_policy,
        security_mode,
    }
}

fn default_config() -> FfiMlsGroupConfig {
    config(
        FfiRoomPolicy::AnyMember,
        FfiRoomSecurityMode::VerifiableAuthorship,
    )
}

// ---------------------------------------------------------------------------
// Real identities: hybrid root + certified Ed25519 device, replayed as evidence
// ---------------------------------------------------------------------------

fn hybrid_sign(entry: &mut KeyLogEntry, ed: &SigningKey, ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) {
    let digest = entry.signing_digest();
    entry.signature = Signature::Hybrid {
        ed25519: ed
            .sign(&passband_proto::signing_message(
                passband_proto::SignatureContext::KeyLog,
                &digest,
            ))
            .to_bytes(),
        ml_dsa_65: ml
            .expanded_key()
            .sign_deterministic(
                &digest,
                passband_proto::SignatureContext::KeyLog.as_str().as_bytes(),
            )
            .expect("short context")
            .encode()
            .to_vec(),
    };
}

#[derive(Clone)]
struct Principal {
    seed: [u8; 32],
    device: SigningKey,
    id: PrincipalId,
    evidence: Vec<u8>,
    expires_at_ms: i64,
}

impl Principal {
    fn new(seed: u8) -> Self {
        Self::build(seed, EXPIRES, None, false)
    }

    /// Same rooted principal as [`Principal::new`], with a key log that carries
    /// a shorter device lifetime (`expires_at_ms`), a `DeviceCertRevoke` at
    /// `log_seq` 2, or a second `DeviceCertIssue` (head 2) so the stale-head
    /// refusal has an older head to offer.
    fn build(seed: u8, expires_at_ms: i64, revoke_at_ms: Option<i64>, second_device: bool) -> Self {
        let device_seed = [seed.wrapping_mul(3).wrapping_add(1); 32];
        let device = SigningKey::from(device_seed);
        let root_ed = SigningKey::from([seed.wrapping_mul(5).wrapping_add(7); 32]);
        let root_ml =
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed.wrapping_add(9); 32].into());
        let root_pubkeys = RootPubKeys {
            ed25519: ByteArray::from(root_ed.verification_key().to_bytes()),
            ml_dsa_65: MlDsa65PublicKey::new(root_ml.verifying_key().encode().to_vec())
                .expect("1952-byte key"),
        };
        let mut genesis = KeyLogEntry {
            log_seq: 0,
            prev_entry_hash: None,
            op: KeyLogOp::Genesis {
                next_rotation_digest: ByteArray::from(next_rotation_digest(&root_pubkeys)),
                root_pubkeys,
                kind: passband_proto::PrincipalKind::Human,
                created_at_ms: NOW - 1000,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut genesis, &root_ed, &root_ml);
        let mut issue = KeyLogEntry {
            log_seq: 1,
            prev_entry_hash: Some(ByteArray::from(genesis.entry_digest())),
            op: KeyLogOp::DeviceCertIssue {
                device_seq: DEVICE_SEQ,
                device_ed25519: ByteArray::from(device.verification_key().to_bytes()),
                device_ml_dsa_65: None,
                expires_at_ms,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut issue, &root_ed, &root_ml);
        let mut entries = vec![genesis, issue];
        if let Some(revoked_at_ms) = revoke_at_ms {
            let previous = entries.last().expect("genesis + issue");
            let mut revoke = KeyLogEntry {
                log_seq: previous.log_seq + 1,
                prev_entry_hash: Some(ByteArray::from(previous.entry_digest())),
                op: KeyLogOp::DeviceCertRevoke {
                    device_seq: DEVICE_SEQ,
                    revoked_at_ms,
                },
                signature: Signature::Ed25519([0; 64]),
            };
            hybrid_sign(&mut revoke, &root_ed, &root_ml);
            entries.push(revoke);
        }
        if second_device {
            let previous = entries.last().expect("genesis + issue");
            let mut second = KeyLogEntry {
                log_seq: previous.log_seq + 1,
                prev_entry_hash: Some(ByteArray::from(previous.entry_digest())),
                op: KeyLogOp::DeviceCertIssue {
                    device_seq: DEVICE_SEQ + 1,
                    device_ed25519: ByteArray::from(
                        SigningKey::from([seed.wrapping_add(0x55); 32])
                            .verification_key()
                            .to_bytes(),
                    ),
                    device_ml_dsa_65: None,
                    expires_at_ms,
                },
                signature: Signature::Ed25519([0; 64]),
            };
            hybrid_sign(&mut second, &root_ed, &root_ml);
            entries.push(second);
        }
        let head_log_seq = entries.last().expect("non-empty").log_seq;
        let log = PrincipalKeyLog::new(entries).expect("well-formed log");
        let id = log.principal_id();
        let evidence = AuthorEvidence {
            principal: id,
            head_log_seq,
            entries: log.entries().to_vec(),
        };
        Self {
            seed: device_seed,
            device,
            id,
            evidence: canonical_cbor(&evidence),
            expires_at_ms,
        }
    }

    /// Two valid sibling branches at head 2 for the same principal rooted at
    /// `seed`: `revoke_device1` is `genesis, issue(1), revoke(1)`, and
    /// `issue_device2` is `genesis, issue(1), issue(2)`. They share the genesis
    /// and the first device, then diverge at `log_seq` 2 (RFC 002 §2.5.3 fork).
    fn sibling_branches(seed: u8, revoked_at_ms: i64) -> (Vec<u8>, Vec<u8>) {
        let revoking = Self::build(seed, EXPIRES, Some(revoked_at_ms), false);
        let issuing = Self::build(seed, EXPIRES, None, true);
        (revoking.evidence, issuing.evidence)
    }

    /// One branch at head 2 that rotates the root at `log_seq` 2 (signed by the
    /// pre-committed standby key, which is the same key pair the fixture's
    /// genesis committed to) plus a sibling that revokes device 1 at `log_seq`
    /// 2. RFC 002 §2.5.3: the branch carrying a valid RootRotate at or after
    /// the fork point wins.
    fn rotate_versus_revoke(seed: u8, revoked_at_ms: i64) -> (Vec<u8>, Vec<u8>) {
        let rotated = Principal::rotating_branch(seed, NOW - 500);
        let revoked = Principal::build(seed, EXPIRES, Some(revoked_at_ms), false);
        (rotated, revoked.evidence)
    }

    /// Two distinct valid RootRotate branches for the same principal (different
    /// `rotated_at_ms`, both signed by the pre-committed standby key). Both
    /// carry a valid rotation at the fork point, so RFC 002 §2.5.3 keeps the
    /// log frozen.
    fn two_rotating_branches(seed: u8) -> (Vec<u8>, Vec<u8>) {
        (
            Principal::rotating_branch(seed, NOW - 500),
            Principal::rotating_branch(seed, NOW - 400),
        )
    }

    /// The canonical `AuthorEvidence` of one branch that is `genesis, issue(1),
    /// RootRotate` at `log_seq` 2.
    fn rotating_branch(seed: u8, rotated_at_ms: i64) -> Vec<u8> {
        let device_seed = [seed.wrapping_mul(3).wrapping_add(1); 32];
        let device = SigningKey::from(device_seed);
        let root_ed = SigningKey::from([seed.wrapping_mul(5).wrapping_add(7); 32]);
        let root_ml =
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed.wrapping_add(9); 32].into());
        let root_pubkeys = RootPubKeys {
            ed25519: ByteArray::from(root_ed.verification_key().to_bytes()),
            ml_dsa_65: MlDsa65PublicKey::new(root_ml.verifying_key().encode().to_vec())
                .expect("1952-byte key"),
        };
        let mut genesis = KeyLogEntry {
            log_seq: 0,
            prev_entry_hash: None,
            op: KeyLogOp::Genesis {
                next_rotation_digest: ByteArray::from(next_rotation_digest(&root_pubkeys)),
                root_pubkeys: root_pubkeys.clone(),
                kind: passband_proto::PrincipalKind::Human,
                created_at_ms: NOW - 1000,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut genesis, &root_ed, &root_ml);
        let mut issue = KeyLogEntry {
            log_seq: 1,
            prev_entry_hash: Some(ByteArray::from(genesis.entry_digest())),
            op: KeyLogOp::DeviceCertIssue {
                device_seq: DEVICE_SEQ,
                device_ed25519: ByteArray::from(device.verification_key().to_bytes()),
                device_ml_dsa_65: None,
                expires_at_ms: EXPIRES,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut issue, &root_ed, &root_ml);
        let log = PrincipalKeyLog::new(vec![genesis.clone(), issue.clone()]).expect("prefix");
        let principal = log.principal_id();
        let mut rotate = KeyLogEntry {
            log_seq: 2,
            prev_entry_hash: Some(ByteArray::from(issue.entry_digest())),
            op: KeyLogOp::RootRotate {
                new_root_pubkeys: root_pubkeys.clone(),
                next_rotation_digest: ByteArray::from(next_rotation_digest(&root_pubkeys)),
                rotated_at_ms,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut rotate, &root_ed, &root_ml);
        let evidence = AuthorEvidence {
            principal,
            head_log_seq: 2,
            entries: vec![genesis, issue, rotate],
        };
        canonical_cbor(&evidence)
    }

    /// The device-1 branch of the fork and its head-1 prefix (genesis + issue).
    fn head1_prefix(seed: u8) -> Vec<u8> {
        let full = Self::build(seed, EXPIRES, None, true);
        let evidence: AuthorEvidence =
            passband_proto::canonical_decode(&full.evidence).expect("evidence");
        let prefix = AuthorEvidence {
            principal: evidence.principal,
            head_log_seq: 1,
            entries: evidence.entries[..2].to_vec(),
        };
        canonical_cbor(&prefix)
    }

    fn ffi_device(&self) -> FfiDeviceIdentity {
        FfiDeviceIdentity {
            cert: FfiDeviceCert {
                principal: self.id.0.to_vec(),
                device_seq: DEVICE_SEQ,
                device_ed25519: self.device.verification_key().to_bytes().to_vec(),
                device_ml_dsa_65: None,
                expires_at_ms: self.expires_at_ms,
            },
            ed25519_secret: self.seed.to_vec(),
        }
    }

    /// A `FfiSigner` that really signs with this device's Ed25519 key.
    fn signer(&self) -> std::sync::Arc<dyn FfiSigner> {
        std::sync::Arc::new(DeviceSigner {
            seed: self.seed,
            id: self.id,
        })
    }
}

struct DeviceSigner {
    seed: [u8; 32],
    id: PrincipalId,
}

impl FfiSigner for DeviceSigner {
    fn author(&self) -> Vec<u8> {
        self.id.0.to_vec()
    }
    fn device_seq(&self) -> u32 {
        DEVICE_SEQ
    }
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        Ok(SigningKey::from(self.seed)
            .sign(&message)
            .to_bytes()
            .to_vec())
    }
}

fn open_core(
    name: &str,
    principal: &Principal,
) -> (std::sync::Arc<PassbandCore>, std::path::PathBuf) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "passband-e2ee-{name}-{}-{NOW}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("core.sqlite");
    let core = PassbandCore::open(path.to_str().expect("utf8").to_owned(), principal.signer())
        .expect("open core");
    (core, path)
}

fn install(core: &PassbandCore, principal: &Principal) {
    core.install_key_log(principal.evidence.clone())
        .expect("install key log");
}

/// One device: its principal plus a `PassbandCore` opened with that device's
/// signer (a core is one device) and every principal's key log installed as
/// public evidence.
struct Dev {
    who: Principal,
    core: std::sync::Arc<PassbandCore>,
    _path: std::path::PathBuf,
}

impl Dev {
    fn open(name: &str, who: Principal, known: &[&Principal]) -> Self {
        let (core, path) = open_core(name, &who);
        core.register_space(space().0.to_vec(), FfiVisibility::E2eePrivate)
            .expect("register e2ee space");
        core.install_key_log(who.evidence.clone())
            .expect("install own log");
        for other in known {
            if other.id != who.id {
                core.install_key_log(other.evidence.clone())
                    .expect("install peer log");
            }
        }
        Self {
            who,
            core,
            _path: path,
        }
    }

    /// Reopens the same database as the same device, the way a relaunch does:
    /// nothing is reinstalled by hand, so the trust state has to come back
    /// from the cache on its own.
    fn reopen(&self) -> Self {
        Self {
            who: self.who.clone(),
            core: PassbandCore::open(
                self._path.to_str().expect("utf8").to_owned(),
                self.who.signer(),
            )
            .expect("reopen core"),
            _path: self._path.clone(),
        }
    }

    fn device(&self) -> FfiDeviceIdentity {
        self.who.ffi_device()
    }
}

/// Stages and sequences the `Add` of `joiner` by `adder`; returns the joiner's
/// group state.
fn add(adder: &Dev, adder_state: &mut Vec<u8>, joiner: &Dev, cfg: &FfiMlsGroupConfig) -> Vec<u8> {
    let kp = joiner
        .core
        .new_key_package(joiner.device())
        .expect("key package");
    let staged = adder
        .core
        .add_member(adder_state.clone(), kp.bytes, adder.device(), NOW)
        .expect("stage add");
    let merged = adder
        .core
        .commit_accepted(staged.state.clone(), adder.device())
        .expect("commit accepted");
    assert_eq!(merged.outcome.epoch, staged.commit.epoch + 1);
    *adder_state = merged.state;
    let joined = joiner
        .core
        .join_group(
            kp.pending_join,
            staged.welcome.bytes,
            cfg.clone(),
            joiner.device(),
            NOW,
        )
        .expect("join from welcome");
    assert_eq!(
        joined
            .invited_by
            .as_ref()
            .map(|leaf| leaf.principal.clone()),
        Some(adder.who.id.0.to_vec()),
        "the joiner learns who invited it, for the invite-authority check (#71)"
    );
    joined.state
}

/// `sender` sends one message; `receiver` decrypts it. Returns the node id
/// and the exact signed inner-node bytes.
fn send_and_receive(
    sender: &Dev,
    sender_state: &mut Vec<u8>,
    receiver: &Dev,
    receiver_state: &mut Vec<u8>,
    body: &str,
) -> (Vec<u8>, Vec<u8>) {
    let node = sender
        .core
        .e2ee_draft_text(space().0.to_vec(), vec![], body.to_owned())
        .expect("sign inner node");
    let encrypted = sender
        .core
        .encrypt_node(sender_state.clone(), node, sender.device())
        .expect("encrypt");
    *sender_state = encrypted.state;
    let decrypted = receiver
        .core
        .decrypt_message(
            receiver_state.clone(),
            encrypted.envelope,
            receiver.device(),
        )
        .expect("decrypt");
    *receiver_state = decrypted.state;
    (decrypted.node_id, decrypted.bytes)
}

// ---------------------------------------------------------------------------
// 1. Group lifecycle through the FFI
// ---------------------------------------------------------------------------

#[test]
fn group_create_invite_join_send_receive_remove_and_restart_through_bindings() {
    let alice = Principal::new(0xa1);
    let bob = Principal::new(0xb0);
    let carol = Principal::new(0xc0);
    let all = [&alice, &bob, &carol];
    let a = Dev::open("alice", Principal::new(0xa1), &all);
    let b = Dev::open("bob", Principal::new(0xb0), &all);
    let c = Dev::open("carol", Principal::new(0xc0), &all);
    // The `Dev` above each opened its own fresh copy of the same seed, so the
    // ids match while the cores are distinct devices. Use the ids from `a`.
    assert_eq!(a.who.id, alice.id);
    assert_eq!(b.who.id, bob.id);
    assert_eq!(c.who.id, carol.id);

    let mut alice_state = a
        .core
        .create_group(default_config(), a.device())
        .expect("create group");
    let info = a
        .core
        .group_info(alice_state.clone(), a.device())
        .expect("group info");
    assert_eq!(
        info.space_id,
        space().0.to_vec(),
        "group id is the space id"
    );
    assert_eq!(info.epoch, 0);
    assert_eq!(info.members.len(), 1);
    assert!(info.is_active && !info.has_pending_commit);
    assert!(info.invited_by.is_none(), "the creator was not invited");

    // Alice adds Bob; both end on epoch 1 and agree on members.
    let mut bob_state = add(&a, &mut alice_state, &b, &default_config());
    let info_a = a
        .core
        .group_info(alice_state.clone(), a.device())
        .expect("info a");
    let info_b = b
        .core
        .group_info(bob_state.clone(), b.device())
        .expect("info b");
    assert_eq!(info_a.epoch, 1);
    assert_eq!(info_b.epoch, 1);
    assert_eq!(info_a.members.len(), 2);
    assert_eq!(
        info_b.members, info_a.members,
        "both agree on the member set"
    );

    // Both directions, real bodies, author signature verified on receipt.
    let (id1, bytes1) = send_and_receive(
        &a,
        &mut alice_state,
        &b,
        &mut bob_state,
        "hi bob from alice",
    );
    let node1: WireNode = passband_proto::canonical_decode(&bytes1).expect("node");
    assert_eq!(node1.envelope.author, alice.id);
    assert!(node1.payload.is_some());
    assert_eq!(id1, passband_proto::node_id(&node1.envelope).0.to_vec());

    let (id2, bytes2) = send_and_receive(
        &b,
        &mut bob_state,
        &a,
        &mut alice_state,
        "hi alice from bob",
    );
    assert_ne!(id1, id2);
    let node2: WireNode = passband_proto::canonical_decode(&bytes2).expect("node");
    assert_eq!(node2.envelope.author, bob.id);

    // Alice removes Bob: every device of Bob's leaves at the next epoch.
    let staged = a
        .core
        .remove_member(alice_state.clone(), bob.id.0.to_vec(), a.device())
        .expect("stage remove");
    let removed = a
        .core
        .commit_accepted(staged.state.clone(), a.device())
        .expect("remove accepted");
    alice_state = removed.state;
    assert_eq!(removed.outcome.epoch, 2);
    let bob_after = b
        .core
        .process_commit(
            bob_state.clone(),
            FfiCommit {
                space_id: staged.commit.space_id.clone(),
                epoch: staged.commit.epoch,
                bytes: staged.commit.bytes.clone(),
            },
            b.device(),
            NOW,
        )
        .expect("bob processes his removal");
    assert!(bob_after.outcome.removed_self, "bob learns he was removed");
    bob_state = bob_after.state;
    // A removed device's leaf is gone from the tree, so its persisted state
    // does not reload: it cannot come back and cannot decrypt what follows.
    let gone = b
        .core
        .group_info(bob_state.clone(), b.device())
        .expect_err("a removed device's state is not restorable");
    assert!(
        matches!(
            gone,
            FfiE2eeError::Mls {
                fault: FfiMlsFault::StateCorrupt
            }
        ),
        "got {gone:?}"
    );

    // Restart Alice from her persisted bytes and keep going: add Carol.
    let alice_restart = Dev::open("alice-restart", Principal::new(0xa1), &all);
    let restored = alice_restart
        .core
        .group_info(alice_state.clone(), alice_restart.device())
        .expect("restore after restart");
    assert_eq!(restored.epoch, 2);
    assert_eq!(restored.members.len(), 1, "bob is gone after removal");
    let mut carol_state = add(&alice_restart, &mut alice_state, &c, &default_config());
    let carol_info = c
        .core
        .group_info(carol_state.clone(), c.device())
        .expect("carol info");
    assert_eq!(carol_info.epoch, 3);
    assert_eq!(carol_info.members.len(), 2);
    // Carol can read a message sent after she joined.
    let (_, bytes3) = send_and_receive(
        &alice_restart,
        &mut alice_state,
        &c,
        &mut carol_state,
        "welcome carol",
    );
    let node3: WireNode = passband_proto::canonical_decode(&bytes3).expect("node");
    assert_eq!(node3.envelope.author, alice.id);
}

// ---------------------------------------------------------------------------
// 2. No plaintext leakage
// ---------------------------------------------------------------------------

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn no_plaintext_leaks_into_outbox_fts_or_ciphertext() {
    let alice = Principal::new(0xa1);
    let bob = Principal::new(0xb0);
    let all = [&alice, &bob];
    let a = Dev::open("leak-a", Principal::new(0xa1), &all);
    let b = Dev::open("leak-b", Principal::new(0xb0), &all);
    // Register the space as E2EE so Core::enqueue refuses it and FTS skips it.
    a.core
        .register_space(space().0.to_vec(), FfiVisibility::E2eePrivate)
        .expect("register e2ee space");
    b.core
        .register_space(space().0.to_vec(), FfiVisibility::E2eePrivate)
        .expect("register e2ee space");
    let mut alice_state = a
        .core
        .create_group(default_config(), a.device())
        .expect("create");
    let mut bob_state = add(&a, &mut alice_state, &b, &default_config());

    let secret = "the recovery phrase is amber harbour";
    let url = "https://example.org/very-secret-path";
    let node_bytes = a
        .core
        .e2ee_draft_text(space().0.to_vec(), vec![], secret.to_owned())
        .expect("draft");
    let encrypted = a
        .core
        .encrypt_node(alice_state.clone(), node_bytes.clone(), a.device())
        .expect("encrypt");

    // The inner node itself is signed and author-attributed, and the plaintext
    // exists only in the caller's hands — never in the ciphertext.
    let node: WireNode = passband_proto::canonical_decode(&node_bytes).expect("node");
    assert_eq!(node.envelope.author, alice.id);
    assert!(!contains(&encrypted.envelope.ciphertext, secret.as_bytes()));
    assert!(!contains(&encrypted.envelope.ciphertext, url.as_bytes()));

    // The public outbox has no row for the E2EE space, and the cache's FTS
    // index has no row for the secret.
    let cache = SpaceCache::open(&a._path).expect("reopen");
    assert_eq!(cache.outbox_len().expect("outbox len"), 0);
    assert!(
        cache
            .search(space(), "amber", 10)
            .expect("search")
            .is_empty(),
        "an E2EE body must never reach the plaintext FTS index"
    );
    // And the decoded node decrypts for Bob, proving the round trip is real.
    let decrypted = b
        .core
        .decrypt_message(bob_state.clone(), encrypted.envelope.clone(), b.device())
        .expect("decrypt");
    bob_state = decrypted.state;
    let received: WireNode = passband_proto::canonical_decode(&decrypted.bytes).expect("node");
    assert_eq!(received.envelope.author, alice.id);
    assert!(contains(
        &passband_proto::canonical_cbor(&received),
        secret.as_bytes()
    ));
    let _ = bob_state;
}

#[test]
fn e2ee_draft_refuses_a_public_space() {
    let alice = Principal::new(0xa1);
    let (core, _path) = open_core("pubrefuse", &alice);
    install(&core, &alice);
    core.register_space(PUBLIC_SPACE.0.to_vec(), FfiVisibility::PublicSigned)
        .expect("register public");
    let err = core
        .e2ee_draft_text(PUBLIC_SPACE.0.to_vec(), vec![], "hello".to_owned())
        .expect_err("a public space is not E2EE");
    assert!(
        matches!(err, FfiE2eeError::NotE2eeSpace { .. }),
        "got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. History authorization, sealing, opening, verification, rejection
// ---------------------------------------------------------------------------

/// Alice talks with Bob, then Carol joins afterwards and cannot read the past.
struct HistoryScene {
    alice: Dev,
    bob: Dev,
    carol: Dev,
    alice_state: Vec<u8>,
    carol_state: Vec<u8>,
    /// The exact signed `WireNode` bytes of the two messages Carol missed.
    first: Vec<u8>,
    second: Vec<u8>,
}

fn history_scene(cfg: FfiMlsGroupConfig) -> HistoryScene {
    let alice = Principal::new(0xa1);
    let bob = Principal::new(0xb0);
    let carol = Principal::new(0xc0);
    let all = [&alice, &bob, &carol];
    let a = Dev::open("hist-a", Principal::new(0xa1), &all);
    let b = Dev::open("hist-b", Principal::new(0xb0), &all);
    let c = Dev::open("hist-c", Principal::new(0xc0), &all);
    a.core
        .register_space(space().0.to_vec(), FfiVisibility::E2eePrivate)
        .expect("register");
    let mut alice_state = a
        .core
        .create_group(cfg.clone(), a.device())
        .expect("create");
    let mut bob_state = add(&a, &mut alice_state, &b, &cfg);
    let (_, first) = send_and_receive(&a, &mut alice_state, &b, &mut bob_state, "the plan is on");
    let (_, second) = send_and_receive(&b, &mut bob_state, &a, &mut alice_state, "bring snacks");
    let carol_state = add(&a, &mut alice_state, &c, &cfg);
    let _ = bob_state;
    HistoryScene {
        alice: a,
        bob: b,
        carol: c,
        alice_state,
        carol_state,
        first,
        second,
    }
}

impl HistoryScene {
    fn membership(&self) -> Vec<FfiHistorySpan> {
        vec![
            FfiHistorySpan {
                principal: self.alice.who.id.0.to_vec(),
                joined_ms: NOW - 10,
                left_ms: None,
            },
            FfiHistorySpan {
                principal: self.bob.who.id.0.to_vec(),
                joined_ms: NOW - 10,
                left_ms: None,
            },
            FfiHistorySpan {
                principal: self.carol.who.id.0.to_vec(),
                joined_ms: NOW + 50,
                left_ms: None,
            },
        ]
    }

    /// Carol signs a request binding `recipient`'s key.
    fn request(&self, recipient: &passband_core::ffi_e2ee::FfiHistoryRecipient) -> Vec<u8> {
        self.carol
            .core
            .sign_history_request(
                self.carol.device(),
                space().0.to_vec(),
                FfiSinceSpec::SinceMs { ms: NOW - 1000 },
                recipient.public_key(),
                NOW + 60,
            )
            .expect("sign request")
    }
}

#[test]
fn history_authorization_seal_open_and_verify_through_bindings() {
    let s = history_scene(default_config());
    // Carol joined after the two messages: she cannot read the past epoch.
    assert_eq!(
        s.carol
            .core
            .group_info(s.carol_state.clone(), s.carol.device())
            .expect("carol info")
            .epoch,
        2
    );
    let recipient = s
        .alice
        .core
        .history_recipient(vec![0x42; 32])
        .expect("recipient");
    assert_eq!(
        recipient.public_key().len(),
        1216,
        "X-Wing public key width"
    );
    let request = s.request(&recipient);

    // Alice approves (the request is for this room, from Carol's live device,
    // and its signature verifies), then seals the exact bytes she holds.
    let approved = s
        .alice
        .core
        .approve_history_request(
            s.alice_state.clone(),
            s.alice.device(),
            false,
            request.clone(),
        )
        .expect("approve");
    assert_eq!(
        approved, request,
        "approval returns the same signed request"
    );
    let sealed = s
        .alice
        .core
        .seal_history_bundle(
            s.alice_state.clone(),
            s.alice.device(),
            false,
            request.clone(),
            vec![s.first.clone(), s.second.clone()],
        )
        .expect("seal");
    // The seal is to Carol's key: it opens with her recipient handle and the
    // exact request it answered, on any core that holds the handle.
    let bundle = s
        .carol
        .core
        .open_history_bundle(sealed.clone(), recipient.clone(), request.clone())
        .expect("open");
    let nodes = s
        .carol
        .core
        .verify_history_bundle(bundle, s.membership())
        .expect("verify");
    assert_eq!(nodes.len(), 2);
    assert_eq!(
        nodes[0].bytes, s.first,
        "exact signed bytes, never re-encoded"
    );
    assert_eq!(nodes[1].bytes, s.second);
    assert_eq!(
        nodes[0].node_id,
        passband_proto::node_id(
            &passband_proto::canonical_decode::<WireNode>(&s.first)
                .expect("node")
                .envelope
        )
        .0
        .to_vec()
    );

    // A different member's key does not open the same seal.
    let other_recipient = s
        .carol
        .core
        .history_recipient(vec![0x77; 32])
        .expect("recipient");
    let wrong_key = s
        .carol
        .core
        .open_history_bundle(sealed, other_recipient, request)
        .expect_err("other key must not open");
    assert!(
        matches!(wrong_key, FfiE2eeError::HistoryBundleUnreadable),
        "got {wrong_key:?}"
    );
}

#[test]
fn tampering_with_a_forwarded_node_is_rejected_naming_the_node() {
    let s = history_scene(default_config());
    let recipient = s
        .alice
        .core
        .history_recipient(vec![0x43; 32])
        .expect("recipient");
    let request = s.request(&recipient);
    let sealed = s
        .alice
        .core
        .seal_history_bundle(
            s.alice_state.clone(),
            s.alice.device(),
            false,
            request.clone(),
            vec![s.first.clone(), s.second.clone()],
        )
        .expect("seal");
    let bundle_bytes = s
        .carol
        .core
        .open_history_bundle(sealed, recipient.clone(), request)
        .expect("open");

    // Decode the plaintext bundle, flip one byte of the declared NodeId, and
    // re-encode canonically: the joiner must reject the entry naming it.
    let mut bundle = passband_crypto::HistoryBundle::from_bytes(&bundle_bytes).expect("bundle");
    let declared_id = bundle.entries[1].node_id;
    let mut id_bytes = declared_id.0;
    id_bytes[0] ^= 0x01;
    bundle.entries[1].node_id = passband_proto::NodeId(id_bytes);
    let tampered = bundle.to_bytes();

    let refused = s
        .carol
        .core
        .verify_history_bundle(tampered, s.membership())
        .expect_err("tampered node must be rejected");
    let computed_expected = passband_proto::node_id(
        &passband_proto::canonical_decode::<WireNode>(&s.second)
            .expect("node")
            .envelope,
    )
    .0
    .to_vec();
    match refused {
        FfiE2eeError::HistoryNodeRejected {
            index,
            node_id,
            fault: FfiHistoryNodeFault::IdMismatch { computed },
        } => {
            assert_eq!(index, 1, "the second entry was tampered with");
            assert_eq!(node_id, id_bytes.to_vec(), "names the entry it rejected");
            assert_eq!(computed, computed_expected, "names what the bytes hash to");
        },
        other => panic!("expected HistoryNodeRejected, got {other:?}"),
    }
}

#[test]
fn writing_another_space_into_a_bundle_is_rejected_before_sealing() {
    // A node for another space must be refused before the plaintext is sealed,
    // because once sealed the plaintext belongs to the joiner (RFC 002 §3.2.1).
    let s = history_scene(default_config());
    let recipient = s
        .alice
        .core
        .history_recipient(vec![0x48; 32])
        .expect("recipient");
    let request = s.request(&recipient);
    let foreign = common::node(
        vec![],
        passband_proto::NodeKind::Message,
        3,
        "elsewhere",
        NOW,
    );
    let refused = s
        .alice
        .core
        .seal_history_bundle(
            s.alice_state.clone(),
            s.alice.device(),
            false,
            request,
            vec![passband_proto::canonical_cbor(&foreign)],
        )
        .expect_err("node from another space");
    assert!(
        matches!(
            refused,
            FfiE2eeError::HistoryNodeRejected {
                fault: FfiHistoryNodeFault::WrongSpace,
                ..
            }
        ),
        "got {refused:?}"
    );
}

#[test]
fn history_policy_and_security_mode_refusals_are_typed() {
    // EphemeralDeniable refuses history outright, before reading the request.
    let s = history_scene(config(
        FfiRoomPolicy::AnyMember,
        FfiRoomSecurityMode::EphemeralDeniable,
    ));
    let recipient = s
        .alice
        .core
        .history_recipient(vec![0x44; 32])
        .expect("recipient");
    let request = s.request(&recipient);
    let refused = s
        .alice
        .core
        .approve_history_request(s.alice_state.clone(), s.alice.device(), false, request)
        .expect_err("ephemeral rooms refuse history");
    assert!(
        matches!(
            refused,
            FfiE2eeError::HistoryRefused {
                reason: FfiHistoryRefusal::EphemeralDeniable
            }
        ),
        "got {refused:?}"
    );

    // Disabled refuses too.
    let s = history_scene(config(
        FfiRoomPolicy::Disabled,
        FfiRoomSecurityMode::VerifiableAuthorship,
    ));
    let recipient = s
        .alice
        .core
        .history_recipient(vec![0x45; 32])
        .expect("recipient");
    let request = s.request(&recipient);
    let refused = s
        .alice
        .core
        .approve_history_request(s.alice_state.clone(), s.alice.device(), false, request)
        .expect_err("disabled policy refuses history");
    assert!(
        matches!(
            refused,
            FfiE2eeError::HistoryRefused {
                reason: FfiHistoryRefusal::PolicyDisabled
            }
        ),
        "got {refused:?}"
    );

    // StewardsOnly refuses a non-steward approver.
    let s = history_scene(config(
        FfiRoomPolicy::StewardsOnly,
        FfiRoomSecurityMode::VerifiableAuthorship,
    ));
    let recipient = s
        .alice
        .core
        .history_recipient(vec![0x46; 32])
        .expect("recipient");
    let request = s.request(&recipient);
    let refused = s
        .alice
        .core
        .approve_history_request(s.alice_state.clone(), s.alice.device(), false, request)
        .expect_err("only a steward may approve");
    assert!(
        matches!(
            refused,
            FfiE2eeError::HistoryRefused {
                reason: FfiHistoryRefusal::ApproverNotSteward
            }
        ),
        "got {refused:?}"
    );
}

#[test]
fn a_request_from_a_non_member_or_another_space_is_refused() {
    let s = history_scene(default_config());
    let recipient = s
        .alice
        .core
        .history_recipient(vec![0x49; 32])
        .expect("recipient");

    // A request naming another space is refused as WrongSpace.
    let other_space = SpaceId([0x77; 32]);
    let wrong_space_request = s
        .carol
        .core
        .sign_history_request(
            s.carol.device(),
            other_space.0.to_vec(),
            FfiSinceSpec::Last { n: 1 },
            recipient.public_key(),
            NOW + 60,
        )
        .expect("sign");
    let refused = s
        .alice
        .core
        .approve_history_request(
            s.alice_state.clone(),
            s.alice.device(),
            false,
            wrong_space_request,
        )
        .expect_err("request for another space");
    assert!(
        matches!(
            refused,
            FfiE2eeError::HistoryRefused {
                reason: FfiHistoryRefusal::WrongSpace
            }
        ),
        "got {refused:?}"
    );

    // An uninvited, unknown principal's request is refused as
    // RequesterNotMember, never as a policy or signature error.
    let stranger_principal = Principal::new(0xee);
    let stranger = Dev::open(
        "stranger",
        Principal::new(0xee),
        &[&s.alice.who, &s.bob.who, &s.carol.who, &stranger_principal],
    );
    s.alice
        .core
        .install_key_log(stranger_principal.evidence.clone())
        .expect("install stranger log on alice");
    let stranger_request = stranger
        .core
        .sign_history_request(
            stranger.device(),
            space().0.to_vec(),
            FfiSinceSpec::Last { n: 1 },
            recipient.public_key(),
            NOW + 60,
        )
        .expect("sign");
    let refused = s
        .alice
        .core
        .approve_history_request(
            s.alice_state.clone(),
            s.alice.device(),
            false,
            stranger_request,
        )
        .expect_err("requester holds no leaf");
    assert!(
        matches!(
            refused,
            FfiE2eeError::HistoryRefused {
                reason: FfiHistoryRefusal::RequesterNotMember
            }
        ),
        "got {refused:?}"
    );
}

// ---------------------------------------------------------------------------
// 4. Typed failure paths
// ---------------------------------------------------------------------------

#[test]
fn typed_failure_paths_are_refusals_not_strings() {
    let alice = Principal::new(0xa1);
    let bob = Principal::new(0xb0);
    let all = [&alice, &bob];
    let a = Dev::open("fail-a", Principal::new(0xa1), &all);
    let b = Dev::open("fail-b", Principal::new(0xb0), &all);

    let alice_state = a
        .core
        .create_group(default_config(), a.device())
        .expect("create");
    let mut other_cfg = default_config();
    other_cfg.space_id = SpaceId([0x99; 32]).0.to_vec();
    let other_state = a
        .core
        .create_group(other_cfg, a.device())
        .expect("create other");

    // GroupIdMismatch: a commit for another space is refused.
    let bob_kp = b.core.new_key_package(b.device()).expect("kp");
    let staged = a
        .core
        .add_member(alice_state.clone(), bob_kp.bytes.clone(), a.device(), NOW)
        .expect("stage add");
    let wrong_space = a
        .core
        .process_commit(
            other_state,
            FfiCommit {
                space_id: staged.commit.space_id.clone(),
                epoch: staged.commit.epoch,
                bytes: staged.commit.bytes.clone(),
            },
            a.device(),
            NOW,
        )
        .expect_err("commit for another space");
    assert!(
        matches!(
            wrong_space,
            FfiE2eeError::Mls {
                fault: FfiMlsFault::GroupIdMismatch
            }
        ),
        "got {wrong_space:?}"
    );

    // WrongEpoch: a stale commit label is refused and leaves state untouched.
    let wrong_epoch = a
        .core
        .process_commit(
            alice_state.clone(),
            FfiCommit {
                space_id: staged.commit.space_id.clone(),
                epoch: staged.commit.epoch + 5,
                bytes: staged.commit.bytes.clone(),
            },
            a.device(),
            NOW,
        )
        .expect_err("stale epoch");
    assert!(
        matches!(
            wrong_epoch,
            FfiE2eeError::Mls {
                fault: FfiMlsFault::WrongEpoch { .. }
            }
        ),
        "got {wrong_epoch:?}"
    );

    // Removing someone who is not a member is NotAMember.
    let not_member = a
        .core
        .remove_member(alice_state.clone(), [0x77; 32].to_vec(), a.device())
        .expect_err("not a member");
    assert!(
        matches!(
            not_member,
            FfiE2eeError::Mls {
                fault: FfiMlsFault::NotAMember { .. }
            }
        ),
        "got {not_member:?}"
    );

    // A tampered ciphertext does not decrypt.
    let node = a
        .core
        .e2ee_draft_text(space().0.to_vec(), vec![], "hi".to_owned())
        .expect("draft");
    let encrypted = a
        .core
        .encrypt_node(alice_state.clone(), node, a.device())
        .expect("encrypt");
    let mut torn = encrypted.envelope.clone();
    torn.ciphertext[0] ^= 0x01;
    let tampered = a
        .core
        .decrypt_message(alice_state.clone(), torn, a.device())
        .expect_err("tampered ciphertext");
    assert!(
        matches!(
            tampered,
            FfiE2eeError::Mls {
                fault: FfiMlsFault::DecryptFailed | FfiMlsFault::Malformed
            }
        ),
        "got {tampered:?}"
    );

    // State restored under another device is corrupt, not silently accepted.
    let wrong_device = a
        .core
        .group_info(alice_state.clone(), b.device())
        .expect_err("state belongs to another device");
    assert!(
        matches!(
            wrong_device,
            FfiE2eeError::Mls {
                fault: FfiMlsFault::StateCorrupt
            }
        ),
        "got {wrong_device:?}"
    );

    // A key log relabelled to another principal is refused against its genesis.
    let b2 = Principal::new(0xb0);
    let mut evidence: AuthorEvidence =
        passband_proto::canonical_decode(&b2.evidence).expect("evidence");
    evidence.principal = PrincipalId([0xee; 32]);
    let relabelled = a
        .core
        .install_key_log(canonical_cbor(&evidence))
        .expect_err("principal disagrees with genesis");
    assert!(
        matches!(relabelled, FfiE2eeError::Device { .. }),
        "got {relabelled:?}"
    );

    // A device whose seed does not match its certified key is refused.
    let bad_seed = FfiDeviceIdentity {
        cert: a.device().cert,
        ed25519_secret: [0x11; 32].to_vec(),
    };
    let mismatch = a
        .core
        .create_group(default_config(), bad_seed)
        .expect_err("seed does not match cert");
    assert!(
        matches!(
            mismatch,
            FfiE2eeError::Mls {
                fault: FfiMlsFault::SecretKeyMismatch
            }
        ),
        "got {mismatch:?}"
    );

    // A device the replayed key log never certified cannot act as a leaf.
    let uncertified = FfiDeviceIdentity {
        cert: FfiDeviceCert {
            principal: [0xcd; 32].to_vec(),
            device_seq: 1,
            device_ed25519: SigningKey::from([0xcd; 32])
                .verification_key()
                .to_bytes()
                .to_vec(),
            device_ml_dsa_65: None,
            expires_at_ms: EXPIRES,
        },
        ed25519_secret: [0xcd; 32].to_vec(),
    };
    let unknown = a
        .core
        .create_group(default_config(), uncertified)
        .expect_err("uncertified device");
    assert!(
        matches!(
            unknown,
            FfiE2eeError::Device {
                fault: passband_core::ffi_e2ee::FfiDeviceFault::UnknownDevice { .. }
            }
        ),
        "got {unknown:?}"
    );

    // A certificate that is not the one the key log issued is refused even
    // with a matching seed.
    let mut forged_cert = a.device();
    forged_cert.cert.expires_at_ms = EXPIRES - 1;
    let forged = a
        .core
        .create_group(default_config(), forged_cert)
        .expect_err("forged certificate");
    assert!(
        matches!(forged, FfiE2eeError::DeviceCertMismatch { .. }),
        "got {forged:?}"
    );

    // A history request whose recipient key is the wrong width is refused.
    let bad_key = a
        .core
        .sign_history_request(
            b.device(),
            space().0.to_vec(),
            FfiSinceSpec::Last { n: 1 },
            vec![0x11; 32],
            NOW,
        )
        .expect_err("bad x-wing key width");
    assert!(
        matches!(bad_key, FfiE2eeError::MalformedXWingKey),
        "got {bad_key:?}"
    );
}

// ---------------------------------------------------------------------------
// 5. Key-log trust state across restart, and device-lifetime refusals
// ---------------------------------------------------------------------------

#[test]
fn trust_state_survives_a_restart_without_reinstalling_logs() {
    let alice = Principal::new(0xa1);
    let bob = Principal::new(0xb0);
    let all = [&alice, &bob];
    let a = Dev::open("restart-a", Principal::new(0xa1), &all);
    let mut alice_state = a
        .core
        .create_group(default_config(), a.device())
        .expect("create");
    let b = Dev::open("restart-b", Principal::new(0xb0), &all);
    let bob_state = add(&a, &mut alice_state, &b, &default_config());
    let _ = bob_state;

    // A fresh core on the same database, with nothing installed by hand: the
    // key logs were persisted as public evidence and must be replayed back on
    // open, or the device could no longer prove it is certified.
    let reopened = a.reopen();
    assert_eq!(
        reopened
            .core
            .key_log_head(alice.id.0.to_vec())
            .expect("head"),
        Some(1),
        "the replayed head comes back from the cache"
    );
    assert_eq!(
        reopened.core.key_log_head(bob.id.0.to_vec()).expect("head"),
        Some(1)
    );
    let info = reopened
        .core
        .group_info(alice_state.clone(), reopened.device())
        .expect("group state still restores after relaunch");
    assert_eq!(info.epoch, 1);
    assert_eq!(info.members.len(), 2);

    // And the restored trust state can still certify this device for new work.
    let kp = reopened
        .core
        .new_key_package(reopened.device())
        .expect("key package after restart");
    assert!(!kp.bytes.is_empty());
}

#[test]
fn an_older_key_log_head_is_refused_and_never_rolls_back() {
    let alice = Principal::new(0xa1);
    // Head 2: genesis, DeviceCertIssue(1), DeviceCertIssue(2).
    let two = Principal::build(0xa1, EXPIRES, None, true);
    let (core, _path) = open_core("stale", &alice);
    let head = core.install_key_log(two.evidence.clone()).expect("head 2");
    assert_eq!(head.head_log_seq, 2);

    // Build the same principal's log as it stood at head 1 from the entries the
    // head-2 document already carries: a genuine older head, not a forgery.
    let full: AuthorEvidence = passband_proto::canonical_decode(&two.evidence).expect("evidence");
    let older = AuthorEvidence {
        principal: full.principal,
        head_log_seq: 1,
        entries: full.entries[..2].to_vec(),
    };
    let refused = core
        .install_key_log(canonical_cbor(&older))
        .expect_err("an older head must be refused");
    assert!(
        matches!(
            refused,
            FfiE2eeError::StaleKeyLog {
                held: 2,
                offered: 1,
                ..
            }
        ),
        "got {refused:?}"
    );
    assert_eq!(
        core.key_log_head(two.id.0.to_vec()).expect("head"),
        Some(2),
        "the refusal left the newer head in place"
    );
}

#[test]
fn expired_and_revoked_devices_are_refused_with_typed_faults() {
    // A device whose certificate expired long before the moment of use.
    let expired = Principal::build(0xe1, NOW - 1, None, false);
    let (core, _path) = open_core("expired", &expired);
    core.install_key_log(expired.evidence.clone()).expect("log");
    let kp = core.new_key_package(expired.ffi_device()).expect("kp");
    let refused = core
        .verify_key_package(kp.bytes.clone(), NOW)
        .expect_err("an expired device may not join");
    assert!(
        matches!(
            refused,
            FfiE2eeError::Device {
                fault: FfiDeviceFault::DeviceExpired { .. }
            }
        ),
        "got {refused:?}"
    );

    // A device revoked before the moment of use: forward-only, so at NOW it
    // cannot sign or join.
    let revoked = Principal::build(0xe2, EXPIRES, Some(NOW - 10), false);
    let (core, _path) = open_core("revoked", &revoked);
    core.install_key_log(revoked.evidence.clone()).expect("log");
    let kp = core.new_key_package(revoked.ffi_device()).expect("kp");
    let refused = core
        .verify_key_package(kp.bytes.clone(), NOW)
        .expect_err("a revoked device may not join");
    assert!(
        matches!(
            refused,
            FfiE2eeError::Device {
                fault: FfiDeviceFault::DeviceRevoked { .. }
            }
        ),
        "got {refused:?}"
    );

    // The same package verifies for a live device at the same instant, so the
    // refusals above are about device state, not malformed key packages.
    let live = Principal::new(0xe3);
    let (core, _path) = open_core("live", &live);
    core.install_key_log(live.evidence.clone()).expect("log");
    let kp = core.new_key_package(live.ffi_device()).expect("kp");
    let leaf = core
        .verify_key_package(kp.bytes, NOW)
        .expect("a live device's package verifies");
    assert_eq!(leaf.principal, live.id.0.to_vec());
    assert_eq!(leaf.device_seq, DEVICE_SEQ);
}

// ---------------------------------------------------------------------------
// 6. Key-log forks and cross-handle rollback (RFC 002 §2.5.3, review round 1)
// ---------------------------------------------------------------------------

#[test]
fn same_head_fork_is_resolved_by_the_rfc_not_by_arrival_order() {
    let base = Principal::new(0xa1);
    let (revoking, issuing) = Principal::sibling_branches(0xa1, NOW - 10);

    // Order 1: revoke(device 1) first, then the sibling that issues device 2.
    let (core_a, path_a) = open_core("fork-a", &base);
    let first = core_a
        .install_key_log(revoking.clone())
        .expect("first branch");
    assert_eq!(first.head_log_seq, 2);
    assert!(!first.frozen_at_fork, "one branch alone is not a fork");
    let second = core_a
        .install_key_log(issuing.clone())
        .expect("sibling branch");
    assert_eq!(
        second.head_log_seq, 1,
        "frozen before the fork at log_seq 2"
    );
    assert!(second.frozen_at_fork, "neither branch carries a RootRotate");
    assert_eq!(second.fork_log_seq, Some(2));
    assert_eq!(
        core_a.key_log_head(base.id.0.to_vec()).expect("head"),
        Some(1),
        "the frozen state stops at the last entry before the fork"
    );
    let fork = core_a
        .key_log_fork(base.id.0.to_vec())
        .expect("fork query")
        .expect("a fork is reported, not silently resolved");
    assert!(fork.frozen);
    assert_eq!(fork.at_seq, 2);

    // Order 2: the same two branches reversed must reach the same state.
    let (core_b, path_b) = open_core("fork-b", &base);
    let first = core_b.install_key_log(issuing).expect("first branch");
    assert_eq!(first.head_log_seq, 2);
    let second = core_b.install_key_log(revoking).expect("sibling branch");
    assert_eq!(second.head_log_seq, 1);
    assert_eq!(
        core_b.key_log_head(base.id.0.to_vec()).expect("head"),
        core_a.key_log_head(base.id.0.to_vec()).expect("head"),
        "arrival order must not choose the branch"
    );

    // A reopen replays the fork resolution from the stored branch set.
    for (core, path) in [(&core_a, &path_a), (&core_b, &path_b)] {
        let reopened = PassbandCore::open(path.to_str().expect("utf8").to_owned(), base.signer())
            .expect("reopen");
        assert_eq!(
            reopened.key_log_head(base.id.0.to_vec()).expect("head"),
            Some(1),
            "the frozen head survives a reopen"
        );
        let fork = reopened
            .key_log_fork(base.id.0.to_vec())
            .expect("fork")
            .expect("the fork is still reported after reopen");
        assert!(fork.frozen);
        assert_eq!(fork.at_seq, 2);
        let _ = core;
    }

    // A third branch that extends the fork with a RootRotate now resolves the
    // fork in favour of that branch (unique valid RootRotate at/after the fork).
    let (rotated, _revoked_sibling) = Principal::rotate_versus_revoke(0xa1, NOW - 10);
    let resolved = core_a.install_key_log(rotated).expect("Rotate branch");
    assert_eq!(resolved.head_log_seq, 2, "the rotated branch wins");
    assert!(
        !resolved.frozen_at_fork,
        "a unique RootRotate resolves the fork"
    );
    let fork = core_a
        .key_log_fork(base.id.0.to_vec())
        .expect("fork")
        .expect("the conflict stays visible");
    assert!(!fork.frozen);
    assert_eq!(fork.at_seq, 2);
}

#[test]
fn a_forked_log_with_a_unique_root_rotate_lets_that_branch_win() {
    let base = Principal::new(0xa1);
    let (rotated, revoked) = Principal::rotate_versus_revoke(0xa1, NOW - 10);

    // Either arrival order must pick the rotated branch.
    for order in [0, 1] {
        let (core, _) = open_core(&format!("rotate-{order}"), &base);
        let (first, second) = if order == 0 {
            (rotated.clone(), revoked.clone())
        } else {
            (revoked.clone(), rotated.clone())
        };
        core.install_key_log(first).expect("first branch");
        let resolved = core.install_key_log(second).expect("second branch");
        assert_eq!(
            resolved.head_log_seq, 2,
            "the branch with a valid RootRotate wins (order {order})"
        );
        assert!(!resolved.frozen_at_fork, "not frozen when a branch wins");
        // The winning branch rotated the root, so the log's active root is its
        // own (still the pre-committed standby key in this fixture).
        assert_eq!(
            core.key_log_head(base.id.0.to_vec()).expect("head"),
            Some(2)
        );
    }
}

#[test]
fn a_stale_second_handle_cannot_roll_the_durable_key_log_back() {
    let base = Principal::new(0xa1);
    let (revoking, issuing) = Principal::sibling_branches(0xa1, NOW - 10);
    let prefix = Principal::head1_prefix(0xa1);

    // Both handles open the same database at head 1 and load the same snapshot.
    let dir = std::env::temp_dir().join(format!(
        "passband-e2ee-rollback-{}-{NOW}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("core.sqlite");
    let path_str = path.to_str().expect("utf8").to_owned();
    let core_a = PassbandCore::open(path_str.clone(), base.signer()).expect("open A");
    let core_b = PassbandCore::open(path_str.clone(), base.signer()).expect("open B");
    // Both hold head 1 and the two valid sibling branches through their own
    // memory snapshots.
    core_a.install_key_log(prefix.clone()).expect("A head 1");
    core_b.install_key_log(prefix.clone()).expect("B head 1");
    core_a.install_key_log(revoking).expect("A head 2");

    // B still believes the head is 1; reinstalling head 1 must not overwrite
    // the newer durable evidence.
    let stale = core_b
        .install_key_log(prefix)
        .expect_err("an older prefix of the held chain is refused");
    assert!(
        matches!(
            stale,
            FfiE2eeError::StaleKeyLog { .. } | FfiE2eeError::Device { .. }
        ),
        "got {stale:?}"
    );
    let reopened = PassbandCore::open(path_str, base.signer()).expect("reopen");
    assert_eq!(
        reopened.key_log_head(base.id.0.to_vec()).expect("head"),
        Some(2),
        "the durable row stayed at head 2; a stale handle cannot roll it back"
    );
    // And B's own view did not roll back either.
    assert_eq!(
        core_b.key_log_head(base.id.0.to_vec()).expect("head"),
        Some(2),
        "B refreshed its view from the durable branch set"
    );
    let _ = issuing;
}

#[test]
fn key_log_fork_after_both_branches_carry_a_rotation_stays_frozen() {
    // Both branches rotate the root at the fork point: the standby key was
    // compromised too, so RFC 002 §2.5.3 keeps the log frozen at head 1.
    let base = Principal::new(0xa1);
    let (rotated_a, rotated_b) = Principal::two_rotating_branches(0xa1);
    let (core, path) = open_core("both-rotate", &base);
    core.install_key_log(rotated_a.clone())
        .expect("first rotation");
    let resolved = core.install_key_log(rotated_b).expect("second rotation");
    assert_eq!(
        resolved.head_log_seq, 1,
        "two valid rotations freeze at the entry before the fork"
    );
    assert!(resolved.frozen_at_fork);
    assert_eq!(resolved.fork_log_seq, Some(2));
    let fork = core
        .key_log_fork(base.id.0.to_vec())
        .expect("fork")
        .expect("a fork is reported");
    assert!(fork.frozen);
    assert_eq!(fork.at_seq, 2);

    // Repeating one of the frozen branches is an idempotent success, not a new
    // fork, and does not unfreeze or advance the head.
    let again = core.install_key_log(rotated_a).expect("repeat");
    assert_eq!(again.head_log_seq, 1);
    assert!(again.frozen_at_fork);

    // The frozen resolution comes back on reopen.
    let reopened =
        PassbandCore::open(path.to_str().expect("utf8").to_owned(), base.signer()).expect("reopen");
    assert_eq!(
        reopened.key_log_head(base.id.0.to_vec()).expect("head"),
        Some(1)
    );
    assert!(
        reopened
            .key_log_fork(base.id.0.to_vec())
            .expect("fork")
            .is_some_and(|fork| fork.frozen && fork.at_seq == 2)
    );
}

// ---------------------------------------------------------------------------
// 7. Round-1 fixes: envelope space validation, renderable projection,
//    EphemeralDeniable parse ordering, e2ee_draft parent validation
// ---------------------------------------------------------------------------

#[test]
fn decrypt_refuses_a_relabelled_or_malformed_envelope_space_without_touching_state() {
    let alice = Principal::new(0xa1);
    let bob = Principal::new(0xb0);
    let all = [&alice, &bob];
    let a = Dev::open("env-a", Principal::new(0xa1), &all);
    let b = Dev::open("env-b", Principal::new(0xb0), &all);
    let mut alice_state = a
        .core
        .create_group(default_config(), a.device())
        .expect("create");
    let bob_state = add(&a, &mut alice_state, &b, &default_config());

    let node = a
        .core
        .e2ee_draft_text(space().0.to_vec(), vec![], "routed by space".to_owned())
        .expect("draft");
    let encrypted = a
        .core
        .encrypt_node(alice_state.clone(), node, a.device())
        .expect("encrypt");
    assert_eq!(encrypted.envelope.space_id, space().0.to_vec());

    // A valid envelope whose space_id is changed to another space is refused as
    // GroupIdMismatch, not re-labelled into correctness.
    let mut relabelled = encrypted.envelope.clone();
    relabelled.space_id = vec![0x77; 32];
    let refused = b
        .core
        .decrypt_message(bob_state.clone(), relabelled, b.device())
        .expect_err("a foreign space_id is refused");
    assert!(
        matches!(
            refused,
            FfiE2eeError::Mls {
                fault: FfiMlsFault::GroupIdMismatch
            }
        ),
        "got {refused:?}"
    );

    // Empty or wrong-width space_id is malformed input, never accepted.
    for malformed in [Vec::new(), vec![0x5a; 31], vec![0x5a; 33]] {
        let mut torn = encrypted.envelope.clone();
        torn.space_id = malformed;
        let refused = b
            .core
            .decrypt_message(bob_state.clone(), torn, b.device())
            .expect_err("a malformed space_id is refused");
        assert!(
            matches!(refused, FfiE2eeError::InvalidInput { .. }),
            "got {refused:?}"
        );
    }

    // Every refusal left the caller's persisted state untouched: the same bytes
    // still decrypt the genuine envelope, and the body projects renderably.
    let ok = b
        .core
        .decrypt_message(bob_state, encrypted.envelope, b.device())
        .expect("the untouched state decrypts the genuine envelope");
    assert_eq!(ok.entry.text.as_deref(), Some("routed by space"));
}

#[test]
fn decrypted_and_forwarded_nodes_come_back_renderable_without_cbor() {
    // Live path: Bob receives Alice's exact body through FfiDecrypted.entry,
    // with author, id, parents, and plain text — no CBOR decoding in the shell.
    let alice = Principal::new(0xa1);
    let bob = Principal::new(0xb0);
    let all = [&alice, &bob];
    let a = Dev::open("proj-a", Principal::new(0xa1), &all);
    let b = Dev::open("proj-b", Principal::new(0xb0), &all);
    let mut alice_state = a
        .core
        .create_group(default_config(), a.device())
        .expect("create");
    let mut bob_state = add(&a, &mut alice_state, &b, &default_config());
    let first = a
        .core
        .e2ee_draft_text(space().0.to_vec(), vec![], "first body".to_owned())
        .expect("draft");
    let enc1 = a
        .core
        .encrypt_node(alice_state.clone(), first, a.device())
        .expect("encrypt");
    alice_state = enc1.state;
    let dec1 = b
        .core
        .decrypt_message(bob_state.clone(), enc1.envelope, b.device())
        .expect("decrypt");
    bob_state = dec1.state;
    assert_eq!(dec1.entry.text.as_deref(), Some("first body"));
    assert_eq!(dec1.entry.author, alice.id.0.to_vec());
    assert_eq!(dec1.entry.node_id, dec1.node_id);
    assert_eq!(dec1.entry.kind, passband_proto::NodeKind::Message as u16);
    assert!(dec1.entry.parents.is_empty());
    assert!(dec1.entry.payload_present);

    // A reply names the decrypted node as its parent (verified on this device).
    let reply = a
        .core
        .e2ee_draft_text(
            space().0.to_vec(),
            vec![dec1.node_id.clone()],
            "a reply".to_owned(),
        )
        .expect("reply to a verified parent");
    let enc2 = a
        .core
        .encrypt_node(alice_state.clone(), reply, a.device())
        .expect("encrypt reply");
    let dec2 = b
        .core
        .decrypt_message(bob_state, enc2.envelope, b.device())
        .expect("decrypt reply");
    assert_eq!(dec2.entry.text.as_deref(), Some("a reply"));
    assert_eq!(dec2.entry.parents, vec![dec1.node_id.clone()]);

    // History path: every verified bundle node projects its exact body too.
    let s = history_scene(default_config());
    let recipient = s
        .alice
        .core
        .history_recipient(vec![0x4a; 32])
        .expect("recipient");
    let request = s.request(&recipient);
    let sealed = s
        .alice
        .core
        .seal_history_bundle(
            s.alice_state.clone(),
            s.alice.device(),
            false,
            request.clone(),
            vec![s.first.clone(), s.second.clone()],
        )
        .expect("seal");
    let bundle = s
        .carol
        .core
        .open_history_bundle(sealed, recipient, request)
        .expect("open");
    let nodes = s
        .carol
        .core
        .verify_history_bundle(bundle, s.membership())
        .expect("verify");
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].entry.text.as_deref(), Some("the plan is on"));
    assert_eq!(nodes[1].entry.text.as_deref(), Some("bring snacks"));
    assert_eq!(nodes[0].entry.author, s.alice.who.id.0.to_vec());
    assert_eq!(nodes[1].entry.author, s.bob.who.id.0.to_vec());
    assert_eq!(nodes[0].entry.node_id, nodes[0].node_id);
}

#[test]
fn ephemeral_deniable_refuses_before_parsing_even_malformed_request_bytes() {
    // RFC 002 §3.2.1: the room refuses history before reading the request, so
    // malformed/empty bytes must still come back as EphemeralDeniable for both
    // approve and seal.
    let s = history_scene(config(
        FfiRoomPolicy::AnyMember,
        FfiRoomSecurityMode::EphemeralDeniable,
    ));
    for garbage in [Vec::new(), vec![0xff, 0x00], b"not cbor at all".to_vec()] {
        let approve_err = s
            .alice
            .core
            .approve_history_request(
                s.alice_state.clone(),
                s.alice.device(),
                false,
                garbage.clone(),
            )
            .expect_err("ephemeral approve refuses before parsing");
        assert!(
            matches!(
                approve_err,
                FfiE2eeError::HistoryRefused {
                    reason: FfiHistoryRefusal::EphemeralDeniable
                }
            ),
            "approve got {approve_err:?}"
        );
        let seal_err = s
            .alice
            .core
            .seal_history_bundle(
                s.alice_state.clone(),
                s.alice.device(),
                false,
                garbage,
                vec![s.first.clone()],
            )
            .expect_err("ephemeral seal refuses before parsing");
        assert!(
            matches!(
                seal_err,
                FfiE2eeError::HistoryRefused {
                    reason: FfiHistoryRefusal::EphemeralDeniable
                }
            ),
            "seal got {seal_err:?}"
        );
    }

    // The same ordering holds for a Disabled room: policy wins over parse errors.
    let s = history_scene(config(
        FfiRoomPolicy::Disabled,
        FfiRoomSecurityMode::VerifiableAuthorship,
    ));
    let refused = s
        .alice
        .core
        .approve_history_request(s.alice_state.clone(), s.alice.device(), false, Vec::new())
        .expect_err("disabled policy refuses before parsing");
    assert!(
        matches!(
            refused,
            FfiE2eeError::HistoryRefused {
                reason: FfiHistoryRefusal::PolicyDisabled
            }
        ),
        "got {refused:?}"
    );
}

#[test]
fn e2ee_draft_refuses_a_dangling_parent_until_it_is_verified() {
    let alice = Principal::new(0xa1);
    let bob = Principal::new(0xb0);
    let all = [&alice, &bob];
    let a = Dev::open("dangling-a", Principal::new(0xa1), &all);
    let b = Dev::open("dangling-b", Principal::new(0xb0), &all);
    let mut alice_state = a
        .core
        .create_group(default_config(), a.device())
        .expect("create");
    let mut bob_state = add(&a, &mut alice_state, &b, &default_config());

    // A parent this device has never seen in this E2EE Space is refused, the
    // same way `Core::enqueue` refuses an unknown parent.
    let unknown = vec![0x11; 32];
    let err = a
        .core
        .e2ee_draft_text(
            space().0.to_vec(),
            vec![unknown.clone()],
            "dangling".to_owned(),
        )
        .expect_err("a dangling parent is refused");
    assert!(
        matches!(err, FfiE2eeError::InvalidInput { ref message } if message.contains("parent")),
        "got {err:?}"
    );

    // Once Bob's device has verified that node (via decrypt), a reply to it
    // signs — and so does replying to a node this device authored itself.
    let root = a
        .core
        .e2ee_draft_text(space().0.to_vec(), vec![], "root body".to_owned())
        .expect("root draft");
    let enc = a
        .core
        .encrypt_node(alice_state.clone(), root, a.device())
        .expect("encrypt");
    alice_state = enc.state;
    let dec = b
        .core
        .decrypt_message(bob_state.clone(), enc.envelope, b.device())
        .expect("decrypt");
    bob_state = dec.state;

    // Bob can reply to the verified node.
    let bob_reply = b
        .core
        .e2ee_draft_text(
            space().0.to_vec(),
            vec![dec.node_id.clone()],
            "bob replies".to_owned(),
        )
        .expect("reply to a verified parent");
    let enc2 = b
        .core
        .encrypt_node(bob_state, bob_reply, b.device())
        .expect("encrypt bob reply");
    let dec2 = a
        .core
        .decrypt_message(alice_state, enc2.envelope, a.device())
        .expect("alice decrypts bob's reply");
    assert_eq!(dec2.entry.text.as_deref(), Some("bob replies"));

    // Alice's own signed root is known to Alice, so Alice may reply to it too.
    let alice_reply = a
        .core
        .e2ee_draft_text(
            space().0.to_vec(),
            vec![dec2.entry.parents[0].clone()],
            "alice replies".to_owned(),
        )
        .expect("reply to own signed node");
    assert!(!alice_reply.is_empty());
}
