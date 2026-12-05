//! Shared fixtures for the MLS and history suites (RFC 002 §3).
//!
//! Every key comes from a fixed seed and every timestamp is a literal. OpenMLS
//! draws its own HPKE / ratchet randomness from the provider's RNG inside the
//! library; no assertion here depends on a random value, only on what decrypts,
//! what verifies, and which typed refusal comes back.

#![allow(dead_code)]

use std::collections::BTreeMap;

use minicbor::bytes::ByteArray;
use passband_crypto::{
    Ciphersuite, CryptoError, DeviceCert, DeviceIdentity, DeviceRecord, DeviceResolver, Group,
    MlsGroupConfig, Node, NodeKind, PrincipalId, RoomPolicy, RoomSecurityMode, Signature,
    SignedObject, Signer, SpaceId,
};
use passband_proto::{NodeId, WireNode, payload_digest};

/// The fixed "now" every check runs at.
pub const NOW: i64 = 1_760_000_000_000;
/// Every device certificate expires long after `NOW`.
pub const EXPIRES: i64 = 9_000_000_000_000;

/// The E2EE space under test.
pub fn space() -> SpaceId {
    SpaceId::from_bytes([0x5a; 32])
}

pub fn principal(byte: u8) -> PrincipalId {
    PrincipalId::from_bytes([byte; 32])
}

pub fn config(room_policy: RoomPolicy, security_mode: RoomSecurityMode) -> MlsGroupConfig {
    MlsGroupConfig {
        space_id: space(),
        ciphersuite: Ciphersuite::XWingChaCha20Poly1305Sha256Ed25519,
        room_policy,
        security_mode,
    }
}

pub fn default_config() -> MlsGroupConfig {
    config(
        RoomPolicy::AnyMember,
        RoomSecurityMode::VerifiableAuthorship,
    )
}

/// One certified device of one principal.
#[derive(Clone)]
pub struct Dev {
    pub identity: DeviceIdentity,
    pub seed: [u8; 32],
}

impl Dev {
    /// Device `device_seq` of principal `[who; 32]`, keyed from a fixed seed.
    pub fn new(who: u8, device_seq: u32) -> Self {
        let mut seed = [who; 32];
        seed[0] = u8::try_from(device_seq).expect("small device_seq");
        seed[31] = 0xd5;
        let public = ed25519_consensus::SigningKey::from(seed)
            .verification_key()
            .to_bytes();
        let cert = DeviceCert {
            principal: principal(who),
            device_seq,
            device_ed25519: ByteArray::from(public),
            device_ml_dsa_65: None,
            expires_at_ms: EXPIRES,
        };
        Self {
            identity: DeviceIdentity::new(cert, seed).expect("seed matches cert"),
            seed,
        }
    }

    pub fn principal(&self) -> PrincipalId {
        self.identity.principal()
    }

    pub fn device_seq(&self) -> u32 {
        self.identity.cert().device_seq
    }

    pub fn record(&self) -> DeviceRecord {
        DeviceRecord::from_cert(self.identity.cert())
    }

    /// A signed `Message` node in `space()` carrying `body` as its payload.
    pub fn message(&self, authored_at_ms: i64, parents: Vec<NodeId>, body: &[u8]) -> WireNode {
        let mut node = Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: space(),
            parents,
            author: self.principal(),
            device_seq: self.device_seq(),
            authored_at_ms,
            kind: NodeKind::Message,
            target: None,
            payload_digest: payload_digest(body),
            payload_len: u32::try_from(body.len()).expect("short body"),
            client_nonce: [self.seed[0]; 16],
            signature: Signature::Ed25519([0; 64]),
        };
        let message = node.signing_message();
        node.signature = Signature::Ed25519(
            ed25519_consensus::SigningKey::from(self.seed)
                .sign(&message)
                .to_bytes(),
        );
        WireNode {
            envelope: node,
            payload: Some(body.to_vec()),
        }
    }
}

/// The replayed device table every member checks leaves against.
#[derive(Default, Clone)]
pub struct Devices(BTreeMap<(PrincipalId, u32), DeviceRecord>);

impl Devices {
    pub fn of(devs: &[&Dev]) -> Self {
        let mut table = Self::default();
        for dev in devs {
            table.add(dev);
        }
        table
    }

    pub fn add(&mut self, dev: &Dev) {
        self.0
            .insert((dev.principal(), dev.device_seq()), dev.record());
    }

    pub fn insert(&mut self, record: DeviceRecord) {
        self.0.insert((record.principal, record.device_seq), record);
    }

    pub fn revoke(&mut self, dev: &Dev, revoked_at_ms: i64) {
        if let Some(record) = self.0.get_mut(&(dev.principal(), dev.device_seq())) {
            record.revoked_at_ms = Some(revoked_at_ms);
        }
    }
}

impl DeviceResolver for Devices {
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
        self.0.get(&(*principal, device_seq)).cloned()
    }
}

/// A record whose certified key is someone else's: used to prove a leaf's MLS
/// key must equal the certified one.
pub fn record_with_foreign_key(dev: &Dev, other: &Dev) -> DeviceRecord {
    DeviceRecord {
        principal: dev.principal(),
        device_seq: dev.device_seq(),
        signer: Signer {
            ed25519: *other.identity.cert().device_ed25519,
            ml_dsa_65: None,
        },
        expires_at_ms: EXPIRES,
        revoked_at_ms: None,
    }
}

/// A Hub-shaped harness: one commit per epoch, delivered to every other member
/// in sequence order.
pub struct Room {
    pub devices: Devices,
    pub members: Vec<Group>,
    /// Every commit the Hub has sequenced, in order.
    pub log: Vec<passband_crypto::Commit>,
}

impl Room {
    /// `creator` starts a group alone.
    pub fn new(creator: &Dev, devices: Devices, cfg: &MlsGroupConfig) -> Self {
        let group = passband_crypto::create_group(cfg, &creator.identity).expect("create group");
        Self {
            devices,
            members: vec![group],
            log: Vec::new(),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.members[0].epoch()
    }

    /// Member `by` adds `dev`; the Hub sequences it; everyone else applies it;
    /// the new device joins. Returns the new member's index.
    pub fn add(&mut self, by: usize, dev: &Dev) -> usize {
        let cfg = *self.members[by].config();
        let (kp_bytes, pending) = passband_crypto::new_key_package(&dev.identity).expect("kp");
        let kp = passband_crypto::KeyPackage::verify(&kp_bytes, &self.devices, NOW)
            .expect("published key package verifies");
        let (commit, welcome) =
            passband_crypto::add_member(&mut self.members[by], &kp).expect("stage add");
        self.sequence(by, &commit);
        let joined = passband_crypto::join_group(pending, &welcome, &cfg, &self.devices, NOW)
            .expect("join from welcome");
        assert_eq!(joined.epoch(), self.members[by].epoch());
        self.members.push(joined);
        self.members.len() - 1
    }

    /// The Hub accepted `commit` from member `by`: it merges its own, everyone
    /// else processes it, and every active member lands on the same epoch.
    pub fn sequence(&mut self, by: usize, commit: &passband_crypto::Commit) {
        let before = self.members[by].epoch();
        assert_eq!(
            commit.epoch, before,
            "a commit advances from the current epoch"
        );
        let after = self.members[by]
            .commit_accepted()
            .expect("merge own commit");
        assert_eq!(after, before + 1, "one commit = one epoch");
        for (i, member) in self.members.iter_mut().enumerate() {
            if i == by || !member.is_active() {
                continue;
            }
            let outcome = member
                .process_commit(commit, &self.devices, NOW)
                .expect("every member applies the sequenced commit");
            assert_eq!(outcome.epoch, after);
        }
        self.log.push(commit.clone());
    }

    /// Member `from` sends `node`; every other active member decrypts it.
    pub fn broadcast(&mut self, from: usize, node: &WireNode) -> Result<(), CryptoError> {
        let env = passband_crypto::encrypt(&mut self.members[from], node)?;
        let devices = self.devices.clone();
        let verifier = passband_crypto::NodeVerifier::new(&devices);
        for (i, member) in self.members.iter_mut().enumerate() {
            if i == from || !member.is_active() {
                continue;
            }
            let got = passband_crypto::decrypt(member, &env, &verifier)?;
            assert_eq!(&got, node, "member {i} decrypts exactly what was sent");
        }
        Ok(())
    }
}
