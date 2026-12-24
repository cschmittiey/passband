#![allow(dead_code)]

//! Real E2EE identity fixtures for core's tests (#168).
//!
//! Every caller gets a genuinely hybrid-signed `PrincipalKeyLog` (Ed25519 +
//! ML-DSA-65 root, certified Ed25519 device) and the canonical `AuthorEvidence`
//! CBOR a Hub serves. Nothing here is a stub: the log replays through
//! `passband-crypto` and the seed produces the certified key.

use ed25519_consensus::SigningKey;
use minicbor::bytes::ByteArray;
use ml_dsa::Keypair as _;
use passband_proto::{
    AuthorEvidence, KeyLogEntry, KeyLogOp, MlDsa65PublicKey, PrincipalId, PrincipalKeyLog,
    RootPubKeys, Signature, SignatureContext, SignedObject as _, canonical_cbor,
    next_rotation_digest, signing_message,
};

pub const NOW: i64 = 1_760_000_000_000;
pub const EXPIRES: i64 = 9_000_000_000_000;
pub const DEVICE_SEQ: u32 = 1;

fn hybrid_sign(entry: &mut KeyLogEntry, ed: &SigningKey, ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) {
    let digest = entry.signing_digest();
    entry.signature = Signature::Hybrid {
        ed25519: ed
            .sign(&signing_message(SignatureContext::KeyLog, &digest))
            .to_bytes(),
        ml_dsa_65: ml
            .expanded_key()
            .sign_deterministic(&digest, SignatureContext::KeyLog.as_str().as_bytes())
            .expect("short context")
            .encode()
            .to_vec(),
    };
}

/// One real device: its certified certificate, its Ed25519 seed, and the
/// replayed key log evidence that certifies it.
pub struct Principal {
    pub seed: [u8; 32],
    pub device: SigningKey,
    pub id: PrincipalId,
    pub evidence: Vec<u8>,
    pub expires_at_ms: i64,
}

impl Principal {
    pub fn new(seed: u8) -> Self {
        Self::with_expiry(seed, EXPIRES)
    }

    /// A principal whose certified device expires at `expires_at_ms`, for the
    /// expired-device refusal.
    pub fn with_expiry(seed: u8, expires_at_ms: i64) -> Self {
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
        let log = PrincipalKeyLog::new(vec![genesis, issue]).expect("well-formed log");
        let id = log.principal_id();
        let evidence = AuthorEvidence {
            principal: id,
            head_log_seq: 1,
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

    pub fn device_public(&self) -> [u8; 32] {
        self.device.verification_key().to_bytes()
    }

    /// The certified `DeviceCert` this fixture's key log issued.
    pub fn cert(&self) -> passband_proto::DeviceCert {
        passband_proto::DeviceCert {
            principal: self.id,
            device_seq: DEVICE_SEQ,
            device_ed25519: ByteArray::from(self.device_public()),
            device_ml_dsa_65: None,
            expires_at_ms: self.expires_at_ms,
        }
    }

    /// Writes this device's fields as raw files under `dir` (for the Swift
    /// smoke, which has no CBOR/tooling and only reads bytes).
    pub fn write_files(&self, dir: &std::path::Path, name: &str) -> std::io::Result<()> {
        std::fs::write(dir.join(format!("{name}.principal")), self.id.0)?;
        std::fs::write(dir.join(format!("{name}.pub")), self.device_public())?;
        std::fs::write(dir.join(format!("{name}.seed")), self.seed)?;
        std::fs::write(dir.join(format!("{name}.evidence")), &self.evidence)?;
        std::fs::write(
            dir.join(format!("{name}.expires")),
            self.expires_at_ms.to_be_bytes(),
        )?;
        Ok(())
    }
}
