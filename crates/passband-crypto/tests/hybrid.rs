//! The hybrid `Ed25519 + ML-DSA-65` slot (RFC 002 §2.4, §2.5.1).
//!
//! RFC 002 keeps per-node signatures Ed25519 today but reserves
//! `Signature::Hybrid` so a signer can add ML-DSA-65 without changing `Node`
//! framing. A hybrid signature is valid only when **both** halves verify over
//! the same digest under the same context, and a signer without an ML-DSA-65 key
//! cannot present one at all. There is no "trust the Ed25519 half" fallback: that
//! would silently drop the post-quantum property the hybrid slot exists for.

use passband_crypto::{CryptoError, Signature, SignatureContext, verify_signature};
use passband_proto::signing_message;

#[cfg(feature = "ml-dsa")]
mod enabled {
    use super::*;
    use ml_dsa::{Keypair, MlDsa65, SigningKey};
    use passband_crypto::{DeviceRecord, DeviceResolver, NodeVerifier, Signer, Verifier};
    use passband_proto::{PrincipalId, SignatureScheme, SignedObject};

    struct OneDevice(DeviceRecord);

    impl DeviceResolver for OneDevice {
        fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
            (self.0.principal == *principal && self.0.device_seq == device_seq)
                .then(|| self.0.clone())
        }
    }

    /// A real hybrid key pair plus the digest and signature a hybrid signer
    /// would produce for `ctx || d` (Ed25519) and `(d, ctx)` (ML-DSA-65).
    struct Hybrid {
        ed: ed25519_consensus::SigningKey,
        pq: SigningKey<MlDsa65>,
        digest: [u8; 32],
        context: SignatureContext,
    }

    impl Hybrid {
        fn new(ed_seed: u8, pq_seed: u8) -> Self {
            Self {
                ed: ed25519_consensus::SigningKey::from([ed_seed; 32]),
                pq: SigningKey::<MlDsa65>::from_seed(&[pq_seed; 32].into()),
                digest: [0x5c; 32],
                context: SignatureContext::Node,
            }
        }

        fn ed_key(&self) -> [u8; 32] {
            self.ed.verification_key().to_bytes()
        }

        fn pq_key(&self) -> Vec<u8> {
            self.pq.verifying_key().encode().to_vec()
        }

        fn sign(&self) -> Signature {
            let message = signing_message(self.context, &self.digest);
            let ml_dsa_65 = self
                .pq
                .expanded_key()
                .sign_deterministic(&self.digest, self.context.as_str().as_bytes())
                .expect("deterministic ML-DSA-65 signing")
                .encode()
                .to_vec();
            Signature::Hybrid {
                ed25519: self.ed.sign(&message).to_bytes(),
                ml_dsa_65,
            }
        }

        fn verify(&self, signature: &Signature, pq_key: Option<&[u8]>) -> Result<(), CryptoError> {
            verify_signature(
                self.context,
                &self.digest,
                &self.ed_key(),
                pq_key,
                signature,
            )
        }
    }

    #[test]
    fn a_complete_hybrid_signature_verifies() {
        let hybrid = Hybrid::new(0x21, 0x22);
        let signature = hybrid.sign();
        assert_eq!(signature.scheme(), SignatureScheme::Ed25519MlDsa65);
        assert_eq!(signature.signature_len(), 64 + 3309);

        let key = hybrid.pq_key();
        assert_eq!(hybrid.verify(&signature, Some(&key)), Ok(()));
    }

    #[test]
    fn a_hybrid_signer_without_an_ml_dsa_key_is_refused() {
        let hybrid = Hybrid::new(0x23, 0x24);
        assert_eq!(
            hybrid.verify(&hybrid.sign(), None),
            Err(CryptoError::MissingMlDsa65Key),
            "a hybrid signature from a signer with no ML-DSA-65 key must be refused"
        );
    }

    #[test]
    fn both_halves_are_load_bearing() {
        let hybrid = Hybrid::new(0x25, 0x26);
        let key = hybrid.pq_key();
        let valid = hybrid.sign();

        // Corrupt the Ed25519 half only: the ML-DSA-65 half still verifies, so a
        // verifier that only checked the post-quantum half would wrongly accept.
        let mut bad_ed = valid.clone();
        if let Signature::Hybrid { ed25519, .. } = &mut bad_ed {
            ed25519[0] ^= 1;
        }
        assert_eq!(
            hybrid.verify(&bad_ed, Some(&key)),
            Err(CryptoError::InvalidEd25519Signature)
        );

        // A hybrid signature whose halves were signed under *different* contexts
        // is the realistic confusion case: the Ed25519 half is a valid node
        // signature, the ML-DSA-65 half is a valid label signature.
        let mut signer = Hybrid::new(0x25, 0x26);
        let node_half = signer.sign();
        signer.context = SignatureContext::Label;
        let label_half = signer.sign();
        signer.context = SignatureContext::Node;

        let (ed_bytes, label_bytes) = match (node_half, label_half) {
            (Signature::Hybrid { ed25519, .. }, Signature::Hybrid { ml_dsa_65, .. }) => {
                (ed25519, ml_dsa_65)
            },
            _ => unreachable!("both are hybrid"),
        };
        let mixed = Signature::Hybrid {
            ed25519: ed_bytes,
            ml_dsa_65: label_bytes,
        };
        assert_eq!(
            hybrid.verify(&mixed, Some(&key)),
            Err(CryptoError::InvalidHybridSignature),
            "the ML-DSA-65 half must be bound to the same context"
        );

        // Malformed ML-DSA-65 halves are their own refusal, not a generic one.
        let mut short = valid.clone();
        if let Signature::Hybrid { ml_dsa_65, .. } = &mut short {
            ml_dsa_65.pop();
        }
        assert_eq!(
            hybrid.verify(&short, Some(&key)),
            Err(CryptoError::InvalidMlDsa65Signature)
        );
        let mut short_key = key.clone();
        short_key.pop();
        assert_eq!(
            hybrid.verify(&valid, Some(&short_key)),
            Err(CryptoError::InvalidMlDsa65Key)
        );
    }

    #[test]
    fn a_node_signed_hybrid_verifies_through_the_verifier_trait() {
        // The end-to-end path: a certified device with both keys, a node signed
        // with a hybrid signature, verified by `Verifier::verify_node`.
        let ed = ed25519_consensus::SigningKey::from([0x31; 32]);
        let pq = SigningKey::<MlDsa65>::from_seed(&[0x32; 32].into());
        let principal = PrincipalId::from_bytes([0x41; 32]);
        let device_seq = 4;
        let device = DeviceRecord {
            principal,
            device_seq,
            signer: Signer {
                ed25519: ed.verification_key().to_bytes(),
                ml_dsa_65: Some(pq.verifying_key().encode().to_vec()),
            },
            expires_at_ms: i64::MAX,
            revoked_at_ms: None,
        };

        let mut node = passband_proto::Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: passband_proto::SpaceId::from_bytes([0x12; 32]),
            parents: vec![],
            author: principal,
            device_seq,
            authored_at_ms: 1_700_000_000_000,
            kind: passband_proto::NodeKind::Post,
            target: None,
            payload_digest: [0x34; 32],
            payload_len: 5,
            client_nonce: [0x56; 16],
            signature: Signature::Ed25519([0; 64]),
        };

        let digest = node.signing_digest();
        let context = SignatureContext::Node;
        node.signature = Signature::Hybrid {
            ed25519: ed.sign(&signing_message(context, &digest)).to_bytes(),
            ml_dsa_65: pq
                .expanded_key()
                .sign_deterministic(&digest, context.as_str().as_bytes())
                .expect("ML-DSA-65 signing")
                .encode()
                .to_vec(),
        };

        let resolver = OneDevice(device.clone());
        assert_eq!(NodeVerifier::new(&resolver).verify_node(&node), Ok(()));

        // The same node against a device certificate that only carries Ed25519
        // must be refused, not downgraded.
        let ed_only = DeviceRecord {
            signer: Signer {
                ed25519: ed.verification_key().to_bytes(),
                ml_dsa_65: None,
            },
            ..device
        };
        let resolver = OneDevice(ed_only);
        assert_eq!(
            NodeVerifier::new(&resolver).verify_node(&node),
            Err(CryptoError::MissingMlDsa65Key)
        );
    }
}

/// The crate must compile and fail closed with `ml-dsa` off. Run with
/// `cargo test -p passband-crypto --no-default-features`.
#[cfg(not(feature = "ml-dsa"))]
mod disabled {
    use super::*;

    #[test]
    fn hybrid_signatures_are_unsupported_rather_than_skipped() {
        let ed = ed25519_consensus::SigningKey::from([0x41; 32]);
        let digest = [0x42; 32];
        let context = SignatureContext::Node;
        let signature = Signature::Hybrid {
            ed25519: ed.sign(&signing_message(context, &digest)).to_bytes(),
            ml_dsa_65: vec![0x43; 3309],
        };

        assert_eq!(
            verify_signature(
                context,
                &digest,
                &ed.verification_key().to_bytes(),
                Some(&[0x44; 1952]),
                &signature
            ),
            Err(CryptoError::MlDsaUnsupported),
            "with no ML-DSA-65 verifier the crate must refuse instead of skipping"
        );

        // Ed25519-only signatures still work: the feature gates the post-quantum
        // half, not the crate.
        let plain = Signature::Ed25519(ed.sign(&signing_message(context, &digest)).to_bytes());
        assert_eq!(
            verify_signature(
                context,
                &digest,
                &ed.verification_key().to_bytes(),
                None,
                &plain
            ),
            Ok(())
        );
    }
}
