//! Verification from received wire bytes (RFC 001 §2.1).
//!
//! RFC 001 §2.1 is explicit that verifiers store and relay the bytes they
//! received and must not re-encode a decoded node, because re-encoding would
//! change the `NodeId` for any newer-protocol field.
//! [`NodeVerifier::verify_node`] works on a decoded struct;
//! [`NodeVerifier::verify_node_bytes`] hashes the received bytes with key `11`
//! spliced out. This test pins that they agree for canonically encoded nodes and
//! that each refuses the cases it must.

use passband_crypto::{
    CryptoError, DeviceRecord, NodeBytesError, NodeVerifier, Signature, SignatureContext, Signer,
    Verifier,
};
use passband_proto::{
    Node, NodeKind, PrincipalId, SignedObject, SpaceId, canonical_cbor, node_id, signing_message,
};

/// A signed node plus the device record that authorizes it.
fn signed_node(seed: u8) -> (Node, DeviceRecord) {
    let signing = ed25519_consensus::SigningKey::from([seed; 32]);
    let principal = PrincipalId::from_bytes([seed.wrapping_add(1); 32]);
    let device_seq = 3;
    let mut node = Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: SpaceId::from_bytes([0x81; 32]),
        parents: vec![],
        author: principal,
        device_seq,
        authored_at_ms: 1_234,
        kind: NodeKind::Message,
        target: None,
        payload_digest: [0x82; 32],
        payload_len: 0,
        client_nonce: [0x83; 16],
        signature: Signature::Ed25519([0; 64]),
    };
    let digest = node.signing_digest();
    node.signature = Signature::Ed25519(
        signing
            .sign(&signing_message(SignatureContext::Node, &digest))
            .to_bytes(),
    );

    let record = DeviceRecord {
        principal,
        device_seq,
        signer: Signer {
            ed25519: signing.verification_key().to_bytes(),
            ml_dsa_65: None,
        },
        expires_at_ms: i64::MAX,
        revoked_at_ms: None,
    };
    (node, record)
}

struct Table(DeviceRecord);

impl passband_crypto::DeviceResolver for Table {
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
        (self.0.principal == *principal && self.0.device_seq == device_seq).then(|| self.0.clone())
    }
}

// r[verify req-cry-01]
#[test]
fn struct_and_byte_paths_agree_on_canonically_encoded_nodes() {
    let (node, record) = signed_node(0x91);
    let table = Table(record);
    let verifier = NodeVerifier::new(&table);

    let bytes = canonical_cbor(&node);
    // The two preimages must be the same 32 bytes for a canonical encoding, or
    // one of the two paths is hashing the wrong thing.
    assert_eq!(node_id(&node), node_id_from_bytes(&bytes));

    assert_eq!(verifier.verify_node(&node), Ok(()));
    assert_eq!(
        verifier.verify_node_bytes(&bytes).expect("canonical bytes"),
        node
    );
}

// r[verify req-cry-01]
#[test]
fn mutated_bytes_are_refused() {
    let (node, record) = signed_node(0x92);
    let table = Table(record);
    let verifier = NodeVerifier::new(&table);
    let mut bytes = canonical_cbor(&node);

    // Flip a byte inside the payload digest: still decodable, no longer the
    // signed content. The last byte of an unsigned bstr is easy to reach; walk
    // backwards until a mutation decodes, so this does not depend on layout.
    let mut mutated = None;
    for index in (0..bytes.len()).rev() {
        let original = bytes[index];
        bytes[index] ^= 0x01;
        if let Ok(result) = verifier.verify_node_bytes(&bytes) {
            panic!("mutating byte {index} still verified as {result:?}");
        }
        if matches!(
            verifier.verify_node_bytes(&bytes),
            Err(NodeBytesError::Verify(_))
        ) {
            mutated = Some(index);
            break;
        }
        bytes[index] = original;
    }
    let index = mutated.expect("at least one mutation must decode and then fail verification");
    assert!(
        matches!(
            verifier.verify_node_bytes(&bytes),
            Err(NodeBytesError::Verify(CryptoError::InvalidEd25519Signature))
        ),
        "byte {index} mutated past the signature"
    );
}

// r[verify req-cry-01]
#[test]
fn garbage_and_truncated_bytes_are_decode_refusals() {
    let (_, record) = signed_node(0x93);
    let table = Table(record);
    let verifier = NodeVerifier::new(&table);

    for bad in [
        &b""[..],
        &b"\xa0"[..],     // empty map: no keys at all
        &b"\xff\xff"[..], // invalid CBOR
    ] {
        assert!(
            matches!(
                verifier.verify_node_bytes(bad),
                Err(NodeBytesError::Decode(_))
            ),
            "{bad:?} must be a decode refusal"
        );
    }

    // Truncating a valid node is also a decode refusal, never a panic.
    let (node, record) = signed_node(0x94);
    let table = Table(record);
    let verifier = NodeVerifier::new(&table);
    let bytes = canonical_cbor(&node);
    let truncated = &bytes[..bytes.len() - 1];
    assert!(matches!(
        verifier.verify_node_bytes(truncated),
        Err(NodeBytesError::Decode(_))
    ));
}

// r[verify req-cry-01]
#[test]
fn an_unsigned_device_is_still_an_authorization_refusal_on_the_byte_path() {
    let (node, record) = signed_node(0x95);
    let bytes = canonical_cbor(&node);

    // Empty resolver: the signature is fine, the device is not certified.
    struct Empty;
    impl passband_crypto::DeviceResolver for Empty {
        fn device(&self, _principal: &PrincipalId, _device_seq: u32) -> Option<DeviceRecord> {
            None
        }
    }

    assert!(matches!(
        NodeVerifier::new(&Empty).verify_node_bytes(&bytes),
        Err(NodeBytesError::Verify(CryptoError::UnknownDevice { .. }))
    ));

    // And with the right device it verifies, so the refusal above is the lookup.
    assert!(
        NodeVerifier::new(&Table(record))
            .verify_node_bytes(&bytes)
            .is_ok()
    );
}

/// `NodeId` from received bytes, computed independently of the proto helper so
/// the equality assertion above is a real cross-check.
fn node_id_from_bytes(bytes: &[u8]) -> passband_proto::NodeId {
    // The signed map has 11 or 12 entries, so its header is a single byte.
    let header = bytes[0];
    let count = usize::from(header & 0x1f);
    let mut decoder = minicbor::Decoder::new(bytes);
    decoder.map().expect("map header");
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let start = decoder.position();
        let key = decoder.u8().expect("integer key");
        decoder.skip().expect("value");
        entries.push((key, start, decoder.position()));
    }
    let &(_, sig_start, sig_end) = entries
        .iter()
        .find(|(key, ..)| *key == 11)
        .expect("signature key");

    let mut hasher = blake3::Hasher::new();
    hasher.update(&[header - 1]);
    hasher.update(&bytes[1..sig_start]);
    hasher.update(&bytes[sig_end..]);
    passband_proto::NodeId::from_bytes(*hasher.finalize().as_bytes())
}
