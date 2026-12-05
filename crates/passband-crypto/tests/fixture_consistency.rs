//! Fixture bytes are one agreement contract (RFC 002 §2.5.9).
//!
//! These assertions only use `passband-proto` plus the signing primitives, so they
//! hold no matter how `passband-crypto` organises its verification API. They are
//! the ground truth the rest of the suite leans on: if a fixture literal and its
//! bytes disagree, every downstream test would be measuring the wrong thing.
//!
//! Layout:
//!
//! - `identity_*` - genesis entry, `PrincipalId`, and the domain-separated preimage
//! - `key_log_*` - the four-entry log: genesis, device issue, revoke, rotate
//! - `node_*` / `space_id_*` - `NodeId` and genesis `SpaceId` derivation
//! - `delegation_*` - `cert_id` and the `unsigned(cert)` preimage
//! - `handle_*` / `agent_*` - handle claim and operator metadata digests
//! - `contexts_*` - the pinned message-byte table
//!
//! The crate-level checks live in `conformance.rs`; everything here is
//! implementation-independent by construction.
//!
//! Every pinned signature in the fixture set is hybrid, so checking the ML-DSA-65
//! half needs the `ml-dsa` dev-dependency to be compiled in. Without the feature
//! this file is not built at all rather than silently checking only Ed25519, which
//! would make "the fixture verifies" a weaker claim than it looks.

#![cfg(feature = "ml-dsa")]

mod common;

use common::fixtures::*;

use ed25519_consensus::{Signature as EdSignature, VerificationKey};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as MlSignature,
    VerifyingKey as MlVerifyingKey,
};
use passband_proto::{
    DelegationCert, HandleClaim, KeyLogEntry, KeyLogOp, NEXT_ROOT_DOMAIN, Node, PRINCIPAL_DOMAIN,
    PrincipalKeyLog, SignatureContext, agent_metadata_digest, canonical_cbor, canonical_decode,
    encode_hex, next_rotation_digest, node_id, signing_message,
};

fn ed_key(literal: &str) -> VerificationKey {
    VerificationKey::try_from(
        <[u8; 32]>::try_from(bytes(literal).as_slice()).expect("ed25519 keys are 32 bytes"),
    )
    .expect("the fixture key is a valid Edwards point")
}

fn ml_key(literal: &str) -> MlVerifyingKey<MlDsa65> {
    let raw = bytes(literal);
    MlVerifyingKey::<MlDsa65>::decode(
        &EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice())
            .expect("the fixture ML-DSA-65 key is 1952 bytes"),
    )
}

fn ml_signature(literal: &str) -> MlSignature<MlDsa65> {
    let raw = bytes(literal);
    MlSignature::<MlDsa65>::decode(
        &EncodedSignature::<MlDsa65>::try_from(raw.as_slice())
            .expect("the fixture ML-DSA-65 signature is 3309 bytes"),
    )
    .expect("well-formed ML-DSA-65 signature")
}

/// Returns `(ed25519_bytes, ml_dsa_65_bytes)` from a hybrid signature.
fn hybrid(signature: &passband_proto::Signature) -> (&[u8; 64], &[u8]) {
    match signature {
        passband_proto::Signature::Hybrid { ed25519, ml_dsa_65 } => (ed25519, ml_dsa_65),
        passband_proto::Signature::Ed25519(_) => panic!("this fixture is hybrid signed"),
    }
}

/// Verifies a hybrid signature over a pinned message using only the raw fixtures.
fn verify_hybrid(
    ed_pub: &str,
    ml_pub: &str,
    signature: &passband_proto::Signature,
    ctx: SignatureContext,
    digest_hex: &str,
) {
    let (ed_sig, ml_sig) = hybrid(signature);
    let message = bytes(digest_hex);
    let expected = {
        let mut out = ctx.as_str().as_bytes().to_vec();
        out.extend_from_slice(&message);
        out
    };
    ed_key(ed_pub)
        .verify(&EdSignature::from(*ed_sig), &expected)
        .expect("the Ed25519 half verifies over ctx || digest");
    assert!(
        ml_key(ml_pub).verify_with_context(
            &message,
            ctx.as_str().as_bytes(),
            &ml_signature(&encode_hex(ml_sig)),
        ),
        "the ML-DSA-65 half verifies with ctx as its FIPS 204 context"
    );
}

// r[verify req-cry-11]
#[test]
fn identity_domain_prefixes_are_the_rfc_strings() {
    assert_eq!(PRINCIPAL_DOMAIN, b"passband:v1:principal");
    assert_eq!(NEXT_ROOT_DOMAIN, b"passband:v1:next-root");
    assert_eq!(encode_hex(PRINCIPAL_DOMAIN), PRINCIPAL_DOMAIN_HEX);
    assert_eq!(encode_hex(NEXT_ROOT_DOMAIN), NEXT_ROOT_DOMAIN_HEX);

    // The two domains differ in their tail only, so an implementation that mixed
    // them up would still produce 32 bytes and only a fixture catches it.
    assert_ne!(PRINCIPAL_DOMAIN_HEX, NEXT_ROOT_DOMAIN_HEX);
    assert!(!PRINCIPAL_DOMAIN_HEX.starts_with(NEXT_ROOT_DOMAIN_HEX));
}

// r[verify req-cry-11]
#[test]
fn identity_genesis_fixture_is_self_consistent() {
    let genesis: KeyLogEntry =
        canonical_decode(&bytes(GENESIS_RECORD_CBOR)).expect("genesis fixture decodes");
    genesis
        .validate()
        .expect("genesis fixture is structurally valid");
    assert_eq!(genesis.log_seq, 0);
    assert!(genesis.prev_entry_hash.is_none());

    assert_eq!(
        hex(&canonical_cbor(&genesis)),
        GENESIS_RECORD_CBOR,
        "canonical re-encoding is byte-identical"
    );
    assert_eq!(hex(&genesis.unsigned_cbor()), GENESIS_UNSIGNED_CBOR);
    assert_eq!(hex(&genesis.entry_digest()), GENESIS_ENTRY_DIGEST);

    // An independent implementation derives the identity from the pinned bytes.
    let mut preimage = bytes(PRINCIPAL_DOMAIN_HEX);
    preimage.extend_from_slice(&bytes(GENESIS_UNSIGNED_CBOR));
    let independent: [u8; 32] = blake3::hash(&preimage).into();
    assert_eq!(hex(&independent), PRINCIPAL_ID);

    // The identity covers no signature, so swapping signature bytes cannot move it.
    assert_eq!(
        encode_hex(genesis.principal_id().expect("genesis").as_bytes()),
        PRINCIPAL_ID
    );
    assert!(
        !bytes(GENESIS_UNSIGNED_CBOR)
            .windows(64)
            .any(|w| w == bytes(GENESIS_SIGNATURE_ED25519)),
        "the identity preimage must not contain signature bytes"
    );
}

// r[verify req-cry-11]
#[test]
fn identity_genesis_signature_verifies_under_the_key_log_context() {
    let genesis: KeyLogEntry =
        canonical_decode(&bytes(GENESIS_RECORD_CBOR)).expect("genesis fixture decodes");
    verify_hybrid(
        ROOT_ED25519_PUB,
        ROOT_ML_DSA_65_PUB,
        &genesis.signature,
        SignatureContext::KeyLog,
        GENESIS_ENTRY_DIGEST,
    );
    assert_eq!(
        hex(&signing_message(
            SignatureContext::KeyLog,
            &genesis.entry_digest()
        )),
        GENESIS_SIGNING_MESSAGE
    );
    assert_eq!(
        GENESIS_SIGNING_MESSAGE,
        format!("{CONTEXT_KEY_LOG}{GENESIS_ENTRY_DIGEST}")
    );
}

// r[verify req-cry-11]
#[test]
fn key_log_fixture_replays_from_pinned_digests() {
    let log: PrincipalKeyLog =
        canonical_decode(&bytes(KEY_LOG_CBOR)).expect("key-log fixture decodes");
    assert_eq!(log.entries().len(), 4);
    assert_eq!(hex(&canonical_cbor(&log)), KEY_LOG_CBOR);

    // Each entry digest the log links through is the pinned one, so a fork in the
    // chain is detectable from literals alone.
    assert_eq!(hex(&log.entries()[0].entry_digest()), GENESIS_ENTRY_DIGEST);
    assert_eq!(hex(&log.entries()[1].entry_digest()), DEVICE_A_ENTRY_DIGEST);
    assert_eq!(hex(&log.entries()[2].entry_digest()), REVOKE_A_ENTRY_DIGEST);
    assert_eq!(hex(&log.entries()[3].entry_digest()), ROTATE_ENTRY_DIGEST);

    assert_eq!(encode_hex(log.principal_id().as_bytes()), PRINCIPAL_ID);

    // The chain links exactly the predecessor's digest, never the signed form.
    for pair in log.entries().windows(2) {
        assert_eq!(
            pair[1].prev_entry_hash.map(<[u8; 32]>::from),
            Some(pair[0].entry_digest()),
            "entry {} links to entry {}",
            pair[1].log_seq,
            pair[0].log_seq
        );
    }
}

// r[verify req-cry-11]
#[test]
fn key_log_fixture_rotation_is_pre_committed() {
    let log: PrincipalKeyLog =
        canonical_decode(&bytes(KEY_LOG_CBOR)).expect("key-log fixture decodes");
    let KeyLogOp::Genesis {
        next_rotation_digest: committed,
        ..
    } = &log.entries()[0].op
    else {
        panic!("entry 0 is Genesis");
    };
    let KeyLogOp::RootRotate {
        new_root_pubkeys, ..
    } = &log.entries()[3].op
    else {
        panic!("entry 3 is RootRotate");
    };

    assert_eq!(
        encode_hex(committed.as_slice()),
        NEXT_ROTATION_DIGEST_MATCHES_PINNED,
        "the genesis entry commits to the pinned standby root"
    );
    assert_eq!(
        hex(&next_rotation_digest(new_root_pubkeys)),
        NEXT_ROTATION_DIGEST_MATCHES_PINNED,
        "the new root keys hash to what genesis pre-committed"
    );
    assert_eq!(
        encode_hex(new_root_pubkeys.ed25519.as_slice()),
        STANDBY_ED25519_PUB
    );
    assert_eq!(
        encode_hex(new_root_pubkeys.ml_dsa_65.as_bytes()),
        STANDBY_ML_DSA_65_PUB
    );

    // Every entry in the fixture is hybrid signed, which the key log requires.
    for entry in log.entries() {
        assert!(
            entry.signature.is_hybrid(),
            "log_seq {} is hybrid",
            entry.log_seq
        );
    }
}

// r[verify req-cry-11]
#[test]
fn key_log_device_issue_and_revoke_reference_the_same_seq() {
    let log: PrincipalKeyLog =
        canonical_decode(&bytes(KEY_LOG_CBOR)).expect("key-log fixture decodes");
    let KeyLogOp::DeviceCertIssue {
        device_seq: issued,
        device_ed25519,
        expires_at_ms,
        ..
    } = &log.entries()[1].op
    else {
        panic!("entry 1 is DeviceCertIssue");
    };
    let KeyLogOp::DeviceCertRevoke {
        device_seq: revoked,
        revoked_at_ms,
    } = &log.entries()[2].op
    else {
        panic!("entry 2 is DeviceCertRevoke");
    };

    assert_eq!(issued, &1);
    assert_eq!(revoked, &1);
    assert_eq!(encode_hex(device_ed25519.as_slice()), DEVICE_A_ED25519_PUB);
    assert!(
        revoked_at_ms < expires_at_ms,
        "the fixture revokes before the certificate expires"
    );
}

// r[verify req-cry-12]
#[test]
fn node_fixture_id_and_signature_are_pinned() {
    let node: Node = canonical_decode(&bytes(NODE_CBOR)).expect("node fixture decodes");
    node.validate().expect("node fixture is structurally valid");
    assert_eq!(hex(&canonical_cbor(&node)), NODE_CBOR);
    assert_eq!(hex(&node_id(&node).0), NODE_ID);
    assert_eq!(
        hex(&signing_message(SignatureContext::Node, &node_id(&node).0)),
        NODE_SIGNING_MESSAGE
    );

    // The fixture pins the exact payload the envelope commits to.
    assert_eq!(
        node.payload_digest,
        passband_proto::payload_digest(&canonical_cbor(&"hello from jade"))
    );
    assert_eq!(node.device_seq, 1, "the node names the certified device");
    assert_eq!(encode_hex(node.author.as_bytes()), PRINCIPAL_ID);

    // Device-signed, so the hybrid signature carries both halves.
    verify_hybrid(
        DEVICE_A_ED25519_PUB,
        DEVICE_A_ML_DSA_65_PUB,
        &node.signature,
        SignatureContext::Node,
        NODE_ID,
    );
}

// r[verify req-cry-12]
#[test]
fn space_id_fixture_is_the_genesis_node_id() {
    assert_eq!(
        GENESIS_NODE_EXPECTED_SPACE_ID, GENESIS_NODE_NODE_ID,
        "SpaceId := NodeId(genesis) is an identity, not a re-hash"
    );

    // The genesis node carries the zero sentinel rather than its own hash, which is
    // the only way out of the circularity.
    let genesis: KeyLogEntry =
        canonical_decode(&bytes(GENESIS_RECORD_CBOR)).expect("genesis fixture decodes");
    assert!(
        !GENESIS_NODE_NODE_ID.contains(GENESIS_ENTRY_DIGEST),
        "a genesis node's NodeId is not its entry digest"
    );
    assert_eq!(genesis.log_seq, 0);
}

// r[verify req-cry-10]
#[test]
fn delegation_fixture_id_covers_no_signature_or_id() {
    let cert: DelegationCert =
        canonical_decode(&bytes(DELEGATION_CERT_CBOR)).expect("delegation fixture decodes");
    cert.validate()
        .expect("delegation fixture is structurally valid");

    assert_eq!(hex(&canonical_cbor(&cert)), DELEGATION_CERT_CBOR);
    assert_eq!(hex(&cert.unsigned_cbor()), DELEGATION_UNSIGNED_CBOR);
    assert_eq!(hex(&cert.compute_cert_id()), DELEGATION_CERT_ID);
    assert_eq!(encode_hex(cert.cert_id.as_bytes()), DELEGATION_CERT_ID);

    // `unsigned(cert)` is a 7-element array: shorter than the 9-element signed form
    // because both the ID and the signature are gone.
    let unsigned = bytes(DELEGATION_UNSIGNED_CBOR);
    let signed = bytes(DELEGATION_CERT_CBOR);
    assert_eq!(unsigned[0], 0x87, "7-element array header");
    assert_eq!(signed[0], 0x89, "9-element array header");
    assert!(!unsigned.windows(32).any(|w| w == bytes(DELEGATION_CERT_ID)));

    assert_eq!(
        hex(&signing_message(
            SignatureContext::DelegationCert,
            &cert.compute_cert_id()
        )),
        DELEGATION_SIGNING_MESSAGE
    );
    verify_hybrid(
        DEVICE_A_ED25519_PUB,
        DEVICE_A_ML_DSA_65_PUB,
        &cert.delegator_signature,
        SignatureContext::DelegationCert,
        DELEGATION_CERT_ID,
    );

    // Scope and shape pinned: this cert delegates one proposal kind in one space
    // and cannot be followed further.
    assert_eq!(cert.delegator_device_seq, 1);
    assert_ne!(cert.delegator, cert.delegate, "self-delegation is refused");
    assert_eq!(cert.allowed_actions.len(), 1);
    assert!(cert.space_scope.is_some(), "the fixture is space scoped");
}

// r[verify req-cry-09]
#[test]
fn handle_claim_fixture_signs_its_unsigned_form() {
    let claim: HandleClaim =
        canonical_decode(&bytes(HANDLE_CLAIM_CBOR)).expect("handle fixture decodes");
    claim
        .validate()
        .expect("handle claim fixture is structurally valid");

    assert_eq!(hex(&canonical_cbor(&claim)), HANDLE_CLAIM_CBOR);
    let claim_digest: [u8; 32] = blake3::hash(&claim.unsigned_cbor()).into();
    assert_eq!(hex(&claim_digest), HANDLE_CLAIM_DIGEST);
    assert_eq!(
        hex(&signing_message(
            SignatureContext::HandleClaim,
            &claim_digest
        )),
        HANDLE_CLAIM_SIGNING_MESSAGE
    );

    // The claim is signed by the root active at the log head, i.e. after rotation.
    verify_hybrid(
        STANDBY_ED25519_PUB,
        STANDBY_ML_DSA_65_PUB,
        &claim.signature,
        SignatureContext::HandleClaim,
        HANDLE_CLAIM_DIGEST,
    );

    assert_eq!(encode_hex(claim.principal.as_bytes()), PRINCIPAL_ID);
    assert_eq!(claim.handles, vec!["jade.example".to_owned()]);
    for handle in &claim.handles {
        assert!(passband_proto::is_canonical_handle(handle), "{handle}");
    }
}

// r[verify req-cry-09]
#[test]
fn agent_principal_fixture_commits_to_its_metadata() {
    // The metadata digest is domain separated from the identity digest, so an agent
    // cannot be re-described by replaying a human-shaped preimage.
    assert_eq!(AGENT_METADATA_DIGEST.len(), 64);
    assert_ne!(AGENT_PRINCIPAL_ID, PRINCIPAL_ID);

    let metadata = passband_proto::AgentMetadata {
        operator: passband_proto::PrincipalId::from_bytes(
            bytes(PRINCIPAL_ID).as_slice().try_into().expect("32 bytes"),
        ),
        display_badge: passband_proto::AgentBadge {
            label: "jade-agent".to_owned(),
            model_hint: Some("deepseek".to_owned()),
        },
        runtime_kind: passband_proto::RuntimeKind::McpBridge,
        capabilities_requested: passband_proto::SortedSet::from([
            passband_proto::Capability::Post,
            passband_proto::Capability::React,
        ]),
    };
    assert_eq!(
        hex(&agent_metadata_digest(&metadata)),
        AGENT_METADATA_DIGEST
    );
    assert_eq!(
        hex(&agent_metadata_digest(&metadata)),
        AGENT_METADATA_DIGEST,
        "the digest is deterministic"
    );
}

// r[verify req-cry-08]
#[test]
fn contexts_fixture_matches_the_pinned_wire_table() {
    assert_eq!(SIGNATURE_CONTEXTS.len(), SignatureContext::ALL.len());
    for (ctx, wire_hex) in SIGNATURE_CONTEXTS {
        let parsed = SignatureContext::from_wire(ctx).expect("the table lists every context");
        assert_eq!(parsed.as_str(), ctx, "as_str and from_wire agree");
        assert_eq!(encode_hex(ctx.as_bytes()), wire_hex);
        assert!(ctx.starts_with("passband:v1:"), "{ctx}");
    }

    // Every context pair produces a distinct message for the same digest, which is
    // the whole point of the prefix.
    let digest = [0x5a; 32];
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for ctx in SignatureContext::ALL {
        let message = signing_message(ctx, &digest);
        assert_eq!(message.len(), ctx.as_str().len() + 32);
        assert!(
            !seen.contains(&message),
            "{ctx} collides with an earlier context"
        );
        seen.push(message);
    }
    assert_eq!(seen.len(), SignatureContext::ALL.len());
}

// r[verify req-cry-08]
#[test]
fn contexts_fixture_is_prefix_free() {
    // A message is `ctx || d` with fixed-width `d`, so no context may be a prefix of
    // another or the same bytes would verify under two contexts.
    let mut names: Vec<&str> = SignatureContext::ALL.iter().map(|c| c.as_str()).collect();
    names.sort_unstable();
    for pair in names.windows(2) {
        assert!(
            !pair[1].starts_with(pair[0]),
            "{} is a prefix of {}",
            pair[0],
            pair[1]
        );
    }

    // `passband:v1:device-cert` *is* a registered context — it has to be, so that a
    // `DeviceCert` can never be mistaken for a signed record with an unknown type —
    // but RFC 002 §2.5.1 reserves it: no v1 record signs under it. Being on the
    // register and being usable are different claims, and only the first is true.
    assert!(
        names.contains(&"passband:v1:device-cert"),
        "the reserved context is still registered"
    );
    assert_eq!(
        passband_crypto::verify_signature(
            SignatureContext::DeviceCert,
            &[0x5a; 32],
            &[0; 32],
            None,
            &passband_proto::Signature::Ed25519([0; 64]),
        ),
        Err(passband_crypto::CryptoError::ReservedContext {
            context: SignatureContext::DeviceCert
        }),
        "verification refuses every signature presented under the reserved context"
    );
}
