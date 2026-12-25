//! The RustCrypto-backed provider speaks the same X-Wing suite as upstream's
//! own X-Wing provider (RFC 002 §2.4).
//!
//! `src/mls/provider.rs` widens `openmls_rust_crypto`'s supported-suite list to
//! `0x004D`. That is a claim about interoperability, so it is checked against
//! the provider OpenMLS itself ships for the suite (`openmls_libcrux_crypto`,
//! a dev-dependency only): one device on each, in one group, with X-Wing
//! encapsulation crossing in both directions.
//!
//! - Welcome: encapsulated by RustCrypto `x-wing`, decapsulated by libcrux.
//! - Update path: encapsulated by libcrux, decapsulated by RustCrypto.

#![cfg(feature = "mls")]

mod mls_support;

use mls_support::{Dev, Devices, NOW, Room, default_config, space};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, LeafNodeParameters,
    MIXED_PLAINTEXT_WIRE_FORMAT_POLICY, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, StagedWelcome, WireFormatPolicy,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::types::SignatureScheme;
use passband_crypto::{
    Commit, KeyPackage, KeyPackageBytes, NodeVerifier, add_member, decrypt, encrypt,
};

const XWING: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

fn libcrux_identity(dev: &Dev) -> (SignatureKeyPair, CredentialWithKey) {
    let public = dev.identity.cert().device_ed25519.to_vec();
    let signer =
        SignatureKeyPair::from_raw(SignatureScheme::ED25519, dev.seed.to_vec(), public.clone());
    let mut identity = dev.principal().as_bytes().to_vec();
    identity.extend_from_slice(&dev.device_seq().to_be_bytes());
    let credential = CredentialWithKey {
        credential: BasicCredential::new(identity).into(),
        signature_key: public.into(),
    };
    (signer, credential)
}

// r[verify req-cry-03]
// r[verify req-cry-12]
#[test]
fn a_rustcrypto_device_and_a_libcrux_device_share_an_xwing_group() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let devices = Devices::of(&[&alice, &bob]);
    let mut room = Room::new(&alice, devices.clone(), &default_config());

    // Bob runs upstream's libcrux provider and raw OpenMLS.
    let crux = openmls_libcrux_crypto::Provider::default();
    let (bob_signer, bob_credential) = libcrux_identity(&bob);
    let bundle = openmls::prelude::KeyPackage::builder()
        .build(XWING, &crux, &bob_signer, bob_credential)
        .expect("libcrux builds an X-Wing key package");
    let kp_bytes = KeyPackageBytes(
        bundle
            .key_package()
            .tls_serialize_detached()
            .expect("serialize"),
    );

    // Our side verifies it like any other published package and adds bob.
    let kp = KeyPackage::verify(&kp_bytes, &devices, NOW).expect("libcrux key package verifies");
    let (commit, welcome) = add_member(&mut room.members[0], &kp).expect("stage add");
    room.sequence(0, &commit);

    // Welcome: X-Wing encapsulated by RustCrypto, opened by libcrux.
    let join = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let MlsMessageBodyIn::Welcome(inner) =
        MlsMessageIn::tls_deserialize_exact(welcome.bytes.as_slice())
            .expect("welcome bytes")
            .extract()
    else {
        panic!("not a welcome");
    };
    let mut bob_group = StagedWelcome::new_from_welcome(&crux, &join, inner, None)
        .expect("libcrux opens our X-Wing welcome")
        .into_group(&crux)
        .expect("join");
    assert_eq!(bob_group.ciphersuite(), XWING);
    assert_eq!(bob_group.group_id().as_slice(), space().as_bytes());
    assert_eq!(bob_group.epoch().as_u64(), room.epoch());

    // Our ciphertext opens on libcrux.
    let note = alice.message(NOW, vec![], b"hello from rustcrypto");
    let env = encrypt(&mut room.members[0], &note).expect("encrypt");
    let message = MlsMessageIn::tls_deserialize_exact(env.ciphertext_bytes.as_slice())
        .expect("bytes")
        .try_into_protocol_message()
        .expect("protocol message");
    let processed = bob_group
        .process_message(&crux, message)
        .expect("libcrux decrypts");
    let ProcessedMessageContent::ApplicationMessage(app) = processed.into_content() else {
        panic!("not an application message");
    };
    assert_eq!(app.into_bytes(), passband_proto::canonical_cbor(&note));

    // libcrux ciphertext opens on our side, inner signature verified.
    let reply = bob.message(NOW + 1, vec![], b"hello from libcrux");
    let out = bob_group
        .create_message(&crux, &bob_signer, &passband_proto::canonical_cbor(&reply))
        .expect("libcrux encrypts");
    let env = passband_crypto::CiphertextEnvelope {
        space_id: space(),
        topic_id: None,
        epoch: bob_group.epoch().as_u64(),
        ciphertext_bytes: out.tls_serialize_detached().expect("bytes"),
        sequence_no: Some(7),
    };
    let got = decrypt(&mut room.members[0], &env, &NodeVerifier::new(&devices))
        .expect("we decrypt libcrux's message");
    assert_eq!(got, reply);

    // Update path: X-Wing encapsulated by libcrux, opened by RustCrypto.
    let epoch = bob_group.epoch().as_u64();
    let update = bob_group
        .self_update(&crux, &bob_signer, LeafNodeParameters::default())
        .expect("libcrux self-update");
    let (commit_out, _, _) = update.into_contents();
    let commit = Commit {
        space_id: space(),
        epoch,
        bytes: commit_out.tls_serialize_detached().expect("bytes"),
    };
    bob_group.merge_pending_commit(&crux).expect("merge");
    let outcome = room.members[0]
        .process_commit(&commit, &devices, NOW)
        .expect("we open libcrux's X-Wing path secret");
    assert_eq!(outcome.epoch, bob_group.epoch().as_u64());

    // And the new epoch works both ways.
    let after = alice.message(NOW + 2, vec![], b"new epoch");
    let env = encrypt(&mut room.members[0], &after).expect("encrypt");
    let message = MlsMessageIn::tls_deserialize_exact(env.ciphertext_bytes.as_slice())
        .expect("bytes")
        .try_into_protocol_message()
        .expect("protocol message");
    assert!(matches!(
        bob_group
            .process_message(&crux, message)
            .expect("decrypt")
            .into_content(),
        ProcessedMessageContent::ApplicationMessage(_)
    ));
}

/// Alice on our API; bob on raw OpenMLS + libcrux, added and joined.
fn mixed_room(
    alice: &Dev,
    bob: &Dev,
    devices: &Devices,
    bob_wire: WireFormatPolicy,
) -> (
    Room,
    openmls_libcrux_crypto::Provider,
    openmls::prelude::MlsGroup,
    SignatureKeyPair,
) {
    let mut room = Room::new(alice, devices.clone(), &default_config());
    let crux = openmls_libcrux_crypto::Provider::default();
    let (signer, credential) = libcrux_identity(bob);
    let bundle = openmls::prelude::KeyPackage::builder()
        .build(XWING, &crux, &signer, credential)
        .expect("key package");
    let kp_bytes = KeyPackageBytes(
        bundle
            .key_package()
            .tls_serialize_detached()
            .expect("bytes"),
    );
    let kp = KeyPackage::verify(&kp_bytes, devices, NOW).expect("verify");
    let (commit, welcome) = add_member(&mut room.members[0], &kp).expect("stage");
    room.sequence(0, &commit);
    let join = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(bob_wire)
        .build();
    let MlsMessageBodyIn::Welcome(inner) =
        MlsMessageIn::tls_deserialize_exact(welcome.bytes.as_slice())
            .expect("bytes")
            .extract()
    else {
        panic!("not a welcome");
    };
    let group = StagedWelcome::new_from_welcome(&crux, &join, inner, None)
        .expect("welcome")
        .into_group(&crux)
        .expect("join");
    (room, crux, group, signer)
}

// r[verify req-cry-03]
#[test]
fn a_raw_client_cannot_misattribute_nodes_or_smuggle_in_uncertified_devices() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let mallory = Dev::new(0x66, 1);
    let devices = Devices::of(&[&alice, &bob]);
    let (mut room, crux, mut bob_group, bob_signer) =
        mixed_room(&alice, &bob, &devices, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY);

    // Bob relays a node alice really signed, as his own MLS message.
    let alices = alice.message(NOW, vec![], b"alice said this, not bob");
    let out = bob_group
        .create_message(&crux, &bob_signer, &passband_proto::canonical_cbor(&alices))
        .expect("raw client encrypts anything");
    let env = passband_crypto::CiphertextEnvelope {
        space_id: space(),
        topic_id: None,
        epoch: bob_group.epoch().as_u64(),
        ciphertext_bytes: out.tls_serialize_detached().expect("bytes"),
        sequence_no: None,
    };
    assert_eq!(
        decrypt(&mut room.members[0], &env, &NodeVerifier::new(&devices)).map(|_| ()),
        Err(passband_crypto::CryptoError::Mls(
            passband_crypto::MlsFault::NodeNotFromSender
        ))
    );

    // Bob commits an add of a device no key log certifies.
    let crux_m = openmls_libcrux_crypto::Provider::default();
    let (m_signer, m_credential) = libcrux_identity(&mallory);
    let m_kp = openmls::prelude::KeyPackage::builder()
        .build(XWING, &crux_m, &m_signer, m_credential)
        .expect("mallory's key package");
    let epoch = bob_group.epoch().as_u64();
    let (commit_out, _welcome, _info) = bob_group
        .add_members(&crux, &bob_signer, &[m_kp.key_package().clone()])
        .expect("raw client stages any add");
    let commit = Commit {
        space_id: space(),
        epoch,
        bytes: commit_out.tls_serialize_detached().expect("bytes"),
    };
    // Alice has her own commit staged for the same epoch when bob's arrives.
    let own = room.members[0].self_update().expect("alice stages");
    let before = room.members[0].epoch();
    assert_eq!(
        room.members[0].process_commit(&commit, &devices, NOW),
        Err(passband_crypto::CryptoError::UnknownDevice {
            principal: mallory.principal(),
            device_seq: 1
        })
    );
    assert_eq!(room.members[0].epoch(), before, "nothing was merged");
    assert_eq!(room.members[0].members().len(), 2);
    // The refused candidate did not destroy alice's staged commit: when the
    // Hub sequences hers, it still merges.
    assert!(room.members[0].has_pending_commit());
    assert_eq!(own.epoch, before);
    assert_eq!(room.members[0].commit_accepted(), Ok(before + 1));
}

// r[verify req-cry-03]
#[test]
fn a_public_handshake_message_is_refused_before_it_is_processed() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let devices = Devices::of(&[&alice, &bob]);
    // Bob's raw client sends handshake messages in the clear.
    let (mut room, crux, mut bob_group, bob_signer) =
        mixed_room(&alice, &bob, &devices, MIXED_PLAINTEXT_WIRE_FORMAT_POLICY);
    let epoch = bob_group.epoch().as_u64();
    let update = bob_group
        .self_update(&crux, &bob_signer, LeafNodeParameters::default())
        .expect("plaintext self-update");
    let (out, _, _) = update.into_contents();
    let commit = Commit {
        space_id: space(),
        epoch,
        bytes: out.tls_serialize_detached().expect("bytes"),
    };
    assert_eq!(
        room.members[0].process_commit(&commit, &devices, NOW),
        Err(passband_crypto::CryptoError::Mls(
            passband_crypto::MlsFault::NotPrivateMessage
        ))
    );
    assert_eq!(room.members[0].epoch(), epoch);
}

#[test]
fn only_the_xwing_suite_is_supported() {
    use openmls_traits::crypto::OpenMlsCrypto as _;
    let crypto = passband_crypto::PassbandCrypto::default();
    assert_eq!(crypto.supported_ciphersuites(), vec![XWING]);
    assert!(crypto.supports(XWING).is_ok());
    for classical in [
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
        Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
    ] {
        assert!(
            crypto.supports(classical).is_err(),
            "{classical:?} must not negotiate"
        );
    }

    // A key package for a classical suite (built on the libcrux provider) is
    // refused, so a peer cannot pull a group down to a classical KEM.
    let bob = Dev::new(0xb0, 1);
    let crux = openmls_libcrux_crypto::Provider::default();
    let (signer, credential) = libcrux_identity(&bob);
    let classical = openmls::prelude::KeyPackage::builder()
        .build(
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
            &crux,
            &signer,
            credential,
        )
        .expect("classical key package");
    let bytes = KeyPackageBytes(
        classical
            .key_package()
            .tls_serialize_detached()
            .expect("bytes"),
    );
    let refused = KeyPackage::verify(&bytes, &Devices::of(&[&bob]), NOW);
    assert!(
        matches!(
            refused,
            Err(passband_crypto::CryptoError::Mls(
                passband_crypto::MlsFault::InvalidKeyPackage
                    | passband_crypto::MlsFault::UnsupportedCiphersuite
            ))
        ),
        "{:?}",
        refused.map(|kp| kp.leaf())
    );
}
