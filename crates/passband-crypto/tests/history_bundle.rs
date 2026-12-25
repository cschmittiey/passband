//! Verifiable history catch-up (RFC 002 §3.2, §3.2.1): tamper rejection
//! (`REQ-CRY-04`) and the room rules that gate forwarding at all.

#![cfg(feature = "mls")]

mod mls_support;

use mls_support::{Dev, Devices, NOW, Room, config, default_config, principal, space};
use passband_crypto::{
    CryptoError, HistoryBundle, HistoryNodeFault, HistoryRecipientKey, HistoryRefusal,
    HistoryRequest, MembershipAt, NodeVerifier, RoomPolicy, RoomSecurityMode, RuleOneOnly,
    SignedHistoryRequest, SinceSpec, XWingPubKey, approve_history_request, open_history_bundle,
    seal_history_bundle, verify_history_bundle, verify_history_request,
};
use passband_proto::{NodeId, canonical_cbor, node_id};

struct Scene {
    room: Room,
    alice: Dev,
    bob: Dev,
    carol: Dev,
    /// The exact signed bytes of the conversation carol missed.
    history: Vec<Vec<u8>>,
    membership: MembershipAt,
}

/// Alice and bob talk; carol joins afterwards.
fn scene(cfg: &passband_crypto::MlsGroupConfig) -> Scene {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let carol = Dev::new(0xc0, 1);
    let mut room = Room::new(&alice, Devices::of(&[&alice, &bob, &carol]), cfg);
    room.add(0, &bob);
    let first = alice.message(NOW, vec![], b"the plan is on");
    let second = bob.message(NOW + 1, vec![node_id(&first.envelope)], b"bring snacks");
    let third = alice.message(
        NOW + 2,
        vec![node_id(&second.envelope)],
        b"https://example.org/map",
    );
    let history: Vec<Vec<u8>> = [&first, &second, &third]
        .iter()
        .map(|n| canonical_cbor(*n))
        .collect();
    room.add(0, &carol);
    let membership = MembershipAt::new()
        .with_span(alice.principal(), NOW - 10, None)
        .with_span(bob.principal(), NOW - 10, None)
        .with_span(carol.principal(), NOW + 50, None);
    Scene {
        room,
        alice,
        bob,
        carol,
        history,
        membership,
    }
}

fn request(carol: &Dev, recipient: &HistoryRecipientKey) -> SignedHistoryRequest {
    HistoryRequest {
        space_id: space(),
        since_ms_or_limit: SinceSpec::SinceMs(NOW - 1000),
        recipient_pub_key: recipient.public().clone(),
    }
    .sign(&carol.identity, NOW + 60)
}

fn opened(s: &Scene) -> HistoryBundle {
    let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("x-wing key");
    let req = request(&s.carol, &recipient);
    let approved =
        approve_history_request(&s.room.members[0], false, &req, &s.room.devices).expect("approve");
    let sealed = seal_history_bundle(&approved, &s.history).expect("seal");
    open_history_bundle(&sealed, &recipient, &req).expect("open")
}

// r[verify req-cry-04]
#[test]
fn a_joiner_catches_up_with_history_it_can_verify() {
    let s = scene(&default_config());
    let bundle = opened(&s);
    assert_eq!(bundle.entries.len(), 3);
    let verifier = NodeVerifier::new(&s.room.devices);
    let nodes = verify_history_bundle(&bundle, &s.membership, &verifier).expect("verifies");
    assert_eq!(nodes.len(), 3);
    assert_eq!(
        nodes[1].envelope.author,
        s.bob.principal(),
        "bob's own signature"
    );
    assert_eq!(
        nodes[2].payload.as_deref(),
        Some(&b"https://example.org/map"[..])
    );
    // The entries are the exact bytes the approver held, not a re-encoding.
    for (entry, original) in bundle.entries.iter().zip(&s.history) {
        assert_eq!(&entry.bytes, original);
    }
    let _ = &s.alice;
}

// r[verify req-cry-04]
#[test]
fn flipping_any_single_byte_of_any_forwarded_node_rejects_it_by_node_id() {
    let s = scene(&default_config());
    let bundle = opened(&s);
    let verifier = NodeVerifier::new(&s.room.devices);
    let mut cases = 0usize;
    for (index, entry) in bundle.entries.iter().enumerate() {
        // Every byte of the signed node bytes, and every byte of its declared id.
        for position in 0..entry.bytes.len() + 32 {
            for mask in [0x01u8, 0x80] {
                let mut tampered = bundle.clone();
                let target = &mut tampered.entries[index];
                if position < target.bytes.len() {
                    target.bytes[position] ^= mask;
                } else {
                    let mut id = *target.node_id.as_bytes();
                    id[position - target.bytes.len()] ^= mask;
                    target.node_id = NodeId::from_bytes(id);
                }
                let declared = tampered.entries[index].node_id;
                match verify_history_bundle(&tampered, &s.membership, &verifier) {
                    Err(CryptoError::HistoryNodeRejected {
                        index: got,
                        node_id,
                        fault,
                    }) => {
                        assert_eq!(
                            got as usize, index,
                            "byte {position} blamed the wrong entry"
                        );
                        assert_eq!(node_id, declared, "the error names the offending node");
                        // The fault is the right family for where the byte sits.
                        assert!(matches!(
                            fault,
                            HistoryNodeFault::Decode
                                | HistoryNodeFault::IdMismatch { .. }
                                | HistoryNodeFault::SignatureInvalid
                        ));
                    },
                    other => panic!(
                        "entry {index} byte {position} mask {mask:#x} was not rejected: {other:?}"
                    ),
                }
                cases += 1;
            }
        }
    }
    assert!(cases > 600, "the sweep covered every byte ({cases} cases)");
}

// r[verify req-cry-04]
#[test]
fn each_kind_of_tamper_gets_its_own_refusal() {
    let s = scene(&default_config());
    let bundle = opened(&s);
    let verifier = NodeVerifier::new(&s.room.devices);
    let reject = |b: &HistoryBundle, m: &MembershipAt| match verify_history_bundle(b, m, &verifier)
    {
        Err(CryptoError::HistoryNodeRejected { fault, .. }) => fault,
        other => panic!("expected a node rejection, got {other:?}"),
    };

    // A byte inside the signature: decodes, hashes the same, does not verify.
    let mut sig = bundle.clone();
    let len = sig.entries[1].bytes.len();
    let sig_at = sig.entries[1]
        .bytes
        .windows(64)
        .position(|w| w == signature_bytes(&s.history[1]))
        .expect("signature bytes are in the node");
    sig.entries[1].bytes[sig_at + 10] ^= 1;
    assert_eq!(sig.entries[1].bytes.len(), len);
    assert_eq!(
        reject(&sig, &s.membership),
        HistoryNodeFault::SignatureInvalid
    );

    // A byte inside the payload: `WireNode` decoding checks the digest, so this
    // is a decode refusal (the payload is not part of the `NodeId` preimage).
    let mut body = bundle.clone();
    let last = body.entries[2].bytes.len() - 1;
    body.entries[2].bytes[last] ^= 1;
    assert_eq!(reject(&body, &s.membership), HistoryNodeFault::Decode);

    // A byte inside the node header: a different node, under the old name.
    let mut header = bundle.clone();
    let at = header.entries[0]
        .bytes
        .windows(8)
        .position(|w| w == (NOW).to_be_bytes())
        .expect("authored_at_ms is in the header");
    header.entries[0].bytes[at + 7] ^= 1;
    assert!(matches!(
        reject(&header, &s.membership),
        HistoryNodeFault::IdMismatch { .. }
    ));

    // A node whose author was not a member when it was written.
    let late = MembershipAt::new()
        .with_span(s.alice.principal(), NOW - 10, None)
        .with_span(s.bob.principal(), NOW + 5, None);
    assert_eq!(reject(&bundle, &late), HistoryNodeFault::NotAMember);

    // The same node forwarded twice.
    let mut dup = bundle.clone();
    dup.entries.push(dup.entries[0].clone());
    assert_eq!(reject(&dup, &s.membership), HistoryNodeFault::Duplicate);

    // A node from a revoked device has no admission evidence in a bundle.
    let mut revoked = s.room.devices.clone();
    revoked.revoke(&s.bob, NOW + 1);
    let revoked_verifier = NodeVerifier::new(&revoked);
    assert!(matches!(
        verify_history_bundle(&bundle, &s.membership, &revoked_verifier),
        Err(CryptoError::HistoryNodeRejected {
            index: 1,
            fault: HistoryNodeFault::DeviceUnauthorized,
            ..
        })
    ));
}

fn signature_bytes(wire: &[u8]) -> [u8; 64] {
    let node = passband_proto::decode_wire_node(wire).expect("decode");
    match node.envelope.signature {
        passband_crypto::Signature::Ed25519(bytes) => bytes,
        passband_crypto::Signature::Hybrid { .. } => panic!("fixtures are Ed25519"),
    }
}

// r[verify req-cry-04]
#[test]
fn flipping_any_byte_of_the_sealed_bundle_or_its_plaintext_fails_closed() {
    let s = scene(&default_config());
    let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("key");
    let req = request(&s.carol, &recipient);
    let approved =
        approve_history_request(&s.room.members[0], false, &req, &s.room.devices).expect("ok");
    let sealed = seal_history_bundle(&approved, &s.history).expect("seal");
    for position in 0..sealed.ciphertext.len() {
        let mut bad = sealed.clone();
        bad.ciphertext[position] ^= 1;
        assert_eq!(
            open_history_bundle(&bad, &recipient, &req).map(|_| ()),
            Err(CryptoError::HistoryBundleUnreadable),
            "sealed byte {position}"
        );
    }
    // The plaintext framing is strict too: a flipped structural byte is a
    // refusal, never a silently different bundle.
    let plain = opened(&s).to_bytes();
    for position in 0..plain.len() {
        let mut bad = plain.clone();
        bad[position] ^= 1;
        if let Ok(bundle) = HistoryBundle::from_bytes(&bad) {
            let verifier = NodeVerifier::new(&s.room.devices);
            assert!(
                verify_history_bundle(&bundle, &s.membership, &verifier).is_err()
                    || bundle.space_id != space(),
                "plaintext byte {position} produced a bundle that verifies"
            );
        }
    }
}

// r[verify req-cry-04]
#[test]
fn revocation_in_a_bundle_falls_back_to_the_cutoff_alone() {
    // RFC 002 §2.5.4 "No stream evidence": a bundle has no admission evidence,
    // so a node before the cutoff is accepted and one at or after it is not.
    let s = scene(&default_config());
    let bundle = opened(&s);
    let bob_node_at = NOW + 1;

    let mut later = s.room.devices.clone();
    later.revoke(&s.bob, bob_node_at + 1);
    let fallback = NodeVerifier::with_admission(&later, &RuleOneOnly);
    verify_history_bundle(&bundle, &s.membership, &fallback)
        .expect("bob's node predates the cutoff");
    // The strict live verifier would have demanded stream evidence instead.
    assert!(matches!(
        verify_history_bundle(&bundle, &s.membership, &NodeVerifier::new(&later)),
        Err(CryptoError::HistoryNodeRejected {
            index: 1,
            fault: HistoryNodeFault::DeviceUnauthorized,
            ..
        })
    ));

    let mut at_cutoff = s.room.devices.clone();
    at_cutoff.revoke(&s.bob, bob_node_at);
    let fallback = NodeVerifier::with_admission(&at_cutoff, &RuleOneOnly);
    assert!(matches!(
        verify_history_bundle(&bundle, &s.membership, &fallback),
        Err(CryptoError::HistoryNodeRejected {
            index: 1,
            fault: HistoryNodeFault::DeviceUnauthorized,
            ..
        })
    ));
}

#[test]
fn only_live_members_take_part_and_only_this_rooms_nodes_are_sealed() {
    let s = scene(&default_config());
    let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("key");

    // The joiner's *other* device has no leaf, so it is not the joiner.
    let carol_laptop = Dev::new(0xc0, 2);
    let mut devices = s.room.devices.clone();
    devices.add(&carol_laptop);
    let sibling = request(&carol_laptop, &recipient);
    assert_eq!(
        approve_history_request(&s.room.members[0], false, &sibling, &devices).map(|_| ()),
        Err(CryptoError::HistoryRefused(
            HistoryRefusal::RequesterNotMember
        ))
    );

    // A node from another space is refused before it is ever sealed.
    let req = request(&s.carol, &recipient);
    let approved =
        approve_history_request(&s.room.members[0], false, &req, &devices).expect("approve");
    let mut foreign = s.alice.message(NOW + 3, vec![], b"another room's secret");
    foreign.envelope.space_id = passband_crypto::SpaceId::from_bytes([0x0f; 32]);
    let foreign_id = node_id(&foreign.envelope);
    let mut nodes = s.history.clone();
    nodes.push(canonical_cbor(&foreign));
    assert_eq!(
        seal_history_bundle(&approved, &nodes).map(|_| ()),
        Err(CryptoError::HistoryNodeRejected {
            index: 3,
            node_id: foreign_id,
            fault: HistoryNodeFault::WrongSpace,
        })
    );

    // A removed device cannot approve, whatever history it still holds.
    let mut room = s.room;
    let commit = passband_crypto::remove_member(&mut room.members[0], &s.bob.principal())
        .expect("stage removal");
    room.sequence(0, &commit);
    assert!(!room.members[1].is_active());
    assert_eq!(
        approve_history_request(&room.members[1], false, &req, &devices).map(|_| ()),
        Err(CryptoError::HistoryRefused(
            HistoryRefusal::ApproverNotMember
        ))
    );
}

#[test]
fn a_bundle_opens_only_as_the_answer_to_its_own_request() {
    let s = scene(&default_config());
    let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("key");
    let other = HistoryRecipientKey::derive(&[0x43; 32]).expect("key");
    let req = request(&s.carol, &recipient);
    let approved =
        approve_history_request(&s.room.members[0], false, &req, &s.room.devices).expect("ok");
    let sealed = seal_history_bundle(&approved, &s.history).expect("seal");
    // Another key cannot open it.
    let other_req = request(&s.carol, &other);
    assert_eq!(
        open_history_bundle(&sealed, &other, &other_req).map(|_| ()),
        Err(CryptoError::HistoryBundleUnreadable)
    );
    // The right key, but a different request (the AAD binds the request).
    let reworded = HistoryRequest {
        since_ms_or_limit: SinceSpec::Last(1),
        ..req.request.clone()
    }
    .sign(&s.carol.identity, NOW + 61);
    assert_eq!(
        open_history_bundle(&sealed, &recipient, &reworded).map(|_| ()),
        Err(CryptoError::HistoryBundleUnreadable)
    );
}

#[test]
fn ephemeral_deniable_rooms_refuse_history_requests_outright() {
    for policy in [RoomPolicy::AnyMember, RoomPolicy::StewardsOnly] {
        let s = scene(&config(policy, RoomSecurityMode::EphemeralDeniable));
        let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("key");
        let req = request(&s.carol, &recipient);
        for steward in [false, true] {
            assert_eq!(
                approve_history_request(&s.room.members[0], steward, &req, &s.room.devices)
                    .map(|_| ()),
                Err(CryptoError::HistoryRefused(
                    HistoryRefusal::EphemeralDeniable
                )),
                "{policy:?}, steward={steward}: refused, never downgraded"
            );
        }
    }
}

#[test]
fn room_policy_decides_who_may_forward() {
    let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("key");
    let verifiable = RoomSecurityMode::VerifiableAuthorship;

    let s = scene(&config(RoomPolicy::Disabled, verifiable));
    let req = request(&s.carol, &recipient);
    assert_eq!(
        approve_history_request(&s.room.members[0], true, &req, &s.room.devices).map(|_| ()),
        Err(CryptoError::HistoryRefused(HistoryRefusal::PolicyDisabled))
    );

    let s = scene(&config(RoomPolicy::StewardsOnly, verifiable));
    let req = request(&s.carol, &recipient);
    assert_eq!(
        approve_history_request(&s.room.members[0], false, &req, &s.room.devices).map(|_| ()),
        Err(CryptoError::HistoryRefused(
            HistoryRefusal::ApproverNotSteward
        ))
    );
    approve_history_request(&s.room.members[0], true, &req, &s.room.devices)
        .expect("a steward may");

    // A request for another space, or from a non-member, is refused.
    let s = scene(&default_config());
    let mut elsewhere = HistoryRequest {
        space_id: passband_crypto::SpaceId::from_bytes([9; 32]),
        since_ms_or_limit: SinceSpec::Last(5),
        recipient_pub_key: recipient.public().clone(),
    }
    .sign(&s.carol.identity, NOW + 60);
    assert_eq!(
        approve_history_request(&s.room.members[0], false, &elsewhere, &s.room.devices).map(|_| ()),
        Err(CryptoError::HistoryRefused(HistoryRefusal::WrongSpace))
    );
    elsewhere.request.space_id = space();
    elsewhere.requester = principal(0x99);
    assert_eq!(
        approve_history_request(&s.room.members[0], false, &elsewhere, &s.room.devices).map(|_| ()),
        Err(CryptoError::HistoryRefused(
            HistoryRefusal::RequesterNotMember
        ))
    );
}

#[test]
fn an_approver_cannot_be_tricked_into_sealing_to_another_key() {
    let s = scene(&default_config());
    let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("key");
    let attacker = HistoryRecipientKey::derive(&[0x66; 32]).expect("key");
    let mut req = request(&s.carol, &recipient);
    verify_history_request(&req, &s.room.devices).expect("the honest request verifies");
    // Swap in the attacker's key, keep carol's signature.
    req.request.recipient_pub_key = attacker.public().clone();
    assert_eq!(
        approve_history_request(&s.room.members[0], false, &req, &s.room.devices).map(|_| ()),
        Err(CryptoError::InvalidEd25519Signature)
    );
    // An X-Wing key must be exactly 1216 bytes.
    assert_eq!(
        XWingPubKey::new(vec![0; 1215]),
        Err(CryptoError::MalformedXWingKey)
    );
}

#[test]
fn a_signed_request_round_trips_canonically() {
    let s = scene(&default_config());
    let recipient = HistoryRecipientKey::derive(&[0x42; 32]).expect("key");
    for since in [SinceSpec::SinceMs(-5), SinceSpec::Last(7)] {
        let req = HistoryRequest {
            space_id: space(),
            since_ms_or_limit: since,
            recipient_pub_key: recipient.public().clone(),
        }
        .sign(&s.carol.identity, NOW);
        let bytes = req.to_bytes();
        assert_eq!(SignedHistoryRequest::from_bytes(&bytes), Ok(req.clone()));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            SignedHistoryRequest::from_bytes(&trailing),
            Err(CryptoError::HistoryBundleUnreadable)
        );
    }
}
