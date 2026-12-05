//! OpenMLS X-Wing group lifecycle (RFC 002 §3.1, `REQ-CRY-03`), the MLS
//! `group_id == SpaceId` clause of `REQ-CRY-12`, and what the Hub gets to see
//! (`REQ-CRY-06`).

mod mls_support;

use mls_support::{Dev, Devices, NOW, Room, default_config, principal, space};
use passband_crypto::{
    Ciphersuite, CryptoError, Group, KeyPackage, MlsFault, NodeVerifier, add_member, create_group,
    decrypt, encrypt, join_group, new_key_package, remove_member,
};

fn assert_epochs_agree(room: &Room) {
    let epoch = room.epoch();
    for (i, member) in room.members.iter().enumerate() {
        if member.is_active() {
            assert_eq!(member.epoch(), epoch, "member {i} disagrees on the epoch");
        }
    }
}

// r[verify req-cry-03]
// r[verify req-cry-12]
#[test]
fn a_two_party_dm_agrees_on_keys_and_talks_both_ways() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let mut room = Room::new(&alice, Devices::of(&[&alice, &bob]), &default_config());
    assert_eq!(room.epoch(), 0);
    let b = room.add(0, &bob);
    assert_eq!(room.epoch(), 1, "adding bob is exactly one epoch");

    assert_eq!(
        room.members[b].invited_by().map(|leaf| leaf.principal),
        Some(alice.principal()),
        "the joiner learns who invited it, to check against invite authority"
    );
    assert_eq!(room.members[0].invited_by(), None);

    // REQ-CRY-12: one identifier across MLS, DAG storage and sync.
    for member in &room.members {
        assert_eq!(member.mls_group_id(), space().as_bytes().to_vec());
        assert_eq!(member.space_id(), space());
        assert_eq!(member.config().ciphersuite.code_point(), 0x004D);
    }
    assert_eq!(
        Ciphersuite::default(),
        Ciphersuite::XWingChaCha20Poly1305Sha256Ed25519
    );

    room.broadcast(0, &alice.message(NOW, vec![], b"hi bob"))
        .expect("alice -> bob");
    room.broadcast(b, &bob.message(NOW + 1, vec![], b"hi alice"))
        .expect("bob -> alice");
}

// r[verify req-cry-03]
#[test]
fn a_ten_member_multi_device_group_adds_talks_removes_and_keeps_going() {
    // Ten members; the first three also have a second device: thirteen leaves.
    let devs: Vec<Dev> = (0..10u8)
        .flat_map(|p| {
            let devices = if p < 3 { 2u32 } else { 1 };
            (1..=devices).map(move |d| Dev::new(0x10 + p, d))
        })
        .collect();
    assert_eq!(devs.len(), 13);
    let late = Dev::new(0x60, 1);
    let mut all: Vec<&Dev> = devs.iter().collect();
    all.push(&late);
    let mut room = Room::new(&devs[0], Devices::of(&all), &default_config());
    for dev in &devs[1..] {
        room.add(0, dev);
        assert_epochs_agree(&room);
    }
    assert_eq!(room.members.len(), 13);
    assert_eq!(
        room.epoch(),
        12,
        "twelve adds, twelve epochs, no gap, no duplicate"
    );
    assert_eq!(room.members[0].members().len(), 13);
    let principals: std::collections::BTreeSet<_> = room.members[0]
        .members()
        .iter()
        .map(|leaf| leaf.principal)
        .collect();
    assert_eq!(principals.len(), 10, "ten members");
    let epochs: Vec<u64> = room.log.iter().map(|c| c.epoch).collect();
    assert_eq!(
        epochs,
        (0..12).collect::<Vec<_>>(),
        "one commit per epoch, in order"
    );

    // Everyone talks; everyone else reads it.
    for (i, dev) in devs.iter().enumerate() {
        let at = NOW + i64::try_from(i).expect("small");
        room.broadcast(
            i,
            &dev.message(at, vec![], format!("hello from {i}").as_bytes()),
        )
        .expect("every device reaches every other");
    }

    // Remove principal 0x12 (both of its devices): post-compromise security.
    let victim = principal(0x12);
    let commit = remove_member(&mut room.members[0], &victim).expect("stage removal");
    room.sequence(0, &commit);
    let removed: Vec<usize> = (0..13).filter(|&i| devs[i].principal() == victim).collect();
    assert_eq!(
        removed.len(),
        2,
        "the removal covers both of that principal's devices"
    );
    for &i in &removed {
        assert!(!room.members[i].is_active(), "removed device {i} is out");
    }
    assert!(!room.members[0].has_member(&victim));
    assert_eq!(room.members[0].members().len(), 11);

    // A message sent after the removal cannot be read with the removed state.
    let env = encrypt(
        &mut room.members[0],
        &devs[0].message(NOW + 100, vec![], b"after"),
    )
    .expect("encrypt in the new epoch");
    let devices = room.devices.clone();
    let verifier = NodeVerifier::new(&devices);
    for &i in &removed {
        let refused = decrypt(&mut room.members[i], &env, &verifier);
        assert!(
            matches!(refused, Err(CryptoError::Mls(MlsFault::DecryptFailed))),
            "removed device {i} must not read the next epoch: {refused:?}"
        );
    }
    for i in (1..13).filter(|i| !removed.contains(i)) {
        decrypt(&mut room.members[i], &env, &verifier).expect("remaining members read it");
    }

    // The group keeps working: add a new device, everyone talks again.
    let new = room.add(3, &late);
    assert_epochs_agree(&room);
    room.broadcast(new, &late.message(NOW + 200, vec![], b"glad to be here"))
        .expect("the newcomer reaches everyone still in");
}

// r[verify req-cry-03]
#[test]
fn dropped_and_reordered_messages_inside_an_epoch_still_open() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let mut room = Room::new(&alice, Devices::of(&[&alice, &bob]), &default_config());
    let b = room.add(0, &bob);
    let envs: Vec<_> = (0..6)
        .map(|i| {
            encrypt(
                &mut room.members[0],
                &alice.message(NOW + i, vec![], format!("m{i}").as_bytes()),
            )
            .expect("encrypt")
        })
        .collect();
    let devices = room.devices.clone();
    let verifier = NodeVerifier::new(&devices);
    // Messages 0, 2 and 3 are lost; 5 arrives before 1 and 4.
    for i in [5usize, 1, 4] {
        let node = decrypt(&mut room.members[b], &envs[i], &verifier).expect("survives the gap");
        assert_eq!(node.payload.as_deref(), Some(format!("m{i}").as_bytes()));
    }
    // A replayed (duplicate) packet does not decrypt twice.
    assert!(matches!(
        decrypt(&mut room.members[b], &envs[5], &verifier),
        Err(CryptoError::Mls(MlsFault::DecryptFailed))
    ));
}

// r[verify req-cry-03]
#[test]
fn a_device_that_missed_commits_recovers_from_the_hub_log_in_order() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let carol = Dev::new(0xc0, 1);
    let dave = Dev::new(0xd0, 1);
    let devices = Devices::of(&[&alice, &bob, &carol, &dave]);
    let mut room = Room::new(&alice, devices.clone(), &default_config());
    let b = room.add(0, &bob);

    // Bob goes offline. Alice adds carol, then self-updates; bob sees neither.
    let mut bob_group = room.members.remove(b);
    let start = bob_group.epoch();
    room.add(0, &carol);
    let update = room.members[0].self_update().expect("stage update");
    room.sequence(0, &update);
    assert_eq!(room.epoch(), start + 2);
    let missed = room.log[room.log.len() - 2..].to_vec();

    // A message from an epoch bob has not reached says "catch up", not "bad".
    let ahead = encrypt(
        &mut room.members[0],
        &alice.message(NOW + 4, vec![], b"ahead"),
    )
    .expect("encrypt");
    assert_eq!(
        decrypt(&mut bob_group, &ahead, &NodeVerifier::new(&devices)).map(|_| ()),
        Err(CryptoError::Mls(MlsFault::WrongEpoch {
            expected: start,
            found: start + 2
        }))
    );

    // Out-of-order delivery is refused without touching the state...
    let refused = bob_group.process_commit(&missed[1], &devices, NOW);
    assert_eq!(
        refused,
        Err(CryptoError::Mls(MlsFault::WrongEpoch {
            expected: start,
            found: start + 1
        }))
    );
    assert_eq!(bob_group.epoch(), start);

    // The Hub orders commits by their `epoch` label, so a label that does not
    // match the MLS bytes is refused even when the bytes themselves would apply.
    let mislabeled = passband_crypto::Commit {
        epoch: start + 1,
        ..missed[0].clone()
    };
    assert_eq!(
        bob_group.process_commit(&mislabeled, &devices, NOW),
        Err(CryptoError::Mls(MlsFault::WrongEpoch {
            expected: start,
            found: start + 1
        }))
    );
    assert_eq!(bob_group.epoch(), start);

    // ...and replaying the log in sequence order recovers the epoch.
    for commit in &missed {
        bob_group
            .process_commit(commit, &devices, NOW)
            .expect("in-order replay");
    }
    assert_eq!(bob_group.epoch(), room.epoch());

    // A duplicate delivery of an already-applied commit is harmless.
    assert!(matches!(
        bob_group.process_commit(&missed[0], &devices, NOW),
        Err(CryptoError::Mls(MlsFault::WrongEpoch { .. }))
    ));
    room.members.push(bob_group);

    // Bob is fully back: he can be read by, and read, everyone.
    let bob_index = room.members.len() - 1;
    room.broadcast(bob_index, &bob.message(NOW + 5, vec![], b"back online"))
        .expect("bob reaches alice and carol");
    room.broadcast(0, &alice.message(NOW + 6, vec![], b"welcome back"))
        .expect("alice reaches bob");
    let _ = dave;
}

// r[verify req-cry-03]
#[test]
fn a_message_sent_before_a_commit_still_opens_after_it() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let mut room = Room::new(&alice, Devices::of(&[&alice, &bob]), &default_config());
    let b = room.add(0, &bob);
    let late = encrypt(
        &mut room.members[b],
        &bob.message(NOW, vec![], b"sent in epoch 1"),
    )
    .expect("encrypt");
    let update = room.members[b]
        .self_update()
        .expect("bob refreshes his leaf (PCS)");
    room.sequence(b, &update);
    assert_eq!(late.epoch + 1, room.epoch());
    let devices = room.devices.clone();
    let node = decrypt(&mut room.members[0], &late, &NodeVerifier::new(&devices))
        .expect("a retained past epoch still opens");
    assert_eq!(node.payload.as_deref(), Some(&b"sent in epoch 1"[..]));
}

// r[verify req-cry-03]
#[test]
fn competing_commits_resolve_to_the_hubs_single_writer_order() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let carol = Dev::new(0xc0, 1);
    let devices = Devices::of(&[&alice, &bob, &carol]);
    let mut room = Room::new(&alice, devices.clone(), &default_config());
    let b = room.add(0, &bob);
    let epoch = room.epoch();

    // Both stage a commit for the same epoch; the Hub sequences bob's first.
    let (kp_bytes, _pending) = new_key_package(&carol.identity).expect("kp");
    let kp = KeyPackage::verify(&kp_bytes, &devices, NOW).expect("verify");
    let (losing, _welcome) = add_member(&mut room.members[0], &kp).expect("alice stages");
    let winning = room.members[b].self_update().expect("bob stages");
    assert_eq!(losing.epoch, epoch);
    assert_eq!(winning.epoch, epoch);
    assert!(
        matches!(
            encrypt(&mut room.members[0], &alice.message(NOW, vec![], b"x")),
            Err(CryptoError::Mls(MlsFault::CommitPending))
        ),
        "no application message while the epoch is undecided"
    );

    room.members[b].commit_accepted().expect("bob's won");
    let outcome = room.members[0]
        .process_commit(&winning, &devices, NOW)
        .expect("alice applies the winner");
    assert!(outcome.superseded_own_commit, "alice's add was discarded");
    assert!(!room.members[0].has_pending_commit());
    assert_eq!(room.members[0].epoch(), room.members[b].epoch());
    // The loser's commit can no longer apply anywhere.
    assert!(matches!(
        room.members[b].process_commit(&losing, &devices, NOW),
        Err(CryptoError::Mls(MlsFault::WrongEpoch { .. }))
    ));
    // Alice retries in the new epoch and it goes through.
    room.add(0, &carol);
    assert_epochs_agree(&room);
    assert_eq!(room.epoch(), epoch + 2);
}

// r[verify req-cry-03]
#[test]
fn group_state_survives_serialization_mid_conversation() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let devices = Devices::of(&[&alice, &bob]);
    let mut room = Room::new(&alice, devices.clone(), &default_config());

    // A pending join survives the round trip before its welcome arrives.
    let (kp_bytes, pending) = new_key_package(&bob.identity).expect("kp");
    let pending =
        passband_crypto::PendingJoin::from_bytes(&pending.to_bytes(), bob.identity.clone())
            .expect("pending join restores");
    let kp = KeyPackage::verify(&kp_bytes, &devices, NOW).expect("verify");
    let (commit, welcome) = add_member(&mut room.members[0], &kp).expect("stage");
    room.sequence(0, &commit);
    let bob_group = join_group(pending, &welcome, &default_config(), &devices, NOW)
        .expect("join with the restored key package");
    room.members.push(bob_group);
    room.broadcast(0, &alice.message(NOW, vec![], b"before restart"))
        .expect("talk");

    // Both devices "restart": state goes to bytes and back.
    for i in 0..2 {
        let identity = room.members[i].identity().clone();
        let bytes = room.members[i].to_bytes();
        assert_eq!(
            bytes,
            room.members[i].to_bytes(),
            "serialization is deterministic"
        );
        let restored = Group::from_bytes(&bytes, identity).expect("restore");
        assert_eq!(restored.epoch(), room.members[i].epoch());
        room.members[i] = restored;
    }
    room.broadcast(1, &bob.message(NOW + 1, vec![], b"after restart"))
        .expect("talk after restore");

    // A pending join restored under the wrong device cannot become a group.
    let carol = Dev::new(0xc0, 1);
    let mut with_carol = devices.clone();
    with_carol.add(&carol);
    let (kp_bytes, pending) = new_key_package(&carol.identity).expect("kp");
    let stolen =
        passband_crypto::PendingJoin::from_bytes(&pending.to_bytes(), bob.identity.clone())
            .expect("bytes decode");
    let kp = KeyPackage::verify(&kp_bytes, &with_carol, NOW).expect("verify");
    let (commit, welcome) = add_member(&mut room.members[0], &kp).expect("stage");
    room.members[0].commit_accepted().expect("merge");
    room.members[1]
        .process_commit(&commit, &with_carol, NOW)
        .expect("bob applies");
    assert_eq!(
        join_group(stolen, &welcome, &default_config(), &with_carol, NOW).map(|_| ()),
        Err(CryptoError::Mls(MlsFault::StateCorrupt))
    );

    // State cannot be restored under another device's identity.
    let bytes = room.members[0].to_bytes();
    assert_eq!(
        Group::from_bytes(&bytes, bob.identity.clone()).map(|_| ()),
        Err(CryptoError::Mls(MlsFault::StateCorrupt))
    );
    assert_eq!(
        Group::from_bytes(&bytes[..bytes.len() - 1], alice.identity.clone()).map(|_| ()),
        Err(CryptoError::Mls(MlsFault::StateCorrupt))
    );
}

// r[verify req-cry-03]
#[test]
fn a_refused_or_misrouted_commit_still_applies_once_it_can() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let carol = Dev::new(0xc0, 1);
    let everyone = Devices::of(&[&alice, &bob, &carol]);
    let mut room = Room::new(&alice, everyone.clone(), &default_config());
    let b = room.add(0, &bob);

    let (kp_bytes, _pending) = new_key_package(&carol.identity).expect("kp");
    let kp = KeyPackage::verify(&kp_bytes, &everyone, NOW).expect("verify");
    let (commit, _welcome) = add_member(&mut room.members[0], &kp).expect("stage");
    room.members[0].commit_accepted().expect("merge");

    // Delivered into the application slot: refused before any ratchet moves.
    let misrouted = passband_crypto::CiphertextEnvelope {
        space_id: space(),
        topic_id: None,
        epoch: commit.epoch,
        ciphertext_bytes: commit.bytes.clone(),
        sequence_no: None,
    };
    assert_eq!(
        decrypt(
            &mut room.members[b],
            &misrouted,
            &NodeVerifier::new(&everyone)
        )
        .map(|_| ()),
        Err(CryptoError::Mls(MlsFault::UnexpectedContent))
    );

    // Bob has not fetched carol's key log yet: the add is refused, untouched.
    let before = room.members[b].epoch();
    assert_eq!(
        room.members[b].process_commit(&commit, &Devices::of(&[&alice, &bob]), NOW),
        Err(CryptoError::UnknownDevice {
            principal: carol.principal(),
            device_seq: 1
        })
    );
    assert_eq!(room.members[b].epoch(), before);

    // Once the key log arrives, the very same commit applies.
    let outcome = room.members[b]
        .process_commit(&commit, &everyone, NOW)
        .expect("the retry applies");
    assert_eq!(outcome.epoch, room.members[0].epoch());
}

// r[verify req-cry-03]
#[test]
fn only_certified_live_devices_can_be_added() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let mallory = Dev::new(0x66, 1);
    let (kp_bytes, _) = new_key_package(&bob.identity).expect("kp");

    // Not in any key log.
    assert_eq!(
        KeyPackage::verify(&kp_bytes, &Devices::of(&[&alice]), NOW).map(|kp| kp.leaf()),
        Err(CryptoError::UnknownDevice {
            principal: bob.principal(),
            device_seq: 1
        })
    );
    // Certified, but with a different key than the leaf's MLS signature key.
    let mut forged = Devices::of(&[&alice]);
    forged.insert(mls_support::record_with_foreign_key(&bob, &mallory));
    assert_eq!(
        KeyPackage::verify(&kp_bytes, &forged, NOW).map(|kp| kp.leaf()),
        Err(CryptoError::Mls(MlsFault::LeafKeyNotCertified {
            principal: bob.principal(),
            device_seq: 1
        }))
    );
    // Revoked before now.
    let mut revoked = Devices::of(&[&alice, &bob]);
    revoked.revoke(&bob, NOW - 1);
    assert!(matches!(
        KeyPackage::verify(&kp_bytes, &revoked, NOW),
        Err(CryptoError::DeviceRevoked { .. })
    ));
    // A mangled package is malformed, never half-trusted.
    let mut bytes = kp_bytes.0.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert!(
        KeyPackage::verify(
            &passband_crypto::KeyPackageBytes(bytes),
            &Devices::of(&[&bob]),
            NOW
        )
        .is_err()
    );
    // And the good path.
    let kp = KeyPackage::verify(&kp_bytes, &Devices::of(&[&alice, &bob]), NOW).expect("ok");
    assert_eq!(kp.leaf().principal, bob.principal());

    // A joiner refuses a group containing a leaf it cannot certify.
    let mut room = Room::new(&alice, Devices::of(&[&alice, &bob]), &default_config());
    let (kp_bytes, pending) = new_key_package(&bob.identity).expect("kp");
    let kp = KeyPackage::verify(&kp_bytes, &room.devices, NOW).expect("verify");
    let (commit, welcome) = add_member(&mut room.members[0], &kp).expect("stage");
    room.sequence(0, &commit);
    assert_eq!(
        join_group(
            pending,
            &welcome,
            &default_config(),
            &Devices::of(&[&bob]),
            NOW
        )
        .map(|_| ()),
        Err(CryptoError::UnknownDevice {
            principal: alice.principal(),
            device_seq: 1
        })
    );
}

#[test]
fn a_device_only_sends_its_own_nodes_into_its_own_space() {
    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let mut group = create_group(&default_config(), &alice.identity).expect("create");
    assert_eq!(
        encrypt(&mut group, &bob.message(NOW, vec![], b"not alice's")).map(|_| ()),
        Err(CryptoError::Mls(MlsFault::NodeNotFromSender))
    );
    let mut elsewhere = alice.message(NOW, vec![], b"wrong room");
    elsewhere.envelope.space_id = passband_crypto::SpaceId::from_bytes([1; 32]);
    assert_eq!(
        encrypt(&mut group, &elsewhere).map(|_| ()),
        Err(CryptoError::Mls(MlsFault::WrongSpace))
    );
}

/// Byte-for-byte search, plus the lowercase hex a JSON/text dump would show.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// r[related req-cry-06]
#[test]
fn nothing_a_hub_stores_for_an_e2ee_room_contains_plaintext() {
    use passband_crypto::{HistoryRecipientKey, HistoryRequest, SinceSpec};

    let alice = Dev::new(0xa1, 1);
    let bob = Dev::new(0xb0, 1);
    let carol = Dev::new(0xc0, 1);
    let devices = Devices::of(&[&alice, &bob, &carol]);
    let mut room = Room::new(&alice, devices.clone(), &default_config());

    let markers: [&[u8]; 6] = [
        b"PLAINTEXT-BODY-correct horse battery staple",
        b"https://secret.example/plans?id=42",
        b"\x89PNG\r\n\x1a\nMEDIA-BYTES-cat-picture",
        b"THUMBHASH-1QcSHQRnh493V4dIh4eXh1h4kJUI",
        b"image/png",
        b"secret-topic-slug",
    ];
    let body = markers.concat();

    // Everything a Hub receives over the room's life.
    let mut stored: Vec<Vec<u8>> = Vec::new();
    let mut dumps: Vec<String> = Vec::new();
    let (kp_bytes, pending) = new_key_package(&bob.identity).expect("kp");
    stored.push(kp_bytes.0.clone());
    let kp = KeyPackage::verify(&kp_bytes, &devices, NOW).expect("verify");
    let (commit, welcome) = add_member(&mut room.members[0], &kp).expect("stage");
    room.sequence(0, &commit);
    stored.push(commit.bytes.clone());
    stored.push(welcome.bytes.clone());
    dumps.push(format!("{commit:?}{welcome:?}"));
    room.members
        .push(join_group(pending, &welcome, &default_config(), &devices, NOW).expect("join"));

    let node = alice.message(NOW, vec![], &body);
    let env = encrypt(&mut room.members[0], &node).expect("encrypt");
    assert_eq!(env.topic_id, None, "no routing topic is exposed (OQ-CRY-5)");
    assert_eq!(env.sequence_no, None, "the Hub assigns the sequence");
    stored.push(env.ciphertext_bytes.clone());
    stored.push(env.space_id.as_bytes().to_vec());
    stored.push(env.epoch.to_be_bytes().to_vec());
    dumps.push(format!("{env:?}"));
    // The receiver really does get the plaintext back, so the scan is not vacuous.
    let opened = decrypt(&mut room.members[1], &env, &NodeVerifier::new(&devices)).expect("open");
    assert_eq!(opened.payload.as_deref(), Some(body.as_slice()));

    // Carol joins and catches up: the sealed bundle is an ephemeral Hub blob.
    room.add(0, &carol);
    let recipient = HistoryRecipientKey::derive(&[0x77; 32]).expect("x-wing key");
    let request = HistoryRequest {
        space_id: space(),
        since_ms_or_limit: SinceSpec::Last(10),
        recipient_pub_key: recipient.public().clone(),
    }
    .sign(&carol.identity, NOW + 10);
    stored.push(request.to_bytes());
    let approved =
        passband_crypto::approve_history_request(&room.members[0], false, &request, &devices)
            .expect("approve");
    let sealed =
        passband_crypto::seal_history_bundle(&approved, &[passband_proto::canonical_cbor(&node)])
            .expect("seal");
    stored.push(sealed.ciphertext.clone());
    dumps.push(format!("{sealed:?}"));

    for marker in markers {
        let hex = passband_proto::encode_hex(marker);
        for (i, blob) in stored.iter().enumerate() {
            assert!(
                !contains(blob, marker),
                "stored object {i} leaks {marker:?}"
            );
            assert!(
                !contains(blob, hex.as_bytes()),
                "stored object {i} leaks hex"
            );
        }
        let text = String::from_utf8_lossy(marker);
        for dump in &dumps {
            assert!(!dump.contains(text.as_ref()), "a struct dump leaks {text}");
            assert!(!dump.contains(&hex), "a struct dump leaks hex");
        }
    }
    // Nor the plaintext digest of the media / body (RFC 002 §3.3).
    let digest = passband_proto::payload_digest(&body);
    for blob in &stored {
        assert!(
            !contains(blob, &digest),
            "a plaintext digest is visible to the Hub"
        );
    }
}
