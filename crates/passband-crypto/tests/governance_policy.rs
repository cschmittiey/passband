//! The steward M-of-N rule (RFC 002 §4, `REQ-CRY-05`).
//!
//! The boundary cases the requirement calls out — `M-1` fails, `M` passes, a
//! duplicate ballot does not count twice, and a signature from a steward who was
//! rotated out of the active keyset does not count — are each their own test.
//! A non-counting approval is set aside, never fatal, so junk relayed beside a
//! node cannot veto it. Plus the
//! malformed-keyset cases (`threshold: 0`, `N > seats`) that must be refused
//! before a single ballot is counted.
//!
//! Needs the `ml-dsa` feature: the fixtures replay real key logs, and replay
//! authenticates every hybrid key-log signature (RFC 002 §2.5.3).

#![cfg(feature = "ml-dsa")]

mod policy;

use passband_crypto::{
    CryptoError, GovernanceApproval, IgnoredApproval, KeysetError, NoAdmissionEvidence, Node,
    PriorKeyset, SpaceId, verify_governance,
};
use passband_proto::{NodeId, NodeKind, SignedObject, SpaceVisibility};
use policy::{Directory, Principal, assert_err, ballot, governance_payload, governed_node};

const AT_MS: i64 = 1_750_000_000_000;

fn space() -> SpaceId {
    SpaceId::from_bytes([0x11; 32])
}

/// A signed governance node over `payload`, plus the payload itself so a test can
/// read the keyset back out of it.
fn node_by(author: &Principal, payload: &passband_crypto::GovernancePayload) -> Node {
    let encoded = passband_proto::canonical_cbor(payload);
    let mut node = governed_node(author.id, author.device_seq, AT_MS, space(), &encoded);
    author.sign_node(&mut node);
    node
}

// r[verify req-cry-05]
#[test]
fn m_of_n_quorum_is_accepted() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);

    let payload = governance_payload(2, &[&alice, &bob, &carol], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob, &carol]);

    let approvals = [ballot(&node, &alice), ballot(&node, &bob)];
    verify_governance(
        &node,
        &approvals,
        PriorKeyset::of(&payload),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("2-of-3 with two distinct ballots is quorate");
}

// r[verify req-cry-05]
#[test]
fn one_short_of_threshold_is_rejected() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);

    let payload = governance_payload(2, &[&alice, &bob, &carol], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob, &carol]);

    // M-1: only one distinct ballot for M = 2.
    let approvals = [ballot(&node, &alice)];
    assert_err(
        verify_governance(
            &node,
            &approvals,
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1,
        },
    );

    // Zero ballots is the same refusal, not a different one.
    assert_err(
        verify_governance(
            &node,
            &[],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 0,
        },
    );
}

// r[verify req-cry-05]
#[test]
fn a_duplicate_ballot_does_not_count_twice() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);

    let payload = governance_payload(2, &[&alice, &bob, &carol], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob, &carol]);

    // The same steward twice. Distinctness is on `PrincipalId` (RFC 002 §4), so
    // this is one voter, short of 2-of-3.
    let alice_ballot = ballot(&node, &alice);
    let approvals = [alice_ballot.clone(), alice_ballot.clone()];
    assert_err(
        verify_governance(
            &node,
            &approvals,
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1,
        },
    );

    // Counted once, not refused: with a second steward the node is quorate and
    // the repeat is reported, not fatal.
    let tally = verify_governance(
        &node,
        &[alice_ballot.clone(), alice_ballot, ballot(&node, &bob)],
        PriorKeyset::of(&payload),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("a duplicate does not veto a quorate node");
    assert_eq!(tally.counted().len(), 2);
    assert_eq!(
        tally.ignored(),
        [IgnoredApproval {
            index: 1,
            steward: alice.id,
            reason: CryptoError::DuplicateStewardBallot { steward: alice.id },
        }]
    );
}

// r[verify req-cry-05]
#[test]
fn distinctness_is_on_principal_not_on_signature_bytes() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let dave = Principal::human(4);

    // `alice` submits the same ballot twice. That counts once. Note what this
    // does *not* prove: a count keyed on signature bytes would also collapse
    // byte-identical twins, so the bytes-versus-principal question is pinned by
    // `two_devices_of_one_steward_count_once`, which uses two different keys.
    let payload = governance_payload(2, &[&alice, &bob, &dave], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob, &dave]);

    let twin = ballot(&node, &alice);
    assert_err(
        verify_governance(
            &node,
            &[twin.clone(), twin],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1,
        },
    );
}

/// The test that fails loudly if distinctness is ever computed on signature
/// bytes or on devices: one steward approving from two certified devices
/// produces two *different*, individually valid approvals, and they count once.
/// (Byte-identical twins cannot catch that bug, because a bytes-based count
/// collapses them too; Ed25519 is deterministic, so this needs a second key.)
// r[verify req-cry-05]
#[test]
fn two_devices_of_one_steward_count_once() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);

    let payload = governance_payload(2, &[&alice, &bob, &carol], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob, &carol]);

    let phone = ballot(&node, &alice);
    let laptop = alice.ballot_from_second_device(&node);
    assert_ne!(phone.signature, laptop.signature, "different bytes");
    assert_ne!(phone.device_seq, laptop.device_seq, "different devices");

    // Each one counts on its own...
    for single in [&phone, &laptop] {
        let tally = verify_governance(
            &node,
            std::slice::from_ref(single),
            PriorKeyset::of(&governance_payload(1, &[&alice, &bob, &carol], space())),
            &directory,
            &NoAdmissionEvidence,
        )
        .expect("a single certified device's approval counts");
        assert_eq!(tally.counted().len(), 1);
    }

    // ...but together they are still one steward, short of 2-of-3.
    assert_err(
        verify_governance(
            &node,
            &[phone.clone(), laptop.clone()],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1,
        },
    );

    // And a legitimate multi-device steward is not refused for it: with bob the
    // node is quorate and the second device is reported as a duplicate.
    let tally = verify_governance(
        &node,
        &[phone, laptop, ballot(&node, &bob)],
        PriorKeyset::of(&payload),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("alice (either device) and bob are quorate");
    assert_eq!(tally.counted().len(), 2);
    assert_eq!(
        tally.ignored(),
        [IgnoredApproval {
            index: 1,
            steward: alice.id,
            reason: CryptoError::DuplicateStewardBallot { steward: alice.id },
        }]
    );
}

// r[verify req-cry-05]
#[test]
fn a_ballot_from_a_rotated_out_steward_fails() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);
    let dave = Principal::human(4);

    // The prior keyset is the node this one supersedes. `dave` was a steward
    // before the rotation and is not in the prior keyset, so his signature —
    // perfectly valid cryptography, correctly addressed to this node — must not
    // count. This is the "signatures from rotated-out stewards" case.
    let prior = governance_payload(2, &[&alice, &bob], space());
    let node = node_by(&alice, &prior);
    let directory = Directory::new(&[&alice, &bob, &carol, &dave]);

    assert_err(
        verify_governance(
            &node,
            &[ballot(&node, &alice), ballot(&node, &dave)],
            PriorKeyset::of(&prior),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1,
        },
    );
    let tally = verify_governance(
        &node,
        &[
            ballot(&node, &alice),
            ballot(&node, &dave),
            ballot(&node, &bob),
        ],
        PriorKeyset::of(&prior),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("alice and bob are quorate; dave's ballot is set aside");
    assert_eq!(
        tally.ignored()[0].reason,
        CryptoError::StewardBallotNotInKeyset { steward: dave.id }
    );

    // The identical ballot shape with seats from the active keyset is quorate,
    // which proves the refusal was about the seat and not the signature.
    let active = governance_payload(2, &[&alice, &dave], space());
    let active_node = node_by(&alice, &active);
    verify_governance(
        &active_node,
        &[ballot(&active_node, &alice), ballot(&active_node, &dave)],
        PriorKeyset::of(&active),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("a seated dave is quorate");
}

// r[verify req-cry-05]
#[test]
fn a_node_authored_by_a_non_steward_is_rejected() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let outsider = Principal::human(9);

    let payload = governance_payload(2, &[&alice, &bob], space());
    // `outsider` authors the node. Even with a full set of steward ballots, the
    // author must hold a seat (RFC 002 §4): otherwise a non-steward chooses what
    // the stewards are voting on.
    let node = node_by(&outsider, &payload);
    let directory = Directory::new(&[&alice, &bob, &outsider]);

    assert_err(
        verify_governance(
            &node,
            &[ballot(&node, &alice), ballot(&node, &bob)],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::GovernanceAuthorNotSteward {
            author: outsider.id,
        },
    );
}

// r[verify req-cry-05]
#[test]
fn a_ballot_for_another_node_is_rejected() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);

    let payload = governance_payload(1, &[&alice, &bob], space());
    let node = node_by(&alice, &payload);
    // A second governance node with a different payload, so a different NodeId.
    let other_payload = governance_payload(2, &[&alice, &bob], space());
    let other = node_by(&alice, &other_payload);
    assert_ne!(other.signing_digest(), node.signing_digest());

    let directory = Directory::new(&[&alice, &bob]);
    // `bob`'s ballot is addressed to `other`. Approvals are bound to one exact
    // NodeId, so replaying it onto `node` must fail.
    assert_err(
        verify_governance(
            &node,
            &[ballot(&other, &bob)],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 1,
            distinct: 0,
        },
    );
    let tally = verify_governance(
        &node,
        &[ballot(&other, &bob), ballot(&node, &alice)],
        PriorKeyset::of(&payload),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("alice's ballot is for this node");
    assert_eq!(
        tally.ignored()[0].reason,
        CryptoError::GovernanceApprovalNodeMismatch {
            expected: node.signing_digest(),
            found: other.signing_digest(),
        }
    );
}

// r[verify req-cry-05]
#[test]
fn a_forged_ballot_is_rejected() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let mallory = Principal::human(7);

    let payload = governance_payload(2, &[&alice, &bob], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob, &mallory]);

    // `mallory` puts `bob`'s name in the `steward` field and signs with her own
    // key. The seat check passes (bob is seated); the signature is what refuses.
    let mut forged = GovernanceApproval {
        governance_node: NodeId::from_bytes(node.signing_digest()),
        steward: bob.id,
        device_seq: bob.device_seq,
        signature: passband_crypto::Signature::Ed25519([0; 64]),
    };
    forged.signature = mallory.sign_object(&forged);

    assert_err(
        verify_governance(
            &node,
            &[ballot(&node, &alice), forged.clone()],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1,
        },
    );

    // The forgery comes first, so if it shadowed bob's real ballot as a
    // "duplicate" the node would fail. It does not: only a ballot that counted
    // makes a later one a duplicate.
    let tally = verify_governance(
        &node,
        &[forged, ballot(&node, &alice), ballot(&node, &bob)],
        PriorKeyset::of(&payload),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("bob's real ballot still counts");
    assert_eq!(
        tally.ignored(),
        [IgnoredApproval {
            index: 0,
            steward: bob.id,
            reason: CryptoError::InvalidEd25519Signature,
        }]
    );
}

/// Approvals travel beside the node, so whoever relays them can add to the set.
/// No pile of junk may veto a node the stewards actually approved, and the junk
/// is still reported (RFC 002 §4: "an approval counts if").
// r[verify req-cry-05]
#[test]
fn junk_approvals_cannot_veto_a_quorate_node() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);
    let mallory = Principal::human(7);

    let payload = governance_payload(2, &[&alice, &bob, &carol], space());
    let node = node_by(&alice, &payload);
    let other = node_by(
        &alice,
        &governance_payload(3, &[&alice, &bob, &carol], space()),
    );
    let directory = Directory::new(&[&alice, &bob, &carol, &mallory]);

    let mut forged_carol = GovernanceApproval {
        governance_node: NodeId::from_bytes(node.signing_digest()),
        steward: carol.id,
        device_seq: carol.device_seq,
        signature: passband_crypto::Signature::Ed25519([0; 64]),
    };
    forged_carol.signature = mallory.sign_object(&forged_carol);

    let approvals = [
        ballot(&node, &mallory), // 0: no seat
        ballot(&other, &carol),  // 1: another node
        forged_carol,            // 2: bad signature
        ballot(&node, &alice),   // 3: counts
        ballot(&node, &alice),   // 4: duplicate of a counted ballot
        ballot(&node, &bob),     // 5: counts
    ];
    let tally = verify_governance(
        &node,
        &approvals,
        PriorKeyset::of(&payload),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("two real stewards approved it");

    assert_eq!(tally.counted().iter().copied().collect::<Vec<_>>(), {
        let mut ids = vec![alice.id, bob.id];
        ids.sort();
        ids
    });
    let reasons: Vec<_> = tally
        .ignored()
        .iter()
        .map(|ignored| (ignored.index, ignored.reason))
        .collect();
    assert_eq!(
        reasons,
        [
            (
                0,
                CryptoError::StewardBallotNotInKeyset {
                    steward: mallory.id
                }
            ),
            (
                1,
                CryptoError::GovernanceApprovalNodeMismatch {
                    expected: node.signing_digest(),
                    found: other.signing_digest(),
                },
            ),
            (2, CryptoError::InvalidEd25519Signature),
            (4, CryptoError::DuplicateStewardBallot { steward: alice.id }),
        ]
    );
}

// r[verify req-cry-05]
#[test]
fn the_author_signature_alone_is_not_a_ballot() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);

    let payload = governance_payload(2, &[&alice, &bob], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob]);

    // The node is correctly signed by `alice`, but she submitted no approval of
    // her own. One ballot is not 2-of-2: "the author signature […] never counts
    // as an approval" (RFC 002 §4).
    assert_err(
        verify_governance(
            &node,
            &[ballot(&node, &bob)],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1,
        },
    );

    // With her own ballot on top it is quorate, so the refusal was exactly the
    // missing ballot.
    verify_governance(
        &node,
        &[ballot(&node, &alice), ballot(&node, &bob)],
        PriorKeyset::of(&payload),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("author's own ballot completes the quorum");
}

// r[verify req-cry-05]
#[test]
fn a_rotated_keyset_is_checked_against_the_keyset_it_supersedes() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);

    // The rotation node moves to a 1-of-3 keyset that includes `carol`. It must
    // be authorized by the *prior* 2-of-3 keyset, not by the one it installs:
    // otherwise any single new steward could appoint themselves.
    let prior = governance_payload(2, &[&alice, &bob, &carol], space());
    let next = governance_payload(1, &[&carol], space());
    let encoded = passband_proto::canonical_cbor(&next);
    let mut rotation = governed_node(alice.id, alice.device_seq, AT_MS, space(), &encoded);
    alice.sign_node(&mut rotation);

    let directory = Directory::new(&[&alice, &bob, &carol]);

    // `carol` alone is enough under the *next* keyset but not under the prior
    // one, which is the only one that may authorize the change.
    assert_err(
        verify_governance(
            &rotation,
            &[ballot(&rotation, &carol)],
            PriorKeyset::of(&prior),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1,
        },
    );

    // Two prior stewards do authorize it.
    verify_governance(
        &rotation,
        &[ballot(&rotation, &alice), ballot(&rotation, &carol)],
        PriorKeyset::of(&prior),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("the prior keyset authorizes its own replacement");
}

// r[verify req-cry-05]
#[test]
fn a_zero_threshold_keyset_is_malformed() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);

    // `threshold: 0` would make every node trivially quorate, so it is refused
    // before any ballot is touched.
    let payload = governance_payload(0, &[&alice, &bob], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob]);

    assert_err(
        verify_governance(
            &node,
            &[],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::MalformedStewardKeyset {
            threshold: 0,
            stewards: 2,
            reason: KeysetError::ZeroThreshold,
        },
    );
}

// r[verify req-cry-05]
#[test]
fn a_threshold_above_the_seat_count_is_malformed() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);

    // An unsatisfiable gate: 3-of-2. Refused as malformed rather than reported as
    // "not enough ballots", because no set of ballots could ever satisfy it.
    let payload = governance_payload(3, &[&alice, &bob], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob]);

    assert_err(
        verify_governance(
            &node,
            &[ballot(&node, &alice), ballot(&node, &bob)],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::MalformedStewardKeyset {
            threshold: 3,
            stewards: 2,
            reason: KeysetError::ThresholdAboveStewards {
                threshold: 3,
                stewards: 2,
            },
        },
    );
}

// r[verify req-cry-05]
#[test]
fn a_keyset_with_a_repeated_steward_is_malformed() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);

    // A repeated seat would look like two voters to anything counting seats
    // rather than distinct principals.
    let mut payload = governance_payload(2, &[&alice, &bob], space());
    payload.stewards = vec![alice.id, alice.id];
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice, &bob]);

    assert_err(
        verify_governance(
            &node,
            &[ballot(&node, &alice)],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::MalformedStewardKeyset {
            threshold: 2,
            stewards: 2,
            reason: KeysetError::DuplicateSteward,
        },
    );
}

// r[verify req-cry-05]
#[test]
fn a_non_governance_node_is_refused() {
    let alice = Principal::human(1);
    let payload = governance_payload(1, &[&alice], space());
    let encoded = passband_proto::canonical_cbor(&payload);

    // A `Message` cannot be quorum-checked: M-of-N steward authority covers
    // governance records only, and pretending otherwise would let a caller think
    // a message had been approved.
    let message = Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: space(),
        parents: vec![],
        author: alice.id,
        device_seq: alice.device_seq,
        authored_at_ms: AT_MS,
        kind: NodeKind::Message,
        target: None,
        payload_digest: passband_proto::payload_digest(&encoded),
        payload_len: u32::try_from(encoded.len()).expect("fits"),
        client_nonce: [0; 16],
        signature: passband_crypto::Signature::Ed25519([0; 64]),
    };
    let directory = Directory::new(&[&alice]);

    assert_err(
        verify_governance(
            &message,
            &[],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::NotGovernanceNode {
            kind: NodeKind::Message,
        },
    );
}

// r[verify req-cry-05]
#[test]
fn a_steward_with_no_replayed_log_fails_closed() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);

    let payload = governance_payload(2, &[&alice, &bob], space());
    let node = node_by(&alice, &payload);
    // The directory holds `alice` but not `bob`, so bob's ballot cannot be
    // attributed even though its bytes are fine.
    let directory = Directory::new(&[&alice]);

    assert_err(
        verify_governance(
            &node,
            &[ballot(&node, &alice), ballot(&node, &bob)],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardIdentityUnavailable { steward: bob.id },
    );
}

/// "Cannot check" is only reported when the uncheckable approvals could have made
/// the difference. If quorum is out of reach even counting them as valid, the
/// node is rejected outright, so attaching an approval for a steward nobody holds
/// a log for cannot turn a definitive rejection into a retryable one.
// r[verify req-cry-05]
#[test]
fn cannot_check_is_only_reported_when_it_could_change_the_verdict() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);
    let mallory = Principal::human(7);

    let payload = governance_payload(3, &[&alice, &bob, &carol], space());
    let node = node_by(&alice, &payload);
    // No replayed log for carol.
    let directory = Directory::new(&[&alice, &bob, &mallory]);

    let mut forged_bob = GovernanceApproval {
        governance_node: NodeId::from_bytes(node.signing_digest()),
        steward: bob.id,
        device_seq: bob.device_seq,
        signature: passband_crypto::Signature::Ed25519([0; 64]),
    };
    forged_bob.signature = mallory.sign_object(&forged_bob);

    // alice counts, bob's ballot is forged, carol's cannot be checked: 1 + 1 < 3,
    // so even a valid carol could not make it quorate. Definitive rejection.
    assert_err(
        verify_governance(
            &node,
            &[ballot(&node, &alice), forged_bob, ballot(&node, &carol)],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardThresholdNotMet {
            required: 3,
            distinct: 1,
        },
    );

    // With bob's real ballot, carol's unknown one is exactly the difference:
    // 2 + 1 = 3, so the honest answer is "cannot check".
    assert_err(
        verify_governance(
            &node,
            &[
                ballot(&node, &alice),
                ballot(&node, &bob),
                ballot(&node, &carol),
            ],
            PriorKeyset::of(&payload),
            &directory,
            &NoAdmissionEvidence,
        ),
        CryptoError::StewardIdentityUnavailable { steward: carol.id },
    );
}

// r[verify req-cry-05]
#[test]
fn the_superseding_keyset_must_be_well_formed_too() {
    let alice = Principal::human(1);
    let payload = governance_payload(1, &[&alice], space());
    let node = node_by(&alice, &payload);
    let directory = Directory::new(&[&alice]);

    // A 1-of-1 keyset is legal, so this quorum succeeds; the malformed cases
    // above are the negative control for the same shape.
    verify_governance(
        &node,
        &[ballot(&node, &alice)],
        PriorKeyset::of(&payload),
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("1-of-1 is a legal keyset");
    assert_eq!(payload.visibility, SpaceVisibility::PublicSigned);
}
