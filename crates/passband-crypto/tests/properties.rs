//! Property tests for the signed-record wire contract (RFC 002 §2.5.2).
//!
//! Four properties, each of which a second implementation could plausibly get
//! wrong in a way no single example would catch:
//!
//! 1. **Canonical CBOR round-trip stability.** For every signed type,
//!    `encode(decode(encode(x))) == encode(x)` and `decode` never "repairs" the
//!    value. If the encoder and decoder disagreed about map order, integer width,
//!    or a default, two implementations would derive different digests from the
//!    same record and split.
//! 2. **`PrincipalId` invariance.** The identity depends only on the
//!    signature-absent genesis bytes, so building the same genesis by different
//!    routes — copied struct, decoded-from-bytes, fields assigned in another
//!    order — must give one id.
//! 3. **Replay idempotence.** Replaying a log twice, or replaying it from
//!    re-encoded bytes, must produce an equal `IdentityState`. Replay must be a
//!    pure function of the entries or two peers holding the same log disagree.
//! 4. **Every signed field is covered.** A field-by-field mutation sweep: flipping
//!    any signed field of any signed type must make verification fail, while
//!    swapping only the signature bytes must leave the digest untouched, and
//!    changing the context must fail even for an otherwise perfect signature.
//!
//! Properties 1-3 are proptest-driven because "for all inputs" is the claim.
//! Property 4 is a deterministic enumeration: the field list *is* the spec, so a
//! generated sweep could quietly skip the one field that matters.

mod common;
mod support;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use support::*;

use passband_crypto::{
    CryptoError, KeyLogEntry, PrincipalKeyLog, principal_id, verify_signature, verify_signed_object,
};
// Replay authenticates hybrid key-log signatures, so its tests need ML-DSA-65.
#[cfg(feature = "ml-dsa")]
use passband_crypto::{IdentityState, replay_key_log, replay_key_log_entries};
use passband_proto::{
    CapabilityGrant, DelegatedAction, DelegationCert, DelegationRevoke, GovernanceApproval,
    HandleClaim, KeyLogOp, Node, NodeKind, OperatorAttestation, PrincipalId, ProposedActionKind,
    Signature, SignatureContext, SignedNamingOp, SignedObject, SpaceId, canonical_cbor,
    canonical_decode,
};

/// Encodes, decodes, re-encodes, and asserts the two encodings are identical and
/// the two decoded values are equal.
#[track_caller]
fn assert_round_trip<T>(value: &T, equality: impl Fn(&T, &T) -> bool)
where
    T: minicbor::Encode<()> + for<'b> minicbor::Decode<'b, ()> + std::fmt::Debug,
{
    let first = canonical_cbor(value);
    let decoded: T = canonical_decode(&first).expect("canonical bytes re-decode");
    let second = canonical_cbor(&decoded);
    assert_eq!(
        first,
        second,
        "re-encoding a decoded {} changed the bytes",
        std::any::type_name::<T>()
    );
    let again: T = canonical_decode(&second).expect("re-encoded bytes decode");
    assert!(
        equality(value, &again),
        "canonical CBOR round-trip changed a {}",
        std::any::type_name::<T>()
    );
}

// ---------------------------------------------------------------------------
// 1. Canonical round-trip stability, for each signed type
// ---------------------------------------------------------------------------

// r[verify req-cry-13]
#[test]
fn every_signed_type_round_trips_through_canonical_cbor() {
    let keys = Keys::from_seed(0x21);

    let (node, _) = signed_node(&keys);
    assert_round_trip(&node, |a: &Node, b: &Node| a == b);

    let genesis = genesis_entry(&keys, &keys.root_public(), 1_760_000_000_000);
    assert_round_trip(&genesis, |a: &KeyLogEntry, b: &KeyLogEntry| a == b);
    assert_round_trip(
        &PrincipalKeyLog::new(vec![genesis.clone()]).expect("one-entry log"),
        |a: &PrincipalKeyLog, b: &PrincipalKeyLog| a.entries() == b.entries(),
    );

    assert_round_trip(
        &handle_claim(&keys, 1),
        |a: &HandleClaim, b: &HandleClaim| a == b,
    );
    assert_round_trip(
        &operator_attestation(&keys),
        |a: &OperatorAttestation, b: &OperatorAttestation| a == b,
    );
    assert_round_trip(
        &governance_approval(&keys),
        |a: &GovernanceApproval, b: &GovernanceApproval| a == b,
    );

    let cert = delegation_cert(&keys, principal(0x99), 1_760_000_000_020);
    assert_round_trip(&cert, |a: &DelegationCert, b: &DelegationCert| a == b);
    assert_round_trip(
        &delegation_revoke(&keys, &cert),
        |a: &DelegationRevoke, b: &DelegationRevoke| a == b,
    );
    assert_round_trip(
        &capability_grant(&keys),
        |a: &CapabilityGrant, b: &CapabilityGrant| a == b,
    );
    assert_round_trip(
        &naming_op(&keys),
        |a: &SignedNamingOp, b: &SignedNamingOp| a == b,
    );
}

proptest! {
    // The generated cases must be the same set on every run: the acceptance
    // criterion for this card is "no test depends on randomness that is not
    // seeded/controlled", and `ProptestConfig::default()` carries
    // `rng_seed: RngSeed::Random` (proptest 1.11, `test_runner/config.rs:183`),
    // which reseeds per run unless `PROPTEST_RNG_SEED` happens to be set in the
    // ambient environment — i.e. unless the guarantee is outside our control.
    // Pinning the seed makes a failure here reproducible by anyone, which is the
    // whole point of a regression suite; this is not a fuzzer.
    #![proptest_config(ProptestConfig {
        cases: 24,
        rng_seed: RngSeed::Fixed(0x0bad_c0de_1717_2026),
        ..ProptestConfig::default()
    })]

    /// A node built from arbitrary free fields is byte-stable. Only the fields
    /// that a `Message` may legally vary are generated, so every case is a valid
    /// node rather than a decoder exercise.
    #[test]
    fn node_round_trip_is_byte_stable_for_arbitrary_fields(
        space_byte in any::<u8>(),
        author_byte in any::<u8>(),
        device_seq in 0u32..=u32::MAX,
        authored_at_ms in 0i64..=i64::MAX,
        nonce in any::<[u8; 16]>(),
        payload_len in 0u32..=u32::MAX,
        signature_byte in any::<[u8; 64]>(),
    ) {
        let mut node = base_node();
        node.space_id = SpaceId::from_bytes([space_byte; 32]);
        node.author = PrincipalId::from_bytes([author_byte; 32]);
        node.device_seq = device_seq;
        node.authored_at_ms = authored_at_ms;
        node.client_nonce = nonce;
        node.payload_len = payload_len;
        node.signature = Signature::Ed25519(signature_byte);

        assert_round_trip(&node, |a: &Node, b: &Node| a == b);
    }

    /// The digest of a record depends on its content and never on the route the
    /// struct was built by. Same field values, three constructions.
    #[test]
    // r[verify req-cry-11]
    fn principal_id_is_invariant_under_construction_route(
        root_byte in any::<u8>(),
        standby_byte in any::<u8>(),
        created_at_ms in 0i64..=i64::MAX,
        kind in any::<bool>(),
    ) {
        let keys = Keys::from_seed(root_byte);
        let standby = Keys::from_seed(standby_byte).root_public();

        // Route 1: fields in declaration order.
        let mut direct = genesis_entry(&keys, &standby, created_at_ms);
        if kind {
            direct.op = KeyLogOp::Genesis {
                root_pubkeys: keys.root_public(),
                next_rotation_digest: {
                    let KeyLogOp::Genesis { next_rotation_digest, .. } = &direct.op else {
                        unreachable!()
                    };
                    *next_rotation_digest
                },
                kind: passband_proto::PrincipalKind::Agent(Box::new(passband_proto::AgentMetadata {
                    operator: principal(0x68),
                    display_badge: passband_proto::AgentBadge {
                        label: "jade-agent".to_owned(),
                        model_hint: None,
                    },
                    runtime_kind: passband_proto::RuntimeKind::McpBridge,
                    capabilities_requested: [passband_proto::Capability::Post]
                        .into_iter()
                        .collect(),
                })),
                created_at_ms,
            };
            direct.signature = direct.signature.clone();
        }

        // Route 2: a copied struct with the *signature* replaced by different
        // bytes. The identity covers the signature-absent form, so this must not
        // move it (RFC 002 §2.5.3).
        let mut resigned = direct.clone();
        resigned.signature = Keys::filler_hybrid();

        // Route 3: decoded back from wire bytes and then re-derived.
        let decoded: KeyLogEntry =
            canonical_decode(&canonical_cbor(&direct)).expect("canonical genesis");

        let expected = principal_id(&direct).expect("genesis entry");
        prop_assert_eq!(principal_id(&resigned).expect("genesis"), expected);
        prop_assert_eq!(principal_id(&decoded).expect("genesis"), expected);
        prop_assert_eq!(direct.entry_digest(), resigned.entry_digest());
        prop_assert_eq!(direct.entry_digest(), decoded.entry_digest());

        // And independently: BLAKE3(domain || unsigned), with no crate code.
        let mut preimage = passband_proto::PRINCIPAL_DOMAIN.to_vec();
        preimage.extend_from_slice(&direct.unsigned_cbor());
        let independent: [u8; 32] = blake3::hash(&preimage).into();
        prop_assert_eq!(independent, *expected.as_bytes());
    }

    /// A key log built from arbitrary seeds replays to the same state however
    /// many times it is replayed, and replays identically from re-encoded bytes.
    // Replay authenticates hybrid key-log signatures, so it needs ML-DSA-65.
    #[cfg(feature = "ml-dsa")]
    #[test]
    // r[verify req-cry-11]
    fn replay_is_idempotent_for_arbitrary_logs(
        root_byte in any::<u8>(),
        standby_byte in any::<u8>(),
        device_byte in any::<u8>(),
        device_seq in 0u32..=16,
        created_at_ms in 0i64..=i64::MAX,
        expires_at_ms in 0i64..=i64::MAX,
        revoked in any::<bool>(),
        revoked_at_ms in 0i64..=i64::MAX,
    ) {
        let root = Keys::from_seed(root_byte);
        let standby = Keys::from_seed(standby_byte).root_public();
        let device = Keys::from_seed(device_byte);

        let genesis = genesis_entry(&root, &standby, created_at_ms);
        let issue = device_issue_entry(&root, &genesis, device_seq, &device, expires_at_ms);
        let mut entries = vec![genesis, issue];
        if revoked {
            let previous = entries.last().expect("issue").clone();
            entries.push(device_revoke_entry(&root, &previous, device_seq, revoked_at_ms));
        }

        let first: IdentityState = replay_key_log_entries(&entries).expect("structural log");
        let second: IdentityState = replay_key_log_entries(&entries).expect("structural log");
        prop_assert_eq!(&first, &second);

        // Same entries, arrived at through the wire: decode each, re-wrap, replay.
        let decoded: Vec<KeyLogEntry> = entries
            .iter()
            .map(|entry| canonical_decode(&canonical_cbor(entry)).expect("entry decodes"))
            .collect();
        let from_wire = replay_key_log_entries(&decoded).expect("decoded log replays");
        prop_assert_eq!(&first, &from_wire);

        // And through `PrincipalKeyLog`, which re-checks the hash links.
        let wrapped = PrincipalKeyLog::new(decoded).expect("links survive the round trip");
        prop_assert_eq!(&first, &replay_key_log(&wrapped).expect("replays"));
    }

    /// Rotating the root then replaying twice agrees, and the standby commitment
    /// advances exactly one entry at a time. A replay that mutated the state in
    /// place would pass once and fail twice.
    // Replay authenticates hybrid key-log signatures, so it needs ML-DSA-65.
    #[cfg(feature = "ml-dsa")]
    #[test]
    // r[verify req-cry-11]
    fn rotation_replay_is_idempotent(
        root_byte in any::<u8>(),
        standby_byte in any::<u8>(),
        third_byte in any::<u8>(),
        rotated_at_ms in 0i64..=i64::MAX,
    ) {
        prop_assume!(root_byte != standby_byte && standby_byte != third_byte);
        let root = Keys::from_seed(root_byte);
        let standby = Keys::from_seed(standby_byte);
        let third = Keys::from_seed(third_byte);

        let genesis = genesis_entry(&root, &standby.root_public(), 1_000);
        let rotate = root_rotate_entry(&standby, &genesis, &third.root_public(), rotated_at_ms);
        let entries = vec![genesis, rotate];

        let first = replay_key_log_entries(&entries).expect("pre-committed rotation");
        prop_assert_eq!(first.active_root(), &standby.root_public());
        prop_assert_eq!(&first, &replay_key_log_entries(&entries).expect("again"));
        prop_assert_eq!(first.head_seq(), 1);
    }
}

// ---------------------------------------------------------------------------
// 2 & 3 (deterministic companions): the pinned fixtures must also be idempotent
// ---------------------------------------------------------------------------

// r[verify req-cry-11]
// Replay authenticates hybrid key-log signatures, so it needs ML-DSA-65.
#[cfg(feature = "ml-dsa")]
#[test]
fn replaying_the_committed_fixture_twice_is_equal() {
    let log: PrincipalKeyLog =
        canonical_decode(&fixture_bytes(common::fixtures::DELEGATE_KEY_LOG_CBOR))
            .expect("delegate log decodes");
    let first = replay_key_log(&log).expect("replays");
    let second = replay_key_log(&log).expect("replays again");
    assert_eq!(first, second, "replay must be a pure function of its input");
    assert_eq!(first.head_seq(), 1);
}

// ---------------------------------------------------------------------------
// 4. Field-by-field mutation sweep
// ---------------------------------------------------------------------------

/// One mutable field of one signed type, named so a failure says which field
/// leaked through.
struct Mutation<T> {
    field: &'static str,
    apply: fn(&mut T),
}

/// The sweep: for each type, verify the pristine record, then for every field
/// assert that changing only that field makes verification fail.
#[track_caller]
fn sweep<T>(name: &str, keys: &Keys, pristine: &T, signature: &Signature, mutations: &[Mutation<T>])
where
    T: SignedObject + Clone + PartialEq + std::fmt::Debug,
{
    // The pristine record must verify, or every later assertion is vacuous.
    verify_signed_object(&keys.signer(), pristine, signature)
        .unwrap_or_else(|error| panic!("{name}: pristine record must verify, got {error:?}"));

    for mutation in mutations {
        let mut changed = pristine.clone();
        (mutation.apply)(&mut changed);
        if changed == *pristine {
            panic!(
                "{name}: the `{}` mutation did not change the record",
                mutation.field
            );
        }
        // The signature stays the one that was valid for the pristine record.
        let result = verify_signed_object(&keys.signer(), &changed, signature);
        assert!(
            result.is_err(),
            "{name}: mutating `{}` left the signature valid",
            mutation.field
        );
        // A "cannot check" refusal would make this test vacuous.
        assert!(
            !matches!(
                result,
                Err(CryptoError::MlDsaUnsupported) | Err(CryptoError::MissingMlDsa65Key)
            ),
            "{name}: mutating `{}` produced a cannot-check refusal, not a forgery",
            mutation.field
        );
    }
}

// r[verify req-cry-01]
#[test]
fn mutating_any_signed_node_field_fails_verification() {
    let keys = Keys::from_seed(0x21);
    let (node, _) = signed_node(&keys);
    let mutations = [
        Mutation::<Node> {
            field: "version",
            apply: |n| n.version += 1,
        },
        Mutation::<Node> {
            field: "space_id",
            apply: |n| n.space_id = SpaceId::from_bytes([0x0b; 32]),
        },
        Mutation::<Node> {
            field: "parents",
            apply: |n| n.parents.push(node_id(0x23)),
        },
        Mutation::<Node> {
            field: "author",
            apply: |n| n.author = principal(0x69),
        },
        Mutation::<Node> {
            field: "device_seq",
            apply: |n| n.device_seq += 1,
        },
        Mutation::<Node> {
            field: "authored_at_ms",
            apply: |n| n.authored_at_ms += 1,
        },
        Mutation::<Node> {
            field: "kind",
            apply: |n| n.kind = NodeKind::Post,
        },
        Mutation::<Node> {
            field: "payload_digest",
            apply: |n| n.payload_digest[0] ^= 1,
        },
        Mutation::<Node> {
            field: "payload_len",
            apply: |n| n.payload_len += 1,
        },
        Mutation::<Node> {
            field: "client_nonce",
            apply: |n| n.client_nonce[0] ^= 1,
        },
        // `target` is `Option<NodeId>`, and the encoder emits key 7 *only* when it
        // is present, so the map length itself changes across the two states. A
        // sweep that only ever starts from `None` never encodes key 7 at all, so a
        // bug in the optional-key path would pass it. Both directions are swept:
        // absent -> present here, present -> different and present -> absent on the
        // annotation record underneath.
        Mutation::<Node> {
            field: "target (absent -> present)",
            apply: |n| n.target = Some(node_id(0x55)),
        },
    ];
    sweep("Node", &keys, &node, &node.signature, &mutations);

    // Only an annotation kind may legally carry `target` (`Node::validate` refuses
    // it on every other kind), so the present-value sweep starts from a node the
    // wire contract would accept rather than from a record that only exists to be
    // re-encoded.
    let mut annotation = base_node();
    annotation.kind = NodeKind::Edit;
    annotation.parents.clear();
    annotation.target = Some(node_id(0x56));
    annotation.signature = keys.sign_ed25519(&annotation);
    let target_mutations = [
        Mutation::<Node> {
            field: "target (present -> different)",
            apply: |n| n.target = Some(node_id(0x57)),
        },
        // Clearing the field makes this record an invalid annotation, which is why
        // it is a mutation and not a fixture: `signing_digest` still has to move,
        // because the key disappears from the preimage entirely.
        Mutation::<Node> {
            field: "target (present -> absent)",
            apply: |n| n.target = None,
        },
    ];
    sweep(
        "Node(annotation)",
        &keys,
        &annotation,
        &annotation.signature,
        &target_mutations,
    );
}

/// A key-log entry and a handle claim *must* carry a real hybrid signature
/// (RFC 002 §2.5.3, §2.5.6), and no correct signature of that shape can be
/// produced without the PQ half. Rather than sweep a record whose pristine
/// signature would be structural filler — which would make "it verifies" a lie —
/// these two sweeps require the feature.
#[cfg(feature = "ml-dsa")]
// r[verify req-cry-11]
#[test]
fn mutating_any_signed_keylog_field_fails_verification() {
    let keys = Keys::from_seed(0x21);
    let entry = genesis_entry(&keys, &keys.root_public(), 1_760_000_000_000);
    let mutations = [
        Mutation::<KeyLogEntry> {
            field: "log_seq",
            apply: |e| e.log_seq += 1,
        },
        // A genesis entry's `prev_entry_hash` is `None`; giving it one changes the
        // preimage even though `validate()` would then refuse the entry.
        Mutation::<KeyLogEntry> {
            field: "prev_entry_hash",
            apply: |e| e.prev_entry_hash = Some(minicbor::bytes::ByteArray::from([0x01; 32])),
        },
        Mutation::<KeyLogEntry> {
            field: "op.created_at_ms",
            apply: |e| {
                if let KeyLogOp::Genesis { created_at_ms, .. } = &mut e.op {
                    *created_at_ms += 1;
                }
            },
        },
        Mutation::<KeyLogEntry> {
            field: "op.kind",
            apply: |e| {
                if let KeyLogOp::Genesis { kind, .. } = &mut e.op {
                    *kind = passband_proto::PrincipalKind::Agent(Box::new(
                        passband_proto::AgentMetadata {
                            operator: principal(0x68),
                            display_badge: passband_proto::AgentBadge {
                                label: "jade-agent".to_owned(),
                                model_hint: None,
                            },
                            runtime_kind: passband_proto::RuntimeKind::McpBridge,
                            capabilities_requested: std::iter::empty().collect(),
                        },
                    ));
                }
            },
        },
    ];
    sweep("KeyLogEntry", &keys, &entry, &entry.signature, &mutations);
}

// r[verify req-cry-10]
#[test]
fn mutating_any_signed_certificate_field_fails_verification() {
    let keys = Keys::from_seed(0x21);
    let cert = delegation_cert(&keys, principal(0x99), 1_760_000_000_020);

    // `cert_id` is deliberately **not** in this sweep. It is not signed: it *is* the
    // digest, recomputed by `compute_cert_id()` for the signature-absent form, so a
    // stale `cert_id` cannot invalidate a signature — it is caught by `validate()`
    // on decode instead (`abi_relabelled_cert_id_is_rejected` pins that). Sweeping it
    // here would only be testing a field the wire contract defines as derived.
    let mutations = [
        Mutation::<DelegationCert> {
            field: "delegator",
            apply: |c| c.delegator = principal(0x69),
        },
        Mutation::<DelegationCert> {
            field: "delegator_device_seq",
            apply: |c| c.delegator_device_seq += 1,
        },
        Mutation::<DelegationCert> {
            field: "delegate",
            apply: |c| c.delegate = principal(0x9a),
        },
        Mutation::<DelegationCert> {
            field: "space_scope",
            apply: |c| c.space_scope = Some(SpaceId::from_bytes([0x0b; 32])),
        },
        Mutation::<DelegationCert> {
            field: "allowed_actions",
            apply: |c| {
                c.allowed_actions = [DelegatedAction::Propose {
                    action_kind: ProposedActionKind::MoveRun,
                }]
                .into_iter()
                .collect();
            },
        },
        Mutation::<DelegationCert> {
            field: "issued_at_ms",
            apply: |c| c.issued_at_ms += 1,
        },
        Mutation::<DelegationCert> {
            field: "expires_at_ms",
            apply: |c| c.expires_at_ms += 1,
        },
    ];
    sweep(
        "DelegationCert",
        &keys,
        &cert,
        &cert.delegator_signature,
        &mutations,
    );
}

#[cfg(feature = "ml-dsa")]
// r[verify req-cry-09]
#[test]
fn mutating_any_signed_handle_claim_field_fails_verification() {
    let keys = Keys::from_seed(0x21);
    let claim = handle_claim(&keys, 7);
    let mutations = [
        Mutation::<HandleClaim> {
            field: "principal",
            apply: |c| c.principal = principal(0x69),
        },
        Mutation::<HandleClaim> {
            field: "claim_seq",
            apply: |c| c.claim_seq += 1,
        },
        Mutation::<HandleClaim> {
            field: "handles",
            apply: |c| c.handles = vec!["ellie.example".to_owned()],
        },
        Mutation::<HandleClaim> {
            field: "issued_at_ms",
            apply: |c| c.issued_at_ms += 1,
        },
    ];
    sweep("HandleClaim", &keys, &claim, &claim.signature, &mutations);
}

// r[verify req-cry-05]
#[test]
fn mutating_any_signed_attestation_or_ballot_field_fails_verification() {
    let keys = Keys::from_seed(0x21);

    let attestation = operator_attestation(&keys);
    let attestation_mutations = [
        Mutation::<OperatorAttestation> {
            field: "agent",
            apply: |a| a.agent = principal(0xf1),
        },
        Mutation::<OperatorAttestation> {
            field: "operator",
            apply: |a| a.operator = principal(0x69),
        },
        Mutation::<OperatorAttestation> {
            field: "operator_device_seq",
            apply: |a| a.operator_device_seq += 1,
        },
        Mutation::<OperatorAttestation> {
            field: "metadata_digest",
            apply: |a| a.metadata_digest = minicbor::bytes::ByteArray::from([0x4e; 32]),
        },
        Mutation::<OperatorAttestation> {
            field: "issued_at_ms",
            apply: |a| a.issued_at_ms += 1,
        },
    ];
    sweep(
        "OperatorAttestation",
        &keys,
        &attestation,
        &attestation.signature,
        &attestation_mutations,
    );

    // A `GovernanceApproval` signs the governance node's exact `NodeId` and nothing
    // else (RFC 002 §2.5.2 table: "`d` is the governance node's `NodeId`"). `steward`
    // and `device_seq` are attribution, checked by `verify_governance` against the
    // prior keyset and the device rules — not part of the signature. So the only
    // field a mutation can break *here* is the node it names, and the attribution
    // fields are covered by their own named tests in `governance_policy.rs`.
    let ballot = governance_approval(&keys);
    let ballot_mutations = [Mutation::<GovernanceApproval> {
        field: "governance_node",
        apply: |a| a.governance_node = node_id(0x78),
    }];
    sweep(
        "GovernanceApproval",
        &keys,
        &ballot,
        &ballot.signature,
        &ballot_mutations,
    );

    let revoke = delegation_revoke(
        &keys,
        &delegation_cert(&keys, principal(0x99), 1_760_000_000_020),
    );
    let revoke_mutations = [
        Mutation::<DelegationRevoke> {
            field: "cert_id",
            apply: |r| r.cert_id = passband_proto::DelegationId::from_bytes([0x01; 32]),
        },
        Mutation::<DelegationRevoke> {
            field: "delegator",
            apply: |r| r.delegator = principal(0x69),
        },
        Mutation::<DelegationRevoke> {
            field: "delegator_device_seq",
            apply: |r| r.delegator_device_seq += 1,
        },
        Mutation::<DelegationRevoke> {
            field: "revoked_at_ms",
            apply: |r| r.revoked_at_ms += 1,
        },
    ];
    sweep(
        "DelegationRevoke",
        &keys,
        &revoke,
        &revoke.signature,
        &revoke_mutations,
    );

    let grant = capability_grant(&keys);
    // `grant_id` is derived the same way `cert_id` is (RFC 002 §2.5.5), so it is
    // excluded here for the same reason and covered by the derived-id test instead.
    let grant_mutations = [
        Mutation::<CapabilityGrant> {
            field: "subject",
            apply: |g| g.subject = principal(0x9a),
        },
        Mutation::<CapabilityGrant> {
            field: "scope",
            apply: |g| g.scope = passband_proto::CapabilityScope::Space { id: space(0x0b) },
        },
        Mutation::<CapabilityGrant> {
            field: "capabilities",
            apply: |g| g.capabilities = [passband_proto::Capability::Speak].into_iter().collect(),
        },
        Mutation::<CapabilityGrant> {
            field: "issued_by",
            apply: |g| g.issued_by = principal(0x69),
        },
        Mutation::<CapabilityGrant> {
            field: "issuer_device_seq",
            apply: |g| g.issuer_device_seq += 1,
        },
        Mutation::<CapabilityGrant> {
            field: "issued_at_ms",
            apply: |g| g.issued_at_ms += 1,
        },
        Mutation::<CapabilityGrant> {
            field: "expires_at_ms",
            apply: |g| g.expires_at_ms = Some(1_760_000_000_999),
        },
    ];
    sweep(
        "CapabilityGrant",
        &keys,
        &grant,
        &grant.signature,
        &grant_mutations,
    );

    let naming = naming_op(&keys);
    // `op_id` is the derived content address (`compute_op_id`), so it is excluded
    // for the same reason as `cert_id`/`grant_id`.
    let naming_mutations = [
        Mutation::<SignedNamingOp> {
            field: "space_id",
            apply: |o| o.space_id = space(0x0b),
        },
        Mutation::<SignedNamingOp> {
            field: "actor",
            apply: |o| o.actor = principal(0x69),
        },
        Mutation::<SignedNamingOp> {
            field: "device_seq",
            apply: |o| o.device_seq += 1,
        },
        Mutation::<SignedNamingOp> {
            field: "prev_op_id",
            apply: |o| o.prev_op_id = Some(minicbor::bytes::ByteArray::from([0x02; 32])),
        },
        Mutation::<SignedNamingOp> {
            field: "authored_at_ms",
            apply: |o| o.authored_at_ms += 1,
        },
        Mutation::<SignedNamingOp> {
            field: "op",
            apply: |o| {
                o.op = passband_proto::NamingOpKind::Rename {
                    topic_id: topic(0x55),
                    slug: "renamed-again".to_owned(),
                };
            },
        },
        // `proposal_ref` is `Option<NodeId>` and is encoded as the seventh element of
        // `UnsignedNamingOp` (`passband-proto` `types.rs`), so it is signed content,
        // not attribution: dropping it would let a node be re-labelled as
        // unproposal'd without moving `op_id`. The fixture starts at `None`, so the
        // present path is swept on a second record underneath — an optional field
        // only tested from one side is a field whose other encoding is untested.
        //
        // Mutating this (or `op`, above) leaves the stored `op_id` stale, which
        // `validate()` would refuse on decode. That is deliberate: verification here
        // is over the digest the signature covers, and the point of the sweep is that
        // the *signature* moves, not that the record is still decodable.
        Mutation::<SignedNamingOp> {
            field: "proposal_ref (absent -> present)",
            apply: |o| o.proposal_ref = Some(node_id(0x58)),
        },
    ];
    sweep(
        "SignedNamingOp",
        &keys,
        &naming,
        &naming.signature,
        &naming_mutations,
    );

    // The same record with a proposal reference already set, so the `present`
    // encoding is the pristine case rather than an unreachable branch.
    let mut proposed = naming.clone();
    proposed.proposal_ref = Some(node_id(0x59));
    proposed.op_id = minicbor::bytes::ByteArray::from(proposed.compute_op_id());
    proposed.signature = keys.sign_ed25519(&proposed);
    let proposed_mutations = [
        Mutation::<SignedNamingOp> {
            field: "proposal_ref (present -> different)",
            apply: |o| o.proposal_ref = Some(node_id(0x5a)),
        },
        Mutation::<SignedNamingOp> {
            field: "proposal_ref (present -> absent)",
            apply: |o| o.proposal_ref = None,
        },
    ];
    sweep(
        "SignedNamingOp(proposed)",
        &keys,
        &proposed,
        &proposed.signature,
        &proposed_mutations,
    );
}

/// The signature field is *not* part of any signed type's preimage (RFC 002
/// §2.5.2: every type signs its signature-absent form). Two consequences, and the
/// test pins both halves because they are easy to conflate:
///
/// 1. Swapping the stored signature cannot move a digest. So a record cannot be
///    invalidated by editing the signature *bytes* — which is why verification must
///    always check the signature that arrived rather than the one in the struct.
/// 2. Swapping the signature still cannot make a valid record out of an honest one:
///    the substituted bytes do not verify.
///
/// Getting this backwards would make "re-signed after mutation" look detectable when
/// it is not, so the test asserts the digest equality *and* the verification verdict
/// separately instead of one blanket `is_err`.
#[test]
fn the_signature_field_is_excluded_from_every_digest() {
    let keys = Keys::from_seed(0x21);

    let (node, node_signature) = signed_node(&keys);
    let mut resigned_node = node.clone();
    resigned_node.signature = Keys::filler_hybrid();
    assert_eq!(
        node.signing_digest(),
        resigned_node.signing_digest(),
        "a node's NodeId preimage excludes key 11"
    );
    // The original signature still verifies the *content*, because the content did
    // not change — the struct's `signature` field is not in its own preimage. That is
    // the correct behaviour (RFC 002 §2.5.2), so this asserts the digest equality
    // rather than a refusal: a node whose stored signature was swapped is caught by
    // verifying the signature that arrived, which is what `verify_node_bytes` does
    // over exact received bytes.
    verify_signed_object(&keys.signer(), &resigned_node, &node_signature)
        .expect("the preimage excludes key 11, so the old signature still holds");

    let cert = delegation_cert(&keys, principal(0x99), 1_760_000_000_020);
    let mut resigned_cert = cert.clone();
    let original = cert.delegator_signature.clone();
    resigned_cert.delegator_signature = Signature::Ed25519([0x7f; 64]);
    assert_eq!(
        cert.signing_digest(),
        resigned_cert.signing_digest(),
        "cert_id covers `unsigned(cert)`, not the signature"
    );
    // Substituting the signature bytes does not change the digest, so the *original*
    // signature still verifies the certificate's content. What a swap cannot do is
    // produce a valid record from the substituted bytes:
    verify_signed_object(&keys.signer(), &resigned_cert, &original)
        .expect("`unsigned(cert)` excludes the signature, so the old signature holds");
    assert!(
        verify_signed_object(
            &keys.signer(),
            &resigned_cert,
            &resigned_cert.delegator_signature
        )
        .is_err(),
        "the substituted signature bytes must not verify"
    );

    // `HandleClaim` and the two Ed25519-only records sign a hash of their
    // unsigned CBOR for the same reason.
    let claim = handle_claim(&keys, 1);
    let mut resigned_claim = claim.clone();
    resigned_claim.signature = Keys::filler_hybrid();
    assert_eq!(claim.signing_digest(), resigned_claim.signing_digest());

    let attestation = operator_attestation(&keys);
    let mut resigned_attestation = attestation.clone();
    resigned_attestation.signature = Signature::Ed25519([0x7f; 64]);
    assert_eq!(
        attestation.signing_digest(),
        resigned_attestation.signing_digest()
    );

    let grant = capability_grant(&keys);
    let mut resigned_grant = grant.clone();
    resigned_grant.signature = Signature::Ed25519([0x7f; 64]);
    assert_eq!(grant.signing_digest(), resigned_grant.signing_digest());
}

/// A perfect signature over the right digest under the wrong context must fail.
/// This is `REQ-CRY-08` as a property of the whole signed-type set rather than of
/// one hand-picked pair.
// r[verify req-cry-08]
#[test]
fn every_signed_type_refuses_its_signature_under_another_context() {
    let keys = Keys::from_seed(0x21);

    let (node, _) = signed_node(&keys);
    let cert = delegation_cert(&keys, principal(0x99), 1_760_000_000_020);
    let attestation = operator_attestation(&keys);
    let ballot = governance_approval(&keys);
    let grant = capability_grant(&keys);
    let naming = naming_op(&keys);
    let revoke = delegation_revoke(&keys, &cert);
    #[cfg(feature = "ml-dsa")]
    let entry = genesis_entry(&keys, &keys.root_public(), 1_760_000_000_000);

    // (name, digest, the signature a *correct* signer produced, its real context)
    #[cfg_attr(not(feature = "ml-dsa"), allow(unused_mut))]
    let mut cases: Vec<(&str, [u8; 32], Vec<u8>, SignatureContext)> = vec![
        (
            "Node",
            node.signing_digest(),
            node.signature.as_bytes(),
            SignatureContext::Node,
        ),
        (
            "DelegationCert",
            cert.signing_digest(),
            cert.delegator_signature.as_bytes(),
            SignatureContext::DelegationCert,
        ),
        (
            "OperatorAttestation",
            attestation.signing_digest(),
            attestation.signature.as_bytes(),
            SignatureContext::OperatorAttestation,
        ),
        (
            "GovernanceApproval",
            ballot.signing_digest(),
            ballot.signature.as_bytes(),
            SignatureContext::Governance,
        ),
        (
            "DelegationRevoke",
            revoke.signing_digest(),
            revoke.signature.as_bytes(),
            SignatureContext::DelegationRevoke,
        ),
        (
            "CapabilityGrant",
            grant.signing_digest(),
            grant.signature.as_bytes(),
            SignatureContext::CapabilityGrant,
        ),
        (
            "SignedNamingOp",
            naming.signing_digest(),
            naming.signature.as_bytes(),
            SignatureContext::NamingOp,
        ),
    ];
    // The two hybrid-signed records only have a *real* signature with the PQ half
    // compiled in; without it their fixture signature is structural filler and the
    // "own context verifies" sanity check below could not pass.
    #[cfg(feature = "ml-dsa")]
    {
        let claim = handle_claim(&keys, 1);
        cases.push((
            "HandleClaim",
            claim.signing_digest(),
            claim.signature.as_bytes(),
            SignatureContext::HandleClaim,
        ));
        cases.push((
            "KeyLogEntry",
            entry.signing_digest(),
            entry.signature.as_bytes(),
            SignatureContext::KeyLog,
        ));
    }

    // Every pair of distinct contexts must be refused, in both directions. The
    // signature is Ed25519-only in most cases here, so this needs no PQ feature.
    for (name, digest, signature_bytes, context) in &cases {
        for other in SignatureContext::ALL {
            if other == *context {
                continue;
            }
            if other == SignatureContext::DeviceCert {
                // Reserved: the context check fires before any key work, which the
                // fixture-consistency test pins separately.
                continue;
            }
            // Rebuild the Ed25519 half so a hybrid case degrades to its Ed25519
            // half: the refusal must come from the context prefix, not from a
            // missing PQ key.
            let ed25519: [u8; 64] = signature_bytes
                .as_slice()
                .try_into()
                .unwrap_or_else(|_| signature_bytes[..64].try_into().expect("64-byte prefix"));
            let result = verify_signature(
                other,
                digest,
                &keys.ed25519_public(),
                None,
                &Signature::Ed25519(ed25519),
            );
            assert!(
                result.is_err(),
                "{name}: a signature minted for {context} verified as {other}"
            );
            assert!(
                !matches!(
                    result,
                    Err(CryptoError::MlDsaUnsupported) | Err(CryptoError::MissingMlDsa65Key)
                ),
                "{name}: the cross-context refusal was a cannot-check, not a mismatch"
            );
        }

        // Sanity: it *does* verify under its own context, so the loop above is not
        // failing for an unrelated reason.
        let ed25519: [u8; 64] = signature_bytes[..64].try_into().expect("64-byte prefix");
        verify_signature(
            *context,
            digest,
            &keys.ed25519_public(),
            None,
            &Signature::Ed25519(ed25519),
        )
        .unwrap_or_else(|error| panic!("{name}: its own signature must verify, got {error:?}"));
    }
}

/// Decodes a hex fixture literal from `tests/common/fixtures.rs`, so the pinned
/// bytes live in exactly one place.
#[cfg(feature = "ml-dsa")]
fn fixture_bytes(literal: &str) -> Vec<u8> {
    literal
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex"))
        .collect()
}
