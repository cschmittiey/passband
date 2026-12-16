mod common;
mod identity;

use passband_proto::*;
use proptest::prelude::any;
use std::path::Path;

fn vector(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/wire")
        .join(format!("{name}.hex"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let hex = text.trim();
    assert_eq!(hex.len() % 2, 0, "hex length in {name}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn assert_wire(name: &str, fixture: &WireNode) {
    let expected = vector(name);
    let encoded = canonical_cbor(fixture);
    assert_eq!(encoded, expected, "canonical bytes for {name}");
    let decoded: WireNode = decode_wire_node(&expected).expect("decode golden WireNode");
    assert_eq!(&decoded, fixture, "decoded value for {name}");
    fixture.verify_payload().expect("payload commitment");
}

// r[verify req-wire-01]
#[test]
fn every_node_kind_matches_committed_hex() {
    let cases = [
        (common::ROOT_MESSAGE, NodeKind::Message, 1),
        (common::MERGE_MESSAGE, NodeKind::Message, 2),
        (common::POST_SOURCE_COMMITS, NodeKind::Post, 3),
        (common::EDIT, NodeKind::Edit, 5),
        (common::REDACT, NodeKind::Redact, 7),
        (common::REACTION, NodeKind::Reaction, 8),
        (common::PROPOSAL, NodeKind::Proposal, 9),
        (common::GOVERNANCE, NodeKind::Governance, 10),
        (common::CRYSTALLIZE, NodeKind::Crystallize, 11),
        (common::PROPOSAL_DECISION, NodeKind::ProposalDecision, 12),
        (common::VOTE, NodeKind::Vote, 13),
        (common::SYSTEM_EVENT, NodeKind::SystemEvent, 14),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (name, kind, nonce) in cases {
        seen.insert(kind);
        assert_wire(name, &common::wire(kind, nonce));
    }
    assert_eq!(seen.len(), NodeKind::ALL.len());
    assert_wire(common::POST_CROSS_POSTS, &common::cross_post());
    assert_wire(common::HYBRID_SIGNED, &common::hybrid_signed());
}

// r[verify req-dag-12]
#[test]
fn purged_vector_keeps_signed_envelope_and_identity() {
    let populated = common::wire(NodeKind::Message, 1);
    let purged = WireNode {
        envelope: populated.envelope.clone(),
        payload: None,
    };
    assert_wire(common::PURGED, &purged);
    assert_eq!(node_id(&purged.envelope), node_id(&populated.envelope));
    purged.verify_payload().expect("purged payload is legal");
}

// r[verify req-dag-13]
#[test]
fn all_naming_variants_roundtrip_and_recompute_ids() {
    for (name, op) in common::naming_ops() {
        let bytes = canonical_cbor(&op);
        assert_eq!(bytes, vector(name), "canonical bytes for {name}");
        let decoded: SignedNamingOp = canonical_decode(&bytes).expect("verified naming op");
        assert_eq!(decoded, op);
        assert_eq!(decoded.compute_op_id().as_slice(), decoded.op_id.as_slice());
        let mut changed_signature = op.clone();
        changed_signature.signature = Signature::Hybrid {
            ed25519: [99; 64],
            ml_dsa_65: vec![100; 3309],
        };
        assert_eq!(op.compute_op_id(), changed_signature.compute_op_id());
    }
}

// r[verify req-wire-01]
#[test]
fn every_frame_and_refusal_matches_committed_hex() {
    for (name, frame) in common::frames() {
        let bytes = frame_encode(&frame);
        let expected = vector(name);
        assert_eq!(bytes, expected, "length-prefixed frame bytes for {name}");
        assert_eq!(frame_decode(&expected).expect("decode frame"), frame);
    }
    for (name, refusal) in common::refusals() {
        let bytes = canonical_cbor(&refusal);
        assert_eq!(bytes, vector(name), "refusal bytes for {name}");
        assert_eq!(
            canonical_decode::<RefusalCode>(&bytes).expect("refusal"),
            refusal
        );
    }
    let cursor = common::cursor();
    let bytes = canonical_cbor(&cursor);
    assert_eq!(bytes, vector("stream-cursor"));
    assert_eq!(
        canonical_decode::<StreamCursor>(&bytes).expect("cursor"),
        cursor
    );
}

#[test]
fn constants_and_closed_enums_are_pinned() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(MAX_PARENTS, 16);
    assert_eq!(MAX_NODE_BYTES, 65_536);
    assert_eq!(MAX_FRAME_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_FUTURE_SKEW_MS, 300_000);
    assert_eq!(LOG_GAP_BUCKET_COUNT, 60);
    assert_eq!(LOG_GAP_BASE_MS, 1_000);
    assert_eq!(LOG_GAP_RATIO_NUMERATOR * 4, LOG_GAP_RATIO_DENOMINATOR * 5);
    assert_eq!(log_gap_bucket(0), 0);
    assert_eq!(log_gap_bucket(999), 0);
    assert_eq!(log_gap_bucket(1_000), 1);
    assert_eq!(log_gap_bucket(1_249), 1);
    assert_eq!(log_gap_bucket(1_250), 2);
    assert_eq!(log_gap_bucket(u64::MAX), LOG_GAP_OVERFLOW_BUCKET);
    for (index, kind) in NodeKind::ALL.into_iter().enumerate() {
        assert_eq!(kind as usize, index);
        assert!(canonical_decode::<NodeKind>(&canonical_cbor(&kind)).is_ok());
    }
    assert!(canonical_decode::<NodeKind>(&[0x0b]).is_err());
    for visibility in SpaceVisibility::ALL {
        assert_eq!(
            canonical_decode::<SpaceVisibility>(&canonical_cbor(visibility)).expect("visibility"),
            *visibility
        );
    }
    assert!(canonical_decode::<SpaceVisibility>(&[3]).is_err());
}

// r[verify req-wire-02]
#[test]
fn strict_negative_corpus_covers_every_rejection_class() {
    // Each class must fail in the canonical validator with its own typed
    // error, not incidentally as a schema type mismatch.
    type Check = fn(&DecodeError) -> bool;
    let cases: &[(&[u8], &str, Check)] = &[
        (&[0x18, 0x00], "non-shortest integer", |e| {
            matches!(e, DecodeError::NonShortest { offset: 0 })
        }),
        (&[0x19, 0x00, 0x17], "non-shortest u16", |e| {
            matches!(e, DecodeError::NonShortest { .. })
        }),
        (&[0x58, 0x01, 0x00], "non-shortest byte length", |e| {
            matches!(e, DecodeError::NonShortest { .. })
        }),
        (&[0xa2, 1, 0, 0, 0], "unsorted map", |e| {
            matches!(e, DecodeError::UnsortedMapKeys { offset: 3 })
        }),
        (&[0xa2, 0, 0, 0, 1], "duplicate map key", |e| {
            matches!(e, DecodeError::DuplicateMapKey { offset: 3 })
        }),
        (&[0x9f, 0xff], "indefinite array", |e| {
            matches!(e, DecodeError::Indefinite { offset: 0 })
        }),
        (&[0xbf, 0xff], "indefinite map", |e| {
            matches!(e, DecodeError::Indefinite { offset: 0 })
        }),
        (&[0x5f, 0x40, 0xff], "indefinite bytes", |e| {
            matches!(e, DecodeError::Indefinite { offset: 0 })
        }),
        (&[0xfa, 0, 0, 0, 0], "float", |e| {
            matches!(e, DecodeError::Unsupported { .. })
        }),
        (&[0xc0, 0], "tag", |e| {
            matches!(e, DecodeError::Unsupported { .. })
        }),
        (&[0x00, 0x00], "trailing bytes", |e| {
            matches!(e, DecodeError::TrailingBytes { offset: 1 })
        }),
        (&[0x61, 0xff], "invalid utf8", |e| {
            matches!(e, DecodeError::Type { .. })
        }),
    ];
    for (bytes, name, check) in cases {
        // The canonical validator runs before any typed decode, so matching the
        // specific variant (not just `is_err`) is what proves the rule.
        let error = canonical_decode::<u8>(bytes).expect_err(name);
        assert!(check(&error), "{name}: got {error:?}");
    }

    // An array is only a set once the schema says so, so set order is checked
    // by `SortedSet`'s decode rather than the byte validator. A bare
    // `BTreeSet` would accept both of these and normalize them to `[1, 2]`.
    let set_cases: &[(&[u8], &str, Check)] = &[
        (&[0x82, 0x02, 0x01], "unsorted set", |e| {
            matches!(e, DecodeError::UnsortedSet { offset: 2 })
        }),
        (&[0x82, 0x01, 0x01], "duplicate set element", |e| {
            matches!(e, DecodeError::DuplicateSetElement { offset: 2 })
        }),
    ];
    for (bytes, name, check) in set_cases {
        let error = canonical_decode::<SortedSet<u8>>(bytes).expect_err(name);
        assert!(check(&error), "{name}: got {error:?}");
    }
    let sorted: SortedSet<u8> = canonical_decode(&[0x82, 0x01, 0x02]).expect("sorted set");
    assert_eq!(canonical_cbor(&sorted), [0x82, 0x01, 0x02]);
}

/// Replaces the single occurrence of `needle` in `haystack` with `with`.
fn splice(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let at = haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("needle present");
    assert!(
        haystack[at + 1..]
            .windows(needle.len())
            .all(|window| window != needle),
        "needle must be unique"
    );
    let mut out = haystack[..at].to_vec();
    out.extend_from_slice(with);
    out.extend_from_slice(&haystack[at + needle.len()..]);
    out
}

/// A definite array header followed by already-encoded items.
fn raw_array(items: &[&[u8]]) -> Vec<u8> {
    let mut out = canonical_cbor(&(items.len() as u64));
    out[0] |= 0x80;
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// `(start, end)` byte ranges of each `key, value` entry in a Node map.
fn map_entries(signed: &[u8]) -> Vec<(usize, usize)> {
    let mut d = minicbor::Decoder::new(signed);
    let count = d.map().expect("map").expect("definite");
    (0..count)
        .map(|_| {
            let start = d.position();
            d.u8().expect("key");
            d.skip().expect("value");
            (start, d.position())
        })
        .collect()
}

// r[verify req-wire-02]
#[test]
fn noncanonical_signed_envelopes_are_rejected_not_normalized() {
    let signed = canonical_cbor(&common::wire(NodeKind::Message, 1).envelope);
    let entries = map_entries(&signed);
    let entry = |i: usize| &signed[entries[i].0..entries[i].1];

    // Swap entries 0 and 1: same content, unsorted keys.
    let mut swapped = vec![signed[0]];
    swapped.extend_from_slice(entry(1));
    swapped.extend_from_slice(entry(0));
    swapped.extend_from_slice(&signed[entries[2].0..]);
    assert!(matches!(
        decode_node(&swapped),
        Err(DecodeError::UnsortedMapKeys { .. })
    ));

    // Repeat entry 0 with the header count bumped: duplicate key.
    let mut duplicated = vec![signed[0] + 1];
    duplicated.extend_from_slice(entry(0));
    duplicated.extend_from_slice(&signed[1..]);
    assert!(matches!(
        decode_node(&duplicated),
        Err(DecodeError::DuplicateMapKey { .. })
    ));

    // Widen `4: device_seq = 7` from `07` to `18 07`: same value, non-shortest.
    let (seq_start, seq_end) = entries[4];
    assert_eq!(&signed[seq_start..seq_end], &[0x04, 0x07]);
    let mut widened = signed[..seq_start].to_vec();
    widened.extend_from_slice(&[0x04, 0x18, 0x07]);
    widened.extend_from_slice(&signed[seq_end..]);
    assert!(matches!(
        decode_node(&widened),
        Err(DecodeError::NonShortest { .. })
    ));

    // None of these ever yields an identity, so nothing gets normalized.
    for bytes in [&swapped, &duplicated, &widened] {
        assert!(node_id_from_signed_bytes(bytes).is_err());
    }

    // A signed grant whose capability set is reordered or repeated is refused
    // with the set class, never re-sorted into a "valid" grant.
    let grant = common::grant();
    let signed = canonical_cbor(&grant);
    assert_eq!(
        canonical_decode::<CapabilityGrant>(&signed).expect("grant"),
        grant
    );
    let set = canonical_cbor(&grant.capabilities);
    let caps: Vec<Vec<u8>> = grant.capabilities.iter().map(canonical_cbor).collect();
    let reordered = splice(&signed, &set, &raw_array(&[&caps[1], &caps[0], &caps[2]]));
    assert!(matches!(
        canonical_decode::<CapabilityGrant>(&reordered),
        Err(DecodeError::UnsortedSet { .. })
    ));
    let repeated = splice(&signed, &set, &raw_array(&[&caps[0], &caps[0], &caps[1]]));
    assert!(matches!(
        canonical_decode::<CapabilityGrant>(&repeated),
        Err(DecodeError::DuplicateSetElement { .. })
    ));
}

// r[verify req-wire-02]
#[test]
fn set_typed_wire_fields_reject_unsorted_and_duplicate_elements() {
    let (first, second) = (common::node_id(1), common::node_id(2));
    let mut topic = Topic {
        topic_id: common::topic(1),
        slug: "general".to_owned(),
        default_lens: LensKind::Stream,
        origins: SortedSet::from([first, second]),
        leaves: SortedSet::from([first, second]),
        original_origin: first,
    };
    let state = Layer2State {
        topics: [(topic.topic_id, topic.clone())].into(),
        merge_homes: [(first, second), (second, first)].into(),
        move_ledger: Vec::new(),
    };
    let topic_bytes = canonical_cbor(&topic);
    let state_bytes = canonical_cbor(&state);

    // Already-sorted sets round-trip byte-identically through both types.
    assert_eq!(
        canonical_decode::<Topic>(&topic_bytes).expect("topic"),
        topic
    );
    assert_eq!(
        canonical_cbor(&canonical_decode::<Layer2State>(&state_bytes).expect("state")),
        state_bytes
    );

    // `origins` and `leaves` encode identically here, so give `leaves` a
    // distinct value before splicing to keep each needle unique.
    topic.leaves = SortedSet::from([second]);
    let topic_bytes = canonical_cbor(&topic);
    let state_bytes = canonical_cbor(&Layer2State {
        topics: [(topic.topic_id, topic.clone())].into(),
        ..state.clone()
    });
    let (a, b) = (canonical_cbor(&first), canonical_cbor(&second));
    let origins = canonical_cbor(&topic.origins);
    let leaves = canonical_cbor(&topic.leaves);
    let cases = [
        ("origins reversed", &origins, raw_array(&[&b, &a]), true),
        ("origins repeated", &origins, raw_array(&[&a, &a]), false),
        ("leaves repeated", &leaves, raw_array(&[&b, &b]), false),
    ];
    for (name, needle, replacement, unsorted) in cases {
        let check = |error: DecodeError| {
            if unsorted {
                assert!(
                    matches!(error, DecodeError::UnsortedSet { .. }),
                    "{name}: {error:?}"
                );
            } else {
                assert!(
                    matches!(error, DecodeError::DuplicateSetElement { .. }),
                    "{name}: {error:?}"
                );
            }
        };
        check(
            canonical_decode::<Topic>(&splice(&topic_bytes, needle, &replacement)).expect_err(name),
        );
        // Nested inside `Layer2State` the typed class survives, not a
        // generic schema mismatch.
        check(
            canonical_decode::<Layer2State>(&splice(&state_bytes, needle, &replacement))
                .expect_err(name),
        );
    }

    // Map-typed fields are covered by the byte validator: swapped or repeated
    // `merge_homes` keys never reach the `BTreeMap` decode.
    let homes = canonical_cbor(&state.merge_homes);
    let swapped = [&[0xa2][..], &b, &a, &a, &b].concat();
    assert!(matches!(
        canonical_decode::<Layer2State>(&splice(&state_bytes, &homes, &swapped)),
        Err(DecodeError::UnsortedMapKeys { .. })
    ));
    let repeated = [&[0xa2][..], &a, &b, &a, &a].concat();
    assert!(matches!(
        canonical_decode::<Layer2State>(&splice(&state_bytes, &homes, &repeated)),
        Err(DecodeError::DuplicateMapKey { .. })
    ));
}

/// Byte offset of the `11: signature` entry in a signed envelope. Keys are
/// single-byte uints in ascending order, so key 11 is the last entry.
fn signature_entry_offset(signed: &[u8]) -> usize {
    let mut d = minicbor::Decoder::new(signed);
    let count = d.map().expect("map").expect("definite");
    for _ in 0..count {
        let start = d.position();
        if d.u8().expect("key") == 11 {
            return start;
        }
        d.skip().expect("value");
    }
    panic!("no signature entry");
}

// r[verify req-wire-02]
#[test]
fn signature_absent_preimage_and_node_mutation_property() {
    for kind in NodeKind::ALL {
        let base = common::wire(kind, 1);
        let id = node_id(&base.envelope);
        let signed = canonical_cbor(&base.envelope);

        // Two different signatures over the same content share one NodeId.
        let mut other_sig = base.envelope.clone();
        other_sig.signature = Signature::Hybrid {
            ed25519: [42; 64],
            ml_dsa_65: vec![43; 3309],
        };
        assert_eq!(node_id(&other_sig), id);
        assert_eq!(
            node_id_from_signed_bytes(&canonical_cbor(&other_sig)).expect("hybrid"),
            id
        );

        // Removing key 11 by hand (not zeroing it) reproduces the NodeId.
        let sig_at = signature_entry_offset(&signed);
        let mut stripped = vec![signed[0] - 1];
        stripped.extend_from_slice(&signed[1..sig_at]);
        assert_eq!(NodeId(*blake3::hash(&stripped).as_bytes()), id, "{kind:?}");
        assert_eq!(node_id_from_signed_bytes(&signed).expect("signed"), id);

        // The signature-absent map is a hash preimage, never a wire node.
        assert!(decode_node(&stripped).is_err(), "{kind:?} unsigned decoded");
        assert!(node_id_from_signed_bytes(&stripped).is_err());

        // Flipping any single bit of the signed content changes the NodeId
        // or is rejected outright; it never aliases the original identity.
        for index in 1..sig_at {
            let mut changed = signed.clone();
            changed[index] ^= 1;
            if let Ok(changed_id) = node_id_from_signed_bytes(&changed) {
                assert_ne!(changed_id, id, "{kind:?}: byte {index} kept the NodeId");
            }
        }
    }
}

// r[verify req-wire-02]
#[test]
fn simple_values_other_than_bool_and_null_are_rejected() {
    for bytes in [&[0xf7][..], &[0xf8, 0x20], &[0xf8, 0x00], &[0xe0]] {
        assert!(
            matches!(
                canonical_decode::<Option<bool>>(bytes),
                Err(DecodeError::Unsupported { .. } | DecodeError::NonShortest { .. })
            ),
            "{bytes:02x?}"
        );
    }
    // `f8 20` must not swallow the following item's byte.
    assert!(canonical_decode::<Vec<Option<bool>>>(&[0x82, 0xf8, 0x20, 0xf6]).is_err());
    for (bytes, expected) in [
        (&[0xf4][..], Some(false)),
        (&[0xf5], Some(true)),
        (&[0xf6], None),
    ] {
        assert_eq!(
            canonical_decode::<Option<bool>>(bytes).expect("simple"),
            expected
        );
    }
}

#[test]
fn invariants_hold_on_every_decode_path() {
    // A sticker outside 0..=10_000 basis points never decodes, standalone or
    // nested in a Reaction payload.
    let placement = StickerPlacement {
        x_bp: 0,
        y_bp: 0,
        scale_bp: 10_001,
        rot_deg: 0,
    };
    assert!(canonical_decode::<StickerPlacement>(&canonical_cbor(&placement)).is_err());
    let reaction = ReactionPayload {
        emote_ref: EmoteRef::Unicode { value: "x".into() },
        placement: Some(placement),
        remove: false,
    };
    assert!(canonical_decode::<ReactionPayload>(&canonical_cbor(&reaction)).is_err());

    // A naming op whose op_id does not match its content is refused even
    // when it arrives wrapped inside a frame.
    let (_, mut op) = common::naming_ops().remove(0);
    op.op_id = common::bytes32(0xee);
    assert!(canonical_decode::<SignedNamingOp>(&canonical_cbor(&op)).is_err());
    assert!(frame_decode(&frame_encode(&Frame::NamingOp(op))).is_err());

    // wire_node reports a kind mismatch instead of panicking.
    let envelope = common::envelope(NodeKind::Message, 1);
    assert!(matches!(
        wire_node(envelope, &common::node_payload(NodeKind::Post)),
        Err(DecodeError::KindMismatch { .. })
    ));
}

/// The wire layer treats `SystemEvent` exactly like `Message`: roots and
/// replies are both valid, and a `target` is refused.
// r[related req-dag-14]
#[test]
fn system_event_envelopes_validate_like_messages() {
    for parents in [
        vec![],
        vec![common::node_id(1)],
        vec![common::node_id(1), common::node_id(2)],
    ] {
        let mut results = Vec::new();
        for kind in [NodeKind::Message, NodeKind::SystemEvent] {
            let mut envelope = common::envelope(kind, 3);
            envelope.parents.clone_from(&parents);
            let built = wire_node(envelope.clone(), &common::node_payload(kind));
            let mut targeted = envelope;
            targeted.target = Some(common::node_id(9));
            results.push((built.is_ok(), targeted.validate().is_err()));
        }
        assert_eq!(results[0], results[1], "parents={parents:?}");
        assert_eq!(results[0], (true, true));
    }
    assert!(!NodeKind::SystemEvent.is_annotation());
}

#[test]
fn legacy_six_element_proposal_payload_is_rejected() {
    let payload = common::proposal();
    // The pre-#60 shape embedded a leading `proposal_id` (NodeId) as element 0.
    let legacy = raw_array(&[
        &canonical_cbor(&common::node_id(0x30)),
        &canonical_cbor(&payload.target_space),
        &canonical_cbor(&payload.summary),
        &canonical_cbor(&payload.action),
        &canonical_cbor(&payload.on_behalf_of),
        &canonical_cbor(&payload.expires_at_ms),
    ]);
    assert!(
        canonical_decode::<ProposalPayload>(&legacy).is_err(),
        "legacy 6-element ProposalPayload must not decode"
    );
    let legacy_node_payload = raw_array(&[&canonical_cbor(&5u8), &legacy]);
    assert!(
        canonical_decode::<NodePayload>(&legacy_node_payload).is_err(),
        "legacy 6-element Proposal inside NodePayload must not decode"
    );
    // The current 5-element shape round-trips instead.
    let current = canonical_cbor(&payload);
    assert_eq!(
        canonical_decode::<ProposalPayload>(&current).expect("current payload"),
        payload
    );
}

#[test]
fn proposal_identity_is_derived_from_envelope_without_cycle() {
    let payload = common::proposal();
    // Producer path: payload -> canonical CBOR -> payload_digest -> Node.
    let encoded = canonical_cbor(&NodePayload::Proposal(payload.clone()));
    let digest = payload_digest(&encoded);
    let mut envelope = common::envelope(NodeKind::Proposal, 9);
    envelope.payload_digest = digest;
    envelope.payload_len = u32::try_from(encoded.len()).expect("fits");
    envelope.validate().expect("valid envelope");
    let id = node_id(&envelope);

    // Deterministic and signature-independent: the envelope identity never
    // feeds back into the payload digest.
    assert_eq!(node_id(&envelope), id);
    let mut resigned = envelope.clone();
    resigned.signature = common::signature(0x44);
    assert_eq!(node_id(&resigned), id);

    // The builder recomputes the same commitment from the payload alone, and
    // the payload -> Node -> NodeId path is reproducible.
    let wire1 =
        wire_node(envelope.clone(), &NodePayload::Proposal(payload.clone())).expect("wire node");
    let wire2 = wire_node(envelope, &NodePayload::Proposal(payload.clone())).expect("wire node");
    assert_eq!(wire1, wire2);
    assert_eq!(wire1.envelope.payload_digest, digest);
    assert_eq!(node_id(&wire1.envelope), id);
    wire1.verify_payload().expect("payload commitment");

    // Decode the payload, rebuild the node, and confirm identity is unchanged.
    let decoded_payload =
        canonical_decode::<ProposalPayload>(&canonical_cbor(&payload)).expect("payload");
    let rebuilt = wire_node(
        common::envelope(NodeKind::Proposal, 9),
        &NodePayload::Proposal(decoded_payload),
    )
    .expect("rebuilt wire node");
    assert_eq!(rebuilt.envelope.payload_digest, digest);
    assert_eq!(node_id(&rebuilt.envelope), id);
    let roundtrip: WireNode = canonical_decode(&canonical_cbor(&wire1)).expect("wire roundtrip");
    assert_eq!(roundtrip, wire1);
}

#[test]
#[ignore = "run only to create or deliberately refreeze vectors"]
fn generate_committed_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/wire");
    std::fs::create_dir_all(&dir).expect("vector dir");
    let mut values = vec![
        (
            common::ROOT_MESSAGE,
            canonical_cbor(&common::wire(NodeKind::Message, 1)),
        ),
        (
            common::MERGE_MESSAGE,
            canonical_cbor(&common::wire(NodeKind::Message, 2)),
        ),
        (
            common::POST_SOURCE_COMMITS,
            canonical_cbor(&common::wire(NodeKind::Post, 3)),
        ),
        (
            common::POST_CROSS_POSTS,
            canonical_cbor(&common::cross_post()),
        ),
        (
            common::EDIT,
            canonical_cbor(&common::wire(NodeKind::Edit, 5)),
        ),
        (
            common::REDACT,
            canonical_cbor(&common::wire(NodeKind::Redact, 7)),
        ),
        (
            common::REACTION,
            canonical_cbor(&common::wire(NodeKind::Reaction, 8)),
        ),
        (
            common::PROPOSAL,
            canonical_cbor(&common::wire(NodeKind::Proposal, 9)),
        ),
        (
            common::GOVERNANCE,
            canonical_cbor(&common::wire(NodeKind::Governance, 10)),
        ),
        (
            common::CRYSTALLIZE,
            canonical_cbor(&common::wire(NodeKind::Crystallize, 11)),
        ),
        (
            common::PROPOSAL_DECISION,
            canonical_cbor(&common::wire(NodeKind::ProposalDecision, 12)),
        ),
        (
            common::VOTE,
            canonical_cbor(&common::wire(NodeKind::Vote, 13)),
        ),
        (
            common::SYSTEM_EVENT,
            canonical_cbor(&common::wire(NodeKind::SystemEvent, 14)),
        ),
        (
            common::HYBRID_SIGNED,
            canonical_cbor(&common::hybrid_signed()),
        ),
        (
            common::PURGED,
            canonical_cbor(&WireNode {
                envelope: common::wire(NodeKind::Message, 1).envelope,
                payload: None,
            }),
        ),
        ("stream-cursor", canonical_cbor(&common::cursor())),
    ];
    values.extend(
        common::naming_ops()
            .into_iter()
            .map(|(name, value)| (name, canonical_cbor(&value))),
    );
    values.extend(
        common::frames()
            .into_iter()
            .map(|(name, value)| (name, frame_encode(&value))),
    );
    values.extend(
        common::refusals()
            .into_iter()
            .map(|(name, value)| (name, canonical_cbor(&value))),
    );
    for (name, bytes) in values {
        std::fs::write(
            dir.join(format!("{name}.hex")),
            format!("{}\n", encode_hex(&bytes)),
        )
        .expect("write vector");
    }
}

#[test]
fn size_caps_and_payload_mismatch_are_typed_errors() {
    assert!(matches!(
        decode_node(&vec![0; MAX_NODE_BYTES + 1]),
        Err(DecodeError::NodeTooLarge(_))
    ));
    assert!(matches!(
        frame_decode(&[0, 0, 0, 1]),
        Err(DecodeError::FrameLengthMismatch {
            announced: 1,
            actual: 0
        })
    ));
    // Refused from the 4-byte prefix alone, before any body is present.
    let excessive = u32::try_from(MAX_FRAME_BYTES + 1)
        .expect("fits")
        .to_be_bytes();
    assert!(matches!(
        frame_decode(&excessive),
        Err(DecodeError::FrameTooLarge(_))
    ));
    let populated = common::wire(NodeKind::Message, 1);
    let mut wrong = populated.clone();
    wrong.payload = Some(vec![0x66, 104, 101, 108, 108, 111, 0]);
    assert!(matches!(
        wrong.verify_payload(),
        Err(PayloadError::Length { .. })
    ));
    let mut digest_mismatch = populated.payload.clone().expect("payload");
    let last = digest_mismatch.last_mut().expect("nonempty payload");
    *last ^= 1;
    wrong.payload = Some(digest_mismatch);
    assert!(matches!(
        wrong.verify_payload(),
        Err(PayloadError::Digest { .. })
    ));
}

proptest::proptest! {
    #[test]
    fn arbitrary_signed_envelopes_roundtrip(
        parents in proptest::collection::btree_set(any::<u8>(), 0..4),
        device_seq in any::<u32>(),
        authored_at_ms in 0i64..2_000_000_000_000,
        nonce in any::<u8>(),
        kind_index in 0..NodeKind::ALL.len(),
        purged in any::<bool>(),
    ) {
        let kind = NodeKind::ALL[kind_index];
        let mut node = common::envelope(kind, nonce);
        if !kind.is_annotation() {
            node.parents = parents.into_iter().map(common::node_id).collect();
        }
        node.device_seq = device_seq;
        node.authored_at_ms = authored_at_ms;
        let mut wire = wire_node(node, &common::node_payload(kind)).expect("valid envelope");
        if purged {
            wire.payload = None;
        }
        let bytes = canonical_cbor(&wire);
        let decoded: WireNode = canonical_decode(&bytes).expect("roundtrip");
        proptest::prop_assert_eq!(&decoded, &wire);
        let envelope_bytes = canonical_cbor(&wire.envelope);
        proptest::prop_assert_eq!(
            node_id_from_signed_bytes(&envelope_bytes).expect("signed bytes"),
            node_id(&wire.envelope)
        );
    }
}
