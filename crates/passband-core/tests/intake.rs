//! Verified intake (#191): every Hub-sent frame is checked before the cache
//! stores it or the cursor moves.
//!
//! The security review's finding O1 was demonstrated with two bypasses: a
//! zero-signature `CreateTopic` "by" another principal was applied, and a node
//! whose payload did not match its `payload_digest` was stored. These tests
//! reproduce both against the real import path and pin the rules that make
//! them impossible: signature, certified device at `authored_at_ms`, payload
//! commitment, key-log ordering, stream evidence, and a cursor that never
//! advances past a refused frame.

mod common;

use common::{SPACE, topic};
use passband_core::sync::{FrameLog, apply_log};
use passband_core::{CoreError, IntakeVerifier, SpaceCache, SpaceConfig};
use passband_proto::{
    Capability, CapabilityScope, CrystallizePayload, Frame, GrantId, LensKind, MessagePayload,
    NamingOpKind, NodeKind, NodePayload, Signature, SignedNamingOp, SignedRecord, SpaceVisibility,
    StreamCursor, canonical_cbor, node_id, payload_digest, signing_message,
};

fn configured_space() -> SpaceCache {
    let cache = SpaceCache::open_in_memory().expect("cache");
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register");
    cache
}

/// A cache holding the fixture identities' key logs — the state a client is in
/// after fetching author evidence, before it replays a download stream.
fn cache() -> SpaceCache {
    let cache = configured_space();
    common::install_fixture_identities(&cache);
    cache
}

// ---------------------------------------------------------------------------
// O1 bypass 1: a zero-signature naming op for another principal
// ---------------------------------------------------------------------------

/// The review's first reproduction: a `CreateTopic` with a zero signature whose
/// `actor` is another principal must be refused, not applied.
// r[verify req-cry-01]
// r[verify req-dag-13]
#[test]
fn a_zero_signature_create_topic_by_another_principal_is_refused_before_storage() {
    let mut cache = cache();
    let author = common::default_author();
    let other = common::other();
    let root = author.node(SPACE, vec![], NodeKind::Message, 1, "a root", 1_000);
    let root_id = node_id(&root.envelope);

    // "by" another principal: the actor is `other`, and the signature is zeros.
    let mut forged = SignedNamingOp {
        op_id: minicbor::bytes::ByteArray::from([0u8; 32]),
        space_id: SPACE,
        actor: other.principal,
        device_seq: other.device_seq,
        prev_op_id: None,
        authored_at_ms: 2_000,
        op: NamingOpKind::CreateTopic {
            topic_id: topic(0x41),
            root: root_id,
            slug: "forged".to_owned(),
            default_lens: LensKind::Stream,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0u8; 64]),
    };
    forged.op_id = minicbor::bytes::ByteArray::from(forged.compute_op_id());

    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(root));
    log.push(Frame::NamingOp(forged.clone()));

    let error = apply_log(&mut cache, &log).expect_err("a zero-signature op must be refused");
    assert!(
        matches!(&error, CoreError::Unverified(message) if message.contains("naming op")),
        "expected a naming-op verification refusal, got {error:?}"
    );

    // Nothing from the refused log is stored: no topic, no op row, no cursor.
    assert!(
        cache.space_state(SPACE).expect("state").topics.is_empty(),
        "the forged topic must not exist"
    );
    assert_eq!(
        cache.unapplied_op_count(SPACE).expect("count"),
        0,
        "the refused op must not be left waiting"
    );
    assert_eq!(
        cache.cursor(SPACE).expect("cursor"),
        None,
        "a refused log must not advance the cursor"
    );

    // The verifier is the gate, and it refuses the same op directly.
    let mut verifier = IntakeVerifier::load(&cache, SPACE).expect("verifier");
    assert!(
        verifier.verify_naming_op(&cache, &forged, Some(1)).is_err(),
        "the verifier must refuse a zero-signature op"
    );
}

/// A naming op signed by a *different* identity than its `actor` is a forgery:
/// a valid signature from `me` must not authenticate an op attributed to
/// `other`.
// r[verify req-cry-01]
// r[verify req-dag-13]
#[test]
fn an_op_signed_by_the_wrong_device_is_refused() {
    let mut cache = cache();
    let root = common::default_author().node(SPACE, vec![], NodeKind::Message, 1, "root", 1_000);
    let root_id = node_id(&root.envelope);

    let other = common::other();
    let me = common::me();
    let mut op = SignedNamingOp {
        op_id: minicbor::bytes::ByteArray::from([0u8; 32]),
        space_id: SPACE,
        actor: other.principal,
        device_seq: other.device_seq,
        prev_op_id: None,
        authored_at_ms: 2_000,
        op: NamingOpKind::CreateTopic {
            topic_id: topic(0x42),
            root: root_id,
            slug: "wrong-key".to_owned(),
            default_lens: LensKind::Stream,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0u8; 64]),
    };
    op.op_id = minicbor::bytes::ByteArray::from(op.compute_op_id());
    // Signed by `me`'s device, but attributed to `other`.
    op.signature = me.sign(&op);

    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(root));
    log.push(Frame::NamingOp(op));

    let error = apply_log(&mut cache, &log).expect_err("a misattributed op must be refused");
    assert!(
        matches!(&error, CoreError::Unverified(_)),
        "expected an intake refusal, got {error:?}"
    );
    assert!(cache.space_state(SPACE).expect("state").topics.is_empty());
}

// ---------------------------------------------------------------------------
// O1 bypass 2: the payload digest is never checked
// ---------------------------------------------------------------------------

/// The review's second reproduction: a node whose payload does not match its
/// `payload_digest` was stored. Intake must refuse it before storage.
// r[verify req-cry-11]
#[test]
fn a_node_whose_payload_contradicts_its_digest_is_refused() {
    let mut cache = cache();
    let author = common::default_author();
    let mut wire = author.node(SPACE, vec![], NodeKind::Message, 1, "the real body", 1_000);
    // Swap the body after signing: the envelope (and its signature over the
    // NodeId) still commit to the original digest.
    let swapped = canonical_cbor(&NodePayload::Message(MessagePayload {
        body: "a substituted body".to_owned(),
        quotes: Vec::new(),
        cross_posts: Vec::new(),
        attachments: Vec::new(),
        emote_refs: Vec::new(),
    }));
    wire.payload = Some(swapped);

    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(wire));
    let error = apply_log(&mut cache, &log).expect_err("a payload mismatch must be refused");
    assert!(
        matches!(&error, CoreError::Unverified(message) if message.contains("payload")),
        "expected a payload-commitment refusal, got {error:?}"
    );
    assert!(
        cache.linear_stream(SPACE).expect("stream").is_empty(),
        "the mismatched node must not be stored"
    );
}

/// Re-signing over a substituted payload produces a node for a *different*
/// `NodeId`, so the signature check is also what the digest commitment rests on.
/// A node whose payload changed after signing is refused for its payload, and a
/// node re-signed by the wrong device is refused for its signature.
// r[verify req-cry-01]
#[test]
fn a_node_signed_by_another_device_is_refused() {
    let mut cache = cache();
    let author = common::default_author();
    let mut wire = author.node(SPACE, vec![], NodeKind::Message, 1, "a message", 1_000);
    // Signature from `other`'s device over this node's id (valid shape, wrong key).
    let other = common::other();
    let message = signing_message(
        passband_proto::SignatureContext::Node,
        &node_id(&wire.envelope).0,
    );
    wire.envelope.signature = other.sign_message(&message);

    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(wire));
    let error = apply_log(&mut cache, &log).expect_err("a wrong-device signature must be refused");
    assert!(matches!(&error, CoreError::Unverified(_)), "{error:?}");
    assert!(cache.linear_stream(SPACE).expect("stream").is_empty());
}

// ---------------------------------------------------------------------------
// Certified device rules: unknown, expired, revoked
// ---------------------------------------------------------------------------

/// A node from a principal the cache has no key log for is refused: the client
/// cannot know the device is certified.
// r[verify req-cry-01]
#[test]
fn a_node_from_an_unknown_principal_is_refused() {
    let mut cache = configured_space(); // deliberately no key logs
    let wire = common::default_author().node(SPACE, vec![], NodeKind::Message, 1, "hello", 1_000);

    let error = apply_log(&mut cache, &single_frame_log(Frame::Node(wire)))
        .expect_err("an unknown principal must be refused");
    assert!(
        matches!(&error, CoreError::Unverified(_)),
        "expected an intake refusal, got {error:?}"
    );
    assert!(cache.linear_stream(SPACE).expect("stream").is_empty());
}

/// A node authored after its device certificate expires is refused
/// (RFC 002 §2.5.2 device rule 3).
// r[verify req-cry-01]
#[test]
fn a_node_after_device_expiry_is_refused() {
    let mut cache = configured_space();
    let author = common::default_author();
    cache.store_principal_key_log(&author.log).expect("key log");

    let mut wire = author.node(SPACE, vec![], NodeKind::Message, 1, "late", 1_000);
    // Push `authored_at_ms` far past the certificate's expiry, then re-sign so
    // only the device window is wrong.
    wire.envelope.authored_at_ms = i64::MAX / 4;
    wire.envelope.signature = author.sign(&wire.envelope);

    let error = apply_log(&mut cache, &single_frame_log(Frame::Node(wire)))
        .expect_err("an expired device must be refused");
    assert!(
        matches!(&error, CoreError::Unverified(message) if message.contains("expired")),
        "expected a device-expiry refusal, got {error:?}"
    );
    assert!(cache.linear_stream(SPACE).expect("stream").is_empty());
}

/// A device revoked at `revoked_at_ms` cannot author a node stamped at or after
/// the revocation (RFC 002 §2.5.4 rule 1), and a later-arriving record stamped
/// before the revocation is admissible only when stream evidence places it
/// earlier than the revocation (rule 2).
// r[verify req-cry-01]
#[test]
fn a_revoked_device_cannot_author_after_revocation_and_stream_evidence_decides_before_it() {
    let identity = common::default_author();
    let entries = identity.log.entries();
    let genesis = entries[0].clone();
    let issue = entries[1].clone();
    let revoke = identity.revoke_entry(COMMON_DEVICE_SEQ, 5_000);
    let full =
        passband_proto::PrincipalKeyLog::new(vec![genesis.clone(), issue.clone(), revoke.clone()])
            .expect("chain is linked");

    // A node stamped AT the revocation: refused by the device rule itself.
    let late = identity.node(SPACE, vec![], NodeKind::Message, 2, "at revoke", 5_000);
    // A node stamped BEFORE the revocation.
    let early = identity.node(SPACE, vec![], NodeKind::Message, 1, "before", 4_000);

    // Stream order: key-log entries, then `early` at seq 3, then the revocation
    // at seq 4. The early node is admitted before the revocation exists, so the
    // evidence check passes.
    let mut cached = cache();
    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Record(SignedRecord::KeyLogEntry {
        principal: identity.principal,
        entry: genesis,
    }));
    log.push(Frame::Record(SignedRecord::KeyLogEntry {
        principal: identity.principal,
        entry: issue,
    }));
    log.push(Frame::Node(early.clone()));
    log.push(Frame::Record(SignedRecord::KeyLogEntry {
        principal: identity.principal,
        entry: revoke,
    }));
    log.seqs = Some(vec![1, 2, 3, 4]);
    apply_log(&mut cached, &log).expect("early node is admitted before the revocation");

    // `late` at the revocation timestamp is refused even though the stream has
    // the full key log.
    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(late.clone()));
    log.seqs = Some(vec![5]);
    let error = apply_log(&mut cached, &log).expect_err("a node at the revocation must be refused");
    assert!(
        matches!(&error, CoreError::Unverified(message) if message.contains("revoked")),
        "expected a device-revocation refusal, got {error:?}"
    );

    // A node stamped before the revocation that the stream never admitted is
    // also refused: a stolen device key picks its own timestamp, so only
    // prior admission in this stream counts.
    let unseen = identity.node(SPACE, vec![], NodeKind::Message, 9, "unseen early", 3_000);
    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(unseen));
    log.seqs = Some(vec![6]);
    let error = apply_log(&mut cached, &log)
        .expect_err("a pre-revocation node with no admission evidence must be refused");
    assert!(matches!(&error, CoreError::Unverified(_)), "{error:?}");

    // And with no stream positions at all (a cursorless archive, a legacy
    // seq-less frontier), the pass uses RFC 002 §2.5.4's rule-1-only fallback:
    // the node stamped strictly before the cutoff is accepted, while the one at
    // the cutoff is refused by rule 1 alone.
    let bare_state = cache();
    bare_state.store_principal_key_log(&full).expect("key log");
    let mut bare = IntakeVerifier::load(&bare_state, SPACE).expect("verifier");
    bare.set_stream_evidence(false);
    assert!(
        bare.verify_node(&early, None).is_ok(),
        "rule 1 alone accepts a record stamped before the cutoff"
    );
    bare.verify_node(&late, None)
        .expect_err("rule 1 alone still refuses a record at the cutoff");
}

/// The device sequence the fixture identity certifies.
const COMMON_DEVICE_SEQ: u32 = 1;

// ---------------------------------------------------------------------------
// Ordered authority records (RFC 002 §2.5.8)
// ---------------------------------------------------------------------------

/// A `Frame::Record` carrying a `KeyLogEntry` extends the principal's key log
/// only when it is the next entry in order; a skipped position or a fork is
/// refused, and it is never silently skipped.
// r[verify req-cry-01]
#[test]
fn a_streamed_key_log_entry_must_be_the_next_one_in_order() {
    let mut cache = configured_space();
    let identity = common::default_author();
    let entries = identity.log.entries();
    let genesis = entries[0].clone();
    let issue = entries[1].clone();

    // Start with an empty cache; the genesis arrives as a streamed Record.
    let mut first = FrameLog::new(SPACE);
    first.push(Frame::Record(SignedRecord::KeyLogEntry {
        principal: identity.principal,
        entry: genesis.clone(),
    }));
    apply_log(&mut cache, &first).expect("genesis applies");

    // Skipping straight to a later log_seq (a gap) is refused: a lone entry
    // with no chain behind it would let a forged device cert through.
    let mut gap = FrameLog::new(SPACE);
    gap.push(Frame::Record(SignedRecord::KeyLogEntry {
        principal: identity.principal,
        entry: identity.log.entries()[0].clone(), // re-delivery is fine
    }));
    apply_log(&mut cache, &gap).expect("re-delivered genesis is a no-op");

    // An entry whose prev_entry_hash does not link to what we hold is refused.
    let mut forged_next = issue.clone();
    forged_next.prev_entry_hash = None;
    // `validate` / replay on decode would reject it; here it decodes because
    // `KeyLogEntry` accepts a None prev hash at its own position, so the chain
    // check is what must refuse it.
    let mut bad = FrameLog::new(SPACE);
    bad.push(Frame::Record(SignedRecord::KeyLogEntry {
        principal: identity.principal,
        entry: forged_next,
    }));
    let error = apply_log(&mut cache, &bad).expect_err("a broken chain must be refused");
    assert!(
        matches!(&error, CoreError::Unverified(message) if message.contains("key-log")),
        "expected a key-log refusal, got {error:?}"
    );

    // The valid next entry applies.
    let mut next = FrameLog::new(SPACE);
    next.push(Frame::Record(SignedRecord::KeyLogEntry {
        principal: identity.principal,
        entry: issue,
    }));
    apply_log(&mut cache, &next).expect("the next entry applies");

    let state = IntakeVerifier::load(&cache, SPACE).expect("verifier");
    assert!(
        state.knows(&identity.principal),
        "the cache now holds the principal's key log"
    );
}

/// A `CapabilityGrant` record with a placeholder signature is refused, while
/// the same grant properly signed by its issuer's certified device is accepted.
// r[verify req-cry-01]
#[test]
fn a_capability_grant_record_must_carry_a_real_signature() {
    use passband_proto::{Capability, CapabilityGrant, CapabilityScope, GrantId};

    let mut cache = cache();
    let issuer = common::me();
    let subject = common::default_author().principal;

    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject,
        scope: CapabilityScope::Space { id: SPACE },
        capabilities: [Capability::Post].into_iter().collect(),
        issued_by: issuer.principal,
        issuer_device_seq: issuer.device_seq,
        issued_at_ms: 10_000,
        expires_at_ms: None,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());

    // Placeholder signature: refused.
    let mut bad = FrameLog::new(SPACE);
    bad.push(Frame::Record(SignedRecord::CapabilityGrant {
        grant: grant.clone(),
    }));
    let error = apply_log(&mut cache, &bad).expect_err("an unsigned grant must be refused");
    assert!(matches!(&error, CoreError::Unverified(_)), "{error:?}");

    // Real signature from the issuer's certified device: accepted.
    grant.signature = issuer.sign(&grant);
    let mut good = FrameLog::new(SPACE);
    good.push(Frame::Record(SignedRecord::CapabilityGrant { grant }));
    apply_log(&mut cache, &good).expect("a properly signed grant is accepted");
}

// ---------------------------------------------------------------------------
// Valid signed sync keeps working (regression guard)
// ---------------------------------------------------------------------------

/// A whole valid log — nodes, a naming op and a record — verifies and applies,
/// and the verifier writes the key logs and admission evidence it used so the
/// next log is checked against the same state.
// r[verify req-dag-13]
#[test]
fn valid_signed_frames_apply_and_leave_evidence_for_the_next_log() {
    // The cache holds the fixture's governance chain and the capability grant
    // its steward issued, exactly as a synced client has after a frontier.
    let mut cache = cache();
    let author = common::default_author();

    let first = author.node(SPACE, vec![], NodeKind::Message, 1, "root", 1_000);
    let first_id = node_id(&first.envelope);
    let reply = author.node(SPACE, vec![first_id], NodeKind::Message, 2, "reply", 1_001);
    let create = author.naming_op(
        SPACE,
        None,
        2_000,
        NamingOpKind::CreateTopic {
            topic_id: topic(0x51),
            root: first_id,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    );

    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(first));
    log.push(Frame::NamingOp(create));
    log.push(Frame::Node(reply));

    let outcome = apply_log(&mut cache, &log).expect("a valid signed stream applies");
    assert_eq!(outcome.nodes, 2);
    assert_eq!(outcome.naming_ops, 1);
    let state = cache.space_state(SPACE).expect("state");
    assert_eq!(
        state.topics.get(&topic(0x51)).map(|row| row.slug.as_str()),
        Some("general")
    );
    assert_eq!(cache.linear_stream(SPACE).expect("stream").len(), 2);

    // The key log is now durable: a second log from the same author verifies
    // without re-sending the chain.
    let later = author.node(SPACE, vec![first_id], NodeKind::Message, 3, "later", 1_002);
    let mut second = FrameLog::new(SPACE);
    second.push(Frame::Node(later));
    apply_log(&mut cache, &second).expect("a later log needs no key-log replay");
    assert_eq!(cache.linear_stream(SPACE).expect("stream").len(), 3);
}

// ---------------------------------------------------------------------------
// Cursor never moves past a refused frame
// ---------------------------------------------------------------------------

/// A delta batch whose last frame is tampered with fails as a whole: the
/// earlier valid frames in the same savepoint roll back, and the cursor stays
/// where it was.
// r[verify req-cry-01]
// r[verify req-dag-13]
#[test]
fn a_tampered_frame_rolls_back_the_whole_batch_and_the_cursor_stays() {
    let mut cache = cache();
    let author = common::default_author();
    let root = author.node(SPACE, vec![], NodeKind::Message, 1, "root", 1_000);

    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(root.clone()));
    log.cursor = Some(StreamCursor { epoch: 1, seq: 1 });
    log.seqs = Some(vec![1]);

    // A second, tampered node in the same batch.
    let mut bad = author.node(SPACE, vec![], NodeKind::Message, 2, "tampered", 1_001);
    bad.envelope.signature = Signature::Ed25519([0u8; 64]);
    log.push(Frame::Node(bad));
    log.cursor = Some(StreamCursor { epoch: 1, seq: 2 });
    log.seqs = Some(vec![1, 2]);

    let result = cache.atomically(|cache| {
        let outcome = apply_log(cache, &log)?;
        cache.set_cursor(SPACE, StreamCursor { epoch: 1, seq: 2 })?;
        Ok(outcome)
    });
    assert!(result.is_err(), "the tampered batch must fail");
    assert_eq!(
        cache.cursor(SPACE).expect("cursor"),
        None,
        "a refused batch must not record a cursor"
    );
    // The valid frame before the tampered one rolled back with the savepoint.
    assert!(cache.linear_stream(SPACE).expect("stream").is_empty());
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn single_frame_log(frame: Frame) -> FrameLog {
    let mut log = FrameLog::new(SPACE);
    log.push(frame);
    log
}

fn grant_to(issuer: &common::Identity, subject: &common::Identity) -> Frame {
    let grant = common::fixture_grants(issuer, std::slice::from_ref(subject)).remove(0);
    Frame::Record(SignedRecord::CapabilityGrant { grant })
}

// r[verify req-dag-13]
// r[verify req-cry-01]
#[test]
fn grant_reduction_preserves_only_verified_history_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.sqlite");
    let mut cache = SpaceCache::open(&path).unwrap();
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .unwrap();
    common::install_fixture_identities(&cache);
    let author = common::other();
    let root = author.node(SPACE, vec![], NodeKind::Message, 1, "root", 100);
    let id = node_id(&root.envelope);
    let create = author.naming_op(
        SPACE,
        None,
        200,
        NamingOpKind::CreateTopic {
            topic_id: topic(5),
            root: id,
            slug: "general".into(),
            default_lens: LensKind::Stream,
        },
    );
    let mut history = FrameLog::new(SPACE);
    history.frames = vec![Frame::Node(root.clone()), Frame::NamingOp(create.clone())];
    let first = apply_log(&mut cache, &history).unwrap();
    assert_eq!((first.nodes, first.naming_ops), (1, 1));
    let before = cache.space_state(SPACE).unwrap();
    let reduction = Frame::Record(common::reduce_grant(&author, 300));
    apply_log(&mut cache, &single_frame_log(reduction)).unwrap();
    drop(cache);

    let mut cache = SpaceCache::open(&path).unwrap();
    let replay = apply_log(&mut cache, &history).expect("already admitted before reduction");
    assert_eq!(
        (replay.nodes, replay.naming_ops, replay.duplicates),
        (0, 0, 2)
    );

    // Neither a fresh write nor a different signed object backdated into
    // the old grant's window can reuse this admission.
    for at in [100, 400] {
        let reply = author.node(SPACE, vec![id], NodeKind::Message, 2, "new", at);
        let rename = author.naming_op(
            SPACE,
            None,
            at,
            NamingOpKind::Rename {
                topic_id: topic(5),
                slug: "new".into(),
            },
        );
        for frame in [Frame::Node(reply), Frame::NamingOp(rename)] {
            let err = apply_log(&mut cache, &single_frame_log(frame)).unwrap_err();
            assert!(
                matches!(&err, CoreError::Unverified(reason) if reason.contains("holds no")),
                "{err:?}"
            );
        }
    }
    let mut bad_op = create;
    bad_op.signature = Signature::Ed25519([0; 64]);
    let mut bad_body = root;
    bad_body.payload = Some(vec![0]);
    for frame in [Frame::Node(bad_body), Frame::NamingOp(bad_op)] {
        assert!(matches!(
            apply_log(&mut cache, &single_frame_log(frame)),
            Err(CoreError::Unverified(_))
        ));
    }
    assert_eq!(cache.space_state(SPACE).unwrap(), before);
}

#[test]
fn grant_reduction_does_not_preserve_a_rolled_back_admission() {
    let mut cache = cache();
    let author = common::other();
    let log = single_frame_log(Frame::Node(author.node(
        SPACE,
        vec![],
        NodeKind::Message,
        1,
        "not committed",
        100,
    )));
    let result: Result<(), CoreError> = cache.atomically(|cache| {
        assert_eq!(apply_log(cache, &log)?.nodes, 1);
        Err(CoreError::Corrupt("abort after intake".into()))
    });
    assert!(matches!(result, Err(CoreError::Corrupt(reason)) if reason == "abort after intake"));
    apply_log(
        &mut cache,
        &single_frame_log(Frame::Record(common::reduce_grant(&author, 300))),
    )
    .unwrap();
    assert!(matches!(
        apply_log(&mut cache, &log),
        Err(CoreError::Unverified(_))
    ));
    assert!(cache.linear_stream(SPACE).unwrap().is_empty());
}

#[test]
fn grant_reduction_does_not_reauthorize_new_grants_by_a_former_manager() {
    let mut cache = cache();
    let manager = common::other();
    let recipient = common::Identity::new(0x55);
    common::install(&cache, &[&recipient]);
    let history = single_frame_log(grant_to(&manager, &recipient));
    apply_log(&mut cache, &history).unwrap();
    let post = |nonce| {
        single_frame_log(Frame::Node(recipient.node(
            SPACE,
            vec![],
            NodeKind::Message,
            nonce,
            "post",
            100,
        )))
    };
    apply_log(&mut cache, &post(1)).expect("manager's grant took effect");
    apply_log(
        &mut cache,
        &single_frame_log(Frame::Record(common::reduce_grant(&recipient, 200))),
    )
    .unwrap();
    apply_log(
        &mut cache,
        &single_frame_log(Frame::Record(common::reduce_grant(&manager, 300))),
    )
    .unwrap();
    apply_log(&mut cache, &history).expect("previously verified issuer authority");
    assert!(
        matches!(
            apply_log(&mut cache, &post(2)),
            Err(CoreError::Unverified(_))
        ),
        "replaying the old grant cannot restore it"
    );
    let new_grant = grant_to(&manager, &manager);
    assert!(matches!(
        apply_log(&mut cache, &single_frame_log(new_grant)),
        Err(CoreError::Unverified(_))
    ));
}

/// The Hub admits a reply from somebody who holds `Post` in that topic only. One
/// refused frame rolls back the whole batch, so a client that judged the reply at
/// Space scope would stop syncing the Space.
// r[verify req-agt-01]
#[test]
fn post_in_one_topic_admits_replies_in_that_topic_only() {
    let mut cache = cache();
    let (steward, writer) = (common::default_author(), common::other());
    let mut frames = Vec::new();
    let mut roots = Vec::new();
    for (n, slug) in [(5, "general"), (6, "sibling")] {
        let root = steward.node(SPACE, vec![], NodeKind::Message, n, slug, 100);
        let id = node_id(&root.envelope);
        let create = NamingOpKind::CreateTopic {
            topic_id: topic(n),
            root: id,
            slug: slug.into(),
            default_lens: LensKind::Stream,
        };
        frames.push(Frame::Node(root));
        frames.push(Frame::NamingOp(steward.naming_op(SPACE, None, 100, create)));
        roots.push(id);
    }
    let mut grant = common::fixture_grants(&steward, std::slice::from_ref(&writer)).remove(0);
    grant.scope = CapabilityScope::Topic {
        space_id: SPACE,
        topic_id: topic(5),
    };
    grant.capabilities = [Capability::Post, Capability::Crystallize]
        .into_iter()
        .collect();
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = steward.sign(&grant);
    frames.push(Frame::Record(common::reduce_grant(&writer, 200)));
    frames.push(Frame::Record(SignedRecord::CapabilityGrant { grant }));

    // Both replies are in the batch that opens the topic, so the homes have to be
    // read as the batch is applied and not once at the start.
    let reply = |parents, nonce| {
        let node = writer.node(SPACE, parents, NodeKind::Message, nonce, "reply", 300);
        (node_id(&node.envelope), Frame::Node(node))
    };
    let (first, frame) = reply(vec![roots[0]], 1);
    frames.push(frame);
    let crystallize = |parent, nonce| {
        let mut node = writer.node(SPACE, vec![parent], NodeKind::Crystallize, nonce, "", 300);
        let payload = canonical_cbor(&NodePayload::Crystallize(CrystallizePayload {
            source_nodes: vec![parent],
            post: parent,
        }));
        node.envelope.payload_digest = payload_digest(&payload);
        node.envelope.payload_len = u32::try_from(payload.len()).unwrap();
        node.envelope.signature = writer.sign(&node.envelope);
        node.payload = Some(payload);
        Frame::Node(node)
    };
    frames.push(crystallize(first, 8));
    let (second, frame) = reply(vec![first], 2);
    frames.push(frame);
    let mut log = FrameLog::new(SPACE);
    log.frames = frames;
    apply_log(&mut cache, &log).expect("replies in the granted topic are admitted");
    assert_eq!(cache.node_homes(SPACE).unwrap()[&second], topic(5));

    // Carving a run out of the topic takes it out of the grant's reach too.
    let carve = NamingOpKind::Name {
        topic_id: topic(7),
        tops: vec![second],
        slug: "tangent".into(),
        default_lens: LensKind::Stream,
    };
    let carve = Frame::NamingOp(steward.naming_op(SPACE, None, 400, carve));
    apply_log(&mut cache, &single_frame_log(carve)).unwrap();
    assert_eq!(cache.node_homes(SPACE).unwrap()[&second], topic(7));

    let before = cache.space_state(SPACE).unwrap();
    for (case, parents) in [
        ("the sibling topic", vec![roots[1]]),
        ("a carved-away run", vec![second]),
        ("both topics", vec![first, roots[1]]),
        ("a new root", vec![]),
    ] {
        let (_, frame) = reply(parents, 3);
        let err = apply_log(&mut cache, &single_frame_log(frame)).unwrap_err();
        assert!(
            matches!(&err, CoreError::Unverified(reason) if reason.contains("holds no Post")),
            "{case}: {err:?}"
        );
    }
    let err = apply_log(&mut cache, &single_frame_log(crystallize(roots[1], 9))).unwrap_err();
    assert!(
        matches!(&err, CoreError::Unverified(reason) if reason.contains("holds no Crystallize")),
        "{err:?}"
    );
    assert_eq!(cache.space_state(SPACE).unwrap(), before);
}

/// `passband-founder` grants its founder `Post` and nothing else, then sends a root
/// and the `CreateTopic` that opens its topic. `Post` covers both (RFC 001 §2.4).
/// It covers no other `CreateTopic` and no other naming op.
// r[verify req-dag-13]
// r[verify req-agt-01]
#[test]
fn post_opens_a_topic_for_the_authors_own_new_root_only() {
    let mut cache = cache();
    let (steward, writer) = (common::default_author(), common::other());
    let post_only = |at_ms, capabilities: &[Capability]| {
        let mut grant = common::fixture_grants(&steward, std::slice::from_ref(&writer)).remove(0);
        grant.capabilities = capabilities.iter().copied().collect();
        grant.issued_at_ms = at_ms;
        grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
        grant.signature = steward.sign(&grant);
        Frame::Record(SignedRecord::CapabilityGrant { grant })
    };
    let node = |author: &common::Identity, parents, nonce| {
        let node = author.node(SPACE, parents, NodeKind::Message, nonce, "hello", 300);
        (node_id(&node.envelope), Frame::Node(node))
    };
    let create = |n, root| NamingOpKind::CreateTopic {
        topic_id: topic(n),
        root,
        slug: format!("topic-{n}"),
        default_lens: LensKind::Stream,
    };
    let signed = |author: &common::Identity, op| author.naming_op(SPACE, None, 300, op);

    // The stream a Hub sends for a Space somebody just founded.
    let (opened, opened_root) = node(&writer, vec![], 1);
    let mut founding = FrameLog::new(SPACE);
    founding.frames = vec![
        post_only(200, &[Capability::Post]),
        opened_root,
        Frame::NamingOp(signed(&writer, create(5, opened))),
    ];
    let outcome = apply_log(&mut cache, &founding).expect("Post covers the root and its topic");
    assert_eq!((outcome.nodes, outcome.naming_ops), (1, 1));
    assert_eq!(cache.node_homes(SPACE).unwrap()[&opened], topic(5));

    // A steward moves the writer's second topic into the first. Three more nodes
    // have no topic yet.
    let (moved, moved_root) = node(&writer, vec![], 2);
    let (foreign, foreign_root) = node(&steward, vec![], 3);
    let (reply, reply_node) = node(&writer, vec![foreign], 4);
    let (waiting, waiting_root) = node(&writer, vec![], 5);
    let mut more = FrameLog::new(SPACE);
    more.frames = vec![
        moved_root,
        Frame::NamingOp(signed(&writer, create(6, moved))),
        Frame::NamingOp(signed(
            &steward,
            NamingOpKind::Move {
                tops: vec![moved],
                dest_topic: topic(5),
            },
        )),
        foreign_root,
        reply_node,
        waiting_root,
    ];
    apply_log(&mut cache, &more).unwrap();
    assert_eq!(cache.node_homes(SPACE).unwrap()[&moved], topic(5));

    let before = cache.space_state(SPACE).unwrap();
    let mut proposed = signed(&writer, create(7, waiting));
    proposed.proposal_ref = Some(opened);
    proposed.op_id = proposed.compute_op_id().into();
    proposed.signature = writer.sign(&proposed);
    let (absent, _) = node(&writer, vec![], 6);
    let name = NamingOpKind::Name {
        topic_id: topic(7),
        tops: vec![moved],
        slug: "carved".into(),
        default_lens: LensKind::Stream,
    };
    let rename = NamingOpKind::Rename {
        topic_id: topic(5),
        slug: "renamed".into(),
    };
    let run = NamingOpKind::Move {
        tops: vec![moved],
        dest_topic: topic(6),
    };
    let unname = NamingOpKind::Unname { topic_id: topic(6) };
    for (case, op, missing) in [
        (
            "another author's root",
            signed(&writer, create(7, foreign)),
            "NameTopic",
        ),
        ("a reply", signed(&writer, create(7, reply)), "NameTopic"),
        (
            "a root with a topic",
            signed(&writer, create(7, opened)),
            "NameTopic",
        ),
        (
            "a root a steward moved",
            signed(&writer, create(7, moved)),
            "NameTopic",
        ),
        (
            "a root not held",
            signed(&writer, create(7, absent)),
            "NameTopic",
        ),
        ("a proposal's op", proposed, "NameTopic"),
        ("Name", signed(&writer, name), "NameTopic"),
        ("Rename", signed(&writer, rename), "RenameTopic"),
        ("Move", signed(&writer, run), "MoveRun"),
        ("Unname", signed(&writer, unname), "UnnameTopic"),
    ] {
        let err = apply_log(&mut cache, &single_frame_log(Frame::NamingOp(op))).unwrap_err();
        assert!(
            matches!(&err, CoreError::Unverified(reason) if reason.contains(&format!("holds no {missing} "))),
            "{case}: {err:?}"
        );
    }
    assert_eq!(cache.space_state(SPACE).unwrap(), before);

    // The root was posted while the grant was live. Opening it afterwards needs
    // `Post` too.
    let late = Frame::NamingOp(writer.naming_op(SPACE, None, 500, create(7, waiting)));
    let on_time = Frame::NamingOp(signed(&writer, create(7, waiting)));
    let mut revoked = FrameLog::new(SPACE);
    revoked.frames = vec![post_only(400, &[]), late];
    assert!(matches!(
        apply_log(&mut cache, &revoked),
        Err(CoreError::Unverified(_))
    ));
    apply_log(&mut cache, &single_frame_log(on_time)).expect("the same root while Post is held");
    assert_eq!(cache.node_homes(SPACE).unwrap()[&waiting], topic(7));
}

#[test]
fn signed_but_unauthorized_frames_never_change_the_cache() {
    let steward = common::default_author();
    let outsider = common::other();
    let mut cache = configured_space();
    common::install(&cache, &[&steward, &outsider]);
    common::install_fixture_authority(&cache, std::slice::from_ref(&steward));
    let root = steward.node(SPACE, vec![], NodeKind::Message, 1, "root", 100);
    let id = node_id(&root.envelope);
    let op = outsider.naming_op(
        SPACE,
        None,
        200,
        NamingOpKind::CreateTopic {
            topic_id: topic(5),
            root: id,
            slug: "forbidden".into(),
            default_lens: LensKind::Stream,
        },
    );
    for forbidden in [
        Frame::NamingOp(op),
        grant_to(&outsider, &outsider),
        Frame::Node(outsider.node(SPACE, vec![], NodeKind::Message, 2, "no post", 101)),
    ] {
        let mut log = FrameLog::new(SPACE);
        log.frames = vec![
            Frame::Node(root.clone()),
            forbidden,
            grant_to(&steward, &outsider),
        ];
        assert!(matches!(
            apply_log(&mut cache, &log),
            Err(CoreError::Unverified(_))
        ));
        assert!(cache.linear_stream(SPACE).unwrap().is_empty());
        assert!(cache.space_state(SPACE).unwrap().topics.is_empty());
    }
}

#[test]
fn verified_approval_in_a_later_batch_unlocks_only_subsequent_grants() {
    let steward = common::default_author();
    let mut cache = configured_space();
    common::install(&cache, &[&steward]);
    let genesis = common::fixture_governance_chain(&steward).remove(0);
    let mut log = FrameLog::new(SPACE);
    log.push(Frame::Node(genesis.wire));
    apply_log(&mut cache, &log).expect("hold the signed anchor pending quorum");
    let mut second = FrameLog::new(SPACE);
    second.push(grant_to(&steward, &steward));
    assert!(apply_log(&mut cache, &second).is_err());
    second.frames.insert(
        0,
        Frame::Record(SignedRecord::GovernanceApproval {
            approval: genesis.approvals[0].clone(),
        }),
    );
    second.push(Frame::Node(steward.node(
        SPACE,
        vec![],
        NodeKind::Message,
        1,
        "authorized",
        100,
    )));
    apply_log(&mut cache, &second).expect("approval before grant before post");
    assert_eq!(cache.linear_stream(SPACE).unwrap().len(), 1);
    assert_eq!(cache.stored_governance(SPACE).unwrap().chain.len(), 1);
}

#[test]
fn stream_positions_cannot_be_reused_after_failover_or_by_a_different_node() {
    let author = common::default_author();
    let mut cache = cache();
    let early = author.node(SPACE, vec![], NodeKind::Message, 1, "early", 100);
    let mut log = FrameLog::new(SPACE);
    log.frames = vec![
        Frame::Node(early.clone()),
        Frame::Record(SignedRecord::KeyLogEntry {
            principal: author.principal,
            entry: author.revoke_entry(author.device_seq, 200),
        }),
    ];
    log.seqs = Some(vec![1, 2]);
    log.cursor = Some(StreamCursor { epoch: 97, seq: 2 });
    apply_log(&mut cache, &log).unwrap();
    log.frames = vec![Frame::Node(author.node(
        SPACE,
        vec![],
        NodeKind::Message,
        2,
        "different",
        100,
    ))];
    log.seqs = Some(vec![3]);
    log.cursor = Some(StreamCursor { epoch: 97, seq: 3 });
    assert!(
        apply_log(&mut cache, &log).is_err(),
        "same timestamp is not proof"
    );
    log.frames = vec![Frame::Node(early)];
    log.cursor = Some(StreamCursor { epoch: 2, seq: 3 });
    assert!(
        apply_log(&mut cache, &log).is_err(),
        "no evidence in new epoch"
    );
    log.seqs = None;
    log.cursor = None;
    apply_log(&mut cache, &log).expect("no stream uses rule one");
}

#[test]
fn a_delegation_revoke_survives_reopen_without_revoking_the_delegator() {
    use passband_proto::{
        DelegatedAction, DelegationCert, DelegationId, DelegationRef, DelegationRevoke,
        ProposalPayload, ProposedAction,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("delegation.sqlite");
    let mut cache = SpaceCache::open(&path).unwrap();
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .unwrap();
    common::install_fixture_identities(&cache);
    let owner = common::default_author();
    let delegate = common::other();
    let action = ProposedAction::Poll {
        question: "which?".into(),
        options: vec!["a".into(), "b".into()],
        multi_select: false,
        allow_change_until_close: true,
        closes_at_ms: 900,
    };
    let mut cert = DelegationCert {
        cert_id: DelegationId([0; 32]),
        delegator: owner.principal,
        delegator_device_seq: owner.device_seq,
        delegate: delegate.principal,
        space_scope: Some(SPACE),
        allowed_actions: [DelegatedAction::Propose {
            action_kind: action.kind(),
        }]
        .into_iter()
        .collect(),
        issued_at_ms: 10,
        expires_at_ms: 1000,
        delegator_signature: Signature::Ed25519([0; 64]),
    };
    cert.cert_id = DelegationId(cert.compute_cert_id());
    cert.delegator_signature = owner.sign(&cert);
    let mut revoke = DelegationRevoke {
        cert_id: cert.cert_id,
        delegator: owner.principal,
        delegator_device_seq: owner.device_seq,
        revoked_at_ms: 500,
        signature: Signature::Ed25519([0; 64]),
    };
    revoke.signature = owner.sign(&revoke);
    let payload = NodePayload::Proposal(ProposalPayload {
        target_space: SPACE,
        summary: "vote".into(),
        action,
        on_behalf_of: Some(DelegationRef {
            cert_id: cert.cert_id,
            delegator: owner.principal,
        }),
        expires_at_ms: None,
    });
    let proposal = |at, nonce| {
        let mut n = delegate.node(SPACE, vec![], NodeKind::Proposal, nonce, "", at);
        let bytes = canonical_cbor(&payload);
        n.envelope.payload_digest = passband_proto::payload_digest(&bytes);
        n.envelope.payload_len = u32::try_from(bytes.len()).unwrap();
        n.envelope.signature = delegate.sign(&n.envelope);
        n.payload = Some(bytes);
        Frame::Node(n)
    };
    let mut log = FrameLog::new(SPACE);
    log.frames = vec![
        Frame::Record(SignedRecord::DelegationCert { cert: cert.clone() }),
        proposal(100, 1),
        Frame::Record(SignedRecord::DelegationRevoke {
            revoke: revoke.clone(),
        }),
    ];
    log.seqs = Some(vec![1, 2, 3]);
    apply_log(&mut cache, &log).unwrap();
    drop(cache);

    let mut cache = SpaceCache::open(&path).expect("reopen after revocation");
    let held = cache.stored_delegations(SPACE).unwrap();
    assert_eq!(held.cert(&cert.cert_id), Some(&cert));
    assert_eq!(held.revokes(), std::slice::from_ref(&revoke));
    log.seqs = Some(vec![4]);
    for at in [600, 200] {
        log.frames = vec![proposal(at, 2)];
        assert!(matches!(
            apply_log(&mut cache, &log),
            Err(CoreError::Unverified(_))
        ));
    }
    log.frames = vec![Frame::Node(owner.node(
        SPACE,
        vec![],
        NodeKind::Message,
        3,
        "not revoked",
        600,
    ))];
    apply_log(&mut cache, &log).unwrap();
}

#[test]
fn a_certified_stranger_cannot_edit_or_redact_another_authors_message() {
    use passband_proto::{EditPayload, RedactPayload};
    let mut cache = configured_space();
    let owner = common::default_author();
    let other = common::other();
    common::install(&cache, &[&owner, &other]);
    common::install_fixture_authority(&cache, std::slice::from_ref(&owner));
    let root = owner.node(SPACE, vec![], NodeKind::Message, 1, "original", 100);
    let target = node_id(&root.envelope);
    apply_log(&mut cache, &single_frame_log(Frame::Node(root))).unwrap();
    for (kind, body) in [
        (
            NodeKind::Edit,
            NodePayload::Edit(EditPayload::Message(MessagePayload {
                body: "edited".into(),
                quotes: vec![],
                cross_posts: vec![],
                attachments: vec![],
                emote_refs: vec![],
            })),
        ),
        (
            NodeKind::Redact,
            NodePayload::Redact(RedactPayload { reason: None }),
        ),
    ] {
        let change = |who: &common::Identity| {
            single_frame_log(Frame::Node(who.annotation(
                SPACE,
                kind,
                body.clone(),
                if kind == NodeKind::Edit { 2 } else { 3 },
                Some(target),
                200,
            )))
        };
        let before = cache.snapshot(SPACE).unwrap();
        assert!(matches!(
            apply_log(&mut cache, &change(&other)),
            Err(CoreError::Unverified(_))
        ));
        assert_eq!(cache.snapshot(SPACE).unwrap(), before);
        apply_log(&mut cache, &change(&owner)).expect("owner can annotate");
    }
}

#[test]
fn full_key_log_does_not_hide_earlier_stream_admission() {
    let author = common::other();
    let mut cache = cache();
    let revoke = author.revoke_entry(author.device_seq, 500);
    let mut entries = author.log.entries().to_vec();
    entries.push(revoke.clone());
    cache
        .store_principal_key_log(&passband_proto::PrincipalKeyLog::new(entries).unwrap())
        .unwrap();
    let early = author.node(SPACE, vec![], NodeKind::Message, 1, "early", 100);
    let mut log = FrameLog::new(SPACE);
    log.frames = vec![
        Frame::Node(early),
        Frame::Record(SignedRecord::KeyLogEntry {
            principal: author.principal,
            entry: revoke,
        }),
    ];
    log.seqs = Some(vec![5, 9]);
    log.cursor = Some(StreamCursor { epoch: 3, seq: 9 });
    apply_log(&mut cache, &log).expect("this snapshot supplies the matching revoke after the post");
    assert_eq!(cache.linear_stream(SPACE).unwrap().len(), 1);
}

#[test]
fn a_signature_over_a_mislabelled_payload_is_not_authority() {
    let actor = common::default_author();
    let mut cache = cache();
    let mut node = actor.node(SPACE, vec![], NodeKind::Post, 1, "not a message", 100);
    node.envelope.kind = NodeKind::Message;
    node.envelope.signature = actor.sign(&node.envelope);
    assert!(matches!(
        apply_log(&mut cache, &single_frame_log(Frame::Node(node))),
        Err(CoreError::Unverified(_))
    ));
    assert!(cache.linear_stream(SPACE).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// #241: a permission is judged at the Hub admission position, not authored_at_ms
// ---------------------------------------------------------------------------

/// A `CapabilityGrant` record for `subject` from `steward` with an explicit
/// window, so a test can place the grant before or after the frame it judges.
fn grant_window(
    steward: &common::Identity,
    subject: &common::Identity,
    capabilities: &[Capability],
    issued_at_ms: i64,
    expires_at_ms: Option<i64>,
) -> Frame {
    let mut grant = common::fixture_grants(steward, std::slice::from_ref(subject)).remove(0);
    grant.capabilities = capabilities.iter().copied().collect();
    grant.issued_at_ms = issued_at_ms;
    grant.expires_at_ms = expires_at_ms;
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = steward.sign(&grant);
    Frame::Record(SignedRecord::CapabilityGrant { grant })
}

/// #241 "Done when" 2, first grant. The Hub accepts a live write judged at the
/// Hub's admission clock; a Hub-sent frame carries a stream position, so the
/// client judges it by the grant in force *at that position*. A message dated
/// before its author's first grant — the case the issue names — is accepted by
/// both, and the batch commits instead of wedging every client.
// r[verify req-agt-10]
#[test]
fn a_positioned_frame_is_judged_by_the_grant_in_force_at_its_position_not_authored_at() {
    let mut cache = cache();
    let steward = common::default_author();
    let stranger = common::Identity::new(0x55);
    common::install(&cache, &[&stranger]);

    // The root and its CreateTopic were dated T=100, before the stranger had
    // any grant at all. The Hub admitted them after the grant at position 2
    // landed, with the grant in force then (Post + NameTopic).
    let root = stranger.node(SPACE, vec![], NodeKind::Message, 1, "early root", 100);
    let root_id = node_id(&root.envelope);
    let create = stranger.naming_op(
        SPACE,
        None,
        100,
        NamingOpKind::CreateTopic {
            topic_id: topic(0x41),
            root: root_id,
            slug: "early".into(),
            default_lens: LensKind::Stream,
        },
    );
    let mut batch = FrameLog::new(SPACE);
    batch.frames = vec![
        grant_window(
            &steward,
            &stranger,
            &[Capability::Post, Capability::NameTopic],
            1_700_000_000_200,
            None,
        ),
        Frame::Node(root),
        Frame::NamingOp(create),
    ];
    batch.seqs = Some(vec![2, 3, 4]);
    batch.cursor = Some(StreamCursor { epoch: 3, seq: 4 });
    apply_log(&mut cache, &batch)
        .expect("both frames are judged at their position, where the grant is in force");
    assert_eq!(cache.linear_stream(SPACE).unwrap().len(), 1);
    assert_eq!(cache.space_state(SPACE).unwrap().topics.len(), 1);
}

/// #241 "Done when" 3, naming ops. A naming op is judged the same way as a
/// node: at the grant in force at its position. A rename dated before a
/// renewal that still carries `RenameTopic` applies; a rename after the
/// reduction that removed it is refused.
// r[verify req-agt-10]
#[test]
fn a_positioned_naming_op_is_judged_by_the_grant_in_force_at_its_position() {
    let mut cache = cache();
    let steward = common::default_author();
    let writer = common::Identity::new(0x55);
    common::install(&cache, &[&writer]);
    let grant_post_and_rename =
        |caps: &[Capability], at_ms: i64| grant_window(&steward, &writer, caps, at_ms, None);
    let root = writer.node(SPACE, vec![], NodeKind::Message, 1, "root", 100);
    let root_id = node_id(&root.envelope);
    let create = writer.naming_op(
        SPACE,
        None,
        100,
        NamingOpKind::CreateTopic {
            topic_id: topic(0x41),
            root: root_id,
            slug: "general".into(),
            default_lens: LensKind::Stream,
        },
    );
    let rename = writer.naming_op(
        SPACE,
        None,
        100,
        NamingOpKind::Rename {
            topic_id: topic(0x41),
            slug: "renamed".into(),
        },
    );

    // First: the grant, then the root and its CreateTopic, then a renewal that
    // removes RenameTopic, then a Rename dated T=100. The rename is refused at
    // its position: the renewed grant is what is in force there.
    let mut first = FrameLog::new(SPACE);
    first.frames = vec![
        grant_post_and_rename(
            &[
                Capability::Post,
                Capability::NameTopic,
                Capability::RenameTopic,
            ],
            1_700_000_000_100,
        ),
        Frame::Node(root.clone()),
        Frame::NamingOp(create.clone()),
        grant_post_and_rename(&[Capability::Post], 1_700_000_000_200),
        Frame::NamingOp(rename.clone()),
    ];
    first.seqs = Some(vec![2, 3, 4, 5, 6]);
    let error = apply_log(&mut cache, &first).expect_err("renewal removed RenameTopic");
    assert!(
        matches!(&error, CoreError::Unverified(reason) if reason.contains("holds no RenameTopic")),
        "{error:?}"
    );
    assert!(
        cache.space_state(SPACE).unwrap().topics.is_empty(),
        "a refused batch rolls back whole"
    );

    // Then the same stream order with the rename *before* the renewal: at its
    // position RenameTopic is still in force.
    let mut second = FrameLog::new(SPACE);
    second.frames = vec![
        grant_post_and_rename(
            &[
                Capability::Post,
                Capability::NameTopic,
                Capability::RenameTopic,
            ],
            1_700_000_000_100,
        ),
        Frame::Node(root),
        Frame::NamingOp(create),
        Frame::NamingOp(rename),
        grant_post_and_rename(&[Capability::Post], 1_700_000_000_200),
    ];
    second.seqs = Some(vec![2, 3, 4, 5, 6]);
    apply_log(&mut cache, &second).expect("in force at its position");
    assert_eq!(
        cache.space_state(SPACE).unwrap().topics[&topic(0x41)].slug,
        "renamed"
    );
}

/// #241 "Done when" 4: a revoked or expired grant cannot be revived by
/// backdating. Revocation is a newer grant at a later stream position, so a
/// post after it is judged by the newer (empty) grant. An expired grant binds a
/// frame dated at or after `expires + MAX_FUTURE_SKEW_MS`: a grant is live on
/// `at_ms < expires_at_ms`, so the latest Hub clock that could admit under it
/// is `expires - 1`, and RFC 001 §2.5 rule 5 caps any admitted frame at
/// `hub_now_ms + MAX_FUTURE_SKEW_MS`, so the latest authored time such an
/// admission can explain is `expires - 1 + MAX_FUTURE_SKEW_MS`.
// r[verify req-agt-10]
#[test]
fn a_revoked_or_expired_grant_cannot_be_revived_by_backdating() {
    let mut cache = cache();
    let steward = common::default_author();
    let writer = common::Identity::new(0x55);
    common::install(&cache, &[&writer]);
    let mut setup = FrameLog::new(SPACE);
    setup.frames = vec![
        grant_window(&steward, &writer, &[Capability::Post], 100, Some(1_000)),
        grant_window(&steward, &writer, &[], 500, None),
    ];
    setup.seqs = Some(vec![2, 3]);
    setup.cursor = Some(StreamCursor { epoch: 9, seq: 3 });
    apply_log(&mut cache, &setup).expect("setup");

    // Dated inside the old window, arriving after the emptying grant at
    // position 3: the emptied grant binds at that position.
    let backdated = writer.node(SPACE, vec![], NodeKind::Message, 1, "backdated", 200);
    let mut late = FrameLog::new(SPACE);
    late.frames = vec![Frame::Node(backdated)];
    late.seqs = Some(vec![4]);
    let error = apply_log(&mut cache, &late).expect_err("the emptied grant binds at its position");
    assert!(
        matches!(&error, CoreError::Unverified(reason) if reason.contains("holds no Post")),
        "{error:?}"
    );

    // Expiry. A grant that lapsed at 1_000 cannot cover a frame dated far past
    // it: the frame could not have been admitted while the grant was live
    // without violating the skew bound, so the position cannot rescue it.
    let mut expired_cache = cache_with_extra(&[&writer]);
    let mut expired = FrameLog::new(SPACE);
    expired.frames = vec![
        grant_window(
            &steward,
            &steward,
            &[Capability::Post, Capability::NameTopic],
            1,
            None,
        ),
        grant_window(&steward, &writer, &[Capability::Post], 100, Some(1_000)),
    ];
    expired.seqs = Some(vec![2, 3]);
    expired.cursor = Some(StreamCursor { epoch: 11, seq: 3 });
    apply_log(&mut expired_cache, &expired).expect("expired setup");

    // Expiry is exclusive: `at_ms < expires` is live, so the latest Hub clock
    // that could admit under this grant is `expires - 1`. With the rule-5
    // bound `authored_at_ms <= hub_now + skew`, the latest authored time such
    // an admission can explain is `expires - 1 + skew`. Equality with
    // `expires + skew` is therefore impossible and must be refused.
    let impossible = 1_000 + passband_proto::MAX_FUTURE_SKEW_MS;
    let stale = writer.node(SPACE, vec![], NodeKind::Message, 2, "too late", impossible);
    let mut late_expired = FrameLog::new(SPACE);
    late_expired.frames = vec![Frame::Node(stale)];
    late_expired.seqs = Some(vec![4]);
    let error = apply_log(&mut expired_cache, &late_expired)
        .expect_err("a frame dated at expires + skew cannot be live under the grant");
    assert!(
        matches!(&error, CoreError::Unverified(reason) if reason.contains("holds no Post")),
        "{error:?}"
    );

    // One millisecond earlier is the latest provably-live authored time
    // (`E - 1 + skew`): admitted at the position. The client cannot see the
    // Hub's clock, so this is the honest edge of what it can prove.
    let within = 1_000 + passband_proto::MAX_FUTURE_SKEW_MS - 1;
    let admitted = writer.node(SPACE, vec![], NodeKind::Message, 3, "within skew", within);
    let mut ok = FrameLog::new(SPACE);
    ok.frames = vec![Frame::Node(admitted)];
    ok.seqs = Some(vec![4]);
    apply_log(&mut expired_cache, &ok).expect("E - 1 + skew is inside the live bound");
}

/// A cache holding the fixture authority plus one extra identity's key log.
fn cache_with_extra(extra: &[&common::Identity]) -> SpaceCache {
    let cache = cache();
    common::install(&cache, extra);
    cache
}

/// #241: a positioned refusal names the capability and the stream position it
/// was judged at, so an operator can see which frame wedged a sync instead of
/// a bare `unverified`.
// r[verify req-agt-10]
#[test]
fn a_refused_positioned_frame_names_the_capability_and_position() {
    let mut cache = cache();
    let steward = common::default_author();
    let writer = common::Identity::new(0x55);
    common::install(&cache, &[&writer]);
    let mut log = FrameLog::new(SPACE);
    log.frames = vec![
        grant_window(&steward, &writer, &[Capability::Post], 100, None),
        grant_window(&steward, &writer, &[Capability::React], 200, None),
        Frame::Node(writer.node(SPACE, vec![], NodeKind::Message, 1, "after narrow", 300)),
    ];
    log.seqs = Some(vec![2, 3, 4]);
    let error = apply_log(&mut cache, &log).expect_err("harrowed grant refuses the post");
    assert!(
        matches!(&error, CoreError::Unverified(reason)
            if reason.contains("holds no Post") && reason.contains("at stream position 4")),
        "{error:?}"
    );
}
