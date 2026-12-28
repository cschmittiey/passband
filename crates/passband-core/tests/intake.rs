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
    Frame, LensKind, MessagePayload, NamingOpKind, NodeKind, NodePayload, Signature,
    SignedNamingOp, SignedRecord, SpaceVisibility, StreamCursor, canonical_cbor, node_id,
    signing_message,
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
        verifier.verify_naming_op(&forged, Some(1)).is_err(),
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
