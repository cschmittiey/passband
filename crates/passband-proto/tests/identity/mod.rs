//! RFC 002 §2.5 signed-record vectors: bytes, preimages, digests, messages,
//! and the negative corpus every implementation must reject.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use minicbor::Encoder;
use minicbor::bytes::ByteArray;
use passband_proto::*;

use crate::common;

const T0: i64 = 1_700_000_000_000;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/identity")
}

fn hybrid(byte: u8) -> Signature {
    Signature::Hybrid {
        ed25519: [byte; 64],
        ml_dsa_65: vec![byte; ML_DSA_65_SIGNATURE_LEN],
    }
}

fn ml_dsa_key(byte: u8) -> MlDsa65PublicKey {
    MlDsa65PublicKey::new(
        (0..ML_DSA_65_PUBLIC_KEY_LEN)
            .map(|i| byte.wrapping_add((i % 251) as u8))
            .collect(),
    )
    .expect("fixture width")
}

pub fn root_keys(byte: u8) -> RootPubKeys {
    RootPubKeys {
        ed25519: ByteArray::from([byte; 32]),
        ml_dsa_65: ml_dsa_key(byte),
    }
}

fn agent_metadata() -> AgentMetadata {
    AgentMetadata {
        operator: common::principal(1),
        display_badge: AgentBadge {
            label: "Agent".into(),
            model_hint: Some("local-llm".into()),
        },
        runtime_kind: RuntimeKind::McpBridge,
        capabilities_requested: SortedSet::from([Capability::Post, Capability::Propose]),
    }
}

fn genesis(kind: PrincipalKind, root: u8, standby: u8) -> KeyLogEntry {
    KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::Genesis {
            root_pubkeys: root_keys(root),
            next_rotation_digest: ByteArray::from(next_rotation_digest(&root_keys(standby))),
            kind,
            created_at_ms: T0,
        },
        signature: hybrid(root),
    }
}

fn next(prev: &KeyLogEntry, op: KeyLogOp, sig: u8) -> KeyLogEntry {
    KeyLogEntry {
        log_seq: prev.log_seq + 1,
        prev_entry_hash: Some(ByteArray::from(prev.entry_digest())),
        op,
        signature: hybrid(sig),
    }
}

/// Genesis → issue device 1 (hybrid) → issue device 2 → revoke 1 → rotate.
pub fn key_log() -> PrincipalKeyLog {
    let g = genesis(PrincipalKind::Human, 0x41, 0x42);
    let issue1 = next(
        &g,
        KeyLogOp::DeviceCertIssue {
            device_seq: 1,
            device_ed25519: ByteArray::from([0x51; 32]),
            device_ml_dsa_65: Some(ml_dsa_key(0x52)),
            expires_at_ms: T0 + 86_400_000 * 365,
        },
        0x41,
    );
    let issue2 = next(
        &issue1,
        KeyLogOp::DeviceCertIssue {
            device_seq: 2,
            device_ed25519: ByteArray::from([0x53; 32]),
            device_ml_dsa_65: None,
            expires_at_ms: T0 + 86_400_000 * 365,
        },
        0x41,
    );
    let revoke = next(
        &issue2,
        KeyLogOp::DeviceCertRevoke {
            device_seq: 1,
            revoked_at_ms: T0 + 1_000,
        },
        0x41,
    );
    let rotate = next(
        &revoke,
        KeyLogOp::RootRotate {
            new_root_pubkeys: root_keys(0x42),
            next_rotation_digest: ByteArray::from(next_rotation_digest(&root_keys(0x43))),
            rotated_at_ms: T0 + 2_000,
        },
        0x42,
    );
    PrincipalKeyLog::new(vec![g, issue1, issue2, revoke, rotate]).expect("linked fixture log")
}

pub fn agent_genesis() -> KeyLogEntry {
    genesis(PrincipalKind::Agent(Box::new(agent_metadata())), 0x61, 0x62)
}

pub fn handle_claim() -> HandleClaim {
    HandleClaim {
        principal: key_log().principal_id(),
        claim_seq: 3,
        handles: vec!["ellie.example".into(), "ellie@hub.example".into()],
        issued_at_ms: T0 + 3_000,
        signature: hybrid(0x42),
    }
}

pub fn attestation() -> OperatorAttestation {
    OperatorAttestation {
        agent: agent_genesis().principal_id().expect("genesis"),
        operator: common::principal(1),
        operator_device_seq: 4,
        metadata_digest: ByteArray::from(agent_metadata_digest(&agent_metadata())),
        issued_at_ms: T0 + 4_000,
        signature: common::signature(0x63),
    }
}

pub fn delegation_cert() -> DelegationCert {
    let mut cert = DelegationCert {
        cert_id: DelegationId([0; 32]),
        delegator: common::principal(2),
        delegator_device_seq: 7,
        delegate: agent_genesis().principal_id().expect("genesis"),
        space_scope: Some(common::space()),
        allowed_actions: SortedSet::from([
            DelegatedAction::Propose {
                action_kind: ProposedActionKind::NameTopic,
            },
            DelegatedAction::Propose {
                action_kind: ProposedActionKind::CrystallizeToBoard,
            },
        ]),
        issued_at_ms: T0,
        expires_at_ms: T0 + 86_400_000 * 30,
        delegator_signature: common::signature(0x64),
    };
    cert.cert_id = DelegationId(cert.compute_cert_id());
    cert
}

pub fn delegation_revoke() -> DelegationRevoke {
    let cert = delegation_cert();
    DelegationRevoke {
        cert_id: cert.cert_id,
        delegator: cert.delegator,
        delegator_device_seq: 7,
        revoked_at_ms: T0 + 5_000,
        signature: common::signature(0x65),
    }
}

pub fn approval() -> GovernanceApproval {
    GovernanceApproval {
        governance_node: node_id(&common::wire(NodeKind::Governance, 10).envelope),
        steward: common::principal(3),
        device_seq: 2,
        signature: common::signature(0x66),
    }
}

pub fn records() -> Vec<SignedRecord> {
    let log = key_log();
    vec![
        SignedRecord::KeyLogEntry {
            principal: log.principal_id(),
            entry: log.entries()[1].clone(),
        },
        SignedRecord::HandleClaim {
            claim: handle_claim(),
        },
        SignedRecord::OperatorAttestation {
            attestation: attestation(),
        },
        SignedRecord::DelegationCert {
            cert: delegation_cert(),
        },
        SignedRecord::DelegationRevoke {
            revoke: delegation_revoke(),
        },
        SignedRecord::CapabilityGrant {
            grant: common::grant(),
        },
        SignedRecord::GovernanceApproval {
            approval: approval(),
        },
    ]
}

/// One positive vector: the signed record and everything derived from it.
struct Vector {
    name: String,
    fields: BTreeMap<&'static str, String>,
}

fn vector<T: SignedObject + minicbor::Encode<()>>(
    name: &str,
    record: &T,
    unsigned: Option<Vec<u8>>,
) -> Vector {
    let mut fields = BTreeMap::new();
    fields.insert("context", T::CONTEXT.as_str().to_owned());
    fields.insert("record", encode_hex(&canonical_cbor(record)));
    if let Some(unsigned) = unsigned {
        assert_eq!(
            blake3::hash(&unsigned).as_bytes(),
            &record.signing_digest(),
            "{name}: d = BLAKE3(unsigned)"
        );
        fields.insert("unsigned", encode_hex(&unsigned));
    }
    fields.insert("digest", encode_hex(&record.signing_digest()));
    fields.insert("message", encode_hex(&record.signing_message()));
    Vector {
        name: name.to_owned(),
        fields,
    }
}

fn positive_vectors() -> Vec<Vector> {
    let log = key_log();
    let mut out = Vec::new();
    for (index, entry) in log.entries().iter().enumerate() {
        let names = [
            "keylog-0-genesis",
            "keylog-1-device-issue",
            "keylog-2-device-issue-ed25519",
            "keylog-3-device-revoke",
            "keylog-4-root-rotate",
        ];
        let mut v = vector(names[index], entry, Some(entry.unsigned_cbor()));
        if index == 0 {
            v.fields.insert(
                "principal_id",
                encode_hex(&entry.principal_id().expect("genesis").0),
            );
        }
        if let KeyLogOp::RootRotate {
            new_root_pubkeys, ..
        } = &entry.op
        {
            v.fields.insert(
                "revealed_root_digest",
                encode_hex(&next_rotation_digest(new_root_pubkeys)),
            );
        }
        out.push(v);
    }
    let mut keylog = Vector {
        name: "keylog-full".into(),
        fields: BTreeMap::new(),
    };
    keylog
        .fields
        .insert("record", encode_hex(&canonical_cbor(&log)));
    keylog
        .fields
        .insert("principal_id", encode_hex(&log.principal_id().0));
    out.push(keylog);

    let agent = agent_genesis();
    let mut v = vector("keylog-agent-genesis", &agent, Some(agent.unsigned_cbor()));
    v.fields.insert(
        "principal_id",
        encode_hex(&agent.principal_id().expect("genesis").0),
    );
    v.fields.insert(
        "metadata_digest",
        encode_hex(&agent_metadata_digest(&agent_metadata())),
    );
    out.push(v);

    let claim = handle_claim();
    out.push(vector("handle-claim", &claim, Some(claim.unsigned_cbor())));
    let att = attestation();
    out.push(vector(
        "operator-attestation",
        &att,
        Some(att.unsigned_cbor()),
    ));
    let cert = delegation_cert();
    out.push(vector("delegation-cert", &cert, Some(cert.unsigned_cbor())));
    let revoke = delegation_revoke();
    out.push(vector(
        "delegation-revoke",
        &revoke,
        Some(revoke.unsigned_cbor()),
    ));
    let grant = common::grant();
    out.push(vector(
        "capability-grant",
        &grant,
        Some(grant.unsigned_cbor()),
    ));
    out.push(vector("governance-approval", &approval(), None));
    let governance = common::wire(NodeKind::Governance, 10).envelope;
    out.push(vector("node-governance-author", &governance, None));
    out
}

/// Writes a definite array of pre-encoded CBOR items.
fn raw_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.array(items.len() as u64).expect("vec");
    let mut out = e.into_writer();
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn cbor<T: minicbor::Encode<()>>(value: &T) -> Vec<u8> {
    canonical_cbor(value)
}

type Check = fn(&[u8]) -> Result<(), DecodeError>;

fn as_entry(b: &[u8]) -> Result<(), DecodeError> {
    canonical_decode::<KeyLogEntry>(b).map(drop)
}
fn as_log(b: &[u8]) -> Result<(), DecodeError> {
    canonical_decode::<PrincipalKeyLog>(b).map(drop)
}
fn as_root(b: &[u8]) -> Result<(), DecodeError> {
    canonical_decode::<RootPubKeys>(b).map(drop)
}
fn as_cert(b: &[u8]) -> Result<(), DecodeError> {
    canonical_decode::<DelegationCert>(b).map(drop)
}
fn as_grant(b: &[u8]) -> Result<(), DecodeError> {
    canonical_decode::<CapabilityGrant>(b).map(drop)
}
fn as_claim(b: &[u8]) -> Result<(), DecodeError> {
    canonical_decode::<HandleClaim>(b).map(drop)
}

/// `(name, bytes, decoder, expected error substring)`.
fn negative_vectors() -> Vec<(&'static str, Vec<u8>, Check, &'static str)> {
    let log = key_log();
    let genesis = log.entries()[0].clone();
    let issue = log.entries()[1].clone();

    let mut not_genesis_at_zero = issue.clone();
    not_genesis_at_zero.log_seq = 0;
    not_genesis_at_zero.prev_entry_hash = None;

    let mut broken = log.entries().to_vec();
    broken[1].prev_entry_hash = Some(ByteArray::from([0xee; 32]));
    let broken_log = raw_array(&broken.iter().map(cbor).collect::<Vec<_>>());

    let mut ed_only = genesis.clone();
    ed_only.signature = common::signature(0x41);

    let short_key = {
        let mut e = Encoder::new(Vec::new());
        e.array(2).expect("vec");
        e.bytes(&[0x41; 32]).expect("vec");
        e.bytes(&vec![0x41; ML_DSA_65_PUBLIC_KEY_LEN - 1])
            .expect("vec");
        e.into_writer()
    };

    let mut cert_id_mismatch = delegation_cert();
    cert_id_mismatch.cert_id.0[0] ^= 1;

    let mut self_delegation = delegation_cert();
    self_delegation.delegate = self_delegation.delegator;
    self_delegation.cert_id = DelegationId(self_delegation.compute_cert_id());

    let unknown_action = {
        let cert = delegation_cert();
        let mut action = Encoder::new(Vec::new());
        action.array(1).expect("vec");
        action.array(2).expect("vec");
        action.u8(1).expect("vec");
        action.u8(0).expect("vec");
        raw_array(&[
            cbor(&cert.cert_id),
            cbor(&cert.delegator),
            cbor(&cert.delegator_device_seq),
            cbor(&cert.delegate),
            cbor(&cert.space_scope),
            action.into_writer(),
            cbor(&cert.issued_at_ms),
            cbor(&cert.expires_at_ms),
            cbor(&cert.delegator_signature),
        ])
    };

    let mut grant_id_mismatch = common::grant();
    grant_id_mismatch.grant_id.0[31] ^= 1;

    let unsorted_capabilities = {
        let grant = common::grant();
        raw_array(&[
            cbor(&grant.grant_id),
            cbor(&grant.subject),
            cbor(&grant.scope),
            raw_array(&[cbor(&Capability::Propose), cbor(&Capability::Post)]),
            cbor(&grant.issued_by),
            cbor(&grant.issuer_device_seq),
            cbor(&grant.issued_at_ms),
            cbor(&grant.expires_at_ms),
            cbor(&grant.signature),
        ])
    };

    let mut noncanonical_handle = handle_claim();
    noncanonical_handle.handles = vec!["Ellie.Example".into()];
    let mut unsorted_handles = handle_claim();
    unsorted_handles.handles.reverse();
    let mut ed_only_claim = handle_claim();
    ed_only_claim.signature = common::signature(0x42);

    vec![
        (
            "reject-keylog-non-genesis-at-seq0",
            cbor(&not_genesis_at_zero),
            as_entry,
            "Genesis must be exactly log_seq 0",
        ),
        (
            "reject-keylog-broken-link",
            broken_log,
            as_log,
            "prev_entry_hash does not link",
        ),
        (
            "reject-keylog-ed25519-only",
            cbor(&ed_only),
            as_entry,
            "hybrid signature",
        ),
        ("reject-root-ml-dsa-width", short_key, as_root, "1952 bytes"),
        (
            "reject-delegation-cert-id-mismatch",
            cbor(&cert_id_mismatch),
            as_cert,
            "cert_id mismatch",
        ),
        (
            "reject-delegation-self",
            cbor(&self_delegation),
            as_cert,
            "delegate to itself",
        ),
        (
            "reject-delegation-unknown-action",
            unknown_action,
            as_cert,
            "unknown DelegatedAction",
        ),
        (
            "reject-grant-id-mismatch",
            cbor(&grant_id_mismatch),
            as_grant,
            "grant_id mismatch",
        ),
        (
            "reject-grant-unsorted-capabilities",
            unsorted_capabilities,
            as_grant,
            "strictly ascending",
        ),
        (
            "reject-handle-noncanonical",
            cbor(&noncanonical_handle),
            as_claim,
            "non-canonical handle",
        ),
        (
            "reject-handle-unsorted",
            cbor(&unsorted_handles),
            as_claim,
            "strictly ascending",
        ),
        (
            "reject-handle-ed25519-only",
            cbor(&ed_only_claim),
            as_claim,
            "hybrid root signature",
        ),
    ]
}

fn render(vector: &Vector) -> String {
    vector
        .fields
        .iter()
        .map(|(key, value)| format!("{key}={value}\n"))
        .collect()
}

fn read(name: &str, ext: &str) -> String {
    let path = dir().join(format!("{name}.{ext}"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn unhex(hex: &str) -> Vec<u8> {
    let hex = hex.trim();
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

// r[verify req-cry-13]
#[test]
fn signed_record_vectors_match_committed_files() {
    for vector in positive_vectors() {
        assert_eq!(
            read(&vector.name, "vec"),
            render(&vector),
            "{}: committed vector drifted",
            vector.name
        );
    }
}

// r[verify req-cry-13]
#[test]
fn signed_records_roundtrip_and_recompute_ids() {
    let log = key_log();
    let bytes = canonical_cbor(&log);
    assert_eq!(
        canonical_decode::<PrincipalKeyLog>(&bytes).expect("log"),
        log
    );
    for record in records() {
        let bytes = canonical_cbor(&record);
        let decoded: SignedRecord = canonical_decode(&bytes).expect("record roundtrip");
        assert_eq!(decoded, record);
        let message = record.signing_message();
        assert!(message.starts_with(record.context().as_str().as_bytes()));
        assert_eq!(message.len(), record.context().as_str().len() + 32);
    }
    let cert = delegation_cert();
    let mut resigned = cert.clone();
    resigned.delegator_signature = hybrid(0x99);
    assert_eq!(cert.compute_cert_id(), resigned.compute_cert_id());
    assert_eq!(cert.cert_id.0, cert.compute_cert_id(), "ID omits itself");
}

// r[related req-cry-11]
#[test]
fn principal_id_is_stable_across_rotation_and_domain_separated() {
    let log = key_log();
    let genesis = &log.entries()[0];
    let id = log.principal_id();
    assert_eq!(id, genesis.principal_id().expect("genesis"));
    assert_ne!(id.0, genesis.entry_digest(), "principal domain prefix");
    let mut resigned = genesis.clone();
    resigned.signature = hybrid(0x77);
    assert_eq!(resigned.principal_id().expect("genesis"), id);
    // The rotate reveals exactly the keys committed at genesis.
    let KeyLogOp::Genesis {
        next_rotation_digest: committed,
        ..
    } = &genesis.op
    else {
        panic!("genesis op");
    };
    let KeyLogOp::RootRotate {
        new_root_pubkeys, ..
    } = &log.entries()[4].op
    else {
        panic!("rotate op");
    };
    assert_eq!(
        <[u8; 32]>::from(*committed),
        next_rotation_digest(new_root_pubkeys)
    );
    assert_ne!(
        <[u8; 32]>::from(*committed),
        next_rotation_digest(&root_keys(0x44)),
        "a different key set never matches the commitment"
    );
    // Entry 1 cannot be the head of a log: principal_id needs Genesis.
    assert!(log.entries()[1].principal_id().is_err());
}

// r[related req-cry-08]
#[test]
fn every_context_round_trips_and_separates_messages() {
    let digest = [0x5a; 32];
    let mut seen = std::collections::BTreeSet::new();
    for ctx in SignatureContext::ALL {
        assert_eq!(SignatureContext::from_wire(ctx.as_str()), Some(ctx));
        assert!(ctx.as_str().starts_with("passband:v1:"));
        assert!(seen.insert(signing_message(ctx, &digest)), "{ctx} collides");
    }
    for a in SignatureContext::ALL {
        for b in SignatureContext::ALL {
            if a != b {
                assert!(!a.as_str().starts_with(b.as_str()), "{b} prefixes {a}");
            }
        }
    }
    // A governance node's author signature and a steward approval sign the
    // same NodeId under different contexts, so neither can stand in for the other.
    let node = common::wire(NodeKind::Governance, 10).envelope;
    assert_eq!(node.signing_digest(), approval().signing_digest());
    assert_ne!(node.signing_message(), approval().signing_message());
}

// r[verify req-cry-13]
#[test]
fn negative_vectors_are_committed_and_rejected() {
    for (name, bytes, check, reason) in negative_vectors() {
        assert_eq!(unhex(&read(name, "hex")), bytes, "{name}: committed bytes");
        match check(&bytes) {
            Ok(()) => panic!("{name} decoded but must be rejected"),
            Err(error) => assert!(
                error.to_string().contains(reason),
                "{name}: expected {reason:?}, got {error}"
            ),
        }
    }
}

#[test]
fn handle_grammar_is_canonical_ascii() {
    for good in [
        "example.com",
        "xn--bcher-kva.example",
        "ellie@hub.example",
        "a.b",
        "e.l-l_i.e@h-1.example",
    ] {
        assert!(is_canonical_handle(good), "{good}");
    }
    for bad in [
        "Example.com",
        "example",
        "example.com.",
        "-a.example",
        "a-.example",
        "@ellie.example",
        "ellie@@hub.example",
        ".ellie@hub.example",
        "ellie.@hub.example",
        "bücher.example",
        "a..example",
        "",
    ] {
        assert!(!is_canonical_handle(bad), "{bad}");
    }
    let long_label = format!("{}.example", "a".repeat(64));
    assert!(!is_canonical_handle(&long_label));
}

#[test]
fn delegated_actions_cover_kinds_not_instances() {
    let cert = delegation_cert();
    let name = ProposedAction::NameTopic {
        tops: vec![common::node_id(1)],
        slug: "anything".into(),
        default_lens: LensKind::Stream,
    };
    let rename = ProposedAction::RenameTopic {
        topic_id: common::topic(1),
        slug: "x".into(),
    };
    assert!(cert.allowed_actions.iter().any(|a| a.covers(&name)));
    assert!(!cert.allowed_actions.iter().any(|a| a.covers(&rename)));
}

#[test]
#[ignore = "run only to create or deliberately refreeze vectors"]
fn generate_identity_vectors() {
    std::fs::create_dir_all(dir()).expect("vector dir");
    for vector in positive_vectors() {
        std::fs::write(dir().join(format!("{}.vec", vector.name)), render(&vector))
            .expect("write vector");
    }
    for (name, bytes, ..) in negative_vectors() {
        std::fs::write(
            dir().join(format!("{name}.hex")),
            format!("{}\n", encode_hex(&bytes)),
        )
        .expect("write vector");
    }
}
