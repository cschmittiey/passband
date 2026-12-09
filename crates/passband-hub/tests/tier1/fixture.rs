// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code, clippy::too_many_arguments)]

//! The sealed Tier 1 reader fixture (RFC 008 §4.1.1, `REQ-RDR-10`).
//!
//! This is the data the reader contract's tests run against, and the same bytes a
//! throttle harness must measure, so a browser timing claim is measured against
//! what the contract describes rather than against a mock.
//!
//! # What it contains
//!
//! * `space_public` — 500 top-level `Post`s across 3 topics, one cross-topic merge
//!   with two parents, one purged payload.
//! * `space_unlisted` — the same slugs and one byte-identical node body, a
//!   different `SpaceId`.
//! * `space_e2ee` — ciphertext rows only (no plaintext DAG).
//! * 38 principals; one with two devices, one with a revoked device, one whose
//!   key log gains a `DeviceCertIssue` so its head advances, and one whose device
//!   carries an ML-DSA-65 key so a label can be genuinely hybrid-signed.
//! * Labels — `Inform`, `Warn`, `Blur`, `Collapse`, `Hide`, one retracted, one
//!   expired, and one hybrid-signed; the scheme of each is recorded, because that
//!   one input moves the board by ~485 KiB (RFC 008 §4.1.1).
//! * A signed policy: a governance node plus the approval that reaches its quorum.
//!
//! # Why it is built in code rather than checked in as bytes
//!
//! Every node, key-log entry, label and approval here is signed by the same crypto
//! crate the Hub runs, so the fixture cannot drift from the protocol by being
//! hand-edited. Building it is deterministic (`build()` is a pure function of the
//! seed constants), so two runs produce the same bytes and the same `NodeId`s.
//! `sealed_bytes()` renders the whole thing as canonical CBOR for a byte archive.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_consensus::SigningKey;
use minicbor::bytes::ByteArray;
use ml_dsa::Keypair as _;
use passband_crypto::{
    IdentityState, KeyLogEntry, KeyLogOp, MlDsa65PublicKey, PrincipalKeyLog, PrincipalKind,
    RootPubKeys, SignatureContext, SignedObject, replay_key_log, root_commitment, signing_message,
};
use passband_proto::{
    EditPayload, GovernanceApproval, GovernancePayload, LabelSeverity, LabelTarget, LensKind,
    MAX_PAGE_POSTS, MessagePayload, NamingOpKind, Node, NodeId, NodeKind, NodePayload,
    PROTOCOL_VERSION, PostPayload, PrincipalId, Signature, SignedLabel, SignedNamingOp,
    SignedRecord, SpaceId, SpaceVisibility, TopicId, WireNode, node_id, wire_node,
};

/// The fixture's epoch: one fixed millisecond so every authored time and every
/// label's `issued_at_ms` is reproducible.
pub const T0: i64 = 1_700_000_000_000;
/// The device sequence the fixture's first device uses.
pub const DEVICE_SEQ: u32 = 1;
/// A second device, for the principal that carries two.
pub const SECOND_DEVICE_SEQ: u32 = 2;
/// The device issued **mid-fixture** to the rotating principal.
pub const THIRD_DEVICE_SEQ: u32 = 3;
/// The fixture's public Space.
pub const PUBLIC_SPACE: SpaceId = SpaceId([0xA1; 32]);
/// The unlisted Space, reusing `PUBLIC_SPACE`'s slugs and one node body.
pub const UNLISTED_SPACE: SpaceId = SpaceId([0xA2; 32]);
/// The E2EE Space: ciphertext only, never a plaintext DAG.
pub const E2EE_SPACE: SpaceId = SpaceId([0xA3; 32]);

/// How many posts the public board carries.
pub const POSTS: usize = 500;
/// How many distinct authors the fixture has.
pub const AUTHORS: usize = 38;
/// How many labels the fixture carries (RFC 008 §4.1.1 composition).
pub const LABELS: usize = 150;

/// The post index that carries two parents (RFC 001 §2.4).
pub const MERGE_INDEX: usize = 173;
/// The post index whose payload is purged (RFC 008 `REQ-RDR-05`).
pub const PURGED_INDEX: usize = 88;
/// A second payload-bearing index, for a purge-after-cache read.
pub const PURGED_REPLY_INDEX: usize = 401;

/// The three topics every board read is grouped into.
///
/// A UUIDv7, because `topics.topic_id` is checked as one on the way in and on
/// decode: an arbitrary 16-byte value would be refused.
#[must_use]
pub fn topic(index: usize) -> TopicId {
    let ordinal = u8::try_from(index % 3).unwrap_or(0);
    TopicId::from_bytes([
        0x01, 0x9A, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ordinal,
    ])
}

/// The slug of a topic.
#[must_use]
pub fn slug(index: usize) -> &'static str {
    match index % 3 {
        0 => "general",
        1 => "q-and-a",
        _ => "release-notes",
    }
}

/// One fixture principal: its key log, device keys, and its distinct devices.
pub struct Author {
    /// The principal id the genesis entry derives.
    pub id: PrincipalId,
    /// The signed log a Hub stores.
    pub log: PrincipalKeyLog,
    /// The replayed identity.
    pub state: IdentityState,
    /// Device keys by `device_seq`.
    pub devices: BTreeMap<u32, SigningKey>,
    /// The ML-DSA-65 half of the first device, when this principal's certified
    /// device carries one. A label signed under `Signature::Hybrid` is only
    /// admissible when the signing device really has that key (RFC 004 §3.3,
    /// RFC 002 §2.5.1), so the fixture issues one rather than faking the shape.
    pub device_ml_dsa: Option<ml_dsa::SigningKey<ml_dsa::MlDsa65>>,
    /// The principal whose log gains a `DeviceCertIssue` mid-fixture, i.e. whose
    /// head advances after some of its posts are already readable.
    pub rotates: bool,
    /// The device sequence revoked mid-fixture, if any.
    pub revoked: Option<u32>,
}

impl Author {
    /// Builds one principal's identity chain.
    ///
    /// The root is hybrid (RFC 002 §2.5.3 requires it for key-log entries); the
    /// devices it certifies are Ed25519-only unless `hybrid_device` asks for an
    /// ML-DSA-65 key too.
    #[must_use]
    pub fn new(seed: u8, two_devices: bool, revokes: bool, rotates: bool) -> Self {
        Self::with_hybrid_device(seed, two_devices, revokes, rotates, false)
    }

    /// The same, optionally issuing an ML-DSA-65 key on the first device.
    #[must_use]
    pub fn with_hybrid_device(
        seed: u8,
        two_devices: bool,
        revokes: bool,
        rotates: bool,
        hybrid_device: bool,
    ) -> Self {
        Self::build(seed, two_devices, revokes, rotates, hybrid_device, None)
    }

    /// A principal whose key log gains a **third** `DeviceCertIssue` after some of
    /// its posts are already readable, i.e. its head really advances mid-fixture.
    ///
    /// The extra device is what makes rotation testable: a reader that fetched the
    /// old head must be able to see the new head in the next page and verify a post
    /// signed by the newly issued device, which is the hazard RFC 008 `REQ-RDR-09`
    /// pins the `head_log_seq` path segment for.
    #[must_use]
    pub fn with_rotation(seed: u8) -> Self {
        Self::build(seed, true, false, true, false, Some(THIRD_DEVICE_SEQ))
    }

    /// The shared constructor.
    ///
    /// `extra_device` appends one more `DeviceCertIssue`, which is the only
    /// difference between "this principal has two devices" and "this principal's
    /// head advanced after its first posts were published".
    fn build(
        seed: u8,
        two_devices: bool,
        revokes: bool,
        rotates: bool,
        hybrid_device: bool,
        extra_device: Option<u32>,
    ) -> Self {
        let marker = |offset: u8| seed.wrapping_mul(13).wrapping_add(offset);
        let first = SigningKey::from([marker(1); 32]);
        let second = SigningKey::from([marker(31); 32]);
        let root_ed = SigningKey::from([marker(7); 32]);
        let root_ml = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[marker(11); 32].into());
        let root_pubkeys = RootPubKeys {
            ed25519: ByteArray::from(root_ed.verification_key().to_bytes()),
            ml_dsa_65: MlDsa65PublicKey::new(root_ml.verifying_key().encode().to_vec())
                .expect("1,952-byte key"),
        };
        let device_ml = hybrid_device
            .then(|| ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[marker(23); 32].into()));

        let mut genesis = KeyLogEntry {
            log_seq: 0,
            prev_entry_hash: None,
            op: KeyLogOp::Genesis {
                next_rotation_digest: ByteArray::from(root_commitment(&root_pubkeys)),
                root_pubkeys,
                kind: PrincipalKind::Human,
                created_at_ms: T0,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut genesis, &root_ed, &root_ml);

        let mut entries = vec![genesis.clone()];
        let mut devices = BTreeMap::new();
        devices.insert(DEVICE_SEQ, first.clone());

        let mut issue = KeyLogEntry {
            log_seq: 1,
            prev_entry_hash: Some(ByteArray::from(genesis.entry_digest())),
            op: KeyLogOp::DeviceCertIssue {
                device_seq: DEVICE_SEQ,
                device_ed25519: ByteArray::from(first.verification_key().to_bytes()),
                device_ml_dsa_65: device_ml.as_ref().map(|key| {
                    MlDsa65PublicKey::new(key.verifying_key().encode().to_vec())
                        .expect("1,952-byte key")
                }),
                expires_at_ms: i64::MAX,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut issue, &root_ed, &root_ml);
        let mut previous = issue.clone();
        entries.push(issue);

        // A revoked principal needs a second device to revoke, so it gets one too.
        if two_devices || rotates || revokes {
            devices.insert(SECOND_DEVICE_SEQ, second.clone());
            let mut second_issue = KeyLogEntry {
                log_seq: entries.len() as u64,
                prev_entry_hash: Some(ByteArray::from(previous.entry_digest())),
                op: KeyLogOp::DeviceCertIssue {
                    device_seq: SECOND_DEVICE_SEQ,
                    device_ed25519: ByteArray::from(second.verification_key().to_bytes()),
                    device_ml_dsa_65: None,
                    expires_at_ms: i64::MAX,
                },
                signature: Signature::Ed25519([0; 64]),
            };
            hybrid_sign(&mut second_issue, &root_ed, &root_ml);
            previous = second_issue.clone();
            entries.push(second_issue);
        }

        let revoked = if revokes {
            let mut revoke = KeyLogEntry {
                log_seq: entries.len() as u64,
                prev_entry_hash: Some(ByteArray::from(previous.entry_digest())),
                op: KeyLogOp::DeviceCertRevoke {
                    device_seq: SECOND_DEVICE_SEQ,
                    revoked_at_ms: T0 + 900,
                },
                signature: Signature::Ed25519([0; 64]),
            };
            hybrid_sign(&mut revoke, &root_ed, &root_ml);
            entries.push(revoke);
            Some(SECOND_DEVICE_SEQ)
        } else {
            None
        };

        // A rotation really advances the head: `with_rotation` issues a third
        // device after the first two, so a reader holding the previous head has to
        // fetch a longer log to resolve it.
        if let Some(device_seq) = extra_device {
            let third = SigningKey::from([marker(41); 32]);
            devices.insert(device_seq, third.clone());
            let mut issue = KeyLogEntry {
                log_seq: entries.len() as u64,
                prev_entry_hash: Some(ByteArray::from(previous.entry_digest())),
                op: KeyLogOp::DeviceCertIssue {
                    device_seq,
                    device_ed25519: ByteArray::from(third.verification_key().to_bytes()),
                    device_ml_dsa_65: None,
                    expires_at_ms: i64::MAX,
                },
                signature: Signature::Ed25519([0; 64]),
            };
            hybrid_sign(&mut issue, &root_ed, &root_ml);
            entries.push(issue);
        }

        let log = PrincipalKeyLog::new(entries).expect("a well-formed fixture log");
        let state = replay_key_log(&log).expect("the fixture log authenticates");
        Self {
            id: state.principal_id(),
            log,
            state,
            devices,
            device_ml_dsa: device_ml,
            rotates,
            revoked,
        }
    }

    /// Signs a node with `device_seq`.
    #[must_use]
    pub fn sign_node(&self, node: &Node, device_seq: u32) -> Signature {
        let key = self
            .devices
            .get(&device_seq)
            .expect("the fixture signed with an issued device");
        Signature::Ed25519(
            key.sign(&[b"passband:v1:node".as_slice(), node_id(node).as_bytes()].concat())
                .to_bytes(),
        )
    }

    /// The head `log_seq` this principal's evidence is served at.
    #[must_use]
    pub fn head(&self) -> u64 {
        self.log.entries().last().map_or(0, |entry| entry.log_seq)
    }

    /// A signed `Post` in `space`.
    #[must_use]
    pub fn post(
        &self,
        space: SpaceId,
        nonce: u32,
        parents: Vec<NodeId>,
        device_seq: u32,
        authored_at_ms: i64,
        title: &str,
        body: &str,
    ) -> WireNode {
        let payload = NodePayload::Post(PostPayload {
            body: body.to_owned(),
            quotes: vec![],
            cross_posts: vec![],
            attachments: vec![],
            emote_refs: vec![],
            title: title.to_owned(),
            tags: vec!["fixture".into()],
            summary: Some(body.chars().take(40).collect()),
            source_commits: vec![],
        });
        let mut wire = wire_node(
            Node {
                version: PROTOCOL_VERSION,
                space_id: space,
                author: self.id,
                parents,
                device_seq,
                authored_at_ms,
                kind: NodeKind::Post,
                target: None,
                payload_digest: [0; 32],
                payload_len: 0,
                client_nonce: u128::from(nonce).to_be_bytes(),
                signature: Signature::Ed25519([0; 64]),
            },
            &payload,
        )
        .expect("valid fixture post");
        wire.envelope.signature = self.sign_node(&wire.envelope, device_seq);
        wire
    }

    /// Signs a label with `device_seq`, using an Ed25519 signature.
    #[must_use]
    pub fn label(
        &self,
        device_seq: u32,
        target: LabelTarget,
        code: &str,
        severity: LabelSeverity,
        issued_at_ms: i64,
        expires_at_ms: Option<i64>,
        neg: bool,
    ) -> SignedLabel {
        let mut label = SignedLabel {
            labeler: self.id,
            labeler_device_seq: device_seq,
            target,
            code: code.to_owned(),
            severity,
            confidence_bp: None,
            reason: Some(format!("fixture {code}")),
            expires_at_ms,
            issued_at_ms,
            neg,
            signature: Signature::Ed25519([0; 64]),
        };
        label.signature = sign_label_ed25519(&self.devices[&device_seq], &label);
        label
    }

    /// Signs a label with a hybrid signature, for the byte-size reading RFC 008
    /// §4.1.1 tabulates.
    ///
    /// The fixture records which scheme each label uses, because that one input
    /// moves the board by 485 KiB.
    #[must_use]
    pub fn hybrid_label(
        &self,
        target: LabelTarget,
        code: &str,
        severity: LabelSeverity,
        issued_at_ms: i64,
    ) -> SignedLabel {
        let mut label = SignedLabel {
            labeler: self.id,
            labeler_device_seq: DEVICE_SEQ,
            target,
            code: code.to_owned(),
            severity,
            confidence_bp: None,
            reason: Some(format!("hybrid fixture {code}")),
            expires_at_ms: None,
            issued_at_ms,
            neg: false,
            signature: Signature::Ed25519([0; 64]),
        };
        let digest = label.label_digest();
        let ed = &self.devices[&DEVICE_SEQ];
        let ml = self
            .device_ml_dsa
            .as_ref()
            .expect("this principal issued an ML-DSA-65 device");
        label.signature = Signature::Hybrid {
            ed25519: ed
                .sign(&signing_message(SignatureContext::Label, &digest))
                .to_bytes(),
            ml_dsa_65: ml
                .expanded_key()
                .sign_deterministic(&digest, SignatureContext::Label.as_str().as_bytes())
                .expect("short context")
                .encode()
                .to_vec(),
        };
        label
    }
}

/// Signs a label's digest with an Ed25519 device key.
fn sign_label_ed25519(key: &SigningKey, label: &SignedLabel) -> Signature {
    Signature::Ed25519(
        key.sign(&signing_message(
            SignatureContext::Label,
            &label.label_digest(),
        ))
        .to_bytes(),
    )
}

fn hybrid_sign(entry: &mut KeyLogEntry, ed: &SigningKey, ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) {
    let digest = entry.signing_digest();
    entry.signature = Signature::Hybrid {
        ed25519: ed
            .sign(&signing_message(SignatureContext::KeyLog, &digest))
            .to_bytes(),
        ml_dsa_65: ml
            .expanded_key()
            .sign_deterministic(&digest, SignatureContext::KeyLog.as_str().as_bytes())
            .expect("short context")
            .encode()
            .to_vec(),
    };
}

/// Which signature scheme a fixture label carries.
///
/// Recorded rather than inferred: `REQ-RDR-10` requires the harness to say which
/// scheme its fixture contains, because a hybrid label is ~22× an Ed25519 one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LabelScheme {
    /// 64-byte `Signature::Ed25519`: a `SignedLabel` is ~156 bytes.
    Ed25519,
    /// `Signature::Hybrid`: a `SignedLabel` is ~3,465 bytes.
    Hybrid,
}

impl LabelScheme {
    /// The scheme a signed record actually carries.
    #[must_use]
    pub fn of(label: &SignedLabel) -> Self {
        if label.signature.is_hybrid() {
            Self::Hybrid
        } else {
            Self::Ed25519
        }
    }
}

/// One fixture label plus its scheme, for the size accounting.
#[derive(Debug, Clone)]
pub struct FixtureLabel {
    /// The signed record.
    pub label: SignedLabel,
    /// Which signature scheme it carries.
    pub scheme: LabelScheme,
    /// Whether the label is expired at the fixture's "now".
    pub expired: bool,
    /// Whether the label is a withdrawal (`neg`).
    pub retracted: bool,
}

/// The whole fixture, in the shape the reader sees it.
pub struct Tier1Fixture {
    /// 38 principals, in stable order.
    pub authors: Vec<Author>,
    /// The public Space's 500 posts in stream order.
    pub posts: Vec<WireNode>,
    /// The post index that carries two parents.
    pub merge: NodeId,
    /// The two parents the merge joins.
    pub merge_parents: (NodeId, NodeId),
    /// The post whose payload is purged.
    pub purged: NodeId,
    /// The rotating principal's post signed by the device its **old** head
    /// certified.
    pub pre_rotation: NodeId,
    /// The rotating principal's post signed by the device issued **after** the old
    /// head, so serving and verifying it needs the new head (`REQ-RDR-09`).
    pub rotation_post: NodeId,
    /// One byte-identical node body that appears in the unlisted Space as well.
    pub shared_body: String,
    /// The unlisted Space's matching nodes, for the fail-closed test.
    pub unlisted: Vec<WireNode>,
    /// The E2EE Space's ciphertext rows.
    pub ciphertext: Vec<Vec<u8>>,
    /// Every label, with its scheme and state.
    pub labels: Vec<FixtureLabel>,
    /// The signed policy: governance node plus threshold approvals.
    pub policy_signed: (WireNode, Vec<SignedRecord>),
    /// The same label set with `authority: [0]`: a Space whose governance head
    /// has no reaching approvals, so a reader must apply no community defaults.
    pub policy_unsigned: (WireNode, Vec<SignedRecord>),
    /// The naming ops that open the three topics.
    pub naming: Vec<SignedNamingOp>,
}

impl Tier1Fixture {
    /// The label scheme inputs, as `REQ-RDR-10` requires them to be recorded.
    #[must_use]
    pub fn label_schemes(&self) -> BTreeMap<LabelScheme, usize> {
        let mut out = BTreeMap::new();
        for label in &self.labels {
            *out.entry(label.scheme).or_insert(0) += 1;
        }
        out
    }

    /// Labels targeting `node`.
    #[must_use]
    pub fn labels_for(&self, node: NodeId) -> Vec<&SignedLabel> {
        self.labels
            .iter()
            .filter(|entry| matches!(entry.label.target, LabelTarget::Node { id } if id == node))
            .map(|entry| &entry.label)
            .collect()
    }

    /// Every distinct author id, in stable order.
    #[must_use]
    pub fn author_ids(&self) -> Vec<PrincipalId> {
        self.authors.iter().map(|author| author.id).collect()
    }

    /// The fixture's author whose log head advances mid-fixture.
    #[must_use]
    pub fn rotating(&self) -> Option<&Author> {
        self.authors.iter().find(|author| author.rotates)
    }

    /// A canonical-CBOR rendering of the **whole composition**, for a byte-level
    /// archive.
    ///
    /// RFC 008 §4.1.1 calls this "the sealed fixture, imported by the test
    /// harness", and `REQ-RDR-10` says the same bytes must be what a timing gate
    /// measures. Sealing only the posts would miss the two inputs that actually
    /// move the board: the 150 labels (23 KiB Ed25519 / 508 KiB hybrid) and the 38
    /// key logs (335 KiB). So every section is framed in, in a fixed order, with a
    /// length prefix per item and per section.
    ///
    /// Deterministic: `build()` is a pure function of the constants above, so two
    /// calls produce identical bytes.
    #[must_use]
    pub fn sealed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"passband:tier1-fixture:v2");
        // The spaces, so the archive says which Space each section belongs to.
        for space in [PUBLIC_SPACE, UNLISTED_SPACE, E2EE_SPACE] {
            for byte in space.0 {
                out.push(byte);
            }
        }
        let mut section = |tag: u8, items: &[Vec<u8>]| {
            out.push(tag);
            out.extend_from_slice(&(items.len() as u32).to_be_bytes());
            for cbor in items {
                out.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
                out.extend_from_slice(cbor);
            }
        };
        // 1: posts. 2: unlisted nodes. 3: ciphertext rows.
        let posts: Vec<Vec<u8>> = self
            .posts
            .iter()
            .map(passband_proto::canonical_cbor)
            .collect();
        let unlisted: Vec<Vec<u8>> = self
            .unlisted
            .iter()
            .map(passband_proto::canonical_cbor)
            .collect();
        let ciphertext = self.ciphertext.clone();
        section(1, &posts);
        section(2, &unlisted);
        section(3, &ciphertext);
        // 4: authors' key logs, which is where the 335 KiB of evidence comes from.
        let logs: Vec<Vec<u8>> = self
            .authors
            .iter()
            .map(|author| passband_proto::canonical_cbor(&author.log))
            .collect();
        section(4, &logs);
        // 5: every label with its recorded scheme, so the archive records the one
        // input that moves the board by 485 KiB.
        let labels: Vec<Vec<u8>> = self
            .labels
            .iter()
            .map(|entry| {
                let mut framed = vec![match entry.scheme {
                    LabelScheme::Ed25519 => 0u8,
                    LabelScheme::Hybrid => 1u8,
                }];
                framed.extend_from_slice(&passband_proto::canonical_cbor(&entry.label));
                framed
            })
            .collect();
        section(5, &labels);
        // 6: both governance policies — signed (approvals reach quorum) and
        // unsigned (authority [0]), so a reader's fail-closed path has bytes.
        let policies: Vec<Vec<u8>> = [&self.policy_signed, &self.policy_unsigned]
            .into_iter()
            .map(|(node, approvals)| {
                let mut framed = passband_proto::canonical_cbor(node);
                for record in approvals {
                    framed.extend_from_slice(&passband_proto::canonical_cbor(record));
                }
                framed
            })
            .collect();
        section(6, &policies);
        // 7: the naming ops that open the topics.
        let naming: Vec<Vec<u8>> = self
            .naming
            .iter()
            .map(passband_proto::canonical_cbor)
            .collect();
        section(7, &naming);
        out
    }
}

/// Builds the fixture.
///
/// Pure: same constants in, same bytes and same `NodeId`s out, so a test and a
/// throttled harness exercise identical data (`REQ-RDR-10`).
// r[impl req-rdr-10]
#[must_use]
pub fn build() -> Tier1Fixture {
    let authors: Vec<Author> = (0..AUTHORS)
        .map(|index| {
            let seed = u8::try_from(index + 1).expect("38 authors fit a u8");
            if index == 11 {
                // The rotating principal: two devices at first, a third issued
                // mid-fixture, so its head really advances (#16 below).
                Author::with_rotation(seed)
            } else {
                Author::with_hybrid_device(
                    seed,
                    index == 4, // one principal with two devices
                    index == 7, // one principal whose second device is revoked
                    false,      // rotation is index 11's
                    index == 9, // one principal whose device carries ML-DSA-65
                )
            }
        })
        .collect();

    let mut posts: Vec<WireNode> = Vec::with_capacity(POSTS);
    // The three root posts open the three topics; every later post chains on the
    // last post of *its own* topic, so the partition is unambiguous and each
    // reply's parent shares its home.
    let mut roots: Vec<NodeId> = Vec::new();
    let mut last_in_topic: Vec<Option<NodeId>> = vec![None; 3];
    for index in 0..3usize {
        let author = &authors[index];
        let post = author.post(
            PUBLIC_SPACE,
            u32::try_from(index).expect("small index"),
            vec![],
            DEVICE_SEQ,
            T0 + i64::try_from(index).expect("small index"),
            &format!("{} opener", slug(index)),
            &format!("Opening post for {}.", slug(index)),
        );
        let id = node_id(&post.envelope);
        roots.push(id);
        last_in_topic[index] = Some(id);
        posts.push(post);
    }

    let shared_body = "One body that appears in both Spaces, so a fail-closed test \
                       compares identical bytes."
        .to_owned();

    for index in 3..POSTS {
        let author = &authors[index % AUTHORS];
        let topic_index = index % 3;
        // A merge needs two parents from two different topics (RFC 001 §2.4), so
        // it is built explicitly rather than by the linear chain.
        if index == MERGE_INDEX {
            let left = last_in_topic[0].expect("topic 0 has a post by now");
            let right = last_in_topic[1].expect("topic 1 has a post by now");
            let post = author.post(
                PUBLIC_SPACE,
                u32::try_from(index).expect("small index"),
                vec![left, right],
                DEVICE_SEQ,
                T0 + i64::try_from(index).expect("small index"),
                "Merging two topics",
                "A cross-topic merge reply: two parents, one home.",
            );
            // A merge continues the first parent's home (RFC 001 §2.4).
            last_in_topic[0] = Some(node_id(&post.envelope));
            posts.push(post);
            continue;
        }
        let parent = last_in_topic[topic_index].expect("each topic has a root");
        let body = if index == PURGED_INDEX || index == PURGED_REPLY_INDEX {
            shared_body.clone()
        } else {
            format!(
                "Post {index}: {} body of about two hundred bytes, so the page \
                 arithmetic in RFC 008 §4.1.1 has real content to measure. {}",
                slug(topic_index),
                "padding ".repeat(8)
            )
        };
        let post = author.post(
            PUBLIC_SPACE,
            u32::try_from(index).expect("small index"),
            vec![parent],
            DEVICE_SEQ,
            T0 + i64::try_from(index).expect("small index"),
            &format!("Post {index} in {}", slug(topic_index)),
            &body,
        );
        last_in_topic[topic_index] = Some(node_id(&post.envelope));
        posts.push(post);
    }

    let merge = node_id(&posts[MERGE_INDEX].envelope);
    let merge_parents = {
        let parents = &posts[MERGE_INDEX].envelope.parents;
        (parents[0], parents[1])
    };
    let purged = node_id(&posts[PURGED_INDEX].envelope);

    // The rotation, concretely. The rotating principal already has a post from
    // before its head advanced; these two make the rotation observable to a
    // reader:
    //
    // * `pre_rotation` is signed by `DEVICE_SEQ`, the device its *old* head
    //   certified, so a reader holding that head can serve and verify it.
    // * `rotation_post` is signed by `THIRD_DEVICE_SEQ`, the device issued
    //   *after* the old head, so a reader that fetched the old head and did not
    //   re-fetch by head could not resolve it. It is appended last, which gives
    //   it the highest `seq` on the board — the first entry a descending page
    //   serves.
    let rotating = &authors[11];
    let pre_rotation = rotating.post(
        PUBLIC_SPACE,
        20_001,
        vec![last_in_topic[2].expect("topic 2 has a post by now")],
        DEVICE_SEQ,
        T0 + 20_001,
        "Before the rotation",
        "Signed by the device the old head certified.",
    );
    let pre_rotation_id = node_id(&pre_rotation.envelope);
    last_in_topic[2] = Some(pre_rotation_id);
    posts.push(pre_rotation);

    let rotation_post = rotating.post(
        PUBLIC_SPACE,
        20_002,
        vec![last_in_topic[2].expect("topic 2 has a post by now")],
        THIRD_DEVICE_SEQ,
        T0 + 20_002,
        "After the rotation",
        "Signed by the device issued after the old head, so it is only verifiable \
         once the reader fetches the new head.",
    );
    let rotation_post_id = node_id(&rotation_post.envelope);
    posts.push(rotation_post);

    // The unlisted Space reuses the same slugs and one byte-identical body. The
    // node bytes differ because the Space id is part of the envelope, which is
    // exactly what makes the fail-closed comparison meaningful.
    let mut unlisted = Vec::new();
    for (index, _) in roots.iter().enumerate() {
        let author = &authors[index];
        unlisted.push(author.post(
            UNLISTED_SPACE,
            u32::try_from(index).expect("small index"),
            vec![],
            DEVICE_SEQ,
            T0 + i64::try_from(index).expect("small index"),
            &format!("{} opener", slug(index)),
            &format!("Opening post for {}.", slug(index)),
        ));
    }
    unlisted.push(authors[0].post(
        UNLISTED_SPACE,
        9_000,
        vec![node_id(&unlisted[0].envelope)],
        DEVICE_SEQ,
        T0 + 9_000,
        "Same body, unlisted",
        &shared_body,
    ));

    // E2EE: ciphertext rows only. Never a plaintext DAG (RFC 002 §3).
    let ciphertext: Vec<Vec<u8>> = (0..8u8)
        .map(|index| vec![0xEE, index, 0xC0, 0xFF, 0xEE])
        .collect();

    let labels = build_labels(&authors, &posts, merge, purged);
    let (governance, approvals, unsigned_head) = build_policy(&authors[0]);
    let policy_signed = (governance, approvals);
    // The same signed head, served with no approvals at all: what a Hub that can
    // prove no authority must answer with, so a reader applies no defaults.
    let policy_unsigned = (unsigned_head, Vec::new());
    let naming: Vec<SignedNamingOp> = (0..3usize)
        .map(|index| {
            create_topic(
                PUBLIC_SPACE,
                topic(index),
                node_id(&posts[index].envelope),
                slug(index),
                &authors[index],
            )
        })
        .collect();

    Tier1Fixture {
        authors,
        posts,
        merge,
        merge_parents,
        purged,
        pre_rotation: pre_rotation_id,
        rotation_post: rotation_post_id,
        shared_body,
        unlisted,
        ciphertext,
        labels,
        policy_signed,
        policy_unsigned,
        naming,
    }
}

/// Signs a `CreateTopic` op with a fixture author's first device.
fn create_topic(
    space: SpaceId,
    topic_id: TopicId,
    root: NodeId,
    slug: &str,
    author: &Author,
) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: space,
        actor: author.id,
        device_seq: DEVICE_SEQ,
        prev_op_id: None,
        authored_at_ms: T0,
        op: NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug: slug.to_owned(),
            default_lens: LensKind::Board,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    let digest = record.compute_op_id();
    record.op_id = digest.into();
    record.signature = Signature::Ed25519(
        author.devices[&DEVICE_SEQ]
            .sign(&[b"passband:v1:naming-op".as_slice(), &digest].concat())
            .to_bytes(),
    );
    record
}

/// The label set: every severity, retractions, expiries, and a hybrid.
///
/// RFC 008 §4.1.1's fixture composition pins **150** labels, because that is the
/// count the byte table tabulates (~23 KiB Ed25519 / ~508 KiB hybrid) and because
/// a label feed with three records cannot exercise layering. So the first ten are
/// the hand-written cases the acceptance tests name one by one — a `Hide` on the
/// merge, a `Hide` on the purged entry, a withdrawn `Warn`, an expired `Blur`, a
/// hybrid-signed `Warn` — and the rest are generated deterministically over the
/// authors and the 500 posts to reach the pinned count.
///
/// Every generated label is *real*: signed by the fixture device of the author it
/// names, over a target that exists, in the same Space, so admission and reader
/// verification exercise real crypto over real bytes rather than a shape.
fn build_labels(
    authors: &[Author],
    posts: &[WireNode],
    merge: NodeId,
    purged: NodeId,
) -> Vec<FixtureLabel> {
    let mut out = Vec::new();
    let target = |index: usize| LabelTarget::Node {
        id: node_id(&posts[index].envelope),
    };
    // A free function rather than a closure: a `&mut out` closure borrows the
    // vector for its whole scope, and the generation loop below needs to read the
    // running length to stop at the pinned count.
    fn push(out: &mut Vec<FixtureLabel>, label: SignedLabel, expired: bool, retracted: bool) {
        out.push(FixtureLabel {
            scheme: LabelScheme::of(&label),
            expired,
            retracted,
            label,
        });
    }
    push(
        &mut out,
        authors[2].label(
            DEVICE_SEQ,
            target(10),
            "informative",
            LabelSeverity::Inform,
            T0 + 10,
            None,
            false,
        ),
        false,
        false,
    );
    push(
        &mut out,
        authors[3].label(
            DEVICE_SEQ,
            target(11),
            "off-topic",
            LabelSeverity::Warn,
            T0 + 11,
            None,
            false,
        ),
        false,
        false,
    );
    push(
        &mut out,
        authors[4].label(
            DEVICE_SEQ,
            target(12),
            "spoiler",
            LabelSeverity::Blur,
            T0 + 12,
            None,
            false,
        ),
        false,
        false,
    );
    push(
        &mut out,
        authors[5].label(
            DEVICE_SEQ,
            target(13),
            "long",
            LabelSeverity::Collapse,
            T0 + 13,
            None,
            false,
        ),
        false,
        false,
    );
    // A Hide on the merge, so a hidden entry also exercises merge placement.
    push(
        &mut out,
        authors[6].label(
            DEVICE_SEQ,
            LabelTarget::Node { id: merge },
            "abuse",
            LabelSeverity::Hide,
            T0 + 14,
            None,
            false,
        ),
        false,
        false,
    );
    // A second Hide on the purged entry, so a purged payload and a hidden one can
    // be told apart.
    push(
        &mut out,
        authors[6].label(
            DEVICE_SEQ,
            LabelTarget::Node { id: purged },
            "abuse",
            LabelSeverity::Hide,
            T0 + 15,
            None,
            false,
        ),
        false,
        false,
    );
    // A withdrawable Warn: `neg` retracts the same `(labeler, target, code)`.
    let retract_target = target(14);
    push(
        &mut out,
        authors[7].label(
            DEVICE_SEQ,
            retract_target.clone(),
            "misspelled",
            LabelSeverity::Warn,
            T0 + 16,
            None,
            false,
        ),
        false,
        false,
    );
    push(
        &mut out,
        authors[7].label(
            DEVICE_SEQ,
            retract_target,
            "misspelled",
            LabelSeverity::Warn,
            T0 + 17,
            None,
            true,
        ),
        false,
        true,
    );
    // An expired Blur: expiry drops it rather than downgrading it.
    push(
        &mut out,
        authors[8].label(
            DEVICE_SEQ,
            target(15),
            "stale",
            LabelSeverity::Blur,
            T0 + 18,
            Some(T0 + 19),
            false,
        ),
        true,
        false,
    );
    // A hybrid-signed Warn: the 3,465-byte reading RFC 008 §4.1.1 tabulates.
    push(
        &mut out,
        authors[9].hybrid_label(target(16), "hybrid-signed", LabelSeverity::Warn, T0 + 20),
        false,
        false,
    );

    // The rest of the pinned 150. Deterministic by index: the labeler is
    // `index % AUTHORS`, the target is a distinct post, and the severity cycles
    // through every tag so the feed carries a realistic mix of all five.
    //
    // Every generated label names a distinct `(labeler, target, code)`, so the
    // feed exercises all severities without inventing retractions the hand-written
    // cases above already cover.
    //
    // Built before the last use of `push` so the collected set and the generated
    // set are appended through one code path, not two.
    let mut generated: Vec<(SignedLabel, bool, bool)> = Vec::new();
    {
        let severities = [
            LabelSeverity::Inform,
            LabelSeverity::Warn,
            LabelSeverity::Blur,
            LabelSeverity::Collapse,
            LabelSeverity::Hide,
        ];
        // How many hand-written cases are already in `out`, captured before the
        // loop so nothing inside it re-borrows `out` while `push` holds it.
        let handwritten = out.len();
        let mut index = handwritten;
        while handwritten + generated.len() < LABELS {
            let author = &authors[index % AUTHORS];
            let post = 17 + (index.saturating_mul(7) % (POSTS - 17));
            let severity = severities[index % severities.len()];
            let code = match severity {
                LabelSeverity::Inform => "context",
                LabelSeverity::Warn => "off-topic",
                LabelSeverity::Blur => "spoiler",
                LabelSeverity::Collapse => "long",
                LabelSeverity::Hide => "abuse",
            };
            let label = author.label(
                DEVICE_SEQ,
                target(post),
                code,
                severity,
                T0 + 1_000 + i64::try_from(index).expect("small index"),
                None,
                false,
            );
            generated.push((label, false, false));
            index += 1;
        }
    }
    // A generated label is never expired or retracted: the hand-written cases
    // above are the ones the acceptance tests single out, and duplicating those
    // states across 140 records would only make layering ambiguous.
    for (label, expired, retracted) in generated {
        push(&mut out, label, expired, retracted);
    }
    out
}

/// Two labels on the same target from two different labelers, which is what
/// `labels_honor_and_fail_closed` needs to prove that layering is per labeler and
/// that the strongest *verified* severity wins.
///
/// Kept separate from [`build_labels`] so the pinned 150 stay the RFC's
/// composition and this pair is an explicit extra the test names.
#[must_use]
pub fn layered_labels(authors: &[Author], posts: &[WireNode]) -> Vec<SignedLabel> {
    let id = node_id(&posts[200].envelope);
    let target = LabelTarget::Node { id };
    vec![
        // A verified `Blur` from one labeler...
        authors[1].label(
            DEVICE_SEQ,
            target.clone(),
            "spoiler",
            LabelSeverity::Blur,
            T0 + 30,
            None,
            false,
        ),
        // ...and a verified `Hide` from another: the entry must be hidden, because
        // the strictest surviving verified severity decides.
        authors[2].label(
            DEVICE_SEQ,
            target,
            "abuse",
            LabelSeverity::Hide,
            T0 + 31,
            None,
            false,
        ),
    ]
}

/// A one-node governance chain authored and approved by `steward` at a threshold
/// of one (RFC 002 §4 / `REQ-CRY-12`), plus the shape with no approvals.
///
/// The genesis node lives in the all-zero sentinel space and its `NodeId` **is**
/// the Space's permanent identity, so this returns the node and the approval that
/// reaches its quorum. The unsigned counterpart is the *same* signed governance
/// node with an **empty** approval list: that is what `authority: [0]` means on
/// the wire — the policy document exists but nothing proves its defaults — so a
/// reader's fail-closed path is exercised against bytes a Hub could really serve,
/// not against a missing policy.
fn build_policy(steward: &Author) -> (WireNode, Vec<SignedRecord>, WireNode) {
    let payload = NodePayload::Governance(GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: 1,
        stewards: vec![steward.id],
        active_hubs: vec!["https://hub.example".to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    });
    let mut node = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            // The all-zero sentinel (RFC 002 §4).
            space_id: SpaceId([0; 32]),
            author: steward.id,
            parents: vec![],
            device_seq: DEVICE_SEQ,
            authored_at_ms: T0 + 100,
            kind: NodeKind::Governance,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [0x21; 16],
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid governance node");
    node.envelope.signature = steward.sign_node(&node.envelope, DEVICE_SEQ);
    let id = node_id(&node.envelope);
    let mut approval = GovernanceApproval {
        governance_node: id,
        steward: steward.id,
        device_seq: DEVICE_SEQ,
        signature: Signature::Ed25519([0; 64]),
    };
    approval.signature = Signature::Ed25519(
        steward.devices[&DEVICE_SEQ]
            .sign(&signing_message(
                SignatureContext::Governance,
                &approval.signing_digest(),
            ))
            .to_bytes(),
    );
    (
        node.clone(),
        vec![SignedRecord::GovernanceApproval { approval }],
        node,
    )
}

/// A signed `Message` reply, for the thread tests.
#[must_use]
pub fn reply(author: &Author, space: SpaceId, nonce: u32, parent: NodeId, body: &str) -> WireNode {
    let payload = NodePayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    });
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            author: author.id,
            parents: vec![parent],
            device_seq: DEVICE_SEQ,
            authored_at_ms: T0 + i64::from(nonce),
            kind: NodeKind::Message,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: u128::from(nonce).to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid fixture reply");
    wire.envelope.signature = author.sign_node(&wire.envelope, DEVICE_SEQ);
    wire
}

/// An `Edit` of `target`, so a thread test can cover an annotation that must not
/// appear as an entry of its own.
#[must_use]
pub fn edit(author: &Author, space: SpaceId, target: NodeId, body: &str) -> WireNode {
    let payload = NodePayload::Edit(EditPayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    }));
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            author: author.id,
            parents: vec![],
            device_seq: DEVICE_SEQ,
            authored_at_ms: T0 + 500,
            kind: NodeKind::Edit,
            target: Some(target),
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [0x31; 16],
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid fixture edit");
    wire.envelope.signature = author.sign_node(&wire.envelope, DEVICE_SEQ);
    wire
}

/// The distinct authors of a post range, which is the `d` in the request budget.
#[must_use]
pub fn distinct_authors_of(posts: &[WireNode]) -> BTreeSet<PrincipalId> {
    posts.iter().map(|post| post.envelope.author).collect()
}

/// The request budget RFC 008 `REQ-RDR-01` allows for `n` posts by `d` authors.
///
/// `ceil(n / MAX_PAGE_POSTS) + 1 index + 1 policy + d evidence`.
#[must_use]
pub fn request_budget(n: usize, d: usize) -> usize {
    n.div_ceil(MAX_PAGE_POSTS as usize) + 2 + d
}

/// The warm budget: the same board with evidence already cached.
#[must_use]
pub fn warm_request_budget(n: usize) -> usize {
    n.div_ceil(MAX_PAGE_POSTS as usize) + 2
}
