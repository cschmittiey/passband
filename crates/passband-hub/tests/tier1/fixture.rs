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

    /// A canonical-CBOR rendering of the fixture, for a byte-level archive.
    ///
    /// Deterministic: `build()` is a pure function of the constants above, so two
    /// calls produce identical bytes.
    #[must_use]
    pub fn sealed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"passband:tier1-fixture:v1");
        out.extend_from_slice(&(self.posts.len() as u64).to_be_bytes());
        for post in &self.posts {
            let cbor = passband_proto::canonical_cbor(post);
            out.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
            out.extend_from_slice(&cbor);
        }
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
            Author::with_hybrid_device(
                seed,
                index == 4,  // one principal with two devices
                index == 7,  // one principal whose second device is revoked
                index == 11, // one principal whose head advances mid-fixture
                index == 9,  // one principal whose device carries ML-DSA-65
            )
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
    let policy_signed = build_policy(&authors[0]);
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
        shared_body,
        unlisted,
        ciphertext,
        labels,
        policy_signed,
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

/// The label set: every severity, one retracted, one expired, one hybrid.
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
    let mut push = |label: SignedLabel, expired: bool, retracted: bool| {
        out.push(FixtureLabel {
            scheme: LabelScheme::of(&label),
            expired,
            retracted,
            label,
        });
    };
    push(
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
        authors[9].hybrid_label(target(16), "hybrid-signed", LabelSeverity::Warn, T0 + 20),
        false,
        false,
    );
    out
}

/// A one-node governance chain authored and approved by `steward` at a threshold
/// of one (RFC 002 §4 / `REQ-CRY-12`).
///
/// The genesis node lives in the all-zero sentinel space and its `NodeId` **is**
/// the Space's permanent identity, so this returns the node and the approval that
/// reaches its quorum.
fn build_policy(steward: &Author) -> (WireNode, Vec<SignedRecord>) {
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
    (node, vec![SignedRecord::GovernanceApproval { approval }])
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
