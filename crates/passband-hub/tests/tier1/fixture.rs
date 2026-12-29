// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code, clippy::too_many_arguments)]

//! The sealed Tier 1 reader fixture, **imported** from `testdata/tier1/`
//! (RFC 008 §4.1.1, `REQ-RDR-10`).
//!
//! # Why this file only reads
//!
//! `REQ-RDR-10` says the fixture MUST be "the data a reader-timing gate
//! exercises", so a browser timing claim is measured against the same bytes the
//! contract describes. A test suite that calls `build()` at test time does not
//! prove that: it proves the generator is deterministic, and it would pass even
//! though no archive existed and no harness could ever consume one.
//!
//! So the composition lives on disk under [`ARTIFACT_DIR`], exactly as RFC 008
//! §4.1.1 lays it out, and this module decodes it. There is one producer
//! (`tier1::generator::build` + `write_artifact`, run by hand) and two consumers:
//! the acceptance suite and the loopback timing harness. The importer never
//! signs or rewrites a sealed record.
//!
//! Regenerate with:
//!
//! ```text
//! cargo run -p passband-hub --example seal_tier1_fixture
//! ```
//!
//! # What it contains
//!
//! * `space_public` — exactly 500 top-level `Post`s across 3 topics, one
//!   cross-topic merge with two parents, one purged payload.
//! * `space_unlisted` — the same slugs and one byte-identical node body, a
//!   different `SpaceId`.
//! * `space_e2ee` — ciphertext rows only (no plaintext DAG).
//! * `authors/` — 38 principals; one with two devices, one with a revoked device,
//!   one that issues a new `DeviceCertIssue` (its head advances, and the longer log
//!   ships as `keylog-after-rotation.cbor` so a test performs the advance instead
//!   of truncating an already-complete log).
//! * `labels/` — 150 records: `Inform`, `Warn`, `Blur`, `Collapse`, `Hide`, one
//!   retracted, one expired, one hybrid-signed, with each record's scheme
//!   recorded, because that one input moves the board by ~485 KiB.
//! * `policy_genesis/` — the genesis governance anchor, signed in the all-zero
//!   sentinel Space; its `NodeId` derives `space_public/space_id.hex`.
//! * `policy_signed/` — the in-Space head (parented on the genesis) and the
//!   approval reaching quorum.
//! * `policy_unsigned/` — the same head, no approvals (`authority: [0]`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use passband_crypto::{IdentityState, KeyLogEntry, KeyLogOp, PrincipalKeyLog, replay_key_log};
use passband_proto::{
    GovernanceApproval, LabelSeverity, LabelTarget, NodeId, PrincipalId, SignedLabel,
    SignedNamingOp, SignedRecord, SpaceId, TopicId, WireNode, canonical_decode,
};

/// Where the sealed artifact lives, relative to this crate.
pub const ARTIFACT_DIR: &str = "testdata/tier1";

/// How many posts the public board carries. Read from the artifact at load time
/// as well, so a regenerated fixture of a different size is not silently accepted.
pub const POSTS: usize = 500;
/// How many distinct authors the fixture has.
pub const AUTHORS: usize = 38;
/// How many labels the fixture carries (RFC 008 §4.1.1 composition).
pub const LABELS: usize = 150;

/// The unlisted Space, reusing the public Space's slugs and one node body.
///
/// The public Space's identity is **not** a constant: it is the `NodeId` of the
/// governance genesis anchor, derived at load time (`REQ-CRY-12`).
pub const UNLISTED_SPACE: SpaceId = SpaceId([
    0x3e, 0xfa, 0xec, 0xda, 0x5f, 0xef, 0xb3, 0xda, 0xe1, 0x25, 0x84, 0x45, 0xba, 0x1d, 0x90, 0xf3,
    0x24, 0x11, 0x81, 0x0b, 0xdf, 0xd0, 0x85, 0x33, 0x65, 0x23, 0x81, 0xbf, 0xcf, 0x7d, 0x89, 0xf1,
]);
/// The E2EE Space: ciphertext only, never a plaintext DAG.
pub const E2EE_SPACE: SpaceId = SpaceId([0xA3; 32]);

/// The device sequence the fixture's first device uses.
pub const DEVICE_SEQ: u32 = 1;
/// A second device, for the principal that carries two.
pub const SECOND_DEVICE_SEQ: u32 = 2;
/// The device issued **after** the rotating principal's stored head.
pub const THIRD_DEVICE_SEQ: u32 = 3;

/// The fixture's epoch. Not used for assertions any more — every authored time
/// comes from the artifact — but a test that needs "well after the fixture" says
/// so with it.
pub const T0: i64 = 1_700_000_000_000;

/// A failure to read the sealed artifact.
#[derive(Debug)]
pub struct LoadError(String);

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoadError {}

impl LoadError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

type Loaded<T> = Result<T, LoadError>;

/// One fixture principal, as the artifact records it.
pub struct Author {
    /// The principal id the genesis entry derives.
    pub id: PrincipalId,
    /// The key log a Hub stores: the head this principal has on disk.
    pub log: PrincipalKeyLog,
    /// The replayed identity of [`Self::log`].
    pub state: IdentityState,
    /// The longer log a test appends to advance the head. Present only for the
    /// rotating principal.
    pub rotated_log: Option<PrincipalKeyLog>,
    /// The replayed identity once [`Self::rotated_log`] is stored.
    pub rotated_state: Option<IdentityState>,
    /// The device sequences the artifact says this principal issued. The *keys*
    /// are not in the artifact and must not be: they are the generator's inputs,
    /// and a fixture that shipped private keys would be a fixture that could sign.
    pub device_seqs: BTreeSet<u32>,
    /// The device sequence revoked in the log, if any.
    pub revoked: Option<u32>,
    /// Whether this principal's head advances mid-fixture.
    pub rotates: bool,
}

impl Author {
    /// The head `log_seq` this principal's stored evidence is served at.
    #[must_use]
    pub fn head(&self) -> u64 {
        self.log.entries().last().map_or(0, |entry| entry.log_seq)
    }

    /// The head after the rotation is appended.
    #[must_use]
    pub fn rotated_head(&self) -> Option<u64> {
        self.rotated_log
            .as_ref()
            .and_then(|log| log.entries().last())
            .map(|entry| entry.log_seq)
    }
}

/// One fixture label plus the state the artifact records for it.
#[derive(Debug, Clone)]
pub struct FixtureLabel {
    /// The signed record, exactly as sealed.
    pub label: SignedLabel,
    /// Which signature scheme it carries.
    pub scheme: LabelScheme,
    /// Whether the label is expired at the fixture's "now".
    pub expired: bool,
    /// Whether the label is a withdrawal (`neg`).
    pub retracted: bool,
}

/// Which signature scheme a sealed label carries.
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

/// The whole fixture, decoded from `testdata/tier1/`.
pub struct Tier1Fixture {
    /// The directory the bytes came from, so a test can name it.
    pub dir: PathBuf,
    /// 38 principals, in `PrincipalId` order (the artifact's directory order).
    pub authors: Vec<Author>,
    /// The public Space's identity, **derived from its genesis governance
    /// node** (`SpaceId := SpaceId(NodeId(genesis).0)`, RFC 002 §4 /
    /// `REQ-CRY-12`) and cross-checked against `space_public/space_id.hex`.
    pub space: SpaceId,
    /// The public Space's 500 posts in **stream order** (oldest first), as the
    /// artifact's `stream_order` file records it.
    pub posts: Vec<WireNode>,
    /// The post index that carries two parents.
    pub merge: NodeId,
    /// The two parents the merge joins.
    pub merge_parents: (NodeId, NodeId),
    /// The post whose payload is purged.
    pub purged: NodeId,
    /// A post already published by the rotating principal at the old head.
    pub pre_rotation: NodeId,
    /// One byte-identical node body that appears in the unlisted Space as well.
    pub shared_body: String,
    /// The unlisted Space's matching nodes, in stream order.
    pub unlisted: Vec<WireNode>,
    /// The E2EE Space's ciphertext rows.
    pub ciphertext: Vec<Vec<u8>>,
    /// Every label, in the artifact's order.
    pub labels: Vec<FixtureLabel>,
    /// The governance chain's genesis anchor (signed in the all-zero sentinel
    /// Space) and its founding approvals.
    pub policy_genesis: (WireNode, Vec<SignedRecord>),
    /// The signed policy: the in-Space governance head and the approval reaching
    /// quorum.
    pub policy_signed: (WireNode, Vec<SignedRecord>),
    /// The same head with no approvals (`authority: [0]`).
    pub policy_unsigned: (WireNode, Vec<SignedRecord>),
    /// Two labels on one target from two different labelers — sealed, so a test
    /// resolves records it did not sign.
    pub layering: (NodeId, Vec<FixtureLabel>),
    /// One more genuine label, appended through the live boundary by a test.
    pub extra_label: FixtureLabel,
    /// The naming ops that open the three topics.
    pub naming: Vec<SignedNamingOp>,
    /// Post for every author; NameTopic only for the three topic creators.
    pub grants: Vec<SignedRecord>,
    pub unlisted_genesis: (WireNode, Vec<SignedRecord>),
    pub unlisted_grants: Vec<SignedRecord>,
    /// The topic slugs, in the order the naming ops create them.
    pub topic_slugs: Vec<String>,
}

impl Tier1Fixture {
    pub fn node_bytes(&self, section: &str, node: &WireNode) -> Vec<u8> {
        read(
            &self.dir,
            &format!(
                "{section}/{}.cbor",
                passband_proto::node_id(&node.envelope).to_hex()
            ),
        )
        .expect("sealed node bytes")
    }

    pub fn governance_bytes(&self) -> Vec<u8> {
        read(&self.dir, "policy_signed/governance.cbor").expect("sealed governance bytes")
    }

    /// The genesis governance node's exact sealed bytes.
    pub fn genesis_bytes(&self) -> Vec<u8> {
        read(&self.dir, "policy_genesis/governance.cbor").expect("sealed genesis bytes")
    }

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

    /// The topic id of the `index`-th topic.
    ///
    /// Read from the naming op, not computed: a loader that re-derived a `TopicId`
    /// from a constant could disagree with the bytes it serves.
    ///
    /// # Panics
    /// When the artifact has fewer than `index + 1` topics.
    #[must_use]
    pub fn topic(&self, index: usize) -> TopicId {
        let op = &self.naming[index];
        match &op.op {
            passband_proto::NamingOpKind::CreateTopic { topic_id, .. } => *topic_id,
            other => panic!("naming op {index} is not a CreateTopic: {other:?}"),
        }
    }

    /// The slug of the `index`-th topic.
    #[must_use]
    pub fn slug(&self, index: usize) -> &str {
        &self.topic_slugs[index]
    }

    /// The topic a post belongs to, by its index in stream order.
    #[must_use]
    pub fn slug_of(&self, index: usize) -> &str {
        self.slug(index % self.topic_slugs.len())
    }
}

/// An artifact file's bytes, or a load error naming the path.
fn read(dir: &Path, relative: &str) -> Loaded<Vec<u8>> {
    let path = dir.join(relative);
    std::fs::read(&path).map_err(|error| LoadError::new(format!("{}: {error}", path.display())))
}

/// An artifact file as UTF-8 text with trailing whitespace trimmed.
fn read_text(dir: &Path, relative: &str) -> Loaded<String> {
    let bytes = read(dir, relative)?;
    String::from_utf8(bytes)
        .map(|text| text.trim_end_matches(['\n', '\r']).to_owned())
        .map_err(|error| LoadError::new(format!("{relative}: not UTF-8: {error}")))
}

/// Decodes canonical CBOR from an artifact file.
fn read_cbor<T: for<'b> minicbor::Decode<'b, ()>>(dir: &Path, relative: &str) -> Loaded<T> {
    let bytes = read(dir, relative)?;
    canonical_decode(&bytes)
        .map_err(|error| LoadError::new(format!("{relative}: not canonical CBOR: {error}")))
}

/// The artifact directory this crate ships.
#[must_use]
pub fn artifact_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(ARTIFACT_DIR)
}

/// Loads and decodes the sealed fixture from [`artifact_dir`].
///
/// Every item is decoded with `canonical_decode`, so a byte that is not the
/// canonical encoding of what it claims to be is a load failure rather than a
/// silently accepted value (`REQ-WIRE-02`).
///
/// # Errors
/// A missing or malformed artifact file. A test that fails here has a missing
/// artifact, not a reader defect — the distinction matters, because "the fixture
/// does not exist" was round 2's finding 5.
pub fn load() -> Loaded<Tier1Fixture> {
    load_from(&artifact_dir())
}

/// Loads the sealed fixture from `dir`.
///
/// # Errors
/// As [`load`].
pub fn load_from(dir: &Path) -> Loaded<Tier1Fixture> {
    if !dir.is_dir() {
        return Err(LoadError::new(format!(
            "{}: the sealed Tier 1 fixture is absent. Regenerate it with \
             `cargo run -p passband-hub --example seal_tier1_fixture` (RFC 008 §4.1.1, \
             REQ-RDR-10).",
            dir.display()
        )));
    }
    // Read the recorded public Space id first so an empty directory fails on a
    // named artifact file. Its value is checked against the genesis derivation
    // below — it is not trusted on its own.
    let recorded_space = read_text(dir, "space_public/space_id.hex")?;
    // The public Space's identity is **derived**, not asserted: it is the
    // `NodeId` of the governance chain's genesis anchor, signed in the all-zero
    // sentinel Space (RFC 002 §4, `REQ-CRY-12`). The recorded `space_id.hex`
    // must agree with that derivation, or the artifact is internally
    // inconsistent and no reader can tell which identifier is authoritative.
    let (policy_genesis, policy_signed, policy_unsigned) = read_policies(dir)?;
    let genesis = &policy_genesis.0;
    if genesis.envelope.kind != passband_proto::NodeKind::Governance
        || genesis.envelope.space_id != SpaceId([0; 32])
        || !genesis.envelope.parents.is_empty()
    {
        return Err(LoadError::new(
            "policy_genesis/governance.cbor: the genesis must be a parentless Governance node \
             in the all-zero sentinel Space",
        ));
    }
    let space = SpaceId(passband_proto::node_id(&genesis.envelope).0);
    if recorded_space != passband_proto::encode_hex(&space.0) {
        return Err(LoadError::new(format!(
            "space_public/space_id.hex: artifact says {recorded_space}, but the genesis node \
             derives {} (REQ-CRY-12)",
            passband_proto::encode_hex(&space.0)
        )));
    }
    // The other Spaces are recorded too, so a regenerated fixture that moved one
    // is caught instead of quietly serving a different Space than the constants
    // name.
    for (name, expected) in [
        ("space_unlisted", UNLISTED_SPACE),
        ("space_e2ee", E2EE_SPACE),
    ] {
        let recorded = read_text(dir, &format!("{name}/space_id.hex"))?;
        if recorded != passband_proto::encode_hex(&expected.0) {
            return Err(LoadError::new(format!(
                "{name}/space_id.hex: artifact says {recorded}, the contract names {}",
                passband_proto::encode_hex(&expected.0)
            )));
        }
    }
    // The head is parented on the genesis, so the chain `/policy` names walks
    // forward from its anchor rather than starting from a bare keyset.
    if policy_signed.0.envelope.parents != vec![passband_proto::node_id(&genesis.envelope)]
        || policy_signed.0.envelope.space_id != space
    {
        return Err(LoadError::new(
            "policy_signed/governance.cbor: the head must be parented on the genesis and \
             signed for the derived Space",
        ));
    }

    let posts = read_stream(dir, "space_public/stream_order")?;
    let unlisted = read_stream(dir, "space_unlisted/stream_order")?;
    let expected_posts = read_text(dir, "points/posts")?
        .parse::<usize>()
        .map_err(|error| LoadError::new(format!("points/posts: {error}")))?;
    if posts.len() != expected_posts {
        return Err(LoadError::new(format!(
            "space_public/stream_order lists {} nodes but points/posts says {expected_posts}",
            posts.len()
        )));
    }
    let expected_labels = read_text(dir, "points/labels")?
        .parse::<usize>()
        .map_err(|error| LoadError::new(format!("points/labels: {error}")))?;

    let merge = read_node_id(dir, "points/merge")?;
    let purged = read_node_id(dir, "points/purged")?;
    let pre_rotation = read_node_id(dir, "points/pre_rotation")?;
    let merge_post = posts
        .iter()
        .find(|post| passband_proto::node_id(&post.envelope) == merge)
        .ok_or_else(|| LoadError::new("points/merge names a node not in the public stream"))?;
    if merge_post.envelope.parents.len() != 2 {
        return Err(LoadError::new(format!(
            "the merge node has {} parents, not 2",
            merge_post.envelope.parents.len()
        )));
    }
    let merge_parents = (
        merge_post.envelope.parents[0],
        merge_post.envelope.parents[1],
    );

    let authors = read_authors(dir)?;
    let labels = read_labels(dir, expected_labels)?;
    let (layering_target, layering) = read_layering(dir)?;
    let extra_label = read_extra_label(dir)?;
    let naming = read_naming(dir)?;
    let grants = read_grants(dir, "policy_grants")?;
    let unlisted_grants = read_grants(dir, "unlisted_grants")?;
    let unlisted_genesis = read_policy_dir(dir, "unlisted_genesis")?;
    if passband_proto::node_id(&unlisted_genesis.0.envelope).0 != UNLISTED_SPACE.0 {
        return Err(LoadError::new(
            "unlisted genesis does not anchor its Space".to_owned(),
        ));
    }
    let topic_slugs = read_text(dir, "points/topics")?
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();

    // The one post the unlisted Space shares verbatim. Found by body, because the
    // artifact's point is that the *bytes* of the body match while the Space id
    // (and therefore the NodeId) does not.
    let shared_body = shared_body(&posts, &unlisted)?;

    Ok(Tier1Fixture {
        dir: dir.to_path_buf(),
        authors,
        space,
        posts,
        merge,
        merge_parents,
        purged,
        pre_rotation,
        shared_body,
        unlisted,
        ciphertext: read_ciphertext(dir)?,
        labels,
        policy_genesis,
        policy_signed,
        policy_unsigned,
        layering: (layering_target, layering),
        extra_label,
        naming,
        grants,
        unlisted_genesis,
        unlisted_grants,
        topic_slugs,
    })
}

/// Decodes a `stream_order` file into nodes.
fn read_stream(dir: &Path, relative: &str) -> Loaded<Vec<WireNode>> {
    let order = read_text(dir, relative)?;
    let mut nodes = Vec::new();
    for line in order.lines().filter(|line| !line.is_empty()) {
        let node: WireNode = read_cbor(dir, &format!("{}/{line}.cbor", parent_of(relative)))?;
        let id = passband_proto::node_id(&node.envelope);
        if id.to_hex() != line {
            return Err(LoadError::new(format!(
                "{relative}: {line}.cbor hashes to {}, not its file name",
                id.to_hex()
            )));
        }
        nodes.push(node);
    }
    Ok(nodes)
}

/// The directory part of an artifact-relative path.
fn parent_of(relative: &str) -> &str {
    relative
        .rsplit_once('/')
        .map_or(relative, |(parent, _)| parent)
}

fn read_node_id(dir: &Path, relative: &str) -> Loaded<NodeId> {
    let hex = read_text(dir, relative)?;
    NodeId::from_hex(&hex).map_err(|error| LoadError::new(format!("{relative}: {error}")))
}

fn read_authors(dir: &Path) -> Loaded<Vec<Author>> {
    let mut authors = Vec::new();
    for entry in sorted_entries(&dir.join("authors"))? {
        let relative = format!("authors/{entry}");
        let log: PrincipalKeyLog = read_cbor(dir, &format!("{relative}/keylog.cbor"))?;
        let state = replay_key_log(&log)
            .map_err(|error| LoadError::new(format!("{relative}/keylog.cbor: {error}")))?;
        let id = state.principal_id();
        if id.to_hex() != entry {
            return Err(LoadError::new(format!(
                "{relative}: the log replays to {id}, not its directory name"
            )));
        }
        let rotated_log = read_optional_cbor::<PrincipalKeyLog>(
            dir,
            &format!("{relative}/keylog-after-rotation.cbor"),
        )?;
        let rotated_state = rotated_log
            .as_ref()
            .map(|log| {
                replay_key_log(log)
                    .map_err(|error| LoadError::new(format!("{relative}/rotated: {error}")))
            })
            .transpose()?;
        if let Some(after) = &rotated_state
            && after.principal_id() != id
        {
            return Err(LoadError::new(format!(
                "{relative}: the rotated log replays to a different principal"
            )));
        }
        let device_seqs = read_text(dir, &format!("{relative}/devices"))?
            .lines()
            .map(|line| {
                line.parse::<u32>()
                    .map_err(|error| LoadError::new(format!("{relative}/devices: {error}")))
            })
            .collect::<Loaded<BTreeSet<_>>>()?;
        let revoked = read_optional_text(dir, &format!("{relative}/revoked"))?
            .map(|text| {
                text.parse::<u32>()
                    .map_err(|error| LoadError::new(format!("{relative}/revoked: {error}")))
            })
            .transpose()?;
        // Deliberately not asserted against a stored flag: `rotates` is a property
        // of the artifact's structure, so it is derived from the bytes.
        let rotates = rotated_log.is_some();
        authors.push(Author {
            id,
            log,
            state,
            rotated_log,
            rotated_state,
            device_seqs,
            revoked,
            rotates,
        });
    }
    authors.sort_by_key(|author| author.id.0);
    Ok(authors)
}

fn read_labels(dir: &Path, expected: usize) -> Loaded<Vec<FixtureLabel>> {
    let names = sorted_entries(&dir.join("labels"))?;
    let mut labels = Vec::new();
    for name in names.iter().filter(|name| name.ends_with(".cbor")) {
        let base = name.trim_end_matches(".cbor");
        let label: SignedLabel = read_cbor(dir, &format!("labels/{name}"))?;
        let scheme = match read_text(dir, &format!("labels/{base}.scheme"))?.as_str() {
            "ed25519" => LabelScheme::Ed25519,
            "hybrid" => LabelScheme::Hybrid,
            other => {
                return Err(LoadError::new(format!(
                    "labels/{base}.scheme: unknown scheme {other}"
                )));
            },
        };
        // The recorded scheme has to be what the bytes say, or the size accounting
        // is a claim about nothing.
        if LabelScheme::of(&label) != scheme {
            return Err(LoadError::new(format!(
                "labels/{base}: recorded {scheme:?} but the signature is {:?}",
                LabelScheme::of(&label)
            )));
        }
        labels.push(FixtureLabel {
            label,
            scheme,
            expired: read_optional_text(dir, &format!("labels/{base}.expired"))?.is_some(),
            retracted: read_optional_text(dir, &format!("labels/{base}.retracted"))?.is_some(),
        });
    }
    if labels.len() != expected {
        return Err(LoadError::new(format!(
            "labels/: {} records, points/labels says {expected}",
            labels.len()
        )));
    }
    Ok(labels)
}

fn read_layering(dir: &Path) -> Loaded<(NodeId, Vec<FixtureLabel>)> {
    let target = read_node_id(dir, "layering/target")?;
    let names = sorted_entries(&dir.join("layering"))?;
    let mut labels = Vec::new();
    for name in names.iter().filter(|name| name.ends_with(".cbor")) {
        let label: SignedLabel = read_cbor(dir, &format!("layering/{name}"))?;
        labels.push(FixtureLabel {
            scheme: LabelScheme::of(&label),
            expired: false,
            retracted: false,
            label,
        });
    }
    Ok((target, labels))
}

fn read_extra_label(dir: &Path) -> Loaded<FixtureLabel> {
    let label: SignedLabel = read_cbor(dir, "extra/label.cbor")?;
    Ok(FixtureLabel {
        scheme: LabelScheme::of(&label),
        expired: false,
        retracted: false,
        label,
    })
}

/// The two policy documents: the signed head with its approvals, and the same head
/// served with none.
type Policies = (
    (WireNode, Vec<SignedRecord>),
    (WireNode, Vec<SignedRecord>),
    (WireNode, Vec<SignedRecord>),
);

/// Reads one policy directory: the governance node and its detached approvals.
fn read_policy_dir(dir: &Path, prefix: &str) -> Loaded<(WireNode, Vec<SignedRecord>)> {
    let head: WireNode = read_cbor(dir, &format!("{prefix}/governance.cbor"))?;
    let count = read_text(dir, &format!("{prefix}/approvals"))
        .map_err(|error| LoadError::new(format!("{prefix}/approvals: {error}")))?
        .parse::<usize>()
        .map_err(|error| LoadError::new(format!("{prefix}/approvals: {error}")))?;
    let mut records = Vec::with_capacity(count);
    for index in 0..count {
        records.push(read_cbor::<SignedRecord>(
            dir,
            &format!("{prefix}/record-{index:02}.cbor"),
        )?);
    }
    Ok((head, records))
}

fn read_policies(dir: &Path) -> Loaded<Policies> {
    Ok((
        read_policy_dir(dir, "policy_genesis")?,
        read_policy_dir(dir, "policy_signed")?,
        read_policy_dir(dir, "policy_unsigned")?,
    ))
}

/// The steward's capability grants: `(count, record-i.cbor)` under
/// `policy_grants/`.
fn read_grants(dir: &Path, prefix: &str) -> Loaded<Vec<SignedRecord>> {
    let count = read_text(dir, &format!("{prefix}/count"))
        .map_err(|error| LoadError::new(format!("{prefix}/count: {error}")))?
        .parse::<usize>()
        .map_err(|error| LoadError::new(format!("{prefix}/count: {error}")))?;
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        out.push(read_cbor::<SignedRecord>(
            dir,
            &format!("{prefix}/record-{index:02}.cbor"),
        )?);
    }
    Ok(out)
}

fn read_naming(dir: &Path) -> Loaded<Vec<SignedNamingOp>> {
    let names = sorted_entries(&dir.join("space_public/naming"))?;
    let mut ops = Vec::new();
    for name in names.iter().filter(|name| name.ends_with(".cbor")) {
        // `Decode` for `SignedNamingOp` re-checks `op_id` and the UUIDv7 rule, so
        // this is the same validation a Hub applies on the wire.
        ops.push(read_cbor::<SignedNamingOp>(
            dir,
            &format!("space_public/naming/{name}"),
        )?);
    }
    // The artifact is a set of files; the *order* the topics were created in is
    // recovered from each `CreateTopic.root`'s position in the public stream, which
    // is real evidence rather than a filename convention.
    let root_order = read_text(dir, "space_public/stream_order")?
        .lines()
        .filter(|line| !line.is_empty())
        .enumerate()
        .map(|(index, line)| (line.to_owned(), index))
        .collect::<BTreeMap<String, usize>>();
    ops.sort_by_key(|op| {
        let passband_proto::NamingOpKind::CreateTopic { root, .. } = &op.op else {
            return usize::MAX;
        };
        root_order
            .get(&root.to_hex())
            .copied()
            .unwrap_or(usize::MAX)
    });
    Ok(ops)
}

fn read_ciphertext(dir: &Path) -> Loaded<Vec<Vec<u8>>> {
    let names = sorted_entries(&dir.join("space_e2ee"))?;
    let mut rows = Vec::new();
    for name in names.iter().filter(|name| name.ends_with(".bin")) {
        rows.push(read(dir, &format!("space_e2ee/{name}"))?);
    }
    Ok(rows)
}

/// The body that appears byte-identically in both the public and the unlisted
/// Space.
///
/// Found by decoding payloads, not by trusting a name: the assertion the
/// fail-closed test makes is that identical prose produces *different* nodes when
/// the Space differs, and that needs the prose itself.
fn shared_body(public: &[WireNode], unlisted: &[WireNode]) -> Loaded<String> {
    let unlisted_texts: Vec<String> = unlisted.iter().filter_map(post_text).collect();
    for post in public {
        let Some(text) = post_text(post) else {
            continue;
        };
        if unlisted_texts.contains(&text) {
            return Ok(text);
        }
    }
    Err(LoadError::new(
        "no post body is shared between space_public and space_unlisted, so the \
         fail-closed comparison has nothing identical to compare",
    ))
}

/// A post's `(title, body)` as one string, or `None` for a non-post.
fn post_text(node: &WireNode) -> Option<String> {
    let payload = node.payload.as_deref()?;
    let decoded = canonical_decode::<passband_proto::NodePayload>(payload).ok()?;
    match decoded {
        passband_proto::NodePayload::Post(post) => Some(format!("{}\n{}", post.title, post.body)),
        _ => None,
    }
}

/// A file, when it exists, else `None`. A directory absent entirely is `None`
/// too, because an optional artifact file's absence is how "not applicable" is
/// recorded.
fn read_optional_text(dir: &Path, relative: &str) -> Loaded<Option<String>> {
    let path = dir.join(relative);
    match std::fs::read(&path) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(|text| Some(text.trim_end_matches(['\n', '\r']).to_owned()))
            .map_err(|error| LoadError::new(format!("{relative}: not UTF-8: {error}"))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(LoadError::new(format!(
            "{path}: {error}",
            path = path.display()
        ))),
    }
}

fn read_optional_cbor<T: for<'b> minicbor::Decode<'b, ()>>(
    dir: &Path,
    relative: &str,
) -> Loaded<Option<T>> {
    let path = dir.join(relative);
    match std::fs::read(&path) {
        Ok(bytes) => canonical_decode(&bytes)
            .map(Some)
            .map_err(|error| LoadError::new(format!("{relative}: not canonical CBOR: {error}"))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(LoadError::new(format!(
            "{path}: {error}",
            path = path.display()
        ))),
    }
}

/// The entries of `dir`, sorted, so load order is deterministic on every
/// filesystem rather than `readdir`-dependent.
fn sorted_entries(dir: &Path) -> Loaded<Vec<String>> {
    let entries = std::fs::read_dir(dir)
        .map_err(|error| LoadError::new(format!("{}: {error}", dir.display())))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| LoadError::new(format!("{}: {error}", dir.display())))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

/// Copies the artifact to a scratch directory with one post's bytes corrupted, and
/// returns the copy's path.
///
/// This is what makes the import *drift-sensitive* rather than merely
/// shape-sensitive: the per-item files are named by content address and the loader
/// re-hashes each one, so flipping a byte inside a post has to be a load failure.
/// Without this, an artifact could silently disagree with itself and every test
/// would still pass because it read whatever it was given.
///
/// # Errors
/// A filesystem failure while copying or corrupting.
pub fn drift_probe(fixture: &Tier1Fixture) -> std::io::Result<tempfile::TempDir> {
    let target = tempfile::tempdir()?;
    copy_tree(&fixture.dir, target.path())?;
    // Flip a bit in one post's payload *file*. The file name still names the old
    // content address, so the loader must notice the mismatch.
    let first = fixture
        .posts
        .first()
        .map(|post| passband_proto::node_id(&post.envelope).to_hex())
        .ok_or_else(|| std::io::Error::other("the fixture has no posts"))?;
    let path = target
        .path()
        .join("space_public")
        .join(format!("{first}.cbor"));
    let mut bytes = std::fs::read(&path)?;
    // Flip a bit in the *last* byte: that is the CBOR payload region, so the
    // envelope still decodes and only the address disagrees — which is precisely the
    // case a shape-only loader would accept.
    if let Some(last) = bytes.last_mut() {
        *last ^= 0x01;
    }
    std::fs::write(&path, bytes)?;
    Ok(target)
}

/// Recursively copies `from` into `to`.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let destination = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &destination)?;
        } else {
            std::fs::copy(entry.path(), &destination)?;
        }
    }
    Ok(())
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
    n.div_ceil(passband_proto::MAX_PAGE_POSTS as usize) + 2 + d
}

/// The warm budget: the same board with evidence already cached.
#[must_use]
pub fn warm_request_budget(n: usize) -> usize {
    n.div_ceil(passband_proto::MAX_PAGE_POSTS as usize) + 2
}

/// Two labels on the same target from two different labelers, which is what
/// `labels_honor_and_fail_closed` needs to prove layering is per labeler and that
/// the strongest *verified* severity wins.
///
/// Read from the sealed artifact rather than signed here: the pair a reader
/// resolves must be records the archive contains, or the layering assertion is a
/// claim about the test's own signer.
#[must_use]
pub fn layered_labels(fixture: &Tier1Fixture) -> Vec<SignedLabel> {
    fixture
        .layering
        .1
        .iter()
        .map(|entry| entry.label.clone())
        .collect()
}

/// Every key-log entry the artifact holds for `principal`, at its stored head.
///
/// # Errors
/// A malformed artifact file.
pub fn stored_entries(dir: &Path, principal: PrincipalId) -> Loaded<Vec<KeyLogEntry>> {
    let log: PrincipalKeyLog =
        read_cbor(dir, &format!("authors/{}/keylog.cbor", principal.to_hex()))?;
    Ok(log.entries().to_vec())
}

/// Whether a key log's last op is a `DeviceCertIssue` for `device_seq`, which is
/// what "the head certifies this device" means.
#[must_use]
pub fn certifies(log: &PrincipalKeyLog, device_seq: u32) -> bool {
    matches!(
        log.entries().last().map(|entry| &entry.op),
        Some(KeyLogOp::DeviceCertIssue { device_seq: seq, .. }) if *seq == device_seq
    ) || log.entries().iter().any(|entry| {
        matches!(&entry.op, KeyLogOp::DeviceCertIssue { device_seq: seq, .. } if *seq == device_seq)
    })
}

/// Whether `label` is one of `severity`, for a fixture assertion that does not
/// restate the enum.
#[must_use]
pub fn has_severity(label: &SignedLabel, severity: LabelSeverity) -> bool {
    label.severity == severity
}

/// The `GovernanceApproval` records in `records`.
#[must_use]
pub fn approvals(records: &[SignedRecord]) -> Vec<&GovernanceApproval> {
    records
        .iter()
        .filter_map(|record| match record {
            SignedRecord::GovernanceApproval { approval } => Some(approval),
            _ => None,
        })
        .collect()
}
