//! `SpaceId` derivation from a genesis node (RFC 002 §4, `REQ-CRY-12`).
//!
//! ## Why the expected values here are literal hex
//!
//! `REQ-CRY-12` says `SpaceId := SpaceId(NodeId(genesis).0)` — no domain string,
//! no second hash. The only way to keep a second implementation honest is to
//! pin the bytes: the fixture's exact CBOR preimage *and* its BLAKE3 digest are
//! hard-coded below, so a change to the preimage construction (a domain prefix,
//! hashing the signature in, re-encoding a decoded struct) fails this test
//! instead of silently producing a different space. The digest is also
//! recomputed with `blake3` over the literal preimage, so a coordinated edit to
//! both the struct and the expected digest still has to agree with an
//! independent hash of frozen bytes.
//!
//! Two of the vectors come from outside this crate, which is what makes them
//! worth pinning:
//!
//! - [`M1_01_GOVERNANCE_RECORD`] / [`M1_01_GOVERNANCE_NODE_ID`] are the signed
//!   `Governance` node bytes and digest committed by `passband-proto` in
//!   `testdata/identity/node-governance-author.vec` (M1-01, before this module
//!   existed). `SpaceId` must reproduce that digest byte for byte.

use passband_crypto::{
    CryptoError, GENESIS_SENTINEL, genesis_space_id, space_id, space_id_from_signed_bytes,
};
use passband_proto::{
    Node, NodeId, NodeKind, PrincipalId, Signature, SpaceId, canonical_cbor, decode_node,
    encode_hex, node_id,
};

/// The signed `Governance` node committed by M1-01 in
/// `crates/passband-proto/testdata/identity/node-governance-author.vec`.
const M1_01_GOVERNANCE_RECORD: &str = concat!(
    "ab0001015820111111111111111111111111111111111111111111111111111111111111",
    "111102815820010101010101010101010101010101010101010101010101010101010101",
    "010103582002020202020202020202020202020202020202020202020202020202020202",
    "020407051b0000018bcfe5680a0606085820c4289328936053b432d7a898a42aaeff870e",
    "cb3b2c8c1accc486fe0fe698e4f509189a0a500a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0b",
    "820058400a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
    "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
);

/// `NodeId` of that record, as committed by M1-01 (`digest=` in the `.vec`).
const M1_01_GOVERNANCE_NODE_ID: &str =
    "5c025b213627b114c1423e56a3f235cb9b41e31d1b5012fb83b9e5659a7f7dcd";

/// Canonical CBOR of [`genesis_fixture`] with map key `11` (signature) absent —
/// the exact bytes `SpaceId` hashes.
const GENESIS_PREIMAGE: &str = concat!(
    "aa0001015820000000000000000000000000000000000000000000000000000000000000",
    "000002800358200303030303030303030303030303030303030303030303030303030303",
    "0303030405051b0000018bcfe568000606085820c4289328936053b432d7a898a42aaeff",
    "870ecb3b2c8c1accc486fe0fe698e4f509189a0a50040404040404040404040404040404",
    "04"
);

/// `BLAKE3(GENESIS_PREIMAGE)` — the fixture's `SpaceId`.
const GENESIS_SPACE_ID: &str = "88b02a7f512387732bd268ca566c57db6dcecd5e60aefc0062925d5f8ac474b4";

fn from_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// A genesis `Governance` node: zero `space_id` sentinel, no parents, an
/// Ed25519 signature of the right width.
fn genesis_fixture() -> Node {
    Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: GENESIS_SENTINEL,
        parents: vec![],
        author: PrincipalId([3; 32]),
        device_seq: 5,
        authored_at_ms: 1_700_000_000_000,
        kind: NodeKind::Governance,
        target: None,
        payload_digest: [
            0xc4, 0x28, 0x93, 0x28, 0x93, 0x60, 0x53, 0xb4, 0x32, 0xd7, 0xa8, 0x98, 0xa4, 0x2a,
            0xae, 0xff, 0x87, 0x0e, 0xcb, 0x3b, 0x2c, 0x8c, 0x1a, 0xcc, 0xc4, 0x86, 0xfe, 0x0f,
            0xe6, 0x98, 0xe4, 0xf5,
        ],
        payload_len: 154,
        client_nonce: [0x04; 16],
        signature: Signature::Ed25519([0x0a; 64]),
    }
}

/// Drops the `signature` map entry from signed bytes: RFC 001 §2.1's preimage.
///
/// The signed form ends with `0b` (key 11), a 2-element array, scheme `0`, and a
/// 64-byte bstr, and its map header is `0xab` (11 entries) where the unsigned
/// form's is `0xaa` (10). Splicing exactly those bytes is what
/// [`passband_proto::node_id_from_signed_bytes`] does, and doing it in the test
/// as well pins that the fixture is a plain envelope.
fn signature_absent(signed: &[u8]) -> Vec<u8> {
    let mut tail = vec![0x0b, 0x82, 0x00, 0x58, 0x40];
    tail.extend_from_slice(&signed[signed.len() - 64..]);
    assert!(
        signed.ends_with(&tail),
        "signed fixture must end with its Ed25519 signature entry"
    );
    let mut unsigned = signed[..signed.len() - tail.len()].to_vec();
    unsigned[0] = 0xaa;
    unsigned
}

// r[verify req-cry-12]
#[test]
fn space_id_is_the_genesis_node_id_byte_for_byte() {
    let genesis = genesis_fixture();
    let derived = space_id(&genesis);
    let id = node_id(&genesis);

    assert_eq!(
        derived.as_bytes(),
        id.as_bytes(),
        "SpaceId must be NodeId(genesis), not a hash of it"
    );
    assert_eq!(SpaceId::from_bytes(id.0), derived);
    assert_ne!(
        derived, GENESIS_SENTINEL,
        "a space never keeps the sentinel"
    );
    assert_eq!(
        genesis_space_id(&genesis).expect("well-formed genesis"),
        derived
    );
}

// r[verify req-cry-12]
#[test]
fn the_genesis_preimage_and_digest_are_pinned() {
    let genesis = genesis_fixture();
    let signed = canonical_cbor(&genesis);
    let unsigned = signature_absent(&signed);

    assert_eq!(
        encode_hex(&unsigned),
        GENESIS_PREIMAGE,
        "the genesis SpaceId preimage drifted"
    );

    // An independent hash of the frozen literal: a coordinated edit to both the
    // struct and `GENESIS_PREIMAGE` still has to agree with blake3 here.
    assert_eq!(
        encode_hex(blake3::hash(&from_hex(GENESIS_PREIMAGE)).as_bytes()),
        GENESIS_SPACE_ID,
        "the pinned SpaceId changed"
    );

    assert_eq!(
        encode_hex(node_id(&genesis).as_bytes()),
        GENESIS_SPACE_ID,
        "node_id() disagrees with the pinned digest"
    );
    assert_eq!(
        encode_hex(space_id(&genesis).as_bytes()),
        GENESIS_SPACE_ID,
        "space_id() disagrees with the pinned digest"
    );
    assert!(genesis.validate().is_ok(), "fixture is a valid envelope");
}

// r[verify req-cry-12]
#[test]
fn the_committed_m1_01_governance_node_derives_the_same_id() {
    let bytes = from_hex(M1_01_GOVERNANCE_RECORD);
    let decoded = decode_node(&bytes).expect("committed vector decodes");

    assert_eq!(
        encode_hex(node_id(&decoded).as_bytes()),
        M1_01_GOVERNANCE_NODE_ID,
        "proto's committed NodeId changed; SpaceId would follow it"
    );
    assert_eq!(
        encode_hex(
            space_id_from_signed_bytes(&bytes)
                .expect("signed bytes")
                .as_bytes()
        ),
        M1_01_GOVERNANCE_NODE_ID,
        "SpaceId from received bytes must equal the committed NodeId"
    );
    assert_eq!(
        space_id_from_signed_bytes(&bytes).expect("signed bytes"),
        space_id(&decoded),
        "received bytes and decoded struct must agree"
    );
}

// r[verify req-cry-12]
#[test]
fn a_well_formed_genesis_carries_the_sentinel_and_no_parents() {
    let genesis = genesis_fixture();

    let mut wrong_kind = genesis.clone();
    wrong_kind.kind = NodeKind::Message;
    assert_eq!(
        genesis_space_id(&wrong_kind),
        Err(CryptoError::GenesisNotGovernance {
            kind: NodeKind::Message
        }),
        "only a Governance node founds a space"
    );

    let mut self_named = genesis.clone();
    self_named.space_id = SpaceId([0x11; 32]);
    assert_eq!(
        genesis_space_id(&self_named),
        Err(CryptoError::GenesisSpaceIdNotSentinel {
            space_id: SpaceId([0x11; 32])
        }),
        "a genesis cannot already name a space"
    );

    let mut parented = genesis.clone();
    parented.parents = vec![NodeId([0x22; 32])];
    assert_eq!(
        genesis_space_id(&parented),
        Err(CryptoError::GenesisHasParents { parents: 1 }),
        "a genesis has no parents to attach to"
    );

    // `space_id` is a pure derivation: it still answers for a node that fails
    // the genesis shape, and its answer is that node's NodeId.
    assert_eq!(
        space_id(&parented).as_bytes(),
        node_id(&parented).as_bytes()
    );
}

// r[verify req-cry-12]
#[test]
fn the_derivation_ignores_signature_bytes_and_follows_content() {
    let genesis = genesis_fixture();
    let pinned = space_id(&genesis);

    // RFC 001 §2.1: the signature is absent from the preimage.
    let mut resigned = genesis.clone();
    resigned.signature = Signature::Hybrid {
        ed25519: [0x5a; 64],
        ml_dsa_65: vec![0x5b; passband_proto::ML_DSA_65_SIGNATURE_LEN],
    };
    assert_eq!(
        space_id(&resigned),
        pinned,
        "signature bytes are not hashed"
    );
    assert_eq!(
        space_id_from_signed_bytes(&canonical_cbor(&resigned)).expect("signed bytes"),
        pinned,
        "the bytes path splices key 11 out too"
    );

    // Any content change is a different space.
    type Mutation = (&'static str, fn(&mut Node));
    let mutations: [Mutation; 6] = [
        ("authored_at_ms", |node: &mut Node| node.authored_at_ms += 1),
        ("device_seq", |node: &mut Node| node.device_seq += 1),
        ("client_nonce", |node: &mut Node| node.client_nonce[0] ^= 1),
        ("payload_digest", |node: &mut Node| {
            node.payload_digest[0] ^= 1;
        }),
        ("payload_len", |node: &mut Node| node.payload_len += 1),
        ("author", |node: &mut Node| {
            node.author = PrincipalId([0x0b; 32])
        }),
    ];
    for (field, mutate) in mutations {
        let mut changed = genesis.clone();
        mutate(&mut changed);
        assert_ne!(
            space_id(&changed),
            pinned,
            "changing {field} must change SpaceId"
        );
    }
}

// r[verify req-cry-12]
#[test]
fn non_canonical_genesis_bytes_are_refused_rather_than_re_encoded() {
    let genesis = genesis_fixture();
    let mut bytes = canonical_cbor(&genesis);

    // Trailing garbage would make a re-encoding path silently ignore bytes the
    // author may have signed.
    bytes.push(0x00);
    assert!(
        space_id_from_signed_bytes(&bytes).is_err(),
        "trailing bytes must not be re-encoded away"
    );

    // An unsigned map is a hash preimage, never wire bytes.
    assert!(
        space_id_from_signed_bytes(&from_hex(GENESIS_PREIMAGE)).is_err(),
        "the signature-absent form is not a node"
    );
}
