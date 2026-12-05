//! The permanent identifier of a Space: the genesis node's `NodeId`
//! (RFC 002 §4, `REQ-CRY-12`).
//!
//! # `SpaceId` is not a second hash
//!
//! RFC 002 §4 pins `SpaceId := SpaceId(NodeId(genesis).0)`. There is no
//! `passband:v1:space` domain string and no separate preimage: the identifier a
//! community, DM, or private group is addressed by **is** the content address of
//! its genesis `Governance` node, computed exactly as RFC 001 §2.1 computes every
//! `NodeId`:
//!
//! ```text
//! d       = canonical_cbor(genesis_node_without_signature)   ; key 11 absent
//! SpaceId = BLAKE3(d)
//! ```
//!
//! Re-hashing that digest — with a fresh domain prefix, or by hashing
//! `canonical_cbor(node)` *with* the signature — would produce a second,
//! silently different identifier, and two implementations would then disagree
//! about which Space a node belongs to. So this module calls
//! [`passband_proto::node_id`] and derives nothing of its own; the pinned vector
//! in `testdata/space-genesis.vec` fails the build if that preimage ever drifts.
//!
//! # The genesis envelope's own shape
//!
//! `REQ-CRY-12` also pins the genesis node's envelope: it carries the all-zero
//! `space_id` sentinel, because a space cannot name itself before its identifier
//! exists, and every subsequent node in the space carries the derived non-zero
//! `SpaceId`. [`genesis_space_id`] enforces that shape; [`space_id`] only
//! derives, so it can also answer for a node that has not been validated yet.
//!
//! # Received bytes, never a re-encoding
//!
//! RFC 001 §2.1 requires verifiers to keep the bytes they received and never
//! re-encode a decoded node, because re-encoding would drop fields a newer
//! protocol version added and change the identifier. [`space_id_from_signed_bytes`]
//! hashes the received bytes with the `signature` map entry spliced out — the
//! exact preimage the genesis author signed — and allocates nothing beyond the
//! hasher. [`space_id`] recomputes that preimage from the decoded struct, which
//! costs one buffer; the two agree for every canonical encoding and a test pins
//! that agreement.
//!
//! # What is out of scope here
//!
//! `REQ-CRY-12` has a third clause — for E2EE spaces the MLS `group_id` MUST
//! equal the 32-byte `SpaceId` — which needs the OpenMLS group machinery of
//! M1-05. The `r[impl req-cry-12]` annotation below covers the derivation and
//! sentinel clauses only; it is not a claim about MLS.

use passband_proto::{Node, NodeId, NodeKind, SpaceId};

use crate::CryptoError;
use crate::verifier::NodeBytesError;

/// The `space_id` sentinel a genesis `Governance` node must carry
/// (RFC 002 §4, `REQ-CRY-12`).
///
/// Every later node in the space carries the derived, non-zero [`SpaceId`]
/// instead.
pub const GENESIS_SENTINEL: SpaceId = SpaceId([0; 32]);

/// `SpaceId := SpaceId(NodeId(genesis).0)` (RFC 002 §4).
///
/// This is a pure derivation and performs no validation: it answers "what is
/// this node's identifier" for any node. Use [`genesis_space_id`] to also
/// require that the node is a well-formed genesis before trusting the answer as
/// a space's permanent identifier.
///
/// The result is `NodeId(genesis)` byte for byte, so a `SpaceId` and the genesis
/// `NodeId` can never disagree — there is no domain string, no second preimage,
/// and no re-hash of the digest.
///
/// The signature bytes are not part of the preimage (RFC 001 §2.1), so two
/// equivalent signatures over the same genesis content yield the same `SpaceId`.
///
/// # Examples
///
/// A decoded genesis node and the bytes it arrived as produce the same value:
/// see [`space_id_from_signed_bytes`].
// r[impl req-cry-12]
#[must_use]
pub fn space_id(genesis_node: &Node) -> SpaceId {
    SpaceId::from_bytes(genesis_id(genesis_node).0)
}

/// The genesis `NodeId` itself, for callers that need both forms.
///
/// Kept private so there is one expression of "`SpaceId` *is* the genesis
/// `NodeId`" in this module rather than two that could drift apart.
#[must_use]
fn genesis_id(genesis_node: &Node) -> NodeId {
    passband_proto::node_id(genesis_node)
}

/// Derives `SpaceId` from the **exact signed bytes** a genesis node arrived as
/// (RFC 001 §2.1, RFC 002 §4).
///
/// `bytes` is a canonically encoded signed `Node`: the `signature` entry (map
/// key `11`) is spliced out of those bytes before hashing, which is the preimage
/// the author signed. A caller holding wire bytes — a Hub admitting a genesis
/// `Frame::Node`, a client importing a space — should use this rather than
/// decode-then-[`space_id`], so the identifier is computed over what was
/// received and never over a re-encoding.
///
/// # Errors
///
/// Returns [`NodeBytesError::Decode`] when `bytes` is not a canonically encoded,
/// signature-carrying `Node` (non-canonical CBOR, unknown keys, a missing
/// signature entry, trailing bytes).
pub fn space_id_from_signed_bytes(bytes: &[u8]) -> Result<SpaceId, NodeBytesError> {
    passband_proto::node_id_from_signed_bytes(bytes)
        .map(|id| SpaceId::from_bytes(id.0))
        .map_err(NodeBytesError::Decode)
}

/// Derives `SpaceId` from a node that must be the space's genesis
/// (RFC 002 §4, `REQ-CRY-12`).
///
/// Enforces the three envelope rules the RFC states for that node:
///
/// 1. its `kind` is [`NodeKind::Governance`];
/// 2. its `space_id` is [`GENESIS_SENTINEL`], the all-zero placeholder a space
///    carries before its identifier exists;
/// 3. it has no `parents`. A genesis is the space's first node, and RFC 001
///    §2.5 admission rule 3 refuses a node whose parents are not already known —
///    so a "genesis" with parents could never have been admitted as one.
///
/// Nothing else is inferred: whether the node's author was entitled to found the
/// space is a governance question (`REQ-CRY-05`, the steward threshold), not a
/// derivation question.
///
/// # Errors
///
/// [`CryptoError::GenesisNotGovernance`], [`CryptoError::GenesisSpaceIdNotSentinel`],
/// or [`CryptoError::GenesisHasParents`] when the envelope is not a genesis.
///
/// The `r[impl req-cry-12]` here covers the sentinel and genesis-shape clauses;
/// the MLS `group_id` clause is M1-05. [`space_id`] carries the other, the
/// derivation itself.
// r[impl req-cry-12]
pub fn genesis_space_id(genesis: &Node) -> Result<SpaceId, CryptoError> {
    if genesis.kind != NodeKind::Governance {
        return Err(CryptoError::GenesisNotGovernance { kind: genesis.kind });
    }
    if genesis.space_id != GENESIS_SENTINEL {
        return Err(CryptoError::GenesisSpaceIdNotSentinel {
            space_id: genesis.space_id,
        });
    }
    if !genesis.parents.is_empty() {
        return Err(CryptoError::GenesisHasParents {
            parents: genesis.parents.len(),
        });
    }
    Ok(space_id(genesis))
}
