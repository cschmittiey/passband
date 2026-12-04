//! Wire-level primitives shared by every Passband component.
//!
//! Owns the content-addressed identifiers of RFC 001 §2.1 and the typed
//! refusal codes of RFC 001 §3.5. Framing and CBOR encoding land with M1-01;
//! this skeleton is deliberately std-only.

use std::fmt;

/// Framing version stamped on every `Node` and frame header.
pub const PROTOCOL_VERSION: u16 = 1;

/// Length of a BLAKE3 digest, in bytes.
pub const DIGEST_LEN: usize = 32;

/// Length of a UUIDv7 `TopicId`, in bytes.
pub const UUID_LEN: usize = 16;

/// Error returned when parsing a hex-encoded identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdParseError {
    /// Wrong number of hex characters for this identifier width.
    Length { expected: usize, actual: usize },
    /// A character outside `[0-9a-fA-F]` at the given byte index.
    Hex { index: usize },
}

impl fmt::Display for IdParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { expected, actual } => {
                write!(
                    f,
                    "identifier must be {expected} hex characters, got {actual}"
                )
            },
            Self::Hex { index } => write!(f, "invalid hex digit at index {index}"),
        }
    }
}

impl std::error::Error for IdParseError {}

/// Encodes bytes as lowercase hex.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a `String` cannot fail.
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Decodes `input` into exactly `N` bytes.
///
/// # Errors
///
/// Returns [`IdParseError::Length`] when the input is not `2 * N` characters
/// long, and [`IdParseError::Hex`] when a non-hex character appears.
pub fn decode_hex_into<const N: usize>(input: &str) -> Result<[u8; N], IdParseError> {
    let expected = N * 2;
    if input.len() != expected {
        return Err(IdParseError::Length {
            expected,
            actual: input.len(),
        });
    }

    let mut out = [0u8; N];
    for (pair_index, pair) in input.as_bytes().chunks_exact(2).enumerate() {
        let index = pair_index * 2;
        let hi = nibble(pair[0]).ok_or(IdParseError::Hex { index })?;
        let lo = nibble(pair[1]).ok_or(IdParseError::Hex { index: index + 1 })?;
        out[pair_index] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

macro_rules! id_newtype {
    ($(#[$meta:meta])* $name:ident, $len:expr, $doc:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Width of this identifier in bytes.
            pub const LEN: usize = $len;

            /// Wraps raw bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Borrows the raw bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Renders the identifier as lowercase hex.
            #[must_use]
            pub fn to_hex(&self) -> String {
                encode_hex(&self.0)
            }

            /// Parses an identifier from lowercase or uppercase hex.
            ///
            /// # Errors
            ///
            /// See [`decode_hex_into`] for the failure modes.
            pub fn from_hex(input: &str) -> Result<Self, IdParseError> {
                decode_hex_into::<$len>(input).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($doc, "({})"), self.to_hex())
            }
        }
    };
}

id_newtype!(
    /// BLAKE3 digest of a canonically encoded node (RFC 001 §2.1).
    NodeId,
    DIGEST_LEN,
    "NodeId"
);

id_newtype!(
    /// Cryptographic root of a community, DM, or private group.
    SpaceId,
    DIGEST_LEN,
    "SpaceId"
);

id_newtype!(
    /// BLAKE3 digest of a principal's root public keys (RFC 002 §2.1).
    PrincipalId,
    DIGEST_LEN,
    "PrincipalId"
);

id_newtype!(
    /// Stable UUIDv7 topic identifier; survives renames (RFC 001 §3.1).
    TopicId,
    UUID_LEN,
    "TopicId"
);

/// Typed refusals for Layer 2 naming operations (RFC 001 §3.5).
///
/// Wire errors carry these variants directly; clients never parse prose to
/// decide which remedy to offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalCode {
    /// The requested carve covers the entire topic, so `Rename` is the only
    /// meaningful operation.
    WholeTopic { topic_id: TopicId },
    /// Carving `node_id` would strand a reply owned by `topic_id`.
    StrandedReply { topic_id: TopicId, node_id: NodeId },
    /// The carved run is not connected to the requested tips.
    DisconnectedRun,
    /// A reply arrived without parents on a topic that already has a frontier.
    UnattachedReply { suggested_topic: Option<TopicId> },
    /// `parents` was empty while the topic already had a frontier.
    EmptyParentsOnNonEmptyTopic { topic_id: TopicId },
    /// `Unname` was asked to dissolve a topic anchored by a parentless root.
    TopLevelTopic { topic_id: TopicId },
    /// A second topic already claims this slug inside the space.
    DuplicateSlug { slug: String },
}

impl RefusalCode {
    /// Stable machine-readable code for this refusal.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WholeTopic { .. } => "whole_topic",
            Self::StrandedReply { .. } => "stranded_reply",
            Self::DisconnectedRun => "disconnected_run",
            Self::UnattachedReply { .. } => "unattached_reply",
            Self::EmptyParentsOnNonEmptyTopic { .. } => "empty_parents_on_non_empty_topic",
            Self::TopLevelTopic { .. } => "top_level_topic",
            Self::DuplicateSlug { .. } => "duplicate_slug",
        }
    }
}

impl fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())?;
        match self {
            Self::WholeTopic { topic_id }
            | Self::EmptyParentsOnNonEmptyTopic { topic_id }
            | Self::TopLevelTopic { topic_id } => write!(f, " (topic {topic_id})"),
            Self::StrandedReply { topic_id, node_id } => {
                write!(f, " (node {node_id} in topic {topic_id})")
            },
            Self::UnattachedReply {
                suggested_topic: Some(topic_id),
            } => {
                write!(f, " (suggested topic {topic_id})")
            },
            Self::UnattachedReply {
                suggested_topic: None,
            }
            | Self::DisconnectedRun
            | Self::DuplicateSlug { .. } => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ids_round_trip_through_hex() {
        let bytes = [0xab; DIGEST_LEN];
        let id = NodeId::from_bytes(bytes);

        assert_eq!(id.to_hex().len(), DIGEST_LEN * 2);
        assert_eq!(NodeId::from_hex(&id.to_hex()).expect("valid hex"), id);
        assert_eq!(
            NodeId::from_hex(&id.to_hex().to_uppercase()).expect("case-insensitive"),
            id
        );
        assert_eq!(format!("{id:?}"), format!("NodeId({})", id.to_hex()));
    }

    #[test]
    fn distinct_id_widths_are_enforced() {
        let digest = NodeId::from_hex(&"11".repeat(DIGEST_LEN)).expect("32-byte digest");
        let topic = TopicId::from_hex(&"22".repeat(UUID_LEN)).expect("16-byte uuid");

        assert_eq!(digest.as_bytes().len(), DIGEST_LEN);
        assert_eq!(topic.as_bytes().len(), UUID_LEN);
        assert_eq!(
            TopicId::from_hex(&"00".repeat(DIGEST_LEN))
                .unwrap_err()
                .to_string(),
            "identifier must be 32 hex characters, got 64"
        );
        assert_eq!(
            TopicId::from_hex("zz").unwrap_err(),
            IdParseError::Length {
                expected: 32,
                actual: 2
            }
        );
    }

    #[test]
    fn invalid_hex_reports_its_position() {
        let mut input = "cc".repeat(DIGEST_LEN);
        input.replace_range(4..6, "gg");

        assert_eq!(
            NodeId::from_hex(&input).unwrap_err(),
            IdParseError::Hex { index: 4 }
        );
    }

    #[test]
    fn refusal_codes_are_stable_wire_names() {
        assert_eq!(RefusalCode::DisconnectedRun.code(), "disconnected_run");
        assert_eq!(
            RefusalCode::UnattachedReply {
                suggested_topic: None
            }
            .to_string(),
            "unattached_reply"
        );
        assert_eq!(
            RefusalCode::EmptyParentsOnNonEmptyTopic {
                topic_id: TopicId::default()
            }
            .code(),
            "empty_parents_on_non_empty_topic"
        );
    }
}
