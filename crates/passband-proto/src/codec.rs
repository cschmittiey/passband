use std::fmt;

use minicbor::{Decode, Decoder, Encode, Encoder};

use crate::{Node, NodeId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    NonShortest {
        offset: usize,
    },
    Indefinite {
        offset: usize,
    },
    UnsortedMapKeys {
        offset: usize,
    },
    DuplicateMapKey {
        offset: usize,
    },
    /// A set-typed array whose elements are not strictly ascending.
    UnsortedSet {
        offset: usize,
    },
    /// A set-typed array that repeats an element.
    DuplicateSetElement {
        offset: usize,
    },
    Unsupported {
        offset: usize,
        description: &'static str,
    },
    TrailingBytes {
        offset: usize,
    },
    Type {
        offset: usize,
        message: String,
    },
    Version(u16),
    TooManyParents(usize),
    DuplicateParent,
    NegativeTimestamp,
    AnnotationHasParents,
    AnnotationMissingTarget,
    UnexpectedTarget,
    NodeTooLarge(usize),
    MissingSignature,
    KindMismatch {
        envelope: crate::NodeKind,
        payload: crate::NodeKind,
    },
    FrameTooLarge(usize),
    FrameLengthMismatch {
        announced: usize,
        actual: usize,
    },
    Payload(PayloadError),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonShortest { offset } => write!(f, "non-shortest CBOR at byte {offset}"),
            Self::Indefinite { offset } => write!(f, "indefinite CBOR at byte {offset}"),
            Self::UnsortedMapKeys { offset } => write!(f, "unsorted map keys at byte {offset}"),
            Self::DuplicateMapKey { offset } => write!(f, "duplicate map key at byte {offset}"),
            Self::UnsortedSet { offset } => {
                write!(f, "set not strictly ascending at byte {offset}")
            },
            Self::DuplicateSetElement { offset } => write!(
                f,
                "duplicate set element at byte {offset} (sets are strictly ascending)"
            ),
            Self::Unsupported {
                offset,
                description,
            } => {
                write!(f, "unsupported CBOR {description} at byte {offset}")
            },
            Self::TrailingBytes { offset } => write!(f, "trailing CBOR bytes at byte {offset}"),
            Self::Type { offset, message } => {
                write!(f, "wire type error at byte {offset}: {message}")
            },
            Self::Version(version) => write!(f, "unsupported protocol version {version}"),
            Self::TooManyParents(count) => write!(f, "too many parents: {count}"),
            Self::DuplicateParent => f.write_str("duplicate parent"),
            Self::NegativeTimestamp => f.write_str("negative authored_at_ms"),
            Self::AnnotationHasParents => f.write_str("detached annotation has parents"),
            Self::AnnotationMissingTarget => f.write_str("detached annotation lacks target"),
            Self::UnexpectedTarget => f.write_str("non-annotation has target"),
            Self::NodeTooLarge(size) => {
                write!(f, "encoded node is {size} bytes, above MAX_NODE_BYTES")
            },
            Self::MissingSignature => f.write_str("signed Node lacks key 11 (signature)"),
            Self::KindMismatch { envelope, payload } => {
                write!(
                    f,
                    "envelope kind {envelope:?} does not match payload kind {payload:?}"
                )
            },
            Self::FrameTooLarge(size) => {
                write!(f, "frame announces {size} bytes, above MAX_FRAME_BYTES")
            },
            Self::FrameLengthMismatch { announced, actual } => {
                write!(
                    f,
                    "frame announces {announced} body bytes but carries {actual}"
                )
            },
            Self::Payload(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for DecodeError {}

impl DecodeError {
    pub(crate) fn into_minicbor(self) -> minicbor::decode::Error {
        // Set-order classes are raised inside a typed decode, not by the byte
        // validator, so they ride through minicbor as a custom error and
        // `From<minicbor::decode::Error>` recovers the exact variant.
        if let Self::UnsortedSet { offset } | Self::DuplicateSetElement { offset } = self {
            return minicbor::decode::Error::custom(self).at(offset);
        }
        let (offset, message) = match self {
            Self::NonShortest { offset } => (offset, "non-shortest CBOR".to_owned()),
            Self::Indefinite { offset } => (offset, "indefinite CBOR".to_owned()),
            Self::UnsortedMapKeys { offset } => (offset, "unsorted map keys".to_owned()),
            Self::DuplicateMapKey { offset } => (offset, "duplicate map key".to_owned()),
            Self::Unsupported {
                offset,
                description,
            } => (offset, description.to_owned()),
            Self::TrailingBytes { offset } => (offset, "trailing bytes".to_owned()),
            Self::Type { offset, message } => (offset, message),
            other => (0, other.to_string()),
        };
        minicbor::decode::Error::message(message).at(offset)
    }
}

impl From<minicbor::decode::Error> for DecodeError {
    fn from(error: minicbor::decode::Error) -> Self {
        if let Some(inner) =
            std::error::Error::source(&error).and_then(|source| source.downcast_ref::<Self>())
        {
            return inner.clone();
        }
        Self::Type {
            offset: error.position().unwrap_or(0),
            message: error.to_string(),
        }
    }
}

impl From<PayloadError> for DecodeError {
    fn from(error: PayloadError) -> Self {
        Self::Payload(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadError {
    Length {
        expected: u32,
        actual: usize,
    },
    Digest {
        expected: [u8; 32],
        actual: [u8; 32],
    },
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { expected, actual } => {
                write!(
                    f,
                    "payload length {actual} does not match committed length {expected}"
                )
            },
            Self::Digest { expected, actual } => write!(
                f,
                "payload digest {} does not match committed digest {}",
                crate::encode_hex(actual),
                crate::encode_hex(expected)
            ),
        }
    }
}

impl std::error::Error for PayloadError {}

// r[impl req-wire-01]
#[must_use]
pub fn canonical_cbor<T: Encode<()>>(value: &T) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    value
        .encode(&mut e, &mut ())
        .expect("Vec writes cannot fail");
    e.into_writer()
}

/// Decodes exactly one deterministic CBOR item with no normalization.
// r[impl req-wire-02]
pub fn canonical_decode<'b, T: Decode<'b, ()>>(input: &'b [u8]) -> Result<T, DecodeError> {
    validate_canonical(input)?;
    let mut d = Decoder::new(input);
    let value = d.decode()?;
    if d.position() != input.len() {
        return Err(DecodeError::TrailingBytes {
            offset: d.position(),
        });
    }
    Ok(value)
}

/// Decodes a signed envelope after enforcing the encoded admission size cap.
pub fn decode_node(input: &[u8]) -> Result<Node, DecodeError> {
    if input.len() > crate::MAX_NODE_BYTES {
        return Err(DecodeError::NodeTooLarge(input.len()));
    }
    canonical_decode(input)
}

/// Computes `NodeId` from the exact signed bytes received (RFC 001 §2.1).
///
/// The bytes are strictly validated, then the key-`11` entry is spliced out of
/// the received map and the map header count decremented. The decoded value is
/// never re-encoded, so the identity always covers exactly what was signed.
///
/// # Errors
/// Returns a typed error for non-canonical input, an invalid envelope, or a
/// node that carries no signature entry.
// r[impl req-wire-02]
pub fn node_id_from_signed_bytes(input: &[u8]) -> Result<NodeId, DecodeError> {
    decode_node(input)?;
    // A decoded Node map has 11 or 12 entries, so its header is one byte.
    let header = input[0];
    let count = usize::from(header & 0x1f);
    let mut d = Decoder::new(input);
    d.map()?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let start = d.position();
        let key = d.u8()?;
        d.skip()?;
        entries.push((key, start, d.position()));
    }
    let Some(&(_, sig_start, sig_end)) = entries.iter().find(|(key, ..)| *key == 11) else {
        return Err(DecodeError::MissingSignature);
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[header - 1]);
    hasher.update(&input[1..sig_start]);
    hasher.update(&input[sig_end..]);
    Ok(NodeId(*hasher.finalize().as_bytes()))
}

/// Decodes a signed wire node and verifies any present detached payload.
pub fn decode_wire_node(input: &[u8]) -> Result<crate::WireNode, DecodeError> {
    if input.len() > crate::MAX_NODE_BYTES {
        return Err(DecodeError::NodeTooLarge(input.len()));
    }
    canonical_decode(input)
}

fn validate_canonical(input: &[u8]) -> Result<(), DecodeError> {
    let mut offset = 0;
    validate_item(input, &mut offset, 0)?;
    if offset != input.len() {
        return Err(DecodeError::TrailingBytes { offset });
    }
    Ok(())
}

fn validate_item(input: &[u8], offset: &mut usize, depth: u8) -> Result<(), DecodeError> {
    if depth > 64 {
        return Err(DecodeError::Unsupported {
            offset: *offset,
            description: "nesting deeper than 64",
        });
    }
    let start = *offset;
    let initial = take(input, offset)?;
    let major = initial >> 5;
    let additional = initial & 0x1f;
    if additional == 31 {
        return Err(DecodeError::Indefinite { offset: start });
    }
    if major == 7 && (25..=27).contains(&additional) {
        return Err(DecodeError::Unsupported {
            offset: start,
            description: "float",
        });
    }
    if additional >= 28 && additional != 31 {
        return Err(DecodeError::Unsupported {
            offset: start,
            description: "reserved additional information",
        });
    }
    let argument = match additional {
        0..=23 => u64::from(additional),
        24..=27 if major != 7 => argument(input, offset, additional)?,
        24..=27 if major == 7 => {
            take_n(input, offset, 1usize << (additional - 24))?;
            0
        },
        _ => 0,
    };
    if major == 6 {
        return Err(DecodeError::Unsupported {
            offset: start,
            description: "tag",
        });
    }
    match major {
        0 | 1 => Ok(()),
        2 | 3 => {
            let len = length(argument, start)?;
            take_n(input, offset, len)?;
            if major == 3 {
                std::str::from_utf8(&input[start + (*offset - start - len)..*offset]).map_err(
                    |_| DecodeError::Type {
                        offset: start,
                        message: "invalid UTF-8 text string".to_owned(),
                    },
                )?;
            }
            Ok(())
        },
        4 => {
            for _ in 0..argument {
                validate_item(input, offset, depth + 1)?;
            }
            Ok(())
        },
        5 => {
            let mut previous: Option<(usize, usize)> = None;
            for _ in 0..argument {
                let key_start = *offset;
                validate_item(input, offset, depth + 1)?;
                let key_end = *offset;
                if let Some((prev_start, prev_end)) = previous {
                    let previous_key = &input[prev_start..prev_end];
                    let current_key = &input[key_start..key_end];
                    match previous_key.cmp(current_key) {
                        std::cmp::Ordering::Greater => {
                            return Err(DecodeError::UnsortedMapKeys { offset: key_start });
                        },
                        std::cmp::Ordering::Equal => {
                            return Err(DecodeError::DuplicateMapKey { offset: key_start });
                        },
                        std::cmp::Ordering::Less => {},
                    }
                }
                previous = Some((key_start, key_end));
                validate_item(input, offset, depth + 1)?;
            }
            Ok(())
        },
        // Only false, true, and null appear in the schema. `undefined`, the
        // unassigned simple values, and the one-byte `f8 xx` form are refused;
        // the `f8` argument byte was already consumed above.
        7 => match additional {
            20..=22 => Ok(()),
            _ => Err(DecodeError::Unsupported {
                offset: start,
                description: "simple value",
            }),
        },
        _ => Err(DecodeError::Unsupported {
            offset: start,
            description: "major type",
        }),
    }
}

fn argument(input: &[u8], offset: &mut usize, additional: u8) -> Result<u64, DecodeError> {
    let start = *offset - 1;
    match additional {
        0..=23 => Ok(u64::from(additional)),
        24 => {
            let value = u64::from(take(input, offset)?);
            if value < 24 {
                return Err(DecodeError::NonShortest { offset: start });
            }
            Ok(value)
        },
        25 => {
            let value = u64::from(u16::from_be_bytes(take_array(input, offset)?));
            if value <= u64::from(u8::MAX) {
                return Err(DecodeError::NonShortest { offset: start });
            }
            Ok(value)
        },
        26 => {
            let value = u64::from(u32::from_be_bytes(take_array(input, offset)?));
            if value <= u64::from(u16::MAX) {
                return Err(DecodeError::NonShortest { offset: start });
            }
            Ok(value)
        },
        27 => {
            let value = u64::from_be_bytes(take_array(input, offset)?);
            if value <= u64::from(u32::MAX) {
                return Err(DecodeError::NonShortest { offset: start });
            }
            Ok(value)
        },
        _ => Err(DecodeError::Unsupported {
            offset: start,
            description: "reserved additional information",
        }),
    }
}

fn length(value: u64, offset: usize) -> Result<usize, DecodeError> {
    usize::try_from(value).map_err(|_| DecodeError::Type {
        offset,
        message: "length does not fit this platform".to_owned(),
    })
}

fn take(input: &[u8], offset: &mut usize) -> Result<u8, DecodeError> {
    let byte = input.get(*offset).copied().ok_or(DecodeError::Type {
        offset: *offset,
        message: "unexpected end of input".to_owned(),
    })?;
    *offset += 1;
    Ok(byte)
}

fn take_array<const N: usize>(input: &[u8], offset: &mut usize) -> Result<[u8; N], DecodeError> {
    let start = *offset;
    take_n(input, offset, N)?;
    Ok(input[start..start + N].try_into().expect("fixed slice"))
}

fn take_n(input: &[u8], offset: &mut usize, n: usize) -> Result<(), DecodeError> {
    let end = (*offset).checked_add(n).ok_or(DecodeError::Type {
        offset: *offset,
        message: "length overflow".to_owned(),
    })?;
    if end > input.len() {
        return Err(DecodeError::Type {
            offset: *offset,
            message: "truncated CBOR item".to_owned(),
        });
    }
    *offset = end;
    Ok(())
}
