use std::fmt;

use minicbor::bytes::ByteArray;
use minicbor::{Decode, Decoder, Encode, Encoder};
use uuid::Uuid;

pub const DIGEST_LEN: usize = 32;
pub const UUID_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdParseError {
    Length { expected: usize, actual: usize },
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

#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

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
        pub struct $name(pub [u8; $len]);

        impl $name {
            pub const LEN: usize = $len;

            #[must_use]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            #[must_use]
            pub fn to_hex(&self) -> String {
                encode_hex(&self.0)
            }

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

        impl<C> Encode<C> for $name {
            fn encode<W: minicbor::encode::Write>(
                &self,
                e: &mut Encoder<W>,
                _ctx: &mut C,
            ) -> Result<(), minicbor::encode::Error<W::Error>> {
                e.encode(ByteArray::from(self.0))?;
                Ok(())
            }
        }

        impl<'b, C> Decode<'b, C> for $name {
            fn decode(
                d: &mut Decoder<'b>,
                _ctx: &mut C,
            ) -> Result<Self, minicbor::decode::Error> {
                let bytes = d.decode::<ByteArray<$len>>()?;
                Ok(Self(bytes.into()))
            }
        }
    };
}

id_newtype!(
    /// BLAKE3 digest of a canonically encoded node without its signature.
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
    /// Digest of a principal's signed genesis key-log entry (RFC 002 §2.1).
    PrincipalId,
    DIGEST_LEN,
    "PrincipalId"
);
id_newtype!(
    /// Digest of a delegation certificate (RFC 002 §2.3.1).
    DelegationId,
    DIGEST_LEN,
    "DelegationId"
);
id_newtype!(
    /// Digest of a capability grant (RFC 005 §2.1).
    GrantId,
    DIGEST_LEN,
    "GrantId"
);

/// Stable UUIDv7 topic identifier; survives renames (RFC 001 §3.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TopicId(pub Uuid);

impl TopicId {
    pub const LEN: usize = UUID_LEN;

    #[must_use]
    pub const fn from_bytes(bytes: [u8; UUID_LEN]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; UUID_LEN] {
        self.0.as_bytes()
    }

    #[must_use]
    pub const fn get_version_num(&self) -> usize {
        self.0.get_version_num()
    }

    #[must_use]
    pub const fn is_v7(&self) -> bool {
        self.get_version_num() == 7
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(self.as_bytes())
    }

    pub fn from_hex(input: &str) -> Result<Self, IdParseError> {
        decode_hex_into::<UUID_LEN>(input).map(Self::from_bytes)
    }
}

impl fmt::Display for TopicId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for TopicId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TopicId({})", self.0)
    }
}

impl<C> Encode<C> for TopicId {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.bytes(self.as_bytes())?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for TopicId {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        let bytes: [u8; UUID_LEN] = d
            .bytes()?
            .try_into()
            .map_err(|_| minicbor::decode::Error::message("TopicId must be a bstr(16)").at(p))?;
        let id = Self::from_bytes(bytes);
        if !id.is_v7() {
            return Err(minicbor::decode::Error::message("TopicId must use UUIDv7").at(p));
        }
        Ok(id)
    }
}
