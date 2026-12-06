//! Client side of the frame batch codec (RFC 003 §2.2).
//!
//! A batch is `u32 BE length || tag || body`, where the tag says whether the
//! body is plain concatenated frames or a zstd stream of them. This matches the
//! Hub's `session::encode_batch` byte for byte; a client that could not read the
//! Hub's compressed deltas would have no way to meet the `REQ-SYN-03` budget.
//!
//! Two limits are enforced before any work is done on attacker-chosen bytes: the
//! announced length against `MAX_FRAME_BYTES`, and the decompressed size against
//! the same cap, so a zstd bomb cannot balloon past one frame's worth of memory.

use passband_proto::{DecodeError, Frame, MAX_FRAME_BYTES, frame_decode, frame_encode};

/// Plain batches at or under this many bytes are never compressed.
pub const COMPRESS_THRESHOLD: usize = 512;

const BATCH_PLAIN: u8 = 0;
const BATCH_ZSTD: u8 = 1;

/// Encodes frames as one length-prefixed batch, compressing it when it is
/// larger than [`COMPRESS_THRESHOLD`] and actually shrinks.
///
/// RFC 003 §2.2 forbids compressing attacker-influenced content together with
/// secrets. A batch of signed public nodes holds no secrets, so the caller is
/// responsible for never mixing a capability grant or session token into one.
#[must_use]
pub fn encode_batch(frames: &[Frame]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(frames.len() * 64);
    for frame in frames {
        plain.extend_from_slice(&frame_encode(frame));
    }
    let body = match zstd::bulk::compress(&plain, 3) {
        Ok(compressed) if plain.len() > COMPRESS_THRESHOLD && compressed.len() < plain.len() => {
            let mut body = Vec::with_capacity(1 + compressed.len());
            body.push(BATCH_ZSTD);
            body.extend_from_slice(&compressed);
            body
        },
        _ => {
            let mut body = Vec::with_capacity(1 + plain.len());
            body.push(BATCH_PLAIN);
            body.extend_from_slice(&plain);
            body
        },
    };
    let mut out = Vec::with_capacity(4 + body.len());
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decodes one batch.
///
/// # Errors
/// A length above `MAX_FRAME_BYTES`, a length that disagrees with the input,
/// an unknown tag, corrupt or oversized zstd, or a malformed inner frame.
pub fn decode_batch(input: &[u8]) -> Result<Vec<Frame>, DecodeError> {
    let type_error = |message: &str| DecodeError::Type {
        offset: 0,
        message: message.to_owned(),
    };
    let Some((prefix, body)) = input.split_first_chunk::<4>() else {
        return Err(type_error("truncated batch length"));
    };
    let announced = usize::try_from(u32::from_be_bytes(*prefix)).unwrap_or(usize::MAX);
    if announced > MAX_FRAME_BYTES {
        return Err(DecodeError::FrameTooLarge(announced));
    }
    if body.len() != announced {
        return Err(DecodeError::FrameLengthMismatch {
            announced,
            actual: body.len(),
        });
    }
    let plain = match body.split_first() {
        None => Vec::new(),
        Some((&BATCH_PLAIN, rest)) => rest.to_vec(),
        Some((&BATCH_ZSTD, rest)) => zstd::bulk::decompress(rest, MAX_FRAME_BYTES)
            .map_err(|_| type_error("corrupt or oversized zstd batch"))?,
        Some(_) => return Err(type_error("unknown batch tag")),
    };
    let mut frames = Vec::new();
    let mut rest = plain.as_slice();
    while !rest.is_empty() {
        let Some((len, _)) = rest.split_first_chunk::<4>() else {
            return Err(type_error("truncated frame in batch"));
        };
        let end = usize::try_from(u32::from_be_bytes(*len))
            .unwrap_or(usize::MAX)
            .saturating_add(4);
        if rest.len() < end {
            return Err(type_error("truncated frame body in batch"));
        }
        frames.push(frame_decode(&rest[..end])?);
        rest = &rest[end..];
    }
    Ok(frames)
}
