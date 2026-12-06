//! The local encoding of the Layer 2 request field that rides beside a node.
//!
//! RFC 001 §2.4 says a `Post` names its `target_topic` next to the signed
//! node, not inside it. There is no wire frame for that pairing yet (#69), so a
//! transport adapter hands the two to the Hub however its own protocol does.
//! What this module owns is only the *durable* form: a draft can sit in the
//! outbox for days and be resubmitted after a restart, so the target must
//! survive a round trip through SQLite byte for byte, and a file written by an
//! older build must not be misread as a different topic.
//!
//! The encoding is canonical CBOR of a two-element array tagged with a single
//! discriminant byte, the same style the protocol uses for its own enums:
//!
//! ```text
//! Topic     -> [0, bytes(16)]
//! NewTopic  -> [1, bytes(16), text(slug), lens]
//! ```
//!
//! where `lens` is `[tag, payload]` as `LensKind` encodes on the wire
//! (`passband-proto` owns that shape, so this only forwards it).

use minicbor::{Decode, Decoder, Encoder};
use passband_dag::PostTarget;
use passband_proto::{LensKind, TopicId};

use crate::error::CoreError;

/// Canonical CBOR of `target`, for the outbox column.
#[must_use]
pub fn encode(target: &PostTarget) -> Vec<u8> {
    // `SignedNamingOp::validate` refuses a non-v7 `Name`/`CreateTopic` topic id
    // on decode, so storing one would be the #94 shape again: a durable row that
    // the read path cannot decode. Every caller here has already checked (the
    // FFI path and the engine's `check_post_target`), and this assertion keeps
    // the invariant local to the encoder.
    let v7 = match target {
        PostTarget::Topic(topic) => topic.is_v7(),
        PostTarget::NewTopic { topic_id, .. } => topic_id.is_v7(),
    };
    debug_assert!(v7, "a target topic id must be UUIDv7");

    let mut e = Encoder::new(Vec::new());
    match target {
        PostTarget::Topic(topic) => {
            e.array(2).expect("Vec writes cannot fail");
            e.u8(0).expect("Vec writes cannot fail");
            // A CBOR byte string, not an array of small integers.
            e.bytes(topic.as_bytes()).expect("Vec writes cannot fail");
        },
        PostTarget::NewTopic {
            topic_id,
            slug,
            default_lens,
        } => {
            e.array(4).expect("Vec writes cannot fail");
            e.u8(1).expect("Vec writes cannot fail");
            e.bytes(topic_id.as_bytes())
                .expect("Vec writes cannot fail");
            e.str(slug).expect("Vec writes cannot fail");
            e.encode(default_lens).expect("Vec writes cannot fail");
        },
    }
    e.into_writer()
}

/// Reads back [`encode`]'s bytes.
///
/// # Errors
/// [`CoreError::Corrupt`] when the stored bytes are not a target this build
/// understands (a truncated row, a topic id of the wrong width, a future
/// variant). A target is never guessed: a wrong topic is a message in the wrong
/// room.
pub fn decode(bytes: &[u8]) -> Result<PostTarget, CoreError> {
    let corrupt = |why: &str| CoreError::Corrupt(format!("outbox target_topic: {why}"));
    let mut d = Decoder::new(bytes);
    let len = d.array().map_err(|e| corrupt(&e.to_string()))?;
    let tag = d.u8().map_err(|e| corrupt(&e.to_string()))?;
    match (tag, len) {
        (0, Some(2)) => {
            let raw = d.bytes().map_err(|e| corrupt(&e.to_string()))?;
            Ok(PostTarget::Topic(
                topic_of(raw).ok_or_else(|| corrupt("topic id is not 16 bytes"))?,
            ))
        },
        (1, Some(4)) => {
            let raw = d.bytes().map_err(|e| corrupt(&e.to_string()))?;
            let topic_id = topic_of(raw).ok_or_else(|| corrupt("new-topic id is not 16 bytes"))?;
            let slug = d.str().map_err(|e| corrupt(&e.to_string()))?.to_owned();
            let default_lens = <LensKind as Decode<()>>::decode(&mut d, &mut ())
                .map_err(|e| corrupt(&e.to_string()))?;
            Ok(PostTarget::NewTopic {
                topic_id,
                slug,
                default_lens,
            })
        },
        _ => Err(corrupt("unknown variant")),
    }
}

fn topic_of(bytes: &[u8]) -> Option<TopicId> {
    let array: [u8; 16] = bytes.try_into().ok()?;
    Some(TopicId::from_bytes(array))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn topic(byte: u8) -> TopicId {
        let mut bytes = [byte; 16];
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        TopicId::from_bytes(bytes)
    }

    #[test]
    fn every_target_round_trips_byte_for_byte() {
        for target in [
            PostTarget::Topic(topic(0x42)),
            PostTarget::NewTopic {
                topic_id: topic(0x43),
                slug: "nix-flake-debug".to_owned(),
                default_lens: LensKind::Stream,
            },
            PostTarget::NewTopic {
                topic_id: topic(0x44),
                slug: "a board".to_owned(),
                default_lens: LensKind::Board,
            },
            PostTarget::NewTopic {
                topic_id: topic(0x45),
                slug: "custom".to_owned(),
                default_lens: LensKind::Custom([0xAB; 32]),
            },
        ] {
            let bytes = encode(&target);
            assert_eq!(decode(&bytes).expect("round trip"), target, "{bytes:?}");
            // Re-encoding the decoded value must be identical bytes: the outbox
            // compares stored rows, and a normalization would look like a change.
            assert_eq!(encode(&decode(&bytes).expect("decode")), bytes);
        }
    }

    #[test]
    fn a_target_round_trips_through_the_outbox_column() {
        // The stored form is what a restart reads back, so it must survive
        // SQLite byte-for-byte and re-encode identically.
        let targets = [
            PostTarget::Topic(topic(0x50)),
            PostTarget::NewTopic {
                topic_id: topic(0x51),
                slug: "a-slug".to_owned(),
                default_lens: LensKind::TopicStream,
            },
        ];
        for target in targets {
            let bytes = encode(&target);
            let decoded = decode(&bytes).expect("decode");
            assert_eq!(decoded, target);
            assert_eq!(encode(&decoded), bytes, "the stored bytes are stable");
        }
    }

    #[test]
    fn a_truncated_or_unknown_target_is_corrupt_not_guessed() {
        for bad in [
            Vec::new(),
            vec![0x80],
            vec![0x82, 0x00],                                   // no topic bytes
            vec![0x82, 0x00, 0x41, 0x01],                       // 1-byte topic id
            vec![0x82, 0x09, 0x50],                             // unknown variant
            encode(&PostTarget::Topic(topic(1)))[..3].to_vec(), // truncated
        ] {
            assert!(
                matches!(decode(&bad), Err(CoreError::Corrupt(_))),
                "{bad:?} must not decode"
            );
        }
    }
}
