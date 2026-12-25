// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Generates the offline Apple shell fixture. All keys and content here are
//! public test material. Never import this database into a live client.
//!
//! Since #191 every node and naming op enters the cache through the verified
//! intake path: each demo author has a real (genesis + `DeviceCertIssue`) key
//! log, and the fixture signs with the device that log certifies.
use std::error::Error;
use std::path::PathBuf;

use ed25519_consensus::{SigningKey, VerificationKey};
use minicbor::bytes::ByteArray;
use passband_core::{Ingest, IntakeVerifier, SpaceCache, SpaceConfig};
use passband_proto::{
    KeyLogEntry, KeyLogOp, LensKind, MessagePayload, NamingOpKind, Node, NodeId, NodeKind,
    NodePayload, PROTOCOL_VERSION, PostPayload, PrincipalId, PrincipalKeyLog, PrincipalKind,
    RootPubKeys, Signature, SignedNamingOp, SignedObject, SpaceId, SpaceVisibility,
    SystemEventPayload, TopicId, WireNode, canonical_cbor, decode_wire_node, next_rotation_digest,
    node_id, payload_digest, signing_message,
};

const START: i64 = 1_700_000_000_000;
/// The device sequence every demo identity certifies.
const DEVICE_SEQ: u32 = 1;

fn key(byte: u8) -> SigningKey {
    SigningKey::from([byte; 32])
}

fn ml_key(byte: u8) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
    ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[byte; 32].into())
}

fn signed(key: &SigningKey, message: &[u8]) -> Result<Signature, Box<dyn Error>> {
    let signature = key.sign(message);
    VerificationKey::from(key).verify(&signature, message)?;
    Ok(Signature::Ed25519(signature.to_bytes()))
}

fn root_keys(ed: &SigningKey, ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) -> RootPubKeys {
    use ml_dsa::Keypair as _;
    RootPubKeys {
        ed25519: ByteArray::from(ed.verification_key().to_bytes()),
        ml_dsa_65: passband_proto::MlDsa65PublicKey::new(ml.verifying_key().encode().to_vec())
            .expect("1952-byte ML-DSA-65 key"),
    }
}

/// One demo author: its root key (signs the key log), its certified device key
/// (signs nodes/ops), and the signed key log a verifier replays.
struct Author {
    principal: PrincipalId,
    device: SigningKey,
    log: PrincipalKeyLog,
}

/// Builds a genesis + `DeviceCertIssue` key log for `seed`, exactly as RFC 002
/// §2.5.3 lays it out (hybrid-signed by the root).
fn author(seed: u8) -> Result<Author, Box<dyn Error>> {
    let root = key(seed);
    let root_ml = ml_key(seed);
    let device = key(seed.wrapping_add(0x40));
    let standby = key(seed.wrapping_add(0x80));
    let standby_ml = ml_key(seed.wrapping_add(0x80));

    let mut genesis = KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::Genesis {
            root_pubkeys: root_keys(&root, &root_ml),
            next_rotation_digest: ByteArray::from(next_rotation_digest(&root_keys(
                &standby,
                &standby_ml,
            ))),
            kind: PrincipalKind::Human,
            created_at_ms: START,
        },
        signature: Signature::Ed25519([0; 64]),
    };
    genesis.signature = hybrid(&root, &root_ml, &genesis)?;
    let principal = genesis.principal_id()?;

    let mut issue = KeyLogEntry {
        log_seq: 1,
        prev_entry_hash: Some(ByteArray::from(genesis.entry_digest())),
        op: KeyLogOp::DeviceCertIssue {
            device_seq: DEVICE_SEQ,
            device_ed25519: ByteArray::from(device.verification_key().to_bytes()),
            device_ml_dsa_65: None,
            expires_at_ms: START * 2,
        },
        signature: Signature::Ed25519([0; 64]),
    };
    issue.signature = hybrid(&root, &root_ml, &issue)?;
    let log = PrincipalKeyLog::new(vec![genesis, issue])?;
    Ok(Author {
        principal,
        device,
        log,
    })
}

fn hybrid(
    ed: &SigningKey,
    ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    entry: &KeyLogEntry,
) -> Result<Signature, Box<dyn Error>> {
    let digest = entry.signing_digest();
    let context = passband_proto::SignatureContext::KeyLog;
    Ok(Signature::Hybrid {
        ed25519: ed.sign(&signing_message(context, &digest)).to_bytes(),
        ml_dsa_65: ml
            .expanded_key()
            .sign_deterministic(&digest, context.as_str().as_bytes())
            .expect("FIPS 204 context is under 255 bytes")
            .encode()
            .to_vec(),
    })
}

impl Author {
    /// Signs any signed object with this author's certified device.
    fn sign<T: SignedObject + ?Sized>(&self, object: &T) -> Result<Signature, Box<dyn Error>> {
        signed(&self.device, &object.signing_message())
    }
}

struct Room<'a> {
    cache: &'a mut SpaceCache,
    space: SpaceId,
    tail: Option<NodeId>,
    index: u8,
}

impl Room<'_> {
    fn append(
        &mut self,
        signer: &Author,
        kind: NodeKind,
        body: NodePayload,
    ) -> Result<NodeId, Box<dyn Error>> {
        let payload = canonical_cbor(&body);
        self.index += 1;
        let mut envelope = Node {
            version: PROTOCOL_VERSION,
            space_id: self.space,
            parents: self.tail.into_iter().collect(),
            author: signer.principal,
            device_seq: DEVICE_SEQ,
            authored_at_ms: START + i64::from(self.index) * 180_000,
            kind,
            target: None,
            payload_digest: payload_digest(&payload),
            payload_len: u32::try_from(payload.len())?,
            client_nonce: [self.index; 16],
            signature: Signature::Ed25519([0; 64]),
        };
        envelope.signature = signer.sign(&envelope)?;
        let node = WireNode {
            envelope,
            payload: Some(payload),
        };
        let wire = decode_wire_node(&canonical_cbor(&node))?;
        let id = node_id(&wire.envelope);
        let mut verifier = IntakeVerifier::load(self.cache, self.space)?;
        assert_eq!(
            verifier.ingest_node(self.cache, &wire, None)?,
            Ingest::Inserted
        );
        self.tail = Some(id);
        Ok(id)
    }

    fn message(&mut self, signer: &Author, body: &str) -> Result<NodeId, Box<dyn Error>> {
        self.append(
            signer,
            NodeKind::Message,
            NodePayload::Message(MessagePayload {
                body: body.to_owned(),
                quotes: vec![],
                cross_posts: vec![],
                attachments: vec![],
                emote_refs: vec![],
            }),
        )
    }

    fn name_root(
        &mut self,
        signer: &Author,
        root: NodeId,
        slug: &str,
        default_lens: LensKind,
    ) -> Result<(), Box<dyn Error>> {
        let mut bytes = [self.space.0[0]; 16];
        bytes[6] = 0x70;
        bytes[8] = 0x80;
        let topic_id = TopicId::from_bytes(bytes);
        let mut op = SignedNamingOp {
            op_id: ByteArray::from([0; 32]),
            space_id: self.space,
            actor: signer.principal,
            device_seq: DEVICE_SEQ,
            prev_op_id: None,
            authored_at_ms: START + 180_000,
            op: NamingOpKind::CreateTopic {
                topic_id,
                root,
                slug: slug.to_owned(),
                default_lens,
            },
            proposal_ref: None,
            signature: Signature::Ed25519([0; 64]),
        };
        op.op_id = ByteArray::from(op.compute_op_id());
        op.signature = signer.sign(&op)?;
        let mut verifier = IntakeVerifier::load(self.cache, self.space)?;
        assert_eq!(
            verifier.ingest_naming_op(self.cache, &op, None)?,
            Ingest::Inserted
        );
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("usage: native_demo NEW_DATABASE")?,
    );
    if path.exists() {
        return Err("demo generator only writes to a new path".into());
    }
    let mut cache = SpaceCache::open(&path)?;
    // Each author's key log is stored once: a verifier replays it to check the
    // author's device signatures.
    let you = author(1)?;
    let mina = author(2)?;
    let ren = author(3)?;
    let atlas = author(4)?;
    for ident in [&you, &mina, &ren, &atlas] {
        cache.store_principal_key_log(&ident.log)?;
    }

    for (byte, visibility) in [
        (0x31, SpaceVisibility::PublicSigned),
        (0x32, SpaceVisibility::UnlistedAuthGated),
        (0x33, SpaceVisibility::PublicSigned),
    ] {
        let space = SpaceId([byte; 32]);
        cache.register_space(SpaceConfig {
            space_id: space,
            visibility,
        })?;
        // Evidence is per Space for admission; key logs are global to the cache.
        let mut room = Room {
            cache: &mut cache,
            space,
            tail: None,
            index: 0,
        };
        match byte {
            0x31 => {
                let root = room.message(
                    &mina,
                    "This is Field Notes. Leave a trace someone else can follow.",
                )?;
                room.name_root(&mina, root, "field-notes", LensKind::Stream)?;
                room.message(&you, "Can the ferry notes live somewhere easier to find?")?;
                room.message(&mina, "Yes. Keep the café timetable with the route notes, where the next reader will look.")?;
                room.append(
                    &ren,
                    NodeKind::SystemEvent,
                    NodePayload::SystemEvent(SystemEventPayload::Joined {
                        principal: ren.principal,
                    }),
                )?;
                room.message(
                    &ren,
                    "The north route has a smaller waiting room. I can add that to the guide.",
                )?;
                room.message(
                    &atlas,
                    "I found two older notes about the ferry that could go with this one.",
                )?;
            },
            0x32 => {
                let root = room.message(
                    &ren,
                    "This sample room is member-only, but its hub could read its messages.",
                )?;
                room.name_root(&ren, root, "workbench", LensKind::Stream)?;
                room.message(
                    &mina,
                    "Let's keep editorial notes here until they are ready to share.",
                )?;
            },
            _ => {
                let root = room.append(&mina, NodeKind::Post, NodePayload::Post(PostPayload {
                    title: "A quieter way to keep field notes".to_owned(),
                    body: "Put the useful details where the next reader can find them. Keep the conversation attached, even after the guide is finished.".to_owned(),
                    quotes: vec![], cross_posts: vec![], attachments: vec![], emote_refs: vec![],
                    tags: vec![], summary: None, source_commits: vec![],
                }))?;
                room.name_root(&mina, root, "reading-room", LensKind::Board)?;
            },
        }
    }
    // Closing the only SQLite connection checkpoints the fixture's WAL.
    Ok(())
}
