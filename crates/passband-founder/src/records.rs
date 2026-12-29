// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The signed objects a founder makes: an identity, the Space's genesis, their own
//! `Post` grant, and posts (RFC 002 §2.5, §4; RFC 005 §2.1; RFC 001 §2, §3.6).

use ed25519_consensus::SigningKey;
use ml_dsa::{Keypair, MlDsa65};
use passband_crypto::{
    GENESIS_SENTINEL, IdentityState, genesis_space_id, replay_key_log, root_commitment,
};
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, DeviceCert, GovernanceApproval,
    GovernancePayload, GrantId, ImportSeed, KeyLogEntry, KeyLogOp, LensKind, MAX_NODE_BYTES,
    MessagePayload, MlDsa65PublicKey, NamingOpKind, Node, NodeId, NodePayload, PROTOCOL_VERSION,
    PrincipalKeyLog, PrincipalKind, RootPubKeys, Signature, SignedNamingOp, SignedObject,
    SignedRecord, SpaceId, SpaceVisibility, TopicId, WireNode, canonical_cbor, node_id, wire_node,
};

use crate::Result;

const DEVICE_SEQ: u32 = 1;
const YEAR_MS: i64 = 365 * 24 * 60 * 60 * 1000;
const UNSIGNED: Signature = Signature::Ed25519([0; 64]);

/// A hybrid root keypair, from its two 32-byte seeds (Ed25519, then ML-DSA-65).
struct Root {
    ed: SigningKey,
    ml: ml_dsa::SigningKey<MlDsa65>,
}

impl Root {
    fn from_seeds(seeds: &[u8; 64]) -> Self {
        let (ed, ml) = seeds.split_at(32);
        Self {
            ed: SigningKey::from(<[u8; 32]>::try_from(ed).expect("the first 32 bytes")),
            ml: ml_dsa::SigningKey::from_seed(ml.try_into().expect("the last 32 bytes")),
        }
    }

    fn public(&self) -> Result<RootPubKeys> {
        Ok(RootPubKeys {
            ed25519: self.ed.verification_key().to_bytes().into(),
            ml_dsa_65: MlDsa65PublicKey::new(self.ml.verifying_key().encode().to_vec())?,
        })
    }

    fn entry(&self, op: KeyLogOp, previous: Option<&KeyLogEntry>) -> Result<KeyLogEntry> {
        let mut entry = KeyLogEntry {
            log_seq: previous.map_or(0, |entry| entry.log_seq + 1),
            prev_entry_hash: previous.map(|entry| entry.entry_digest().into()),
            op,
            signature: UNSIGNED,
        };
        // RFC 002 §2.5.1: Ed25519 signs the context as a message prefix. ML-DSA takes
        // it as the FIPS 204 context parameter instead.
        let ml = self
            .ml
            .expanded_key()
            .sign_deterministic(
                &entry.signing_digest(),
                KeyLogEntry::CONTEXT.as_str().as_bytes(),
            )
            .map_err(|_| "could not sign the key log")?;
        entry.signature = Signature::Hybrid {
            ed25519: self.ed.sign(&entry.signing_message()).to_bytes(),
            ml_dsa_65: ml.encode().to_vec(),
        };
        Ok(entry)
    }
}

/// The founder's device, able to sign.
pub struct Device {
    key: SigningKey,
    cert: DeviceCert,
}

impl Device {
    /// Pairs a device seed with the certificate `identity` holds for it.
    pub fn new(seed: &[u8; 32], identity: &IdentityState) -> Result<Self> {
        let key = SigningKey::from(*seed);
        let cert = identity
            .device(DEVICE_SEQ)
            .map(|device| device.cert().clone())
            .filter(|cert| *cert.device_ed25519 == key.verification_key().to_bytes())
            .ok_or("device.age does not match genesis.cbor")?;
        Ok(Self { key, cert })
    }

    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature::Ed25519(self.key.sign(message).to_bytes())
    }

    fn node(
        &self,
        space_id: SpaceId,
        parents: Vec<NodeId>,
        payload: &NodePayload,
        now_ms: i64,
    ) -> Result<WireNode> {
        let mut wire = wire_node(
            Node {
                version: PROTOCOL_VERSION,
                space_id,
                author: self.cert.principal,
                parents,
                device_seq: DEVICE_SEQ,
                authored_at_ms: now_ms,
                kind: payload.kind(),
                target: None,
                payload_digest: [0; 32],
                payload_len: 0,
                client_nonce: random()?,
                signature: UNSIGNED,
            },
            payload,
        )?;
        wire.envelope.signature = self.sign(&wire.envelope.signing_message());
        Ok(wire)
    }

    pub fn message(
        &self,
        space: SpaceId,
        parents: Vec<NodeId>,
        body: &str,
        now_ms: i64,
    ) -> Result<WireNode> {
        let payload = NodePayload::Message(MessagePayload {
            body: body.to_owned(),
            quotes: vec![],
            cross_posts: vec![],
            attachments: vec![],
            emote_refs: vec![],
        });
        let wire = self.node(space, parents, &payload, now_ms)?;
        if canonical_cbor(&wire).len() > MAX_NODE_BYTES {
            return Err("the message is too long (64 KiB at most)".into());
        }
        Ok(wire)
    }

    /// The op that opens a topic called `slug` with `root` as its first message.
    pub fn create_topic(&self, root: &WireNode, slug: &str) -> Result<SignedNamingOp> {
        let mut op = SignedNamingOp {
            op_id: [0; 32].into(),
            space_id: root.envelope.space_id,
            actor: self.cert.principal,
            device_seq: DEVICE_SEQ,
            prev_op_id: None,
            authored_at_ms: root.envelope.authored_at_ms,
            op: NamingOpKind::CreateTopic {
                topic_id: new_topic_id(root.envelope.authored_at_ms)?,
                root: node_id(&root.envelope),
                slug: slug.to_owned(),
                default_lens: LensKind::Stream,
            },
            proposal_ref: None,
            signature: UNSIGNED,
        };
        op.op_id = op.compute_op_id().into();
        op.signature = self.sign(&op.signing_message());
        Ok(op)
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

/// A UUIDv7 (RFC 9562 §5.7): 48 bits of milliseconds, then random bits.
fn new_topic_id(now_ms: i64) -> Result<TopicId> {
    let mut id: [u8; 16] = random()?;
    id[..6].copy_from_slice(&now_ms.to_be_bytes()[2..]);
    id[6] = 0x70 | (id[6] & 0x0f);
    id[8] = 0x80 | (id[8] & 0x3f);
    Ok(TopicId::from_bytes(id))
}

/// Signs everything a new public Space needs: the registration a Hub operator
/// imports, and the founder's own Space-scope `Post` grant.
///
/// The grant is separate because being a steward does not by itself allow posting
/// (RFC 005 §2.1). The client sends it on its first live session.
pub fn found_space(
    root: &[u8; 64],
    standby: &[u8; 64],
    device: &[u8; 32],
    hub: &str,
    now_ms: i64,
) -> Result<(ImportSeed, SignedRecord)> {
    let root = Root::from_seeds(root);
    let genesis = root.entry(
        KeyLogOp::Genesis {
            root_pubkeys: root.public()?,
            next_rotation_digest: root_commitment(&Root::from_seeds(standby).public()?).into(),
            kind: PrincipalKind::Human,
            created_at_ms: now_ms,
        },
        None,
    )?;
    let enrollment = root.entry(
        KeyLogOp::DeviceCertIssue {
            device_seq: DEVICE_SEQ,
            device_ed25519: SigningKey::from(*device)
                .verification_key()
                .to_bytes()
                .into(),
            device_ml_dsa_65: None,
            expires_at_ms: now_ms + YEAR_MS,
        },
        Some(&genesis),
    )?;
    let log = PrincipalKeyLog::new(vec![genesis, enrollment])?;
    let identity = replay_key_log(&log)?;
    let founder = identity.principal_id();
    let device = Device::new(device, &identity)?;

    let governance = device.node(
        GENESIS_SENTINEL,
        vec![],
        &NodePayload::Governance(GovernancePayload {
            steward_threshold: 1,
            stewards: vec![founder],
            active_hubs: vec![hub.to_owned()],
            mirror_hubs: vec![],
            visibility: SpaceVisibility::PublicSigned,
            forked_from: None,
        }),
        now_ms,
    )?;
    let space = genesis_space_id(&governance.envelope)?;
    // A steward's approval is a signature of its own, never the node's.
    let mut approval = GovernanceApproval {
        governance_node: node_id(&governance.envelope),
        steward: founder,
        device_seq: DEVICE_SEQ,
        signature: UNSIGNED,
    };
    approval.signature = device.sign(&approval.signing_message());

    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject: founder,
        issued_by: founder,
        issuer_device_seq: DEVICE_SEQ,
        issued_at_ms: now_ms,
        expires_at_ms: None,
        scope: CapabilityScope::Space { id: space },
        capabilities: [Capability::Post].into_iter().collect(),
        signature: UNSIGNED,
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = device.sign(&grant.signing_message());

    Ok((
        ImportSeed {
            key_logs: vec![log],
            governance_nodes: vec![governance],
            records: vec![SignedRecord::GovernanceApproval { approval }],
            nodes: vec![],
            naming_ops: vec![],
            blobs: vec![],
        },
        SignedRecord::CapabilityGrant { grant },
    ))
}

/// What a founder's own `genesis.cbor` says: the Space, its Hub, and the identity.
pub fn read_genesis(seed: &ImportSeed) -> Result<(SpaceId, String, IdentityState)> {
    let ([log], [genesis]) = (seed.key_logs.as_slice(), seed.governance_nodes.as_slice()) else {
        return Err("genesis.cbor was not written by this program".into());
    };
    genesis.verify_payload()?;
    let payload = genesis.payload.as_deref().unwrap_or_default();
    let NodePayload::Governance(governance) = passband_proto::canonical_decode(payload)? else {
        return Err("genesis.cbor holds no governance node".into());
    };
    let hub = governance
        .active_hubs
        .first()
        .ok_or("genesis.cbor names no Hub")?;
    Ok((
        genesis_space_id(&genesis.envelope)?,
        hub.clone(),
        replay_key_log(log)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_grant_is_post_alone_for_the_founder_in_their_own_space() {
        let (seed, record) =
            found_space(&[1; 64], &[2; 64], &[3; 32], "https://hub.example", 1000).unwrap();
        let (space, hub, identity) = read_genesis(&seed).unwrap();
        assert_eq!(hub, "https://hub.example");
        let SignedRecord::CapabilityGrant { grant } = record else {
            panic!("not a grant");
        };
        assert_eq!(grant.subject, identity.principal_id());
        assert_eq!(grant.issued_by, identity.principal_id());
        assert_eq!(grant.scope, CapabilityScope::Space { id: space });
        assert_eq!(
            grant.capabilities.iter().copied().collect::<Vec<_>>(),
            [Capability::Post]
        );
    }

    #[test]
    fn the_standby_root_is_the_one_the_key_log_commits_to() {
        let (seed, _) = found_space(&[1; 64], &[2; 64], &[3; 32], "https://h.example", 1).unwrap();
        let (_, _, identity) = read_genesis(&seed).unwrap();
        let standby = Root::from_seeds(&[2; 64]).public().unwrap();
        assert_eq!(identity.next_rotation_digest(), root_commitment(&standby));
    }

    #[test]
    fn a_device_key_from_another_identity_is_refused() {
        let (seed, _) = found_space(&[1; 64], &[2; 64], &[3; 32], "https://h.example", 1).unwrap();
        let (_, _, identity) = read_genesis(&seed).unwrap();
        assert!(Device::new(&[3; 32], &identity).is_ok());
        assert!(Device::new(&[4; 32], &identity).is_err());
    }

    #[test]
    fn topic_ids_are_uuid_v7() {
        assert!(new_topic_id(1_700_000_000_000).unwrap().is_v7());
    }
}
