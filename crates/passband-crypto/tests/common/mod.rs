//! Shared fixtures for the node-verification tests.
//!
//! Everything here builds real signatures with real key pairs and real key-log
//! records, so a test that passes proves the production path works rather than
//! that a mock was called.

#![allow(dead_code)]

pub mod fixtures;

use std::collections::BTreeMap;

use passband_crypto::{
    AdmissionView, DeviceRecord, DeviceResolver, NodeVerifier, Signature, Signer,
    verify_ed25519_zip215,
};
use passband_proto::{
    Node, NodeId, NodeKind, PrincipalId, SignatureContext, SignedObject, SpaceId, signing_message,
};

/// A principal's keys plus the certified devices a resolver should return.
pub struct Fixture {
    pub principal: PrincipalId,
    pub devices: DeviceTable,
    signing: ed25519_consensus::SigningKey,
    pub device_seq: u32,
}

/// An in-memory [`DeviceResolver`].
#[derive(Default)]
pub struct DeviceTable {
    devices: BTreeMap<(PrincipalId, u32), DeviceRecord>,
}

impl DeviceTable {
    pub fn insert(&mut self, record: DeviceRecord) {
        self.devices
            .insert((record.principal, record.device_seq), record);
    }

    pub fn revoke(&mut self, principal: PrincipalId, device_seq: u32, revoked_at_ms: i64) {
        if let Some(record) = self.devices.get_mut(&(principal, device_seq)) {
            record.revoked_at_ms = Some(revoked_at_ms);
        }
    }
}

impl DeviceResolver for DeviceTable {
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
        self.devices.get(&(*principal, device_seq)).cloned()
    }
}

/// Admits nothing that predates a revocation, like `NoAdmissionEvidence`.
pub struct NoStream;

impl AdmissionView for NoStream {
    fn admitted_before_revocation(
        &self,
        _principal: &PrincipalId,
        _device_seq: u32,
        _authored_at_ms: i64,
    ) -> bool {
        false
    }
}

/// Admits everything that predates a revocation: the "stream evidence" case.
pub struct EverythingAdmitted;

impl AdmissionView for EverythingAdmitted {
    fn admitted_before_revocation(
        &self,
        _principal: &PrincipalId,
        _device_seq: u32,
        _authored_at_ms: i64,
    ) -> bool {
        true
    }
}

impl Fixture {
    /// A human principal with one certified, unexpired device.
    pub fn new(seed: u8) -> Self {
        let signing = ed25519_consensus::SigningKey::from([seed; 32]);
        let principal = PrincipalId::from_bytes([seed.wrapping_add(100); 32]);
        let device_seq = 7;
        let mut devices = DeviceTable::default();
        devices.insert(DeviceRecord {
            principal,
            device_seq,
            signer: Signer {
                ed25519: signing.verification_key().to_bytes(),
                ml_dsa_65: None,
            },
            expires_at_ms: 9_000_000_000_000,
            revoked_at_ms: None,
        });
        Self {
            principal,
            devices,
            signing,
            device_seq,
        }
    }

    pub fn key(&self) -> [u8; 32] {
        self.signing.verification_key().to_bytes()
    }

    /// An unsigned node authored by this fixture.
    pub fn node(&self, authored_at_ms: i64) -> Node {
        Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: SpaceId::from_bytes([0x11; 32]),
            parents: vec![NodeId::from_bytes([0x22; 32])],
            author: self.principal,
            device_seq: self.device_seq,
            authored_at_ms,
            kind: NodeKind::Message,
            target: None,
            payload_digest: [0x33; 32],
            payload_len: 12,
            client_nonce: [0x44; 16],
            // Placeholder: replaced by `sign_node` before any test uses it.
            signature: Signature::Ed25519([0; 64]),
        }
    }

    /// Signs `node` under `context` over its own `NodeId` preimage.
    ///
    /// `context` is a parameter here, and only here, so a test can mint a
    /// signature under the wrong context on purpose. Production code never
    /// chooses a node's context.
    pub fn sign_in(&self, node: &mut Node, context: SignatureContext) {
        let digest: [u8; 32] = node.signing_digest();
        let message = signing_message(context, &digest);
        node.signature = Signature::Ed25519(self.signing.sign(&message).to_bytes());
    }

    /// Signs `node` correctly, under `passband:v1:node`.
    pub fn sign_node(&self, node: &mut Node) {
        self.sign_in(node, SignatureContext::Node);
    }

    /// A signed node at `authored_at_ms`.
    pub fn signed_node(&self, authored_at_ms: i64) -> Node {
        let mut node = self.node(authored_at_ms);
        self.sign_node(&mut node);
        node
    }

    pub fn verifier(&self) -> NodeVerifier<'_> {
        NodeVerifier::new(&self.devices)
    }
}

/// Verifies a raw `ctx || digest` message with the fixture's key.
pub fn assert_signature_matches(
    fixture: &Fixture,
    context: SignatureContext,
    digest: &[u8; 32],
    sig: &Signature,
) {
    let Signature::Ed25519(bytes) = sig else {
        panic!("fixture signatures are Ed25519");
    };
    verify_ed25519_zip215(&fixture.key(), &signing_message(context, digest), bytes)
        .expect("fixture signature must verify over its own message");
}
