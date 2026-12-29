// SPDX-License-Identifier: AGPL-3.0-only

//! The authority a live Post needs, for a suite with one fixed author: a
//! governance head seating that author, and their signed Space-scope `Post` grant.

use ed25519_consensus::SigningKey;
use passband_hub::store::{GovernanceChainNode, HubStore};
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, GovernancePayload, GrantId, Node, NodeKind,
    NodePayload, PROTOCOL_VERSION, PrincipalId, Signature, SignedObject, SignedRecord, SpaceId,
    SpaceVisibility, node_id, wire_node,
};

/// Takes one stream position (the grant). The head is not a stream event.
pub async fn allow_posting(
    store: &HubStore,
    space: SpaceId,
    author: PrincipalId,
    device_seq: u32,
    key: &SigningKey,
) {
    let sign = |message: &[u8]| Signature::Ed25519(key.sign(message).to_bytes());
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            author,
            parents: vec![],
            device_seq,
            authored_at_ms: 1_700_000_000_000,
            kind: NodeKind::Governance,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [0x99; 16],
            signature: Signature::Ed25519([0; 64]),
        },
        &NodePayload::Governance(GovernancePayload {
            visibility: SpaceVisibility::PublicSigned,
            steward_threshold: 1,
            stewards: vec![author],
            active_hubs: vec![],
            mirror_hubs: vec![],
            forked_from: None,
        }),
    )
    .unwrap();
    wire.envelope.signature = sign(&wire.envelope.signing_message());
    let head = node_id(&wire.envelope);
    let chain = [GovernanceChainNode {
        wire,
        approvals: vec![],
    }];
    store.store_governance_chain(space, &chain).await.unwrap();
    store.set_governance_head(space, head).await.unwrap();

    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject: author,
        scope: CapabilityScope::Space { id: space },
        capabilities: [Capability::Post].into_iter().collect(),
        issued_by: author,
        issuer_device_seq: device_seq,
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: None,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = sign(&grant.signing_message());
    store
        .append_record(space, &SignedRecord::CapabilityGrant { grant })
        .await
        .unwrap();
}
