// SPDX-License-Identifier: AGPL-3.0-only
//! Trust boundary between Tier 1 bytes and the renderer.

use std::collections::BTreeMap;

use passband_crypto::{
    IdentityLookup, IdentityState, NoAdmissionEvidence, NodeVerifier, PriorKeyset, RuleOneOnly,
    authorize_device_at, genesis_space_id, replay_key_log_entries, verify_governance,
    verify_signed_object,
};
use passband_proto::{
    AuthorEvidence, BoardPolicy, EvidenceRef, GovernancePayload, LabelSeverity, LabelTarget,
    NodeId, NodeKind, NodePayload, PolicyAuthority, PrincipalId, SignedLabel, SpaceId, WireNode,
    canonical_decode, decode_wire_node, node_id_from_signed_bytes,
};

pub type Checked<T> = Result<T, String>;

#[derive(Default)]
pub struct Identities(pub BTreeMap<PrincipalId, IdentityState>);

impl IdentityLookup for Identities {
    fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState> {
        self.0.get(principal)
    }
}

// r[impl req-rdr-02+3]
pub fn replay(reference: EvidenceRef, evidence: AuthorEvidence) -> Checked<IdentityState> {
    if evidence.principal != reference.principal || evidence.head_log_seq != reference.head_log_seq
    {
        return Err("Key log does not match its reference".into());
    }
    let state = replay_key_log_entries(&evidence.entries).map_err(|error| error.to_string())?;
    if state.principal_id() != reference.principal || state.head_seq() != reference.head_log_seq {
        return Err("Replayed key log does not match its reference".into());
    }
    Ok(state)
}

pub struct Received {
    pub id: NodeId,
    pub wire: WireNode,
    // Use the exact envelope bytes for signature checks, not a re-encoding.
    envelope_end: usize,
}

impl Received {
    pub fn decode(bytes: &[u8]) -> Checked<Self> {
        let wire = decode_wire_node(bytes).map_err(|error| error.to_string())?;
        let mut decoder = minicbor::Decoder::new(bytes);
        decoder.array().map_err(|error| error.to_string())?;
        // The strict, two-element WireNode starts with a one-byte array head.
        decoder.skip().map_err(|error| error.to_string())?;
        let envelope_end = decoder.position();
        let id = node_id_from_signed_bytes(&bytes[1..envelope_end])
            .map_err(|error| error.to_string())?;
        Ok(Self {
            id,
            wire,
            envelope_end,
        })
    }

    // r[impl req-rdr-03]
    pub fn verify(&self, bytes: &[u8], state: &IdentityState) -> Checked<Option<NodePayload>> {
        // The Tier 1 guest has no ordered admission stream. RFC 008 requires
        // the device rule at the signed record's timestamp, not receipt time.
        NodeVerifier::with_admission(state, &RuleOneOnly)
            .verify_node_bytes(&bytes[1..self.envelope_end])
            .map_err(|error| error.to_string())?;
        let payload = self
            .wire
            .payload
            .as_deref()
            .map(canonical_decode::<NodePayload>)
            .transpose()
            .map_err(|error| error.to_string())?;
        if payload
            .as_ref()
            .is_some_and(|body| body.kind() != self.wire.envelope.kind)
        {
            return Err("Node payload kind disagrees with its envelope".into());
        }
        Ok(payload)
    }
}

// r[impl req-rdr-06+3]
pub fn resolved_labels<'a>(
    id: NodeId,
    labels: impl IntoIterator<Item = (&'a SignedLabel, &'a IdentityState)>,
    now: i64,
) -> Vec<&'a SignedLabel> {
    let mut newest = BTreeMap::<(PrincipalId, &str), &SignedLabel>::new();
    for (label, identity) in labels {
        if label.target != (LabelTarget::Node { id }) || label.is_expired_at(now) {
            continue;
        }
        let Ok(device) = authorize_device_at(
            identity,
            &NoAdmissionEvidence,
            label.labeler,
            label.labeler_device_seq,
            label.issued_at_ms,
        ) else {
            continue;
        };
        if verify_signed_object(&device.signer, label, &label.signature).is_err() {
            continue;
        }
        let key = (label.labeler, label.code.as_str());
        if newest.get(&key).is_none_or(|previous| {
            (previous.issued_at_ms, previous.label_digest())
                < (label.issued_at_ms, label.label_digest())
        }) {
            newest.insert(key, label);
        }
    }
    newest.into_values().filter(|label| !label.neg).collect()
}

pub fn strongest(labels: &[&SignedLabel]) -> Option<LabelSeverity> {
    labels.iter().map(|label| label.severity).max()
}

// r[impl req-rdr-06+3]
pub fn verifies_policy(space: SpaceId, policy: &BoardPolicy, states: &[Identities]) -> bool {
    policy_chain(space, policy, states).is_some()
}

fn policy_chain(space: SpaceId, policy: &BoardPolicy, states: &[Identities]) -> Option<()> {
    let PolicyAuthority::StewardSigned { approvals } = &policy.authority else {
        return None;
    };
    if policy.space != space
        || states.len() != policy.governance_chain.len()
        || &policy.governance_chain.last()?.approvals != approvals
    {
        return None;
    }
    let mut previous = None;
    let mut prior: Option<GovernancePayload> = None;
    for (entry, identities) in policy.governance_chain.iter().zip(states) {
        let record = Received::decode(&entry.wire_node).ok()?;
        let envelope = &record.wire.envelope;
        if envelope.kind != NodeKind::Governance {
            return None;
        }
        if let Some(parent) = previous {
            if envelope.space_id != space || envelope.parents.as_slice() != [parent] {
                return None;
            }
        } else if genesis_space_id(envelope).ok()? != space || record.id.0 != space.0 {
            return None;
        }
        let NodePayload::Governance(payload) = record
            .verify(&entry.wire_node, identities.identity(&envelope.author)?)
            .ok()??
        else {
            return None;
        };
        verify_governance(
            envelope,
            &entry.approvals,
            PriorKeyset::of(prior.as_ref().unwrap_or(&payload)),
            identities,
            &NoAdmissionEvidence,
        )
        .ok()?;
        previous = Some(record.id);
        prior = Some(payload);
    }
    (previous == Some(policy.governance_head)).then_some(())
}
