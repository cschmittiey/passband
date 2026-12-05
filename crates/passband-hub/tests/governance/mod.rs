// SPDX-License-Identifier: AGPL-3.0-only
//! Shared fixtures for the agent/proposal suites. Every signature is real
//! Ed25519 over the exact preimage `passband-proto` defines.
#![allow(dead_code)]

use std::collections::BTreeMap;

use ed25519_consensus::SigningKey;
use passband_crypto::{DeviceRecord, DeviceResolver, NoAdmissionEvidence, NodeVerifier, Signer};
use passband_dag::{NodeHeader, PostTarget, SpaceState};
use passband_hub::agents::GrantBook;
use passband_hub::prompts::PromptBook;
use passband_hub::proposals::{
    Evidence, ProposalEngine, ProposalError, ProposalOutcome, ProposalRecord, SpacePolicy, Targets,
};
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, Decision, DelegatedAction, DelegationCert,
    DelegationId, DelegationRef, DelegationRevoke, GrantId, LensKind, NamingOpKind, Node, NodeId,
    NodeKind, NodePayload, PROTOCOL_VERSION, PrincipalId, ProposalDecision, ProposalPayload,
    ProposedAction, ProposedActionKind, Signature, SignedNamingOp, SignedObject, SpaceId, TopicId,
    VotePayload, signing_message, wire_node,
};

pub const SPACE: SpaceId = SpaceId([0x5a; 32]);
pub const OTHER_SPACE: SpaceId = SpaceId([0x5b; 32]);
pub const T0: i64 = 1_700_000_000_000;

/// A principal with one certified Ed25519 device (`device_seq` 1).
pub struct Who {
    pub id: PrincipalId,
    key: SigningKey,
}

impl Who {
    pub fn new(seed: u8) -> Self {
        Self {
            id: PrincipalId([seed; 32]),
            key: SigningKey::from([seed.wrapping_mul(7).wrapping_add(3); 32]),
        }
    }

    pub fn with_id(id: PrincipalId, key_seed: [u8; 32]) -> Self {
        Self {
            id,
            key: SigningKey::from(key_seed),
        }
    }

    pub fn device(&self) -> DeviceRecord {
        DeviceRecord {
            principal: self.id,
            device_seq: 1,
            signer: Signer {
                ed25519: self.key.verification_key().to_bytes(),
                ml_dsa_65: None,
            },
            expires_at_ms: 9_000_000_000_000,
            revoked_at_ms: None,
        }
    }

    pub fn sign<T: SignedObject>(&self, object: &T) -> Signature {
        let message = signing_message(T::CONTEXT, &object.signing_digest());
        Signature::Ed25519(self.key.sign(&message).to_bytes())
    }
}

#[derive(Default)]
pub struct Devices(pub BTreeMap<PrincipalId, DeviceRecord>);

impl Devices {
    pub fn add(&mut self, who: &Who) {
        self.0.insert(who.id, who.device());
    }
}

impl DeviceResolver for Devices {
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
        self.0
            .get(principal)
            .filter(|d| d.device_seq == device_seq)
            .cloned()
    }
}

/// A signed node in `space` with `payload` committed by its envelope.
pub fn signed_node(
    author: &Who,
    space: SpaceId,
    target: Option<NodeId>,
    at_ms: i64,
    nonce: u128,
    payload: &NodePayload,
) -> Node {
    let mut envelope = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            parents: vec![],
            author: author.id,
            device_seq: 1,
            authored_at_ms: at_ms,
            kind: payload.kind(),
            target,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: nonce.to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        payload,
    )
    .expect("valid fixture node")
    .envelope;
    envelope.signature = author.sign(&envelope);
    envelope
}

pub fn grant(
    issuer: &Who,
    subject: PrincipalId,
    scope: CapabilityScope,
    caps: &[Capability],
    at_ms: i64,
) -> CapabilityGrant {
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject,
        scope,
        capabilities: caps.iter().copied().collect(),
        issued_by: issuer.id,
        issuer_device_seq: 1,
        issued_at_ms: at_ms,
        expires_at_ms: None,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = issuer.sign(&grant);
    grant
}

pub fn cert(
    delegator: &Who,
    delegate: PrincipalId,
    space: Option<SpaceId>,
    kinds: &[ProposedActionKind],
    expires_at_ms: i64,
) -> DelegationCert {
    let mut cert = DelegationCert {
        cert_id: DelegationId::from_bytes([0; 32]),
        delegator: delegator.id,
        delegator_device_seq: 1,
        delegate,
        space_scope: space,
        allowed_actions: kinds
            .iter()
            .map(|&action_kind| DelegatedAction::Propose { action_kind })
            .collect(),
        issued_at_ms: T0,
        expires_at_ms,
        delegator_signature: Signature::Ed25519([0; 64]),
    };
    cert.cert_id = DelegationId::from_bytes(cert.compute_cert_id());
    cert.delegator_signature = delegator.sign(&cert);
    cert
}

pub fn revoke(delegator: &Who, cert: &DelegationCert, at_ms: i64) -> DelegationRevoke {
    let mut revoke = DelegationRevoke {
        cert_id: cert.cert_id,
        delegator: delegator.id,
        delegator_device_seq: 1,
        revoked_at_ms: at_ms,
        signature: Signature::Ed25519([0; 64]),
    };
    revoke.signature = delegator.sign(&revoke);
    revoke
}

pub fn reference(cert: &DelegationCert) -> DelegationRef {
    DelegationRef {
        cert_id: cert.cert_id,
        delegator: cert.delegator,
    }
}

/// A Proposal node. `proposal_id` is a placeholder: it cannot be filled
/// honestly until #60 lands, and the Hub keys on the envelope `NodeId`.
pub fn proposal(
    author: &Who,
    action: ProposedAction,
    on_behalf_of: Option<DelegationRef>,
    at_ms: i64,
    nonce: u128,
) -> (Node, ProposalPayload) {
    let payload = ProposalPayload {
        proposal_id: NodeId([0; 32]),
        target_space: SPACE,
        summary: "tidy the tangent".into(),
        action,
        on_behalf_of,
        expires_at_ms: None,
    };
    let node = signed_node(
        author,
        SPACE,
        None,
        at_ms,
        nonce,
        &NodePayload::Proposal(payload.clone()),
    );
    (node, payload)
}

pub fn decision(
    approver: &Who,
    proposal: NodeId,
    decision: Decision,
    plan_digest: [u8; 32],
    at_ms: i64,
    nonce: u128,
) -> (Node, ProposalDecision) {
    let payload = ProposalDecision {
        proposal,
        decision,
        plan_digest: plan_digest.into(),
    };
    let node = signed_node(
        approver,
        SPACE,
        None,
        at_ms,
        nonce,
        &NodePayload::ProposalDecision(payload.clone()),
    );
    (node, payload)
}

pub fn vote(
    voter: &Who,
    proposal: NodeId,
    choices: &[u16],
    at_ms: i64,
    nonce: u128,
) -> (Node, VotePayload) {
    let payload = VotePayload {
        choices: choices.to_vec(),
        abstain: false,
    };
    let node = signed_node(
        voter,
        SPACE,
        Some(proposal),
        at_ms,
        nonce,
        &NodePayload::Vote(payload.clone()),
    );
    (node, payload)
}

pub fn naming(actor: &Who, op: NamingOpKind, proposal: NodeId, at_ms: i64) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: SPACE,
        actor: actor.id,
        device_seq: 1,
        prev_op_id: None,
        authored_at_ms: at_ms,
        op,
        proposal_ref: Some(proposal),
        signature: Signature::Ed25519([0; 64]),
    };
    record.op_id = record.compute_op_id().into();
    record.signature = actor.sign(&record);
    record
}

/// A topic `general` holding `a <- b <- c`.
pub struct Graph {
    pub state: SpaceState,
    pub topic: TopicId,
    pub a: NodeId,
    pub b: NodeId,
    pub c: NodeId,
}

pub fn graph() -> Graph {
    let mut state = SpaceState::new();
    let topic = passband_dag::new_topic_id(T0, [1; 10]);
    let (a, b, c) = (NodeId([0xa1; 32]), NodeId([0xb2; 32]), NodeId([0xc3; 32]));
    passband_dag::post(
        &mut state,
        NodeHeader::topology(a, vec![], NodeKind::Message, T0),
        PostTarget::NewTopic {
            topic_id: topic,
            slug: "general".into(),
            default_lens: LensKind::Stream,
        },
    )
    .unwrap();
    for (id, parent, dt) in [(b, a, 1), (c, b, 2)] {
        passband_dag::post(
            &mut state,
            NodeHeader::topology(id, vec![parent], NodeKind::Message, T0 + dt),
            PostTarget::Topic(topic),
        )
        .unwrap();
    }
    Graph {
        state,
        topic,
        a,
        b,
        c,
    }
}

/// Appends a reply under `parent`, which changes what carving `b` takes.
pub fn reply(graph: &mut Graph, id: NodeId, parent: NodeId) {
    passband_dag::post(
        &mut graph.state,
        NodeHeader::topology(id, vec![parent], NodeKind::Message, T0 + 10),
        PostTarget::Topic(graph.topic),
    )
    .unwrap();
}

/// Everything a decision needs, for one space.
pub struct World {
    pub steward: Who,
    pub devices: Devices,
    pub graph: Graph,
    pub prompts: PromptBook,
    pub grants: GrantBook,
    pub engine: ProposalEngine,
    pub certs: Vec<DelegationCert>,
    pub revokes: Vec<DelegationRevoke>,
    /// Stand-in for an ordered stream that vouches every record predates a
    /// revocation (`RuleOneOnly`), instead of the default `NoAdmissionEvidence`.
    pub stream_evidence: bool,
    nonce: u128,
}

impl World {
    pub fn new() -> Self {
        Self::with_policy(SpacePolicy::default())
    }

    pub fn with_policy(policy: SpacePolicy) -> Self {
        let steward = Who::new(1);
        let mut devices = Devices::default();
        devices.add(&steward);
        Self {
            grants: GrantBook::new(SPACE, [steward.id]),
            engine: ProposalEngine::new(SPACE, policy, [steward.id]),
            prompts: PromptBook::new(SPACE, passband_proto::SpaceVisibility::PublicSigned)
                .expect("plaintext space"),
            steward,
            devices,
            graph: graph(),
            certs: vec![],
            revokes: vec![],
            stream_evidence: false,
            nonce: 0,
        }
    }

    pub fn nonce(&mut self) -> u128 {
        self.nonce += 1;
        self.nonce
    }

    /// Registers `who`'s device and grants it `caps` at space scope.
    pub fn member(&mut self, seed: u8, caps: &[Capability]) -> Who {
        let who = Who::new(seed);
        self.devices.add(&who);
        self.give(&who, caps);
        who
    }

    pub fn give(&mut self, who: &Who, caps: &[Capability]) {
        let at = T0 + i64::try_from(self.nonce()).unwrap();
        let grant = grant(
            &self.steward,
            who.id,
            CapabilityScope::Space { id: SPACE },
            caps,
            at,
        );
        self.grants
            .admit(
                grant,
                &self.devices,
                &passband_crypto::NoAdmissionEvidence,
                at,
            )
            .expect("steward grant admits");
    }

    /// Admits at the node's own time, as a prompt Hub would.
    pub fn submit(
        &mut self,
        node: &Node,
        payload: &ProposalPayload,
    ) -> Result<ProposalRecord, ProposalError> {
        self.submit_at(node, payload, node.authored_at_ms)
    }

    pub fn submit_at(
        &mut self,
        node: &Node,
        payload: &ProposalPayload,
        now_ms: i64,
    ) -> Result<ProposalRecord, ProposalError> {
        let verifier = NodeVerifier::new(&self.devices);
        let admission: &dyn passband_crypto::AdmissionView = if self.stream_evidence {
            &passband_crypto::RuleOneOnly
        } else {
            &NoAdmissionEvidence
        };
        let evidence = Evidence {
            nodes: &verifier,
            devices: &self.devices,
            admission,
            certs: &self.certs,
            revokes: &self.revokes,
            now_ms,
        };
        self.engine
            .submit(node, payload, &self.grants, &evidence)
            .cloned()
    }

    pub fn decide(
        &mut self,
        node: &Node,
        decision: &ProposalDecision,
        execution: Option<&SignedNamingOp>,
    ) -> Result<ProposalOutcome, ProposalError> {
        self.decide_at(node, decision, execution, node.authored_at_ms)
    }

    pub fn decide_at(
        &mut self,
        node: &Node,
        decision: &ProposalDecision,
        execution: Option<&SignedNamingOp>,
        now_ms: i64,
    ) -> Result<ProposalOutcome, ProposalError> {
        let verifier = NodeVerifier::new(&self.devices);
        let evidence = Evidence {
            nodes: &verifier,
            devices: &self.devices,
            admission: &NoAdmissionEvidence,
            certs: &self.certs,
            revokes: &self.revokes,
            now_ms,
        };
        let mut targets = Targets {
            graph: &mut self.graph.state,
            prompts: &mut self.prompts,
        };
        self.engine.decide(
            node,
            decision,
            execution,
            &self.grants,
            &evidence,
            &mut targets,
        )
    }

    pub fn vote(&mut self, node: &Node, payload: &VotePayload) -> Result<(), ProposalError> {
        let now_ms = node.authored_at_ms;
        let verifier = NodeVerifier::new(&self.devices);
        let evidence = Evidence {
            nodes: &verifier,
            devices: &self.devices,
            admission: &NoAdmissionEvidence,
            certs: &self.certs,
            revokes: &self.revokes,
            now_ms,
        };
        self.engine.record_vote(node, payload, &evidence)
    }

    /// The digest the approver would have been shown.
    pub fn digest(&self, action: &ProposedAction) -> [u8; 32] {
        passband_hub::proposals::dry_run(&self.graph.state, action)
            .expect("plan exists")
            .plan_digest
    }

    /// Submits `action` from `author`, returning the proposal id.
    pub fn propose(&mut self, author: &Who, action: ProposedAction) -> NodeId {
        let at = T0 + 1_000 + i64::try_from(self.nonce()).unwrap();
        let nonce = self.nonce();
        let (node, payload) = proposal(author, action, None, at, nonce);
        self.submit(&node, &payload).expect("proposal admits").id
    }

    /// Signs and applies a decision at a fresh time.
    pub fn decide_as(
        &mut self,
        approver: &Who,
        proposal: NodeId,
        verdict: Decision,
        digest: [u8; 32],
        execution: Option<&SignedNamingOp>,
    ) -> Result<ProposalOutcome, ProposalError> {
        let at = T0 + 5_000 + i64::try_from(self.nonce()).unwrap();
        let nonce = self.nonce();
        let (node, payload) = decision(approver, proposal, verdict, digest, at, nonce);
        self.decide(&node, &payload, execution)
    }
}
