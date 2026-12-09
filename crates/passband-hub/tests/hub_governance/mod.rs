// SPDX-License-Identifier: AGPL-3.0-only
//! Real-signature fixtures for the live governance suite (issue #78).
//!
//! Every signature is made over the exact preimage `passband-proto` defines, using its
//! own helpers, so a `dispatch` that verifies a signature is verifying a real one.
//! Nothing here reaches into Hub internals: a test drives frames through
//! `FrameService::dispatch`, exactly as a listener does.
#![allow(dead_code)]

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::admission::{ClaimedDevice, sign_possession};
use passband_hub::hub::LiveHub;
use passband_hub::store::{HubStore, PostPlan, RefChanges, SignatureVerifier, VerifiedNamingOp};
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, DeviceCert, GovernancePayload, GrantId, Hello,
    LensKind, MessagePayload, NamingOpKind, Node, NodeId, NodeKind, NodePayload, PROTOCOL_VERSION,
    PrincipalId, ProposalDecision, ProposalPayload, ProposedAction, Signature, SignatureContext,
    SignedNamingOp, SignedObject, SpaceId, SpaceVisibility, StreamCursor as WireCursor, Topic,
    TopicId, VotePayload, canonical_cbor, node_id, signing_message, wire_node,
};

pub const SPACE: SpaceId = SpaceId([0x78; 32]);
pub const OTHER_SPACE: SpaceId = SpaceId([0x79; 32]);
pub const T0: i64 = 1_700_000_000_000;
/// The device sequence every fixture principal certifies.
pub const DEVICE_SEQ: u32 = 1;
/// The connection binding a possession proof is made against.
pub const EXPORTER: &[u8] = b"exporter-for-the-governance-suite";

pub const ALL: &[Capability] = &[
    Capability::Post,
    Capability::Propose,
    Capability::DecideProposals,
    Capability::NameTopic,
    Capability::MoveRun,
    Capability::RenameTopic,
    Capability::UnnameTopic,
    Capability::UpdatePrompt,
    Capability::ManageCapabilities,
];

/// A principal with one certified Ed25519 device.
#[derive(Clone)]
pub struct Who {
    pub id: PrincipalId,
    key: SigningKey,
}

impl Who {
    /// A principal whose id and key are both derived from `seed`.
    ///
    /// Both derive from one seed so [`key_of`] can rebuild either from an id alone,
    /// which is what lets a fixture hold `PrincipalId`s and still sign for them.
    pub fn new(seed: u8) -> Self {
        Self {
            id: PrincipalId([seed; 32]),
            key: key_of_seed(seed),
        }
    }

    pub fn verify_key(&self) -> [u8; 32] {
        self.key.verification_key().to_bytes()
    }

    pub fn sign<T: SignedObject>(&self, object: &T) -> Signature {
        Signature::Ed25519(
            self.key
                .sign(&signing_message(T::CONTEXT, &object.signing_digest()))
                .to_bytes(),
        )
    }

    /// Signs bytes a helper already framed as a full preimage.
    ///
    /// `sign_possession` hands its closure the complete message (`ctx || digest`), so
    /// re-framing it would sign a different preimage than the Hub checks.
    fn sign_message(&self, message: &[u8]) -> Signature {
        Signature::Ed25519(self.key.sign(message).to_bytes())
    }
}

/// The key a principal's device holds.
fn key_of_seed(seed: u8) -> SigningKey {
    SigningKey::from([seed.wrapping_mul(7).wrapping_add(5); 32])
}

/// The key a `PrincipalId` holds, when it was made by [`Who::new`].
pub fn key_of(principal: PrincipalId) -> SigningKey {
    key_of_seed(principal.0[0])
}

/// A verifier over a set of principals, for the seeding helpers.
///
/// The live path has the Hub's device table; the seeding helpers write straight to the
/// store and need a verifier of their own.
pub struct Verifier<'a>(pub &'a [&'a Who]);

impl SignatureVerifier for Verifier<'_> {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool {
        if device_seq != DEVICE_SEQ || !self.0.iter().any(|who| who.id == principal) {
            return false;
        }
        let Signature::Ed25519(bytes) = signature else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(SignatureContext::from_wire)
        else {
            return false;
        };
        VerificationKey::from(&key_of(principal))
            .verify(&(*bytes).into(), &signing_message(context, digest))
            .is_ok()
    }
}

/// Everything a live governance test needs to drive a Hub.
pub struct World {
    pub steward: Who,
    pub members: Vec<Who>,
    pub graph: Graph,
}

impl World {
    /// A World whose in-memory graph is one topic holding `a <- b <- c`.
    ///
    /// The graph is built from three **really signed** messages, so `a`, `b` and `c`
    /// are their `NodeId`s rather than invented values. That matters: `append_post`
    /// refuses a `CreateTopic` whose `root` is not the node's own id, so a fixture with
    /// fabricated ids could not seed a topic at all.
    pub fn new() -> Self {
        let steward = Who::new(1);
        let graph = graph_from(&steward);
        Self {
            steward,
            members: Vec::new(),
            graph,
        }
    }

    /// Registers a member. The capability set is granted separately, by the steward,
    /// because that grant is itself a thing these tests assert about.
    pub fn member(&mut self, seed: u8) -> Who {
        let who = Who::new(seed);
        self.members.push(who.clone());
        who
    }

    /// One `CapabilityGrant` record, issued by the fixture's steward.
    pub fn grant_record(
        &mut self,
        subject: &Who,
        scope: CapabilityScope,
        caps: &[Capability],
    ) -> CapabilityGrant {
        let issuer = self.steward.clone();
        grant(&issuer, subject.id, scope, caps)
    }

    /// One `CapabilityGrant` record issued by `issuer`.
    pub fn grant_from(
        &mut self,
        issuer: &Who,
        subject: &Who,
        scope: CapabilityScope,
        caps: &[Capability],
    ) -> CapabilityGrant {
        grant(issuer, subject.id, scope, caps)
    }

    /// One `CapabilityGrant` record issued by the fixture's steward, in any scope.
    pub fn grant_record_for(
        &mut self,
        subject: &Who,
        scope: CapabilityScope,
        caps: &[Capability],
    ) -> CapabilityGrant {
        let issuer = self.steward.clone();
        grant(&issuer, subject.id, scope, caps)
    }

    /// A `CapabilityGrant` this fixture's steward issued with an explicit window.
    pub fn grant_with_window(
        &self,
        subject: &Who,
        scope: CapabilityScope,
        caps: &[Capability],
        issued_at_ms: i64,
        expires_at_ms: Option<i64>,
    ) -> CapabilityGrant {
        grant_with_window(
            &self.steward,
            subject.id,
            scope,
            caps,
            issued_at_ms,
            expires_at_ms,
        )
    }

    /// A `Name` op that opens `topic` by carving `tops`.
    pub fn name_op(
        &mut self,
        actor: &Who,
        tops: &[NodeId],
        slug: &str,
        topic: TopicId,
    ) -> SignedNamingOp {
        naming_op(
            actor,
            SPACE,
            NamingOpKind::Name {
                topic_id: topic,
                tops: tops.to_vec(),
                slug: slug.to_owned(),
                default_lens: LensKind::Stream,
            },
            None,
            T0 + 10_000,
        )
    }

    /// The approver's execution op: the proposed `Name`, with `proposal_ref` set.
    pub fn execution_op(
        &mut self,
        approver: &Who,
        tops: &[NodeId],
        slug: &str,
        topic: TopicId,
        proposal: NodeId,
    ) -> SignedNamingOp {
        naming_op(
            approver,
            SPACE,
            NamingOpKind::Name {
                topic_id: topic,
                tops: tops.to_vec(),
                slug: slug.to_owned(),
                default_lens: LensKind::Stream,
            },
            Some(proposal),
            T0 + 10_000,
        )
    }

    /// A direct `Rename` of `topic` to `slug`.
    pub fn rename_op(&mut self, actor: &Who, topic: TopicId, slug: &str) -> SignedNamingOp {
        naming_op(
            actor,
            SPACE,
            NamingOpKind::Rename {
                topic_id: topic,
                slug: slug.to_owned(),
            },
            None,
            T0 + 10_000,
        )
    }

    /// A direct `Move` of the run rooted at `tops` into `dest_topic`.
    pub fn move_op(&mut self, actor: &Who, tops: &[NodeId], dest_topic: TopicId) -> SignedNamingOp {
        naming_op(
            actor,
            SPACE,
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic,
            },
            None,
            T0 + 10_000,
        )
    }

    /// A direct `Unname` of `topic`.
    pub fn unname_op(&mut self, actor: &Who, topic: TopicId) -> SignedNamingOp {
        naming_op(
            actor,
            SPACE,
            NamingOpKind::Unname { topic_id: topic },
            None,
            T0 + 10_000,
        )
    }

    /// A bare `CreateTopic`, the op a `Post` carries with its root.
    ///
    /// Legal in `append_post`, never as a direct frame: admitting one alone would
    /// seat a topic with no root in it.
    pub fn create_topic_op(&mut self, actor: &Who, topic: TopicId, root: NodeId) -> SignedNamingOp {
        naming_op(
            actor,
            SPACE,
            NamingOpKind::CreateTopic {
                topic_id: topic,
                root,
                slug: "fresh".into(),
                default_lens: LensKind::Stream,
            },
            None,
            T0 + 10_000,
        )
    }

    /// A signed `Proposal` node and its payload.
    pub fn proposal_node(
        &mut self,
        author: &Who,
        action: ProposedAction,
        at_ms: i64,
        nonce: u128,
    ) -> (passband_proto::WireNode, ProposalPayload) {
        let payload = ProposalPayload {
            // A placeholder: `proposal_id` sits inside the bytes its own `NodeId`
            // hashes, so no producer can fill it honestly yet (#60). The engine keys on
            // the envelope id, which is what these tests assert against.
            proposal_id: NodeId([0; 32]),
            target_space: SPACE,
            summary: "tidy the tangent".into(),
            action,
            on_behalf_of: None,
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

    /// A signed `ProposalDecision` node.
    pub fn decision_node(
        &mut self,
        approver: &Who,
        proposal: NodeId,
        decision: passband_proto::Decision,
        plan_digest: [u8; 32],
        at_ms: i64,
        nonce: u128,
    ) -> (passband_proto::WireNode, ProposalDecision) {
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

    /// A signed `Vote` annotation.
    pub fn vote_node(
        &mut self,
        voter: &Who,
        proposal: NodeId,
        choices: &[u16],
        at_ms: i64,
        nonce: u128,
    ) -> (passband_proto::WireNode, VotePayload) {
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

    /// The plan digest the approver would have been shown.
    pub fn digest(&self, action: &ProposedAction) -> [u8; 32] {
        passband_hub::proposals::dry_run(&self.graph.state, action)
            .expect("the plan exists")
            .plan_digest
    }

    /// A signed `Hello::Authenticated` for `who` on `space`, bound to [`EXPORTER`].
    ///
    /// Issues a nonce from `hub` first, because the possession proof is over a nonce the
    /// Hub minted for this connection (RFC 003 §2.3 step 1).
    pub fn hello_for(&self, hub: &LiveHub, who: &Who, space: SpaceId) -> Hello {
        self.hello_for_spaces(hub, who, &[space])
    }

    /// A `Hello` declaring a subscription to each Space in `spaces`.
    ///
    /// One nonce and one possession proof cover the whole connection, exactly as a real
    /// client's would.
    pub fn hello_for_spaces(&self, hub: &LiveHub, who: &Who, spaces: &[SpaceId]) -> Hello {
        let nonce = hub.issue_nonce(EXPORTER);
        let signature = sign_possession(&nonce, EXPORTER, |message| who.sign_message(message));
        Hello::Authenticated {
            space_cursors: spaces
                .iter()
                .map(|space| (*space, WireCursor { epoch: 0, seq: 0 }))
                .collect(),
            device_cert: Box::new(DeviceCert {
                principal: who.id,
                device_seq: DEVICE_SEQ,
                device_ed25519: minicbor::bytes::ByteArray::from(who.verify_key()),
                device_ml_dsa_65: None,
                expires_at_ms: i64::MAX,
            }),
            hub_nonce: nonce,
            possession_signature: signature,
            tls_exporter: Some(EXPORTER.to_vec()),
        }
    }

    /// Writes the fixture graph into the store through the Hub's own writers.
    ///
    /// A signed `CreateTopic` for `general` plus two replies, each through
    /// `append_post` with the placement the pure engine derives. Written this way rather
    /// than by hand so the Layer 2 rows a governance test then checks against are ones
    /// the Hub produced.
    pub async fn seed_graph(&self, store: &HubStore) {
        let space = SPACE;
        let verifier = Verifier(&[&self.steward]);
        let root_wire = message(&self.steward, space, vec![], "a root", 1);
        let root_cbor = canonical_cbor(&root_wire);
        let root = passband_hub::store::VerifiedNode::verify(&root_cbor, &verifier)
            .expect("the root verifies");
        let topic = self.graph.topic;
        let create = naming_op(
            &self.steward,
            space,
            NamingOpKind::CreateTopic {
                topic_id: topic,
                root: self.graph.a,
                slug: "general".into(),
                default_lens: LensKind::Stream,
            },
            None,
            T0,
        );
        let signed = VerifiedNamingOp::verify(&canonical_cbor(&create), &verifier)
            .expect("the CreateTopic verifies");
        let refs = RefChanges {
            topics: [(
                topic,
                Some(Topic {
                    topic_id: topic,
                    slug: "general".into(),
                    default_lens: LensKind::Stream,
                    original_origin: self.graph.a,
                    origins: [self.graph.a].into(),
                    leaves: [self.graph.a].into(),
                }),
            )]
            .into(),
            ..Default::default()
        };
        let base = store.space_cursor(space).await.unwrap();
        store
            .append_post(
                space,
                &root,
                PostPlan {
                    base,
                    refs: &refs,
                    create_topic: Some(&signed),
                },
            )
            .await
            .expect("the root and its CreateTopic commit together");

        for (parent, body, nonce) in [(self.graph.a, "b", 2u32), (self.graph.b, "c", 3)] {
            let wire = message(&self.steward, space, vec![parent], body, nonce);
            self.append_verified(store, &wire, vec![parent], T0 + i64::from(nonce), &verifier)
                .await;
        }
    }

    /// Appends one reply through the store, so a test can move the graph.
    pub async fn append_reply(&self, store: &HubStore, parent: NodeId) {
        let verifier = Verifier(&[&self.steward]);
        let wire = message(&self.steward, SPACE, vec![parent], "reply", 90);
        self.append_verified(store, &wire, vec![parent], T0 + 90, &verifier)
            .await;
    }

    async fn append_verified(
        &self,
        store: &HubStore,
        wire: &passband_proto::WireNode,
        parents: Vec<NodeId>,
        at_ms: i64,
        verifier: &Verifier<'_>,
    ) {
        let id = node_id(&wire.envelope);
        let cbor = canonical_cbor(wire);
        let verified =
            passband_hub::store::VerifiedNode::verify(&cbor, verifier).expect("the reply verifies");
        let state = store.space_state(SPACE).await.unwrap();
        let base = store.space_cursor(SPACE).await.unwrap();
        let admission =
            passband_hub::layer2::admit(&state, id, parents, NodeKind::Message, None, at_ms)
                .expect("the engine places it");
        store
            .append_post(
                SPACE,
                &verified,
                PostPlan {
                    base,
                    refs: &admission.refs,
                    create_topic: None,
                },
            )
            .await
            .expect("the reply commits");
    }

    /// Installs a governance head naming `stewards` at `threshold`.
    ///
    /// A `Governance` node is an ordinary signed Layer 1 node; the head pointer is what
    /// makes it the authority a `GrantBook` roots in. The quorum rule itself is
    /// `passband_crypto::verify_governance`'s (RFC 002 §4) and belongs to the seeding
    /// path, so the node is stored and installed here rather than re-verified.
    pub async fn governance_head(
        &self,
        store: &HubStore,
        stewards: &[PrincipalId],
        threshold: u8,
    ) -> NodeId {
        self.governance_head_in(store, SPACE, stewards, threshold)
            .await
    }

    /// A governance node for `space`, installed as that Space's head.
    ///
    /// A record's landing place is resolved from the Spaces a session reads, so a test
    /// about that needs authority in more than one Space.
    pub async fn governance_head_in(
        &self,
        store: &HubStore,
        space: SpaceId,
        stewards: &[PrincipalId],
        threshold: u8,
    ) -> NodeId {
        let payload = GovernancePayload {
            visibility: SpaceVisibility::PublicSigned,
            steward_threshold: threshold,
            stewards: stewards.to_vec(),
            active_hubs: vec![],
            mirror_hubs: vec![],
            forked_from: None,
        };
        let node = signed_node(
            &self.steward,
            space,
            None,
            T0,
            0,
            &NodePayload::Governance(payload),
        );
        let verifier = Verifier(&[&self.steward]);
        let node_cbor = canonical_cbor(&node);
        let verified = passband_hub::store::VerifiedNode::verify(&node_cbor, &verifier)
            .expect("the governance node verifies");
        store
            .append_node(space, &verified)
            .await
            .expect("it stores");
        let id = node_id(&node.envelope);
        store
            .set_governance_head(space, id)
            .await
            .expect("the head installs");
        id
    }
}

/// The crypto device table for a set of fixture principals.
///
/// [`HubStore::load_authority`] takes a `passband_crypto::DeviceResolver` rather than
/// the Hub's `Hello`-projected table, because authority replay resolves the *device
/// rules* (expiry and revocation marks) and not just the keys. A test that rebuilds a
/// Space's authority outside a live session needs one of these.
pub struct FixtureDevices(Vec<Who>);

impl FixtureDevices {
    #[must_use]
    pub fn new(who: impl IntoIterator<Item = Who>) -> Self {
        Self(who.into_iter().collect())
    }
}

impl passband_crypto::DeviceResolver for FixtureDevices {
    fn device(
        &self,
        principal: &PrincipalId,
        device_seq: u32,
    ) -> Option<passband_crypto::DeviceRecord> {
        if device_seq != DEVICE_SEQ {
            return None;
        }
        let who = self.0.iter().find(|who| who.id == *principal)?;
        Some(passband_crypto::DeviceRecord {
            principal: who.id,
            device_seq: DEVICE_SEQ,
            signer: passband_crypto::Signer {
                ed25519: who.verify_key(),
                ml_dsa_65: None,
            },
            expires_at_ms: i64::MAX,
            revoked_at_ms: None,
        })
    }
}

/// A `ClaimedDevice` for `who`, for a Hub's static device table.
pub fn claimed(who: &Who) -> ClaimedDevice {
    ClaimedDevice {
        principal: who.id,
        device_seq: DEVICE_SEQ,
        ed25519: who.verify_key(),
        ml_dsa_65: None,
    }
}

/// A `CapabilityGrant` signed by `issuer`.
pub fn grant(
    issuer: &Who,
    subject: PrincipalId,
    scope: CapabilityScope,
    caps: &[Capability],
) -> CapabilityGrant {
    grant_with_window(issuer, subject, scope, caps, T0, None)
}

/// A `CapabilityGrant` signed by `issuer` with an explicit validity window.
///
/// `issued_at_ms` and `expires_at_ms` are the grant's own fields; whether either
/// matters is the Hub's decision, because a check is judged at the **Hub** clock
/// (RFC 002 §2.5.4, RFC 005 §4). That is why the window is a fixture knob.
pub fn grant_with_window(
    issuer: &Who,
    subject: PrincipalId,
    scope: CapabilityScope,
    caps: &[Capability],
    issued_at_ms: i64,
    expires_at_ms: Option<i64>,
) -> CapabilityGrant {
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject,
        scope,
        capabilities: caps.iter().copied().collect(),
        issued_by: issuer.id,
        issuer_device_seq: DEVICE_SEQ,
        issued_at_ms,
        expires_at_ms,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = issuer.sign(&grant);
    grant
}

/// A `SignedNamingOp` whose actor and signature agree.
pub fn naming_op(
    actor: &Who,
    space: SpaceId,
    op: NamingOpKind,
    proposal_ref: Option<NodeId>,
    at_ms: i64,
) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: space,
        actor: actor.id,
        device_seq: DEVICE_SEQ,
        prev_op_id: None,
        authored_at_ms: at_ms,
        op,
        proposal_ref,
        signature: Signature::Ed25519([0; 64]),
    };
    record.op_id = record.compute_op_id().into();
    record.signature = actor.sign(&record);
    record
}

/// A signed `Message` node in `space`.
pub fn message(
    author: &Who,
    space: SpaceId,
    parents: Vec<NodeId>,
    body: &str,
    nonce: u32,
) -> passband_proto::WireNode {
    let payload = NodePayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    });
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            author: author.id,
            parents,
            device_seq: DEVICE_SEQ,
            authored_at_ms: T0 + i64::from(nonce),
            kind: NodeKind::Message,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: u128::from(nonce).to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid fixture node");
    wire.envelope.signature = author.sign(&wire.envelope);
    wire
}

/// A signed node in `space` with `payload` committed by its envelope.
pub fn signed_node(
    author: &Who,
    space: SpaceId,
    target: Option<NodeId>,
    at_ms: i64,
    nonce: u128,
    payload: &NodePayload,
) -> passband_proto::WireNode {
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            author: author.id,
            parents: vec![],
            device_seq: DEVICE_SEQ,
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
    .expect("valid fixture node");
    wire.envelope.signature = author.sign(&wire.envelope);
    wire
}

/// The fixture's `general` topic and the `a <- b <- c` chain, from real signatures.
///
/// The ids are the `NodeId`s of three messages `author` actually signed, so the graph a
/// test computes a digest against is the graph the store will hold once
/// [`World::seed_graph`] writes it.
pub fn graph_from(author: &Who) -> Graph {
    let topic = TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);
    let a = message_id(author, vec![], "a root", 1);
    let b = message_id(author, vec![a], "b", 2);
    let c = message_id(author, vec![b], "c", 3);
    let mut state = passband_dag::SpaceState::new();
    passband_dag::post(
        &mut state,
        passband_dag::NodeHeader::topology(a, vec![], NodeKind::Message, T0),
        passband_dag::PostTarget::NewTopic {
            topic_id: topic,
            slug: "general".into(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("the root seats");
    for (id, parent) in [(b, a), (c, b)] {
        passband_dag::post(
            &mut state,
            passband_dag::NodeHeader::topology(id, vec![parent], NodeKind::Message, T0 + 1),
            passband_dag::PostTarget::Topic(topic),
        )
        .expect("the reply seats");
    }
    Graph {
        state,
        topic,
        a,
        b,
        c,
    }
}

/// The `NodeId` of the message [`message`] would build.
pub fn message_id(author: &Who, parents: Vec<NodeId>, body: &str, nonce: u32) -> NodeId {
    node_id(&message(author, SPACE, parents, body, nonce).envelope)
}

/// A topic `general` holding `a <- b <- c`.
pub struct Graph {
    pub state: passband_dag::SpaceState,
    pub topic: TopicId,
    pub a: NodeId,
    pub b: NodeId,
    pub c: NodeId,
}

/// A `DelegationCert` from `delegator` to `delegate`, signed by the delegator.
///
/// `cert_id` is derived the way RFC 002 §2.5.5 pins it, so the record a test sends is
/// one a real signer could produce rather than a shape the decoder would reject.
pub fn delegation_cert(
    delegator: &Who,
    delegate: PrincipalId,
    space_scope: Option<SpaceId>,
    issued_at_ms: i64,
    expires_at_ms: i64,
) -> passband_proto::DelegationCert {
    use passband_proto::DelegatedAction;
    let mut cert = passband_proto::DelegationCert {
        cert_id: passband_proto::DelegationId::from_bytes([0; 32]),
        delegator: delegator.id,
        delegator_device_seq: DEVICE_SEQ,
        delegate,
        space_scope,
        allowed_actions: [DelegatedAction::Propose {
            action_kind: passband_proto::ProposedActionKind::NameTopic,
        }]
        .into(),
        issued_at_ms,
        expires_at_ms,
        delegator_signature: Signature::Ed25519([0; 64]),
    };
    cert.cert_id = passband_proto::DelegationId::from_bytes(cert.compute_cert_id());
    cert.delegator_signature = delegator.sign(&cert);
    cert
}

/// A `DelegationRevoke` naming `cert_id`, signed by `delegator`.
pub fn delegation_revoke(
    delegator: &Who,
    cert_id: passband_proto::DelegationId,
    revoked_at_ms: i64,
) -> passband_proto::DelegationRevoke {
    let mut revoke = passband_proto::DelegationRevoke {
        cert_id,
        delegator: delegator.id,
        delegator_device_seq: DEVICE_SEQ,
        revoked_at_ms,
        signature: Signature::Ed25519([0; 64]),
    };
    revoke.signature = delegator.sign(&revoke);
    revoke
}
