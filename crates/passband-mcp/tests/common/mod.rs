#![allow(dead_code)]

//! Fixtures: a stub Hub that records every frame in the order it arrived, a
//! fixed device key, a controllable clock, and a seeded mirror built from real
//! content addresses.

use std::cell::{Cell, RefCell};
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use passband_core::{
    Core, Environment, FrontierReply, FrontierRequest, HubTransport, NodeSigner, SignedPost,
    SpaceConfig, SubmitOutcome, SyncReply, TransportError,
};
use passband_mcp::{GovernanceTransport, McpServer};
use passband_proto::{
    LensKind, MessagePayload, NamingOpKind, Node, NodeId, NodeKind, NodePayload, PrincipalId,
    RefusalCode, Signature, SignedNamingOp, SpaceId, SpaceVisibility, StreamCursor, TopicId,
    WireNode, canonical_cbor, node_id, payload_digest,
};
use serde_json::Value;

pub const SPACE: SpaceId = SpaceId([
    0x95, 0xec, 0xd0, 0x66, 0x4e, 0xfc, 0x5f, 0xdc, 0x05, 0xd0, 0xa7, 0x07, 0xab, 0x59, 0x79, 0xac,
    0x0f, 0xee, 0xdf, 0x2d, 0xb4, 0x2a, 0xb5, 0xc3, 0x46, 0x2b, 0xdc, 0x44, 0x98, 0xd9, 0x53, 0x05,
]);
pub const T0: i64 = 1_800_000_000_000;

/// One fixture principal with a real key log and a certified Ed25519 device
/// (#191: verified intake needs the log to check every frame).
#[derive(Clone)]
pub struct Identity {
    pub principal: PrincipalId,
    pub device_seq: u32,
    device: ed25519_consensus::SigningKey,
    pub log: passband_proto::PrincipalKeyLog,
}

impl Identity {
    /// A genesis + `DeviceCertIssue` chain derived from `seed`; the device key
    /// is `seed + 0x40`, and every entry is hybrid-signed by the root.
    #[must_use]
    pub fn new(seed: u8) -> Self {
        use minicbor::bytes::ByteArray;
        use ml_dsa::Keypair as _;
        use passband_proto::{
            KeyLogEntry, KeyLogOp, PrincipalKeyLog, PrincipalKind, RootPubKeys, Signature,
            SignatureContext, SignedObject, next_rotation_digest, signing_message,
        };

        let root = ed25519_consensus::SigningKey::from([seed; 32]);
        let root_ml = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed; 32].into());
        let standby = ed25519_consensus::SigningKey::from([seed.wrapping_add(0x80); 32]);
        let standby_ml =
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed.wrapping_add(0x80); 32].into());
        let device = ed25519_consensus::SigningKey::from([seed.wrapping_add(0x40); 32]);

        let keys = |ed: &ed25519_consensus::SigningKey,
                    ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>| RootPubKeys {
            ed25519: ByteArray::from(ed.verification_key().to_bytes()),
            ml_dsa_65: passband_proto::MlDsa65PublicKey::new(ml.verifying_key().encode().to_vec())
                .expect("1952-byte key"),
        };
        let sign_hybrid = |entry: &KeyLogEntry| -> Signature {
            let digest = entry.signing_digest();
            let context = SignatureContext::KeyLog;
            Signature::Hybrid {
                ed25519: root.sign(&signing_message(context, &digest)).to_bytes(),
                ml_dsa_65: root_ml
                    .expanded_key()
                    .sign_deterministic(&digest, context.as_str().as_bytes())
                    .expect("short context")
                    .encode()
                    .to_vec(),
            }
        };

        let mut genesis = KeyLogEntry {
            log_seq: 0,
            prev_entry_hash: None,
            op: KeyLogOp::Genesis {
                root_pubkeys: keys(&root, &root_ml),
                next_rotation_digest: ByteArray::from(next_rotation_digest(&keys(
                    &standby,
                    &standby_ml,
                ))),
                kind: PrincipalKind::Human,
                created_at_ms: T0,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        genesis.signature = sign_hybrid(&genesis);
        let principal = genesis.principal_id().expect("genesis principal");

        let mut issue = KeyLogEntry {
            log_seq: 1,
            prev_entry_hash: Some(ByteArray::from(genesis.entry_digest())),
            op: KeyLogOp::DeviceCertIssue {
                device_seq: 1,
                device_ed25519: ByteArray::from(device.verification_key().to_bytes()),
                device_ml_dsa_65: None,
                expires_at_ms: T0 * 2,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        issue.signature = sign_hybrid(&issue);
        let log = PrincipalKeyLog::new(vec![genesis, issue]).expect("valid chain");
        Self {
            principal,
            device_seq: 1,
            device,
            log,
        }
    }

    /// Signs raw message bytes with this identity's certified device.
    #[must_use]
    pub fn sign_message(&self, message: &[u8]) -> Signature {
        Signature::Ed25519(self.device.sign(message).to_bytes())
    }
}

/// Another member, who wrote the seeded history (derived, not literal bytes).
pub fn member() -> Identity {
    Identity::new(0x22)
}

/// The principal whose device the MCP server / bridge signs with.
pub fn agent() -> Identity {
    Identity::new(0x77)
}

/// `member_id()`'s principal id.
pub fn member_id() -> PrincipalId {
    member().principal
}

/// `agent_id()`'s principal id.
pub fn agent_id() -> PrincipalId {
    agent().principal
}

/// Installs both fixture key logs into `core`'s cache, then the fixture
/// authority: the `agent()` principal is the Space's sole steward (its
/// `NodeId`-derived genesis is [`SPACE`]), and it grants both fixture principals
/// every Space-scope capability through the verified `IntakeVerifier` path
/// (#191 review round 1).
pub fn install_identities(core: &Core) {
    let identities = [member(), agent()];
    for identity in &identities {
        core.cache()
            .store_principal_key_log(&identity.log)
            .expect("store key log");
    }
    let steward = agent();
    let payload = passband_proto::GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: 1,
        stewards: vec![steward.principal],
        active_hubs: vec!["https://hub.example".to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    };
    let bytes = canonical_cbor(&NodePayload::Governance(payload.clone()));
    let mut node = Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: SpaceId([0; 32]),
        author: steward.principal,
        parents: vec![],
        device_seq: steward.device_seq,
        authored_at_ms: T0 + 100,
        kind: NodeKind::Governance,
        target: None,
        payload_digest: payload_digest(&bytes),
        payload_len: u32::try_from(bytes.len()).expect("small payload"),
        client_nonce: [0x60; 16],
        signature: Signature::Ed25519([0; 64]),
    };
    node.signature = steward.sign_message(&passband_proto::signing_message(
        passband_proto::SignatureContext::Node,
        &node_id(&node).0,
    ));
    let genesis_id = node_id(&node);
    assert_eq!(
        genesis_id.0, SPACE.0,
        "fixture genesis derives SPACE, got {:?}",
        genesis_id
    );
    let wire = passband_proto::wire_node(node, &NodePayload::Governance(payload))
        .expect("valid governance node");
    let mut approval = passband_proto::GovernanceApproval {
        governance_node: genesis_id,
        steward: steward.principal,
        device_seq: steward.device_seq,
        signature: Signature::Ed25519([0; 64]),
    };
    approval.signature = steward.sign_message(&passband_proto::signing_message(
        passband_proto::SignatureContext::Governance,
        &approval.governance_node.0,
    ));
    let chain = vec![passband_core::GovernanceChainEntry {
        wire,
        approvals: vec![approval],
    }];
    let mut verifier = passband_core::IntakeVerifier::load(core.cache(), SPACE).expect("verifier");
    verifier
        .install_governance_chain(&chain)
        .expect("governance chain verifies");
    for subject in [member().principal, agent().principal] {
        let capabilities: passband_proto::SortedSet<passband_proto::Capability> = [
            passband_proto::Capability::Post,
            passband_proto::Capability::React,
            passband_proto::Capability::NameTopic,
            passband_proto::Capability::MoveRun,
            passband_proto::Capability::RenameTopic,
            passband_proto::Capability::UnnameTopic,
            passband_proto::Capability::Crystallize,
            passband_proto::Capability::ApplyLabel,
            passband_proto::Capability::Moderate,
            passband_proto::Capability::UpdatePrompt,
            passband_proto::Capability::Propose,
            passband_proto::Capability::DecideProposals,
            passband_proto::Capability::Speak,
            passband_proto::Capability::Video,
            passband_proto::Capability::ScreenShare,
            passband_proto::Capability::Invite,
            passband_proto::Capability::ManageCapabilities,
        ]
        .into_iter()
        .collect();
        let mut grant = passband_proto::CapabilityGrant {
            grant_id: passband_proto::GrantId::from_bytes([0; 32]),
            subject,
            scope: passband_proto::CapabilityScope::Space { id: SPACE },
            capabilities,
            issued_by: steward.principal,
            issuer_device_seq: steward.device_seq,
            issued_at_ms: 1,
            expires_at_ms: None,
            signature: Signature::Ed25519([0; 64]),
        };
        grant.grant_id = passband_proto::GrantId::from_bytes(grant.compute_grant_id());
        grant.signature = steward.sign_message(&passband_proto::signing_message(
            passband_proto::SignatureContext::CapabilityGrant,
            &grant.compute_grant_id(),
        ));
        verifier
            .verify_record(
                &passband_proto::SignedRecord::CapabilityGrant { grant },
                None,
            )
            .expect("fixture grant verifies");
    }
    verifier.commit(core.cache()).expect("commit authority");
}

/// Verifies `wire` against `core`'s stored key logs and stores it.
pub fn ingest(
    core: &mut Core,
    wire: &WireNode,
) -> Result<passband_core::Ingest, passband_core::CoreError> {
    let space = wire.envelope.space_id;
    let mut verifier = passband_core::IntakeVerifier::load(core.cache(), space).expect("verifier");
    verifier.ingest_node(core.cache_mut(), wire, None)
}

/// Verifies `op` against `core`'s stored key logs and stores it.
pub fn ingest_op(
    core: &mut Core,
    op: &SignedNamingOp,
) -> Result<passband_core::Ingest, passband_core::CoreError> {
    let space = op.space_id;
    let mut verifier = passband_core::IntakeVerifier::load(core.cache(), space).expect("verifier");
    verifier.ingest_naming_op(core.cache_mut(), op, None)
}

/// What the stub Hub saw, in arrival order.
#[derive(Debug, Clone, PartialEq)]
pub enum Sent {
    Post(SignedPost),
    NamingOp(SignedNamingOp),
}

/// A Hub that accepts (or refuses on request) and records.
pub struct StubHub {
    pub sent: RefCell<Vec<Sent>>,
    pub refuse_posts: RefCell<Option<RefusalCode>>,
    pub refuse_ops: RefCell<Option<RefusalCode>>,
    pub offline: Cell<bool>,
    /// The origin this stub says it dialed (the fixture head's Active Hub).
    pub origin: RefCell<Option<String>>,
    /// The governance head its verdicts report: the fixture genesis by default.
    pub head: RefCell<Option<NodeId>>,
}

impl Default for StubHub {
    fn default() -> Self {
        Self {
            sent: RefCell::new(Vec::new()),
            refuse_posts: RefCell::new(None),
            refuse_ops: RefCell::new(None),
            offline: Cell::new(false),
            origin: RefCell::new(Some("https://hub.example".to_owned())),
            head: RefCell::new(Some(NodeId(SPACE.0))),
        }
    }
}

impl StubHub {
    pub fn posts(&self) -> Vec<SignedPost> {
        self.sent
            .borrow()
            .iter()
            .filter_map(|sent| match sent {
                Sent::Post(post) => Some(post.clone()),
                Sent::NamingOp(_) => None,
            })
            .collect()
    }

    pub fn ops(&self) -> Vec<SignedNamingOp> {
        self.sent
            .borrow()
            .iter()
            .filter_map(|sent| match sent {
                Sent::NamingOp(op) => Some(op.clone()),
                Sent::Post(_) => None,
            })
            .collect()
    }
}

impl HubTransport for StubHub {
    fn origin(&self) -> Option<String> {
        self.origin.borrow().clone()
    }

    fn plan_sync(
        &self,
        _space: SpaceId,
        _cursor: Option<StreamCursor>,
    ) -> Result<SyncReply, TransportError> {
        if self.offline.get() {
            return Err(TransportError::Unavailable("offline".into()));
        }
        Ok(SyncReply::UpToDate)
    }

    fn frontier(
        &self,
        _space: SpaceId,
        _request: &FrontierRequest,
    ) -> Result<FrontierReply, TransportError> {
        Ok(FrontierReply {
            missing_from_client: Vec::new(),
            missing_from_hub: Vec::new(),
            naming_ops: Vec::new(),
            stream: Vec::new(),
            merge_anchors: Vec::new(),
            current: StreamCursor { epoch: 1, seq: 0 },
            records: Vec::new(),
            governance: Vec::new(),
        })
    }

    fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
        if self.offline.get() {
            return Err(TransportError::Unavailable("offline".into()));
        }
        self.sent.borrow_mut().push(Sent::Post(post.clone()));
        if let Some(code) = self.refuse_posts.borrow().clone() {
            return Ok(SubmitOutcome::Refused(code));
        }
        Ok(SubmitOutcome::Accepted {
            node_id: node_id(&post.node.envelope),
            seq: None,
            governance_head: *self.head.borrow(),
        })
    }
}

impl GovernanceTransport for StubHub {
    fn submit_naming_op(&self, op: &SignedNamingOp) -> Result<SubmitOutcome, TransportError> {
        if self.offline.get() {
            return Err(TransportError::Unavailable("offline".into()));
        }
        self.sent.borrow_mut().push(Sent::NamingOp(op.clone()));
        if let Some(code) = self.refuse_ops.borrow().clone() {
            return Ok(SubmitOutcome::Refused(code));
        }
        Ok(SubmitOutcome::Accepted {
            node_id: NodeId(*op.op_id),
            seq: None,
            governance_head: *self.head.borrow(),
        })
    }
}

/// A device key that "signs" with a fixed pattern. `passband-core` stores what
/// a verifier accepted and never checks signatures, so the content addresses
/// are real and the signature bytes are filler.
pub struct FixedSigner(pub PrincipalId);

impl NodeSigner for FixedSigner {
    fn author(&self) -> PrincipalId {
        self.0
    }
    fn device_seq(&self) -> u32 {
        1
    }
    fn sign(&self, _message: &[u8]) -> Result<Signature, String> {
        Ok(Signature::Ed25519([0x5a; 64]))
    }
}

/// A clock tests can move and a nonce counter that never repeats.
pub struct TestEnv {
    pub now: AtomicU64,
    pub counter: AtomicU64,
}

impl TestEnv {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            now: AtomicU64::new(u64::try_from(T0 + 60_000).expect("positive")),
            counter: AtomicU64::new(1),
        })
    }

    pub fn set_now(&self, ms: i64) {
        self.now
            .store(u64::try_from(ms).expect("positive"), Ordering::SeqCst);
    }
}

impl Environment for TestEnv {
    fn now_ms(&self) -> i64 {
        i64::try_from(self.now.load(Ordering::SeqCst)).expect("fits")
    }
    fn nonce(&self) -> [u8; 16] {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let mut nonce = [0xa0; 16];
        nonce[8..].copy_from_slice(&n.to_be_bytes());
        nonce
    }
}

/// A deterministic v7 `TopicId`.
pub fn topic(byte: u8) -> TopicId {
    let mut bytes = [byte; 16];
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    TopicId::from_bytes(bytes)
}

pub const GENERAL: u8 = 0x41;

/// A really-signed message by `author` (must be `member_id()` or `agent_id()`):
/// the signature is produced by that identity's certified device.
pub fn message(
    author: PrincipalId,
    parents: Vec<NodeId>,
    nonce: u8,
    body: &str,
    at_ms: i64,
) -> WireNode {
    let payload = canonical_cbor(&NodePayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: Vec::new(),
        cross_posts: Vec::new(),
        attachments: Vec::new(),
        emote_refs: Vec::new(),
    }));
    let identity = [member(), agent()]
        .into_iter()
        .find(|identity| identity.principal == author)
        .unwrap_or_else(|| panic!("no fixture identity for {author}"));
    let mut envelope = Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: SPACE,
        parents,
        author,
        device_seq: identity.device_seq,
        authored_at_ms: at_ms,
        kind: NodeKind::Message,
        target: None,
        payload_digest: payload_digest(&payload),
        payload_len: u32::try_from(payload.len()).expect("small"),
        client_nonce: [nonce; 16],
        signature: Signature::Ed25519([0; 64]),
    };
    let message = passband_proto::signing_message(
        passband_proto::SignatureContext::Node,
        &node_id(&envelope).0,
    );
    envelope.signature = identity.sign_message(&message);
    WireNode {
        envelope,
        payload: Some(payload),
    }
}

/// A really-signed `CreateTopic` naming op by the fixture member.
pub fn create_topic(topic_id: TopicId, root: NodeId, at_ms: i64) -> SignedNamingOp {
    let identity = member();
    let mut record = SignedNamingOp {
        op_id: [0_u8; 32].into(),
        space_id: SPACE,
        actor: identity.principal,
        device_seq: identity.device_seq,
        prev_op_id: None,
        authored_at_ms: at_ms,
        op: NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    record.op_id = record.compute_op_id().into();
    // `SignedNamingOp::signing_digest()` is `op_id` itself; the device signs
    // `ctx || op_id` (RFC 002 §2.5.1).
    let op_id: [u8; 32] = record.op_id.as_slice().try_into().expect("32-byte op id");
    let message =
        passband_proto::signing_message(passband_proto::SignatureContext::NamingOp, &op_id);
    record.signature = identity.sign_message(&message);
    record
}

/// The seeded `general` topic: `a <- b <- c`, by `member_id()`.
pub struct Seeded {
    pub topic: TopicId,
    pub a: NodeId,
    pub b: NodeId,
    pub c: NodeId,
}

/// Seeds `general` with three messages; `c`'s body is `c_body`.
pub fn seed(core: &mut Core, c_body: &str) -> Seeded {
    core.register_space(SpaceConfig {
        space_id: SPACE,
        visibility: SpaceVisibility::PublicSigned,
    })
    .expect("register");
    let general = topic(GENERAL);
    let a = message(member_id(), vec![], 1, "welcome to general", T0);
    let a_id = node_id(&a.envelope);
    let b = message(
        member_id(),
        vec![a_id],
        2,
        "a reply about the release",
        T0 + 1_000,
    );
    let b_id = node_id(&b.envelope);
    let c = message(member_id(), vec![b_id], 3, c_body, T0 + 2_000);
    let c_id = node_id(&c.envelope);
    install_identities(core);
    ingest(core, &a).expect("a");
    ingest_op(core, &create_topic(general, a_id, T0)).expect("create general");
    ingest(core, &b).expect("b");
    ingest(core, &c).expect("c");
    Seeded {
        topic: general,
        a: a_id,
        b: b_id,
        c: c_id,
    }
}

/// A server signing as `agent_id()`, over a fresh in-memory mirror.
pub fn server() -> (McpServer<StubHub>, Arc<TestEnv>) {
    let env = TestEnv::new();
    let server = McpServer::open_in_memory(
        Arc::new(FixedSigner(agent_id())),
        env.clone(),
        StubHub::default(),
    )
    .expect("open");
    (server, env)
}

/// Feeds `lines` through the stdio loop and returns every reply line, raw.
pub fn drive(server: &mut McpServer<StubHub>, lines: &[String]) -> Vec<String> {
    let input = lines.join("\n") + "\n";
    let mut output = Vec::new();
    server
        .serve(Cursor::new(input.into_bytes()), &mut output)
        .expect("serve");
    String::from_utf8(output)
        .expect("utf-8")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A `tools/call` request line.
pub fn call(id: u64, tool: &str, arguments: &Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": tool, "arguments": arguments }
    })
    .to_string()
}

/// Calls one tool and returns `(structuredContent, isError)`, after checking
/// the response is a well-formed MCP tool result.
pub fn tool(server: &mut McpServer<StubHub>, tool: &str, arguments: &Value) -> (Value, bool) {
    let replies = drive(server, &[call(7, tool, arguments)]);
    assert_eq!(replies.len(), 1, "one request, one reply");
    let reply: Value = serde_json::from_str(&replies[0]).expect("reply is JSON");
    well_formed_tool_result(&reply, 7)
}

/// Asserts the MCP `tools/call` result shape and returns its body.
pub fn well_formed_tool_result(reply: &Value, id: u64) -> (Value, bool) {
    assert_eq!(reply["jsonrpc"], "2.0");
    assert_eq!(reply["id"], id);
    assert!(
        reply.get("error").is_none(),
        "unexpected rpc error: {reply}"
    );
    let result = &reply["result"];
    let content = result["content"].as_array().expect("content array");
    assert_eq!(content.len(), 1);
    assert_eq!(content[0]["type"], "text");
    let text: Value =
        serde_json::from_str(content[0]["text"].as_str().expect("text")).expect("text is JSON");
    assert_eq!(
        text, result["structuredContent"],
        "text and structured agree"
    );
    (
        result["structuredContent"].clone(),
        result["isError"].as_bool().expect("isError"),
    )
}

/// Every string value anywhere in `value`, with its JSON path.
pub fn strings(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(s) => out.push((path.to_owned(), s.clone())),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                strings(item, &format!("{path}[{i}]"), out);
            }
        },
        Value::Object(map) => {
            for (key, item) in map {
                strings(item, &format!("{path}.{key}"), out);
            }
        },
        _ => {},
    }
}
