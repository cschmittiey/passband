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

pub const SPACE: SpaceId = SpaceId([0x11; 32]);
/// Another member, who wrote the seeded history.
pub const MEMBER: PrincipalId = PrincipalId([0x22; 32]);
/// The principal whose device the MCP server / bridge signs with.
pub const AGENT: PrincipalId = PrincipalId([0x77; 32]);
pub const T0: i64 = 1_800_000_000_000;

/// What the stub Hub saw, in arrival order.
#[derive(Debug, Clone, PartialEq)]
pub enum Sent {
    Post(SignedPost),
    NamingOp(SignedNamingOp),
}

/// A Hub that accepts (or refuses on request) and records.
#[derive(Default)]
pub struct StubHub {
    pub sent: RefCell<Vec<Sent>>,
    pub refuse_posts: RefCell<Option<RefusalCode>>,
    pub refuse_ops: RefCell<Option<RefusalCode>>,
    pub offline: Cell<bool>,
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
            current: StreamCursor { epoch: 1, seq: 0 },
            stream: Vec::new(),
            merge_anchors: Vec::new(),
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

/// A signed-shaped message by `author`.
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
    WireNode {
        envelope: Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: SPACE,
            parents,
            author,
            device_seq: 1,
            authored_at_ms: at_ms,
            kind: NodeKind::Message,
            target: None,
            payload_digest: payload_digest(&payload),
            payload_len: u32::try_from(payload.len()).expect("small"),
            client_nonce: [nonce; 16],
            signature: Signature::Ed25519([nonce; 64]),
        },
        payload: Some(payload),
    }
}

/// A `CreateTopic` naming op, as the Hub's log carries it.
pub fn create_topic(topic_id: TopicId, root: NodeId, at_ms: i64) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: [0_u8; 32].into(),
        space_id: SPACE,
        actor: MEMBER,
        device_seq: 1,
        prev_op_id: None,
        authored_at_ms: at_ms,
        op: NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0x33; 64]),
    };
    record.op_id = record.compute_op_id().into();
    record
}

/// The seeded `general` topic: `a <- b <- c`, by `MEMBER`.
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
    let a = message(MEMBER, vec![], 1, "welcome to general", T0);
    let a_id = node_id(&a.envelope);
    let b = message(
        MEMBER,
        vec![a_id],
        2,
        "a reply about the release",
        T0 + 1_000,
    );
    let b_id = node_id(&b.envelope);
    let c = message(MEMBER, vec![b_id], 3, c_body, T0 + 2_000);
    let c_id = node_id(&c.envelope);
    let cache = core.cache_mut();
    cache.ingest_node(&a).expect("a");
    cache
        .ingest_naming_op(
            &create_topic(general, a_id, T0),
            passband_core::NamingOrder::Recovery,
        )
        .expect("create general");
    cache.ingest_node(&b).expect("b");
    cache.ingest_node(&c).expect("c");
    Seeded {
        topic: general,
        a: a_id,
        b: b_id,
        c: c_id,
    }
}

/// A server signing as `AGENT`, over a fresh in-memory mirror.
pub fn server() -> (McpServer<StubHub>, Arc<TestEnv>) {
    let env = TestEnv::new();
    let server = McpServer::open_in_memory(
        Arc::new(FixedSigner(AGENT)),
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
