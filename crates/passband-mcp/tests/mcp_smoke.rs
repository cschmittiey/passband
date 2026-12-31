//! The MCP stdio loop and the seven tools, end to end over a stub Hub.

mod common;

use common::*;
use passband_core::PostTarget;
use passband_proto::{
    Decision, NamingOpKind, NodeKind, NodePayload, ProposalRefusal, ProposedAction, RefusalCode,
    canonical_decode, node_id,
};
use serde_json::{Value, json};

fn payload_of(post: &passband_core::SignedPost) -> NodePayload {
    canonical_decode(post.node.payload.as_deref().expect("body")).expect("NodePayload")
}

/// `list_spaces` → `read_topic` → `post_message` through the stdio framing,
/// with the handshake a real MCP client sends first.
#[test]
fn stdio_smoke_list_read_post() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "the third message");
    let space = SPACE.to_hex();
    let general = seeded.topic.to_hex();

    let lines = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "smoke", "version": "0"}}})
        .to_string(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).to_string(),
        call(3, "list_spaces", &json!({})),
        call(
            4,
            "read_topic",
            &json!({"space_id": space, "topic_id": general}),
        ),
        call(
            5,
            "post_message",
            &json!({"space_id": space, "topic_id": general, "body": "hello from an agent"}),
        ),
        call(
            6,
            "read_topic",
            &json!({"space_id": space, "topic_id": general}),
        ),
    ];
    let replies: Vec<Value> = drive(&mut server, &lines)
        .iter()
        .map(|line| serde_json::from_str(line).expect("every reply line is JSON"))
        .collect();
    // The notification gets no reply; every request gets exactly one, in order.
    let ids: Vec<u64> = replies
        .iter()
        .map(|r| r["id"].as_u64().expect("id"))
        .collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 6]);

    let init = &replies[0]["result"];
    assert_eq!(init["protocolVersion"], "2025-06-18");
    assert_eq!(init["serverInfo"]["name"], "passband-mcp");
    assert!(init["capabilities"]["tools"].is_object());

    let names: Vec<&str> = replies[1]["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| {
            assert!(
                t["inputSchema"]["type"] == "object",
                "every tool has a schema"
            );
            t["name"].as_str().expect("name")
        })
        .collect();
    assert_eq!(
        names,
        [
            "list_spaces",
            "read_topic",
            "post_message",
            "preview_carve",
            "submit_proposal",
            "approve_proposal",
            "search_space"
        ]
    );

    let (spaces, err) = well_formed_tool_result(&replies[2], 3);
    assert!(!err);
    assert_eq!(spaces["spaces"][0]["space_id"], space);
    assert_eq!(spaces["spaces"][0]["visibility"], "public_signed");
    assert_eq!(spaces["spaces"][0]["topics"][0]["topic_id"], general);
    assert_eq!(spaces["spaces"][0]["topics"][0]["slug"], "general");

    let (read, err) = well_formed_tool_result(&replies[3], 4);
    assert!(!err);
    let bodies: Vec<&str> = read["records"]
        .as_array()
        .expect("records")
        .iter()
        .map(|r| r["body_markdown"].as_str().expect("body"))
        .collect();
    assert_eq!(
        bodies,
        [
            "welcome to general",
            "a reply about the release",
            "the third message"
        ]
    );
    assert_eq!(read["records"][2]["node_id"], seeded.c.to_hex());
    assert_eq!(read["records"][2]["author"], member_id().to_hex());

    let (posted, err) = well_formed_tool_result(&replies[4], 5);
    assert!(!err, "{posted}");
    assert_eq!(posted["status"], "accepted");
    // The Hub saw one node, signed by the agent, continuing the topic's exact
    // frontier, with the Layer 2 request naming the topic.
    let posts = server.transport().posts();
    assert_eq!(posts.len(), 1);
    assert_eq!(posted["node_id"], node_id(&posts[0].node.envelope).to_hex());
    assert_eq!(posts[0].node.envelope.author, agent_id());
    assert_eq!(posts[0].node.envelope.parents, vec![seeded.c]);
    assert_eq!(posts[0].target, Some(PostTarget::Topic(seeded.topic)));
    assert!(
        matches!(payload_of(&posts[0]), NodePayload::Message(m) if m.body == "hello from an agent")
    );

    // Acknowledged writes are mirrored, so the next read includes it.
    let (read, _) = well_formed_tool_result(&replies[5], 6);
    let last = read["records"].as_array().expect("records").last().cloned();
    assert_eq!(
        last.expect("a record")["body_markdown"],
        "hello from an agent"
    );
}

#[test]
fn protocol_errors_are_json_rpc_errors() {
    let (mut server, _env) = server();
    let replies: Vec<Value> = drive(
        &mut server,
        &[
            "{not json".to_owned(),
            json!({"jsonrpc": "2.0", "id": 1, "method": "resources/teleport"}).to_string(),
            call(2, "drop_tables", &json!({})),
            json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}).to_string(),
        ],
    )
    .iter()
    .map(|l| serde_json::from_str(l).expect("json"))
    .collect();
    assert_eq!(replies[0]["error"]["code"], -32700);
    assert_eq!(replies[0]["id"], Value::Null);
    assert_eq!(replies[1]["error"]["code"], -32601);
    assert_eq!(replies[2]["error"]["code"], -32602);
    assert_eq!(replies[3]["result"], json!({}));
}

#[test]
fn bad_arguments_are_tool_errors_not_crashes() {
    let (mut server, _env) = server();
    seed(server.core_mut(), "c");
    let (body, err) = tool(&mut server, "read_topic", &json!({"space_id": "zz"}));
    assert!(err);
    assert!(
        body["error"]
            .as_str()
            .expect("message")
            .contains("space_id")
    );
    let (_, err) = tool(
        &mut server,
        "post_message",
        &json!({"space_id": SPACE.to_hex(), "body": "where does this go"}),
    );
    assert!(err, "a post must name or open a topic");
    assert!(server.transport().sent.borrow().is_empty());
}

#[test]
fn post_message_opens_a_new_topic() {
    let (mut server, _env) = server();
    seed(server.core_mut(), "c");
    let (out, err) = tool(
        &mut server,
        "post_message",
        &json!({"space_id": SPACE.to_hex(), "body": "a fresh thread", "new_topic_slug": "ideas"}),
    );
    assert!(!err, "{out}");
    let posts = server.transport().posts();
    assert!(posts[0].node.envelope.parents.is_empty());
    let Some(PostTarget::NewTopic { topic_id, slug, .. }) = posts[0].target.clone() else {
        panic!("a root opening a topic: {:?}", posts[0].target);
    };
    assert_eq!(slug, "ideas");
    assert!(topic_id.is_v7());
    assert_eq!(out["topic_id"], topic_id.to_hex());
}

#[test]
fn hub_refusals_come_back_typed() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    *server.transport().refuse_posts.borrow_mut() = Some(RefusalCode::PermissionDenied {
        capability: passband_proto::Capability::Post,
    });
    let (out, err) = tool(
        &mut server,
        "post_message",
        &json!({"space_id": SPACE.to_hex(), "topic_id": seeded.topic.to_hex(), "body": "hi"}),
    );
    assert!(!err, "a refusal is an outcome, reported in the body");
    assert_eq!(out["status"], "refused");
    assert_eq!(out["refusal"]["code"], "permission_denied");
}

#[test]
fn an_offline_hub_leaves_the_post_queued() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    server.transport().offline.set(true);
    let (out, _) = tool(
        &mut server,
        "post_message",
        &json!({"space_id": SPACE.to_hex(), "topic_id": seeded.topic.to_hex(), "body": "later"}),
    );
    assert_eq!(out["status"], "pending");
    assert!(out["transport_error"].as_str().is_some());
    assert_eq!(server.core().cache().outbox_len().expect("outbox"), 1);
    // A model has to be able to tell an old mirror from a quiet Space.
    let (out, err) = tool(&mut server, "list_spaces", &json!({}));
    assert!(!err, "the mirror still answers");
    assert_eq!(out["not_synced"][0]["space_id"], SPACE.to_hex());

    server.transport().offline.set(false);
    let (out, _) = tool(&mut server, "list_spaces", &json!({}));
    assert_eq!(out.get("not_synced"), None);
}

#[test]
fn preview_carve_runs_the_dag_solver() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let (out, err) = tool(
        &mut server,
        "preview_carve",
        &json!({"space_id": SPACE.to_hex(), "tops": [seeded.b.to_hex()]}),
    );
    assert!(!err);
    assert_eq!(out["plan"]["home"], seeded.topic.to_hex());
    assert_eq!(out["plan"]["run_root"], seeded.b.to_hex());
    let mut expected = vec![seeded.b.to_hex(), seeded.c.to_hex()];
    expected.sort();
    assert_eq!(out["plan"]["nodes"], json!(expected));
    // Carving the whole topic is refused by the same pure function.
    let (out, _) = tool(
        &mut server,
        "preview_carve",
        &json!({"space_id": SPACE.to_hex(), "tops": [seeded.a.to_hex()]}),
    );
    assert!(out["refused"]["code"].is_string(), "{out}");
    assert!(
        server.transport().sent.borrow().is_empty(),
        "preview writes nothing"
    );
}

#[test]
fn search_space_returns_records() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let (out, err) = tool(
        &mut server,
        "search_space",
        &json!({"space_id": SPACE.to_hex(), "query": "release"}),
    );
    assert!(!err);
    let records = out["records"].as_array().expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["node_id"], seeded.b.to_hex());
    assert_eq!(records[0]["untrusted"], true);
    assert!(
        records[0]["snippet"]
            .as_str()
            .expect("snippet")
            .contains("release")
    );
}

/// Submits a `NameTopic` proposal for the `b <- c` run and returns its id.
fn propose_carve(server: &mut passband_mcp::McpServer<StubHub>, seeded: &Seeded) -> String {
    let (out, err) = tool(
        server,
        "submit_proposal",
        &json!({
            "space_id": SPACE.to_hex(),
            "summary": "carve the release tangent",
            "action": {"kind": "name_topic", "tops": [seeded.b.to_hex()], "slug": "release"}
        }),
    );
    assert!(!err, "{out}");
    assert_eq!(out["status"], "accepted");
    out["node_id"].as_str().expect("id").to_owned()
}

#[test]
fn submit_proposal_sends_a_governance_node() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    let posts = server.transport().posts();
    assert_eq!(posts.len(), 1);
    let node = &posts[0].node.envelope;
    assert_eq!(node.kind, NodeKind::Proposal);
    assert!(node.parents.is_empty() && node.target.is_none() && posts[0].target.is_none());
    assert_eq!(node_id(node).to_hex(), proposal);
    let NodePayload::Proposal(payload) = payload_of(&posts[0]) else {
        panic!("a Proposal payload");
    };
    assert_eq!(payload.target_space, SPACE);
    assert_eq!(payload.on_behalf_of, None);
    assert_eq!(
        payload.action,
        ProposedAction::NameTopic {
            tops: vec![seeded.b],
            slug: "release".into(),
            default_lens: passband_proto::LensKind::Stream
        }
    );
    // Acknowledged, so mirrored: an approver can find its action locally.
    let id = passband_proto::NodeId::from_hex(&proposal).expect("hex");
    assert!(
        server
            .core()
            .cache()
            .node(SPACE, id)
            .expect("read")
            .is_some()
    );
}

#[test]
fn approve_sends_the_execution_op_before_the_decision() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    server.transport().sent.borrow_mut().clear();
    let landing = topic(0x52);
    let digest = "ab".repeat(32);
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "approve",
                "plan_digest": digest, "topic_id": landing.to_hex()}),
    );
    assert!(!err, "{out}");
    assert_eq!(out["status"], "accepted");
    let sent = server.transport().sent.borrow().clone();
    assert_eq!(sent.len(), 2, "op, then decision");
    let (Sent::NamingOp(op), Sent::Post(decision)) = (&sent[0], &sent[1]) else {
        panic!("the op must precede the decision: {sent:?}");
    };
    let proposal_id = passband_proto::NodeId::from_hex(&proposal).expect("hex");
    // The approver's own op, naming the proposal, equal to the action field
    // for field (RFC 005 §8.5), with the landing id the approver chose.
    assert_eq!(op.actor, agent_id());
    assert_eq!(op.proposal_ref, Some(proposal_id));
    assert_eq!(
        op.op,
        NamingOpKind::Name {
            topic_id: landing,
            tops: vec![seeded.b],
            slug: "release".into(),
            default_lens: passband_proto::LensKind::Stream
        }
    );
    assert_eq!(*op.op_id, op.compute_op_id());
    assert_eq!(out["execution_op_id"], hex(&op.op_id[..]));
    let NodePayload::ProposalDecision(d) = payload_of(decision) else {
        panic!("a decision node");
    };
    assert_eq!(decision.node.envelope.author, agent_id());
    assert_eq!(d.proposal, proposal_id);
    assert_eq!(d.decision, Decision::Approve);
    assert_eq!(*d.plan_digest, [0xab; 32]);
}

#[test]
fn approve_without_a_digest_sends_nothing() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    server.transport().sent.borrow_mut().clear();
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "approve"}),
    );
    assert!(err);
    assert!(out["error"].as_str().expect("msg").contains("plan_digest"));
    assert!(server.transport().sent.borrow().is_empty());
}

#[test]
fn dismiss_sends_only_the_decision() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    server.transport().sent.borrow_mut().clear();
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "dismiss"}),
    );
    assert!(!err, "{out}");
    assert!(
        server.transport().ops().is_empty(),
        "a dismissal executes nothing"
    );
    let posts = server.transport().posts();
    let NodePayload::ProposalDecision(d) = payload_of(&posts[0]) else {
        panic!("decision");
    };
    assert_eq!(d.decision, Decision::Dismiss);
}

#[test]
fn a_refused_execution_op_stops_the_decision() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    server.transport().sent.borrow_mut().clear();
    *server.transport().refuse_ops.borrow_mut() = Some(RefusalCode::PermissionDenied {
        capability: passband_proto::Capability::DecideProposals,
    });
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "approve",
                "plan_digest": "00".repeat(32)}),
    );
    assert!(err);
    assert_eq!(out["refusal"]["code"], "permission_denied");
    assert!(
        server.transport().posts().is_empty(),
        "no decision after a refused op"
    );
}

/// A direct naming-op verdict that names a stale governance head is not an
/// acknowledgement: `approve_proposal` stops before sending the decision
/// (RFC 003 §1.3, §2.3.2, `REQ-SYN-09`).
// r[verify req-syn-09]
#[test]
fn a_stale_head_execution_op_verdict_stops_the_decision() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    server.transport().sent.borrow_mut().clear();
    *server.transport().head.borrow_mut() = Some(passband_proto::NodeId([0xab; 32]));
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "approve",
                "plan_digest": "00".repeat(32)}),
    );
    assert!(err, "{out}");
    let text = out["error"].as_str().expect("msg");
    assert!(
        text.contains("the execution op")
            && text.contains("governance head")
            && text.contains(&SPACE.to_hex()),
        "the refusal names the fence and the verified head: {text}"
    );
    assert!(
        server.transport().posts().is_empty(),
        "no decision after an unfenced op verdict"
    );
}

/// A naming-op verdict naming the newest verified head from an origin the head
/// does not name is refused: the deposed Hub that saw the rotation cannot make
/// `approve_proposal` proceed (RFC 003 §1.3, §2.3.2, `REQ-SYN-09`).
// r[verify req-syn-09]
#[test]
fn a_deposed_origin_execution_op_verdict_stops_the_decision() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    server.transport().sent.borrow_mut().clear();
    // The verdict names the fixture's verified genesis head, but the origin
    // that answered is not the Active Hub that head names.
    *server.transport().origin.borrow_mut() = Some("https://hub2.example".to_owned());
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "approve",
                "plan_digest": "00".repeat(32)}),
    );
    assert!(err, "{out}");
    let text = out["error"].as_str().expect("msg");
    assert!(
        text.contains("the execution op")
            && text.contains("from https://hub2.example")
            && text.contains("not the verified head"),
        "the refusal names the deposed origin and the verified head: {text}"
    );
    assert!(
        server.transport().posts().is_empty(),
        "no decision after a deposed origin's op verdict"
    );
}

#[test]
fn the_hubs_proposal_refusal_is_reported_verbatim() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    *server.transport().refuse_posts.borrow_mut() =
        Some(RefusalCode::Proposal(ProposalRefusal::GraphStale));
    let (out, _) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "approve",
                "plan_digest": "00".repeat(32)}),
    );
    assert_eq!(out["status"], "refused");
    assert_eq!(out["refusal"]["code"], "proposal");
    assert!(
        out["refusal"]["detail"]
            .as_str()
            .expect("detail")
            .contains("GraphStale")
    );
}

#[test]
fn advisory_approval_takes_no_execution_op() {
    let (mut server, _env) = server();
    seed(server.core_mut(), "c");
    let (out, err) = tool(
        &mut server,
        "submit_proposal",
        &json!({"space_id": SPACE.to_hex(), "summary": "spin up a mirror",
                "action": {"kind": "advisory", "title": "mirror", "details_markdown": "please"}}),
    );
    assert!(!err, "{out}");
    let proposal = out["node_id"].as_str().expect("id").to_owned();
    server.transport().sent.borrow_mut().clear();
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "enacted",
                "note": "done", "plan_digest": "00".repeat(32)}),
    );
    assert!(!err, "{out}");
    assert!(server.transport().ops().is_empty());
    assert_eq!(out["execution_op_id"], Value::Null);
}

#[test]
fn approving_an_unsynced_proposal_is_an_error() {
    let (mut server, _env) = server();
    seed(server.core_mut(), "c");
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": "cd".repeat(32),
                "decision": "approve", "plan_digest": "00".repeat(32)}),
    );
    assert!(err);
    assert!(out["error"].as_str().expect("msg").contains("sync"));
    assert!(server.transport().sent.borrow().is_empty());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A 64-byte non-ASCII `plan_digest` must be a tool error, not a panic: `digest`
/// sliced the string by byte index and died on a char boundary, which killed the
/// whole stdio session (a prompt-injected argument could trigger it).
#[test]
fn a_non_ascii_plan_digest_is_refused_without_panicking() {
    let (mut server, _env) = server();
    let seeded = seed(server.core_mut(), "c");
    let proposal = propose_carve(&mut server, &seeded);
    server.transport().sent.borrow_mut().clear();
    // 64 bytes, but 22 chars: cuts across multi-byte codepoints.
    let digest = format!("{}a", "\u{20ac}".repeat(21));
    assert_eq!(digest.len(), 64);
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "approve",
                "plan_digest": digest}),
    );
    assert!(err, "a non-ASCII digest is an error: {out}");
    assert!(out["error"].as_str().expect("msg").contains("plan_digest"));
    assert!(server.transport().sent.borrow().is_empty());
    // `from_str_radix` takes a sign, so `+f` would read as one byte.
    let (out, err) = tool(
        &mut server,
        "approve_proposal",
        &json!({"space_id": SPACE.to_hex(), "proposal_id": proposal, "decision": "approve",
                "plan_digest": "+f".repeat(32)}),
    );
    assert!(err, "a signed digit is not hex: {out}");
    assert!(out["error"].as_str().expect("msg").contains("plan_digest"));
    // The server is still alive and answers a following request.
    let (pong, perr) = tool(&mut server, "list_spaces", &json!({}));
    assert!(!perr, "the server survives: {pong}");
}
