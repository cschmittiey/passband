//! The quick-prompt bridge: triggers, replies, and that it stays an
//! unprivileged client.

mod common;

use std::cell::RefCell;
use std::sync::Arc;

use common::*;
use passband_core::{Core, Environment, PostTarget};
use passband_mcp::bridge::{
    ALLOWED_CAPABILITIES, Bridge, BridgeConfig, BridgeError, Responder, Trigger, mentions,
};
use passband_proto::{Capability, NodeKind, RuntimeKind, node_id};
use serde_json::{Value, json};

struct Canned(RefCell<Vec<Value>>, Option<&'static str>);

impl Responder for Canned {
    fn respond(&self, request: &Value) -> Result<Option<String>, String> {
        self.0.borrow_mut().push(request.clone());
        Ok(self.1.map(str::to_owned))
    }
}

fn config(extra: &Value) -> Result<BridgeConfig, BridgeError> {
    let mut value = json!({
        "handle": "helper", "prompt": "be kind", "triggers": ["mention", "thread_settle"],
        "settle_ms": 60_000, "spaces": [SPACE.to_hex()], "responder": ["true"]
    });
    for (key, item) in extra.as_object().expect("object") {
        value[key] = item.clone();
    }
    BridgeConfig::from_json(&value)
}

fn core() -> (Core, Arc<TestEnv>) {
    let env = TestEnv::new();
    let core = Core::open_in_memory(Arc::new(FixedSigner(agent_id())), env.clone()).expect("core");
    (core, env)
}

/// Every capability that executes, moderates, edits prompts, invites or
/// administers is refused in a bridge config.
#[test]
fn a_bridge_cannot_request_a_privileged_capability() {
    for cap in Capability::ALL {
        let name = format!("{cap:?}")
            .chars()
            .fold(String::new(), |mut acc, c| {
                if c.is_uppercase() && !acc.is_empty() {
                    acc.push('_');
                }
                acc.push(c.to_ascii_lowercase());
                acc
            });
        let result = config(&json!({ "capabilities": ["post", name] }));
        if ALLOWED_CAPABILITIES.contains(cap) {
            assert!(result.is_ok(), "{name} is allowed: {result:?}");
        } else {
            assert!(
                matches!(result, Err(BridgeError::PrivilegedCapability(c)) if c == *cap),
                "{name} must be refused, got {result:?}"
            );
        }
    }
}

/// The identity a bridge requests is a `QuickPrompt` agent with no admin
/// capability, so the Hub's ordinary capability checks (`REQ-AGT-01`) are all
/// that stand behind its writes.
#[test]
fn the_bridge_identity_holds_no_admin_capability() {
    let cfg = config(&json!({ "capabilities": ["post", "react", "propose"] })).expect("config");
    let meta = cfg.agent_metadata(member_id(), "Helper").expect("metadata");
    assert_eq!(meta.runtime_kind, RuntimeKind::QuickPrompt);
    assert_eq!(meta.operator, member_id());
    for admin in [
        Capability::ManageCapabilities,
        Capability::DecideProposals,
        Capability::Moderate,
        Capability::UpdatePrompt,
        Capability::Invite,
        Capability::NameTopic,
        Capability::MoveRun,
        Capability::RenameTopic,
        Capability::UnnameTopic,
        Capability::Crystallize,
        Capability::ApplyLabel,
    ] {
        assert!(!meta.capabilities_requested.contains(&admin), "{admin:?}");
    }
    assert!(
        meta.capabilities_requested
            .iter()
            .all(|c| ALLOWED_CAPABILITIES.contains(c))
    );
}

#[test]
fn report_is_refused_until_a_report_record_exists() {
    let result = config(&json!({ "triggers": ["on_report"] }));
    assert!(
        matches!(result, Err(BridgeError::TriggerUnavailable("report"))),
        "{result:?}"
    );
}

#[test]
fn malformed_configs_are_refused() {
    assert!(config(&json!({ "triggers": [] })).is_err());
    assert!(config(&json!({ "triggers": ["on_full_moon"] })).is_err());
    assert!(config(&json!({ "handle": "two words" })).is_err());
    assert!(config(&json!({ "responder": [] })).is_err());
    assert!(
        config(&json!({ "capabilities": ["propose"] })).is_err(),
        "needs post"
    );
    let ok = config(&json!({})).expect("defaults");
    assert_eq!(
        ok.triggers,
        [Trigger::Mention, Trigger::ThreadSettle]
            .into_iter()
            .collect()
    );
}

#[test]
fn mention_matching_is_whole_word() {
    assert!(mentions("hey @helper can you look", "helper"));
    assert!(mentions("@Helper?", "helper"));
    assert!(!mentions("hey @helpers", "helper"));
    assert!(!mentions("mail me at x@helper", "helper"));
    assert!(!mentions("helper", "helper"));
}

/// A mention fires once, the reply is an ordinary message parented on the
/// mention, and everything the bridge sent is a plain `Message` node: no
/// naming op, no record, nothing a member's client could not send.
#[test]
fn a_mention_gets_one_reply_through_the_member_write_path() {
    let (mut core, env) = core();
    let seeded = seed(
        &mut core,
        "@helper an old mention, before the bridge started",
    );
    let hub = StubHub::default();
    let responder = Canned(RefCell::new(Vec::new()), Some("happy to help"));
    let mut bridge = Bridge::new(
        config(&json!({ "triggers": ["mention"] })).expect("cfg"),
        agent_id(),
    );

    let primed = bridge
        .poll(&mut core, &hub, &responder, env.now_ms())
        .expect("prime");
    assert!(primed.is_empty(), "history is learned, not answered");

    let ask = message(
        member_id(),
        vec![seeded.c],
        9,
        "@helper what changed?",
        T0 + 5_000,
    );
    let ask_id = node_id(&ask.envelope);
    ingest(&mut core, &ask).expect("mirror");
    let fired = bridge
        .poll(&mut core, &hub, &responder, env.now_ms())
        .expect("poll");
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].trigger, Trigger::Mention);
    assert_eq!(fired[0].reply_parents, vec![ask_id]);
    assert!(fired[0].reply.is_some());

    let posts = hub.posts();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].node.envelope.kind, NodeKind::Message);
    assert_eq!(posts[0].node.envelope.author, agent_id());
    assert_eq!(posts[0].node.envelope.parents, vec![ask_id]);
    assert_eq!(posts[0].target, Some(PostTarget::Topic(seeded.topic)));
    assert!(hub.ops().is_empty(), "a bridge never sends a naming op");

    // Its own reply mentions nobody new; a second poll is quiet.
    let again = bridge
        .poll(&mut core, &hub, &responder, env.now_ms())
        .expect("poll");
    assert!(again.is_empty(), "{again:?}");
    assert_eq!(responder.0.borrow().len(), 1);
}

#[test]
fn the_bridge_does_not_answer_itself() {
    let (mut core, env) = core();
    let seeded = seed(&mut core, "c");
    let hub = StubHub::default();
    let responder = Canned(RefCell::new(Vec::new()), Some("x"));
    let mut bridge = Bridge::new(
        config(&json!({ "triggers": ["mention"] })).expect("cfg"),
        agent_id(),
    );
    bridge
        .poll(&mut core, &hub, &responder, env.now_ms())
        .expect("prime");
    let own = message(
        agent_id(),
        vec![seeded.c],
        9,
        "as @helper I say",
        T0 + 5_000,
    );
    ingest(&mut core, &own).expect("mirror");
    assert!(
        bridge
            .poll(&mut core, &hub, &responder, env.now_ms())
            .expect("poll")
            .is_empty()
    );
}

#[test]
fn a_settled_thread_fires_once() {
    let (mut core, env) = core();
    let seeded = seed(&mut core, "c");
    let hub = StubHub::default();
    let responder = Canned(RefCell::new(Vec::new()), None);
    let mut bridge = Bridge::new(
        config(&json!({ "triggers": ["thread_settle"] })).expect("cfg"),
        agent_id(),
    );
    env.set_now(T0 + 3_000);
    bridge
        .poll(&mut core, &hub, &responder, env.now_ms())
        .expect("prime");

    let late = message(
        member_id(),
        vec![seeded.c],
        9,
        "one more thought",
        T0 + 10_000,
    );
    ingest(&mut core, &late).expect("mirror");
    env.set_now(T0 + 20_000);
    assert!(
        bridge
            .poll(&mut core, &hub, &responder, env.now_ms())
            .expect("poll")
            .is_empty(),
        "not quiet long enough"
    );
    env.set_now(T0 + 10_000 + 60_000);
    let fired = bridge
        .poll(&mut core, &hub, &responder, env.now_ms())
        .expect("poll");
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].trigger, Trigger::ThreadSettle);
    assert_eq!(fired[0].reply_parents, vec![node_id(&late.envelope)]);
    assert_eq!(fired[0].reply, None, "the responder chose silence");
    assert!(hub.posts().is_empty());
    env.set_now(T0 + 500_000);
    assert!(
        bridge
            .poll(&mut core, &hub, &responder, env.now_ms())
            .expect("poll")
            .is_empty()
    );
}

/// A bridge that starts while its Hub is down has learned nothing yet. The history it
/// finds when the Hub comes back is still history.
#[test]
fn a_bridge_that_starts_offline_does_not_answer_the_backlog() {
    let (mut core, env) = core();
    let hub = StubHub::default();
    hub.offline.set(true);
    let responder = Canned(RefCell::new(Vec::new()), Some("x"));
    let mut bridge = Bridge::new(
        config(&json!({ "triggers": ["mention"] })).expect("cfg"),
        agent_id(),
    );
    seed(&mut core, "c");
    let mut poll = |core: &mut Core| {
        bridge
            .poll(core, &hub, &responder, env.now_ms())
            .expect("poll")
    };
    assert!(poll(&mut core).is_empty());

    // Written while the bridge could not see it.
    let parents = core.topic_leaves(SPACE, topic(GENERAL)).expect("leaves");
    let old = message(
        member_id(),
        parents,
        9,
        "@helper are you there?",
        T0 + 5_000,
    );
    ingest(&mut core, &old).expect("mirror");
    hub.offline.set(false);
    assert!(poll(&mut core).is_empty(), "the backlog is not answered");

    let new = message(
        member_id(),
        vec![node_id(&old.envelope)],
        10,
        "@helper now?",
        T0 + 6_000,
    );
    ingest(&mut core, &new).expect("mirror");
    assert_eq!(poll(&mut core).len(), 1);
}

/// A reply that could not be sent goes out on the next pass, whether or not anything
/// new fires.
#[test]
fn a_queued_reply_is_retried_on_the_next_pass() {
    let (mut core, env) = core();
    let seeded = seed(&mut core, "c");
    let hub = StubHub::default();
    let responder = Canned(RefCell::new(Vec::new()), Some("here"));
    let mut bridge = Bridge::new(
        config(&json!({ "triggers": ["mention"] })).expect("cfg"),
        agent_id(),
    );
    let mut poll = |core: &mut Core| {
        bridge
            .poll(core, &hub, &responder, env.now_ms())
            .expect("poll")
    };
    poll(&mut core);
    let ask = message(member_id(), vec![seeded.c], 9, "@helper?", T0 + 5_000);
    ingest(&mut core, &ask).expect("mirror");
    hub.offline.set(true);
    assert_eq!(poll(&mut core).len(), 1);
    assert!(hub.posts().is_empty());

    hub.offline.set(false);
    assert!(poll(&mut core).is_empty(), "nothing new fired");
    assert_eq!(hub.posts().len(), 1);
}

/// What a responder says depends on what strangers write to it, so a reply that cannot
/// be posted must not stop the bridge.
#[test]
fn a_reply_that_is_too_long_is_reported_and_the_bridge_goes_on() {
    struct Rambling;
    impl Responder for Rambling {
        fn respond(&self, _request: &Value) -> Result<Option<String>, String> {
            Ok(Some("x".repeat(passband_proto::MAX_NODE_BYTES)))
        }
    }
    let (mut core, env) = core();
    let seeded = seed(&mut core, "c");
    let hub = StubHub::default();
    let mut bridge = Bridge::new(
        config(&json!({ "triggers": ["mention"] })).expect("cfg"),
        agent_id(),
    );
    bridge
        .poll(&mut core, &hub, &Rambling, env.now_ms())
        .expect("prime");
    let ask = message(member_id(), vec![seeded.c], 9, "@helper go on", T0 + 5_000);
    ingest(&mut core, &ask).expect("mirror");
    let fired = bridge
        .poll(&mut core, &hub, &Rambling, env.now_ms())
        .expect("still running");
    assert_eq!(fired[0].reply, None);
    assert!(fired[0].error.is_some());
}
