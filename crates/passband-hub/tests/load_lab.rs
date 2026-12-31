// SPDX-License-Identifier: AGPL-3.0-only

//! #232 Load lab: signed agents using a real Hub as their messageboard.
//!
//! A **bounded, deterministic replay** over a disposable loopback Hub and a
//! fresh PostgreSQL database: one real `LiveHub` behind a real TLS listener,
//! real `passband-core` profiles (the engine the apps and MCP server link), and
//! the scripted workload in `docs/load-lab/workload.json`.
//!
//! Every participant is a distinct certified `PrincipalKind::Agent` identity
//! enrolled through the shipped `passband-hub space enroll` path
//! (`passband_hub::enroll::enroll_member`) with its own scoped grants. There
//! are no direct database writes, no shared identity, no operator key on
//! another agent's device, and no paid inference. The room and its first
//! message are a fixture created through the live Hub, and every synthetic
//! body is prefixed `[synthetic]`.
//!
//! See docs/load-lab for limits, measurement boundaries and export instructions.

mod common;
#[path = "load_lab/fixture.rs"]
mod fixture;
mod live_hub;
#[path = "load_lab/workload.rs"]
mod workload;
use fixture::{Agent, Hub, agent_identity, enroll};
use workload::{AgentSpec, RootKind, TurnKind, Workload, parse_workload};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::seed::{GovernanceSeed, Identity};
use passband_core::net::{HubConfig, HubSession};
use passband_core::{
    Core, Draft, EntryStatus, Environment, FlushReport, PostTarget, SpaceConfig, SyncResult,
    TimelineEntry,
};
use passband_crypto::PrincipalKind;
use passband_hub::fanout::Fanout;
use passband_hub::hub::{LiveConfig, LiveHub};
use passband_hub::server::{HubServer, ServerConfig};
use passband_hub::store::HubStore;
use passband_hub::tls::{HubTls, KeyExchangePolicy};
use passband_hub::version::BuildInfo;
use passband_proto::{
    AgentBadge, AgentMetadata, Capability, CapabilityGrant, CapabilityScope, EmoteRef, Frame,
    GrantId, ImportSeed, LensKind, NamingOpKind, NodeId, NodeKind, NodePayload, PostPayload,
    PrincipalId, ReactionPayload, RefusalCode, RuntimeKind, Signature, SignedObject, SignedRecord,
    SpaceId, SpaceVisibility, TopicId, canonical_cbor, node_id,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use sqlx::PgPool;

const WORKLOAD: &str = include_str!("../../../docs/load-lab/workload.json");

/// A shot clock: the whole lab must finish inside this, so a hung wait fails
/// the test instead of sitting forever.
const WALL_LIMIT: u64 = 120;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

/// Monotonic microseconds since `start`.
fn micros(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// Nearest-rank percentile over sorted microsecond samples.
fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

// ---------------------------------------------------------------------------
// Metrics

struct Delivery {
    turn: u32,
    sender: String,
    topic: String,
    node: NodeId,
    parent: Option<NodeId>,
    /// Micros from send to confirmed at each receiver that was connected.
    receive_us: BTreeMap<String, u64>,
    /// Micros from send to the sender's own acknowledgment.
    ack_us: u64,
}

#[derive(Default)]
struct Metrics {
    deliveries: Vec<Delivery>,
    catch_up: Vec<u64>,
    refusals: Vec<(String, String)>,
    receiver_nodes: BTreeMap<String, usize>,
}

// ---------------------------------------------------------------------------
// The lab

// r[related req-agt-01] Exercises an agent's typed refusal for Post, not proposals.
// r[related req-syn-11] Exercises admitted readers, not cross-Space refusals.
#[sqlx::test(migrations = false)]
async fn load_lab_deterministic_agents_on_a_loopback_hub(pool: PgPool) {
    let workload = parse_workload(&serde_json::from_str(WORKLOAD).unwrap());
    let deadline = workload.limits.wall;
    // Drive the Hub on the test runtime. A synchronous client must not block
    // that runtime, nor hold its shutdown open if the watchdog fires.
    let rt = tokio::runtime::Handle::current();
    let (done, result) = tokio::sync::oneshot::channel();
    let worker = std::thread::spawn(move || {
        run_lab(pool, rt, workload);
        let _ = done.send(());
    });
    let _ = tokio::time::timeout(deadline, result)
        .await
        .expect("load lab deadline exceeded");
    worker.join().unwrap();
}

fn run_lab(pool: PgPool, rt: tokio::runtime::Handle, workload: Workload) {
    let started = Instant::now();
    let store = rt.block_on(common::store(&pool));

    let mut hub = rt.block_on(Hub::start(store.clone(), "127.0.0.1:0".parse().unwrap()));
    let origin = hub.origin();
    let db_before = rt.block_on(db_size(&pool));
    let mut next = Instant::now();
    // Reserve a whole batch at once. A burst can spend its slots together,
    // but the following write must wait for all of them, without catch-up credit.
    let mut budget = |writes| {
        std::thread::sleep(next.saturating_duration_since(Instant::now()));
        let growth = rt.block_on(db_size(&pool)) - db_before;
        workload
            .limits
            .check_pressure(growth, process_cpu_seconds().1);
        next = Instant::now() + workload.limits.interval * writes;
    };
    budget(1);

    // The steward is a human identity that founds the Space. Agents are the
    // enrolled `PrincipalKind::Agent` participants; they never share its key.
    let steward = Identity::new(1);
    let genesis: GovernanceSeed = common::seed::governance_seed_at(&steward, &origin);
    let space = genesis.space;
    let bundle = ImportSeed {
        key_logs: vec![steward.log().clone()],
        governance_nodes: genesis.nodes.clone(),
        records: genesis.approvals.clone(),
        nodes: vec![],
        naming_ops: vec![],
        blobs: vec![],
    };
    let registered = rt
        .block_on(passband_hub::bootstrap::register_space(
            &store,
            &bundle,
            || 0x2323,
        ))
        .unwrap();
    assert_eq!(registered.space, space);

    // Enroll every agent through the operator path (`enroll_member`).
    let agent_identities: Vec<Identity> = workload
        .agents
        .iter()
        .map(|spec| agent_identity(spec, steward.id()))
        .collect();
    for (spec, identity) in workload.agents.iter().zip(&agent_identities) {
        budget(1);
        rt.block_on(enroll(&store, &steward, space, identity, &spec.caps));
        assert!(
            passband_crypto::is_agent(&identity.state),
            "{} must be a PrincipalKind::Agent",
            spec.name
        );
    }

    let ca = hub.ca.clone();
    let mut profiles: Vec<Agent> = workload
        .agents
        .iter()
        .zip(agent_identities)
        .map(|(spec, identity)| {
            Agent::open(identity, &spec.name, space, origin.clone(), ca.clone())
        })
        .collect();
    let observer_index = workload.observer;
    let slow_index = workload.slow_reader;
    let mut metrics = Metrics::default();
    let mut all_written: Vec<NodeId> = Vec::new();

    // ----- Fixture: open the topics and their roots through the live Hub -----
    let mut topic_ids: BTreeMap<String, TopicId> = BTreeMap::new();
    let mut root_ids: BTreeMap<String, NodeId> = BTreeMap::new();
    for (index, topic) in workload.topics.iter().enumerate() {
        budget(1);
        let author = &mut profiles[topic.root_sender];
        author.sync();
        let topic_id = live_hub::topic(index as u8 + 1);
        let draft = match topic.root_kind {
            RootKind::Message => Draft::text(space, vec![], &topic.root_body).with_target_topic(
                PostTarget::NewTopic {
                    topic_id,
                    slug: topic.slug.clone(),
                    default_lens: topic.lens,
                },
            ),
            RootKind::Post => Draft {
                space_id: space,
                kind: NodeKind::Post,
                parents: vec![],
                target: None,
                target_topic: Some(PostTarget::NewTopic {
                    topic_id,
                    slug: topic.slug.clone(),
                    default_lens: topic.lens,
                }),
                payload: canonical_cbor(&NodePayload::Post(PostPayload {
                    body: topic.root_body.clone(),
                    quotes: vec![],
                    cross_posts: vec![],
                    attachments: vec![],
                    emote_refs: vec![],
                    title: topic.root_title.clone().unwrap_or_default(),
                    tags: topic.root_tags.clone(),
                    summary: None,
                    source_commits: vec![],
                })),
            },
        };
        let root_id = author.core.enqueue(draft).unwrap().node_id().unwrap();
        let report = author.flush_outbox();
        assert_eq!(
            report.refused,
            vec![],
            "topic root refused for {}",
            author.name
        );
        assert_eq!(report.acked.len(), 1);
        topic_ids.insert(topic.slug.clone(), topic_id);
        root_ids.insert(topic.slug.clone(), root_id);
        all_written.push(root_id);
    }
    for profile in &mut profiles {
        profile.sync();
    }

    // ----- Scripted turns -----
    let mut turn_nodes: BTreeMap<u32, NodeId> = BTreeMap::new();
    // The slow reader goes offline before the turns, so it misses all of them.
    profiles[slow_index].disconnect();

    for turn in &workload.turns {
        budget(1);
        let topic_id = *topic_ids
            .get(&turn.topic)
            .unwrap_or_else(|| panic!("unknown topic {}", turn.topic));
        let parent_node = if turn.parent == 0 {
            root_ids[&turn.topic]
        } else {
            *turn_nodes
                .get(&turn.parent)
                .unwrap_or_else(|| panic!("turn {} names unknown parent {}", turn.id, turn.parent))
        };
        let sender = &mut profiles[turn.sender];
        sender.sync();
        let parent = sender
            .messages()
            .into_iter()
            .find(|m| m.node_id == parent_node && m.status == EntryStatus::Confirmed)
            .expect("reply needs a delivered parent");
        assert_eq!(sender.home(parent.node_id), Some(topic_id));
        let expected = if turn.parent == 0 {
            &workload
                .topics
                .iter()
                .find(|t| t.slug == turn.topic)
                .unwrap()
                .root_body
        } else {
            &workload
                .turns
                .iter()
                .find(|t| t.id == turn.parent)
                .unwrap()
                .body
        };
        let body = match passband_proto::canonical_decode::<NodePayload>(&parent.payload.unwrap())
            .unwrap()
        {
            NodePayload::Post(post) => post.body,
            NodePayload::Message(message) => message.body,
            _ => panic!("not a delivered thread"),
        };
        assert_eq!(body, *expected, "reply script and received thread diverged");
        let node_id = match &turn.kind {
            TurnKind::Message => sender.enqueue_text(topic_id, vec![parent_node], &turn.body),
            TurnKind::Post { title, tags } => {
                sender.enqueue_post(topic_id, vec![parent_node], title, tags, &turn.body)
            },
        };
        let send_start = Instant::now();
        let report = sender.flush_outbox();
        assert_eq!(report.refused, vec![], "turn {} refused", turn.id);
        assert_eq!(report.acked.len(), 1);
        let ack_us = micros(send_start);
        assert_eq!(report.acked[0].node_id, node_id);
        assert!(turn_nodes.insert(turn.id, node_id).is_none());
        all_written.push(node_id);

        // Each receiver consumes its own change signal and syncs after sender ACK.
        let receive_us: BTreeMap<String, u64> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (index, profile) in profiles.iter_mut().enumerate() {
                if index == slow_index || index == turn.sender {
                    continue;
                }
                handles.push(scope.spawn(move || {
                    if !profile.has_confirmed(node_id) {
                        profile.wait_and_sync(Duration::from_secs(10));
                    }
                    let at = profile.has_confirmed(node_id).then(|| micros(send_start));
                    (profile.name.clone(), at)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter_map(|(name, at)| at.map(|us| (name, us)))
                .collect()
        });
        metrics.deliveries.push(Delivery {
            turn: turn.id,
            sender: profiles[turn.sender].name.clone(),
            topic: turn.topic.clone(),
            node: node_id,
            parent: Some(parent_node),
            receive_us,
            ack_us,
        });
        assert_eq!(
            metrics.deliveries.last().unwrap().receive_us.len(),
            profiles.len() - 2,
            "missing receiver on turn {}",
            turn.id
        );
    }

    // ----- A refusal: an agent without Post must be refused, nothing written -----
    budget(1);
    {
        let refuser_index = workload.refusal.sender;
        let refuser_name = profiles[refuser_index].name.clone();
        let refused_id = {
            let refuser = &mut profiles[refuser_index];
            refuser.sync();
            let topic_id = *topic_ids.get(&workload.refusal.topic).unwrap();
            let parent_node = *turn_nodes.get(&workload.refusal.parent).unwrap();
            // `enqueue` does not check capabilities locally; the Hub refuses on flush.
            let refused_id =
                refuser.enqueue_text(topic_id, vec![parent_node], &workload.refusal.body);
            let report = refuser.flush_outbox();
            assert_eq!(report.acked.len(), 0, "no write may be acknowledged");
            assert_eq!(report.refused.len(), 1, "the write must be refused");
            let (_, code) = &report.refused[0];
            assert!(
                matches!(
                    code,
                    RefusalCode::PermissionDenied {
                        capability: Capability::Post
                    }
                ),
                "expected PermissionDenied{{Post}}, got {code:?}"
            );
            metrics
                .refusals
                .push((refuser.name.clone(), code.code().to_owned()));
            // The refusal is local, the draft stays visible (not resubmitted).
            assert_eq!(refuser.pending_count(), 1);
            refused_id
        };
        for (index, profile) in profiles.iter_mut().enumerate() {
            if index == refuser_index || profile.session.is_none() {
                continue;
            }
            profile.sync();
        }
        assert!(
            profiles
                .iter()
                .enumerate()
                .filter(|(index, p)| *index != refuser_index && p.session.is_some())
                .all(|(_, p)| !p.has_confirmed(refused_id)),
            "a refused write reached no receiver ({refuser_name})"
        );
        // The Hub's stream holds no node with that id.
        let cursor = rt.block_on(hub.store.space_cursor(space)).unwrap();
        let frames = rt
            .block_on(hub.store.frames_between(space, 0, cursor.seq))
            .unwrap();
        assert!(
            frames.iter().all(|(_, f)| match f {
                Frame::Node(w) => node_id(&w.envelope) != refused_id,
                _ => true,
            }),
            "the refused node never entered the Hub stream"
        );
    }

    budget(1);
    {
        let (reactor_index, target_turn) = workload.reaction;
        let target = turn_nodes[&target_turn];
        let reactor = &mut profiles[reactor_index];
        reactor.sync();
        assert!(reactor.has_confirmed(target));
        let react_id = reactor.enqueue_reaction(target, "\u{1f44d}");
        let report = reactor.flush_outbox();
        assert_eq!(report.refused, vec![], "reaction refused");
        assert_eq!(report.acked.len(), 1);
        all_written.push(react_id);
        for (index, profile) in profiles.iter_mut().enumerate() {
            if index == reactor_index || index == slow_index {
                continue;
            }
            if !profile.has_confirmed(react_id) {
                profile.wait_and_sync(Duration::from_secs(10));
            }
            assert!(
                profile.has_confirmed(react_id),
                "reaction did not reach {}",
                profile.name
            );
        }
    }

    // ----- Carve: a tangent moves to a new topic; every receiver sees the home -----
    budget(1);
    let tangent_id = {
        let tops: Vec<NodeId> = workload
            .carve
            .tangent_turns
            .iter()
            .map(|t| turn_nodes[t])
            .collect();
        let tangent_id = live_hub::topic(3);
        {
            let carver = &mut profiles[workload.carve.carver];
            carver.sync();
            let applied = carver
                .core
                .apply_naming_op_via(
                    carver.session.as_ref().unwrap(),
                    space,
                    NamingOpKind::Name {
                        topic_id: tangent_id,
                        tops: tops.clone(),
                        slug: workload.carve.slug.clone(),
                        default_lens: LensKind::Stream,
                    },
                    None,
                )
                .expect("the carver names the tangent");
            assert_eq!(applied.topic, Some(tangent_id));
        }
        for (index, profile) in profiles.iter_mut().enumerate() {
            if index == workload.carve.carver || profile.session.is_none() {
                continue;
            }
            profile.sync();
            for top in &tops {
                assert_eq!(
                    profile.home(*top),
                    Some(tangent_id),
                    "{} sees the moved topic for {top}",
                    profile.name
                );
            }
        }
        tangent_id
    };

    // ----- Slow reader reconnects and catches up; old id sits in the tangent -----
    {
        let catch_start = Instant::now();
        let slow = &mut profiles[slow_index];
        slow.reconnect();
        slow.sync();
        metrics.catch_up.push(micros(catch_start));
        for turn in &workload.turns {
            let id = turn_nodes[&turn.id];
            let count = slow.messages().iter().filter(|m| m.node_id == id).count();
            assert_eq!(count, 1, "slow reader holds turn {} exactly once", turn.id);
        }
        for top in &workload.carve.tangent_turns {
            let id = turn_nodes[top];
            assert_eq!(
                slow.home(id),
                Some(tangent_id),
                "slow reader follows the old id to the tangent"
            );
        }
    }

    // The observer stays connected but defers intake until all burst ACKs.
    let before_burst = profiles[observer_index].core.cache().cursor(space).unwrap();
    assert!(before_burst.is_some());
    // ----- Burst: simultaneous unordered writes correlated by node id -----
    let mut pending = BTreeMap::new();
    for spec in &workload.burst {
        let sender = &mut profiles[spec.sender];
        sender.sync();
        let parent = turn_nodes[&spec.parent];
        assert!(sender.has_confirmed(parent));
        let id = sender.enqueue_text(topic_ids[&spec.topic], vec![parent], &spec.body);
        assert!(pending.insert(spec.sender, id).is_none());
        all_written.push(id);
    }
    budget(pending.len().try_into().unwrap());
    let ready = Barrier::new(pending.len());
    let released = Instant::now();
    let timings = std::thread::scope(|scope| {
        let mut writers = Vec::new();
        for (index, sender) in profiles.iter_mut().enumerate() {
            if let Some(&id) = pending.get(&index) {
                let gate = &ready;
                writers.push(scope.spawn(move || {
                    gate.wait();
                    let start = micros(released);
                    let report = sender.flush_outbox();
                    let end = micros(released);
                    assert!(report.refused.is_empty());
                    assert_eq!(report.acked.len(), 1);
                    assert_eq!(report.acked[0].node_id, id);
                    (id.to_hex(), [start, end])
                }));
            }
        }
        writers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<BTreeMap<_, _>>()
    });
    assert_eq!(
        profiles[observer_index].core.cache().cursor(space).unwrap(),
        before_burst
    );
    let mut observer_catch_up = None;
    for (index, profile) in profiles.iter_mut().enumerate() {
        let resume = Instant::now();
        profile.sync();
        if index == observer_index {
            observer_catch_up = Some(micros(resume));
            assert_ne!(profile.core.cache().cursor(space).unwrap(), before_burst);
        }
        let messages = profile.messages();
        for id in pending.values() {
            assert_eq!(
                messages
                    .iter()
                    .filter(|m| m.node_id == *id && m.status == EntryStatus::Confirmed)
                    .count(),
                1,
                "{} missed a burst write",
                profile.name
            );
        }
    }

    // ----- Hub restart: a queued reply retries exactly once -----
    budget(1);
    {
        // Stop the Hub and drop every session so no one can talk to the dead
        // listener (a Hub process exiting closes its connections).
        rt.block_on(hub.stop());
        for profile in &mut profiles {
            profile.disconnect();
        }
        let sender_index = workload.restart.sender;
        let queued_id = {
            let sender = &mut profiles[sender_index];
            sender.reconnect(); // dials the old origin, which no longer listens
            let topic_id = *topic_ids.get(&workload.restart.topic).unwrap();
            let parent = *turn_nodes.get(&workload.restart.parent).unwrap();
            let id = sender.enqueue_text(topic_id, vec![parent], &workload.restart.body);
            assert_eq!(sender.pending_count(), 1);
            let result = sender.try_flush_outbox();
            assert!(result.is_err(), "flush must fail while the Hub is down");
            assert_eq!(sender.pending_count(), 1, "the draft stays queued");
            id
        };
        rt.block_on(hub.restart());
        // Same TLS identity and origin, new listener and LiveHub.
        budget(1);
        let sender = &mut profiles[sender_index];
        sender.reconnect();
        let report = sender.flush_outbox();
        assert!(report.refused.is_empty());
        assert_eq!(report.acked.len(), 1);
        assert_eq!(report.acked[0].node_id, queued_id);
        assert_eq!(sender.pending_count(), 0);
        all_written.push(queued_id);
        // Every receiver reconnects, sees exactly one copy, and agrees.
        for profile in &mut profiles {
            profile.reconnect();
            profile.sync();
            let count = profile
                .messages()
                .iter()
                .filter(|m| m.node_id == queued_id)
                .count();
            assert_eq!(count, 1, "{} holds the restarted reply once", profile.name);
        }
    }

    // ----- Final agreement: every receiver vs the Hub's own stream -----
    let cursor_end = rt.block_on(hub.store.space_cursor(space)).unwrap();
    let pairs = rt
        .block_on(hub.store.frames_between(space, 0, cursor_end.seq))
        .unwrap();
    let seqs: Vec<u64> = pairs.iter().map(|(s, _)| *s).collect();
    let frames: Vec<Frame> = pairs.iter().map(|(_, f)| f.clone()).collect();

    let mut hub_nodes: BTreeMap<NodeId, passband_proto::WireNode> = BTreeMap::new();
    for frame in &frames {
        if let Frame::Node(wire) = frame {
            assert!(
                hub_nodes
                    .insert(node_id(&wire.envelope), wire.clone())
                    .is_none(),
                "duplicate in Hub stream"
            );
        }
    }
    // Pin the published board workload, not just a topic with the Board lens.
    assert!(
        workload
            .topics
            .iter()
            .any(|t| t.lens == LensKind::Board && t.root_kind == RootKind::Post)
    );
    assert!(
        workload
            .turns
            .iter()
            .any(|t| matches!(t.kind, TurnKind::Post { .. }))
    );
    for spec in &workload.topics {
        if spec.root_kind == RootKind::Post {
            assert_eq!(
                hub_nodes[&root_ids[&spec.slug]].envelope.kind,
                NodeKind::Post
            );
        }
    }
    for turn in &workload.turns {
        if matches!(turn.kind, TurnKind::Post { .. }) {
            assert_eq!(
                hub_nodes[&turn_nodes[&turn.id]].envelope.kind,
                NodeKind::Post
            );
        }
    }
    // Every write the lab expected accepted is in the Hub stream.
    assert_eq!(hub_nodes.len(), all_written.len());
    assert_eq!(
        all_written.iter().collect::<BTreeSet<_>>().len(),
        all_written.len()
    );
    for id in &all_written {
        assert!(
            hub_nodes.contains_key(id),
            "accepted write {id} is not in the Hub stream"
        );
    }

    // Every receiver holds every accepted node once, with matching author,
    // parents and topic home.
    let hub_state = rt.block_on(hub.store.space_state(space)).unwrap();
    let hub_ownership = passband_dag::ownership::resolve(&hub_state);
    for profile in &mut profiles {
        profile.sync();
        let cached = profile.core.cache().nodes(space).unwrap();
        // Equality includes the signed author, ordered parents, kind and payload.
        assert_eq!(cached, hub_nodes, "{} signed nodes", profile.name);
        let ownership = profile.core.cache().ownership(space).unwrap();
        for id in hub_nodes.keys() {
            let expected = hub_ownership
                .home_of(id)
                .expect("every authored node has a home");
            assert_eq!(
                ownership.home_of(id),
                Some(expected),
                "{} home of {id}",
                profile.name
            );
        }
        let count = profile
            .messages()
            .iter()
            .filter(|m| matches!(m.status, EntryStatus::Confirmed))
            .count();
        assert_eq!(
            count,
            hub_nodes.len(),
            "{} holds each accepted node exactly once",
            profile.name
        );
        metrics.receiver_nodes.insert(profile.name.clone(), count);
    }
    // ----- Deterministic replay: rebuild from the finished stream and compare -----
    {
        use passband_core::sync::FrameLog;
        let mut cache = passband_core::SpaceCache::open_in_memory().unwrap();
        cache
            .register_space(SpaceConfig {
                space_id: space,
                visibility: SpaceVisibility::PublicSigned,
            })
            .unwrap();
        let mut verifier = passband_core::IntakeVerifier::load(&cache, space).unwrap();
        for (_, log) in rt.block_on(hub.store.key_logs()).unwrap() {
            verifier.install_key_log(&log).unwrap();
        }
        verifier.commit(&cache).unwrap();
        let chain = rt.block_on(hub.store.governance_chain(space)).unwrap();
        let log = FrameLog {
            space: Some(space),
            frames,
            cursor: Some(passband_proto::StreamCursor {
                epoch: cursor_end.epoch,
                seq: cursor_end.seq,
            }),
            seqs: Some(seqs),
            governance: chain
                .into_iter()
                .map(|node| passband_core::GovernanceChainEntry {
                    wire: node.wire,
                    approvals: node.approvals,
                })
                .collect(),
            merge_anchors: Vec::new(),
        };
        let outcome = passband_core::sync::apply_log(&mut cache, &log)
            .expect("a fresh client accepts the whole finished stream");
        assert_eq!(
            outcome.duplicates, 0,
            "a deterministic replay of distinct nodes has no duplicates: {outcome:?}"
        );
        let state = cache.space_state(space).unwrap();
        let live_state = profiles[observer_index]
            .core
            .cache()
            .space_state(space)
            .unwrap();
        assert_eq!(
            state.topics, live_state.topics,
            "cold replay matches the live topics"
        );
        assert_eq!(
            state.merge_homes, live_state.merge_homes,
            "cold replay matches on merge homes"
        );
        assert_eq!(
            cache.node_homes(space).unwrap(),
            profiles[observer_index]
                .core
                .cache()
                .ownership(space)
                .map(|o| o.home.clone())
                .unwrap(),
            "cold replay places every node in the same topic"
        );
        assert_eq!(cache.nodes(space).unwrap(), hub_nodes);
    }

    // ----- Metrics: loss, duplicates, goodput, percentiles, growth -----
    let db_after = rt.block_on(db_size(&pool));
    let db_growth = db_after - db_before;

    let loss: usize = metrics
        .deliveries
        .iter()
        .map(|d| profiles.len() - 2 - d.receive_us.len())
        .sum();

    // Percentiles of flush-to-confirmed-timeline across all (turn, receiver) samples.
    let mut samples: Vec<u64> = metrics
        .deliveries
        .iter()
        .flat_map(|d| d.receive_us.values().copied())
        .collect();
    samples.sort_unstable();
    let p50 = percentile(&samples, 50.0);
    let p95 = percentile(&samples, 95.0);
    let p99 = percentile(&samples, 99.0);
    let max = samples.last().copied().unwrap_or(0);

    let mut catch = metrics.catch_up.clone();
    catch.sort_unstable();
    let catch_up_p50 = percentile(&catch, 50.0);

    let (cpu_s, rss_kb) = process_cpu_seconds();
    workload.limits.check_pressure(db_growth, rss_kb);
    // `SyncOutcome.duplicates` includes a client's own acknowledged write
    // echoed back in the next delta (it mirrored on ack, then the delta names
    // it again). That is normal, not a delivery duplicate. What must be zero
    // is any node id held twice by a receiver's timeline.
    let own_echo_duplicates: usize = profiles.iter().map(|p| p.seen_duplicates).sum();
    let mut duplicate_deliveries = 0usize;
    for profile in &profiles {
        let mut seen: BTreeMap<NodeId, usize> = BTreeMap::new();
        for m in profile.messages() {
            if matches!(m.status, EntryStatus::Confirmed) {
                *seen.entry(m.node_id).or_default() += 1;
            }
        }
        duplicate_deliveries += seen.values().filter(|n| **n > 1).count();
    }
    let pg_version: String = rt
        .block_on(sqlx::query_scalar("SELECT version()").fetch_one(&pool))
        .unwrap();
    let build = BuildInfo::current();

    // ----- Write the redacted results and raw evidence -----
    let elapsed = started.elapsed().as_secs_f64();
    let accepted_writes = all_written.len();
    let summary = serde_json::json!({
        "workload": "passband-load-lab-v1",
        "mode": "deterministic",
        "scope": "loopback Hub, disposable PostgreSQL, real TLS + passband-core; no paid inference, no external responder",
        "participants": profiles.len(),
        "burst_send_ack_offsets_us": timings,
        "connected_reader_burst_sync_us": observer_catch_up.unwrap(),
        "workload_blake3":blake3::hash(WORKLOAD.as_bytes()).to_hex().to_string(),
        "accepted_writes": accepted_writes,
        "hub_nodes": hub_nodes.len(),
        "board_posts": hub_nodes.values().filter(|wire|wire.envelope.kind==NodeKind::Post).count(),
        "refusals": metrics.refusals.iter().map(|(a, c)| format!("{a}: {c}")).collect::<Vec<_>>(),
        "loss": loss,
        "duplicates": duplicate_deliveries,
        "sync_duplicates_including_own_echo": own_echo_duplicates,
        "goodput_writes_per_second": accepted_writes as f64 / elapsed,
        "delivery_us": {
            "samples": samples.len(),
            "p50": p50,
            "p95": p95,
            "p99": p99,
            "max": max,
            "unit": "microseconds flush-to-confirmed-timeline; includes local scheduling and loopback transport; NOT commit-to-render and NOT WAN latency"
        },
        "catch_up_us": { "samples": catch.len(), "p50": catch_up_p50 },
        "receiver_nodes": metrics.receiver_nodes,
        "db_growth_bytes": db_growth,
        "process_cpu_s": cpu_s,
        "process_rss_kb": rss_kb,
        "process_stats_note": "Hub, harness and all clients share one test process, so CPU/RSS are process-wide, not Hub-only",
        "wall_seconds": elapsed,
        "environment": {
            "passband_version": env!("CARGO_PKG_VERSION"),
            "build_commit": build.commit,
            "postgres": pg_version.lines().next().unwrap_or_default(),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH
        },
        "notes": [
            "deterministic mode only; live dialogue (agent-bridge external responder) not exercised because #208 is open",
            "certified Agent identities enrolled via passband_hub::enroll::enroll_member, the same path as `passband-hub space enroll`",
            "room roots and topic creation are a fixture created through the live Hub; every synthetic body is prefixed [synthetic]"
        ]
    });
    assert_eq!(loss, 0);
    assert_eq!(duplicate_deliveries, 0);
    rt.block_on(hub.stop());
    println!(
        "load_lab_summary {}",
        serde_json::to_string(&summary).unwrap()
    );

    // Never write to a checkout during an ordinary cargo test.
    let Some(results_dir) = std::env::var_os("PASSBAND_LAB_OUTPUT").map(std::path::PathBuf::from)
    else {
        return;
    };
    fs::create_dir(&results_dir).expect("use a new results directory");
    let results_path = results_dir.join("summary.json");
    fs::write(&results_path, serde_json::to_vec_pretty(&summary).unwrap()).unwrap();
    let raw_path = results_dir.join("deliveries.tsv");
    let mut raw = String::new();
    raw.push_str("turn\tsender\ttopic\tnode\tparent\tack_us\t");
    raw.push_str(
        &profiles
            .iter()
            .map(|p| p.name.clone())
            .collect::<Vec<_>>()
            .join("\t"),
    );
    raw.push('\n');
    for d in &metrics.deliveries {
        raw.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t",
            d.turn,
            d.sender,
            d.topic,
            d.node.to_hex(),
            d.parent.map(|p| p.to_hex()).unwrap_or_default(),
            d.ack_us
        ));
        let cols: Vec<String> = profiles
            .iter()
            .map(|p| {
                d.receive_us
                    .get(&p.name)
                    .map(u64::to_string)
                    .unwrap_or_default()
            })
            .collect();
        raw.push_str(&cols.join("\t"));
        raw.push('\n');
    }
    fs::write(&raw_path, raw).unwrap();

    println!("load_lab_results {}", results_path.display());
}

async fn db_size(pool: &PgPool) -> i64 {
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .unwrap();
    let size: i64 = sqlx::query_scalar("SELECT pg_database_size($1)")
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap();
    size
}

/// (user+sys CPU seconds, RSS kB) for the current process, from `ps`.
fn process_cpu_seconds() -> (f64, u64) {
    let pid = std::process::id();
    let out = std::process::Command::new("ps")
        .args(["-o", "time=,rss=", "-p", &pid.to_string()])
        .output()
        .expect("ps required for resource guard");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.split_whitespace();
    let cpu = parts.next().and_then(parse_ps_time).expect("CPU sample");
    let rss = parts.next().unwrap().parse().unwrap();
    (cpu, rss)
}

/// `ps` prints `[[dd-]hh:]mm:ss[.cc]`.
fn parse_ps_time(text: &str) -> Option<f64> {
    let (days, rest) = match text.split_once('-') {
        Some((d, r)) => (d.parse::<f64>().ok()?, r),
        None => (0.0, text),
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let secs = match parts.as_slice() {
        [m, s] => m.parse::<f64>().ok()? * 60.0 + s.parse::<f64>().ok()?,
        [h, m, s] => {
            h.parse::<f64>().ok()? * 3600.0
                + m.parse::<f64>().ok()? * 60.0
                + s.parse::<f64>().ok()?
        },
        _ => return None,
    };
    Some(days * 86400.0 + secs)
}
