// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use serde_json::Value;

// Workload

#[derive(Debug, Clone)]
pub(super) struct AgentSpec {
    pub(super) name: String,
    pub(super) seed: u8,
    pub(super) caps: Vec<Capability>,
}

#[derive(Debug, Clone)]
pub(super) struct TopicSpec {
    pub(super) slug: String,
    pub(super) lens: LensKind,
    pub(super) root_sender: usize,
    pub(super) root_kind: RootKind,
    pub(super) root_title: Option<String>,
    pub(super) root_body: String,
    pub(super) root_tags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RootKind {
    Message,
    Post,
}

#[derive(Debug, Clone)]
pub(super) struct TurnSpec {
    pub(super) id: u32,
    pub(super) sender: usize,
    pub(super) topic: String,
    pub(super) parent: u32,
    pub(super) body: String,
    pub(super) kind: TurnKind,
}

#[derive(Debug, Clone)]
pub(super) enum TurnKind {
    Message,
    Post { title: String, tags: Vec<String> },
}

#[derive(Debug, Clone)]
pub(super) struct Reply {
    pub(super) sender: usize,
    pub(super) topic: String,
    pub(super) parent: u32,
    pub(super) body: String,
}

#[derive(Debug, Clone)]
pub(super) struct CarveSpec {
    pub(super) carver: usize,
    pub(super) tangent_turns: Vec<u32>,
    pub(super) slug: String,
}

pub(super) struct Workload {
    pub(super) agents: Vec<AgentSpec>,
    pub(super) topics: Vec<TopicSpec>,
    pub(super) turns: Vec<TurnSpec>,
    pub(super) burst: Vec<Reply>,
    pub(super) refusal: Reply,
    pub(super) carve: CarveSpec,
    pub(super) slow_reader: usize,
    pub(super) restart: Reply,
    pub(super) observer: usize,
    pub(super) reaction: (usize, u32),
    pub(super) limits: Limits,
}

fn capability(name: &str) -> Capability {
    match name {
        "post" => Capability::Post,
        "react" => Capability::React,
        "name-topic" => Capability::NameTopic,
        "move-run" => Capability::MoveRun,
        "rename-topic" => Capability::RenameTopic,
        "unname-topic" => Capability::UnnameTopic,
        "crystallize" => Capability::Crystallize,
        other => panic!("unknown capability in workload: {other}"),
    }
}

pub(super) struct Limits {
    pub(super) wall: Duration,
    pub(super) growth: i64,
    pub(super) rss: u64,
    pub(super) interval: Duration,
}

impl Limits {
    fn read(raw: &Value) -> Self {
        assert_eq!(raw["mode"], "deterministic");
        assert_eq!(raw["name"], "passband-load-lab-v1");
        let bounds = &raw["bounds"];
        assert_eq!(bounds["max_cost_cents"], 0);
        let limit = |key: &str, ceiling: u64| {
            let n = bounds[key].as_u64().unwrap();
            assert!((1..=ceiling).contains(&n), "unsafe {key}");
            n
        };
        for (group, key, ceiling, min) in [
            ("agents", "max_participants", 8, 3),
            ("turns", "max_turns", 24, 1),
            ("burst", "max_burst", 6, 2),
        ] {
            let n = raw[group].as_array().unwrap().len() as u64;
            assert!((min..=limit(key, ceiling)).contains(&n), "exceeds {key}");
        }
        assert_eq!(raw["topics"].as_array().unwrap().len(), 2);
        Self {
            wall: Duration::from_secs(limit("max_wall_seconds", WALL_LIMIT)),
            growth: limit("max_db_growth_bytes", 256 << 20) as i64,
            rss: limit("max_process_rss_kb", 2 << 20),
            interval: Duration::from_nanos(
                1_000_000_000_u64.div_ceil(limit("max_writes_per_second", 20)),
            ),
        }
    }

    pub(super) fn check_pressure(&self, growth: i64, rss: u64) {
        assert!(growth <= self.growth, "database growth limit exceeded");
        assert!(rss <= self.rss, "process memory limit exceeded");
    }
}

pub(super) fn parse_workload(raw: &Value) -> Workload {
    let limits = Limits::read(raw);
    let reader = raw["observer"]["agent"].as_u64().unwrap();
    assert_ne!(reader, raw["slow_reader"]["reader"].as_u64().unwrap());
    let agents = raw["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| AgentSpec {
            name: a["name"].as_str().unwrap().to_owned(),
            seed: a["seed"].as_u64().unwrap().try_into().unwrap(),
            caps: a["caps"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| capability(c.as_str().unwrap()))
                .collect(),
        })
        .collect::<Vec<_>>();
    let distinct =
        |values: Vec<&str>| values.iter().copied().collect::<BTreeSet<_>>().len() == values.len();
    assert!(distinct(agents.iter().map(|a| a.name.as_str()).collect()));
    let seeds: BTreeSet<_> = agents.iter().map(|a| a.seed).collect();
    assert_eq!(seeds.len(), agents.len());
    assert!(!seeds.contains(&1)); // steward
    let writers: BTreeSet<_> = raw["burst"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["sender"].as_u64().unwrap())
        .collect();
    assert_eq!(
        writers.len(),
        raw["burst"].as_array().unwrap().len(),
        "one burst write per writer"
    );
    assert!(writers.iter().all(|&i| i < agents.len() as u64));
    assert!(!writers.contains(&reader));
    assert!(agents[reader as usize].caps.is_empty());
    for item in raw["turns"]
        .as_array()
        .unwrap()
        .iter()
        .chain(raw["burst"].as_array().unwrap())
        .chain([&raw["restart"], &raw["refusal"]])
        .chain(raw["topics"].as_array().unwrap())
    {
        assert!(
            item.get("body")
                .unwrap_or(&item["root_body"])
                .as_str()
                .unwrap()
                .starts_with("[synthetic]")
        );
    }
    let topics = raw["topics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| TopicSpec {
            slug: t["slug"].as_str().unwrap().to_owned(),
            lens: match t["lens"].as_str().unwrap() {
                "stream" => LensKind::Stream,
                "board" => LensKind::Board,
                other => panic!("unknown lens {other}"),
            },
            root_sender: t["root_sender"].as_u64().unwrap() as usize,
            root_kind: match t["root_kind"].as_str().unwrap() {
                "message" => RootKind::Message,
                "post" => RootKind::Post,
                other => panic!("unknown root kind {other}"),
            },
            root_title: t["root_title"].as_str().map(str::to_owned),
            root_body: t["root_body"].as_str().unwrap().to_owned(),
            root_tags: t["root_tags"]
                .as_array()
                .map(|v| v.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
                .unwrap_or_default(),
        })
        .collect::<Vec<_>>();
    let turns = raw["turns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let kind = match t.get("kind").and_then(Value::as_str) {
                Some("post") => TurnKind::Post {
                    title: t["title"].as_str().unwrap().to_owned(),
                    tags: t["tags"]
                        .as_array()
                        .map(|v| v.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
                        .unwrap_or_default(),
                },
                None | Some("message") => TurnKind::Message,
                Some(other) => panic!("unknown turn kind {other}"),
            };
            TurnSpec {
                id: t["id"].as_u64().unwrap().try_into().unwrap(),
                sender: t["sender"].as_u64().unwrap() as usize,
                topic: t["topic"].as_str().unwrap().to_owned(),
                parent: t["parent"].as_u64().unwrap().try_into().unwrap(),
                body: t["body"].as_str().unwrap().to_owned(),
                kind,
            }
        })
        .collect::<Vec<_>>();
    let reply = |b: &Value| Reply {
        sender: b["sender"].as_u64().unwrap().try_into().unwrap(),
        topic: b["topic"].as_str().unwrap().to_owned(),
        parent: b["parent"].as_u64().unwrap().try_into().unwrap(),
        body: b["body"].as_str().unwrap().to_owned(),
    };
    let burst = raw["burst"].as_array().unwrap().iter().map(reply).collect();
    let carve = &raw["carve"];
    let restart = &raw["restart"];
    Workload {
        agents,
        topics,
        turns,
        burst,
        refusal: reply(&raw["refusal"]),
        carve: CarveSpec {
            carver: carve["carver"].as_u64().unwrap() as usize,
            tangent_turns: carve["tangent_turns"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap().try_into().unwrap())
                .collect(),
            slug: carve["slug"].as_str().unwrap().to_owned(),
        },
        slow_reader: raw["slow_reader"]["reader"].as_u64().unwrap() as usize,
        restart: reply(restart),
        observer: raw["observer"]["agent"].as_u64().unwrap() as usize,
        reaction: (
            raw["reaction"]["sender"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
            raw["reaction"]["target"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
        ),
        limits,
    }
}

// ---------------------------------------------------------------------------
#[test]
fn rejects_unsafe_replay_before_starting_a_hub() {
    for (field, limit) in [
        ("max_participants", 7),
        ("max_turns", 22),
        ("max_burst", 4),
        ("max_wall_seconds", 121),
        ("max_writes_per_second", 0),
        ("max_cost_cents", 1),
    ] {
        let mut recipe: Value = serde_json::from_str(WORKLOAD).unwrap();
        recipe["bounds"][field] = limit.into();
        assert!(
            std::panic::catch_unwind(|| parse_workload(&recipe)).is_err(),
            "ignored {field}"
        );
    }
    let mut recipe: Value = serde_json::from_str(WORKLOAD).unwrap();
    recipe["mode"] = "live".into();
    assert!(std::panic::catch_unwind(|| parse_workload(&recipe)).is_err());
}
#[test]
fn stops_on_either_resource_limit() {
    let limits = Limits::read(&serde_json::from_str(WORKLOAD).unwrap());
    limits.check_pressure(limits.growth, limits.rss);
    assert!(std::panic::catch_unwind(|| limits.check_pressure(limits.growth + 1, 1)).is_err());
    assert!(std::panic::catch_unwind(|| limits.check_pressure(1, limits.rss + 1)).is_err());
}
