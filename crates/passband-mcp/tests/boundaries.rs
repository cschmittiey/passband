//! Dependency gates (RFC 005 §5, AGENTS.md rules 6 and 7).
//!
//! * The MCP adapter and the bridge are unprivileged clients: nothing in this
//!   crate's dependency graph is `passband-hub`, so no Hub-internal function is
//!   even linkable from here.
//! * No LLM provider SDK is a dependency of `passband-hub` (or of this crate).
//!
//! Both read the committed `Cargo.lock`, which is the resolved graph `cargo`
//! builds from, plus the Hub's manifest for direct declarations.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `name -> dependency names` from `Cargo.lock`.
fn lock_graph() -> BTreeMap<String, Vec<String>> {
    let text = std::fs::read_to_string(root().join("Cargo.lock")).expect("Cargo.lock");
    let mut graph = BTreeMap::new();
    for block in text.split("[[package]]").skip(1) {
        let mut name = None;
        let mut deps = Vec::new();
        let mut in_deps = false;
        for line in block.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("name = ") {
                name = Some(rest.trim_matches('"').to_owned());
            } else if line.starts_with("dependencies = [") {
                in_deps = true;
            } else if in_deps && line == "]" {
                in_deps = false;
            } else if in_deps {
                // `"name"` or `"name 1.2.3"` or `"name 1.2.3 (registry+...)"`.
                let dep = line.trim_end_matches(',').trim_matches('"');
                deps.push(dep.split(' ').next().expect("name").to_owned());
            }
        }
        graph
            .entry(name.expect("package name"))
            .or_insert_with(Vec::new)
            .extend(deps);
    }
    graph
}

fn closure(graph: &BTreeMap<String, Vec<String>>, from: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![from.to_owned()];
    while let Some(name) = stack.pop() {
        if seen.insert(name.clone()) {
            stack.extend(graph.get(&name).cloned().unwrap_or_default());
        }
    }
    seen
}

fn is_provider_sdk(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("anthropic") || name.contains("openai")
}

#[test]
fn the_mcp_crate_cannot_link_the_hub() {
    let graph = lock_graph();
    assert!(
        graph.contains_key("passband-mcp"),
        "passband-mcp is in the lockfile"
    );
    let deps = closure(&graph, "passband-mcp");
    assert!(
        deps.contains("passband-core"),
        "sanity: the closure is real"
    );
    for forbidden in ["passband-hub", "sqlx"] {
        assert!(
            !deps.contains(forbidden),
            "passband-mcp must stay an unprivileged client; it reaches {forbidden}"
        );
    }
}

#[test]
fn no_provider_sdk_in_the_hub_or_here() {
    let graph = lock_graph();
    for krate in ["passband-hub", "passband-mcp"] {
        let deps = closure(&graph, krate);
        assert!(deps.len() > 1, "sanity: {krate} has dependencies");
        let sdks: Vec<&String> = deps.iter().filter(|d| is_provider_sdk(d)).collect();
        assert!(
            sdks.is_empty(),
            "{krate} depends on a provider SDK: {sdks:?}"
        );
    }
    // And the grep the issue asks for, on the Hub's manifest itself, so a
    // declared-but-unresolved dependency is caught too.
    let manifest =
        std::fs::read_to_string(root().join("crates/passband-hub/Cargo.toml")).expect("manifest");
    for line in manifest.lines() {
        let key = line.split('=').next().unwrap_or("").trim();
        assert!(
            !is_provider_sdk(key),
            "passband-hub declares a provider SDK: {line}"
        );
    }
}

#[test]
fn the_gate_bites_on_a_planted_sdk() {
    // The same parser and predicate, fed a lockfile with `async-openai` under
    // the Hub: if this did not fail, the gates above would prove nothing.
    let mut graph = lock_graph();
    graph
        .entry("passband-hub".to_owned())
        .or_default()
        .push("async-openai".to_owned());
    let deps = closure(&graph, "passband-hub");
    assert!(deps.iter().any(|d| is_provider_sdk(d)));
    assert!(is_provider_sdk("anthropic-sdk"));
}
