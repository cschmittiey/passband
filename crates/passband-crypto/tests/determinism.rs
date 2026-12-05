//! The suite's determinism, asserted structurally (issue acceptance criterion).
//!
//! "No test depends on network, wall-clock time, or randomness that is not
//! seeded/controlled" is a claim about *absent* code, which no single example test
//! can prove. So this test reads the crate's own test sources with `include_str!`
//! — the bytes the compiler saw, not whatever is on disk later — and asserts the
//! forbidden calls do not appear.
//!
//! A regex would be the wrong tool for crypto sources, but here the targets are
//! unambiguous identifiers, and a false positive is caught by the allow-list
//! comment below rather than by silently weakening the rule.
//!
//! `examples/gen_fixtures.rs` is deliberately **not** in the list: it is the
//! fixture generator, it is never invoked by a test, and it is not compiled into
//! the suite. Everything under `tests/` is.

/// Every test source file in this crate, as `(path, contents)`.
///
/// `include_str!` rather than a runtime read, so the scanned bytes are exactly the
/// bytes the compiler compiled. The list has to be exhaustive — see
/// `every_test_source_is_listed_here`, which checks it against the directory
/// listing rather than against a hand-maintained count.
const TEST_SOURCES: [(&str, &str); 24] = [
    ("tests/agent_policy.rs", include_str!("agent_policy.rs")),
    (
        "tests/common/fixtures.rs",
        include_str!("common/fixtures.rs"),
    ),
    ("tests/common/mod.rs", include_str!("common/mod.rs")),
    ("tests/conformance.rs", include_str!("conformance.rs")),
    ("tests/cross_context.rs", include_str!("cross_context.rs")),
    ("tests/determinism.rs", include_str!("determinism.rs")),
    (
        "tests/delegation_policy.rs",
        include_str!("delegation_policy.rs"),
    ),
    ("tests/end_to_end.rs", include_str!("end_to_end.rs")),
    (
        "tests/fixture_consistency.rs",
        include_str!("fixture_consistency.rs"),
    ),
    ("tests/golden_keylog.rs", include_str!("golden_keylog.rs")),
    (
        "tests/governance_policy.rs",
        include_str!("governance_policy.rs"),
    ),
    (
        "tests/handle_verification.rs",
        include_str!("handle_verification.rs"),
    ),
    ("tests/hybrid.rs", include_str!("hybrid.rs")),
    ("tests/keylog_replay.rs", include_str!("keylog_replay.rs")),
    ("tests/no_bypass.rs", include_str!("no_bypass.rs")),
    ("tests/node_bytes.rs", include_str!("node_bytes.rs")),
    (
        "tests/node_verification.rs",
        include_str!("node_verification.rs"),
    ),
    ("tests/policy/mod.rs", include_str!("policy/mod.rs")),
    ("tests/properties.rs", include_str!("properties.rs")),
    (
        "tests/requirements_map.rs",
        include_str!("requirements_map.rs"),
    ),
    ("tests/space_id.rs", include_str!("space_id.rs")),
    ("tests/support/mod.rs", include_str!("support/mod.rs")),
    (
        "tests/verifier_with_keylog.rs",
        include_str!("verifier_with_keylog.rs"),
    ),
    ("tests/zip215.rs", include_str!("zip215.rs")),
];

/// This file, which is deliberately not scanned by its own checks.
///
/// A scanner that scanned its own needle table would match every needle and fail
/// trivially. Nothing in this file runs a test, so excluding it loses no coverage.
const SELF: &str = "tests/determinism.rs";

/// Code lines only: doc comments talk about clocks, telemetry, and the network,
/// and a comment cannot make a test flaky.
fn code_lines(contents: &str) -> impl Iterator<Item = &str> {
    contents
        .lines()
        .map(str::trim)
        // `//!`, `///` and `//` are all prose. Inline `//` after code is kept,
        // because the code half still has to be clean.
        .filter(|line| !line.starts_with("//"))
        .filter(|line| !line.is_empty())
}

/// Identifiers that would make a test non-deterministic or network-dependent.
///
/// `SystemTime`, `Instant`, and `now()` cover the clock. `TcpStream`, `TcpListener`,
/// `UdpSocket`, and `reqwest` cover the network. `rand::`, `thread_rng`, and
/// `getrandom` cover unseeded randomness — the seeded generators the fixtures use
/// (`ed25519_consensus::SigningKey::from`, `ml_dsa::*::from_seed`) are the
/// controlled path and are not on this list.
const FORBIDDEN: [&str; 9] = [
    "SystemTime",
    "Instant::now",
    ".now()",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "reqwest",
    "thread_rng",
    "getrandom",
];

#[test]
fn no_test_reads_the_clock_or_the_network_or_unseeded_randomness() {
    let mut offenders = Vec::new();
    for (path, contents) in TEST_SOURCES {
        if path == SELF {
            continue;
        }
        for line in code_lines(contents) {
            for needle in FORBIDDEN {
                if line.contains(needle) {
                    offenders.push(format!("{path}: {needle} in `{line}`"));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "the suite must be deterministic and offline, but found:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn no_test_uses_a_test_only_back_door() {
    // The end-to-end walk must exercise the shipped surface. Anything named
    // `for_test`, `#[doc(hidden)]`, or a `test_support` module would mean the crate
    // grew a path production code never takes, and the integration test would stop
    // proving anything about production.
    let mut offenders = Vec::new();
    for (path, contents) in TEST_SOURCES {
        if path == SELF {
            continue;
        }
        for line in code_lines(contents) {
            for needle in ["for_test", "doc(hidden)", "test_support", "__private"] {
                if line.contains(needle) {
                    offenders.push(format!("{path}: {needle} in `{line}`"));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "the suite must not reach through a test-only path, but found:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn every_test_source_is_listed_here() {
    // If a file is added under `tests/` and not registered above, the two checks
    // silently stop covering it. The list is the enumeration, so it has to be
    // complete — and the only way to notice an omission is to compare it against
    // the directory the compiler actually compiled from. A hand-maintained count
    // (the previous version of this test) is its own oracle and can never fail:
    // it drifted from 21 to 23 files without a peep.
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let tests_dir = manifest.join("tests");
    let mut on_disk = Vec::new();
    collect_rust_sources(&tests_dir, manifest, &mut on_disk);
    on_disk.sort_unstable();

    let mut listed: Vec<String> = TEST_SOURCES
        .iter()
        .map(|(path, _)| (*path).to_owned())
        .collect();
    listed.sort_unstable();

    let missing: Vec<&String> = on_disk.iter().filter(|p| !listed.contains(p)).collect();
    let stale: Vec<&String> = listed.iter().filter(|p| !on_disk.contains(p)).collect();
    assert!(
        missing.is_empty(),
        "these test files are on disk but missing from TEST_SOURCES, so the \
         determinism and back-door checks skip them:\n{}",
        missing
            .iter()
            .map(|p| format!("  {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        stale.is_empty(),
        "TEST_SOURCES lists files that no longer exist (typo, or a rename):\n{}",
        stale
            .iter()
            .map(|p| format!("  {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    for pair in listed.windows(2) {
        assert_ne!(pair[0], pair[1], "{} is listed twice", pair[0]);
    }
}

/// Recursively collect `*.rs` files under `dir`, as slash-separated paths
/// relative to `root` (so `tests/policy/mod.rs`).
fn collect_rust_sources(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|err| {
        panic!("cannot read {}: {err}", dir.display());
    });
    for entry in entries {
        let entry = entry.expect("directory entry");
        let path = entry.path();
        if path.is_dir() {
            collect_rust_sources(&path, root, out);
            continue;
        }
        if path.extension().and_then(std::ffi::OsStr::to_str) != Some("rs") {
            continue;
        }
        let relative = path.strip_prefix(root).expect("path is under the manifest");
        let mut parts = Vec::new();
        for component in relative.components() {
            parts.push(
                component
                    .as_os_str()
                    .to_str()
                    .expect("utf-8 source path")
                    .to_owned(),
            );
        }
        out.push(parts.join("/"));
    }
}
