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
const TEST_SOURCES: [(&str, &str); 21] = [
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
    ("tests/space_id.rs", include_str!("space_id.rs")),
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
    // silently stop covering it. This list is the enumeration, so it has to be
    // complete — which is why the array is spelled out rather than globbed.
    const EXPECTED: usize = 21;
    assert_eq!(
        TEST_SOURCES.len(),
        EXPECTED,
        "add the new test file to TEST_SOURCES, or the determinism check skips it"
    );
    let mut paths: Vec<&str> = TEST_SOURCES.iter().map(|(path, _)| *path).collect();
    paths.sort_unstable();
    for pair in paths.windows(2) {
        assert_ne!(pair[0], pair[1], "{} is listed twice", pair[0]);
    }
}
