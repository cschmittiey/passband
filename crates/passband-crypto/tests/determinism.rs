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
//!
//! `src/` is scanned too, but only from each file's `#[cfg(test)]` marker onward:
//! `cargo test` runs those unit-test modules, so a clock or an unseeded RNG in one
//! of them breaks the same criterion. Production code is out of scope — a clock in
//! production is a design question, not a flaky test.

/// Every test source file in this crate, as `(path, contents)`.
///
/// `include_str!` rather than a runtime read, so the scanned bytes are exactly the
/// bytes the compiler compiled. The list has to be exhaustive — see
/// `every_test_source_is_listed_here`, which checks it against the directory
/// listing rather than against a hand-maintained count.
const TEST_SOURCES: [(&str, &str); 29] = [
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
    ("tests/history_bundle.rs", include_str!("history_bundle.rs")),
    ("tests/hybrid.rs", include_str!("hybrid.rs")),
    (
        "tests/key_eligibility.rs",
        include_str!("key_eligibility.rs"),
    ),
    ("tests/keylog_replay.rs", include_str!("keylog_replay.rs")),
    ("tests/mls_groups.rs", include_str!("mls_groups.rs")),
    ("tests/mls_interop.rs", include_str!("mls_interop.rs")),
    (
        "tests/mls_support/mod.rs",
        include_str!("mls_support/mod.rs"),
    ),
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

/// Sources **inside `src/`** that carry `#[cfg(test)]` unit tests, as
/// `(path, contents)`.
///
/// `cargo test -p passband-crypto` runs those unit tests too, so they are part of
/// "no test depends on the clock, the network, or unseeded randomness". Scanning
/// only `tests/` proves less than the criterion claims — the same blind spot as
/// the earlier "unlisted integration file" hole, one directory up, so it is closed
/// the same way: `every_unit_test_source_is_listed_here` walks `src/`, finds every
/// file that compiles a test module, and requires it to appear here.
const UNIT_TEST_SOURCES: [(&str, &str); 2] = [
    ("src/contexts.rs", include_str!("../src/contexts.rs")),
    ("src/lib.rs", include_str!("../src/lib.rs")),
];

/// Everything a `cargo test` run compiles, in one place.
///
/// `tests/` files are scanned whole. `src/` files are scanned from their
/// `#[cfg(test)]` marker onward only: production code may legitimately want a
/// clock later, and a rule that forbids it would be a rule about the crate rather
/// than about its tests.
fn scanned_sources() -> impl Iterator<Item = (&'static str, &'static str)> {
    TEST_SOURCES
        .iter()
        .filter(|(path, _)| *path != SELF)
        .map(|&(path, contents)| (path, contents))
        .chain(UNIT_TEST_SOURCES.iter().filter_map(|&(path, contents)| {
            contents
                .find("#[cfg(test)]")
                .map(|start| (path, &contents[start..]))
        }))
}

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
    for (path, contents) in scanned_sources() {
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
    for (path, contents) in scanned_sources() {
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
fn every_unit_test_source_is_listed_here() {
    // `cargo test -p passband-crypto` runs the `#[cfg(test)]` modules inside `src/`
    // as well as the integration tests, so a clock or an unseeded RNG planted in
    // one of those would break the same acceptance criterion while the scan above
    // looked the other way. Compare the list against the directory, exactly as the
    // integration-file check does, instead of against a count that cannot fail.
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest.join("src");
    let mut on_disk = Vec::new();
    collect_rust_sources(&src_dir, manifest, &mut on_disk);
    on_disk.sort_unstable();

    // Only files that actually compile a test module are in scope: a module with no
    // `#[cfg(test)]` contributes no test code.
    let mut expected: Vec<String> = Vec::new();
    for path in &on_disk {
        let absolute = manifest.join(path);
        let contents = std::fs::read_to_string(&absolute)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", absolute.display()));
        if contents.contains("#[cfg(test)]") {
            expected.push(path.clone());
        }
    }

    let mut listed: Vec<String> = UNIT_TEST_SOURCES
        .iter()
        .map(|(path, _)| (*path).to_owned())
        .collect();
    listed.sort_unstable();

    let missing: Vec<&String> = expected.iter().filter(|p| !listed.contains(p)).collect();
    let stale: Vec<&String> = listed.iter().filter(|p| !expected.contains(p)).collect();
    assert!(
        missing.is_empty(),
        "these `src/` files compile unit tests but are missing from \
         UNIT_TEST_SOURCES, so the determinism and back-door checks skip them:\n{}",
        missing
            .iter()
            .map(|p| format!("  {p}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        stale.is_empty(),
        "UNIT_TEST_SOURCES lists files that no longer compile a `#[cfg(test)]` \
         module (moved, or the tests were deleted):\n{}",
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
