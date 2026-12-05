//! `REQUIREMENTS.md` is a coverage map, so it is checked like data, not read like
//! prose.
//!
//! The file exists so a reviewer can verify "every named requirement has a named
//! test" without grepping. That only works if the map cannot quietly drift from
//! the tree — and it did drift once: three of seven grouped counts were wrong, and
//! nothing noticed because nothing read them. This module is the thing that reads
//! them.
//!
//! Two claims are checked, against the source text the compiler compiled:
//!
//! 1. **Every cited test exists.** A row naming `file::test_name` must resolve to
//!    a real `fn test_name(` in that file (`lib::` and `contexts::` resolve into
//!    `src/`, because those are unit tests).
//! 2. **Every grouped count is exact.** `file::*` `(N tests)` must equal the
//!    number of `#[test]` attributes in that file.
//!
//! The convention for `(N tests)`, which the map states in prose as well: **N is
//! every `#[test]` in that file, not just the ones carrying an `r[verify]`
//! marker.** Marker counts are a different number and are left to
//! `tracey query rule req-cry-NN`, which is the tool that owns them.

/// The map itself.
const MAP: &str = include_str!("../REQUIREMENTS.md");

/// Every test source the map's grouped rows name, plus the two unit-test sources.
///
/// Deliberately spelled out rather than globbed: a rename should be a compile
/// error here, and `determinism.rs::every_test_source_is_listed_here` independently
/// checks that nothing new appeared under `tests/` unscanned.
const SOURCES: [(&str, &str); 15] = [
    ("mls_groups", include_str!("mls_groups.rs")),
    ("mls_interop", include_str!("mls_interop.rs")),
    ("history_bundle", include_str!("history_bundle.rs")),
    ("node_verification", include_str!("node_verification.rs")),
    ("node_bytes", include_str!("node_bytes.rs")),
    ("governance_policy", include_str!("governance_policy.rs")),
    ("cross_context", include_str!("cross_context.rs")),
    (
        "handle_verification",
        include_str!("handle_verification.rs"),
    ),
    ("delegation_policy", include_str!("delegation_policy.rs")),
    ("key_eligibility", include_str!("key_eligibility.rs")),
    ("keylog_replay", include_str!("keylog_replay.rs")),
    ("zip215", include_str!("zip215.rs")),
    ("space_id", include_str!("space_id.rs")),
    ("lib", include_str!("../src/lib.rs")),
    ("contexts", include_str!("../src/contexts.rs")),
];

/// Files the map cites by test name but does not group, so they are not in
/// `SOURCES`.
const OTHER_SOURCES: [(&str, &str); 9] = [
    ("conformance", include_str!("conformance.rs")),
    ("end_to_end", include_str!("end_to_end.rs")),
    (
        "fixture_consistency",
        include_str!("fixture_consistency.rs"),
    ),
    ("golden_keylog", include_str!("golden_keylog.rs")),
    ("no_bypass", include_str!("no_bypass.rs")),
    ("properties", include_str!("properties.rs")),
    (
        "verifier_with_keylog",
        include_str!("verifier_with_keylog.rs"),
    ),
    ("determinism", include_str!("determinism.rs")),
    ("requirements_map", include_str!("requirements_map.rs")),
];

fn source_for(module: &str) -> Option<&'static str> {
    SOURCES
        .iter()
        .chain(OTHER_SOURCES.iter())
        .find(|(name, _)| *name == module)
        .map(|(_, contents)| *contents)
}

fn count_tests(contents: &str) -> usize {
    contents.lines().filter(|l| l.trim() == "#[test]").count()
}

fn defines_fn(contents: &str, name: &str) -> bool {
    contents
        .lines()
        .any(|line| line.contains(&format!("fn {name}(")))
}

/// `mod::*` `(N tests)` rows, in the order `REQUIREMENTS.md` lists them.
fn grouped_rows(map: &str) -> Vec<(String, usize)> {
    let mut rows = Vec::new();
    for line in map.lines() {
        let Some(backtick) = line.find("::*`") else {
            continue;
        };
        let Some(open) = line[..backtick].rfind('`') else {
            continue;
        };
        let module = &line[open + 1..backtick];
        let Some(rest) = line[backtick + "::*`".len()..]
            .trim_start()
            .strip_prefix('(')
        else {
            continue;
        };
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let Ok(count) = digits.parse::<usize>() else {
            continue;
        };
        rows.push((module.to_owned(), count));
    }
    rows
}

#[test]
fn every_grouped_test_count_matches_the_file() {
    let mut checked = 0;
    let mut offenders = Vec::new();

    for (module, claimed) in grouped_rows(MAP) {
        let Some(contents) = source_for(&module) else {
            offenders.push(format!("{module}::* is named in the map with no source"));
            continue;
        };
        let actual = count_tests(contents);
        checked += 1;
        if actual != claimed {
            offenders.push(format!(
                "{module}::* claims ({claimed} tests), the file has {actual}"
            ));
        }
    }

    assert!(
        offenders.is_empty(),
        "REQUIREMENTS.md counts must be exact — `(N tests)` means every #[test] in \
         the file:\n{}",
        offenders.join("\n")
    );
    assert!(
        checked >= 7,
        "the map should carry at least one grouped row per file it covers; a row \
         silently stopped parsing (found {checked})"
    );
}

#[test]
fn every_cited_test_name_exists() {
    let mut cited = 0;
    let mut offenders = Vec::new();

    for (module, contents) in SOURCES.iter().chain(OTHER_SOURCES.iter()) {
        let needle = format!("{module}::");
        for line in MAP.lines() {
            // Only single citations: `module::test_name`, no wildcard.
            let mut cursor = 0;
            while let Some(found) = line[cursor..].find(&needle) {
                let start = cursor + found;
                let after = &line[start + needle.len()..];
                // Skip grouped rows; handled above.
                if after.starts_with('*') {
                    break;
                }
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || *c == '_' || c.is_ascii_digit())
                    .collect();
                cursor = start + needle.len();
                if name.is_empty() {
                    continue;
                }
                cited += 1;
                if !defines_fn(contents, &name) {
                    offenders.push(format!("{module}::{name} is cited but not defined"));
                }
                // A citation may be a prefix of another identifier; keep scanning
                // the same line for other modules.
                break;
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "every test named in REQUIREMENTS.md must exist, or the map lies:\n{}",
        offenders.join("\n")
    );
    assert!(
        cited >= 25,
        "the map should cite named tests directly, not only grouped rows; found {cited}"
    );
}

#[test]
fn the_map_states_its_own_convention() {
    // The convention is the thing that was ambiguous enough to let three counts
    // drift. If someone rewrites the prose, the check above still runs — but the
    // reader loses the definition of `(N tests)`, which is what made the numbers
    // unverifiable in the first place. Markdown wraps lines, so compare on
    // whitespace-collapsed text rather than on raw lines.
    let normalized = MAP.split_whitespace().collect::<Vec<_>>().join(" ");
    for phrase in [
        "`(N tests)` means every `#[test]` in that file",
        "not just the ones carrying an `r[verify]` marker",
    ] {
        let phrase = phrase.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            normalized.contains(&phrase),
            "REQUIREMENTS.md must state its counting convention; missing {phrase:?}"
        );
    }
}
