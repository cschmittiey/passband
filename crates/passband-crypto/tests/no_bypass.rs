//! A structural guard: no signature-check path bypasses the context helper.
//!
//! `REQ-CRY-08` is only satisfied if it is impossible to verify a record without
//! its pinned context. A unit test cannot prove the absence of a bypass, so this
//! test reads the crate's own sources (`include_str!`, so the bytes are the ones
//! the compiler sees) and asserts the property directly:
//!
//! 1. `ed25519_consensus::VerificationKey` may be constructed **only** in
//!    `src/signatures.rs`. Any other construction is a second Ed25519 rule.
//! 2. `ml_dsa` may be imported **only** in `src/signatures.rs`. Any other import
//!    is a second ML-DSA-65 rule.
//! 3. Every file that verifies a signature calls `verify_signature`,
//!    `verify_with_signer`, `verify_signed_object`, or `verify_ed25519_zip215`;
//!    nothing calls `key.verify(..)` directly.
//!
//! If someone adds a hand-rolled check later, this test fails and the review
//! conversation starts from the rule rather than from a signature that silently
//! verified under the wrong context.

/// Every source file in this crate, as `(path, contents)`.
const SOURCES: [(&str, &str); 12] = [
    ("src/lib.rs", include_str!("../src/lib.rs")),
    ("src/contexts.rs", include_str!("../src/contexts.rs")),
    ("src/error.rs", include_str!("../src/error.rs")),
    ("src/handle.rs", include_str!("../src/handle.rs")),
    ("src/identities.rs", include_str!("../src/identities.rs")),
    ("src/keylog.rs", include_str!("../src/keylog.rs")),
    ("src/signatures.rs", include_str!("../src/signatures.rs")),
    ("src/spaceid.rs", include_str!("../src/spaceid.rs")),
    ("src/verifier.rs", include_str!("../src/verifier.rs")),
    ("src/agent.rs", include_str!("../src/agent.rs")),
    ("src/delegation.rs", include_str!("../src/delegation.rs")),
    ("src/governance.rs", include_str!("../src/governance.rs")),
];

/// The one file allowed to touch the raw verification primitives.
const PRIMITIVE_MODULE: &str = "src/signatures.rs";

fn code_lines(contents: &str) -> impl Iterator<Item = &str> {
    contents
        .lines()
        .map(str::trim)
        // Doc comments describe the primitive; only real code can bypass it.
        .filter(|line| !line.starts_with("//"))
        .filter(|line| !line.is_empty())
}

#[test]
fn only_the_primitive_module_constructs_verification_keys() {
    let mut offenders = Vec::new();
    for (path, contents) in SOURCES {
        if path == PRIMITIVE_MODULE {
            continue;
        }
        for line in code_lines(contents) {
            if line.contains("ed25519_consensus::")
                || line.contains("ml_dsa::")
                || line.contains("use ml_dsa")
            {
                offenders.push(format!("{path}: {line}"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "verification primitives leaked outside {PRIMITIVE_MODULE}:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn every_verifying_module_goes_through_the_context_helper() {
    // The modules that make trust decisions, and the helper each must call.
    let modules = [
        ("src/verifier.rs", "verify_signature"),
        ("src/signatures.rs", "signing_message"),
        // A handle claim is a signed record like any other: it must not reach a
        // primitive directly.
        ("src/handle.rs", "verify_signature"),
    ];
    for (path, helper) in modules {
        let contents = SOURCES
            .iter()
            .find(|(candidate, _)| *candidate == path)
            .map(|(_, contents)| *contents)
            .unwrap_or_else(|| panic!("{path} must stay in SOURCES"));
        assert!(
            contents.contains(helper),
            "{path} makes trust decisions without calling {helper}"
        );
    }
}

#[test]
fn no_module_calls_a_verification_key_directly() {
    for (path, contents) in SOURCES {
        for line in code_lines(contents) {
            // `.verify(` on a key would be a bypass; our helper is a free
            // function named `verify_*`, so a method call is always wrong here.
            let method_call = line
                .split_once(".verify(")
                .map(|(receiver, _)| receiver)
                .filter(|receiver| !receiver.is_empty());
            if let Some(receiver) = method_call {
                assert!(
                    path == PRIMITIVE_MODULE,
                    "{path} calls {receiver}.verify(...) directly instead of the context helper"
                );
            }
        }
    }
}

#[test]
fn the_guard_would_catch_a_bypass() {
    // Negative control: the predicates above must actually fire on a bypass, or
    // the three tests above are vacuous.
    let bypass = "let key = ed25519_consensus::VerificationKey::try_from(bytes)?;";
    assert!(code_lines(bypass).any(|line| line.contains("ed25519_consensus::")));

    let method = "key.verify(&signature, message)";
    assert!(
        method
            .split_once(".verify(")
            .map(|(receiver, _)| !receiver.is_empty())
            .unwrap_or(false)
    );

    // And a doc comment mentioning the primitive must not count as a bypass.
    let documented = "/// Constructs an `ed25519_consensus::VerificationKey`.";
    assert!(!code_lines(documented).any(|line| line.contains("ed25519_consensus::")));
}
