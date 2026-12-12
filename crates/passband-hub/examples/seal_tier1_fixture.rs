// SPDX-License-Identifier: AGPL-3.0-only

//! Seals the Tier 1 reader fixture into `testdata/tier1/` (RFC 008 §4.1.1).
//!
//! Run once when the fixture's *composition* changes, then commit both the tree
//! and the expectation in the acceptance tests:
//!
//! ```text
//! cargo run -p passband-hub --example seal_tier1_fixture
//! ```
//!
//! The tests never call this. They read the committed tree, because `REQ-RDR-10`
//! is a claim about one byte archive shared with the timing harness: a generator
//! invoked at test time would only prove that it repeats itself.
//!
//! Every key, timestamp and nonce is a literal or derived from a fixed seed, and
//! ML-DSA signing is the deterministic FIPS 204 variant, so this program is a pure
//! function of its source. It lives in `examples/` rather than behind a test-only
//! `#[test]` so that regenerating the archive does not require running (or
//! skipping) an assertion.

use std::path::Path;

// The generator is a test-tree module, not a library module: the fixture is test
// data, and shipping its private signing keys in the library would be a library
// that can seal its own fixtures. Examples build with dev-dependencies, so this
// path include is what lets one binary regenerate the archive.
#[path = "../tests/tier1/mod.rs"]
mod tier1;

fn main() -> std::io::Result<()> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/tier1");
    // Start from an empty tree: a stale file from an older composition would be
    // read as part of the artifact and would make a drifted fixture look intact.
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::create_dir_all(&dir)?;

    let fixture = tier1::generator::build();
    let files = fixture.write_artifact(&dir)?;

    let labels = fixture.label_schemes();
    println!(
        "sealed {} files under {} ({} posts, {} labels, {} authors)",
        files.len(),
        dir.display(),
        fixture.posts.len(),
        fixture.labels.len(),
        fixture.authors.len()
    );
    for (scheme, count) in labels {
        println!("  {scheme:?}: {count} labels");
    }
    Ok(())
}
