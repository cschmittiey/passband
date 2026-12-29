//! Search and outbox behaviour.
//!
//! Two things are load-bearing here:
//!
//! * **E2EE bodies never enter the local plaintext index** (`AGENTS.md` rule 3).
//!   That is asserted by searching for text that was definitely ingested and
//!   getting nothing back.
//! * **The outbox survives a process death** and posts exactly once
//!   (`REQ-SYN-01`). That is asserted by reopening the file, not by trusting an
//!   in-memory queue.

mod common;

use common::{SPACE, node};
use passband_core::{PendingWrite, SpaceCache, SpaceConfig};
use passband_proto::{MessagePayload, NodeKind, NodePayload, SpaceVisibility, canonical_cbor};

fn cache_with(visibility: SpaceVisibility) -> SpaceCache {
    let cache = SpaceCache::open_in_memory().expect("cache");
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility,
        })
        .expect("register");
    common::install_fixture_identities(&cache);
    cache
}

#[test]
fn public_bodies_are_searchable_and_e2ee_bodies_are_not() {
    let public = cache_with(SpaceVisibility::PublicSigned);
    let e2ee = cache_with(SpaceVisibility::E2eePrivate);

    let secret = "the recovery phrase is amber harbour";
    let mut public_cache = public;
    common::ingest(
        &mut public_cache,
        &node(vec![], NodeKind::Message, 1, secret, 1_000),
    )
    .expect("public ingest");

    let hits = public_cache.search(SPACE, "amber", 10).expect("search");
    assert_eq!(hits.len(), 1, "a public body must be indexed");
    assert!(
        hits[0].snippet.contains("amber"),
        "snippet should highlight the match: {}",
        hits[0].snippet
    );

    // The same body in an E2EE space must leave no trace in the plaintext index.
    let mut private_cache = e2ee;
    common::ingest(
        &mut private_cache,
        &node(vec![], NodeKind::Message, 2, secret, 1_000),
    )
    .expect("e2ee ingest");
    assert!(
        private_cache
            .search(SPACE, "amber", 10)
            .expect("search")
            .is_empty(),
        "an E2EE body must never reach the plaintext FTS index"
    );
    // It is still stored, just not indexed: dropping it would lose history.
    assert_eq!(private_cache.linear_stream(SPACE).expect("stream").len(), 1);
}

#[test]
fn a_non_text_payload_is_stored_but_not_indexed() {
    // Ciphertext is opaque. The same bytes cannot be a public Message.
    let mut cache = cache_with(SpaceVisibility::E2eePrivate);
    let identity = common::default_author();
    let wire = identity.raw_message(SPACE, vec![0xde, 0xad, 0xbe, 0xef], 1, 1_000);
    let mut public = cache_with(SpaceVisibility::PublicSigned);
    assert!(matches!(
        common::ingest(&mut public, &wire),
        Err(passband_core::CoreError::Unverified(_))
    ));
    assert!(public.linear_stream(SPACE).unwrap().is_empty());
    common::ingest(&mut cache, &wire).expect("ingest");
    assert_eq!(cache.linear_stream(SPACE).unwrap().len(), 1);
    assert!(
        cache.search(SPACE, "dead", 10).expect("search").is_empty(),
        "binary payloads must not be indexed as text"
    );
}

#[test]
fn an_fts_syntax_error_is_surfaced_not_swallowed() {
    let cache = cache_with(SpaceVisibility::PublicSigned);
    // An unbalanced quote is a genuine FTS5 syntax error; the shell should show
    // "bad query", so the cache must not turn it into an empty result set.
    assert!(cache.search(SPACE, "\"unclosed", 10).is_err());
}

#[test]
// r[related req-syn-01] Client half: one queued row, one post, across a restart.
// The Hub half (one Node and one seq entry for ten submissions) is verified in
// passband-hub.
fn the_outbox_survives_a_restart_and_posts_exactly_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cache.sqlite");

    let write = PendingWrite::new(SPACE, common::author(), [0x0a; 16], vec![]).with_body(
        NodeKind::Message,
        None,
        canonical_cbor(&NodePayload::Message(MessagePayload {
            body: "queued while offline".to_owned(),
            quotes: Vec::new(),
            cross_posts: Vec::new(),
            attachments: Vec::new(),
            emote_refs: Vec::new(),
        })),
        1_500,
    );

    {
        let cache = SpaceCache::open(&path).expect("open");
        cache
            .register_space(SpaceConfig {
                space_id: SPACE,
                visibility: SpaceVisibility::PublicSigned,
            })
            .expect("register");
        assert!(cache.enqueue(&write).expect("enqueue"));
        // A double-tap must not queue twice.
        assert!(!cache.enqueue(&write).expect("re-enqueue"));
    }

    // "Crash": reopen the file. The draft is still there, unchanged.
    let cache = SpaceCache::open(&path).expect("reopen");
    let pending = cache.outbox().expect("outbox");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].client_nonce, [0x0a; 16]);
    assert_eq!(
        pending[0].payload,
        canonical_cbor(&NodePayload::Message(MessagePayload {
            body: "queued while offline".to_owned(),
            quotes: Vec::new(),
            cross_posts: Vec::new(),
            attachments: Vec::new(),
            emote_refs: Vec::new(),
        }))
    );

    // One failed attempt is recorded, then the ack drops the row exactly once.
    assert_eq!(
        cache
            .record_attempt(SPACE, common::author(), [0x0a; 16])
            .expect("attempt"),
        Some(1)
    );
    assert!(
        cache
            .acknowledge(SPACE, common::author(), [0x0a; 16])
            .expect("ack")
    );
    assert!(
        !cache
            .acknowledge(SPACE, common::author(), [0x0a; 16])
            .expect("second ack"),
        "a second ack is a no-op, so a duplicate Hub ack cannot resurrect the write"
    );
    assert!(cache.outbox().expect("outbox").is_empty());
}

#[test]
fn outbox_order_follows_authoring_across_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cache.sqlite");
    let nonces = [[5_u8; 16], [1_u8; 16], [9_u8; 16]];
    {
        let cache = SpaceCache::open(&path).expect("open");
        cache
            .register_space(SpaceConfig {
                space_id: SPACE,
                visibility: SpaceVisibility::PublicSigned,
            })
            .expect("register");
        for nonce in nonces {
            cache
                .enqueue(&PendingWrite::new(SPACE, common::author(), nonce, vec![]))
                .expect("enqueue");
        }
    }
    let cache = SpaceCache::open(&path).expect("reopen");
    let order: Vec<[u8; 16]> = cache
        .outbox()
        .expect("outbox")
        .iter()
        .map(|w| w.client_nonce)
        .collect();
    assert_eq!(order, nonces, "queue order must be the authoring order");
}

/// A snippet is documented as `<b>`-marked markup and is built from
/// attacker-authored body text, so the body must be HTML-escaped with only the
/// highlight tags left as markup (no stored XSS in the first shell that renders
/// the snippet as HTML).
#[test]
fn a_search_snippet_escapes_attacker_html_and_keeps_its_highlight_tags() {
    let mut cache = cache_with(SpaceVisibility::PublicSigned);
    let body = "<img src=x onerror=alert(document.domain)> amber alert";
    common::ingest(&mut cache, &node(vec![], NodeKind::Message, 1, body, 1_000)).expect("ingest");

    let hits = cache.search(SPACE, "amber", 10).expect("search");
    assert_eq!(hits.len(), 1);
    let snippet = &hits[0].snippet;
    assert!(
        !snippet.contains("<img"),
        "raw attacker markup must not survive: {snippet}"
    );
    assert!(
        snippet.contains("&lt;img") && snippet.contains("&gt;"),
        "the body's angle brackets are escaped: {snippet}"
    );
    assert!(
        snippet.contains("<b>amber</b>"),
        "the match is still highlighted: {snippet}"
    );
    // The only tags in the output are the highlight tags.
    let without_highlights = snippet.replace("<b>", "").replace("</b>", "");
    assert!(
        !without_highlights.contains('<') && !without_highlights.contains('>'),
        "no other markup is emitted: {snippet}"
    );
}

/// A body may contain the highlight sentinels itself. The markup stays balanced,
/// so it cannot leak formatting into the rest of a page.
#[test]
fn a_body_with_highlight_sentinels_cannot_unbalance_the_markup() {
    for (nonce, body) in [
        "\u{2}\u{2} amber",
        "amber \u{3}\u{3}",
        "\u{3}amber\u{2}",
        "amber \u{2} open",
    ]
    .into_iter()
    .enumerate()
    {
        let mut cache = cache_with(SpaceVisibility::PublicSigned);
        let nonce = u8::try_from(nonce).unwrap();
        common::ingest(
            &mut cache,
            &node(vec![], NodeKind::Message, nonce, body, 1_000),
        )
        .expect("ingest");
        let hits = cache.search(SPACE, "amber", 10).expect("search");
        let mut open = false;
        for tag in hits[0].snippet.split('<').skip(1) {
            assert_eq!(tag.starts_with("/b>"), open, "{}", hits[0].snippet);
            open = !open;
        }
        assert!(!open, "every highlight is closed: {}", hits[0].snippet);
    }
}
