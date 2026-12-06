use std::cell::RefCell;

use passband_sdk_handler::{
    ExecMode, HandlerError, HttpFetcher, HttpResponse, Registry, UnfurlCard, Url,
};

struct Fixture {
    pages: RefCell<Vec<(&'static str, &'static str, &'static [u8])>>,
}

impl HttpFetcher for Fixture {
    fn get(&self, url: &Url) -> Result<HttpResponse, HandlerError> {
        let mut pages = self.pages.borrow_mut();
        assert!(!pages.is_empty(), "unexpected fixture request: {url}");
        let (expected, content_type, body) = pages.remove(0);
        assert_eq!(url.as_str(), expected);
        Ok(HttpResponse {
            final_url: url.clone(),
            content_type: Some(content_type.to_owned()),
            body: body.to_vec(),
        })
    }
}

fn check(url: &str, pages: Vec<(&'static str, &'static str, &'static [u8])>, golden: &str) {
    let net = Fixture {
        pages: RefCell::new(pages),
    };
    let actual = Registry::builtin()
        .unfurl(&Url::parse(url).unwrap(), &net, ExecMode::LocalE2ee)
        .unwrap();
    let expected: UnfurlCard = serde_json::from_str(golden).unwrap();
    assert_eq!(actual, expected, "{url}");
    assert!(
        net.pages.borrow().is_empty(),
        "fixture did not exercise all expected requests"
    );
}

#[test]
fn x_status_uses_the_author_handle_and_direct_video() {
    let url = "https://x.com/ada/status/42";
    check(
        url,
        vec![(url, "text/html", include_bytes!("fixtures/x.html"))],
        include_str!("fixtures/x.json"),
    );
}

#[test]
fn bluesky_post_uses_oembed_without_rendering_its_html() {
    let url = "https://bsky.app/profile/ada.example/post/3test";
    check(
        url,
        vec![
            (url, "text/html", include_bytes!("fixtures/bsky.html")),
            (
                "https://embed.bsky.app/oembed?fixture=1",
                "application/json",
                include_bytes!("fixtures/bsky-oembed.json"),
            ),
        ],
        include_str!("fixtures/bsky.json"),
    );
}

#[test]
fn github_pull_request_has_an_interaction_hint() {
    let url = "https://github.com/passband/example/pull/2";
    check(
        url,
        vec![(url, "text/html", include_bytes!("fixtures/github.html"))],
        include_str!("fixtures/github.json"),
    );
}

#[test]
fn arxiv_maps_published_citation_metadata() {
    let url = "https://arxiv.org/abs/2401.00001";
    check(
        url,
        vec![(url, "text/html", include_bytes!("fixtures/arxiv.html"))],
        include_str!("fixtures/arxiv.json"),
    );
}

#[test]
fn generic_opengraph_handles_entities_structure_and_relative_urls() {
    let url = "https://studio.example/journal?source=chat";
    check(
        url,
        vec![(
            url,
            "text/html; charset=utf-8",
            include_bytes!("fixtures/og.html"),
        )],
        include_str!("fixtures/og.json"),
    );
}

#[test]
fn instagram_reel_uses_published_metadata_without_a_rewrite() {
    let url = "https://www.instagram.com/reel/Y1/";
    check(
        url,
        vec![(url, "text/html", include_bytes!("fixtures/instagram.html"))],
        include_str!("fixtures/instagram.json"),
    );
}

#[test]
fn provider_patterns_do_not_claim_unrelated_hosts_or_paths() {
    let registry = Registry::builtin();
    for url in [
        "https://x.com.example/ada/status/42",
        "https://github.com/p/r/pull/2/files",
        "https://bsky.app/profile/ada.example",
    ] {
        let net = Fixture {
            pages: RefCell::new(vec![(url, "text/html", b"<title>Plain</title>")]),
        };
        let url = Url::parse(url).unwrap();
        let card = registry.unfurl(&url, &net, ExecMode::LocalE2ee).unwrap();
        assert_eq!(card.provider, url.host_str().unwrap());
        assert!(card.author_handle.is_none());
        assert!(card.interactive_kind.is_none());
    }
}

#[test]
fn arbitrary_fetchers_cannot_be_called_in_hub_mode() {
    let net = Fixture {
        pages: RefCell::new(Vec::new()),
    };
    let url = Url::parse("https://fixture.example/page").unwrap();
    assert!(matches!(
        Registry::builtin().unfurl(&url, &net, ExecMode::HubPublic),
        Err(HandlerError::GuardRequired)
    ));
}

#[test]
fn private_discovery_and_media_never_become_requests() {
    let url = "https://fixture.example/page";
    let page = br#"<title>Public preview</title>
        <link rel='alternate' type='application/json+oembed' href='https://127.0.0.1/'>
        <meta property='og:image' content='https://169.254.169.254/image'>
        <meta property='og:url' content='https://other.example/lie'>"#;
    let net = Fixture {
        pages: RefCell::new(vec![(url, "text/html", page)]),
    };
    let card = Registry::builtin()
        .unfurl(&Url::parse(url).unwrap(), &net, ExecMode::LocalE2ee)
        .unwrap();
    assert_eq!(card.canonical_url, url);
    assert!(card.media.is_empty());
}

#[test]
fn generic_oembed_photo_works_without_opengraph() {
    let url = "https://gallery.example/pic";
    let page = br#"<link rel='alternate' type='application/json+oembed' href='/oembed'>"#;
    let embed = br#"{"type":"photo","version":"1.0","provider_name":"Gallery","title":"Roses","url":"/images/rose.png","width":240,"height":120}"#;
    let net = Fixture {
        pages: RefCell::new(vec![
            (url, "Text/HTML", page),
            ("https://gallery.example/oembed", "application/json", embed),
        ]),
    };
    let card = Registry::builtin()
        .unfurl(&Url::parse(url).unwrap(), &net, ExecMode::LocalE2ee)
        .unwrap();
    assert_eq!(card.title.as_deref(), Some("Roses"));
    assert_eq!(card.provider, "Gallery");
    assert_eq!(card.media.len(), 1);
    assert_eq!(card.media[0].url, "https://gallery.example/images/rose.png");
    assert_eq!(card.media[0].width, Some(240));
}

#[test]
fn offsite_redirect_does_not_inherit_the_source_provider_marker() {
    struct Redirected;
    impl HttpFetcher for Redirected {
        fn get(&self, _: &Url) -> Result<HttpResponse, HandlerError> {
            Ok(HttpResponse {
                final_url: Url::parse("https://other.example/landing").unwrap(),
                content_type: Some("text/html".into()),
                body: b"<title>Elsewhere</title>".to_vec(),
            })
        }
    }
    let url = Url::parse("https://github.com/p/r/pull/2").unwrap();
    let card = Registry::builtin()
        .unfurl(&url, &Redirected, ExecMode::LocalE2ee)
        .unwrap();
    assert!(card.interactive_kind.is_none());
    assert_eq!(card.provider, "other.example");
}

#[test]
fn trusted_custom_handlers_still_need_fetch_capability_and_stay_within_budget() {
    use passband_sdk_handler::{Capability, LinkHandler};

    struct Custom(bool);
    impl LinkHandler for Custom {
        fn matches(&self, _: &Url) -> bool {
            true
        }
        fn capabilities(&self) -> &[Capability] {
            if self.0 {
                &[Capability::FetchHttps]
            } else {
                &[]
            }
        }
        fn unfurl(&self, url: &Url, net: &dyn HttpFetcher) -> Result<UnfurlCard, HandlerError> {
            net.get(url)?;
            net.get(url)?;
            net.get(url)?;
            unreachable!("third request should not reach transport")
        }
    }
    let mut registry = Registry::builtin();
    let url = Url::parse("https://sample.example/article").unwrap();
    registry.register(Custom(false));
    let net = Fixture {
        pages: RefCell::new(vec![
            (
                "https://sample.example/article",
                "text/html",
                b"" as &[u8]
            );
            2
        ]),
    };
    assert!(matches!(
        registry.unfurl(&url, &net, ExecMode::LocalE2ee),
        Err(HandlerError::FetchNotGranted)
    ));
    assert_eq!(net.pages.borrow().len(), 2);
    registry.register(Custom(true));
    assert!(matches!(
        registry.unfurl(&url, &net, ExecMode::LocalE2ee),
        Err(HandlerError::FetchLimit)
    ));
    assert!(net.pages.borrow().is_empty());
}

#[test]
fn late_head_metadata_is_outside_the_parser_budget() {
    struct LongHead;
    impl HttpFetcher for LongHead {
        fn get(&self, url: &Url) -> Result<HttpResponse, HandlerError> {
            let mut body =
                b"<!doctype html><meta property='og:title' content='Early title'>".to_vec();
            body.resize(48 * 1024, b' ');
            body.extend_from_slice(b"<meta property='og:image' content='/too-late.jpg'>");
            Ok(HttpResponse {
                final_url: url.clone(),
                content_type: Some("text/html".into()),
                body,
            })
        }
    }
    let url = Url::parse("https://sample.example/long-head").unwrap();
    let card = Registry::builtin()
        .unfurl(&url, &LongHead, ExecMode::LocalE2ee)
        .unwrap();
    assert_eq!(card.title.as_deref(), Some("Early title"));
    assert!(card.media.is_empty());
}

#[test]
fn og_url_alias_does_not_detach_image_dimensions() {
    let url = "https://sample.example/alias";
    let html = br#"<meta property='og:image' content='/image.png'>
        <meta property='og:image:url' content='/image.png'>
        <meta property='og:image:width' content='640'>"#;
    let net = Fixture {
        pages: RefCell::new(vec![(url, "text/html", html)]),
    };
    let card = Registry::builtin()
        .unfurl(&Url::parse(url).unwrap(), &net, ExecMode::LocalE2ee)
        .unwrap();
    assert_eq!(card.media.len(), 1);
    assert_eq!(card.media[0].width, Some(640));
}
