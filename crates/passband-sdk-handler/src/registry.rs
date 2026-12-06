use std::cell::Cell;

use urlpattern::{UrlPattern, UrlPatternInit, UrlPatternMatchInput};

use crate::metadata;
use crate::target::checked_host;
use crate::{Capability, ExecMode, HandlerError, HttpFetcher, HttpResponse, UnfurlCard, Url};

/// A native, trusted handler. A capability declaration restricts the fetch
/// interface passed to it, not what arbitrary Rust code can do on its own.
pub trait LinkHandler: Send + Sync {
    fn matches(&self, url: &Url) -> bool;
    fn unfurl(&self, url: &Url, net: &dyn HttpFetcher) -> Result<UnfurlCard, HandlerError>;
    fn capabilities(&self) -> &[Capability];
}

/// First matching handler wins. Built-in provider handlers share the generic
/// OpenGraph/oEmbed extractor so a smaller card still works without bespoke
/// network endpoints. Custom native handlers must be vetted by the host.
pub struct Registry {
    handlers: Vec<Box<dyn LinkHandler>>,
}

impl Registry {
    pub fn builtin() -> Self {
        let definitions: &[(Site, &[&str], &str)] = &[
            (
                Site::X,
                &[
                    "x.com",
                    "www.x.com",
                    "twitter.com",
                    "www.twitter.com",
                    "mobile.twitter.com",
                ],
                "/:account/status/:id{/}?",
            ),
            (
                Site::Instagram,
                &["instagram.com", "www.instagram.com"],
                "/:kind(p|reel|tv)/:id{/}?",
            ),
            (
                Site::Bluesky,
                &["bsky.app"],
                "/profile/:account/post/:id{/}?",
            ),
            (
                Site::GitHub,
                &["github.com", "www.github.com"],
                "/:owner/:repo/pull/:id(\\d+){/}?",
            ),
            (
                Site::Arxiv,
                &["arxiv.org", "www.arxiv.org"],
                "/abs/:id+{/}?",
            ),
        ];
        let mut handlers: Vec<Box<dyn LinkHandler>> = definitions
            .iter()
            .map(|&(site, hosts, path)| {
                let patterns = hosts
                    .iter()
                    .map(|host| {
                        UrlPattern::parse(
                            UrlPatternInit {
                                protocol: Some("https".into()),
                                hostname: Some((*host).into()),
                                pathname: Some(path.into()),
                                ..UrlPatternInit::default()
                            },
                            Default::default(),
                        )
                        .expect("valid built-in URLPattern")
                    })
                    .collect();
                Box::new(Builtin { site, patterns }) as Box<dyn LinkHandler>
            })
            .collect();
        handlers.push(Box::new(Builtin {
            site: Site::Generic,
            patterns: Vec::new(),
        }));
        Self { handlers }
    }

    /// Installs a trusted native handler ahead of previously registered handlers.
    pub fn register(&mut self, handler: impl LinkHandler + 'static) {
        self.handlers.insert(0, Box::new(handler));
    }

    /// Low-level dispatch. Hub callers must use `unfurl_public` so
    /// admission is based on authoritative Space visibility before reading a URL.
    pub fn unfurl(
        &self,
        url: &Url,
        net: &dyn HttpFetcher,
        mode: ExecMode,
    ) -> Result<UnfurlCard, HandlerError> {
        let net: &dyn HttpFetcher = match mode {
            ExecMode::LocalE2ee => net,
            #[cfg(all(feature = "native-http", not(target_arch = "wasm32")))]
            ExecMode::HubPublic => net.hub_guard().ok_or(HandlerError::GuardRequired)?,
            #[cfg(not(all(feature = "native-http", not(target_arch = "wasm32"))))]
            ExecMode::HubPublic => return Err(HandlerError::GuardRequired),
        };
        checked_host(url)?;
        let mut url = url.clone();
        url.set_fragment(None);
        let handler = self
            .handlers
            .iter()
            .find(|handler| handler.matches(&url))
            .ok_or(HandlerError::NoPreview)?;
        let fetch = HandlerFetch {
            net,
            allowed: handler.capabilities().contains(&Capability::FetchHttps),
            remaining: Cell::new(2),
        };
        handler.unfurl(&url, &fetch)
    }

    /// Hub host hook for public content only. Pass the visibility from the
    /// authoritative Space record, never from message data. `public_url` is
    /// lazy so the Hub does not inspect a body or construct an HTTP request
    /// for an E2EE (or auth-gated) message. There is no local-mode parameter.
    // r[impl req-ext-04]
    #[cfg(all(feature = "native-http", not(target_arch = "wasm32")))]
    pub fn unfurl_public(
        &self,
        visibility: passband_proto::SpaceVisibility,
        net: &crate::SsrfGuard,
        public_url: impl FnOnce() -> Option<Url>,
    ) -> Result<Option<UnfurlCard>, HandlerError> {
        if visibility != passband_proto::SpaceVisibility::PublicSigned {
            return Ok(None);
        }
        public_url()
            .map(|url| self.unfurl(&url, net, ExecMode::HubPublic))
            .transpose()
    }
}

struct HandlerFetch<'a> {
    net: &'a dyn HttpFetcher,
    allowed: bool,
    remaining: Cell<usize>,
}

impl HttpFetcher for HandlerFetch<'_> {
    fn get(&self, url: &Url) -> Result<HttpResponse, HandlerError> {
        if !self.allowed {
            return Err(HandlerError::FetchNotGranted);
        }
        let remaining = self
            .remaining
            .get()
            .checked_sub(1)
            .ok_or(HandlerError::FetchLimit)?;
        self.remaining.set(remaining);
        checked_host(url)?;
        let mut response = self.net.get(url)?;
        checked_host(&response.final_url)?;
        response.final_url.set_fragment(None);
        if response.body.len() > crate::model::MAX_BODY_BYTES {
            return Err(HandlerError::ByteLimit);
        }
        Ok(response)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Site {
    Generic,
    X,
    Instagram,
    Bluesky,
    GitHub,
    Arxiv,
}

struct Builtin {
    site: Site,
    patterns: Vec<UrlPattern>,
}

impl LinkHandler for Builtin {
    fn matches(&self, url: &Url) -> bool {
        self.patterns.is_empty()
            || self.patterns.iter().any(|p| {
                p.test(UrlPatternMatchInput::Url(url.clone()))
                    .unwrap_or(false)
            })
    }

    fn unfurl(&self, url: &Url, net: &dyn HttpFetcher) -> Result<UnfurlCard, HandlerError> {
        metadata::unfurl(url, net, |final_url| {
            let matched = self.patterns.iter().find_map(|p| {
                p.exec(UrlPatternMatchInput::Url(final_url.clone()))
                    .ok()
                    .flatten()
            });
            match matched {
                Some(matched) => (
                    self.site,
                    matched.pathname.groups.get("account").cloned().flatten(),
                ),
                None => (Site::Generic, None),
            }
        })
    }

    fn capabilities(&self) -> &[Capability] {
        &[Capability::FetchHttps]
    }
}
