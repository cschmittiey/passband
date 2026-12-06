//! Native Link Handler registry and guarded HTTPS fetch (RFC 004 section 4).
//!
//! Only the sending client may fetch an E2EE preview. Native custom handlers
//! are trusted Rust code; this crate does not host third-party WASM.

mod metadata;
mod model;
#[cfg(all(feature = "native-http", not(target_arch = "wasm32")))]
mod network;
mod registry;
mod target;

pub use model::{
    ExecMode, HandlerError, HttpFetcher, HttpResponse, MediaKind, UnfurlCard, UnfurledMedia,
};
#[cfg(all(feature = "native-http", not(target_arch = "wasm32")))]
pub use network::{FetchLimits, SsrfGuard};
pub use registry::{LinkHandler, Registry};
pub use target::{LinkTarget, UrlRejection, is_private_host, validate_url};
pub use url::Url;

/// Network capability a handler may request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Capability {
    /// Issue one plain HTTPS `GET` to a host the user opened.
    FetchHttps,
    /// Read image pixels back for thumbhash generation.
    ReadMedia,
}

/// Least-authority capability grant for one handler invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilitySet {
    granted: Vec<Capability>,
}

impl CapabilitySet {
    /// An empty grant: the handler can do nothing until the host adds rights.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Grants `capability`, ignoring repeats.
    pub fn grant(&mut self, capability: Capability) {
        if !self.granted.contains(&capability) {
            self.granted.push(capability);
        }
    }

    /// Returns `true` when `capability` is held.
    #[must_use]
    pub fn allows(&self, capability: Capability) -> bool {
        self.granted.contains(&capability)
    }

    /// Number of distinct capabilities held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.granted.len()
    }

    /// Returns `true` when no capability is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.granted.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_targets_are_accepted_with_normalized_host() {
        let target = validate_url("https://ArXiv.org/abs/2401.00001").expect("public https url");
        assert_eq!(target.scheme(), "https");
        assert_eq!(target.host(), "arxiv.org");
        assert_eq!(target.path(), "/abs/2401.00001");
        assert_eq!(target.to_string(), "https://arxiv.org/abs/2401.00001");
    }

    // r[related req-ext-03]
    #[test]
    fn private_and_loopback_hosts_are_refused() {
        for url in [
            "https://localhost/admin",
            "https://127.0.0.1/",
            "https://10.0.0.5/",
            "https://192.168.1.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://metadata.internal/",
            "https://100.64.0.1/",
            "https://[64:ff9b::a00:1]/",
            "https://[2002:7f00:1::]/",
            "https://[2001::ffff:80ff:fffe]/",
            "https://2130706433/",
            "https://168.63.129.16/",
            "https://198.18.0.1/",
            "https://[100:0:0:1::1]/",
            "https://[3fff::1]/",
            "https://[5f00::1]/",
        ] {
            let error = validate_url(url).expect_err(url);
            assert!(
                matches!(error, UrlRejection::PrivateHost { .. }),
                "{url} -> {error:?}"
            );
        }
    }

    #[test]
    fn schemes_and_credentials_are_refused() {
        assert_eq!(
            validate_url("http://example.com").unwrap_err(),
            UrlRejection::UnsupportedScheme {
                scheme: "http".into()
            }
        );
        assert_eq!(
            validate_url("file:///etc/passwd").unwrap_err(),
            UrlRejection::UnsupportedScheme {
                scheme: "file".into()
            }
        );
        assert_eq!(
            validate_url("https://user:pw@example.com/").unwrap_err(),
            UrlRejection::CredentialsInUrl
        );
        assert_eq!(
            validate_url("https://").unwrap_err(),
            UrlRejection::MissingHost
        );
        assert_eq!(
            validate_url("example.com").unwrap_err(),
            UrlRejection::UnsupportedScheme {
                scheme: "example.com".into()
            }
        );
    }

    #[test]
    fn capability_grants_are_least_authority() {
        let mut caps = CapabilitySet::empty();
        assert!(caps.is_empty());
        assert!(!caps.allows(Capability::FetchHttps));

        caps.grant(Capability::FetchHttps);
        caps.grant(Capability::FetchHttps);
        assert_eq!(caps.len(), 1);
        assert!(caps.allows(Capability::FetchHttps));
        assert!(!caps.allows(Capability::ReadMedia));
    }

    #[test]
    fn public_ipv6_literals_are_allowed() {
        let target = validate_url("https://[2606:4700::1111]/cdn").expect("public ipv6 literal");
        assert_eq!(target.host(), "2606:4700::1111");
        assert!(!is_private_host("2606:4700::1111"));
    }
}
