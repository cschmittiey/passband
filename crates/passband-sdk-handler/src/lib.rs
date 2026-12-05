//! Pluggable Link Handler / unfurler SDK (RFC 004 §4).
//!
//! A Link Handler turns a shared URL into a preview — the native replacement
//! for `fxtwitter`, `vxtwitter`, and `8mb.video` link rewriting. Handlers run in
//! the client sandbox and never see URLs from E2EE rooms (RFC 002 §3.3).
//!
//! This skeleton owns the two pieces that must never diverge between handlers:
//! the least-authority capability declaration and the SSRF guard. The OpenGraph
//! and oEmbed extractors plus the registry land with M1-11.

use std::fmt;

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

/// Why a URL was refused before any request was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlRejection {
    /// Only `https` is fetched; plaintext and non-web schemes are refused.
    UnsupportedScheme { scheme: String },
    /// The URL has no host component.
    MissingHost,
    /// The host is a loopback, link-local, or private literal address.
    PrivateHost { host: String },
    /// The URL embeds credentials, which would leak them to the target.
    CredentialsInUrl,
}

impl fmt::Display for UrlRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme { scheme } => {
                write!(f, "scheme `{scheme}` is not fetchable; use https")
            },
            Self::MissingHost => f.write_str("url has no host"),
            Self::PrivateHost { host } => {
                write!(f, "host `{host}` resolves to a private or local address")
            },
            Self::CredentialsInUrl => f.write_str("url embeds credentials"),
        }
    }
}

impl std::error::Error for UrlRejection {}

/// A parsed, guard-validated link target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkTarget {
    scheme: String,
    host: String,
    path: String,
}

impl LinkTarget {
    /// Scheme, always `https` after validation.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Lowercased host, without port or userinfo.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Path and query, as written.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// Rebuilds `scheme://host/path` for the fetch layer.
impl fmt::Display for LinkTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}{}", self.scheme, self.host, self.path)
    }
}

/// Validates a shared URL against the SSRF guard rules.
///
/// Refuses non-`https` schemes, embedded credentials, and literal loopback,
/// private, link-local, and unique-local addresses so a handler cannot be
/// pointed at the Hub's own network (M1-11 adds DNS resolution checks).
///
/// # Errors
///
/// Returns a [`UrlRejection`] describing the first rule violated.
pub fn validate_url(input: &str) -> Result<LinkTarget, UrlRejection> {
    let (scheme, rest) =
        input
            .split_once("://")
            .ok_or_else(|| UrlRejection::UnsupportedScheme {
                scheme: input.to_string(),
            })?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" {
        return Err(UrlRejection::UnsupportedScheme { scheme });
    }

    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(UrlRejection::MissingHost);
    }
    if authority.contains('@') {
        return Err(UrlRejection::CredentialsInUrl);
    }

    let host = extract_host(authority)?.to_ascii_lowercase();
    if host.is_empty() {
        return Err(UrlRejection::MissingHost);
    }
    if is_private_host(&host) {
        return Err(UrlRejection::PrivateHost { host });
    }

    Ok(LinkTarget {
        scheme,
        host,
        path: path.to_string(),
    })
}

/// Strips an optional port and IPv6 brackets from a URL authority.
///
/// Bracketed literals keep every colon inside the brackets; only a port after
/// the closing bracket is discarded.
fn extract_host(authority: &str) -> Result<&str, UrlRejection> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (literal, tail) = rest.split_once(']').ok_or(UrlRejection::MissingHost)?;
        if !tail.is_empty() && !tail.starts_with(':') {
            return Err(UrlRejection::MissingHost);
        }
        return Ok(literal);
    }

    Ok(authority.split(':').next().unwrap_or_default())
}

/// Returns `true` for loopback, private, link-local, and reserved literals.
///
/// Covers the literal-address rules of REQ-EXT-03. The registry-complete list
/// (CGNAT, benchmarking, ULA, cloud metadata) and the DNS-rebinding checks
/// that resolve-then-connect protect against land with M1-11, so this is
/// `related` rather than `impl`.
// r[related req-ext-03]
#[must_use]
pub fn is_private_host(host: &str) -> bool {
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return true;
    }

    match host.parse::<std::net::IpAddr>() {
        Ok(address) => match address {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_documentation()
            },
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.to_ipv4_mapped().is_some_and(|v4| {
                        v4.is_loopback()
                            || v4.is_private()
                            || v4.is_link_local()
                            || v4.is_unspecified()
                    })
            },
        },
        Err(_) => false,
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
