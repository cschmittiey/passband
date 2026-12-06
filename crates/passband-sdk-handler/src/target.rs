//! Shared URL and address policy. Parsing and the HTTP client use the same URL type.
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UrlRejection {
    #[error("scheme `{scheme}` is not fetchable; use https")]
    UnsupportedScheme { scheme: String },
    #[error("url has no host")]
    MissingHost,
    #[error("invalid or oversized URL")]
    InvalidUrl,
    #[error("host `{host}` is not a public destination")]
    PrivateHost { host: String },
    #[error("url embeds credentials")]
    CredentialsInUrl,
}

/// A syntax- and literal-checked HTTPS URL. Hostnames still require guarded DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkTarget {
    url: Url,
    host: String,
}

impl LinkTarget {
    pub fn scheme(&self) -> &str {
        self.url.scheme()
    }

    /// Normalized host without brackets, port, or userinfo.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Normalized path and query, without the fragment.
    pub fn path(&self) -> &str {
        &self.url[url::Position::BeforePath..url::Position::AfterQuery]
    }
}

impl fmt::Display for LinkTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.url.fmt(f)
    }
}

const MAX_URL_BYTES: usize = 8192;

/// Validates URL syntax and literal destinations, without resolving names.
pub fn validate_url(input: &str) -> Result<LinkTarget, UrlRejection> {
    if input.len() > MAX_URL_BYTES {
        return Err(UrlRejection::InvalidUrl);
    }
    let mut url = Url::parse(input).map_err(|error| match error {
        url::ParseError::EmptyHost => UrlRejection::MissingHost,
        url::ParseError::RelativeUrlWithoutBase => UrlRejection::UnsupportedScheme {
            scheme: input.to_owned(),
        },
        _ => UrlRejection::InvalidUrl,
    })?;
    let host = match checked_host(&url)? {
        Host::Domain(name) => name.to_owned(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    url.set_fragment(None);
    Ok(LinkTarget { url, host })
}

pub(crate) fn checked_host(url: &Url) -> Result<Host<&str>, UrlRejection> {
    if url.as_str().len() > MAX_URL_BYTES {
        return Err(UrlRejection::InvalidUrl);
    }
    if url.scheme() != "https" {
        return Err(UrlRejection::UnsupportedScheme {
            scheme: url.scheme().to_owned(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlRejection::CredentialsInUrl);
    }
    let host = url.host().ok_or(UrlRejection::MissingHost)?;
    let blocked = match host {
        Host::Domain(name) => private_name(name),
        Host::Ipv4(ip) => private_v4(ip),
        Host::Ipv6(ip) => private_v6(ip),
    };
    if blocked {
        Err(UrlRejection::PrivateHost {
            host: host.to_string(),
        })
    } else {
        Ok(host)
    }
}

/// Checks a bare hostname or literal address. This does not resolve DNS.
pub fn is_private_host(host: &str) -> bool {
    if let Ok(ip) = host.parse() {
        return private_ip(ip);
    }
    match Host::parse(host) {
        Ok(Host::Domain(name)) => private_name(&name),
        Ok(Host::Ipv4(ip)) => private_v4(ip),
        Ok(Host::Ipv6(ip)) => private_v6(ip),
        Err(_) => false,
    }
}

fn private_name(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    // Don't involve OS search domains for single-label names or mDNS. Check
    // DNS results as well: arbitrary names can resolve to the same addresses.
    !name.contains('.')
        || name.ends_with(".localhost")
        || name.ends_with(".local")
        || name.ends_with(".internal")
        || name == "metadata.google"
}

pub(crate) fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => private_v4(ip),
        IpAddr::V6(ip) => private_v6(ip),
    }
}

// IANA IPv4 Special-Purpose Address Registry (2025-10-09), multicast and
// reserved ranges, plus Azure's platform virtual IP. Deny the deprecated
// 6to4 relay block conservatively; keep globally reachable PCP/TURN anycast.
fn private_v4(ip: Ipv4Addr) -> bool {
    match ip.octets() {
        [192, 0, 0, 9 | 10] => false,
        [0 | 10 | 127 | 224..=255, ..]
        | [100, 64..=127, ..]
        | [169, 254, ..]
        | [172, 16..=31, ..]
        | [192, 0, 0 | 2, _]
        | [192, 88, 99, _]
        | [192, 168, ..]
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _]
        | [168, 63, 129, 16] => true,
        _ => false,
    }
}

fn private_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return private_v4(v4);
    }
    let [a, b, c, d, _, _, g, h] = ip.segments();
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    match ip.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => private_v4(v4(g, h)),
        [0x2002, ..] => private_v4(v4(b, c)),
        // Teredo carries both a server address and an inverted client address.
        [0x2001, 0, ..] => private_v4(v4(c, d)) || private_v4(v4(!g, !h)),
        [0x2001, 1, 0, 0, 0, 0, 0, 1..=3]
        | [0x2001, 3, ..]
        | [0x2001, 4, 0x112, ..]
        | [0x2001, 0x20..=0x3f, ..] => false,
        [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x3fff | 0x5f00, ..] => true,
        // Deny other space outside current global unicast, including ULA,
        // link-local, multicast, and discard/dummy space.
        _ => a & 0xe000 != 0x2000,
    }
}
