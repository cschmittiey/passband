//! One policy for page, oEmbed, and eventual media requests. No host ambient
//! client, proxy, redirect policy, or resolver reaches the HTTP connector.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Name, Resolve, Resolving};
use reqwest::header::{CONTENT_ENCODING, CONTENT_TYPE, LOCATION};
use rustls::{ClientConfig, RootCertStore};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::Semaphore;
use url::Host;

use crate::target::{checked_host, private_ip};
use crate::{HandlerError, HttpFetcher, HttpResponse, Url};

#[cfg(test)]
mod tests;

/// Per-fetch ceilings, including every redirect. Configuration may lower but
/// not raise the SDK's hard limits.
#[derive(Debug, Clone, Copy)]
pub struct FetchLimits {
    pub max_bytes: usize,
    pub max_redirects: usize,
    pub timeout: Duration,
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self {
            max_bytes: crate::model::MAX_BODY_BYTES,
            max_redirects: 4,
            timeout: Duration::from_secs(5),
        }
    }
}

/// Native, direct HTTPS transport for trusted handlers. Reuse an instance;
/// call it from a dedicated synchronous worker (outside any Tokio context).
/// This SDK implements the outbound fetch policy, not deployment-level
/// controls such as egress firewalls, concurrency limits, or cache policy.
pub struct SsrfGuard {
    runtime: Option<Runtime>,
    network: SystemNetwork,
    limits: FetchLimits,
}

impl SsrfGuard {
    pub fn new(limits: FetchLimits) -> std::io::Result<Self> {
        let ceiling = FetchLimits::default();
        Ok(Self {
            runtime: Some(make_runtime()?),
            network: SystemNetwork {
                dns_slots: Arc::new(Semaphore::new(DNS_SLOTS)),
                tls: tls_config(RootCertStore {
                    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                })?,
            },
            limits: FetchLimits {
                max_bytes: limits.max_bytes.min(ceiling.max_bytes),
                max_redirects: limits.max_redirects.min(ceiling.max_redirects),
                timeout: limits.timeout.min(ceiling.timeout),
            },
        })
    }
}

const DNS_SLOTS: usize = 4;

fn tls_config(roots: RootCertStore) -> std::io::Result<ClientConfig> {
    // A local verifier, not an OS TLS backend that might perform its own
    // AIA/CRL URL fetches outside the pinning and request budget.
    Ok(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(std::io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

fn make_runtime() -> std::io::Result<Runtime> {
    Builder::new_current_thread()
        .max_blocking_threads(DNS_SLOTS)
        .enable_all()
        .build()
}

impl Drop for SsrfGuard {
    fn drop(&mut self) {
        // getaddrinfo may still be running after its awaiting request times
        // out. Do not turn a bounded request into an unbounded teardown.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl HttpFetcher for SsrfGuard {
    fn get(&self, url: &Url) -> Result<HttpResponse, HandlerError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(HandlerError::RequiresBlockingThread);
        }
        self.runtime
            .as_ref()
            .expect("guard runtime")
            .block_on(guarded_fetch(url, &self.network, self.limits))
    }

    fn hub_guard(&self) -> Option<&Self> {
        Some(self)
    }
}

// The connector takes the already checked addresses, not a resolvable string.
struct PinnedTarget<'a> {
    url: &'a Url,
    addrs: Vec<SocketAddr>,
}

trait Network {
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HandlerError>;
    async fn get(&self, pin: PinnedTarget<'_>, max_bytes: usize) -> Result<Hop, HandlerError>;
}

enum Hop {
    Redirect(String),
    Body {
        content_type: Option<String>,
        body: Vec<u8>,
    },
}

// r[impl req-ext-03]
async fn guarded_fetch(
    url: &Url,
    net: &impl Network,
    limits: FetchLimits,
) -> Result<HttpResponse, HandlerError> {
    if limits.timeout.is_zero() {
        return Err(HandlerError::TimedOut);
    }
    tokio::time::timeout(limits.timeout, async {
        let mut url = url.clone();
        for hop in 0..=limits.max_redirects {
            let host = checked_host(&url)?;
            let port = url
                .port_or_known_default()
                .ok_or(crate::UrlRejection::InvalidUrl)?;
            let addrs = match host {
                Host::Domain(name) => net.lookup(name, port).await?,
                Host::Ipv4(ip) => vec![SocketAddr::new(ip.into(), port)],
                Host::Ipv6(ip) => vec![SocketAddr::new(ip.into(), port)],
            };
            if addrs.is_empty() || addrs.len() > 32 {
                return Err(HandlerError::Dns);
            }
            if let Some(blocked) = addrs.iter().map(SocketAddr::ip).find(|&ip| private_ip(ip)) {
                return Err(HandlerError::BlockedAddress(blocked));
            }
            url.set_fragment(None);
            match net
                .get(PinnedTarget { url: &url, addrs }, limits.max_bytes)
                .await?
            {
                Hop::Redirect(location) => {
                    if hop == limits.max_redirects {
                        return Err(HandlerError::RedirectLimit);
                    }
                    url = url
                        .join(&location)
                        .map_err(|_| HandlerError::InvalidRedirect)?;
                },
                Hop::Body { content_type, body } => {
                    return Ok(HttpResponse {
                        final_url: url,
                        content_type,
                        body,
                    });
                },
            }
        }
        Err(HandlerError::RedirectLimit)
    })
    .await
    .map_err(|_| HandlerError::TimedOut)?
}

struct SystemNetwork {
    dns_slots: Arc<Semaphore>,
    tls: ClientConfig,
}

impl Network for SystemNetwork {
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HandlerError> {
        // Use an absolute DNS name so local resolver search suffixes never
        // turn a public name into an unrelated implicit destination.
        let host = format!("{}.", host.trim_end_matches('.'));
        let slot = self
            .dns_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| HandlerError::Dns)?;
        tokio::task::spawn_blocking(move || {
            // Hold the slot even if the HTTP caller times out. getaddrinfo
            // cannot be cancelled; never accumulate a queue of DNS work.
            let _slot = slot;
            (host.as_str(), port)
                .to_socket_addrs()
                .map(|answers| answers.take(33).collect())
        })
        .await
        .map_err(|_| HandlerError::Dns)?
        .map_err(|_| HandlerError::Dns)
    }

    async fn get(&self, pin: PinnedTarget<'_>, max_bytes: usize) -> Result<Hop, HandlerError> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .tls_backend_preconfigured(self.tls.clone())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .referer(false)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .http1_only()
            .http1_max_headers(64)
            .pool_max_idle_per_host(0)
            .dns_resolver(Arc::new(PinnedDns {
                name: pin.url.domain().map(str::to_owned),
                addrs: pin.addrs.clone(),
            }))
            .build()
            .map_err(|_| HandlerError::Http)?;
        let mut response = client
            .get(pin.url.clone())
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .header(reqwest::header::USER_AGENT, "Passband-Link-Preview/0.1")
            .send()
            .await
            .map_err(|_| HandlerError::Http)?;
        if !response.remote_addr().is_some_and(|peer| {
            pin.addrs.iter().any(|addr| {
                addr.port() == peer.port() && addr.ip().to_canonical() == peer.ip().to_canonical()
            })
        }) {
            return Err(HandlerError::PeerMismatch);
        }
        let status = response.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let mut values = response.headers().get_all(LOCATION).iter();
            let location = values
                .next()
                .and_then(|value| value.to_str().ok())
                .filter(|value| !value.is_empty() && value.len() <= 8192)
                .ok_or(HandlerError::InvalidRedirect)?;
            if values.next().is_some() {
                return Err(HandlerError::InvalidRedirect);
            }
            return Ok(Hop::Redirect(location.to_owned()));
        }
        if !status.is_success() {
            return Err(HandlerError::Status(status.as_u16()));
        }
        if response
            .headers()
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(HandlerError::ContentEncoding);
        }
        if response
            .content_length()
            .is_some_and(|len| len > max_bytes as u64)
        {
            return Err(HandlerError::ByteLimit);
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| HandlerError::Http)? {
            append_chunk(&mut body, &chunk, max_bytes)?;
        }
        Ok(Hop::Body { content_type, body })
    }
}

fn append_chunk(body: &mut Vec<u8>, chunk: &[u8], max_bytes: usize) -> Result<(), HandlerError> {
    if chunk.len() > max_bytes.saturating_sub(body.len()) {
        return Err(HandlerError::ByteLimit);
    }
    body.extend_from_slice(chunk);
    Ok(())
}

/// No fallback DNS. The connector receives only the per-hop snapshot, while
/// the original hostname remains in the HTTPS URL for SNI/cert verification.
struct PinnedDns {
    name: Option<String>,
    addrs: Vec<SocketAddr>,
}

impl Resolve for PinnedDns {
    fn resolve(&self, name: Name) -> Resolving {
        let addrs = (self.name.as_deref() == Some(name.as_str())).then(|| self.addrs.clone());
        Box::pin(async move {
            let addrs = addrs.ok_or_else(|| std::io::Error::other("name was not pinned"))?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}
