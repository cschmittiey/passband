use serde::{Deserialize, Serialize};

use crate::{Url, UrlRejection};

pub(crate) const MAX_BODY_BYTES: usize = 512 * 1024;

/// The canonical native preview data (RFC 004 section 4.1), not a wire format.
/// Text is untrusted plain text; URLs do not grant permission to fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnfurlCard {
    pub canonical_url: String,
    pub provider: String,
    pub author_name: Option<String>,
    pub author_handle: Option<String>,
    pub title: Option<String>,
    pub body_excerpt: Option<String>,
    pub media: Vec<UnfurledMedia>,
    pub published_at_ms: Option<i64>,
    pub interactive_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnfurledMedia {
    pub url: String,
    pub kind: MediaKind,
    pub mime: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// Provided by a trusted host after obtaining/processing media, not by a
    /// third-party metadata document. Built-in metadata readers leave it empty.
    pub thumbhash: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Image,
    Video,
    Audio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecMode {
    HubPublic,
    LocalE2ee,
}

#[derive(Debug)]
pub struct HttpResponse {
    pub final_url: Url,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Narrow host-provided HTTPS GET interface. Local adapters must keep E2EE URLs
/// on the sender's device (or use only its opt-in personal/oblivious proxy).
/// A Hub invocation can only use the concrete native `SsrfGuard`
/// transport; it cannot substitute an arbitrary implementation of `get`.
pub trait HttpFetcher {
    fn get(&self, url: &Url) -> Result<HttpResponse, HandlerError>;

    #[cfg(all(feature = "native-http", not(target_arch = "wasm32")))]
    #[doc(hidden)]
    fn hub_guard(&self) -> Option<&crate::SsrfGuard> {
        None
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    #[error(transparent)]
    Url(#[from] UrlRejection),
    #[error("a Hub preview requires the guarded HTTPS transport")]
    GuardRequired,
    #[error("handler did not declare HTTPS fetching")]
    FetchNotGranted,
    #[error("handler exceeded its request budget")]
    FetchLimit,
    #[error("DNS lookup failed or returned an unusable address list")]
    Dns,
    #[error("DNS returned a blocked address: {0}")]
    BlockedAddress(std::net::IpAddr),
    #[error("HTTP connection did not use a checked peer")]
    PeerMismatch,
    #[error("preview fetch exceeded its deadline")]
    TimedOut,
    #[error("preview fetch exceeded its byte limit")]
    ByteLimit,
    #[error("preview fetch exceeded its redirect limit")]
    RedirectLimit,
    #[error("invalid HTTP redirect")]
    InvalidRedirect,
    #[error("fetch requires a blocking worker thread")]
    RequiresBlockingThread,
    #[error("HTTPS request failed")]
    Http,
    #[error("HTTPS server returned status {0}")]
    Status(u16),
    #[error("unsupported HTTP content encoding")]
    ContentEncoding,
    #[error("unsupported preview document")]
    UnsupportedDocument,
    #[error("no usable preview metadata")]
    NoPreview,
}
