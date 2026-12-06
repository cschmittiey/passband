//! Sender-only link previews for an E2EE draft (RFC 002 section 3.3).
//!
//! Call this explicitly from the compose path with the client's local fetcher
//! (or a user-enabled personal/oblivious proxy). This does not persist the URL
//! or attach the card; a sender may put the result inside an MLS envelope.
//! Recipients only render that enclosed card; sync and rendering never call
//! this hook. A public Hub uses the SDK's separate `unfurl_public` admission.

use passband_proto::{SpaceId, SpaceVisibility};
use passband_sdk_handler::ExecMode;
pub use passband_sdk_handler::{
    HandlerError, HttpFetcher, HttpResponse, Registry, UnfurlCard, Url,
};

use crate::{Core, CoreError};

#[derive(Debug, thiserror::Error)]
pub enum UnfurlError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("only an E2EE draft can use the sender-local preview hook")]
    NotE2ee,
    #[error(transparent)]
    Fetch(#[from] HandlerError),
}

impl Core {
    /// Generate a card before submitting an E2EE draft. Run on the client's
    /// worker thread; the injected fetcher may block. No Hub transport is
    /// passed in and the room's cached visibility selects the allowed path.
    pub fn unfurl_e2ee_draft(
        &self,
        space: SpaceId,
        url: &Url,
        registry: &Registry,
        local: &dyn HttpFetcher,
    ) -> Result<UnfurlCard, UnfurlError> {
        let visibility = self
            .cache()
            .visibility(space)?
            .ok_or(CoreError::UnknownSpace(space))?;
        if visibility != SpaceVisibility::E2eePrivate {
            return Err(UnfurlError::NotE2ee);
        }
        Ok(registry.unfurl(url, local, ExecMode::LocalE2ee)?)
    }
}
