// SPDX-License-Identifier: AGPL-3.0-only

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use futures_util::future::try_join_all;
use js_sys::Uint8Array;
use passband_crypto::IdentityState;
use passband_proto::{AuthorEvidence, EvidenceRef, PrincipalId, canonical_decode};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    RequestCache, RequestCredentials, RequestInit, RequestMode, RequestRedirect, Response,
};

use crate::trust::{self, Checked};

pub const NOT_FOUND: &str = "No public page at this link";

// These are local resource limits, not wire limits. Even a valid response
// exceeding them doesn't get partially rendered as if it were complete.
const MAX_RESPONSE: u32 = 16 * 1024 * 1024;

#[derive(Default)]
pub struct Client {
    evidence: RefCell<BTreeMap<EvidenceRef, Rc<IdentityState>>>,
}

pub type Refs = BTreeMap<PrincipalId, EvidenceRef>;

pub fn references(values: &[EvidenceRef]) -> Checked<Refs> {
    let mut result = BTreeMap::new();
    for reference in values {
        if result.insert(reference.principal, *reference).is_some() {
            return Err("Ambiguous signing evidence".into());
        }
    }
    Ok(result)
}

pub fn named(refs: &Refs, principal: PrincipalId) -> Checked<EvidenceRef> {
    refs.get(&principal)
        .copied()
        .ok_or_else(|| "Required signing evidence was not named".into())
}

impl Client {
    pub async fn get<T: for<'a> minicbor::Decode<'a, ()>>(&self, path: &str) -> Checked<T> {
        canonical_decode(&self.bytes(path, false).await?).map_err(|error| error.to_string())
    }

    pub async fn bytes(&self, path: &str, immutable: bool) -> Checked<Vec<u8>> {
        let window = web_sys::window().ok_or("Browser window is unavailable")?;
        let options = RequestInit::new();
        options.set_method("GET");
        options.set_credentials(RequestCredentials::Omit);
        options.set_mode(RequestMode::SameOrigin);
        options.set_redirect(RequestRedirect::Error);
        options.set_cache(if immutable {
            RequestCache::Default
        } else {
            RequestCache::NoCache
        });
        let response: Response = JsFuture::from(window.fetch_with_str_and_init(path, &options))
            .await
            .map_err(|_| "The public reader could not reach the Hub")?
            .dyn_into()
            .map_err(|_| "Invalid HTTP response")?;
        match response.status() {
            200 => {},
            404 => return Err(NOT_FOUND.into()),
            status => return Err(format!("The public reader is unavailable (HTTP {status})")),
        }
        let body = response
            .array_buffer()
            .map_err(|_| "The response could not be read")?;
        let body = JsFuture::from(body)
            .await
            .map_err(|_| "The response was interrupted")?;
        let bytes = Uint8Array::new(&body);
        if bytes.length() > MAX_RESPONSE {
            return Err("The public response is too large to read here".into());
        }
        Ok(bytes.to_vec())
    }

    pub fn identity(&self, reference: EvidenceRef) -> Checked<Rc<IdentityState>> {
        self.evidence
            .borrow()
            .get(&reference)
            .cloned()
            .ok_or_else(|| "Missing verified key log".into())
    }

    // r[impl req-rdr-02+3]
    // r[related req-rdr-09] The protocol's immutable cache key is used only for
    // an exact key-log head. Purge and moderation freshness are view concerns.
    pub async fn ensure(&self, references: impl IntoIterator<Item = EvidenceRef>) -> Checked<()> {
        let missing: std::collections::BTreeSet<_> = references
            .into_iter()
            .filter(|reference| !self.evidence.borrow().contains_key(reference))
            .collect();
        let verified = try_join_all(missing.into_iter().map(|reference| async move {
            let path = format!(
                "/v1/keylogs/{}/{}",
                reference.principal.to_hex(),
                reference.head_log_seq
            );
            let data = self.bytes(&path, true).await?;
            let evidence: AuthorEvidence =
                canonical_decode(&data).map_err(|error| error.to_string())?;
            Ok::<_, String>((reference, Rc::new(trust::replay(reference, evidence)?)))
        }))
        .await?;
        self.evidence.borrow_mut().extend(verified);
        Ok(())
    }
}
