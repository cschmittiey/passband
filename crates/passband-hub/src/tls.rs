// SPDX-License-Identifier: AGPL-3.0-only

//! TLS for every Hub listener (RFC 002 §2.4, RFC 003 §2.1).
//!
//! TLS 1.3 only, with the hybrid `X25519MLKEM768` group preferred. There is
//! deliberately no downgrade flag and no environment escape hatch: the
//! protocol list is a constant, not configuration.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ClientHello;
use rustls::{NamedGroup, ServerConfig};

/// Key-exchange posture for a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyExchangePolicy {
    /// Hybrid first; classical groups remain for clients without ML-KEM.
    #[default]
    PreferHybrid,
    /// Refuse classical-only key shares (RFC 002 `REQ-CRY-02`, "when
    /// configured to require PQC").
    RequireHybrid,
}

/// Hybrid group every Hub selects when offered.
pub const HYBRID_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

#[derive(Debug, thiserror::Error)]
pub enum TlsSetupError {
    #[error("TLS configuration rejected: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("TLS configuration has no QUIC-compatible initial cipher suite")]
    NoInitialSuite,
    #[error("listener setup failed: {0}")]
    Io(String),
}

/// Crypto provider with the key-exchange groups for `policy`, hybrid first.
///
/// Group order alone is not enough: rustls prefers any key share the client
/// already sent over a HelloRetryRequest, so a client that lists X25519 first
/// would get X25519 even though it also offered the hybrid group. [`HubTls`]
/// closes that gap per handshake.
#[must_use]
pub fn provider(policy: KeyExchangePolicy) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = match policy {
        KeyExchangePolicy::PreferHybrid => vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
        ],
        KeyExchangePolicy::RequireHybrid => vec![aws_lc_rs::kx_group::X25519MLKEM768],
    };
    provider
}

/// Builds one server config for a fixed group policy. ALPN advertises h2 and
/// http/1.1. Listeners use [`HubTls`], which picks between two of these.
pub fn server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    policy: KeyExchangePolicy,
) -> Result<Arc<ServerConfig>, TlsSetupError> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider(policy)))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // 0-RTT stays off: no listener accepts early data until the frame layer
    // can tell idempotent reads from writes (RFC 003 §2.1, REQ-SYN-06).
    // r[impl req-syn-06]
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// Per-handshake TLS selection for a Hub listener (RFC 002 `REQ-CRY-02`).
///
/// If the ClientHello lists `X25519MLKEM768` among its supported groups at
/// all, the handshake runs with a hybrid-only config, so the Hub selects the
/// hybrid group even when the client sent only a classical key share first
/// (forcing a HelloRetryRequest). Clients without ML-KEM get the classical
/// fallback unless the policy requires hybrid. TLS 1.3 only, always.
#[derive(Clone)]
pub struct HubTls {
    classical_fallback: Arc<ServerConfig>,
    hybrid_only: Arc<ServerConfig>,
    policy: KeyExchangePolicy,
}

impl HubTls {
    // r[impl req-cry-02]
    pub fn new(
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        policy: KeyExchangePolicy,
    ) -> Result<Self, TlsSetupError> {
        Ok(Self {
            classical_fallback: server_config(
                cert_chain.clone(),
                key.clone_key(),
                KeyExchangePolicy::PreferHybrid,
            )?,
            hybrid_only: server_config(cert_chain, key, KeyExchangePolicy::RequireHybrid)?,
            policy,
        })
    }

    /// Config for one handshake, chosen from its ClientHello.
    // r[impl req-cry-02]
    #[must_use]
    pub fn config_for(&self, hello: &ClientHello<'_>) -> Arc<ServerConfig> {
        let offers_hybrid = hello
            .named_groups()
            .is_some_and(|groups| groups.contains(&HYBRID_GROUP));
        if offers_hybrid || self.policy == KeyExchangePolicy::RequireHybrid {
            self.hybrid_only.clone()
        } else {
            self.classical_fallback.clone()
        }
    }
}
