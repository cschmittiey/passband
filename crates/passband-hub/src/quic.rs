// SPDX-License-Identifier: AGPL-3.0-only

//! QUIC / WebTransport listener (RFC 003 §2.1 primary transport).
//!
//! # Forcing the hybrid group without a lazy acceptor
//!
//! The TCP listener ([`crate::server`]) forces `X25519MLKEM768` whenever the
//! client offers it by choosing between two rustls configs *after* reading the
//! ClientHello (`HubTls::config_for`). QUIC has no equivalent hook: quinn hands
//! rustls its config once, before any ClientHello exists, because the Initial
//! packet keys and the TLS session are set up together.
//!
//! Two things go wrong if the obvious substitute is tried:
//!
//! * **Group order alone is not enough.** rustls prefers a key share the client
//!   already sent over a HelloRetryRequest, so a client that lists X25519 first
//!   would keep X25519 even with the hybrid listed first.
//! * **Holding back the initial keys breaks the protocol.** rustls itself notes
//!   that `initial_keys` is the natural place to reject a ClientHello, but at
//!   that point the client has not sent one.
//!
//! So [`HybridQuicCrypto`] defers the choice by one flight: it accepts the
//! connection with a placeholder session, buffers the first `CRYPTO` bytes,
//! parses the ClientHello's `supported_groups`, and only then instantiates the
//! real rustls session — hybrid-only if the hybrid group was offered, classical
//! otherwise. Every method of the session delegates to that real session after
//! the decision, so there is exactly one TLS state machine per connection; the
//! placeholder answers `is_handshaking() == true` and holds the initial keys from
//! the hybrid suite (which is a *cipher suite*, identical in both configs, so the
//! Initial packet keys are the same either way).
//!
//! The ClientHello parser is deliberately strict: it only answers "is group
//! `0x11ec` listed in `supported_groups`", and returns `None` (keep waiting) for
//! anything truncated. A malformed ClientHello is then rejected by rustls itself
//! with its own alert, which is the right place for that decision.

use std::sync::Arc;

use quinn::crypto::rustls::QuicServerConfig;
use quinn::crypto::{self, Keys, UnsupportedVersion};
use quinn::{ConnectionId, ServerConfig as QuicServerConfigOuter};
use quinn_proto::transport_parameters::TransportParameters;
use rustls::crypto::aws_lc_rs;
use rustls::{NamedGroup, ServerConfig as RustlsServerConfig};

use crate::tls::{KeyExchangePolicy, TlsSetupError, provider};

/// The `supported_groups` codepoint of `X25519MLKEM768` (draft-ietf-tls-ecdhe-mlkem).
pub const HYBRID_GROUP_ID: u16 = 0x11ec;

/// QUIC ALPN for WebTransport over HTTP/3.
pub const ALPN_WEBTRANSPORT: &[u8] = b"h3";

/// Builds a QUIC server crypto config that forces the hybrid group whenever the
/// client offers it (RFC 002 §2.5.4 `REQ-CRY-02`, applied to QUIC).
///
/// # Errors
/// A rustls configuration error (for example a certificate the provider
/// rejects).
pub fn crypto(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    policy: KeyExchangePolicy,
) -> Result<Arc<HybridQuicCrypto>, TlsSetupError> {
    Ok(Arc::new(HybridQuicCrypto {
        hybrid: Arc::new(
            QuicServerConfig::try_from(config(
                cert_chain.clone(),
                key.clone_key(),
                KeyExchangePolicy::RequireHybrid,
            )?)
            .map_err(|_| TlsSetupError::NoInitialSuite)?,
        ),
        classical: Arc::new(
            QuicServerConfig::try_from(config(cert_chain, key, KeyExchangePolicy::PreferHybrid)?)
                .map_err(|_| TlsSetupError::NoInitialSuite)?,
        ),
        policy,
        hybrid_groups: provider(KeyExchangePolicy::RequireHybrid)
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect(),
        classical_groups: provider(KeyExchangePolicy::PreferHybrid)
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect(),
    }))
}

/// One rustls config for one group policy.
fn config(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    policy: KeyExchangePolicy,
) -> Result<RustlsServerConfig, TlsSetupError> {
    let mut config = RustlsServerConfig::builder_with_provider(Arc::new(provider(policy)))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    config.alpn_protocols = vec![ALPN_WEBTRANSPORT.to_vec()];
    // 0-RTT stays off. RFC 003 §2.1 permits early data for idempotent reads but
    // requires every non-idempotent frame to be refused, and a QUIC 0-RTT stream
    // arrives before the Hub knows which frames it carries (REQ-SYN-06).
    // r[impl req-syn-06]
    config.max_early_data_size = 0;
    Ok(config)
}

/// A QUIC server config that picks its TLS config from the ClientHello.
pub struct HybridQuicCrypto {
    hybrid: Arc<QuicServerConfig>,
    classical: Arc<QuicServerConfig>,
    policy: KeyExchangePolicy,
    /// The groups the hybrid config offers, read once from its provider.
    hybrid_groups: Vec<NamedGroup>,
    /// The groups the classical config offers, in preference order.
    classical_groups: Vec<NamedGroup>,
}

impl HybridQuicCrypto {
    /// The config this policy selects for a client that offered (or did not
    /// offer) the hybrid group, for a test that must assert the *choice* rather
    /// than only that a handshake completed.
    ///
    /// A quinn `Connection` does not expose the negotiated group
    /// (`HandshakeData` carries ALPN and SNI only), so the assertion has to be
    /// made against the config, which is exactly the input rustls uses.
    #[must_use]
    pub fn config_for(&self, offers_hybrid: bool) -> &Arc<QuicServerConfig> {
        if offers_hybrid || self.policy == KeyExchangePolicy::RequireHybrid {
            &self.hybrid
        } else {
            &self.classical
        }
    }

    /// The key-exchange groups the selected config actually offers, in rustls
    /// order, so a test can assert the *choice* rather than trusting a comment.
    ///
    /// This reads the config's own crypto provider rather than re-listing the
    /// groups here: a second copy of the list would be a second thing to drift.
    #[must_use]
    pub fn groups_for(&self, offers_hybrid: bool) -> &[NamedGroup] {
        if offers_hybrid || self.policy == KeyExchangePolicy::RequireHybrid {
            &self.hybrid_groups
        } else {
            &self.classical_groups
        }
    }
}

/// A plain rustls server config with the Hub's TLS posture, for a QUIC stack that
/// wants the config rather than the `quinn::crypto::ServerConfig` wrapper
/// (`wtransport` takes the former).
///
/// # Errors
/// A rustls configuration error.
pub fn hybrid_rustls_config(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    policy: KeyExchangePolicy,
) -> Result<RustlsServerConfig, TlsSetupError> {
    config(cert_chain, key, policy)
}

/// The Hub's TLS posture as a `quinn` server config, for a QUIC stack that takes
/// quinn's wrapper rather than a plain rustls config.
///
/// # Errors
/// A TLS or QUIC configuration error.
pub fn quinn_server_config(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    policy: KeyExchangePolicy,
) -> Result<QuicServerConfig, TlsSetupError> {
    QuicServerConfig::try_from(config(cert_chain, key, policy)?)
        .map_err(|_| TlsSetupError::NoInitialSuite)
}

impl std::fmt::Debug for HybridQuicCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridQuicCrypto")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl crypto::ServerConfig for HybridQuicCrypto {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        // Both configs use the same initial cipher suite, so this is not a
        // decision yet — it only has to be a valid QUIC initial key set.
        self.hybrid.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.hybrid.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        Box::new(DeferredSession {
            hybrid: self.hybrid.clone(),
            classical: self.classical.clone(),
            policy: self.policy,
            version,
            params: *params,
            seen: Vec::new(),
            inner: None,
        })
    }
}

/// The placeholder session that defers the TLS config choice by one flight.
struct DeferredSession {
    hybrid: Arc<QuicServerConfig>,
    classical: Arc<QuicServerConfig>,
    policy: KeyExchangePolicy,
    version: u32,
    params: TransportParameters,
    /// Buffered `CRYPTO` bytes, up to and including the ClientHello.
    seen: Vec<u8>,
    /// The real session, once the ClientHello has been read.
    inner: Option<Box<dyn crypto::Session>>,
}

/// Upper bound on the pre-decision buffer. A ClientHello is a few hundred bytes;
/// anything approaching this is not one, and holding an unbounded buffer per
/// half-open connection would be a memory amplifier.
pub const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;

impl crypto::Session for DeferredSession {
    // r[impl req-cry-02]
    fn initial_keys(&self, dst_cid: &ConnectionId, _side: quinn::Side) -> Keys {
        // Never called on the server (quinn takes these from `ServerConfig`), but
        // the hybrid config is the one that must not fall back.
        crypto::ServerConfig::initial_keys(&*self.hybrid, self.version, dst_cid)
            .expect("QUIC v1 is always supported")
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.as_ref()?.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.as_ref()?.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        // 0-RTT is disabled on every config, so there is never a key to return.
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        // Servers never accept early data here; the answer a client reads comes
        // from the handshake itself.
        None
    }

    fn is_handshaking(&self) -> bool {
        self.inner
            .as_ref()
            .is_none_or(|session| session.is_handshaking())
    }

    // r[impl req-cry-02]
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, quinn_proto::TransportError> {
        if let Some(inner) = self.inner.as_mut() {
            return inner.read_handshake(buf);
        }
        self.seen.extend_from_slice(buf);
        let Some(groups) = client_hello_groups(&self.seen) else {
            if self.seen.len() > MAX_CLIENT_HELLO_BYTES {
                return Err(quinn_proto::TransportError {
                    code: quinn_proto::TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: "ClientHello exceeds the pre-decision buffer".into(),
                });
            }
            return Ok(false);
        };
        let chose_hybrid = groups.contains(&HYBRID_GROUP_ID);
        // RequireHybrid refuses a classical-only client instead of falling back;
        // a refused handshake is the rule, so an error here is the correct
        // outcome and rustls will alert the peer.
        let chosen = if chose_hybrid || self.policy == KeyExchangePolicy::RequireHybrid {
            &self.hybrid
        } else {
            &self.classical
        };
        let mut inner: Box<dyn crypto::Session> =
            crypto::ServerConfig::start_session(chosen.clone(), self.version, &self.params);
        let ready = inner.read_handshake(&self.seen)?;
        self.seen = Vec::new();
        self.inner = Some(inner);
        Ok(ready)
    }

    fn transport_parameters(
        &self,
    ) -> Result<Option<TransportParameters>, quinn_proto::TransportError> {
        match self.inner.as_ref() {
            Some(inner) => inner.transport_parameters(),
            None => Ok(None),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.inner.as_mut()?.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<crypto::KeyPair<Box<dyn crypto::PacketKey>>> {
        self.inner.as_mut()?.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.is_valid_retry(orig_dst_cid, header, payload))
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), crypto::ExportKeyingMaterialError> {
        match self.inner.as_ref() {
            Some(inner) => inner.export_keying_material(output, label, context),
            // Before the handshake there is no exporter, and pretending there is
            // would let a possession proof bind to nothing.
            None => Err(crypto::ExportKeyingMaterialError {}),
        }
    }
}

/// `supported_groups` from a TLS ClientHello, or `None` if it is not complete.
///
/// Only answers the one question the caller asks. Anything it cannot parse is
/// `None` (wait for more bytes); a ClientHello that is malformed *and* complete
/// is rustls's to reject, with the correct alert.
#[must_use]
pub fn client_hello_groups(handshake: &[u8]) -> Option<Vec<u16>> {
    // handshake_type(1) || length(3) || body
    if handshake.len() < 4 || handshake[0] != 1 {
        return None;
    }
    let len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    if handshake.len() < 4 + len {
        return None;
    }
    let body = &handshake[4..4 + len];
    // legacy_version(2) || random(32) || session_id(1+n) || cipher_suites(2+n)
    // || compression_methods(1+n) || extensions(2+n)
    let mut cursor = 2 + 32;
    let session_id = usize::from(*body.get(cursor)?);
    cursor += 1 + session_id;
    let suites = u16::from_be_bytes([*body.get(cursor)?, *body.get(cursor + 1)?]) as usize;
    cursor += 2 + suites;
    let compression = usize::from(*body.get(cursor)?);
    cursor += 1 + compression;
    let extensions_len = u16::from_be_bytes([*body.get(cursor)?, *body.get(cursor + 1)?]) as usize;
    cursor += 2;
    let end = cursor + extensions_len;
    if end > body.len() {
        return None;
    }
    while cursor + 4 <= end {
        let kind = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[cursor + 2], body[cursor + 3]]));
        cursor += 4;
        if cursor + ext_len > end {
            return None;
        }
        if kind == 10 {
            // supported_groups: list_length(2) || group(2)*
            let list = &body[cursor..cursor + ext_len];
            let mut groups = Vec::with_capacity(list.len() / 2);
            let mut offset = 2;
            while offset + 2 <= list.len() {
                groups.push(u16::from_be_bytes([list[offset], list[offset + 1]]));
                offset += 2;
            }
            return Some(groups);
        }
        cursor += ext_len;
    }
    // A ClientHello without `supported_groups` offers no group at all.
    Some(Vec::new())
}

/// The quinn server config for the WebTransport listener.
///
/// # Errors
/// A TLS or QUIC configuration error.
pub fn server_config(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    policy: KeyExchangePolicy,
) -> Result<QuicServerConfigOuter, TlsSetupError> {
    Ok(QuicServerConfigOuter::with_crypto(crypto(
        cert_chain, key, policy,
    )?))
}

/// The hybrid group a policy selects when the client offers it, so a test does
/// not hardcode a codepoint.
#[must_use]
pub const fn hybrid_group() -> NamedGroup {
    NamedGroup::X25519MLKEM768
}

/// The provider's hybrid key-exchange group, for a test that needs the
/// `SupportedKxGroup` rather than the enum.
#[must_use]
pub fn hybrid_kx() -> &'static dyn rustls::crypto::SupportedKxGroup {
    aws_lc_rs::kx_group::X25519MLKEM768
}
