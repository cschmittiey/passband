//! The `Hello` possession proof (RFC 003 §2.3, `REQ-SYN-08`).
//!
//! A client and a Hub have to derive the same bytes here, so both use this module.

use passband_proto::{Signature, SignatureContext, signing_message};

/// `tls-exporter` label (RFC 9266 §2).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// Context mixed into the exporter so it cannot be reused for another purpose.
pub const EXPORTER_CONTEXT: &[u8] = b"passband:v1:hello-possession";

/// The digest a possession signature covers: BLAKE3 of canonical CBOR
/// `[domain, nonce, exporter]`.
///
/// `exporter` is the raw 32 bytes both ends export from the same handshake, so a
/// signature is good on exactly one connection.
#[must_use]
pub fn possession_digest(hub_nonce: &[u8; 32], exporter: &[u8]) -> [u8; 32] {
    // Written out so the preimage does not depend on a struct only this function
    // would use.
    let mut encoder = minicbor::Encoder::new(Vec::new());
    encoder
        .array(3)
        .expect("array header fits")
        .str(SignatureContext::HelloPossession.as_str())
        .expect("the domain is a short ASCII string")
        .bytes(hub_nonce)
        .expect("32 bytes fit")
        .bytes(exporter)
        .expect("exporter bytes fit");
    blake3::hash(&encoder.into_writer()).into()
}

/// Builds the signature a client puts in `Hello::Authenticated`. `sign` gets the
/// domain-separated message and signs it with the device key.
pub fn sign_possession(
    hub_nonce: &[u8; 32],
    exporter: &[u8],
    sign: impl FnOnce(&[u8]) -> Signature,
) -> Signature {
    let digest = possession_digest(hub_nonce, exporter);
    sign(&signing_message(SignatureContext::HelloPossession, &digest))
}
