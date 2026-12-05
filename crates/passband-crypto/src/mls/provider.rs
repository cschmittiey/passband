//! The OpenMLS provider for the one E2EE cipher suite RFC 002 §2.4 pins.
//!
//! # Why a wrapper and not upstream's X-Wing provider
//!
//! `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (`0x004D`) is advertised
//! upstream only by `openmls_libcrux_crypto`, which brings a second set of
//! primitives (libcrux ChaCha20-Poly1305, Ed25519, SHA-2, ML-KEM) next to the
//! RustCrypto ones this workspace already links. Issue #5 rules that out ("use
//! `openmls` + `ml-kem`/`x-wing` only").
//!
//! `openmls_rust_crypto` already has every primitive the suite needs: its HPKE
//! layer maps `HpkeKemType::XWingKemDraft6` to `hpke-rs-rust-crypto`, which runs
//! RustCrypto's `x-wing` crate (draft-connolly-cfrg-xwing-kem-06, the same
//! draft libcrux implements); ChaCha20-Poly1305, HKDF-SHA-256 and Ed25519 are
//! the same code the classical suites use. Only its `supports()` list omits the
//! suite. [`PassbandCrypto`] delegates every primitive unchanged and widens that
//! list to exactly `0x004D`, and narrows it at the same time: no other suite is
//! supported, so a peer cannot negotiate a group down to a classical KEM.
//!
//! "Widening a list" is a claim, so it is tested rather than trusted:
//! `tests/mls_interop.rs` runs a full group between this provider and upstream's
//! libcrux provider in both directions (X-Wing encapsulation by one, decapsulation
//! by the other).

use openmls::prelude::tls_codec::SecretVLBytes;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError as MlsCryptoError, ExporterSecret, HashType, HpkeCiphertext,
    HpkeConfig, HpkeKeyPair, KemOutput, SignatureScheme,
};

/// The OpenMLS code point of the only E2EE suite (RFC 002 §2.4).
pub(crate) const XWING_SUITE: Ciphersuite =
    Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

/// RustCrypto primitives, restricted to the X-Wing suite.
#[derive(Debug, Default)]
pub struct PassbandCrypto(RustCrypto);

/// Everything OpenMLS needs for one device: the restricted crypto above plus an
/// in-memory key/value store holding the group state, which
/// [`crate::Group::to_bytes`] serializes so a client can persist it (SQLite).
#[derive(Debug, Default)]
pub struct PassbandProvider {
    crypto: PassbandCrypto,
    storage: MemoryStorage,
}

impl PassbandProvider {
    pub(crate) fn with_storage(storage: MemoryStorage) -> Self {
        Self {
            crypto: PassbandCrypto::default(),
            storage,
        }
    }
}

impl OpenMlsProvider for PassbandProvider {
    type CryptoProvider = PassbandCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto.0
    }
}

impl OpenMlsCrypto for PassbandCrypto {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), MlsCryptoError> {
        if ciphersuite == XWING_SUITE {
            Ok(())
        } else {
            Err(MlsCryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        vec![XWING_SUITE]
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, MlsCryptoError> {
        self.0.hkdf_extract(hash_type, salt, ikm)
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, MlsCryptoError> {
        self.0.hmac(hash_type, key, message)
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, MlsCryptoError> {
        self.0.hkdf_expand(hash_type, prk, info, okm_len)
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, MlsCryptoError> {
        self.0.hash(hash_type, data)
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, MlsCryptoError> {
        self.0.aead_encrypt(alg, key, data, nonce, aad)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, MlsCryptoError> {
        self.0.aead_decrypt(alg, key, ct_tag, nonce, aad)
    }

    fn signature_key_gen(
        &self,
        alg: SignatureScheme,
    ) -> Result<(Vec<u8>, Vec<u8>), MlsCryptoError> {
        self.0.signature_key_gen(alg)
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), MlsCryptoError> {
        self.0.verify_signature(alg, data, pk, signature)
    }

    fn sign(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        key: &[u8],
    ) -> Result<Vec<u8>, MlsCryptoError> {
        self.0.sign(alg, data, key)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, MlsCryptoError> {
        self.0.hpke_seal(config, pk_r, info, aad, ptxt)
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, MlsCryptoError> {
        self.0.hpke_open(config, input, sk_r, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), MlsCryptoError> {
        self.0
            .hpke_setup_sender_and_export(config, pk_r, info, exporter_context, exporter_length)
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, MlsCryptoError> {
        self.0.hpke_setup_receiver_and_export(
            config,
            enc,
            sk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, MlsCryptoError> {
        self.0.derive_hpke_keypair(config, ikm)
    }
}
