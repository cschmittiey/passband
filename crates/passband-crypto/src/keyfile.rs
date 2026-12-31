//! A device key kept in an [age](https://age-encryption.org) file (RFC 002 §2.2).
//!
//! For programs with no platform keystore: the founder CLI, the MCP server and the agent
//! bridge. Native apps sign through their own keystore instead.

use std::path::Path;

pub use age::secrecy::SecretString;
use ed25519_consensus::SigningKey;
use passband_proto::{DeviceCert, PrincipalKeyLog, Signature};
use zeroize::Zeroizing;

/// Why a key file could not be used.
#[derive(Debug)]
pub enum KeyFileError {
    /// The file could not be read or decrypted. Names the file.
    Unreadable(String),
    /// The key log does not verify.
    Identity(crate::CryptoError),
    /// The key log holds no working certificate for this key.
    NotCertified,
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(why) => f.write_str(why),
            Self::Identity(error) => write!(f, "the identity does not verify: {error}"),
            Self::NotCertified => f.write_str("this identity has no active device with that key"),
        }
    }
}

impl std::error::Error for KeyFileError {}

/// A device's signing key and the certificate its principal gave it.
pub struct DeviceKey {
    key: SigningKey,
    cert: DeviceCert,
}

impl DeviceKey {
    /// Decrypts the 32-byte Ed25519 seed at `path` and finds its certificate in `log`.
    ///
    /// # Errors
    /// [`KeyFileError`] when the passphrase is wrong or the key is not in the log.
    pub fn open(
        path: &Path,
        passphrase: &SecretString,
        log: &PrincipalKeyLog,
    ) -> Result<Self, KeyFileError> {
        let unreadable = |e: &dyn std::fmt::Display| {
            KeyFileError::Unreadable(format!("{}: {e}", path.display()))
        };
        let file = std::fs::read(path).map_err(|e| unreadable(&e))?;
        let identity = age::scrypt::Identity::new(passphrase.clone());
        let seed = Zeroizing::new(age::decrypt(&identity, &file).map_err(|e| unreadable(&e))?);
        let seed = <[u8; 32]>::try_from(seed.as_slice())
            .map(Zeroizing::new)
            .map_err(|_| unreadable(&"not a device key"))?;
        Self::from_seed(&seed, log)
    }

    /// Finds the certificate `log` holds for the device key grown from `seed`.
    ///
    /// # Errors
    /// [`KeyFileError`] when `log` does not verify or has no such active device.
    pub fn from_seed(seed: &[u8; 32], log: &PrincipalKeyLog) -> Result<Self, KeyFileError> {
        let key = SigningKey::from(*seed);
        let public = key.verification_key().to_bytes();
        let identity = crate::replay_key_log(log).map_err(KeyFileError::Identity)?;
        let cert = identity
            .devices()
            .values()
            .find(|device| {
                *device.cert().device_ed25519 == public && device.revoked_at_ms().is_none()
            })
            .map(|device| device.cert().clone())
            .ok_or(KeyFileError::NotCertified)?;
        Ok(Self { key, cert })
    }

    /// The certificate to present to a Hub.
    #[must_use]
    pub const fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// Signs `message`, which already carries its domain prefix.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature::Ed25519(self.key.sign(message).to_bytes())
    }
}

/// Reads a passphrase from a file, without its final line break.
///
/// # Errors
/// [`KeyFileError::Unreadable`] when the file cannot be read or holds nothing.
pub fn read_passphrase(path: &Path) -> Result<SecretString, KeyFileError> {
    let unreadable =
        |e: &dyn std::fmt::Display| KeyFileError::Unreadable(format!("{}: {e}", path.display()));
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| unreadable(&e))?);
    let text = text.trim_end_matches(['\r', '\n']);
    if text.is_empty() {
        return Err(unreadable(&"the passphrase is empty"));
    }
    Ok(SecretString::from(text))
}
