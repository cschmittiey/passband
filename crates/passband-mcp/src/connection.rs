//! The `connection` section both binaries read: which Hub, as whom, and where the local
//! mirror lives.
//!
//! ```json
//! { "hub": "https://hub.example", "identity": "identity.cbor",
//!   "device_key": "keys/device.age", "passphrase_file": "passphrase",
//!   "mirror": "mirror.sqlite", "ca": "roots.pem" }
//! ```
//!
//! Paths are relative to the config file. `ca` is optional and replaces the system's
//! certificate roots. The passphrase unlocks the device key, so a program holding both
//! can post as that device: give an agent its own identity, not a person's.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use passband_core::net::{HubConfig, HubSession};
use passband_core::{Core, SpaceConfig};
use passband_crypto::keyfile::{DeviceKey, read_passphrase};
use passband_proto::{PrincipalKeyLog, SpaceId, SpaceVisibility, canonical_decode};
use serde_json::Value;

/// Why a program could not start.
pub type StartError = Box<dyn std::error::Error + Send + Sync>;

/// A parsed `connection` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// The Hub's origin.
    pub hub: String,
    /// The principal's key log, as canonical CBOR.
    pub identity: PathBuf,
    /// The device's age-encrypted key.
    pub device_key: PathBuf,
    /// A file holding the passphrase for `device_key`.
    pub passphrase_file: PathBuf,
    /// The local mirror and outbox. Keep it: unsent posts live here.
    pub mirror: PathBuf,
    /// PEM certificate roots to trust instead of the system's.
    pub ca: Option<PathBuf>,
}

impl Connection {
    /// Reads the `connection` section of a config file that lives in `dir`.
    ///
    /// # Errors
    /// Names the field that is missing or is not a string.
    pub fn from_json(config: &Value, dir: &Path) -> Result<Self, StartError> {
        let section = config
            .get("connection")
            .ok_or("config: `connection` is missing")?;
        let optional = |key: &str| match section.get(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(format!("config: `connection.{key}` must be a string")),
        };
        let text = |key: &str| {
            optional(key)?.ok_or_else(|| format!("config: `connection.{key}` is missing"))
        };
        Ok(Self {
            hub: text("hub")?,
            identity: dir.join(text("identity")?),
            device_key: dir.join(text("device_key")?),
            passphrase_file: dir.join(text("passphrase_file")?),
            mirror: dir.join(text("mirror")?),
            ca: optional("ca")?.map(|path| dir.join(path)),
        })
    }

    /// Unlocks the device key and prepares a session for `spaces`. Connects to nothing.
    ///
    /// # Errors
    /// When a file cannot be used, or the key is not one of the identity's devices.
    pub fn open(&self, spaces: &[SpaceId]) -> Result<(Arc<DeviceKey>, HubSession), StartError> {
        let read = |path: &Path| {
            std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
        };
        let log: PrincipalKeyLog = canonical_decode(&read(&self.identity)?)
            .map_err(|error| format!("{}: {error}", self.identity.display()))?;
        let passphrase = read_passphrase(&self.passphrase_file)?;
        let device = Arc::new(DeviceKey::open(&self.device_key, &passphrase, &log)?);
        let session = HubSession::new(HubConfig {
            origin: self.hub.clone(),
            device_cert: device.cert().clone(),
            signer: device.clone(),
            spaces: spaces.to_vec(),
            roots: self.ca.as_deref().map(read).transpose()?,
        })?;
        Ok((device, session))
    }
}

/// Registers `spaces` in a mirror. A Hub admits members to public Spaces only, so that is
/// the only kind there is to register.
///
/// # Errors
/// When the mirror cannot be written.
pub fn register(core: &Core, spaces: &[SpaceId]) -> Result<(), StartError> {
    for space_id in spaces {
        core.register_space(SpaceConfig {
            space_id: *space_id,
            visibility: SpaceVisibility::PublicSigned,
        })?;
    }
    Ok(())
}

/// Reads a JSON config file. Returns it with the directory its paths are relative to.
///
/// # Errors
/// When the file cannot be read or is not JSON.
pub fn read_config(path: &str) -> Result<(Value, PathBuf), StartError> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
    let value = serde_json::from_str(&text).map_err(|error| format!("{path}: {error}"))?;
    let dir = Path::new(path).parent().unwrap_or(Path::new(""));
    Ok((value, dir.to_path_buf()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn paths_are_relative_to_the_config_and_missing_fields_are_named() {
        let mut config = json!({ "connection": {
            "hub": "https://hub.example", "identity": "identity.cbor",
            "device_key": "/keys/device.age", "passphrase_file": "pass", "mirror": "m.sqlite"
        }});
        let parsed = Connection::from_json(&config, Path::new("/etc/bridge")).unwrap();
        assert_eq!(parsed.identity, Path::new("/etc/bridge/identity.cbor"));
        assert_eq!(parsed.device_key, Path::new("/keys/device.age"));
        assert_eq!(parsed.ca, None);

        config["connection"]["ca"] = json!(7);
        let error = Connection::from_json(&config, Path::new("")).unwrap_err();
        assert!(error.to_string().contains("connection.ca"), "{error}");
        config["connection"] = json!({ "hub": "https://hub.example" });
        let error = Connection::from_json(&config, Path::new("")).unwrap_err();
        assert!(error.to_string().contains("connection.identity"), "{error}");
    }
}
