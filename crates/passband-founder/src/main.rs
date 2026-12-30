// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Founds a public Space and starts its first conversation.
//!
//! `init` works offline and makes every key on this machine. Only `genesis.cbor`
//! goes to the Hub operator, and it holds public signed records. See
//! `docs/first-space.md`.

mod records;

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use passband_core::net::{HubConfig, HubSession};
use passband_core::{HubTransport, PostTarget, SignedPost, SubmitOutcome};
use passband_crypto::keyfile::{DeviceKey, SecretString, read_passphrase};
use passband_proto::{
    Frame, ImportSeed, LensKind, NodeId, RefusalCode, SignedRecord, SpaceId, canonical_cbor,
    canonical_decode, node_id,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "\
usage: passband-founder init <new-directory> <https://hub.example>
       passband-founder start <directory> <topic> <message>
       passband-founder reply <directory> <message-id> <message>
options: --passphrase-file <path>  read the passphrase from a file, not the terminal
         --ca <roots.pem>          trust these certificate roots, not the system's

Everything posted is public. The Hub and anyone who can reach it can read it.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("passband-founder: {error}");
            ExitCode::FAILURE
        },
    }
}

fn run(args: Vec<String>) -> Result<()> {
    let (mut words, mut passphrase_file, mut ca) = (Vec::new(), None, None);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--passphrase-file" => passphrase_file = Some(args.next().ok_or(USAGE)?),
            "--ca" => ca = Some(args.next().ok_or(USAGE)?),
            option if option.starts_with("--") => return Err(USAGE.into()),
            _ => words.push(arg),
        }
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let passphrase = |new| passphrase(passphrase_file.as_deref(), new);
    match words.as_slice() {
        ["init", dir, hub] => init(Path::new(dir), hub, || passphrase(true)),
        ["start", dir, topic, message] => {
            if topic.trim().is_empty() {
                return Err("the topic needs a name".into());
            }
            let founder = Founder::open(Path::new(dir), &passphrase(false)?)?;
            let grant: SignedRecord = canonical_decode(&read(&Path::new(dir).join("grant.cbor"))?)?;
            let now = now_ms()?;
            let root = SignedPost {
                node: records::message(&founder.device, founder.space, vec![], message, now)?,
                target: Some(PostTarget::NewTopic {
                    topic_id: records::new_topic_id(now)?,
                    slug: (*topic).to_owned(),
                    default_lens: LensKind::Stream,
                }),
            };
            // Sending the grant again is harmless.
            founder.publish(ca.as_deref(), Some(grant), &root)
        },
        ["reply", dir, parent, message] => {
            let parent = NodeId::from_hex(parent).map_err(|_| "that is not a message ID")?;
            let founder = Founder::open(Path::new(dir), &passphrase(false)?)?;
            let reply = records::message(
                &founder.device,
                founder.space,
                vec![parent],
                message,
                now_ms()?,
            )?;
            founder.publish(ca.as_deref(), None, &SignedPost::without_target(reply))
        },
        _ => Err(USAGE.into()),
    }
}

/// Makes the identity and the Space. Nothing leaves this machine.
fn init(dir: &Path, hub: &str, passphrase: impl FnOnce() -> Result<SecretString>) -> Result<()> {
    check_origin(hub)?;
    let passphrase = passphrase()?;
    private_dir(dir)?;
    let keys = dir.join("keys");
    private_dir(&keys)?;
    let root = new_key::<64>(&keys.join("root.age"), &passphrase)?;
    let standby = new_key::<64>(&keys.join("standby.age"), &passphrase)?;
    let device = new_key::<32>(&keys.join("device.age"), &passphrase)?;
    let (genesis, grant) = records::found_space(&root, &standby, &device, hub, now_ms()?)?;
    let (space, _, log) = records::read_genesis(&genesis)?;
    // For `passband-mcp` and `agent-bridge`, which need no other part of the Space.
    write_new(&dir.join("identity.cbor"), &canonical_cbor(log))?;
    write_new(&dir.join("grant.cbor"), &canonical_cbor(&grant))?;
    // Last, so a directory with a genesis in it is a complete one.
    write_new(&dir.join("genesis.cbor"), &canonical_cbor(&genesis))?;
    println!(
        "Space {space}\n\n\
         Give {genesis} to the Hub operator. It holds no secrets.\n\
         Move keys/root.age and keys/standby.age to separate offline storage now. Posting\n\
         needs only keys/device.age.",
        space = space.to_hex(),
        genesis = dir.join("genesis.cbor").display(),
    );
    Ok(())
}

/// An opened founder directory.
struct Founder {
    space: SpaceId,
    hub: String,
    device: Arc<DeviceKey>,
}

impl Founder {
    fn open(dir: &Path, passphrase: &SecretString) -> Result<Self> {
        let genesis: ImportSeed = canonical_decode(&read(&dir.join("genesis.cbor"))?)?;
        let (space, hub, log) = records::read_genesis(&genesis)?;
        let device = DeviceKey::open(&dir.join("keys/device.age"), passphrase, log)?;
        Ok(Self {
            space,
            hub,
            device: Arc::new(device),
        })
    }

    /// Submits the grant if there is one, then `post`, then reads it back as a stranger
    /// would.
    fn publish(
        &self,
        ca: Option<&str>,
        grant: Option<SignedRecord>,
        post: &SignedPost,
    ) -> Result<()> {
        let hub = HubSession::new(HubConfig {
            origin: self.hub.clone(),
            device_cert: self.device.cert().clone(),
            signer: self.device.clone(),
            spaces: vec![self.space],
            roots: ca.map(|path| read(Path::new(path))).transpose()?,
        })?;
        let refused = |code: RefusalCode| format!("the Hub refused this: {}", code.code());
        if let Some(grant) = grant {
            let id = passband_proto::record_id(&grant);
            let answers = hub.submit_frames(self.space, vec![Frame::Record(grant)])?;
            for answer in &answers {
                if let Some(code) = &answer.refusal {
                    return Err(refused(code.clone()).into());
                }
            }
            let id_hex = id.to_hex();
            if !answers.iter().any(|answer| {
                answer
                    .verdict
                    .as_ref()
                    .is_some_and(|v| v.tag == passband_proto::WriteTag::Record && v.target_id == id)
            }) {
                return Err(format!("the Hub did not judge the grant {id_hex}").into());
            }
        }
        if let SubmitOutcome::Refused(code) = hub.submit(post)? {
            return Err(refused(code).into());
        }
        let id = node_id(&post.node.envelope);
        if hub.public_node(id)? != post.node {
            return Err("the Hub serves a different message under this ID".into());
        }
        println!(
            "{id}\n\nPosted. Anyone can read it at {hub}/v1/nodes/{id}",
            id = id.to_hex(),
            hub = self.hub,
        );
        Ok(())
    }
}

/// The Hub compares this string byte for byte with its own `--hub-url`, so only one
/// spelling of an origin may be signed.
fn check_origin(text: &str) -> Result<()> {
    let url = url::Url::parse(text).map_err(|e| format!("{text}: {e}"))?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != text {
        return Err("the Hub URL must look like https://host or https://host:port".into());
    }
    Ok(())
}

fn passphrase(file: Option<&str>, new: bool) -> Result<SecretString> {
    if let Some(path) = file {
        return Ok(read_passphrase(Path::new(path))?);
    }
    let text = Zeroizing::new(rpassword::prompt_password("Passphrase: ")?);
    if new && *text != *Zeroizing::new(rpassword::prompt_password("Again: ")?) {
        return Err("the passphrases do not match".into());
    }
    if text.is_empty() {
        return Err("the passphrase is empty".into());
    }
    Ok(SecretString::from(text.as_str()))
}

/// Writes a fresh random key, encrypted, and returns it.
fn new_key<const N: usize>(path: &Path, passphrase: &SecretString) -> Result<Zeroizing<[u8; N]>> {
    let mut key = Zeroizing::new([0; N]);
    getrandom::fill(&mut *key)?;
    let recipient = age::scrypt::Recipient::new(passphrase.clone());
    write_new(path, &age::encrypt(&recipient, &*key)?)?;
    Ok(key)
}

/// Refuses to replace a file: every key here is the only copy.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create_new(path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(bytes)?;
    Ok(file.sync_all()?)
}

fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    Ok(builder
        .create(path)
        .map_err(|e| format!("{}: {e}", path.display()))?)
}

fn read(path: &Path) -> Result<Vec<u8>> {
    Ok(fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
}

fn now_ms() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_canonical_https_origin_is_signed() {
        for good in ["https://friends.example", "https://[::1]:9443"] {
            check_origin(good).unwrap();
        }
        for bad in [
            "http://friends.example",
            "https://friends.example/",
            "https://Friends.example",
            "https://user@friends.example",
            "https://friends.example?token=abc",
            "https://friends.example:443",
        ] {
            assert!(check_origin(bad).is_err(), "{bad}");
        }
    }
}
