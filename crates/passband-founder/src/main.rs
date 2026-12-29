// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Founds a public Space and starts its first conversation.
//!
//! `init` works offline and makes every key on this machine. Only `genesis.cbor`
//! goes to the Hub operator, and it holds public signed records. See
//! `docs/first-space.md`.

mod client;
mod records;

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use age::secrecy::SecretString;
use passband_proto::{
    Frame, ImportSeed, NodeId, SignedRecord, SpaceId, WireNode, canonical_cbor, canonical_decode,
    node_id,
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
            let root = founder.message(vec![], message)?;
            let open = founder.device.create_topic(&root, topic)?;
            // The grant goes alone: RFC 003 §2.2 keeps authority records out of a
            // batch with other content. Sending it again is harmless.
            let batches = [
                vec![Frame::Record(grant)],
                vec![Frame::NamingOp(open), Frame::Node(root.clone())],
            ];
            founder.publish(ca.as_deref(), &batches, &root)
        },
        ["reply", dir, parent, message] => {
            let parent = NodeId::from_hex(parent).map_err(|_| "that is not a message ID")?;
            let founder = Founder::open(Path::new(dir), &passphrase(false)?)?;
            let reply = founder.message(vec![parent], message)?;
            founder.publish(ca.as_deref(), &[vec![Frame::Node(reply.clone())]], &reply)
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
    let (space, ..) = records::read_genesis(&genesis)?;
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
    device: records::Device,
}

impl Founder {
    fn open(dir: &Path, passphrase: &SecretString) -> Result<Self> {
        let genesis: ImportSeed = canonical_decode(&read(&dir.join("genesis.cbor"))?)?;
        let (space, hub, identity) = records::read_genesis(&genesis)?;
        let path = dir.join("keys/device.age");
        let seed = Zeroizing::new(
            age::decrypt(
                &age::scrypt::Identity::new(passphrase.clone()),
                &read(&path)?,
            )
            .map_err(|e| format!("{}: {e}", path.display()))?,
        );
        let seed = Zeroizing::new(<[u8; 32]>::try_from(seed.as_slice())?);
        Ok(Self {
            space,
            hub,
            device: records::Device::new(&seed, &identity)?,
        })
    }

    fn message(&self, parents: Vec<NodeId>, body: &str) -> Result<WireNode> {
        self.device.message(self.space, parents, body, now_ms()?)
    }

    /// Submits each batch, then reads `posted` back as a stranger would.
    fn publish(&self, ca: Option<&str>, batches: &[Vec<Frame>], posted: &WireNode) -> Result<()> {
        let id = node_id(&posted.envelope);
        let hub = client::Hub::new(&self.hub, ca)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let mut session = hub.session(&self.device, self.space).await?;
                for batch in batches {
                    session.submit(batch).await?;
                }
                if hub.public_node(id).await? != *posted {
                    return Err("the Hub serves a different message under this ID".into());
                }
                println!(
                    "{}\n\nPosted. Anyone can read it at {}/v1/nodes/{}",
                    id.to_hex(),
                    self.hub,
                    id.to_hex(),
                );
                Ok(())
            })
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
    let text = match file {
        Some(path) => Zeroizing::new(
            fs::read_to_string(path)
                .map_err(|e| format!("{path}: {e}"))?
                .trim_end_matches(['\r', '\n'])
                .to_owned(),
        ),
        None => {
            let text = Zeroizing::new(rpassword::prompt_password("Passphrase: ")?);
            if new && *text != *Zeroizing::new(rpassword::prompt_password("Again: ")?) {
                return Err("the passphrases do not match".into());
            }
            text
        },
    };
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
