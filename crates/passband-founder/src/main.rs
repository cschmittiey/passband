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

use passband_core::authority::{GovernanceChainEntry, GovernanceState, verify_governance_chain};
use passband_core::net::{HubConfig, HubSession, WriteAnswer};
use passband_core::{HubTransport, NodeSigner, PostTarget, SignedPost, SubmitOutcome};
use passband_crypto::keyfile::{DeviceKey, SecretString, read_passphrase};
use passband_crypto::{NoAdmissionEvidence, PrincipalKeyLog, replay_key_log};
use passband_proto::{
    Capability, CapabilityScope, Frame, ImportSeed, LensKind, NodeId, RefusalCode, SignedRecord,
    SpaceId, TopicId, WireNode, WriteTag, canonical_cbor, canonical_decode, node_id,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "\
usage: passband-founder init <new-directory> <https://hub.example>
       passband-founder identity <new-directory>
       passband-founder invite <directory> <invitee-identity.cbor> <grant.cbor>
           [--capability <name>]... [--expires-in-days <n>] [--topic <hex>]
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
    let (mut capabilities, mut expires_days, mut topic) = (Vec::new(), None, None);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--passphrase-file" => passphrase_file = Some(args.next().ok_or(USAGE)?),
            "--ca" => ca = Some(args.next().ok_or(USAGE)?),
            "--capability" => capabilities.push(args.next().ok_or(USAGE)?),
            "--expires-in-days" => {
                let value = args.next().ok_or(USAGE)?;
                let days: i64 = value
                    .parse()
                    .map_err(|_| format!("--expires-in-days needs a whole number, not {value}"))?;
                if days <= 0 {
                    return Err("--expires-in-days must be at least 1".into());
                }
                expires_days = Some(days);
            },
            "--topic" => topic = Some(args.next().ok_or(USAGE)?),
            option if option.starts_with("--") => return Err(USAGE.into()),
            _ => words.push(arg),
        }
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let passphrase = |new| passphrase(passphrase_file.as_deref(), new);
    match words.as_slice() {
        ["init", dir, hub] => init(Path::new(dir), hub, || passphrase(true)),
        ["identity", dir] => identity(Path::new(dir), || passphrase(true)),
        ["invite", dir, invitee, out] => invite(
            Path::new(dir),
            Path::new(invitee),
            Path::new(out),
            &capabilities,
            expires_days,
            topic.as_deref(),
            &passphrase(false)?,
        ),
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

/// Makes a bare identity (key log and device key, no Space). A second person
/// hands `identity.cbor` to a founder, who signs the scoped invitation for it.
fn identity(dir: &Path, passphrase: impl FnOnce() -> Result<SecretString>) -> Result<()> {
    let passphrase = passphrase()?;
    private_dir(dir)?;
    let keys = dir.join("keys");
    private_dir(&keys)?;
    let root = new_key::<64>(&keys.join("root.age"), &passphrase)?;
    let standby = new_key::<64>(&keys.join("standby.age"), &passphrase)?;
    let device = new_key::<32>(&keys.join("device.age"), &passphrase)?;
    let log = records::new_identity(&root, &standby, &device, now_ms()?)?;
    let principal = replay_key_log(&log)?.principal_id();
    write_new(&dir.join("identity.cbor"), &canonical_cbor(&log))?;
    println!(
        "{}\n\nGive {} to the founder to invite you. It holds no secrets.\n\
         Keep keys/root.age and keys/standby.age offline; joining and posting need only\n\
         keys/device.age and identity.cbor.",
        principal.to_hex(),
        dir.join("identity.cbor").display(),
    );
    Ok(())
}

/// Signs a scoped capability grant for an invitee's identity: bound to that
/// principal, one Space (or one topic), the named capabilities and an optional
/// expiry. `passband-hub space enroll` installs it with the identity's key log.
fn invite(
    dir: &Path,
    invitee_identity: &Path,
    out: &Path,
    capability_names: &[String],
    expires_days: Option<i64>,
    topic: Option<&str>,
    passphrase: &SecretString,
) -> Result<()> {
    let founder = Founder::open(dir, passphrase)?;
    let log: PrincipalKeyLog = canonical_decode(&read(invitee_identity)?)?;
    let subject = replay_key_log(&log)?.principal_id();
    if subject == founder.device.author() {
        return Err(
            "that file is your own identity; invite the other person's identity.cbor".into(),
        );
    }
    let names: Vec<&str> = if capability_names.is_empty() {
        vec!["post"]
    } else {
        capability_names.iter().map(String::as_str).collect()
    };
    let capabilities = names
        .iter()
        .map(|name| capability(name))
        .collect::<Result<Vec<Capability>>>()?;
    let scope = match topic {
        Some(hex) => CapabilityScope::Topic {
            space_id: founder.space,
            topic_id: TopicId::from_hex(hex).map_err(|_| "that is not a topic ID")?,
        },
        None => CapabilityScope::Space { id: founder.space },
    };
    let now = now_ms()?;
    let expires_at_ms = expires_days.map(|days| now + days * 24 * 60 * 60 * 1000);
    let record = records::invitation(
        &founder.device,
        subject,
        scope.clone(),
        capabilities,
        now,
        expires_at_ms,
    )?;
    write_new(out, &canonical_cbor(&record))?;
    let SignedRecord::CapabilityGrant { grant } = &record else {
        unreachable!("invitation always returns a grant");
    };
    println!(
        "{}\n\nInvitation for {subject} in Space {space}\n\
         Capabilities: {caps}{expiry}\n\
         Scope: {scope}\n\
         Operator: passband-hub space enroll {identity} {grant}\n\
         The invited person keeps their own keys; nothing here holds a secret.",
        grant
            .grant_id
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        space = founder.space.to_hex(),
        caps = names.join(", "),
        expiry = expires_at_ms
            .map(|ms| format!(" (expires at {ms} ms)"))
            .unwrap_or_default(),
        scope = match &scope {
            CapabilityScope::Space { id } => format!("Space {}", id.to_hex()),
            CapabilityScope::Topic { topic_id, .. } => format!("topic {}", topic_id.to_hex()),
        },
        identity = invitee_identity.display(),
        grant = out.display(),
    );
    Ok(())
}

/// Maps a capability name on the command line to the wire enum.
fn capability(name: &str) -> Result<Capability> {
    Ok(match name {
        "post" => Capability::Post,
        "react" => Capability::React,
        "name-topic" => Capability::NameTopic,
        "move-run" => Capability::MoveRun,
        "rename-topic" => Capability::RenameTopic,
        "unname-topic" => Capability::UnnameTopic,
        "crystallize" => Capability::Crystallize,
        "apply-label" => Capability::ApplyLabel,
        "moderate" => Capability::Moderate,
        "update-prompt" => Capability::UpdatePrompt,
        "propose" => Capability::Propose,
        "decide-proposals" => Capability::DecideProposals,
        "speak" => Capability::Speak,
        "video" => Capability::Video,
        "screen-share" => Capability::ScreenShare,
        "invite" => Capability::Invite,
        "manage-capabilities" => Capability::ManageCapabilities,
        other => {
            return Err(format!("unknown capability {other:?}; known: post, react, name-topic, move-run, rename-topic, unname-topic, crystallize, apply-label, moderate, update-prompt, propose, decide-proposals, speak, video, screen-share, invite, manage-capabilities").into());
        },
    })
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
    let principal = replay_key_log(log)?.principal_id();
    // For `passband-mcp` and `agent-bridge`, which need no other part of the Space.
    write_new(&dir.join("identity.cbor"), &canonical_cbor(log))?;
    write_new(&dir.join("grant.cbor"), &canonical_cbor(&grant))?;
    // Last, so a directory with a genesis in it is a complete one.
    write_new(&dir.join("genesis.cbor"), &canonical_cbor(&genesis))?;
    println!(
        "Space {space}\n\n\
         Give {genesis} to the Hub operator. It holds no secrets.\n\
         Move keys/root.age and keys/standby.age to separate offline storage now. Posting\n\
         needs only keys/device.age.\n\
         Principal {principal}",
        space = space.to_hex(),
        genesis = dir.join("genesis.cbor").display(),
        principal = principal.to_hex(),
    );
    Ok(())
}

/// An opened founder directory.
struct Founder {
    space: SpaceId,
    hub: String,
    device: Arc<DeviceKey>,
    /// The newest governance head this founder has verified: the chain its own
    /// signed `genesis.cbor` defines (RFC 002 §4). Every write acknowledgement the
    /// Hub sends is checked against it before this program reports success
    /// (RFC 003 §1.3, §2.3.2, `REQ-SYN-09`).
    governance: GovernanceState,
}

/// Verifies the governance chain in a founder's `genesis.cbor` against the
/// identity's own key log. Only a chain that verifies from its genesis anchor is
/// a head a write acknowledgement may be fenced on.
fn verified_governance(
    seed: &ImportSeed,
    space: SpaceId,
    log: &PrincipalKeyLog,
) -> Result<GovernanceState> {
    let entries: Vec<GovernanceChainEntry> = seed
        .governance_nodes
        .iter()
        .map(|wire| {
            let id = node_id(&wire.envelope);
            let approvals = seed
                .records
                .iter()
                .filter_map(|record| match record {
                    SignedRecord::GovernanceApproval { approval }
                        if approval.governance_node == id =>
                    {
                        Some(approval.clone())
                    },
                    _ => None,
                })
                .collect();
            GovernanceChainEntry {
                wire: wire.clone(),
                approvals,
            }
        })
        .collect();
    let states: &[passband_crypto::IdentityState] = &[replay_key_log(log)?];
    Ok(verify_governance_chain(
        space,
        &entries,
        &states,
        &NoAdmissionEvidence,
    )?)
}

impl Founder {
    fn open(dir: &Path, passphrase: &SecretString) -> Result<Self> {
        let genesis: ImportSeed = canonical_decode(&read(&dir.join("genesis.cbor"))?)?;
        let (space, hub, log) = records::read_genesis(&genesis)?;
        let governance = verified_governance(&genesis, space, log)?;
        let device = DeviceKey::open(&dir.join("keys/device.age"), passphrase, log)?;
        Ok(Self {
            space,
            hub,
            device: Arc::new(device),
            governance,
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
        self.publish_with(&hub, grant, post)
    }

    /// The write half of [`Self::publish`], over any connection that can answer
    /// a record, a post and a public read. The fence lives here so every caller
    /// of a direct verdict is checked the same way (`REQ-SYN-09`).
    fn publish_with(
        &self,
        hub: &dyn FounderHub,
        grant: Option<SignedRecord>,
        post: &SignedPost,
    ) -> Result<()> {
        let refused = |code: RefusalCode| format!("the Hub refused this: {}", code.code());
        let origin = hub.origin();
        if let Some(grant) = grant {
            let id = passband_proto::record_id(&grant);
            let answers = hub.submit_record(self.space, grant)?;
            for answer in &answers {
                if let Some(code) = &answer.refusal {
                    return Err(refused(code.clone()).into());
                }
            }
            let id_hex = id.to_hex();
            let Some(verdict) = answers.iter().find_map(|answer| {
                answer
                    .verdict
                    .as_ref()
                    .filter(|v| v.tag == WriteTag::Record && v.target_id == id)
            }) else {
                return Err(format!("the Hub did not judge the grant {id_hex}").into());
            };
            // The grant is one write across every Space it touches; the founder
            // submitted it for its own Space, so the verdict must name that Space
            // and its head must pass the fence.
            let Some(place) = verdict.at(self.space) else {
                return Err(
                    format!("the Hub's verdict on the grant {id_hex} names another Space").into(),
                );
            };
            self.check_verdict(place.governance_head, origin.as_deref(), "the grant")?;
        }
        let governance_head = match hub.submit_post(post)? {
            SubmitOutcome::Refused(code) => return Err(refused(code).into()),
            SubmitOutcome::Accepted {
                governance_head, ..
            } => governance_head,
        };
        self.check_verdict(governance_head, origin.as_deref(), "the post")?;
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

    /// Refuses a write acknowledgement that fails the `REQ-SYN-09` fence: the
    /// head it names must be the newest one this founder verified, and the
    /// origin that answered must be an Active Hub that head names (RFC 003
    /// §1.3, §2.3.2). A deposed Hub can report the newest head without being
    /// named by it, so both halves are checked before anything is reported as
    /// posted.
    fn check_verdict(
        &self,
        ack_head: Option<NodeId>,
        origin: Option<&str>,
        what: &str,
    ) -> Result<()> {
        if self.governance.accepts_ack(ack_head, origin) {
            return Ok(());
        }
        Err(format!(
            "the Hub acknowledged {what} with governance head {ack_head:?} from {}, not the verified head {} naming {:?}",
            origin.unwrap_or("an unnamed origin"),
            self.governance
                .head_id()
                .map(|id| id.to_hex())
                .unwrap_or_else(|| "none".to_owned()),
            self.governance.active_hubs()
        )
        .into())
    }
}

/// The connection surface [`Founder::publish_with`] needs, so the fence is
/// testable without TLS and so the real session and a stub share one path.
trait FounderHub {
    fn origin(&self) -> Option<String>;
    fn submit_record(&self, space: SpaceId, record: SignedRecord) -> Result<Vec<WriteAnswer>>;
    fn submit_post(&self, post: &SignedPost) -> Result<SubmitOutcome>;
    fn public_node(&self, id: NodeId) -> Result<WireNode>;
}

impl FounderHub for HubSession {
    fn origin(&self) -> Option<String> {
        HubTransport::origin(self)
    }

    fn submit_record(&self, space: SpaceId, record: SignedRecord) -> Result<Vec<WriteAnswer>> {
        Ok(self.submit_frames(space, vec![Frame::Record(record)])?)
    }

    fn submit_post(&self, post: &SignedPost) -> Result<SubmitOutcome> {
        Ok(HubTransport::submit(self, post)?)
    }

    fn public_node(&self, id: NodeId) -> Result<WireNode> {
        Ok(HubSession::public_node(self, id)?)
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
    use std::cell::RefCell;

    use super::*;
    use passband_proto::WriteVerdict;

    const HUB: &str = "https://hub.example";
    const OTHER_HUB: &str = "https://hub2.example";

    /// A founder whose `genesis.cbor` names [`HUB`], plus the grant and the post
    /// it is about to publish.
    fn founder() -> (Founder, SignedRecord, SignedPost) {
        let (seed, grant) = records::found_space(&[1; 64], &[2; 64], &[3; 32], HUB, 1000).unwrap();
        let (space, hub, log) = records::read_genesis(&seed).unwrap();
        let governance = verified_governance(&seed, space, log).unwrap();
        let device = Arc::new(DeviceKey::from_seed(&[3; 32], log).unwrap());
        let node = records::message(&device, space, vec![], "hello", 2000).unwrap();
        let founder = Founder {
            space,
            hub,
            device,
            governance,
        };
        (founder, grant, SignedPost::without_target(node))
    }

    /// A Hub that reports whatever head and origin the test sets, and serves
    /// back the post it was given.
    struct StubHub {
        origin: Option<String>,
        head: Option<NodeId>,
        served: WireNode,
        records: RefCell<usize>,
        posts: RefCell<usize>,
    }

    impl StubHub {
        fn answering(post: &SignedPost, origin: Option<&str>, head: Option<NodeId>) -> Self {
            Self {
                origin: origin.map(str::to_owned),
                head,
                served: post.node.clone(),
                records: RefCell::new(0),
                posts: RefCell::new(0),
            }
        }
    }

    impl FounderHub for StubHub {
        fn origin(&self) -> Option<String> {
            self.origin.clone()
        }

        fn submit_record(&self, space: SpaceId, record: SignedRecord) -> Result<Vec<WriteAnswer>> {
            *self.records.borrow_mut() += 1;
            Ok(vec![WriteAnswer {
                refusal: None,
                verdict: Some(WriteVerdict::one(
                    WriteTag::Record,
                    passband_proto::record_id(&record),
                    space,
                    Some(1),
                    self.head,
                )),
            }])
        }

        fn submit_post(&self, post: &SignedPost) -> Result<SubmitOutcome> {
            *self.posts.borrow_mut() += 1;
            Ok(SubmitOutcome::Accepted {
                node_id: node_id(&post.node.envelope),
                seq: Some(2),
                governance_head: self.head,
            })
        }

        fn public_node(&self, _id: NodeId) -> Result<WireNode> {
            Ok(self.served.clone())
        }
    }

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

    /// A verdict naming a stale governance head is not an acknowledgement: the
    /// grant path and the post path both report it instead of success
    /// (RFC 003 §1.3, §2.3.2, `REQ-SYN-09`).
    // r[verify req-syn-09]
    #[test]
    fn a_stale_head_verdict_does_not_report_the_grant_or_post_posted() {
        let (founder, grant, post) = founder();
        let verified = founder.governance.head_id().unwrap();
        let stale = NodeId([0xAB; 32]);
        assert_ne!(stale, verified, "the stale head is not the verified head");

        let hub = StubHub::answering(&post, Some(HUB), Some(stale));
        let error = founder
            .publish_with(&hub, Some(grant.clone()), &post)
            .expect_err("a stale-head verdict is refused");
        let text = error.to_string();
        assert!(
            text.contains("the grant")
                && text.contains("governance head")
                && text.contains(&verified.to_hex()),
            "the grant refusal names the fence and the verified head: {text}"
        );
        assert_eq!(*hub.posts.borrow(), 0, "no post after a refused grant");

        // The post path alone: the grant is absent, the verdict is stale.
        let hub = StubHub::answering(&post, Some(HUB), Some(stale));
        let error = founder
            .publish_with(&hub, None, &post)
            .expect_err("a stale-head post verdict is refused");
        let text = error.to_string();
        assert!(
            text.contains("the post")
                && text.contains("governance head")
                && text.contains(&verified.to_hex()),
            "the post refusal names the fence and the verified head: {text}"
        );
        assert_eq!(*hub.posts.borrow(), 1, "the post was sent once");
        assert_eq!(*hub.records.borrow(), 0, "no grant was sent");
    }

    /// A verdict that names the newest verified head is still refused when the
    /// origin that answered is not an Active Hub that head names — the deposed
    /// Hub that saw the rotation (review round 3, `REQ-SYN-09`).
    // r[verify req-syn-09]
    #[test]
    fn a_newest_head_from_a_deposed_origin_does_not_report_success() {
        let (founder, grant, post) = founder();
        let verified = founder.governance.head_id().unwrap();

        let hub = StubHub::answering(&post, Some(OTHER_HUB), Some(verified));
        let error = founder
            .publish_with(&hub, Some(grant.clone()), &post)
            .expect_err("a deposed origin cannot acknowledge the grant");
        let text = error.to_string();
        assert!(
            text.contains("from https://hub2.example")
                && text.contains("not the verified head")
                && text.contains(&verified.to_hex()),
            "the grant refusal names the deposed origin and the verified head: {text}"
        );
        assert_eq!(*hub.posts.borrow(), 0, "no post after a refused grant");

        let hub = StubHub::answering(&post, Some(OTHER_HUB), Some(verified));
        let error = founder
            .publish_with(&hub, None, &post)
            .expect_err("a deposed origin cannot acknowledge the post");
        let text = error.to_string();
        assert!(
            text.contains("the post")
                && text.contains("from https://hub2.example")
                && text.contains("not the verified head"),
            "the post refusal names the deposed origin and the verified head: {text}"
        );
    }

    /// A grant verdict that carries no place for the submitted Space is a
    /// protocol error, never an acknowledgement (RFC 003 §2.3.2).
    // r[verify req-syn-09]
    #[test]
    fn a_grant_verdict_for_another_space_is_refused() {
        let (founder, grant, post) = founder();
        let verified = founder.governance.head_id().unwrap();
        let other_space = SpaceId([0x77; 32]);
        struct WrongSpace {
            head: Option<NodeId>,
            other_space: SpaceId,
        }
        impl FounderHub for WrongSpace {
            fn origin(&self) -> Option<String> {
                Some(HUB.to_owned())
            }
            fn submit_record(
                &self,
                _space: SpaceId,
                record: SignedRecord,
            ) -> Result<Vec<WriteAnswer>> {
                Ok(vec![WriteAnswer {
                    refusal: None,
                    verdict: Some(WriteVerdict::one(
                        WriteTag::Record,
                        passband_proto::record_id(&record),
                        self.other_space,
                        Some(1),
                        self.head,
                    )),
                }])
            }
            fn submit_post(&self, _post: &SignedPost) -> Result<SubmitOutcome> {
                panic!("no post after a misaddressed grant verdict")
            }
            fn public_node(&self, _id: NodeId) -> Result<WireNode> {
                unreachable!()
            }
        }
        let error = founder
            .publish_with(
                &WrongSpace {
                    head: Some(verified),
                    other_space,
                },
                Some(grant.clone()),
                &post,
            )
            .expect_err("a verdict for another Space is refused");
        assert!(error.to_string().contains("names another Space"), "{error}");
        assert!(
            error
                .to_string()
                .contains(&passband_proto::record_id(&grant).to_hex())
        );
    }

    /// The positive path: a verdict naming the verified head from the origin the
    /// head names goes through.
    // r[verify req-syn-09]
    #[test]
    fn a_verdict_naming_the_verified_head_and_origin_reports_posted() {
        let (founder, grant, post) = founder();
        let verified = founder.governance.head_id().unwrap();
        let hub = StubHub::answering(&post, Some(HUB), Some(verified));
        founder
            .publish_with(&hub, Some(grant), &post)
            .expect("the verified head names this origin");
        assert_eq!(*hub.records.borrow(), 1);
        assert_eq!(*hub.posts.borrow(), 1);
    }
}
