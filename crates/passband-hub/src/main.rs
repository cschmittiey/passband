// SPDX-License-Identifier: AGPL-3.0-only

//! `passband-hub` server entrypoint.
//!
//! `passband-hub serve` runs the TLS 1.3 listener (HTTP Tier 1 reads,
//! `/version`, `/source.git`, the WebSocket frame endpoint) against PostgreSQL
//! from `DATABASE_URL`, plus a QUIC/WebTransport listener when
//! `--webtransport-listen` is given. `migrate` installs the schema and `space
//! register` hosts a Space from its signed genesis; neither opens a listener.
//! Without a subcommand, the binary reports the
//! delta-sync policy it would apply, so operators can check a deployment
//! without a database.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use passband_hub::{DEFAULT_DELTA_WINDOW, StreamCursor, choose_plan};

const USAGE: &str = "usage: passband-hub [--delta-window <events>] [--client-cursor <epoch>:<seq>]
       passband-hub migrate
       passband-hub space register <genesis.cbor>
       passband-hub space enroll <identity.cbor> <grant.cbor> [--hub-url <https://hub.example>]
       passband-hub serve --listen <addr:port> --tls-cert <chain.pem> --tls-key <key.pem>
                          [--require-pqc] [--source-mirror <bare-repo-dir>]
                          [--webtransport-listen <udp-addr:port>]
                          [--hub-url <https://hub.example>]
       (migrate, space and serve read DATABASE_URL from the environment)";

#[derive(Debug, PartialEq, Eq)]
struct ServeArgs {
    listen: SocketAddr,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    require_pqc: bool,
    source_mirror: Option<PathBuf>,
    /// UDP address for the QUIC/WebTransport listener (RFC 003 §2.1 primary
    /// transport). Without it the Hub serves the TCP fallback only.
    webtransport_listen: Option<SocketAddr>,
    /// This Hub's own URL as a governance head names it, so fencing can refuse a
    /// write once the Space has moved to another Hub (`REQ-SYN-09`).
    hub_url: Option<String>,
}

fn parse_serve(mut args: impl Iterator<Item = String>) -> Result<ServeArgs, String> {
    let (mut listen, mut cert, mut key, mut require_pqc, mut mirror) =
        (None, None, None, false, None);
    let (mut webtransport, mut hub_url) = (None, None);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--listen" => {
                let v = value("--listen")?;
                listen = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --listen address: {v}"))?,
                );
            },
            "--tls-cert" => cert = Some(PathBuf::from(value("--tls-cert")?)),
            "--tls-key" => key = Some(PathBuf::from(value("--tls-key")?)),
            "--source-mirror" => mirror = Some(PathBuf::from(value("--source-mirror")?)),
            "--webtransport-listen" => {
                let v = value("--webtransport-listen")?;
                webtransport = Some(
                    v.parse()
                        .map_err(|_| format!("invalid --webtransport-listen address: {v}"))?,
                );
            },
            "--hub-url" => hub_url = Some(value("--hub-url")?),
            "--require-pqc" => require_pqc = true,
            other => return Err(format!("unrecognized serve argument: {other}")),
        }
    }
    Ok(ServeArgs {
        listen: listen.ok_or("serve needs --listen")?,
        tls_cert: cert.ok_or("serve needs --tls-cert")?,
        tls_key: key.ok_or("serve needs --tls-key")?,
        require_pqc,
        source_mirror: mirror,
        webtransport_listen: webtransport,
        hub_url,
    })
}

/// Connects to `DATABASE_URL` and brings its schema up to date.
async fn open_store(hub_url: Option<&str>) -> Result<passband_hub::store::HubStore, String> {
    use passband_hub::store::HubStore;

    let database_url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not set")?;
    let pool = sqlx::PgPool::connect(&database_url)
        .await
        .map_err(|e| format!("connecting to PostgreSQL: {e}"))?;
    // With a URL, the store can refuse a write once a newer governance head
    // stops naming this Hub (`REQ-SYN-09`). Without one it reports the head
    // and keeps serving, which is correct for a single-Hub deployment.
    let store = match hub_url {
        Some(url) => HubStore::with_url(pool, url.to_owned()),
        None => HubStore::new(pool),
    };
    store.migrate().await.map_err(|e| e.to_string())?;
    Ok(store)
}

fn migrate(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    if args.next().is_some() {
        return Err("migrate takes no arguments".into());
    }
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    runtime.block_on(open_store(None))?;
    println!("Database schema is up to date.");
    Ok(())
}

/// `passband-hub space register <genesis.cbor>`: hosts the Space a signed genesis
/// defines. There is no flag for the Space ID or the visibility tier, because both
/// come from the signed bytes.
///
/// `passband-hub space enroll <identity.cbor> <grant.cbor>`: admits a second
/// identity with a founder-signed, scoped invitation while the Hub is serving. The
/// Space, principal and capability set all come from the signed bytes.
fn space(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    match args.next().as_deref() {
        Some("register") => {
            let (Some(path), None) = (args.next(), args.next()) else {
                return Err("expected: space register <genesis.cbor>".into());
            };
            let bytes = std::fs::read(&path).map_err(|e| format!("reading {path}: {e}"))?;
            let bundle: passband_proto::ImportSeed = passband_proto::canonical_decode(&bytes)
                .map_err(|e| format!("{path} is not a Space registration: {e}"))?;
            let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let registered = runtime.block_on(async {
                let store = open_store(None).await?;
                passband_hub::bootstrap::register_space(
                    &store,
                    &bundle,
                    passband_hub::bootstrap::random_epoch,
                )
                .await
                .map_err(|e| e.to_string())
            })?;
            let readers = match registered.visibility {
                passband_proto::SpaceVisibility::PublicSigned => {
                    "Anyone can read it. This Hub stores posts as plain text"
                },
                _ => "This Hub cannot admit members to a gated Space yet, so nobody can read it",
            };
            println!(
                "{} Space {}\n{readers}.",
                if registered.created {
                    "Registered"
                } else {
                    "Already registered:"
                },
                passband_proto::encode_hex(&registered.space.0),
            );
            Ok(())
        },
        Some("enroll") => {
            let (mut words, mut hub_url) = (Vec::new(), None);
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--hub-url" => {
                        hub_url = Some(args.next().ok_or("--hub-url needs a value")?);
                    },
                    option if option.starts_with("--") => {
                        return Err(format!("unrecognized space enroll argument: {option}"));
                    },
                    _ => words.push(arg),
                }
            }
            let [identity_path, grant_path] = words.as_slice() else {
                return Err(
                    "expected: space enroll <identity.cbor> <grant.cbor> [--hub-url <https://hub.example>]"
                        .into(),
                );
            };
            let identity_bytes = std::fs::read(identity_path)
                .map_err(|e| format!("reading {identity_path}: {e}"))?;
            let log: passband_proto::PrincipalKeyLog =
                passband_proto::canonical_decode(&identity_bytes)
                    .map_err(|e| format!("{identity_path} is not an identity: {e}"))?;
            let grant_bytes =
                std::fs::read(grant_path).map_err(|e| format!("reading {grant_path}: {e}"))?;
            let grant: passband_proto::SignedRecord =
                passband_proto::canonical_decode(&grant_bytes)
                    .map_err(|e| format!("{grant_path} is not an invitation: {e}"))?;
            let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let enrolled = runtime.block_on(async {
                let store = open_store(hub_url.as_deref()).await?;
                passband_hub::enroll::enroll_member(
                    &store,
                    &log,
                    &grant,
                    passband_hub::hub::clock_ms(),
                )
                .await
                .map_err(|e| e.to_string())
            })?;
            println!(
                "Enrolled {} in Space {}\nGrant {} at stream position {}\nCapabilities: {}",
                passband_proto::encode_hex(&enrolled.principal.0),
                passband_proto::encode_hex(&enrolled.space.0),
                passband_proto::encode_hex(&enrolled.grant_id.0),
                enrolled.seq,
                enrolled
                    .capabilities
                    .iter()
                    .map(|c| format!("{c:?}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            Ok(())
        },
        _ => Err(
            "expected: space register <genesis.cbor> or space enroll <identity.cbor> <grant.cbor>"
                .into(),
        ),
    }
}

fn serve(args: ServeArgs) -> Result<(), String> {
    use passband_hub::fanout::Fanout;
    use passband_hub::hub::{LiveConfig, LiveHub};
    use passband_hub::server::{HubServer, ServerConfig};
    use passband_hub::source_git::SourceMirror;
    use passband_hub::tls::{HubTls, KeyExchangePolicy};
    use passband_hub::version::BuildInfo;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let chain = CertificateDer::pem_file_iter(&args.tls_cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("reading {}: {e}", args.tls_cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(&args.tls_key)
        .map_err(|e| format!("reading {}: {e}", args.tls_key.display()))?;
    let policy = if args.require_pqc {
        KeyExchangePolicy::RequireHybrid
    } else {
        KeyExchangePolicy::PreferHybrid
    };
    let tls = HubTls::new(chain, key, policy).map_err(|e| e.to_string())?;
    let build = BuildInfo::current();
    let source = args
        .source_mirror
        .map(|dir| SourceMirror::open(dir, &build.commit))
        .transpose()
        .map_err(|e| e.to_string())?;
    if source.is_none() {
        eprintln!(
            "passband-hub: no --source-mirror; /source.git will answer 404 (AGPLv3 section 13 needs one in production)"
        );
    }
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let store = open_store(args.hub_url.as_deref()).await?;
        println!(
            "passband-hub {} ({}) listening on {}",
            build.version, build.commit, args.listen
        );

        // The live Hub serves frame sessions on the TCP listener's `/v1/frames`
        // route and, when configured, on a QUIC/WebTransport endpoint too. Both
        // entry points share one store, one fan-out, and one ordered reader per
        // Space, so a write reaches a WS client and a WebTransport client through
        // the same commit-ordered path.
        let live = LiveHub::from_store(store.clone(), Fanout::default(), LiveConfig::default());
        if args.hub_url.is_none() {
            eprintln!(
                "passband-hub: no --hub-url; governance fencing will report the head but never refuse a write (REQ-SYN-09 needs a URL to compare against)"
            );
        }
        if args.webtransport_listen.is_none() {
            eprintln!(
                "passband-hub: no --webtransport-listen; serving the TCP WebSocket fallback only (RFC 003 section 2.1 primary transport is QUIC)"
            );
        }
        if let Some(addr) = args.webtransport_listen {
            // Reuses HubTls semantics through the QUIC crypto config, so a client
            // that offers X25519MLKEM768 gets it on UDP as well.
            // The task is kept alive by the runtime for the process's lifetime;
            // dropping the handle would not stop it, but holding it makes that
            // explicit rather than relying on it.
            let webtransport_task = passband_hub::webtransport::bind(
                addr,
                CertificateDer::pem_file_iter(&args.tls_cert)
                    .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                    .map_err(|e| format!("reading {}: {e}", args.tls_cert.display()))?,
                PrivateKeyDer::from_pem_file(&args.tls_key)
                    .map_err(|e| format!("reading {}: {e}", args.tls_key.display()))?,
                policy,
                live.clone(),
            )
            .await
            .map_err(|e| e.to_string())?;
            println!("passband-hub: WebTransport listening on udp/{addr}");
            std::mem::forget(webtransport_task);
        }
        HubServer::new(store, tls, ServerConfig::new(build, source))
            .with_live(live)
            .serve(args.listen)
            .await
            .map_err(|e| e.to_string())
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Config {
    delta_window: u64,
    client_cursor: Option<StreamCursor>,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Option<Config>, String> {
    let mut config = Config {
        delta_window: DEFAULT_DELTA_WINDOW,
        client_cursor: None,
    };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(None),
            "--delta-window" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--delta-window needs a value".to_string())?;
                config.delta_window = value
                    .parse()
                    .map_err(|_| format!("invalid --delta-window value: {value}"))?;
            },
            "--client-cursor" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--client-cursor needs a value".to_string())?;
                config.client_cursor = Some(parse_cursor(&value)?);
            },
            other => return Err(format!("unrecognized argument: {other}")),
        }
    }

    Ok(Some(config))
}

fn parse_cursor(value: &str) -> Result<StreamCursor, String> {
    let (epoch, seq) = value
        .split_once(':')
        .ok_or_else(|| format!("cursor must be <epoch>:<seq>, got {value}"))?;
    let epoch = epoch
        .parse()
        .map_err(|_| format!("invalid epoch in cursor: {value}"))?;
    let seq = seq
        .parse()
        .map_err(|_| format!("invalid sequence in cursor: {value}"))?;
    Ok(StreamCursor::new(epoch, seq))
}

fn main() -> ExitCode {
    let mut argv = std::env::args().skip(1).peekable();
    let command = match argv.peek().map(String::as_str) {
        Some("migrate") => Some(migrate(argv.by_ref().skip(1))),
        Some("space") => Some(space(argv.by_ref().skip(1))),
        Some("serve") => Some(parse_serve(argv.by_ref().skip(1)).and_then(serve)),
        _ => None,
    };
    if let Some(result) = command {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("passband-hub: {message}\n{USAGE}");
                ExitCode::from(2)
            },
        };
    }
    let config = match parse_args(argv) {
        Ok(Some(config)) => config,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        },
        Err(message) => {
            eprintln!("passband-hub: {message}\n{USAGE}");
            return ExitCode::from(2);
        },
    };

    println!(
        "passband-hub (AGPL-3.0-only) delta-window={}",
        config.delta_window
    );

    if let Some(client) = config.client_cursor {
        // No persistence yet: the Hub always reports cursor 0:0, so a client at
        // a different epoch is told to reconcile its frontier.
        let hub = StreamCursor::default();
        println!(
            "client-cursor={client} hub-cursor={hub} plan={:?}",
            choose_plan(client, hub, config.delta_window)
        );
    } else {
        println!(
            "source: GET /source.git on a running Hub (build {}, AGPL-3.0-only, RFC 003 §5)",
            env!("PASSBAND_BUILD_COMMIT")
        );
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Option<Config>, String> {
        parse_args(args.iter().map(|arg| (*arg).to_string()))
    }

    #[test]
    fn defaults_match_the_documented_delta_window() {
        assert_eq!(
            parse(&[]),
            Ok(Some(Config {
                delta_window: DEFAULT_DELTA_WINDOW,
                client_cursor: None
            }))
        );
    }

    #[test]
    fn cursors_parse_from_epoch_and_sequence() {
        assert_eq!(
            parse(&["--delta-window", "64", "--client-cursor", "9:120"]),
            Ok(Some(Config {
                delta_window: 64,
                client_cursor: Some(StreamCursor::new(9, 120))
            }))
        );
    }

    #[test]
    fn bad_input_is_rejected_with_a_message() {
        assert_eq!(parse(&["--help"]), Ok(None));
        assert!(parse(&["--delta-window"]).is_err(), "missing value");
        assert!(
            parse(&["--client-cursor", "9"]).is_err(),
            "missing separator"
        );
        assert!(
            parse(&["--client-cursor", "9:x"]).is_err(),
            "non-numeric sequence"
        );
        assert!(parse(&["--nope"]).is_err(), "unknown flag");
    }

    #[test]
    fn serve_arguments_parse_and_require_tls_material() {
        let args = |a: &[&str]| parse_serve(a.iter().map(|s| (*s).to_string()));
        assert_eq!(
            args(&[
                "--listen",
                "0.0.0.0:443",
                "--tls-cert",
                "c.pem",
                "--tls-key",
                "k.pem",
                "--require-pqc"
            ]),
            Ok(ServeArgs {
                listen: "0.0.0.0:443".parse().unwrap(),
                tls_cert: "c.pem".into(),
                tls_key: "k.pem".into(),
                require_pqc: true,
                source_mirror: None,
                webtransport_listen: None,
                hub_url: None,
            })
        );
        assert!(args(&["--listen", "0.0.0.0:443", "--tls-cert", "c.pem"]).is_err());
        assert!(args(&["--listen", "nope"]).is_err());
        assert!(args(&["--tls12"]).is_err(), "there is no downgrade flag");
        // The live listeners are opt-in, and both parse when given.
        assert_eq!(
            args(&[
                "--listen",
                "0.0.0.0:443",
                "--tls-cert",
                "c.pem",
                "--tls-key",
                "k.pem",
                "--webtransport-listen",
                "[::]:4433",
                "--hub-url",
                "https://hub.example"
            ])
            .unwrap()
            .webtransport_listen,
            Some("[::]:4433".parse().unwrap())
        );
        assert!(
            args(&[
                "--listen",
                "0.0.0.0:443",
                "--tls-cert",
                "c.pem",
                "--tls-key",
                "k.pem",
                "--webtransport-listen",
                "nope"
            ])
            .is_err()
        );
    }
}
