// SPDX-License-Identifier: AGPL-3.0-only

//! `passband-hub` server entrypoint.
//!
//! `passband-hub serve` runs the TLS 1.3 listener (HTTP Tier 1 reads,
//! `/version`, `/source.git`) against PostgreSQL from `DATABASE_URL`. Without
//! `serve`, the binary reports the delta-sync policy it would apply, so
//! operators can check a deployment without a database.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use passband_hub::{DEFAULT_DELTA_WINDOW, StreamCursor, choose_plan};

const USAGE: &str = "usage: passband-hub [--delta-window <events>] [--client-cursor <epoch>:<seq>]
       passband-hub serve --listen <addr:port> --tls-cert <chain.pem> --tls-key <key.pem>
                          [--require-pqc] [--source-mirror <bare-repo-dir>]
       (serve reads DATABASE_URL from the environment)";

#[derive(Debug, PartialEq, Eq)]
struct ServeArgs {
    listen: SocketAddr,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    require_pqc: bool,
    source_mirror: Option<PathBuf>,
}

fn parse_serve(mut args: impl Iterator<Item = String>) -> Result<ServeArgs, String> {
    let (mut listen, mut cert, mut key, mut require_pqc, mut mirror) =
        (None, None, None, false, None);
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
    })
}

fn serve(args: ServeArgs) -> Result<(), String> {
    use passband_hub::server::{HubServer, ServerConfig};
    use passband_hub::source_git::SourceMirror;
    use passband_hub::store::HubStore;
    use passband_hub::tls::{HubTls, KeyExchangePolicy};
    use passband_hub::version::BuildInfo;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let database_url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not set")?;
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
        let pool = sqlx::PgPool::connect(&database_url)
            .await
            .map_err(|e| format!("connecting to PostgreSQL: {e}"))?;
        let store = HubStore::new(pool);
        store.migrate().await.map_err(|e| e.to_string())?;
        println!(
            "passband-hub {} ({}) listening on {}",
            build.version, build.commit, args.listen
        );
        HubServer::new(store, tls, ServerConfig::new(build, source))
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
    if argv.peek().map(String::as_str) == Some("serve") {
        argv.next();
        let result = parse_serve(argv).and_then(serve);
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
            })
        );
        assert!(args(&["--listen", "0.0.0.0:443", "--tls-cert", "c.pem"]).is_err());
        assert!(args(&["--listen", "nope"]).is_err());
        assert!(args(&["--tls12"]).is_err(), "there is no downgrade flag");
    }
}
