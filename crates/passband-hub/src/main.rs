// SPDX-License-Identifier: AGPL-3.0-only

//! `passband-hub` server entrypoint.
//!
//! Milestone 1 wires configuration, PostgreSQL, and the QUIC/WebTransport
//! listeners here (M1-06, M1-07). Until then the binary resolves its startup
//! inputs and reports the delta-sync policy it would serve, so operators can
//! verify a deployment without a database.

use std::process::ExitCode;

use passband_hub::{DEFAULT_DELTA_WINDOW, StreamCursor, plan_sync};

const USAGE: &str = "usage: passband-hub [--delta-window <events>] [--client-cursor <epoch>:<seq>]";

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
    let config = match parse_args(std::env::args().skip(1)) {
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
            plan_sync(client, hub, config.delta_window)
        );
    } else {
        println!("source: https://github.com/passband/passband (AGPL-3.0-only, RFC 000 §5)");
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
}
