//! `agent-bridge`: the quick-prompt sidecar (RFC 005 §5 item 3).
//!
//! ```text
//! agent-bridge check <config.json>   validate a config and print the identity it would request
//! agent-bridge run   <config.json>   run the bridge against a Hub
//! ```
//!
//! `run` also needs the `connection` section [`passband_mcp::connection`] describes. It
//! runs until it is stopped, and rides out a Hub that is down.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use passband_core::{Core, Environment, NodeSigner, SystemEnvironment};
use passband_mcp::bridge::{ALLOWED_CAPABILITIES, Bridge, BridgeConfig, CommandResponder};
use passband_mcp::connection::{Connection, StartError, read_config, register};

/// The longest wait between passes. New messages end the wait early; this bounds how late
/// a settled thread is noticed and how soon a lost Hub is tried again.
const PASS_EVERY: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, path] if cmd == "check" => check(path),
        [cmd, path] if cmd == "run" => run(path),
        _ => {
            eprintln!("usage: agent-bridge check|run <config.json>");
            return ExitCode::from(64);
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("agent-bridge: {error}");
            ExitCode::FAILURE
        },
    }
}

fn check(path: &str) -> Result<(), StartError> {
    let config = BridgeConfig::from_json(&read_config(path)?.0)?;
    println!("ok: bridge `@{}`", config.handle);
    let triggers: Vec<&str> = config.triggers.iter().map(|t| t.name()).collect();
    println!("triggers: {}", triggers.join(", "));
    println!("requests capabilities: {:?}", config.capabilities);
    println!("allowed for any bridge: {ALLOWED_CAPABILITIES:?}");
    println!("runtime: QuickPrompt (unprivileged client)");
    Ok(())
}

fn run(path: &str) -> Result<(), StartError> {
    let (value, dir) = read_config(path)?;
    let config = BridgeConfig::from_json(&value)?;
    let connection = Connection::from_json(&value, &dir)?;
    let (device, session) = connection.open(&config.spaces)?;
    let me = device.author();
    let mut core = Core::open(&connection.mirror, device, Arc::new(SystemEnvironment))?;
    register(&core, &config.spaces)?;
    let responder = CommandResponder::new(config.responder.clone());
    let mut bridge = Bridge::new(config, me);
    let mut reported = None;
    loop {
        let now = SystemEnvironment.now_ms();
        for fired in bridge.poll(&mut core, &session, &responder, now)? {
            let what = match (&fired.reply, &fired.error) {
                (Some(node), _) => format!("replied {node}"),
                (None, Some(error)) => format!("the responder failed: {error}"),
                (None, None) => "the responder chose not to reply".to_owned(),
            };
            eprintln!(
                "agent-bridge: {} in topic {}: {what}",
                fired.trigger.name(),
                fired.topic
            );
        }
        // Say it once, not on every pass of an outage.
        if reported.as_deref() != Some(bridge.trouble()) {
            for trouble in bridge.trouble() {
                eprintln!("agent-bridge: {trouble}");
            }
            if bridge.trouble().is_empty() {
                eprintln!("agent-bridge: in sync with the Hub");
            }
            reported = Some(bridge.trouble().to_vec());
        }
        let _ = session.wait_for_change(PASS_EVERY);
    }
}
