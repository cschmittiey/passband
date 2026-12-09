//! `agent-bridge`: the quick-prompt sidecar (RFC 005 §5 item 3).
//!
//! ```text
//! agent-bridge check <config.json>   validate a config and print the identity it would request
//! agent-bridge run   <config.json>   run the bridge against a Hub
//! ```
//!
//! `run` needs a network `HubTransport`, and no Rust client for the Hub's
//! QUIC/WebSocket protocol exists yet (`passband-core` ships the trait only;
//! native shells implement it over UniFFI). Until one lands, `run` says so and
//! exits non-zero instead of pretending to connect.

use std::process::ExitCode;

use passband_mcp::bridge::{ALLOWED_CAPABILITIES, BridgeConfig};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "check" => match load(path) {
            Ok(config) => {
                println!("ok: bridge `@{}`", config.handle);
                let triggers: Vec<&str> = config.triggers.iter().map(|t| t.name()).collect();
                println!("triggers: {}", triggers.join(", "));
                println!("requests capabilities: {:?}", config.capabilities);
                println!("allowed for any bridge: {ALLOWED_CAPABILITIES:?}");
                println!("runtime: QuickPrompt (unprivileged client)");
                ExitCode::SUCCESS
            },
            Err(error) => {
                eprintln!("agent-bridge: {error}");
                ExitCode::FAILURE
            },
        },
        [cmd, path] if cmd == "run" => match load(path) {
            Ok(_) => {
                eprintln!(
                    "agent-bridge: no network HubTransport exists in Rust yet; the bridge \
                     library runs over any `passband_core::HubTransport`, but this binary has \
                     nothing to connect with (#137)"
                );
                ExitCode::from(2)
            },
            Err(error) => {
                eprintln!("agent-bridge: {error}");
                ExitCode::FAILURE
            },
        },
        _ => {
            eprintln!("usage: agent-bridge check|run <config.json>");
            ExitCode::from(64)
        },
    }
}

fn load(path: &str) -> Result<BridgeConfig, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    BridgeConfig::from_json(&value).map_err(|e| e.to_string())
}
