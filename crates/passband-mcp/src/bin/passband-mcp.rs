//! `passband-mcp`: the MCP server over a real Hub (RFC 005 §5 item 2).
//!
//! ```text
//! passband-mcp <config.json>
//! ```
//!
//! ```json
//! { "connection": { ... }, "spaces": ["<64 hex>"], "prompt": "optional agent prompt" }
//! ```
//!
//! [`passband_mcp::connection`] describes `connection`. The server speaks MCP on
//! stdin/stdout and writes nothing else there. It starts whether or not the Hub is
//! reachable; until it is, tools answer from the local mirror and say so.

use std::process::ExitCode;
use std::sync::Arc;

use passband_core::SystemEnvironment;
use passband_mcp::McpServer;
use passband_mcp::connection::{Connection, StartError, read_config, register};
use passband_proto::SpaceId;
use serde_json::Value;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path] = args.as_slice() else {
        eprintln!("usage: passband-mcp <config.json>");
        return ExitCode::from(64);
    };
    match serve(path).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("passband-mcp: {error}");
            ExitCode::FAILURE
        },
    }
}

async fn serve(path: &str) -> Result<(), StartError> {
    let (config, dir) = read_config(path)?;
    let spaces = spaces(&config)?;
    let connection = Connection::from_json(&config, &dir)?;
    let (device, session) = connection.open(&spaces)?;
    let mut server = McpServer::open(
        &connection.mirror,
        device,
        Arc::new(SystemEnvironment),
        session,
    )?;
    register(server.core(), &spaces)?;
    if let Some(prompt) = config.get("prompt").and_then(Value::as_str) {
        server = server.with_agent_prompt(prompt);
    }
    Ok(server.serve_stdio().await?)
}

fn spaces(config: &Value) -> Result<Vec<SpaceId>, StartError> {
    let listed = config
        .get("spaces")
        .and_then(Value::as_array)
        .filter(|list| !list.is_empty())
        .ok_or("config: `spaces` must list at least one Space")?;
    listed
        .iter()
        .map(|space| {
            space
                .as_str()
                .and_then(|hex| SpaceId::from_hex(hex).ok())
                .ok_or_else(|| format!("config: {space} is not a Space ID").into())
        })
        .collect()
}
