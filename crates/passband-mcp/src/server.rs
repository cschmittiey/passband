//! MCP over stdio: JSON-RPC 2.0, one message per line (the MCP stdio
//! transport).
//!
//! The protocol surface is the handful of methods a tool server needs —
//! `initialize`, `ping`, `tools/list`, `tools/call` — and no more. It is
//! written out here rather than pulled from an SDK because it is a few dozen
//! lines, and every byte of it is visible to the `REQ-AGT-03` tests.

use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;

use passband_core::{Core, CoreError, Environment, NodeSigner};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

use crate::context::GovernanceLayers;
use crate::tools;
use crate::transport::GovernanceTransport;

/// The MCP revision this server speaks when a client asks for one it does not
/// know.
pub const PROTOCOL_VERSION: &str = "2025-06-18";
/// Revisions whose `tools/*` shapes this server implements.
const SUPPORTED_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

/// A failure of the server loop itself (not of one tool call).
#[derive(Debug, thiserror::Error)]
pub enum McpError {
    /// Reading stdin or writing stdout failed.
    #[error("stdio: {0}")]
    Io(#[from] std::io::Error),
    /// The client engine could not open.
    #[error("core: {0}")]
    Core(#[from] CoreError),
}

/// The MCP server: one client engine, one Hub connection, one device key.
///
/// The signer and environment are the same ones the [`Core`] was opened
/// with — [`McpServer::open`] and [`McpServer::open_in_memory`] build both from
/// one pair, so the execution op an approval signs and the decision node the
/// engine signs can never come from two different keys.
pub struct McpServer<T: GovernanceTransport> {
    pub(crate) core: Core,
    pub(crate) transport: T,
    pub(crate) signer: Arc<dyn NodeSigner>,
    pub(crate) env: Arc<dyn Environment>,
    pub(crate) governance: GovernanceLayers,
}

impl<T: GovernanceTransport> McpServer<T> {
    /// A server over the cache at `path`.
    ///
    /// # Errors
    /// [`McpError::Core`] when the cache cannot open.
    pub fn open(
        path: &Path,
        signer: Arc<dyn NodeSigner>,
        env: Arc<dyn Environment>,
        transport: T,
    ) -> Result<Self, McpError> {
        let core = Core::open(path, signer.clone(), env.clone())?;
        Ok(Self::with_core(core, signer, env, transport))
    }

    /// A server over a throwaway in-memory cache.
    ///
    /// # Errors
    /// [`McpError::Core`] when the cache cannot open.
    pub fn open_in_memory(
        signer: Arc<dyn NodeSigner>,
        env: Arc<dyn Environment>,
        transport: T,
    ) -> Result<Self, McpError> {
        let core = Core::open_in_memory(signer.clone(), env.clone())?;
        Ok(Self::with_core(core, signer, env, transport))
    }

    fn with_core(
        core: Core,
        signer: Arc<dyn NodeSigner>,
        env: Arc<dyn Environment>,
        transport: T,
    ) -> Self {
        Self {
            core,
            transport,
            signer,
            env,
            governance: GovernanceLayers::default(),
        }
    }

    /// Sets the agent persona layer (`agent.prompt`), which is the operator's
    /// to give. It is returned in `governance`, never mixed into records.
    #[must_use]
    pub fn with_agent_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.governance.agent_prompt = Some(prompt.into());
        self
    }

    /// The engine, for reads and syncs the tools do not wrap.
    #[must_use]
    pub fn core(&self) -> &Core {
        &self.core
    }

    /// The engine, mutably (a sync pass, seeding a test mirror).
    #[must_use]
    pub fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    /// The transport.
    #[must_use]
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Serves MCP on this process's stdin/stdout until stdin closes.
    ///
    /// # Errors
    /// [`McpError::Io`] when stdio fails. A malformed message is answered
    /// with a JSON-RPC error, not a loop failure.
    pub async fn serve_stdio(mut self) -> Result<(), McpError> {
        let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        let mut stdout = tokio::io::stdout();
        while let Some(line) = lines.next_line().await? {
            if let Some(reply) = self.handle_line(&line) {
                stdout.write_all(reply.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }

    /// Serves MCP over any line reader and writer until the reader ends. This
    /// is the stdio loop with the pipes injected, which is how the tests drive
    /// it.
    ///
    /// # Errors
    /// [`McpError::Io`] when reading or writing fails.
    pub fn serve<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        mut writer: W,
    ) -> Result<(), McpError> {
        for line in reader.lines() {
            if let Some(reply) = self.handle_line(&line?) {
                writer.write_all(reply.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    /// Answers one JSON-RPC line; `None` for a notification or a blank line.
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        if line.trim().is_empty() {
            return None;
        }
        let reply = match serde_json::from_str::<Value>(line) {
            Ok(message) => self.handle(&message)?,
            Err(error) => rpc_error(&Value::Null, -32700, &format!("parse error: {error}")),
        };
        Some(reply.to_string())
    }

    fn handle(&mut self, message: &Value) -> Option<Value> {
        let id = message.get("id").cloned();
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // A response from the client (we send no requests) or garbage.
            return id.map(|id| rpc_error(&id, -32600, "invalid request"));
        };
        // Notifications (`notifications/initialized`, cancellations) get no
        // answer by definition.
        let id = id?;
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        Some(match method {
            "initialize" => rpc_result(&id, &initialize(&params)),
            "ping" => rpc_result(&id, &json!({})),
            "tools/list" => rpc_result(&id, &json!({ "tools": tools::definitions() })),
            "tools/call" => self.tools_call(&id, &params),
            other => rpc_error(&id, -32601, &format!("method not found: {other}")),
        })
    }

    /// Catches the mirror up, so a tool answers for now and not for the last call.
    /// Returns the Spaces it could not reach. Those still answer from the mirror.
    fn refresh(&mut self) -> Vec<Value> {
        match self.core.sync(&self.transport) {
            Ok(result) => result
                .failures
                .iter()
                .map(|(space, error)| json!({ "space_id": space.to_hex(), "error": error }))
                .collect(),
            Err(error) => vec![json!({ "error": error.to_string() })],
        }
    }

    fn tools_call(&mut self, id: &Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return rpc_error(id, -32602, "tools/call needs a `name`");
        };
        if !tools::is_tool(name) {
            return rpc_error(id, -32602, &format!("unknown tool: {name}"));
        }
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let not_synced = self.refresh();
        let (mut body, is_error) = match self.call_tool(name, &args) {
            Ok(value) => (value, false),
            Err(error) => (error.to_json(), true),
        };
        if let (false, Some(body)) = (not_synced.is_empty(), body.as_object_mut()) {
            body.insert("not_synced".to_owned(), Value::Array(not_synced));
        }
        // `structuredContent` is the record itself; the text block is the same
        // JSON serialized, for clients that only read text. Either way the
        // body of a message is a JSON string value, never prompt text.
        rpc_result(
            id,
            &json!({
                "content": [{ "type": "text", "text": body.to_string() }],
                "structuredContent": body,
                "isError": is_error,
            }),
        )
    }
}

fn initialize(params: &Value) -> Value {
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    let version = requested
        .filter(|v| SUPPORTED_VERSIONS.contains(v))
        .unwrap_or(PROTOCOL_VERSION);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": "passband-mcp", "version": env!("CARGO_PKG_VERSION") },
    })
}

fn rpc_result(id: &Value, result: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
