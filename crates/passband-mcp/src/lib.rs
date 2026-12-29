//! The thin agent integration surface of RFC 005 §5.
//!
//! Two things live here, and both are ordinary clients of the Hub protocol:
//!
//! * [`McpServer`] — the official MCP server adapter. It wraps one
//!   [`passband_core::Core`] and exposes the seven standard tools
//!   (`list_spaces`, `read_topic`, `post_message`, `preview_carve`,
//!   `submit_proposal`, `approve_proposal`, `search_space`) as JSON-RPC 2.0 over
//!   newline-delimited stdio, which is the MCP stdio transport.
//! * [`bridge`] — the optional quick-prompt sidecar (`agent-bridge` binary): a
//!   pasted prompt plus trigger rules, run as an unprivileged client.
//!
//! The `passband-mcp` and `agent-bridge` binaries reach a Hub through
//! [`passband_core::net::HubSession`], set up by [`connection`].
//!
//! # What this crate deliberately is not
//!
//! * **Not privileged.** Every write is a signed node or naming op submitted
//!   through a [`GovernanceTransport`], exactly as a human's client would send
//!   it, and the Hub judges it with the same capability checks (`REQ-AGT-01`).
//!   This crate does not depend on `passband-hub` at all, so it cannot call a
//!   Hub-internal function even by accident; `tests/boundaries.rs` enforces it.
//! * **Not an approval engine.** `approve_proposal` builds and signs the
//!   approver's records and submits them; whether they are admitted is the
//!   Hub's decision (RFC 005 §4, M1-09).
//! * **Not an LLM runtime.** There is no inference, provider SDK, token
//!   accounting or billing here. The bridge hands a structured request to an
//!   operator-configured command and posts whatever text it returns.
//!
//! # The prompt-injection boundary (`REQ-AGT-03`)
//!
//! Message content is untrusted. Every tool that returns content returns it as
//! [`ContextRecord`]s — one structured record per node, the body in its own
//! field and `untrusted: true` — next to a separate, typed
//! [`GovernanceLayers`] value. Nothing in this crate formats a body into a
//! prompt string; a consumer that wants one has to build it itself, from
//! fields that say which side of the boundary they came from.

pub mod bridge;
pub mod connection;
pub mod context;
mod json;
pub mod server;
pub mod tools;
pub mod transport;

pub use bridge::Trigger;
pub use context::{ContextRecord, GovernanceLayers, TopicContext};
pub use server::{McpError, McpServer};
pub use transport::GovernanceTransport;
