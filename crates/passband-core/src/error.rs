//! Typed failures for the client engine.
//!
//! Every variant is something a shell has to show a human: a missing parent
//! means "you are behind, catch up", a nonce reuse means "the Hub disagreed with
//! your retry", and a corrupt cache means "this file is not a Passband cache".

use passband_proto::{DecodeError, NodeId, RefusalCode, SpaceId};

/// Why a cache operation could not complete.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// The local database refused a read or write.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// A stored blob is not canonical CBOR or fails a wire invariant.
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),

    /// A signed naming op no longer applies to the cached state
    /// (RFC 001 §3.6); replay refused it.
    #[error("naming op refused: {0:?}")]
    Refused(RefusalCode),

    /// The Space was never registered in this cache.
    #[error("space {0} is not registered in this cache")]
    UnknownSpace(SpaceId),

    /// A node arrived before one of its parents. Ingest in causal order.
    #[error("parent {0} is not cached yet")]
    ParentMissing(NodeId),

    /// A different node already holds `(space, author, client_nonce)`
    /// (RFC 003 §2.3, `REQ-SYN-07`).
    #[error("client nonce already holds node {existing}")]
    NonceReuse {
        /// Node already stored under the same idempotency key.
        existing: NodeId,
    },

    /// The SQLite build has no FTS5, so the cache refuses to pretend search
    /// works (`AGENTS.md` honesty rule: no silent degradation).
    #[error("this SQLite build has no FTS5; the cache cannot index bodies")]
    NoFts5,

    /// Stored rows disagree with each other, or contain a graph the cache
    /// cannot order.
    #[error("cache is corrupt: {0}")]
    Corrupt(String),

    /// The Hub could not be reached, or answered outside the protocol. Nothing
    /// acknowledged before the failure is lost; retry the same call later.
    #[error("transport: {0}")]
    Transport(#[from] crate::transport::TransportError),

    /// A draft targeted an E2EE Space. Those bodies are MLS application
    /// messages (`passband-crypto`), never public signed nodes, so the public
    /// outbox refuses them instead of leaking plaintext to a Hub
    /// (AGENTS.md rule 3).
    #[error("space {0} is end-to-end encrypted; drafts go through MLS, not the public outbox")]
    E2eeSpace(SpaceId),

    /// The device signer could not sign; nothing was queued.
    #[error("signer: {0}")]
    Signer(String),

    /// A draft is malformed before it is ever signed (for example, an
    /// annotation without a target).
    #[error("invalid draft: {0}")]
    InvalidDraft(String),

    /// The live graph no longer matches the effect a preview promised, so the
    /// op was not applied (#134-5). Checked against the live state in the same
    /// atomic step as the apply, never against a shell's cached view.
    #[error("the graph changed since the preview: {0}")]
    Stale(String),

    /// An E2EE operation or trust check was refused (#168). The typed cause is
    /// [`crate::E2eeError`]; the `Display` of the wrapped error already names
    /// it, and [`crate::E2eeError`] is also reachable directly from
    /// [`crate::Core`]'s E2EE methods.
    #[cfg(feature = "e2ee")]
    #[error("{0}")]
    E2ee(crate::e2ee::E2eeError),
}
