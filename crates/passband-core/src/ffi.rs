//! The UniFFI surface native shells link against (RFC 000 §3).
//!
//! The shape is deliberately thin:
//!
//! * Ids, cursors, and refusals cross as bytes or small records; a shell never
//!   needs to understand CBOR to use the engine.
//! * The Hub connection is a **foreign trait** ([`FfiTransport`]): the shell
//!   owns the socket (URLSession / OkHttp WebSocket or WebTransport) and only
//!   ferries the Hub's frame batches, byte for byte. Every byte it hands in is
//!   decoded and checked by the same Rust code the tests drive.
//! * The device key is a foreign trait too ([`FfiSigner`]), so it can stay in
//!   the platform keystore.
//!
//! All calls are blocking; call them off the main thread.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use passband_proto::{
    Frame, NodeId, PrincipalId, RefusalCode, Signature, SpaceId, SpaceVisibility, StreamCursor,
    TopicId, WireNode, canonical_cbor, canonical_decode,
};

use crate::engine::{Core, Draft, EntryStatus, NodeSigner, SystemEnvironment, TimelineEntry};
use crate::search::payload_text;
use crate::transport::{
    FrontierReply, FrontierRequest, HubTransport, SubmitOutcome, SyncReply, TransportError,
};
use crate::{CoreError, SpaceConfig, wire};

/// Every failure a shell sees.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    /// The engine refused or failed (cache, draft validation, protocol).
    #[error("{message}")]
    Core {
        /// Human-readable reason.
        message: String,
    },
    /// The shell's transport could not complete a request. Retry later.
    #[error("{message}")]
    Transport {
        /// Human-readable reason.
        message: String,
    },
    /// An argument was the wrong length or shape.
    #[error("{message}")]
    InvalidInput {
        /// Human-readable reason.
        message: String,
    },
}

impl From<CoreError> for FfiError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Transport(inner) => Self::Transport {
                message: inner.to_string(),
            },
            other => Self::Core {
                message: other.to_string(),
            },
        }
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Transport {
            message: error.reason,
        }
    }
}

fn invalid(message: impl Into<String>) -> FfiError {
    FfiError::InvalidInput {
        message: message.into(),
    }
}

fn array<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], FfiError> {
    bytes
        .try_into()
        .map_err(|_| invalid(format!("{what} must be {N} bytes, got {}", bytes.len())))
}

fn space_of(bytes: &[u8]) -> Result<SpaceId, FfiError> {
    array::<32>(bytes, "space id").map(SpaceId)
}

fn node_of(bytes: &[u8]) -> Result<NodeId, FfiError> {
    array::<32>(bytes, "node id").map(NodeId)
}

fn topic_of(bytes: &[u8]) -> Result<TopicId, FfiError> {
    array::<16>(bytes, "topic id").map(TopicId::from_bytes)
}

/// A Hub stream position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiCursor {
    /// Hub stream epoch.
    pub epoch: u64,
    /// Sequence number inside the epoch.
    pub seq: u64,
}

impl From<StreamCursor> for FfiCursor {
    fn from(cursor: StreamCursor) -> Self {
        Self {
            epoch: cursor.epoch,
            seq: cursor.seq,
        }
    }
}

impl From<FfiCursor> for StreamCursor {
    fn from(cursor: FfiCursor) -> Self {
        Self {
            epoch: cursor.epoch,
            seq: cursor.seq,
        }
    }
}

/// The Hub's plan for one Space, as the shell received it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSyncReply {
    /// Nothing to fetch.
    UpToDate,
    /// The missed frames as one Hub frame batch (RFC 003 §2.2).
    Deltas {
        /// The batch bytes exactly as the Hub sent them.
        batch: Vec<u8>,
        /// Cursor after the last frame.
        current: FfiCursor,
    },
    /// The client must run a frontier exchange.
    FrontierDiff {
        /// Hub cursor when it chose this path.
        current: FfiCursor,
    },
}

/// One `(topic, leaf)` pair the client holds.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLeaf {
    /// 16-byte topic id.
    pub topic: Vec<u8>,
    /// 32-byte node id.
    pub node: Vec<u8>,
}

/// The Hub's frontier reply.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFrontierReply {
    /// One frame batch holding the missing `Node` frames (parents first)
    /// followed by the `NamingOp` log.
    pub batch: Vec<u8>,
    /// 32-byte ids of client leaves the Hub never stored.
    pub missing_from_hub: Vec<Vec<u8>>,
    /// Cursor the diff was taken at.
    pub current: FfiCursor,
}

/// The Hub's verdict on one submitted node.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSubmitOutcome {
    /// Durable on the Hub.
    Accepted {
        /// 32-byte id the Hub stored.
        node_id: Vec<u8>,
        /// Stream sequence, when known.
        seq: Option<u64>,
    },
    /// Refused; `refusal` is the canonical CBOR `RefusalCode`.
    Refused {
        /// Canonical CBOR of the Hub's `RefusalCode`.
        refusal: Vec<u8>,
    },
}

/// The Hub connection, implemented by the shell.
#[uniffi::export(with_foreign)]
pub trait FfiTransport: Send + Sync {
    /// Sends `(space, cursor)` and returns the Hub's plan.
    ///
    /// # Errors
    /// [`FfiError::Transport`] when the request did not complete.
    fn plan_sync(
        &self,
        space: Vec<u8>,
        cursor: Option<FfiCursor>,
    ) -> Result<FfiSyncReply, FfiError>;

    /// Runs the frontier exchange.
    ///
    /// # Errors
    /// [`FfiError::Transport`] when the request did not complete.
    fn frontier(
        &self,
        space: Vec<u8>,
        client_leaves: Vec<FfiLeaf>,
    ) -> Result<FfiFrontierReply, FfiError>;

    /// Sends one frame batch holding a single signed `Node` frame and returns
    /// the Hub's verdict.
    ///
    /// # Errors
    /// [`FfiError::Transport`] when the verdict never arrived; the engine will
    /// resubmit the same bytes later.
    fn submit(&self, batch: Vec<u8>) -> Result<FfiSubmitOutcome, FfiError>;
}

/// The device key, implemented by the shell over its keystore.
#[uniffi::export(with_foreign)]
pub trait FfiSigner: Send + Sync {
    /// 32-byte principal id.
    fn author(&self) -> Vec<u8>;
    /// Device sequence number in the principal's key log.
    fn device_seq(&self) -> u32;
    /// A 64-byte Ed25519 signature over `message` (already `ctx || d`).
    ///
    /// # Errors
    /// [`FfiError`] when the key is unavailable.
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, FfiError>;
}

struct SignerAdapter {
    inner: Arc<dyn FfiSigner>,
    author: PrincipalId,
}

impl NodeSigner for SignerAdapter {
    fn author(&self) -> PrincipalId {
        self.author
    }

    fn device_seq(&self) -> u32 {
        self.inner.device_seq()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, String> {
        let bytes = self
            .inner
            .sign(message.to_vec())
            .map_err(|error| error.to_string())?;
        let signature: [u8; 64] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("signer returned {} bytes, expected 64", bytes.len()))?;
        Ok(Signature::Ed25519(signature))
    }
}

struct TransportAdapter<'a>(&'a dyn FfiTransport);

fn unavailable(error: FfiError) -> TransportError {
    TransportError::Unavailable(error.to_string())
}

fn malformed(error: impl std::fmt::Display) -> TransportError {
    TransportError::Protocol(error.to_string())
}

impl HubTransport for TransportAdapter<'_> {
    fn plan_sync(
        &self,
        space: SpaceId,
        cursor: Option<StreamCursor>,
    ) -> Result<SyncReply, TransportError> {
        match self
            .0
            .plan_sync(space.0.to_vec(), cursor.map(FfiCursor::from))
            .map_err(unavailable)?
        {
            FfiSyncReply::UpToDate => Ok(SyncReply::UpToDate),
            FfiSyncReply::Deltas { batch, current } => Ok(SyncReply::Deltas {
                frames: wire::decode_batch(&batch).map_err(malformed)?,
                current: current.into(),
            }),
            FfiSyncReply::FrontierDiff { current } => Ok(SyncReply::FrontierDiff {
                current: current.into(),
            }),
        }
    }

    fn frontier(
        &self,
        space: SpaceId,
        request: &FrontierRequest,
    ) -> Result<FrontierReply, TransportError> {
        let leaves = request
            .client_leaves
            .iter()
            .map(|(topic, node)| FfiLeaf {
                topic: topic.as_bytes().to_vec(),
                node: node.0.to_vec(),
            })
            .collect();
        let reply = self
            .0
            .frontier(space.0.to_vec(), leaves)
            .map_err(unavailable)?;
        let mut missing_from_client = Vec::new();
        let mut naming_ops = Vec::new();
        for frame in wire::decode_batch(&reply.batch).map_err(malformed)? {
            match frame {
                Frame::Node(node) => missing_from_client.push(node),
                Frame::NamingOp(op) => naming_ops.push(op),
                other => return Err(malformed(format!("unexpected frame {other:?}"))),
            }
        }
        let missing_from_hub = reply
            .missing_from_hub
            .iter()
            .map(|id| node_of(id).map_err(malformed))
            .collect::<Result<_, _>>()?;
        Ok(FrontierReply {
            missing_from_client,
            missing_from_hub,
            naming_ops,
            current: reply.current.into(),
        })
    }

    fn submit(&self, node: &WireNode) -> Result<SubmitOutcome, TransportError> {
        let batch = wire::encode_batch(&[Frame::Node(node.clone())]);
        match self.0.submit(batch).map_err(unavailable)? {
            FfiSubmitOutcome::Accepted { node_id, seq } => Ok(SubmitOutcome::Accepted {
                node_id: node_of(&node_id).map_err(malformed)?,
                seq,
            }),
            FfiSubmitOutcome::Refused { refusal } => Ok(SubmitOutcome::Refused(
                canonical_decode::<RefusalCode>(&refusal).map_err(malformed)?,
            )),
        }
    }
}

/// A Space's visibility (RFC 002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiVisibility {
    /// Public, signed, Hub-indexed.
    PublicSigned,
    /// Readable by authenticated members only.
    UnlistedAuthGated,
    /// MLS end-to-end encrypted; never synced through this engine.
    E2eePrivate,
}

impl From<FfiVisibility> for SpaceVisibility {
    fn from(value: FfiVisibility) -> Self {
        match value {
            FfiVisibility::PublicSigned => Self::PublicSigned,
            FfiVisibility::UnlistedAuthGated => Self::UnlistedAuthGated,
            FfiVisibility::E2eePrivate => Self::E2eePrivate,
        }
    }
}

/// Delivery state of a timeline row.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiStatus {
    /// Stored by the Hub.
    Confirmed,
    /// Queued locally.
    Pending {
        /// Failed attempts so far.
        attempts: u32,
    },
    /// Refused by the Hub; `refusal` is canonical CBOR.
    Refused {
        /// Canonical CBOR of the `RefusalCode`.
        refusal: Vec<u8>,
    },
}

/// One renderable row.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEntry {
    /// 32-byte node id.
    pub node_id: Vec<u8>,
    /// 32-byte author principal id.
    pub author: Vec<u8>,
    /// Author-asserted time.
    pub authored_at_ms: i64,
    /// `NodeKind` discriminant.
    pub kind: u16,
    /// Body text, when the payload is text.
    pub text: Option<String>,
    /// Delivery state.
    pub status: FfiStatus,
}

impl From<TimelineEntry> for FfiEntry {
    fn from(entry: TimelineEntry) -> Self {
        Self {
            node_id: entry.node_id.0.to_vec(),
            author: entry.author.0.to_vec(),
            authored_at_ms: entry.authored_at_ms,
            kind: entry.kind as u16,
            text: entry.payload.as_deref().and_then(payload_text),
            status: match entry.status {
                EntryStatus::Confirmed => FfiStatus::Confirmed,
                EntryStatus::Pending { attempts } => FfiStatus::Pending { attempts },
                EntryStatus::Refused(code) => FfiStatus::Refused {
                    refusal: canonical_cbor(&code),
                },
            },
        }
    }
}

/// One search hit.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FfiSearchHit {
    /// 32-byte node id.
    pub node_id: Vec<u8>,
    /// Snippet with `<b>` around matches.
    pub snippet: String,
    /// BM25 rank, lower is better.
    pub rank: f64,
}

/// What a flush did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFlushReport {
    /// Ids the Hub acknowledged, in order.
    pub acked: Vec<Vec<u8>>,
    /// Number of drafts the Hub refused.
    pub refused: u32,
}

/// What a sync did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncReport {
    /// Public Spaces synced.
    pub spaces: u32,
    /// Nodes newly mirrored.
    pub nodes: u64,
    /// Naming ops newly applied.
    pub naming_ops: u64,
}

/// The engine, as a shell holds it.
#[derive(uniffi::Object)]
pub struct PassbandCore {
    core: Mutex<Core>,
}

/// How long a call waits for the engine before giving up. A genuine
/// concurrent caller (a background sync, a UI read) gets through in
/// microseconds; a foreign callback that calls back into the same engine
/// while its own call is holding the lock never will, and a deadlock on a
/// phone is unrecoverable while an error is not.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

impl PassbandCore {
    fn core(&self) -> Result<MutexGuard<'_, Core>, FfiError> {
        let deadline = std::time::Instant::now() + LOCK_WAIT;
        loop {
            match self.core.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(FfiError::Core {
                        message: "the engine panicked earlier; reopen it".to_owned(),
                    });
                },
                Err(std::sync::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(FfiError::Core {
                            message: "the engine is busy: a transport or signer callback must not \
                                      call back into the PassbandCore that invoked it"
                                .to_owned(),
                        });
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                },
            }
        }
    }
}

#[uniffi::export]
impl PassbandCore {
    /// Opens (or creates) the database at `path`.
    ///
    /// # Errors
    /// [`FfiError`] when the file cannot be opened or the signer's author id is
    /// malformed.
    #[uniffi::constructor]
    pub fn open(path: String, signer: Arc<dyn FfiSigner>) -> Result<Arc<Self>, FfiError> {
        let author = PrincipalId(array::<32>(&signer.author(), "author")?);
        let signer = Arc::new(SignerAdapter {
            inner: signer,
            author,
        });
        let core = Core::open(Path::new(&path), signer, Arc::new(SystemEnvironment))?;
        Ok(Arc::new(Self {
            core: Mutex::new(core),
        }))
    }

    /// Registers a Space. Idempotent.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id or a failed write.
    pub fn register_space(
        &self,
        space: Vec<u8>,
        visibility: FfiVisibility,
    ) -> Result<(), FfiError> {
        let space_id = space_of(&space)?;
        self.core()?.register_space(SpaceConfig {
            space_id,
            visibility: visibility.into(),
        })?;
        Ok(())
    }

    /// Signs and queues a text message; the returned row renders immediately.
    ///
    /// # Errors
    /// [`FfiError`] for malformed ids or a refused draft.
    pub fn enqueue_text(
        &self,
        space: Vec<u8>,
        parents: Vec<Vec<u8>>,
        body: String,
    ) -> Result<FfiEntry, FfiError> {
        let space_id = space_of(&space)?;
        let parents = parents
            .iter()
            .map(|id| node_of(id))
            .collect::<Result<Vec<_>, _>>()?;
        let mut core = self.core()?;
        let write = core.enqueue(Draft::text(space_id, parents, &body))?;
        let node_id = write.node_id().ok_or_else(|| FfiError::Core {
            message: "queued draft carries no signed node".to_owned(),
        })?;
        core.pending(space_id)?
            .into_iter()
            .find(|entry| entry.node_id == node_id)
            .map(FfiEntry::from)
            .ok_or_else(|| FfiError::Core {
                message: "queued draft is not visible".to_owned(),
            })
    }

    /// Confirmed rows in causal order, then queued drafts.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id or a bad cache.
    pub fn timeline(&self, space: Vec<u8>) -> Result<Vec<FfiEntry>, FfiError> {
        let space_id = space_of(&space)?;
        Ok(self
            .core()?
            .timeline(space_id)?
            .into_iter()
            .map(FfiEntry::from)
            .collect())
    }

    /// Node ids of one topic, parents first (RFC 001 §4.2).
    ///
    /// # Errors
    /// [`FfiError`] on malformed ids or a bad cache.
    pub fn linear_stream(&self, space: Vec<u8>, topic: Vec<u8>) -> Result<Vec<Vec<u8>>, FfiError> {
        let (space_id, topic_id) = (space_of(&space)?, topic_of(&topic)?);
        Ok(self
            .core()?
            .linear_stream(space_id, topic_id)?
            .into_iter()
            .map(|id| id.0.to_vec())
            .collect())
    }

    /// Full-text search over mirrored public bodies.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id or a bad FTS5 query.
    pub fn search(
        &self,
        space: Vec<u8>,
        query: String,
        limit: u32,
    ) -> Result<Vec<FfiSearchHit>, FfiError> {
        let space_id = space_of(&space)?;
        Ok(self
            .core()?
            .search(space_id, &query, limit)?
            .into_iter()
            .map(|hit| FfiSearchHit {
                node_id: hit.node_id.0.to_vec(),
                snippet: hit.snippet,
                rank: hit.rank,
            })
            .collect())
    }

    /// Number of queued and refused drafts.
    ///
    /// # Errors
    /// [`FfiError`] on a failed read.
    pub fn outbox_len(&self) -> Result<u64, FfiError> {
        Ok(self.core()?.cache().outbox_len()? as u64)
    }

    /// Submits queued drafts through `transport`.
    ///
    /// # Errors
    /// [`FfiError::Transport`] on the first transport failure; everything
    /// acknowledged before it is already durable.
    pub fn flush_outbox(
        &self,
        transport: Arc<dyn FfiTransport>,
    ) -> Result<FfiFlushReport, FfiError> {
        let report = self
            .core()?
            .flush_outbox(&TransportAdapter(transport.as_ref()))?;
        Ok(FfiFlushReport {
            acked: report
                .acked
                .iter()
                .map(|ack| ack.node_id.0.to_vec())
                .collect(),
            refused: u32::try_from(report.refused.len()).unwrap_or(u32::MAX),
        })
    }

    /// Syncs every registered public Space through `transport`.
    ///
    /// # Errors
    /// [`FfiError`] on a transport failure or a reply outside the protocol.
    pub fn sync(&self, transport: Arc<dyn FfiTransport>) -> Result<FfiSyncReport, FfiError> {
        let result = self.core()?.sync(&TransportAdapter(transport.as_ref()))?;
        Ok(FfiSyncReport {
            spaces: u32::try_from(result.spaces.len()).unwrap_or(u32::MAX),
            nodes: result.spaces.iter().map(|s| s.outcome.nodes as u64).sum(),
            naming_ops: result
                .spaces
                .iter()
                .map(|s| s.outcome.naming_ops as u64)
                .sum(),
        })
    }
}
