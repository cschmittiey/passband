//! The UniFFI surface native shells link against (RFC 000 §3).
//!
//! The shape is deliberately thin:
//!
//! * Ids, cursors, and refusals cross as bytes or small records; a shell never
//!   needs to understand CBOR to use the engine.
//! * The Hub connection is [`HubConnection`]: Rust owns the socket, TLS, sign-in and
//!   framing, and the shell only supplies its key.
//! * [`FfiTransport`] is the same seam as a foreign trait, for a demo or a test double.
//!   Every byte it hands in is decoded and checked by the same Rust code.
//! * The device key is a foreign trait too ([`FfiSigner`]), so it can stay in
//!   the platform keystore.
//!
//! All calls are blocking; call them off the main thread.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use passband_proto::{
    Frame, NamingOpKind, NodeId, NodeKind, PrincipalId, RefusalCode, Signature, SpaceId,
    SpaceVisibility, StreamCursor, TopicId, TopicRhythm, canonical_cbor, canonical_decode,
};

use crate::PendingWrite;
use crate::engine::{Core, Draft, EntryStatus, NodeSigner, SystemEnvironment, TimelineEntry};
use crate::net::{HubConfig, HubSession};
use crate::search::payload_text;
use crate::transport::{
    FrontierReply, FrontierRequest, HubTransport, PostTarget, SignedPost, SubmitOutcome, SyncReply,
    TransportError,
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
    /// The live graph no longer matches the effect a Preview promised, so the
    /// op was refused and nothing changed (#134-5). Preview again.
    #[error("{message}")]
    Stale {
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
            CoreError::Stale(message) => Self::Stale { message },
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

fn node_ids(bytes: &[Vec<u8>]) -> Result<Vec<NodeId>, FfiError> {
    bytes.iter().map(|id| node_of(id)).collect()
}

fn topic_of(bytes: &[u8]) -> Result<TopicId, FfiError> {
    array::<16>(bytes, "topic id").map(TopicId::from_bytes)
}

/// A topic id an actor chose inside a signed naming op, which the wire requires
/// to be UUIDv7 (RFC 001 §3.6, `SignedNamingOp::validate`).
///
/// The engine signs the op itself, so a non-v7 id would be stored as a durable
/// record the read path then refuses to decode — an input error here, never a
/// refusal (#94).
fn v7_topic_of(bytes: &[u8]) -> Result<TopicId, FfiError> {
    let topic = topic_of(bytes)?;
    if !topic.is_v7() {
        return Err(invalid(
            "topic id must be UUIDv7: version 7 in byte 6, variant 10 in byte 8 (RFC 001 §3.6)",
        ));
    }
    Ok(topic)
}

/// Converts a restore request, checking every id before planning runs.
///
/// The restored topic id must be UUIDv7 (it becomes a `Name` record); a
/// malformed id is an input error, never a refusal.
fn restore_request_of(
    request: &FfiRestoreRequest,
) -> Result<passband_dag::RestoreRequest, FfiError> {
    let topic_id = v7_topic_of(&request.topic_id)?;
    if request.slug.is_empty() {
        return Err(invalid("restored topic slug must not be empty"));
    }
    let original_origin = request
        .original_origin
        .as_deref()
        .map(node_of)
        .transpose()?;
    let mut runs = Vec::with_capacity(request.runs.len());
    for run in &request.runs {
        runs.push(passband_dag::RestoreRun {
            tops: node_ids(&run.tops)?,
            destination: topic_of(&run.destination)?,
            expected_nodes: node_ids(&run.expected_nodes)?.into_iter().collect(),
        });
    }
    let expected_origins = node_ids(&request.expected_origins)?.into_iter().collect();
    let mut expected_merge_homes = std::collections::BTreeMap::new();
    for merge in &request.merge_homes {
        expected_merge_homes.insert(node_of(&merge.node)?, node_of(&merge.parent)?);
    }
    let mut ledger = Vec::with_capacity(request.ledger.len());
    for row in &request.ledger {
        ledger.push(passband_dag::RestoreLedgerRow {
            run_root: node_of(&row.run_root)?,
            from_topic: topic_of(&row.from_topic)?,
            to_topic: topic_of(&row.to_topic)?,
            from_seat: row.from_seat.as_deref().map(node_of).transpose()?,
            to_seat: row.to_seat.as_deref().map(node_of).transpose()?,
        });
    }
    Ok(passband_dag::RestoreRequest {
        topic_id,
        slug: request.slug.clone(),
        lens: lens_of(&request.lens)?,
        original_origin,
        expected_origins,
        expected_merge_homes,
        ledger,
        runs,
        expected_nodes: node_ids(&request.expected_nodes)?.into_iter().collect(),
    })
}

/// Converts the shell's lens value into the protocol's `LensKind`.
fn lens_of(lens: &FfiLens) -> Result<passband_proto::LensKind, FfiError> {
    Ok(match lens {
        FfiLens::Stream => passband_proto::LensKind::Stream,
        FfiLens::TopicStream => passband_proto::LensKind::TopicStream,
        FfiLens::Board => passband_proto::LensKind::Board,
        FfiLens::Custom { id } => passband_proto::LensKind::Custom(array::<32>(id, "lens id")?),
    })
}

impl From<passband_proto::LensKind> for FfiLens {
    fn from(lens: passband_proto::LensKind) -> Self {
        match lens {
            passband_proto::LensKind::Stream => Self::Stream,
            passband_proto::LensKind::TopicStream => Self::TopicStream,
            passband_proto::LensKind::Board => Self::Board,
            passband_proto::LensKind::Custom(id) => Self::Custom { id: id.to_vec() },
        }
    }
}

/// Converts the shell's commit expectation into the engine's.
fn expectation_of(
    expected: &FfiApplyExpectation,
) -> Result<crate::engine::ApplyExpectation, FfiError> {
    Ok(match expected {
        FfiApplyExpectation::Name {
            topic,
            source,
            nodes,
        } => crate::engine::ApplyExpectation::Name {
            topic_id: v7_topic_of(topic)?,
            source: topic_of(source)?,
            nodes: node_ids(nodes)?.into_iter().collect(),
        },
        FfiApplyExpectation::Move {
            destination,
            source,
            nodes,
            source_consumed,
        } => crate::engine::ApplyExpectation::Move {
            destination: topic_of(destination)?,
            source: topic_of(source)?,
            nodes: node_ids(nodes)?.into_iter().collect(),
            source_consumed: *source_consumed,
        },
        FfiApplyExpectation::Unname { topic, homes } => {
            let mut map = std::collections::BTreeMap::new();
            for home in homes {
                map.insert(node_of(&home.node)?, topic_of(&home.topic)?);
            }
            crate::engine::ApplyExpectation::Unname {
                topic_id: topic_of(topic)?,
                homes: map,
            }
        },
        FfiApplyExpectation::Rename { topic } => crate::engine::ApplyExpectation::Rename {
            topic_id: topic_of(topic)?,
        },
    })
}

/// Converts a captured restoration request into the shell's record.
fn ffi_restore_request(request: &passband_dag::RestoreRequest) -> FfiRestoreRequest {
    FfiRestoreRequest {
        topic_id: request.topic_id.as_bytes().to_vec(),
        slug: request.slug.clone(),
        lens: request.lens.into(),
        original_origin: request.original_origin.map(|id| id.0.to_vec()),
        expected_origins: request
            .expected_origins
            .iter()
            .map(|id| id.0.to_vec())
            .collect(),
        merge_homes: request
            .expected_merge_homes
            .iter()
            .map(|(node, parent)| FfiMergeHome {
                node: node.0.to_vec(),
                parent: parent.0.to_vec(),
            })
            .collect(),
        ledger: request
            .ledger
            .iter()
            .map(|row| FfiRestoreLedgerRow {
                run_root: row.run_root.0.to_vec(),
                from_topic: row.from_topic.as_bytes().to_vec(),
                to_topic: row.to_topic.as_bytes().to_vec(),
                from_seat: row.from_seat.map(|id| id.0.to_vec()),
                to_seat: row.to_seat.map(|id| id.0.to_vec()),
            })
            .collect(),
        runs: request
            .runs
            .iter()
            .map(|run| FfiRestoreRun {
                tops: run.tops.iter().map(|id| id.0.to_vec()).collect(),
                destination: run.destination.as_bytes().to_vec(),
                expected_nodes: run.expected_nodes.iter().map(|id| id.0.to_vec()).collect(),
            })
            .collect(),
        expected_nodes: request
            .expected_nodes
            .iter()
            .map(|id| id.0.to_vec())
            .collect(),
    }
}

fn post_target_of(target: FfiPostTarget) -> Result<PostTarget, FfiError> {
    Ok(match target {
        FfiPostTarget::Topic { topic } => PostTarget::Topic(topic_of(&topic)?),
        FfiPostTarget::NewTopic { topic, slug } => PostTarget::NewTopic {
            // A topic a `Post` opens is stored in the outbox and re-checked by
            // `SignedNamingOp::validate` on the way back out, so a non-v7 id
            // would be a durable row the read path refuses — and the outbox
            // encoder asserts the rule, which would abort a debug build instead
            // of returning an input error. Checked here, where it is still the
            // shell's argument (#94).
            topic_id: v7_topic_of(&topic)?,
            slug,
            default_lens: crate::DEFAULT_LENS,
        },
    })
}

/// Reads back the row a just-queued draft renders as.
///
/// The draft is already durable in the outbox, so this cannot fail in a way the
/// caller can act on; a missing row is a cache corruption.
fn pending_entry(
    core: &mut Core,
    space: SpaceId,
    write: &PendingWrite,
) -> Result<FfiEntry, FfiError> {
    let node_id = write.node_id().ok_or_else(|| FfiError::Core {
        message: "queued draft carries no signed node".to_owned(),
    })?;
    core.pending(space)?
        .into_iter()
        .find(|entry| entry.node_id == node_id)
        .map(FfiEntry::from)
        .ok_or_else(|| FfiError::Core {
            message: "queued draft is not visible".to_owned(),
        })
}

/// A clock that never moves and nonces that never repeat, for deterministic
/// FFI tests of op-id chaining (#160). Not exported to shells: a real client
/// uses `SystemEnvironment`.
struct FixedEnvironment {
    now_ms: i64,
    nonce: std::sync::atomic::AtomicU64,
}

impl crate::engine::Environment for FixedEnvironment {
    fn now_ms(&self) -> i64 {
        self.now_ms
    }

    fn nonce(&self) -> [u8; 16] {
        let seq = self
            .nonce
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut out = [0_u8; 16];
        out[8..].copy_from_slice(&seq.to_be_bytes());
        out
    }
}

impl PassbandCore {
    /// Opens (or creates) the database at `path` with a **fixed** clock and
    /// counting nonces, so naming-op ids and authored times are deterministic.
    ///
    /// A test seam only — not exported through UniFFI. Production shells use
    /// [`PassbandCore::open`], which installs `SystemEnvironment`.
    ///
    /// # Errors
    /// As [`PassbandCore::open`].
    pub fn open_with_clock(
        path: String,
        signer: Arc<dyn FfiSigner>,
        now_ms: i64,
    ) -> Result<Arc<Self>, FfiError> {
        let author = PrincipalId(array::<32>(&signer.author(), "author")?);
        let signer = Arc::new(SignerAdapter {
            inner: signer,
            author,
        });
        let env = Arc::new(FixedEnvironment {
            now_ms,
            nonce: std::sync::atomic::AtomicU64::new(0),
        });
        let core = Core::open(Path::new(&path), signer, env)?;
        Ok(Arc::new(Self {
            core: Mutex::new(core),
        }))
    }
}

/// The envelope limits a shell needs to stop the user before a send
/// (RFC 001 §2.5 rules 1 and 4, issue #94).
///
/// They are functions rather than `const`s because UniFFI exports them as
/// callable accessors; a shell that hard-coded 16 or 64 KiB would drift the day
/// the protocol changed one.
#[uniffi::export]
impl PassbandCore {
    /// Most parents a node may name (`MAX_PARENTS`, RFC 001 §2.5 rule 1).
    ///
    /// # Errors
    /// Never; kept in `Result` so the generated binding is uniform.
    pub fn max_parents(&self) -> Result<u32, FfiError> {
        Ok(u32::try_from(passband_proto::MAX_PARENTS).unwrap_or(u32::MAX))
    }

    /// Largest encoded node the wire accepts (`MAX_NODE_BYTES`, RFC 001 §2.5
    /// rule 4).
    ///
    /// This bounds the *whole* signed node, not the body: the envelope and the
    /// signature count. A shell that wants a body cap should reserve room for
    /// them rather than pass this straight to a text field.
    ///
    /// # Errors
    /// Never; kept in `Result` so the generated binding is uniform.
    pub fn max_node_bytes(&self) -> Result<u64, FfiError> {
        Ok(u64::try_from(passband_proto::MAX_NODE_BYTES).unwrap_or(u64::MAX))
    }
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

/// Canonical governance WireNode and detached GovernanceApproval objects.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGovernanceEntry {
    pub wire: Vec<u8>,
    pub approvals: Vec<Vec<u8>>,
}

/// The Hub's frontier reply.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFrontierReply {
    /// Preserve compression boundaries: grants travel in their own batches.
    pub batches: Vec<Vec<u8>>,
    /// One stream position per decoded frame, or None for a legacy snapshot.
    pub seqs: Option<Vec<u64>>,
    pub governance: Vec<FfiGovernanceEntry>,
    /// 32-byte ids of client leaves the Hub never stored.
    pub missing_from_hub: Vec<Vec<u8>>,
    /// Cursor the diff was taken at.
    pub current: FfiCursor,
    /// `node -> the parent it continues` for every multi-parent merge the Hub
    /// admitted (RFC 001 §3.4). A merge's continuing side is a client choice no
    /// signature carries (#69), so dropping these leaves a native shell unable
    /// to place a split merge: `ownership::resolve` answers
    /// `SplitWithoutMergeHome`. Empty for a legacy snapshot without anchors.
    pub merge_anchors: Vec<FfiMergeHome>,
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
        /// 32-byte `NodeId` of the governance head the Hub believed current when
        /// it wrote, when known (RFC 003 §2.3.2, `REQ-SYN-09`). `None` when the
        /// Hub holds no head for the Space, so the client cannot fence on it.
        governance_head: Option<Vec<u8>>,
    },
    /// Refused; `refusal` is the canonical CBOR `RefusalCode`.
    Refused {
        /// Canonical CBOR of the Hub's `RefusalCode`.
        refusal: Vec<u8>,
    },
}

/// Where a submitted node attaches (RFC 001 §2.4).
///
/// This rides beside the signed node — it is not part of the `NodeId`, so a Hub
/// must enforce its rules against it. A shell that drops it produces a reply a
/// real Hub refuses as `UnattachedReply` or places by guesswork.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPostTarget {
    /// Continue an existing topic. 16-byte topic id.
    Topic {
        /// 16-byte topic id.
        topic: Vec<u8>,
    },
    /// Open a new top-level topic with this root (only a root may do this).
    NewTopic {
        /// 16-byte, UUIDv7 topic id.
        topic: Vec<u8>,
        /// Human-readable slug; must not collide in the Space.
        slug: String,
    },
}

impl From<PostTarget> for FfiPostTarget {
    fn from(target: PostTarget) -> Self {
        match target {
            PostTarget::Topic(topic) => Self::Topic {
                topic: topic.as_bytes().to_vec(),
            },
            PostTarget::NewTopic { topic_id, slug, .. } => Self::NewTopic {
                topic: topic_id.as_bytes().to_vec(),
                slug,
            },
        }
    }
}

/// A Hub connection implemented by the shell. For a real Hub use [`HubConnection`].
///
/// A shell transport names no origin, so once a Space holds a verified
/// governance head its write acknowledgements fail the `REQ-SYN-09` fence
/// (`GovernanceState::accepts_ack`): use [`HubConnection`], which names the
/// Hub it dialed, for any Space whose chain the app has verified.
#[uniffi::export(with_foreign)]
pub trait FfiTransport: Send + Sync {
    /// Full log, genesis first, one canonical KeyLogEntry per element.
    fn author_key_log(&self, principal: Vec<u8>) -> Result<Option<Vec<Vec<u8>>>, FfiError>;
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

    /// Sends one frame batch holding a single signed `Node` frame, plus the
    /// Layer 2 request field that seats it, and returns the Hub's verdict.
    ///
    /// `target_topic` is the `target_topic` of RFC 001 §2.4: an existing topic,
    /// a request to open a new one for a root, or `nil` for a detached
    /// annotation. It is *not* in `batch` — the node bytes never carry it — so a
    /// transport must forward it however its own protocol does, or a real Hub
    /// cannot place the reply.
    ///
    /// # Errors
    /// [`FfiError::Transport`] when the verdict never arrived; the engine will
    /// resubmit the same bytes later.
    fn submit(
        &self,
        batch: Vec<u8>,
        target_topic: Option<FfiPostTarget>,
    ) -> Result<FfiSubmitOutcome, FfiError>;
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
    fn origin(&self) -> Option<String> {
        // A shell transport says nothing about which Hub it spoke to; the fence
        // treats that as no named origin.
        None
    }

    fn author_key_log(
        &self,
        principal: passband_proto::PrincipalId,
    ) -> Result<Option<passband_proto::PrincipalKeyLog>, TransportError> {
        let Some(raw) = self
            .0
            .author_key_log(principal.0.to_vec())
            .map_err(unavailable)?
        else {
            return Ok(None);
        };
        let entries = raw
            .iter()
            .map(|b| passband_proto::canonical_decode(b).map_err(malformed))
            .collect::<Result<_, _>>()?;
        passband_proto::PrincipalKeyLog::new(entries)
            .map(Some)
            .map_err(malformed)
    }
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
        let mut records = Vec::new();
        let mut frames = Vec::new();
        for batch in &reply.batches {
            frames.extend(wire::decode_batch(batch).map_err(malformed)?);
        }
        let mut stream = Vec::new();
        if let Some(seqs) = reply.seqs {
            if seqs.len() != frames.len() {
                return Err(malformed("frontier positions do not match frames"));
            }
            for (seq, frame) in seqs.into_iter().zip(frames) {
                match &frame {
                    Frame::Node(node) => missing_from_client.push(node.clone()),
                    Frame::NamingOp(op) => naming_ops.push(op.clone()),
                    Frame::Record(record) => records.push(record.clone()),
                    _ => return Err(malformed("unexpected frontier control frame")),
                }
                stream.push(crate::transport::FrontierFrame { seq, frame });
            }
        } else {
            for frame in frames {
                match frame {
                    Frame::Node(node) => missing_from_client.push(node),
                    Frame::NamingOp(op) => naming_ops.push(op),
                    Frame::Record(record)
                        if missing_from_client.is_empty() && naming_ops.is_empty() =>
                    {
                        records.push(record)
                    },
                    _ => return Err(malformed("unexpected or out-of-order legacy frame")),
                }
            }
        }
        let mut governance = Vec::new();
        for entry in reply.governance {
            governance.push(crate::GovernanceChainEntry {
                wire: passband_proto::canonical_decode(&entry.wire).map_err(malformed)?,
                approvals: entry
                    .approvals
                    .iter()
                    .map(|b| passband_proto::canonical_decode(b).map_err(malformed))
                    .collect::<Result<_, _>>()?,
            });
        }
        let missing_from_hub = reply
            .missing_from_hub
            .iter()
            .map(|id| node_of(id).map_err(malformed))
            .collect::<Result<_, _>>()?;
        let merge_anchors = reply
            .merge_anchors
            .iter()
            .map(|entry| {
                Ok((
                    node_of(&entry.node).map_err(malformed)?,
                    node_of(&entry.parent).map_err(malformed)?,
                ))
            })
            .collect::<Result<Vec<_>, TransportError>>()?;
        Ok(FrontierReply {
            missing_from_client,
            missing_from_hub,
            naming_ops,
            current: reply.current.into(),
            stream,
            merge_anchors,
            records,
            governance,
        })
    }

    fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError> {
        let batch = wire::encode_batch(&[Frame::Node(post.node.clone())]);
        let target = post.target.clone().map(FfiPostTarget::from);
        match self.0.submit(batch, target).map_err(unavailable)? {
            FfiSubmitOutcome::Accepted {
                node_id,
                seq,
                governance_head,
            } => Ok(SubmitOutcome::Accepted {
                node_id: node_of(&node_id).map_err(malformed)?,
                seq,
                governance_head: governance_head
                    .as_deref()
                    .map(node_of)
                    .transpose()
                    .map_err(malformed)?,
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
    /// Refused by the Hub, with the reason already decoded.
    ///
    /// A shell has no CBOR codec by design (AGENTS.md rule 2), so the reason
    /// crosses as a typed record rather than as opaque bytes: "Refused by hub"
    /// is not something to show a person when the reason is "the topic has a
    /// frontier, name the parents".
    Refused {
        /// The decoded `RefusalCode`.
        refusal: FfiRefusal,
    },
}

/// A refusal, decoded from the wire `RefusalCode` (RFC 001 §3.5).
///
/// Every variant carries the ids a UI needs to act on it, so a shell switches on
/// structure instead of parsing a string. The match in `From<RefusalCode>` is
/// exhaustive on purpose: `passband-proto` is in the same workspace, so a new
/// `RefusalCode` fails this build with the variant named rather than reaching a
/// shell as "some refusal".
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRefusal {
    /// The carve would take every node the topic owns; offer Rename instead.
    WholeTopic {
        /// 16-byte topic id.
        topic: Vec<u8>,
    },
    /// A requested carve top dropped out: `node` is the in-topic reply that
    /// stranded it (RFC 001 §3.4).
    StrandedReply {
        /// 16-byte topic id.
        topic: Vec<u8>,
        /// 32-byte node id of the reply that stranded the top.
        node: Vec<u8>,
    },
    /// The carve's closure does not form one run with a single root.
    DisconnectedRun,
    /// A `Post` named a `target_topic` that owns none of its parents.
    UnattachedReply {
        /// The parents' home, when they share exactly one. 16 bytes.
        suggested_topic: Option<Vec<u8>>,
    },
    /// A reply with empty parents was posted into a topic that has a frontier
    /// (RFC 001 §2.5 rule 2 / §2.4).
    EmptyParentsOnNonEmptyTopic {
        /// 16-byte topic id.
        topic: Vec<u8>,
    },
    /// `Unname` was called on a top-level topic.
    TopLevelTopic {
        /// 16-byte topic id.
        topic: Vec<u8>,
    },
    /// Another topic in the Space already holds this slug.
    DuplicateSlug {
        /// The colliding slug.
        slug: String,
    },
    /// A `tops` entry or parent is not in the Space's DAG.
    UnknownNode {
        /// 32-byte node id.
        node: Vec<u8>,
    },
    /// A `target_topic`, `Move` destination, or naming subject does not exist.
    UnknownTopic {
        /// 16-byte topic id.
        topic: Vec<u8>,
    },
    /// The carve `tops` are owned by more than one topic.
    TopsSpanTopics,
    /// `Preview`, `Name`, or `Move` was called with no `tops`.
    EmptyTops,
    /// A carve's run root is itself a parentless root, so `Name` would create a
    /// topic `Unname` can never dissolve (RFC 001 §3.1, §3.3).
    ParentlessRoot {
        /// 32-byte node id.
        node: Vec<u8>,
    },
    /// `authored_at_ms` is outside the Hub's window.
    ClockSkew {
        /// The Hub's clock at refusal.
        hub_now_ms: i64,
    },
    /// `(space, author, nonce)` already holds a different node.
    NonceReuse {
        /// 32-byte id of the node already stored.
        existing: Vec<u8>,
    },
    /// The actor lacks a capability the operation needs.
    PermissionDenied {
        /// The `Capability` discriminant (`passband_proto::Capability`).
        capability: u16,
    },
    /// A proposal was refused for a proposal-specific reason.
    Proposal {
        /// `ProposalRefusal` discriminant.
        reason: u8,
    },
}

impl From<RefusalCode> for FfiRefusal {
    fn from(code: RefusalCode) -> Self {
        match code {
            RefusalCode::WholeTopic { topic_id } => Self::WholeTopic {
                topic: topic_id.as_bytes().to_vec(),
            },
            RefusalCode::StrandedReply { topic_id, node_id } => Self::StrandedReply {
                topic: topic_id.as_bytes().to_vec(),
                node: node_id.0.to_vec(),
            },
            RefusalCode::DisconnectedRun => Self::DisconnectedRun,
            RefusalCode::UnattachedReply { suggested_topic } => Self::UnattachedReply {
                suggested_topic: suggested_topic.map(|topic| topic.as_bytes().to_vec()),
            },
            RefusalCode::EmptyParentsOnNonEmptyTopic { topic_id } => {
                Self::EmptyParentsOnNonEmptyTopic {
                    topic: topic_id.as_bytes().to_vec(),
                }
            },
            RefusalCode::TopLevelTopic { topic_id } => Self::TopLevelTopic {
                topic: topic_id.as_bytes().to_vec(),
            },
            RefusalCode::DuplicateSlug { slug } => Self::DuplicateSlug { slug },
            RefusalCode::UnknownNode { node_id } => Self::UnknownNode {
                node: node_id.0.to_vec(),
            },
            RefusalCode::UnknownTopic { topic_id } => Self::UnknownTopic {
                topic: topic_id.as_bytes().to_vec(),
            },
            RefusalCode::TopsSpanTopics => Self::TopsSpanTopics,
            RefusalCode::EmptyTops => Self::EmptyTops,
            RefusalCode::ParentlessRoot { node_id } => Self::ParentlessRoot {
                node: node_id.0.to_vec(),
            },
            RefusalCode::ClockSkew { hub_now_ms } => Self::ClockSkew { hub_now_ms },
            RefusalCode::NonceReuse { existing } => Self::NonceReuse {
                existing: existing.0.to_vec(),
            },
            RefusalCode::PermissionDenied { capability } => Self::PermissionDenied {
                capability: capability as u16,
            },
            RefusalCode::Proposal(reason) => Self::Proposal {
                reason: reason as u8,
            },
        }
    }
}

/// One bucket of the sparse log-gap histogram (RFC 001 §4.1).
///
/// A record rather than a `(u8, u32)` tuple: UniFFI has no tuple of primitives
/// it generates into Swift the way a shell would want to read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiGapBucket {
    /// Bucket index, `0..60`; `59` is the overflow bucket
    /// (`passband_proto::log_gap_bucket`).
    pub bucket: u8,
    /// How many of the topic's gaps fell in it.
    pub count: u32,
}

/// A topic's raw liveness inputs (RFC 001 §4.1), as a shell reads them.
///
/// Deliberately raw, and deliberately not a score: the Hub transmits rhythm
/// inputs and never a pre-baked decay value, because a score goes stale in
/// transit and cannot be recomputed from anything else. A shell decides what
/// "quiet" means relative to the topic's own pace, and never invents the
/// numbers with its own timestamp math — this record is `passband_dag::rhythm`'s
/// answer, unchanged.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTopicRhythm {
    /// `authored_at_ms` of the last node in causal order; `0` when the topic has
    /// no topology nodes.
    pub last_authored_ms: i64,
    /// Median of the gaps between consecutive authoring times, in causal order.
    /// `0` when there is no gap to measure.
    pub median_gap_ms: i64,
    /// How many gaps were measured: one fewer than the topic's node count.
    ///
    /// `MIN_EVIDENCE_GAPS` (5) is the boundary a renderer uses to keep a young
    /// topic looking fully alive rather than quiet.
    pub gap_count: u32,
    /// The sparse histogram, in ascending bucket order. `nil` when the topic has
    /// no nodes at all (no evidence yet); an empty list when it has one node and
    /// therefore no gaps. Both are distinguishable on purpose.
    pub log_gap_histogram: Option<Vec<FfiGapBucket>>,
    /// The caller's clock instant this reading was taken at, echoed back.
    ///
    /// It is **not** part of the measurement: `last_authored_ms`, the median and
    /// the histogram depend on authored content alone, so the same topic answers
    /// identically at two instants. A renderer pairs this with
    /// `last_authored_ms` itself when it wants "how long has it been" — that
    /// subtraction is the only clock math a shell needs, and it is the shell's to
    /// do because only the shell knows when it is drawing.
    pub observed_at_ms: i64,
}

impl FfiTopicRhythm {
    /// Wraps `passband_dag::rhythm`'s answer, tagging it with the instant the
    /// shell asked.
    ///
    /// A plain function rather than a `From` impl on purpose: `observed_at_ms` is
    /// the caller's, so a conversion that defaulted it to `0` would hand a shell
    /// a plausible-looking lie if anyone ever called it without a clock.
    fn measure(rhythm: TopicRhythm, observed_at_ms: i64) -> Self {
        Self {
            last_authored_ms: rhythm.last_authored_ms,
            median_gap_ms: rhythm.median_gap_ms,
            gap_count: rhythm.gap_count,
            log_gap_histogram: rhythm.log_gap_histogram.map(|buckets| {
                buckets
                    .into_iter()
                    .map(|(bucket, count)| FfiGapBucket { bucket, count })
                    .collect()
            }),
            observed_at_ms,
        }
    }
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
    /// Nodes this row replies to, in the signer's order (RFC 001 §2.4).
    ///
    /// Empty for a root and for a detached annotation. This is what lets a row
    /// show what it answers, and a merge show its parents.
    pub parents: Vec<Vec<u8>>,
    /// Body text, when the payload decodes as text.
    pub text: Option<String>,
    /// Whether a body is actually stored, as opposed to purged.
    ///
    /// `text == nil` covers three different situations — a purged payload
    /// (`REQ-DAG-12`), an empty body, and a kind this build cannot render — and
    /// a row must not claim "Payload purged" for all three.
    pub payload_present: bool,
    /// Partial quotes carried by this body, in the order the signer wrote them
    /// (RFC 001 §2.2). Empty when there are none.
    pub quotes: Vec<FfiPartialQuote>,
    /// Delivery state.
    pub status: FfiStatus,
}

/// A partial quote: a UTF-8 byte span of another node's body.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPartialQuote {
    /// 32-byte id of the quoted node.
    pub node: Vec<u8>,
    /// Start of the quoted span, in UTF-8 bytes of the quoted body.
    pub start: u32,
    /// End of the quoted span (exclusive), in UTF-8 bytes.
    pub end: u32,
}

impl From<TimelineEntry> for FfiEntry {
    fn from(entry: TimelineEntry) -> Self {
        let text = entry.payload.as_deref().and_then(payload_text);
        Self {
            node_id: entry.node_id.0.to_vec(),
            author: entry.author.0.to_vec(),
            authored_at_ms: entry.authored_at_ms,
            kind: entry.kind as u16,
            parents: entry.parents.iter().map(|id| id.0.to_vec()).collect(),
            text,
            payload_present: entry.payload.is_some(),
            quotes: entry.quotes.iter().map(FfiPartialQuote::from).collect(),
            status: match entry.status {
                EntryStatus::Confirmed => FfiStatus::Confirmed,
                EntryStatus::Pending { attempts } => FfiStatus::Pending { attempts },
                EntryStatus::Refused(code) => FfiStatus::Refused {
                    refusal: code.into(),
                },
            },
        }
    }
}

impl From<&passband_proto::PartialQuote> for FfiPartialQuote {
    fn from(quote: &passband_proto::PartialQuote) -> Self {
        Self {
            node: quote.target.0.to_vec(),
            start: quote.start_utf8,
            end: quote.end_utf8,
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

/// One topic, as a shell labels it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTopic {
    /// 16-byte topic id.
    pub topic_id: Vec<u8>,
    /// Human-readable slug.
    pub slug: String,
    /// 32-byte `original_origin`: the immutable anchor that decides whether the
    /// topic is top-level (RFC 001 §3.1). A verified restoration must carry the
    /// exact anchor the topic had, so Undo reads it from here rather than
    /// guessing from current rows.
    pub original_origin: Vec<u8>,
    /// The topic's presentation lens, restored exactly (#134-10).
    pub lens: FfiLens,
}

/// A topic's presentation lens (RFC 001 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiLens {
    /// The default chronological stream.
    Stream,
    /// Topic-scoped stream.
    TopicStream,
    /// Board layout.
    Board,
    /// A custom lens identified by 32 bytes.
    Custom {
        /// 32-byte lens id.
        id: Vec<u8>,
    },
}

/// One `merge_homes` entry: a split multi-parent node and the parent whose
/// topic it continues (RFC 001 §3.4).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMergeHome {
    /// 32-byte node id.
    pub node: Vec<u8>,
    /// 32-byte parent id.
    pub parent: Vec<u8>,
}

/// One recorded `move_ledger` row a restored topic's run had before the topic
/// was consumed or dissolved (#134-10 provenance).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRestoreLedgerRow {
    /// 32-byte run root.
    pub run_root: Vec<u8>,
    /// 16-byte topic the run originally came from.
    pub from_topic: Vec<u8>,
    /// 16-byte topic it had arrived in (the topic being restored).
    pub to_topic: Vec<u8>,
    /// 32-byte parent it inherited from in `from_topic`, if any.
    pub from_seat: Option<Vec<u8>>,
    /// 32-byte parent it inherited from in `to_topic`, if any.
    pub to_seat: Option<Vec<u8>>,
}

/// One run that returns to a restored topic (#134-7 / #134-10).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRestoreRun {
    /// 32-byte node ids that re-carve this run from its current home.
    pub tops: Vec<Vec<u8>>,
    /// 16-byte topic that currently owns the run.
    pub destination: Vec<u8>,
    /// 32-byte node ids the run must own, exactly.
    pub expected_nodes: Vec<Vec<u8>>,
}

/// A request to restore a topic a whole-topic `Move` consumed or `Unname`
/// dissolved: exact id, slug, lens, anchor, origins, merge homes, move
/// provenance, and every returned run.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRestoreRequest {
    /// 16-byte `TopicId` to restore (UUIDv7).
    pub topic_id: Vec<u8>,
    /// Slug the topic had.
    pub slug: String,
    /// Presentation lens the topic had.
    pub lens: FfiLens,
    /// 32-byte `original_origin` the topic had; nil when the caller does not
    /// know it (the plan then cannot verify the anchor).
    pub original_origin: Option<Vec<u8>>,
    /// 32-byte exact `origins` set the topic listed.
    pub expected_origins: Vec<Vec<u8>>,
    /// Exact `merge_homes` entries the restored nodes had.
    pub merge_homes: Vec<FfiMergeHome>,
    /// Recorded `move_ledger` rows the restored runs had.
    pub ledger: Vec<FfiRestoreLedgerRow>,
    /// Every run that returns to the topic.
    pub runs: Vec<FfiRestoreRun>,
    /// 32-byte exact union of every run's nodes.
    pub expected_nodes: Vec<Vec<u8>>,
}

/// The exact effect a Preview promised for one naming op (#134-5).
///
/// Core checks this against the live graph in the same locked step as the
/// apply: a run that changed since Preview is refused with `FfiError::Stale`
/// and nothing moves.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiApplyExpectation {
    /// `Name` creates `topic` from exactly `nodes`, all home in `source`.
    Name {
        /// 16-byte minted topic id.
        topic: Vec<u8>,
        /// 16-byte source topic.
        source: Vec<u8>,
        /// 32-byte nodes that change home.
        nodes: Vec<Vec<u8>>,
    },
    /// `Move` relocates exactly `nodes` into `destination` from `source`,
    /// and consumes `source` exactly when `source_consumed` is true.
    Move {
        /// 16-byte destination topic.
        destination: Vec<u8>,
        /// 16-byte source topic the run currently lives in.
        source: Vec<u8>,
        /// 32-byte nodes that change home.
        nodes: Vec<Vec<u8>>,
        /// Whether the move empties and consumes `source`.
        source_consumed: bool,
    },
    /// `Unname` dissolves `topic`, sending each node to the exact Previewed home.
    Unname {
        /// 16-byte topic being dissolved.
        topic: Vec<u8>,
        /// Each leaving node and the exact 16-byte destination Preview showed.
        homes: Vec<FfiNodeHomeTarget>,
    },
    /// `Rename` changes only `topic`'s slug and moves nothing.
    Rename {
        /// 16-byte topic being renamed.
        topic: Vec<u8>,
    },
}

/// How a restore request ended. Only `Restored` changed anything; every other
/// variant leaves the store byte-identical.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRestoreOutcome {
    /// Exact topic identity and ownership partition were restored.
    Restored {
        /// 16-byte topic id restored.
        topic: Vec<u8>,
    },
    /// A restoration step was refused with a wire refusal code; nothing changed.
    Refused {
        /// The decoded refusal.
        refusal: FfiRefusal,
    },
    /// The live graph no longer matches the recorded runs/topic; nothing changed.
    Changed,
    /// No legal sequence of the existing naming ops rebuilds this exact state;
    /// nothing changed.
    Unsupported,
}

/// One entry of the Space-wide home table: which topic owns which node
/// (RFC 001 §3.2, from the single `ownership::resolve` pass).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiNodeHome {
    /// 32-byte node id.
    pub node: Vec<u8>,
    /// 16-byte topic id that owns it.
    pub topic: Vec<u8>,
    /// Whether this row is a detached annotation (`Edit`/`Redact`/`Reaction`/
    /// `Vote`) rather than carveable topology (`REQ-DAG-11`).
    ///
    /// An annotation rides its target's home and never travels in a carve, so a
    /// Structure inspector that showed it as part of a topic's run would be
    /// lying about what a selection contains.
    pub annotation: bool,
}

/// The run a selection would carve, before the carve is judged (`REQ-DAG-07`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCarveClosure {
    /// 16-byte id of the topic the selection lives in.
    pub home: Vec<u8>,
    /// 32-byte ids of every node the carve would take, in stable id order.
    pub nodes: Vec<Vec<u8>>,
}

/// The result of a closure request: the run, or why the selection is not one.
///
/// Deliberately not [`FfiCarvePreview`]: `Preview` answers with `WholeTopic` and
/// `ParentlessRoot`, refusals that say "you may not *commit* this carve". A
/// selection needs the node set even then, so it can outline the rows and attach
/// the reason to them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCarveSelection {
    /// The selection is a run: exactly the nodes a carve would take.
    Run {
        /// The containment closure, with its home topic.
        closure: FfiCarveClosure,
    },
    /// The selection is not a carveable run, with the reason to attach inline.
    Refused {
        /// The decoded refusal.
        refusal: FfiRefusal,
    },
}

/// The result of a carve preview (`Preview`, RFC 001 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCarvePreview {
    /// The carve would succeed; this is the exact plan `Name` would apply.
    Plan {
        /// 16-byte topic the run currently lives in.
        home: Vec<u8>,
        /// 32-byte id of the run's root.
        run_root: Vec<u8>,
        /// 32-byte ids of every node travelling with the run.
        nodes: Vec<Vec<u8>>,
    },
    /// The carve is refused, with the reason to show inline.
    Refused {
        /// The decoded refusal.
        refusal: FfiRefusal,
    },
}

/// The result of a read-only `Move` preview (RFC 001 §3.3, #151).
///
/// Evaluated by running `passband_dag::move_run` on a cloned snapshot of the
/// Space's state — the exact same canonical DAG move evaluation a commit runs,
/// with zero persisted mutation. Unlike [`FfiCarvePreview`] (which models
/// `Name`), a `Move` may relocate a whole topic or a parentless-root run, checks
/// destination existence, and reports whether a carved source topic would be
/// consumed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMovePreview {
    /// The move would succeed.
    Plan {
        /// 16-byte topic the run currently lives in.
        home: Vec<u8>,
        /// 32-byte id of the run's root.
        run_root: Vec<u8>,
        /// 16-byte destination topic id.
        destination: Vec<u8>,
        /// 32-byte ids of every node whose home changes (empty if already home).
        nodes: Vec<Vec<u8>>,
        /// Whether moving this run empties and consumes a carved source topic.
        source_consumed: bool,
    },
    /// The move would be refused by `passband_dag::move_run`.
    Refused {
        /// The decoded refusal.
        refusal: FfiRefusal,
    },
}

/// One leaving node and its exact destination topic, as Preview promised.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiNodeHomeTarget {
    /// 32-byte node id.
    pub node: Vec<u8>,
    /// 16-byte topic it lands in.
    pub topic: Vec<u8>,
}

/// The result of a read-only `Unname` (dissolve) preview (RFC 001 §3.3).
///
/// Evaluated by running `passband_dag::unname` on a cloned snapshot of the
/// Space's state so shells never duplicate the `TopLevelTopic` or move-ledger
/// destination rules (AGENTS.md rule 2).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiDissolvePreview {
    /// The dissolve would succeed.
    Plan {
        /// 16-byte topic id being dissolved.
        topic: Vec<u8>,
        /// 32-byte ids of every topology node leaving this topic, in stable id order.
        nodes: Vec<Vec<u8>>,
        /// 16-byte ids of every destination topic receiving nodes, in stable id order.
        destinations: Vec<Vec<u8>>,
        /// Each leaving node's exact destination topic, so the commit can
        /// require the live dissolve to land every node where Preview showed.
        homes: Vec<FfiNodeHomeTarget>,
    },
    /// The dissolve would be refused by `passband_dag::unname`.
    Refused {
        /// The decoded refusal.
        refusal: FfiRefusal,
    },
}

/// One naming operation a shell can request (RFC 001 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNamingOp {
    /// Open a topic with a root, without carving (RFC 001 §2.4, `CreateTopic`
    /// in §3.6).
    ///
    /// The one op that lets a client database have topics at all: Layer 2 is
    /// derived only from replayed naming ops, so a store with no `CreateTopic`
    /// has none — and every carve preview answers `UnknownNode`. A shell must
    /// post `root` as a `NewTopic` root *and* apply this op for the same id; the
    /// op is what the partition is built from.
    CreateTopic {
        /// 16-byte, UUIDv7 topic id the actor chose. It travels inside the
        /// signed op, so every replayer derives the same `TopicId`.
        topic: Vec<u8>,
        /// 32-byte node id of the parentless root that opens the topic.
        root: Vec<u8>,
        /// Slug for the new topic; must not collide in the Space.
        slug: String,
    },
    /// Carve `tops` into a brand-new topic.
    Name {
        /// 16-byte, UUIDv7 topic id the actor chose.
        topic: Vec<u8>,
        /// 32-byte node ids of the carve's tips.
        tops: Vec<Vec<u8>>,
        /// Slug for the new topic.
        slug: String,
    },
    /// Relocate the run defined by `tops` into an existing topic.
    Move {
        /// 32-byte node ids of the carve's tips.
        tops: Vec<Vec<u8>>,
        /// 16-byte destination topic id.
        destination: Vec<u8>,
    },
    /// Update a topic's slug. Structurally unable to change its extent.
    Rename {
        /// 16-byte topic id.
        topic: Vec<u8>,
        /// The new slug.
        slug: String,
    },
    /// Dissolve a carved topic back into the topics its runs came from.
    Unname {
        /// 16-byte topic id.
        topic: Vec<u8>,
    },
}

impl FfiNamingOp {
    /// Validates the ids before anything is applied.
    ///
    /// The conversion below cannot report a wrong-width id, so this is the
    /// checked path the exported method takes; a malformed id is an input error,
    /// never a refusal.
    ///
    /// `CreateTopic` and `Name` also have to carry a UUIDv7 topic id: the wire
    /// rule `SignedNamingOp::validate` enforces on decode (RFC 001 §3.6). The
    /// engine signs the op itself here, so skipping the rule would store a
    /// durable record its own read path cannot decode — the #94 shape again.
    fn checked(self) -> Result<NamingOpKind, FfiError> {
        match &self {
            Self::CreateTopic { topic, root, .. } => {
                v7_topic_of(topic)?;
                node_of(root)?;
            },
            Self::Name { topic, tops, .. } => {
                v7_topic_of(topic)?;
                node_ids(tops)?;
            },
            Self::Move { tops, destination } => {
                node_ids(tops)?;
                topic_of(destination)?;
            },
            Self::Rename { topic, .. } | Self::Unname { topic } => {
                topic_of(topic)?;
            },
        }
        Ok(self.into())
    }
}

impl From<FfiNamingOp> for NamingOpKind {
    fn from(op: FfiNamingOp) -> Self {
        match op {
            FfiNamingOp::CreateTopic { topic, root, slug } => Self::CreateTopic {
                topic_id: TopicId::from_bytes(topic_array(&topic)),
                root: node_array(&root),
                slug,
                default_lens: crate::DEFAULT_LENS,
            },
            FfiNamingOp::Name { topic, tops, slug } => Self::Name {
                topic_id: TopicId::from_bytes(topic_array(&topic)),
                tops: tops.iter().map(|id| node_array(id)).collect(),
                slug,
                default_lens: crate::DEFAULT_LENS,
            },
            FfiNamingOp::Move { tops, destination } => Self::Move {
                tops: tops.iter().map(|id| node_array(id)).collect(),
                dest_topic: TopicId::from_bytes(topic_array(&destination)),
            },
            FfiNamingOp::Rename { topic, slug } => Self::Rename {
                topic_id: TopicId::from_bytes(topic_array(&topic)),
                slug,
            },
            FfiNamingOp::Unname { topic } => Self::Unname {
                topic_id: TopicId::from_bytes(topic_array(&topic)),
            },
        }
    }
}

fn topic_array(bytes: &[u8]) -> [u8; 16] {
    bytes.try_into().expect("checked by FfiNamingOp::checked")
}

fn node_array(bytes: &[u8]) -> NodeId {
    NodeId(bytes.try_into().expect("checked by FfiNamingOp::checked"))
}

/// What a naming operation did, or why it was refused.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiNamingOutcome {
    /// Applied. `topic` is the topic the operation created or landed on, when
    /// it has one (`Unname` has none).
    Applied {
        /// 16-byte topic id the operation landed on, if any.
        topic: Option<Vec<u8>>,
        /// The restoration request for a topic this op removed (a whole-topic
        /// `Move` consuming a carved source, or an `Unname` dissolving one),
        /// captured by core from the live state it changed (#134-7/#134-10).
        /// A shell hands it back to `restoreTopic` for Undo, unchanged.
        removed_topic: Option<FfiRestoreRequest>,
    },
    /// Refused; nothing changed (`REQ-DAG-08`).
    Refused {
        /// The decoded refusal, with the offending node when there is one.
        refusal: FfiRefusal,
    },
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

    /// Opens (or creates) the database at `path` signed by the device key in
    /// `device_key_path` (`keys/device.age`), unlocked with the passphrase in
    /// `passphrase_file` and certified by `identity_path` (`identity.cbor`).
    ///
    /// This is [`PassbandCore::open`] for a fresh macOS profile whose identity
    /// the founder CLI made: the key stays in Rust and the shell passes file
    /// paths, never key material.
    ///
    /// # Errors
    /// [`FfiError::InvalidInput`] when an identity file does not read, the log
    /// does not replay, or the device key does not open.
    #[uniffi::constructor]
    pub fn open_with_key_file(
        path: String,
        identity_path: String,
        device_key_path: String,
        passphrase_file: String,
    ) -> Result<Arc<Self>, FfiError> {
        let (_log, key) = key_file_pair(&identity_path, &device_key_path, &passphrase_file)?;
        let core = Core::open(Path::new(&path), Arc::new(key), Arc::new(SystemEnvironment))?;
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
    /// `target_topic` is the `target_topic` of RFC 001 §2.4 and is what makes
    /// the send placeable on a real Hub: an existing topic for a reply, a
    /// `NewTopic` request for a root (the only way to open one), or `nil` for a
    /// draft that deliberately names no topic.
    ///
    /// `quotes` attaches partial-text quotes (RFC 001 §2.2): each names another
    /// node and a UTF-8 byte span of its body. Empty for a plain message.
    ///
    /// # Errors
    /// [`FfiError`] for malformed ids, a draft the wire would refuse, or a
    /// `target_topic` the partition does not allow.
    pub fn enqueue_text(
        &self,
        space: Vec<u8>,
        parents: Vec<Vec<u8>>,
        body: String,
        target_topic: Option<FfiPostTarget>,
        quotes: Vec<FfiPartialQuote>,
    ) -> Result<FfiEntry, FfiError> {
        let space_id = space_of(&space)?;
        let parents = node_ids(&parents)?;
        let quotes = quotes
            .into_iter()
            .map(|quote| {
                Ok(passband_proto::PartialQuote {
                    target: node_of(&quote.node)?,
                    start_utf8: quote.start,
                    end_utf8: quote.end,
                })
            })
            .collect::<Result<Vec<_>, FfiError>>()?;
        let mut draft = Draft::text_quoting(space_id, parents, &body, quotes);
        if let Some(target) = target_topic {
            draft = draft.with_target_topic(post_target_of(target)?);
        }
        let mut core = self.core()?;

        let write = core.enqueue(draft)?;
        pending_entry(&mut core, space_id, &write)
    }

    /// Signs and queues a detached annotation (`Edit`, `Redact`, `Reaction`, or
    /// `Vote`) against `target` (RFC 001 §2.3, `REQ-DAG-11`).
    ///
    /// `payload` is canonical CBOR of the matching `NodePayload`. The typed
    /// helpers below encode it for a shell that does not want to.
    ///
    /// # Errors
    /// [`FfiError`] for a malformed id, a non-annotation kind, a missing or
    /// annotation target, or a refused draft.
    pub fn enqueue_annotation(
        &self,
        space: Vec<u8>,
        kind: u16,
        target: Vec<u8>,
        payload: Vec<u8>,
    ) -> Result<FfiEntry, FfiError> {
        let space_id = space_of(&space)?;
        let kind =
            NodeKind::from_u16(kind).ok_or_else(|| invalid(format!("unknown node kind {kind}")))?;
        let target = node_of(&target)?;
        let mut core = self.core()?;
        let write = core.enqueue_annotation(space_id, kind, target, payload)?;
        pending_entry(&mut core, space_id, &write)
    }

    /// Queues a tapback reaction toggle on `target` (RFC 001 §2.3).
    ///
    /// `emote` is the Unicode emoji or shortcode as text; `remove` toggles it
    /// off. Encoding is core's job, so a shell never writes CBOR.
    ///
    /// # Errors
    /// As [`PassbandCore::enqueue_annotation`].
    pub fn enqueue_reaction(
        &self,
        space: Vec<u8>,
        target: Vec<u8>,
        emote: String,
        remove: bool,
    ) -> Result<FfiEntry, FfiError> {
        let payload = canonical_cbor(&passband_proto::NodePayload::Reaction(
            passband_proto::ReactionPayload {
                emote_ref: passband_proto::EmoteRef::Unicode { value: emote },
                placement: None,
                remove,
            },
        ));
        self.enqueue_annotation(space, NodeKind::Reaction as u16, target, payload)
    }

    /// Queues a `Redact` of `target` (RFC 001 §2.3).
    ///
    /// # Errors
    /// As [`PassbandCore::enqueue_annotation`].
    pub fn enqueue_redact(
        &self,
        space: Vec<u8>,
        target: Vec<u8>,
        reason: Option<String>,
    ) -> Result<FfiEntry, FfiError> {
        let payload = canonical_cbor(&passband_proto::NodePayload::Redact(
            passband_proto::RedactPayload { reason },
        ));
        self.enqueue_annotation(space, NodeKind::Redact as u16, target, payload)
    }

    /// Queues an `Edit` of `target` with a new message `body` (RFC 001 §2.3).
    ///
    /// # Errors
    /// As [`PassbandCore::enqueue_annotation`].
    pub fn enqueue_edit(
        &self,
        space: Vec<u8>,
        target: Vec<u8>,
        body: String,
    ) -> Result<FfiEntry, FfiError> {
        let payload = canonical_cbor(&passband_proto::NodePayload::Edit(
            passband_proto::EditPayload::Message(passband_proto::MessagePayload {
                body,
                quotes: Vec::new(),
                cross_posts: Vec::new(),
                attachments: Vec::new(),
                emote_refs: Vec::new(),
            }),
        ));
        self.enqueue_annotation(space, NodeKind::Edit as u16, target, payload)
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

    /// The carve plan `Name` would apply for `tops`, or the refusal to show
    /// (RFC 001 §3.3, `REQ-DAG-07`).
    ///
    /// Read-only: this is exactly the solver `Name` runs, so a UI can render the
    /// preview and the refusal it would get and cannot disagree with the commit
    /// that follows.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id or a bad cache.
    pub fn preview_carve(
        &self,
        space: Vec<u8>,
        tops: Vec<Vec<u8>>,
    ) -> Result<FfiCarvePreview, FfiError> {
        let space_id = space_of(&space)?;
        let tops = node_ids(&tops)?;
        let state = self.core()?.cache().space_state(space_id)?;
        Ok(match passband_dag::carve::preview(&state, &tops) {
            Ok(plan) => FfiCarvePreview::Plan {
                home: plan.home.as_bytes().to_vec(),
                run_root: plan.run_root.0.to_vec(),
                nodes: plan.nodes.iter().map(|id| id.0.to_vec()).collect(),
            },
            Err(refusal) => FfiCarvePreview::Refused {
                refusal: refusal.into(),
            },
        })
    }

    /// Read-only `Move` preview over `tops` and `destination` (RFC 001 §3.3, #151).
    ///
    /// Runs `passband_dag::move_run` on a cloned snapshot of the Space's state
    /// without touching the cache, returning the affected nodes, whether the
    /// carved source topic would be consumed, or the exact typed refusal (such
    /// as `UnknownTopic`, `StrandedReply`, or `DisconnectedRun`). Does not
    /// inherit `Name`'s `WholeTopic` or `ParentlessRoot` refusals.
    ///
    /// # Errors
    /// [`FfiError`] on malformed ids or a bad cache.
    pub fn preview_move(
        &self,
        space: Vec<u8>,
        tops: Vec<Vec<u8>>,
        destination: Vec<u8>,
    ) -> Result<FfiMovePreview, FfiError> {
        let space_id = space_of(&space)?;
        let tops = node_ids(&tops)?;
        let dest_id = topic_of(&destination)?;
        let state = self.core()?.cache().space_state(space_id)?;
        let mut simulated = state.clone();
        let ctx = passband_dag::OpContext::new(PrincipalId([0; 32]), 0);
        if let Err(refusal) = passband_dag::move_run(&mut simulated, &tops, dest_id, ctx) {
            return Ok(FfiMovePreview::Refused {
                refusal: refusal.into(),
            });
        }
        let plan = match passband_dag::carve::solve(&state, &tops) {
            Ok(plan) => plan,
            Err(refusal) => {
                return Ok(FfiMovePreview::Refused {
                    refusal: refusal.into(),
                });
            },
        };
        let nodes = if dest_id == plan.home {
            Vec::new()
        } else {
            plan.nodes.iter().map(|id| id.0.to_vec()).collect()
        };
        let source_consumed = !simulated.topics.contains_key(&plan.home);
        Ok(FfiMovePreview::Plan {
            home: plan.home.as_bytes().to_vec(),
            run_root: plan.run_root.0.to_vec(),
            destination: dest_id.as_bytes().to_vec(),
            nodes,
            source_consumed,
        })
    }

    /// Read-only `Unname` (dissolve) preview for `topic` (RFC 001 §3.3).
    ///
    /// Runs `passband_dag::unname` on a cloned snapshot of the Space's state
    /// without touching the cache, returning the nodes leaving and their
    /// move-ledger destinations, or the exact typed refusal (such as
    /// `TopLevelTopic` or `UnknownTopic`).
    ///
    /// # Errors
    /// [`FfiError`] on malformed ids or a bad cache.
    pub fn preview_unname(
        &self,
        space: Vec<u8>,
        topic: Vec<u8>,
    ) -> Result<FfiDissolvePreview, FfiError> {
        let space_id = space_of(&space)?;
        let topic_id = topic_of(&topic)?;
        let state = self.core()?.cache().space_state(space_id)?;
        let before = passband_dag::ownership::resolve(&state);
        let mut simulated = state.clone();
        if let Err(refusal) = passband_dag::unname(&mut simulated, topic_id) {
            return Ok(FfiDissolvePreview::Refused {
                refusal: refusal.into(),
            });
        }
        let after = passband_dag::ownership::resolve(&simulated);
        let members = before.members(topic_id);
        let destinations: std::collections::BTreeSet<TopicId> = members
            .iter()
            .filter_map(|node| after.home.get(node).copied())
            .collect();
        let homes = members
            .iter()
            .filter_map(|node| {
                after.home.get(node).map(|dest| FfiNodeHomeTarget {
                    node: node.0.to_vec(),
                    topic: dest.as_bytes().to_vec(),
                })
            })
            .collect();
        Ok(FfiDissolvePreview::Plan {
            topic: topic_id.as_bytes().to_vec(),
            nodes: members.iter().map(|id| id.0.to_vec()).collect(),
            destinations: destinations
                .iter()
                .map(|id| id.as_bytes().to_vec())
                .collect(),
            homes,
        })
    }

    /// The run `tops` would carve, without judging whether it may be committed
    /// (RFC 001 §3.4 rules 1 and 2, `REQ-DAG-07`).
    ///
    /// This is the containment + descendant-closure walk [`Self::preview_carve`]
    /// runs — the same function in `passband-dag`, not a second solver — minus
    /// the two refusals that only concern *committing* a carve (`WholeTopic`,
    /// `ParentlessRoot`). A shell needs the node set even when the carve would be
    /// refused, so it can outline the rows a click selects and attach the reason
    /// to them; asking `preview_carve` instead answers "no" where the selection
    /// still has an answer.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id or a bad cache. A selection that is not a
    /// run is a [`FfiCarveSelection::Refused`], not an error.
    pub fn carve_closure(
        &self,
        space: Vec<u8>,
        tops: Vec<Vec<u8>>,
    ) -> Result<FfiCarveSelection, FfiError> {
        let space_id = space_of(&space)?;
        let tops = node_ids(&tops)?;
        let state = self.core()?.cache().space_state(space_id)?;
        Ok(match passband_dag::carve::closure(&state, &tops) {
            Ok(closure) => FfiCarveSelection::Run {
                closure: FfiCarveClosure {
                    home: closure.home.as_bytes().to_vec(),
                    nodes: closure.nodes.iter().map(|id| id.0.to_vec()).collect(),
                },
            },
            Err(refusal) => FfiCarveSelection::Refused {
                refusal: refusal.into(),
            },
        })
    }

    /// Which topic owns every node in the Space, annotations included
    /// (RFC 001 §3.2, `REQ-DAG-01`).
    ///
    /// The Structure inspector has to label each row with its home, and deriving
    /// that in a shell would be a second ownership pass — the duplicated
    /// partition logic `AGENTS.md` rule 2 forbids. This is the one resolver's
    /// answer, in stable node order.
    ///
    /// A node the partition cannot place appears with no entry at all rather
    /// than a guessed topic; `ownership_defects` is where the cache reports that
    /// state.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id or a bad cache.
    pub fn node_homes(&self, space: Vec<u8>) -> Result<Vec<FfiNodeHome>, FfiError> {
        let space_id = space_of(&space)?;
        let state = self.core()?.cache().space_state(space_id)?;
        let ownership = passband_dag::ownership::resolve(&state);
        let mut homes: Vec<FfiNodeHome> = ownership
            .home
            .iter()
            .map(|(node, topic)| FfiNodeHome {
                node: node.0.to_vec(),
                topic: topic.as_bytes().to_vec(),
                annotation: false,
            })
            .chain(
                ownership
                    .annotations
                    .iter()
                    .map(|(node, topic)| FfiNodeHome {
                        node: node.0.to_vec(),
                        topic: topic.as_bytes().to_vec(),
                        annotation: true,
                    }),
            )
            .collect();
        // `home` and `annotations` are each id-ordered, but a shell renders one
        // list; sort it once here so "in stable id order" is a property of this
        // call and not of the two maps' concatenation.
        homes.sort_unstable_by(|left, right| left.node.cmp(&right.node));
        Ok(homes)
    }

    /// Applies one naming operation to the local mirror (RFC 001 §3.3).
    ///
    /// The operation is checked with the same pure function `Name`/`Move`/
    /// `Rename`/`Unname` use, so a refusal is the exact `RefusalCode` (with the
    /// offending `NodeId` where the code carries one) and changes nothing
    /// (`REQ-DAG-08`). An accepted operation is signed and stored through the
    /// same replay path a synced naming op takes (`REQ-DAG-13`).
    ///
    /// This is a **local** apply: the Hub has no live naming-op admission yet
    /// (#78), so a shell must treat the result as this device's derived
    /// partition, not as a Hub-confirmed one.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id, a bad cache, or a signer failure.
    pub fn apply_naming_op(
        &self,
        space: Vec<u8>,
        op: FfiNamingOp,
    ) -> Result<FfiNamingOutcome, FfiError> {
        let space_id = space_of(&space)?;
        let op = op.checked()?;
        let mut core = self.core()?;
        match core.apply_naming_op_expecting(space_id, op, None) {
            Ok(applied) => Ok(FfiNamingOutcome::Applied {
                topic: applied.topic.map(|topic| topic.as_bytes().to_vec()),
                removed_topic: applied.removed.as_ref().map(ffi_restore_request),
            }),
            Err(CoreError::Refused(code)) => Ok(FfiNamingOutcome::Refused {
                refusal: code.into(),
            }),
            Err(other) => Err(other.into()),
        }
    }

    /// Applies one naming op only if its effect on the live graph is exactly
    /// `expected` (#134-5).
    ///
    /// The expectation is checked inside the same locked step as the apply,
    /// against the state the cache holds right now, so a reply or naming op
    /// that landed after Preview refuses the commit with `FfiError::Stale`
    /// instead of moving a node the Preview never showed.
    ///
    /// # Errors
    /// [`FfiError::Core`] carrying `Stale` when the graph changed since the
    /// Preview, plus the errors of [`Self::apply_naming_op`].
    pub fn apply_naming_op_expecting(
        &self,
        space: Vec<u8>,
        op: FfiNamingOp,
        expected: FfiApplyExpectation,
    ) -> Result<FfiNamingOutcome, FfiError> {
        let space_id = space_of(&space)?;
        let op = op.checked()?;
        let expected = expectation_of(&expected)?;
        let mut core = self.core()?;
        match core.apply_naming_op_expecting(space_id, op, Some(&expected)) {
            Ok(applied) => Ok(FfiNamingOutcome::Applied {
                topic: applied.topic.map(|topic| topic.as_bytes().to_vec()),
                removed_topic: applied.removed.as_ref().map(ffi_restore_request),
            }),
            Err(CoreError::Refused(code)) => Ok(FfiNamingOutcome::Refused {
                refusal: code.into(),
            }),
            Err(CoreError::Stale(message)) => Err(FfiError::Stale { message }),
            Err(other) => Err(other.into()),
        }
    }

    /// Signs one naming op, submits it to `hub`, and applies the exact signed
    /// record locally only if the Hub accepts it and the verdict passes the
    /// governance fence (`REQ-SYN-09`).
    ///
    /// The live-Hub counterpart of [`Self::apply_naming_op_expecting`]: a Hub
    /// refusal leaves the local partition untouched, and an accepted write is
    /// ingested as the bytes the Hub sequenced.
    ///
    /// # Errors
    /// [`FfiError::Core`] / [`FfiError::Transport`] for a failed request or a
    /// verdict that fails the fence, [`FfiError::Stale`] when the graph changed
    /// since the Preview.
    pub fn apply_naming_op_on_hub(
        &self,
        space: Vec<u8>,
        op: FfiNamingOp,
        expected: Option<FfiApplyExpectation>,
        hub: Arc<HubConnection>,
    ) -> Result<FfiNamingOutcome, FfiError> {
        let space_id = space_of(&space)?;
        let op = op.checked()?;
        let expected = expected.map(|e| expectation_of(&e)).transpose()?;
        let mut core = self.core()?;
        match core.apply_naming_op_via(&hub.session, space_id, op, expected.as_ref()) {
            Ok(applied) => Ok(FfiNamingOutcome::Applied {
                topic: applied.topic.map(|topic| topic.as_bytes().to_vec()),
                removed_topic: applied.removed.as_ref().map(ffi_restore_request),
            }),
            Err(CoreError::Refused(code)) => Ok(FfiNamingOutcome::Refused {
                refusal: code.into(),
            }),
            Err(CoreError::Stale(message)) => Err(FfiError::Stale { message }),
            Err(other) => Err(other.into()),
        }
    }

    /// Nodes homed in `topic`, parents first (RFC 001 §4.2).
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

    /// The frontier of one topic: the leaves a next message must name
    /// (`REQ-DAG-03`, RFC 001 §2.5).
    ///
    /// # Errors
    /// [`FfiError`] on malformed ids or a bad cache.
    pub fn topic_leaves(&self, space: Vec<u8>, topic: Vec<u8>) -> Result<Vec<Vec<u8>>, FfiError> {
        let (space_id, topic_id) = (space_of(&space)?, topic_of(&topic)?);
        Ok(self
            .core()?
            .topic_leaves(space_id, topic_id)?
            .into_iter()
            .map(|id| id.0.to_vec())
            .collect())
    }

    /// Every named topic of a Space, in id order.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id or a bad cache.
    pub fn topics(&self, space: Vec<u8>) -> Result<Vec<FfiTopic>, FfiError> {
        let space_id = space_of(&space)?;
        let state = self.core()?.cache().space_state(space_id)?;
        Ok(state
            .topics
            .into_values()
            .map(|topic| FfiTopic {
                topic_id: topic.topic_id.as_bytes().to_vec(),
                slug: topic.slug,
                original_origin: topic.original_origin.0.to_vec(),
                lens: topic.default_lens.into(),
            })
            .collect())
    }

    /// Restores a consumed or dissolved topic as an exact, verified inverse
    /// (#134-7, #134-10): exact `TopicId`, slug, `original_origin`, and every
    /// run's nodes, applied in one atomic savepoint.
    ///
    /// The planner (`passband_dag::plan_restore`) is pure and supports
    /// whole-topic runs by parking or by anchoring through `CreateTopic`. A
    /// refusal, drift or unsupported state mutates nothing.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id, a bad cache, or a signer failure.
    pub fn restore_topic(
        &self,
        space: Vec<u8>,
        request: FfiRestoreRequest,
    ) -> Result<FfiRestoreOutcome, FfiError> {
        let space_id = space_of(&space)?;
        let plan_request = restore_request_of(&request)?;
        let mut core = self.core()?;
        match core.restore_topic(space_id, &plan_request) {
            Ok(crate::engine::RestoreOutcome::Restored(topic)) => Ok(FfiRestoreOutcome::Restored {
                topic: topic.as_bytes().to_vec(),
            }),
            Ok(crate::engine::RestoreOutcome::Refused(code)) => Ok(FfiRestoreOutcome::Refused {
                refusal: code.into(),
            }),
            Ok(crate::engine::RestoreOutcome::Changed) => Ok(FfiRestoreOutcome::Changed),
            Ok(crate::engine::RestoreOutcome::Unsupported) => Ok(FfiRestoreOutcome::Unsupported),
            Err(other) => Err(other.into()),
        }
    }

    /// A topic's raw liveness inputs (RFC 001 §4.1).
    ///
    /// The numbers a Rhythm/unread renderer needs, from `passband_dag::rhythm` —
    /// the one implementation, not a second one in Swift. Nothing here is a
    /// score: a shell decides what "quiet" means from `gap_count`,
    /// `median_gap_ms` and the histogram, relative to the topic's own pace.
    ///
    /// `now_ms` is the **shell's** clock. This method does not read one
    /// (AGENTS.md rule 5): the engine's clock is injected, and a liveness read
    /// must not depend on it. It is echoed back as `observed_at_ms` so a renderer
    /// can compute "how long since the last message" against the instant it
    /// actually asked, and two calls at different `now_ms` return identical
    /// measurements.
    ///
    /// An unknown topic is not an error — it answers "no evidence", which is the
    /// honest answer for a topic nothing has landed in. A Space this cache does
    /// not hold reads the same way, exactly as [`Self::topics`] and
    /// [`Self::node_homes`] do: empty is empty, and a shell only asks about
    /// Spaces it registered.
    ///
    /// # Errors
    /// [`FfiError`] on a malformed id or a bad cache.
    pub fn topic_rhythm(
        &self,
        space: Vec<u8>,
        topic: Vec<u8>,
        now_ms: i64,
    ) -> Result<FfiTopicRhythm, FfiError> {
        let (space_id, topic_id) = (space_of(&space)?, topic_of(&topic)?);
        let rhythm = self.core()?.topic_rhythm(space_id, topic_id, now_ms)?;
        Ok(FfiTopicRhythm::measure(rhythm, now_ms))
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
        self.flush(&TransportAdapter(transport.as_ref()))
    }

    /// Syncs every registered public Space through `transport`.
    ///
    /// # Errors
    /// [`FfiError`] on a transport failure or a reply outside the protocol.
    pub fn sync(&self, transport: Arc<dyn FfiTransport>) -> Result<FfiSyncReport, FfiError> {
        self.sync_through(&TransportAdapter(transport.as_ref()))
    }

    /// Submits queued drafts to a real Hub. See [`PassbandCore::flush_outbox`].
    ///
    /// # Errors
    /// As [`PassbandCore::flush_outbox`].
    pub fn flush_outbox_to_hub(&self, hub: Arc<HubConnection>) -> Result<FfiFlushReport, FfiError> {
        self.flush(&hub.session)
    }

    /// Syncs every registered public Space with a real Hub. See [`PassbandCore::sync`].
    ///
    /// # Errors
    /// As [`PassbandCore::sync`].
    pub fn sync_with_hub(&self, hub: Arc<HubConnection>) -> Result<FfiSyncReport, FfiError> {
        self.sync_through(&hub.session)
    }
}

impl PassbandCore {
    fn flush(&self, transport: &dyn HubTransport) -> Result<FfiFlushReport, FfiError> {
        let report = self.core()?.flush_outbox(transport)?;
        Ok(FfiFlushReport {
            acked: report
                .acked
                .iter()
                .map(|ack| ack.node_id.0.to_vec())
                .collect(),
            refused: u32::try_from(report.refused.len()).unwrap_or(u32::MAX),
        })
    }

    fn sync_through(&self, transport: &dyn HubTransport) -> Result<FfiSyncReport, FfiError> {
        let result = self.core()?.sync(transport)?;
        if let Some((space, message)) = result.failures.first() {
            return Err(FfiError::Core {
                message: format!("sync of {space} failed: {message}"),
            });
        }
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

/// A live connection to a real Hub: the session every Rust client uses
/// ([`crate::net::HubSession`]). TLS, sign-in, framing and reconnecting happen in Rust,
/// so a shell supplies its device key and never sees a frame.
///
/// Pass it to [`PassbandCore::sync_with_hub`] and [`PassbandCore::flush_outbox_to_hub`].
/// Both wait for the network with the engine locked, so another call on the same
/// `PassbandCore` may report that the engine is busy. Make them, and
/// [`HubConnection::wait_for_change`], from a background thread.
#[derive(uniffi::Object)]
pub struct HubConnection {
    session: HubSession,
    author: PrincipalId,
}

#[uniffi::export]
impl HubConnection {
    /// Prepares a connection to `origin` (`https://host` or `https://host:port`). Nothing
    /// is sent until the first sync or flush.
    ///
    /// `key_log` is the signer's own key log, genesis first, one canonical `KeyLogEntry`
    /// per element. `spaces` are the Spaces to watch. `roots` is a PEM file of
    /// certificate roots to trust in place of the system's, for a Hub with a private
    /// certificate authority.
    ///
    /// # Errors
    /// [`FfiError::InvalidInput`] when the key log does not verify or holds no active
    /// certificate for the signer's device, and [`FfiError::Transport`] when the origin or
    /// the roots cannot be used.
    #[uniffi::constructor]
    pub fn new(
        origin: String,
        signer: Arc<dyn FfiSigner>,
        key_log: Vec<Vec<u8>>,
        spaces: Vec<Vec<u8>>,
        roots: Option<Vec<u8>>,
    ) -> Result<Arc<Self>, FfiError> {
        let invalid = |error: &dyn std::fmt::Display| FfiError::InvalidInput {
            message: format!("key log: {error}"),
        };
        let author = PrincipalId(array::<32>(&signer.author(), "author")?);
        let entries = key_log
            .iter()
            .map(|entry| passband_proto::canonical_decode(entry).map_err(|e| invalid(&e)))
            .collect::<Result<_, _>>()?;
        let log = passband_proto::PrincipalKeyLog::new(entries).map_err(|e| invalid(&e))?;
        let device_cert = passband_crypto::replay_key_log(&log)
            .map_err(|e| invalid(&e))?
            .device(signer.device_seq())
            .filter(|device| device.revoked_at_ms().is_none())
            .map(|device| device.cert().clone())
            .ok_or_else(|| invalid(&"no active certificate for this device"))?;
        let session = HubSession::new(HubConfig {
            origin,
            device_cert,
            signer: Arc::new(SignerAdapter {
                inner: signer,
                author,
            }),
            spaces: spaces
                .iter()
                .map(|space| space_of(space))
                .collect::<Result<_, _>>()?,
            roots,
        })
        .map_err(CoreError::from)?;
        Ok(Arc::new(Self { session, author }))
    }

    /// Opens a live connection from a founder-style identity directory: the
    /// identity's `identity.cbor` (key log), its age-encrypted device key and
    /// the file holding the device key's passphrase.
    ///
    /// The same three files open the local engine with
    /// [`PassbandCore::open_with_key_file`], so a profile's cache and its
    /// session sign with one device identity and no key ever crosses the FFI.
    ///
    /// # Errors
    /// [`FfiError::InvalidInput`] when an identity file does not read, its log
    /// does not replay, or the device key does not open; [`FfiError::Transport`]
    /// when the origin, the roots or a Space id cannot be used.
    #[uniffi::constructor]
    pub fn from_key_file(
        origin: String,
        identity_path: String,
        device_key_path: String,
        passphrase_file: String,
        spaces: Vec<Vec<u8>>,
        roots_path: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let (log, key) = key_file_pair(&identity_path, &device_key_path, &passphrase_file)?;
        let author = key.author();
        let device_cert = passband_crypto::replay_key_log(&log)
            .map_err(|e| FfiError::InvalidInput {
                message: format!("identity key log: {e}"),
            })?
            .device(key.device_seq())
            .filter(|device| device.revoked_at_ms().is_none())
            .map(|device| device.cert().clone())
            .ok_or_else(|| FfiError::InvalidInput {
                message: "identity key log: no active certificate for this device".to_owned(),
            })?;
        let roots = roots_path
            .map(|path| {
                std::fs::read(&path).map_err(|e| FfiError::Transport {
                    message: format!("{path}: {e}"),
                })
            })
            .transpose()?;
        let session = HubSession::new(HubConfig {
            origin,
            device_cert,
            signer: Arc::new(key),
            spaces: spaces
                .iter()
                .map(|space| space_of(space))
                .collect::<Result<_, _>>()?,
            roots,
        })
        .map_err(CoreError::from)?;
        Ok(Arc::new(Self { session, author }))
    }

    /// The principal this connection signs as (32 bytes).
    pub fn author(&self) -> Vec<u8> {
        self.author.0.to_vec()
    }

    /// Blocks until the Hub may have something new, the connection drops, or
    /// `timeout_ms` passes. Returns whether to sync now.
    pub fn wait_for_change(&self, timeout_ms: u64) -> bool {
        self.session
            .wait_for_change(std::time::Duration::from_millis(timeout_ms))
    }
}

/// Reads an identity's key log and decrypts its device key from the three files
/// a profile keeps. The passphrase never crosses the FFI: callers pass a file.
fn key_file_pair(
    identity_path: &str,
    device_key_path: &str,
    passphrase_file: &str,
) -> Result<
    (
        passband_proto::PrincipalKeyLog,
        passband_crypto::keyfile::DeviceKey,
    ),
    FfiError,
> {
    let bytes = std::fs::read(identity_path).map_err(|e| FfiError::InvalidInput {
        message: format!("{identity_path}: {e}"),
    })?;
    let log: passband_proto::PrincipalKeyLog =
        canonical_decode(&bytes).map_err(|e| FfiError::InvalidInput {
            message: format!("{identity_path} is not an identity: {e}"),
        })?;
    passband_crypto::replay_key_log(&log)
        .map_err(|e| FfiError::InvalidInput {
            message: format!("{identity_path}: {e}"),
        })
        .map_err(|e| {
            // The already-wrapped message is the one a shell should show.
            match e {
                FfiError::InvalidInput { message } => FfiError::InvalidInput { message },
                other => other,
            }
        })?;
    let passphrase = passband_crypto::keyfile::read_passphrase(std::path::Path::new(
        passphrase_file,
    ))
    .map_err(|e| FfiError::InvalidInput {
        message: format!("{passphrase_file}: {e}"),
    })?;
    let key = passband_crypto::keyfile::DeviceKey::open(
        std::path::Path::new(device_key_path),
        &passphrase,
        &log,
    )
    .map_err(|e| FfiError::InvalidInput {
        message: format!("{device_key_path}: {e}"),
    })?;
    Ok((log, key))
}
