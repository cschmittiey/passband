//! A live member session with a Hub (RFC 003 §2.1, §2.3).
//!
//! [`HubSession`] is the [`HubTransport`] every Passband client shares: the founder
//! CLI, the MCP server, the agent bridge, and the native apps through UniFFI. It
//! connects on first use, proves the device, and reconnects after a failure.
//!
//! The socket lives on its own thread. Calls block until the Hub answers, so they work
//! from synchronous code, from inside somebody else's async runtime, and from a native
//! app's background queue.
//!
//! # What counts as an acknowledgement
//!
//! v1 has no ack frame (#69). The Hub judges a session's frames in order and writes any
//! refusal before it reads the next message, so every write is followed by a WebSocket
//! Ping: a Pong with no refusal before it means the write is durable. If the connection
//! fails first, the outcome is unknown and the call returns an error. The outbox then
//! resubmits the same bytes, which the Hub stores once (`REQ-SYN-01`).
//!
//! # Live frames
//!
//! The Hub pushes new frames as they commit, without their stream positions. A position
//! decides which topic a node belongs to, so pushed frames are never applied. They end
//! [`HubSession::wait_for_change`], and the next sync asks the Hub for the exact range.

mod connection;

use std::collections::BTreeSet;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use passband_proto::{
    DeviceCert, Frame, NamingOpKind, NodeId, PrincipalId, PrincipalKeyLog, RefusalCode, Signature,
    SignedNamingOp, SignedObject, SpaceId, StreamCursor, WireNode, node_id,
};
use tokio::sync::mpsc;

use self::connection::{Connection, Dialer};
use crate::engine::NodeSigner;
use crate::transport::{
    FrontierReply, FrontierRequest, HubTransport, PostTarget, SignedPost, SubmitOutcome, SyncReply,
    TransportError,
};

type Result<T> = std::result::Result<T, TransportError>;

/// What a session needs to know before it can connect.
pub struct HubConfig {
    /// The Hub's origin, `https://host` or `https://host:port`.
    pub origin: String,
    /// The certificate the principal's key log holds for this device.
    pub device_cert: DeviceCert,
    /// Signs with that device's key.
    pub signer: Arc<dyn NodeSigner>,
    /// Spaces to subscribe to on connecting. A call for any other Space adds it, at the
    /// cost of a reconnect.
    pub spaces: Vec<SpaceId>,
    /// PEM certificate roots to trust in place of the system's.
    pub roots: Option<Vec<u8>>,
}

/// A connection to one Hub. See the module documentation.
pub struct HubSession {
    requests: mpsc::UnboundedSender<Request>,
    changes: Arc<Changes>,
    signer: Arc<dyn NodeSigner>,
}

impl std::fmt::Debug for HubSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HubSession")
    }
}

impl HubSession {
    /// Checks the configuration and starts the I/O thread. Nothing is sent until the
    /// first call that needs the Hub.
    ///
    /// # Errors
    /// [`TransportError::Unavailable`] when the origin, the certificate roots or the
    /// device certificate cannot be used.
    pub fn new(config: HubConfig) -> Result<Self> {
        let cert = &config.device_cert;
        if cert.principal != config.signer.author() || cert.device_seq != config.signer.device_seq()
        {
            return Err(unavailable(
                "the device certificate belongs to a different device than the signer",
            ));
        }
        let signer = config.signer.clone();
        let dialer = Dialer::new(
            &config.origin,
            config.roots.as_deref(),
            config.device_cert,
            config.signer,
        )?;
        let (requests, inbox) = mpsc::unbounded_channel();
        let changes = Arc::new(Changes::default());
        let io = Io {
            dialer,
            live: None,
            spaces: config.spaces.into_iter().collect(),
            changes: changes.clone(),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(unavailable)?;
        std::thread::Builder::new()
            .name("passband-hub".to_owned())
            .spawn(move || runtime.block_on(io.run(inbox)))
            .map_err(unavailable)?;
        Ok(Self {
            requests,
            changes,
            signer,
        })
    }

    /// Submits frames as one batch and waits until the Hub has judged all of them.
    /// Returns the first refusal, or `None` when the Hub accepted everything.
    ///
    /// RFC 003 §2.2 keeps a `Record` out of a batch that holds other content, so submit
    /// one alone.
    ///
    /// # Errors
    /// [`TransportError`] when the verdict never arrived.
    pub fn submit_frames(&self, space: SpaceId, frames: Vec<Frame>) -> Result<Option<RefusalCode>> {
        self.ask(|reply| Request::Submit {
            space,
            frames,
            reply,
        })
    }

    /// Submits one signed naming op (RFC 001 §3.6). An op that executes a proposal is
    /// held by the Hub until the decision that names it arrives.
    ///
    /// The outcome's `node_id` is the proposal the op names, or zeros.
    ///
    /// # Errors
    /// [`TransportError`] when the verdict never arrived.
    pub fn submit_naming_op(&self, op: &SignedNamingOp) -> Result<SubmitOutcome> {
        let refusal = self.submit_frames(op.space_id, vec![Frame::NamingOp(op.clone())])?;
        Ok(outcome(refusal, op.proposal_ref.unwrap_or(NodeId([0; 32]))))
    }

    /// Blocks until something may have changed on the Hub, or `timeout` passes. Returns
    /// whether to sync now.
    ///
    /// A connection that drops on its own counts as a change, because frames may have been
    /// missed. A call that returned an error does not, so a loop around this waits between
    /// attempts on a Hub that is down.
    #[must_use]
    pub fn wait_for_change(&self, timeout: Duration) -> bool {
        self.changes.wait(timeout)
    }

    /// Reads one public message the way any guest does: a new connection, no identity.
    ///
    /// # Errors
    /// [`TransportError`] when the Hub does not serve it.
    pub fn public_node(&self, id: NodeId) -> Result<WireNode> {
        self.ask(|reply| Request::PublicNode { id, reply })
    }

    /// Hands one request to the I/O thread and waits. Every network step it takes there
    /// has its own deadline.
    fn ask<T>(&self, request: impl FnOnce(SyncSender<Result<T>>) -> Request) -> Result<T> {
        let (reply, answer) = sync_channel(1);
        self.requests.send(request(reply)).map_err(|_| stopped())?;
        answer.recv().map_err(|_| stopped())?
    }

    /// The frames one outbox entry becomes.
    ///
    /// A root travels behind the signed `CreateTopic` that opens its topic (RFC 001
    /// §2.4). Any other target is the Hub's to derive from the parents: v1 has no field
    /// for it (#69). Every field of the op comes from the stored draft, so a retry
    /// builds the same op.
    fn frames_for(&self, post: &SignedPost) -> Result<Vec<Frame>> {
        let node = &post.node.envelope;
        let mut frames = Vec::with_capacity(2);
        if let Some(PostTarget::NewTopic {
            topic_id,
            slug,
            default_lens,
        }) = &post.target
        {
            if (node.author, node.device_seq) != (self.signer.author(), self.signer.device_seq()) {
                return Err(unavailable(
                    "only the device that wrote a topic's first message can open the topic",
                ));
            }
            let mut op = SignedNamingOp {
                op_id: [0; 32].into(),
                space_id: node.space_id,
                actor: node.author,
                device_seq: node.device_seq,
                prev_op_id: None,
                authored_at_ms: node.authored_at_ms,
                op: NamingOpKind::CreateTopic {
                    topic_id: *topic_id,
                    root: node_id(node),
                    slug: slug.clone(),
                    default_lens: *default_lens,
                },
                proposal_ref: None,
                signature: Signature::Ed25519([0; 64]),
            };
            op.op_id = op.compute_op_id().into();
            op.signature = self
                .signer
                .sign(&op.signing_message())
                .map_err(unavailable)?;
            frames.push(Frame::NamingOp(op));
        }
        frames.push(Frame::Node(post.node.clone()));
        Ok(frames)
    }
}

impl HubTransport for HubSession {
    fn author_key_log(&self, principal: PrincipalId) -> Result<Option<PrincipalKeyLog>> {
        self.ask(|reply| Request::KeyLog { principal, reply })
    }

    fn plan_sync(&self, space: SpaceId, cursor: Option<StreamCursor>) -> Result<SyncReply> {
        self.ask(|reply| Request::Sync {
            space,
            cursor,
            reply,
        })
    }

    fn frontier(&self, space: SpaceId, request: &FrontierRequest) -> Result<FrontierReply> {
        let leaves = request.client_leaves.clone();
        self.ask(|reply| Request::Frontier {
            space,
            leaves,
            reply,
        })
    }

    fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome> {
        let refusal = self.submit_frames(post.node.envelope.space_id, self.frames_for(post)?)?;
        Ok(outcome(refusal, node_id(&post.node.envelope)))
    }
}

fn outcome(refusal: Option<RefusalCode>, node_id: NodeId) -> SubmitOutcome {
    match refusal {
        Some(code) => SubmitOutcome::Refused(code),
        None => SubmitOutcome::Accepted { node_id, seq: None },
    }
}

fn unavailable(reason: impl std::fmt::Display) -> TransportError {
    TransportError::Unavailable(reason.to_string())
}

fn protocol(reason: impl std::fmt::Display) -> TransportError {
    TransportError::Protocol(reason.to_string())
}

fn stopped() -> TransportError {
    unavailable("the connection thread stopped")
}

/// Counts reasons to sync again.
#[derive(Default)]
struct Changes {
    /// `(changes so far, changes a waiter has been told about)`.
    counts: Mutex<(u64, u64)>,
    changed: Condvar,
}

impl Changes {
    fn note(&self) {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner).0 += 1;
        self.changed.notify_all();
    }

    fn wait(&self, timeout: Duration) -> bool {
        let counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut counts, _) = self
            .changed
            .wait_timeout_while(counts, timeout, |(now, told)| now == told)
            .unwrap_or_else(PoisonError::into_inner);
        let changed = counts.0 != counts.1;
        counts.1 = counts.0;
        changed
    }
}

/// One call, on its way to the I/O thread.
enum Request {
    Sync {
        space: SpaceId,
        cursor: Option<StreamCursor>,
        reply: SyncSender<Result<SyncReply>>,
    },
    Frontier {
        space: SpaceId,
        leaves: Vec<(passband_proto::TopicId, NodeId)>,
        reply: SyncSender<Result<FrontierReply>>,
    },
    KeyLog {
        principal: PrincipalId,
        reply: SyncSender<Result<Option<PrincipalKeyLog>>>,
    },
    Submit {
        space: SpaceId,
        frames: Vec<Frame>,
        reply: SyncSender<Result<Option<RefusalCode>>>,
    },
    PublicNode {
        id: NodeId,
        reply: SyncSender<Result<WireNode>>,
    },
}

/// The I/O thread's state.
struct Io {
    dialer: Dialer,
    live: Option<Connection>,
    /// What the next connection subscribes to.
    spaces: BTreeSet<SpaceId>,
    changes: Arc<Changes>,
}

impl Io {
    /// Serves requests until the [`HubSession`] is dropped, reading pushed frames in
    /// between so the Hub never waits on this client.
    async fn run(mut self, mut inbox: mpsc::UnboundedReceiver<Request>) {
        loop {
            tokio::select! {
                biased;
                request = inbox.recv() => match request {
                    Some(request) => self.serve(request).await,
                    None => return,
                },
                pushed = next_push(&mut self.live) => match pushed {
                    Ok(()) => self.changes.note(),
                    Err(_) => self.lost(),
                },
            }
        }
    }

    /// Runs one request. A caller that stopped waiting is not an error.
    async fn serve(&mut self, request: Request) {
        match request {
            Request::Sync {
                space,
                cursor,
                reply,
            } => {
                let result = match self.connected(Some(space)).await {
                    Ok(hub) => {
                        let result = hub.sync(space, cursor).await;
                        self.settle(result)
                    },
                    Err(error) => Err(error),
                };
                let _ = reply.send(result);
            },
            Request::Frontier {
                space,
                leaves,
                reply,
            } => {
                let result = match self.connected(Some(space)).await {
                    Ok(hub) => {
                        let result = hub.frontier(space, leaves).await;
                        self.settle(result)
                    },
                    Err(error) => Err(error),
                };
                let _ = reply.send(result);
            },
            Request::KeyLog { principal, reply } => {
                let result = match self.connected(None).await {
                    Ok(hub) => {
                        let result = hub.key_log(principal).await;
                        self.settle(result)
                    },
                    Err(error) => Err(error),
                };
                let _ = reply.send(result);
            },
            Request::Submit {
                space,
                frames,
                reply,
            } => {
                let result = match self.connected(Some(space)).await {
                    Ok(hub) => {
                        let result = hub.submit(&frames).await;
                        self.settle(result)
                    },
                    Err(error) => Err(error),
                };
                let _ = reply.send(result);
            },
            Request::PublicNode { id, reply } => {
                let _ = reply.send(self.dialer.public_node(id).await);
            },
        }
    }

    /// The live connection, opened or replaced if it does not read `space`. On failure
    /// an existing connection stays up for the Spaces it does read.
    async fn connected(&mut self, space: Option<SpaceId>) -> Result<&mut Connection> {
        let ready = self
            .live
            .as_ref()
            .is_some_and(|hub| space.is_none_or(|space| hub.reads(space)));
        if !ready {
            let mut wanted = self.spaces.clone();
            wanted.extend(space);
            let mut opened = self.dialer.open(&wanted).await?;
            // The Hub refuses a whole Hello over one Space it does not host. Ask for this
            // one alone, so a bad Space cannot take the others down with it.
            if let (Err(_), Some(space), true) = (&opened, space, wanted.len() > 1) {
                wanted = BTreeSet::from([space]);
                opened = self.dialer.open(&wanted).await?;
            }
            let opened = opened.map_err(|code| {
                unavailable(format!(
                    "the Hub refused this identity ({}). Is the Space registered there, and is \
                     the device certificate still valid?",
                    code.code()
                ))
            })?;
            // The old connection may have held pushes nobody has seen.
            self.lost();
            self.spaces = wanted;
            self.live = Some(opened);
        }
        self.live
            .as_mut()
            .ok_or_else(|| unavailable("not connected"))
    }

    /// Passes a finished request's result through and tidies up after it.
    fn settle<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            // The connection may be out of step. The caller has the error and retries when
            // it chooses to, so this is not a change to wake it for.
            self.live = None;
        } else if let Some(hub) = &mut self.live {
            if hub.take_pushed() {
                self.changes.note();
            }
            if hub.is_stale() {
                self.lost();
            }
        }
        result
    }

    /// Drops a connection that failed on its own, and says so.
    fn lost(&mut self) {
        if self.live.take().is_some() {
            self.changes.note();
        }
    }
}

/// Waits for the Hub to push something. Never returns while disconnected.
async fn next_push(live: &mut Option<Connection>) -> Result<()> {
    match live {
        Some(hub) => hub.pushed().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_reported_once_and_survives_until_somebody_waits() {
        let changes = Changes::default();
        assert!(!changes.wait(Duration::ZERO));
        changes.note();
        changes.note();
        assert!(changes.wait(Duration::ZERO));
        assert!(!changes.wait(Duration::ZERO));
    }
}
