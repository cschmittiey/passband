//! One TLS connection to a Hub, and the frames that travel over it.

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use passband_crypto::{EXPORTER_CONTEXT, EXPORTER_LABEL, possession_digest};
use passband_proto::{
    DeviceCert, Frame, FrontierRequest, Hello, KeyLogRequest, MAX_FRAME_BYTES, NodeId, PrincipalId,
    PrincipalKeyLog, RefusalCode, SignatureContext, SpaceId, StreamCursor, SyncPlan, SyncRequest,
    TopicId, WireNode, canonical_decode, signing_message,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use url::Url;

use super::{Result, WriteAnswer, protocol, unavailable};
use crate::authority::GovernanceChainEntry;
use crate::engine::NodeSigner;
use crate::transport::{FrontierFrame, FrontierReply, SyncReply};
use crate::wire::{decode_batch, encode_batch};

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// How long connecting, one answer, or one message of a longer answer may take. The Hub
/// splits long answers into messages of about 1 MiB.
const PATIENCE: Duration = Duration::from_secs(30);
/// Room for one node plus HTTP headers.
const MAX_RESPONSE: u64 = 256 * 1024;

async fn in_time<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(PATIENCE, work)
        .await
        .unwrap_or_else(|_| Err(unavailable("the Hub did not answer in time")))
}

/// Everything needed to open a connection.
pub(super) struct Dialer {
    url: Url,
    tls: tokio_rustls::TlsConnector,
    cert: DeviceCert,
    signer: Arc<dyn NodeSigner>,
}

impl Dialer {
    // r[impl req-cry-02]
    pub(super) fn new(
        origin: &str,
        roots: Option<&[u8]>,
        cert: DeviceCert,
        signer: Arc<dyn NodeSigner>,
    ) -> Result<Self> {
        let url = Url::parse(origin).map_err(|e| unavailable(format!("{origin}: {e}")))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(unavailable(format!("{origin} is not an https:// address")));
        }
        // Hybrid key exchange only (RFC 002 §2.4). Every Hub speaks it, and the
        // possession proof already rules out a proxy that ends TLS for the Hub.
        let provider = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(unavailable)?;
        let mut config = match roots {
            Some(pem) => {
                let mut store = rustls::RootCertStore::empty();
                for root in CertificateDer::pem_slice_iter(pem) {
                    store
                        .add(root.map_err(|e| unavailable(format!("certificate roots: {e}")))?)
                        .map_err(unavailable)?;
                }
                if store.is_empty() {
                    return Err(unavailable(
                        "the certificate roots file holds no certificate",
                    ));
                }
                builder.with_root_certificates(store).with_no_client_auth()
            },
            None => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(
                    rustls_platform_verifier::Verifier::new(provider).map_err(unavailable)?,
                ))
                .with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            url,
            tls: Arc::new(config).into(),
            cert,
            signer,
        })
    }

    fn authority(&self) -> &str {
        self.url.authority()
    }

    async fn dial(&self) -> Result<Tls> {
        let host = self.url.host_str().unwrap_or_default();
        // An IPv6 host is bracketed in a URL and bare everywhere else.
        let host = host.trim_matches(['[', ']']);
        let port = self.url.port_or_known_default().unwrap_or(443);
        let name = ServerName::try_from(host.to_owned()).map_err(unavailable)?;
        let tcp = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(unavailable)?;
        // Requests are small and each one waits for its answer.
        tcp.set_nodelay(true).map_err(unavailable)?;
        self.tls.connect(name, tcp).await.map_err(unavailable)
    }

    /// Opens a member session that reads `spaces`, or returns the Hub's refusal.
    pub(super) async fn open(
        &self,
        spaces: &BTreeSet<SpaceId>,
    ) -> Result<std::result::Result<Connection, RefusalCode>> {
        in_time(self.open_now(spaces)).await
    }

    async fn open_now(
        &self,
        spaces: &BTreeSet<SpaceId>,
    ) -> Result<std::result::Result<Connection, RefusalCode>> {
        let mut tls = self.dial().await?;
        let mut exporter = [0; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut exporter, EXPORTER_LABEL, Some(EXPORTER_CONTEXT))
            .map_err(unavailable)?;
        // The nonce belongs to this connection, so the upgrade has to reuse it.
        let request = format!(
            "GET /v1/hello-nonce HTTP/1.1\r\nHost: {}\r\n\r\n",
            self.authority()
        );
        tls.write_all(request.as_bytes())
            .await
            .map_err(unavailable)?;
        let hub_nonce = read_nonce(&mut tls).await?;
        let limit = Some(MAX_FRAME_BYTES + 4);
        let (socket, _) = tokio_tungstenite::client_async_with_config(
            format!("wss://{}/v1/frames", self.authority()),
            tls,
            Some(
                WebSocketConfig::default()
                    .max_message_size(limit)
                    .max_frame_size(limit),
            ),
        )
        .await
        .map_err(unavailable)?;
        let mut hub = Connection {
            socket,
            spaces: spaces.clone(),
            unread: VecDeque::new(),
            pushed: false,
            stale: false,
        };
        let proof = signing_message(
            SignatureContext::HelloPossession,
            &possession_digest(&hub_nonce, &exporter),
        );
        hub.send(&[Frame::Hello(Hello::Authenticated {
            // Zero cursors: every Space is caught up with its own `SyncRequest`, on this
            // connection and on demand, so there is one catch-up path and not two.
            space_cursors: spaces
                .iter()
                .map(|space| (*space, StreamCursor { epoch: 0, seq: 0 }))
                .collect(),
            device_cert: Box::new(self.cert.clone()),
            hub_nonce,
            possession_signature: self.signer.sign(&proof).map_err(unavailable)?,
            tls_exporter: Some(exporter.to_vec()),
        })])
        .await?;
        match hub.next().await? {
            Frame::HelloAck(_) => Ok(Ok(hub)),
            Frame::Refusal(code) => Ok(Err(code)),
            _ => Err(protocol("the Hub did not answer Hello")),
        }
    }

    /// Reads one public node over HTTP, with no identity.
    pub(super) async fn public_node(&self, id: NodeId) -> Result<WireNode> {
        in_time(async {
            let mut tls = self.dial().await?;
            let request = format!(
                "GET /v1/nodes/{} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                id.to_hex(),
                self.authority()
            );
            tls.write_all(request.as_bytes())
                .await
                .map_err(unavailable)?;
            let mut response = Vec::new();
            tls.take(MAX_RESPONSE)
                .read_to_end(&mut response)
                .await
                .map_err(unavailable)?;
            let body = ok_body(&response)
                .ok_or_else(|| unavailable("the Hub does not serve that message publicly"))?;
            canonical_decode(body).map_err(protocol)
        })
        .await
    }
}

/// Where a response body starts, once all its headers have arrived.
fn body_start(response: &[u8]) -> Option<usize> {
    let end = response.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some(end + 4)
}

/// The body of a complete `200` response.
fn ok_body(response: &[u8]) -> Option<&[u8]> {
    let start = body_start(response)?;
    response
        .starts_with(b"HTTP/1.1 200 ")
        .then(|| &response[start..])
}

/// Reads the nonce response: 32 bytes as 64 hex digits. Headers and body may arrive
/// separately, and nothing past the body may be consumed.
async fn read_nonce(tls: &mut Tls) -> Result<[u8; 32]> {
    let mut response = Vec::new();
    loop {
        let read = tls.read_buf(&mut response).await.map_err(unavailable)?;
        if read == 0 || response.len() > 8 * 1024 {
            return Err(unavailable("the Hub sent no Hello nonce"));
        }
        let Some(start) = body_start(&response) else {
            continue;
        };
        let body =
            ok_body(&response).ok_or_else(|| unavailable("the Hub does not issue Hello nonces"))?;
        if response.len() - start >= 64 {
            let hex = std::str::from_utf8(body).map_err(protocol)?;
            return passband_proto::decode_hex_into(hex).map_err(protocol);
        }
    }
}

/// An admitted session. One request is outstanding at a time, so answers need no ids.
///
/// After any method here fails, the connection may be out of step and has to be dropped.
pub(super) struct Connection {
    socket: WebSocketStream<Tls>,
    spaces: BTreeSet<SpaceId>,
    /// Frames not handled yet, in order.
    unread: VecDeque<Frame>,
    /// Live frames arrived while an answer was awaited.
    pushed: bool,
    /// The Hub has stopped pushing to this session (RFC 003 §2.3 step 3).
    stale: bool,
}

impl Connection {
    pub(super) fn reads(&self, space: SpaceId) -> bool {
        self.spaces.contains(&space)
    }

    pub(super) fn is_stale(&self) -> bool {
        self.stale
    }

    pub(super) fn take_pushed(&mut self) -> bool {
        std::mem::take(&mut self.pushed)
    }

    async fn send(&mut self, frames: &[Frame]) -> Result<()> {
        let batch = encode_batch(frames);
        if batch.len() > MAX_FRAME_BYTES {
            return Err(protocol("the request is larger than one frame may be"));
        }
        self.socket
            .send(Message::Binary(batch.into()))
            .await
            .map_err(unavailable)
    }

    /// The next frame. Safe to cancel: a message is either still in the socket or
    /// already in `unread`.
    async fn next(&mut self) -> Result<Frame> {
        loop {
            if let Some(frame) = self.unread.pop_front() {
                return Ok(frame);
            }
            match self.socket.next().await {
                Some(Ok(Message::Binary(batch))) => {
                    let frames = decode_batch(&batch).map_err(protocol)?;
                    self.unread.extend(frames);
                },
                Some(Ok(Message::Close(_))) | None => {
                    return Err(unavailable("the Hub closed the session"));
                },
                Some(Ok(_)) => {},
                Some(Err(error)) => return Err(unavailable(error)),
            }
        }
    }

    /// Waits for a live frame with no request outstanding.
    pub(super) async fn pushed(&mut self) -> Result<()> {
        match self.next().await? {
            Frame::Node(_) | Frame::NamingOp(_) | Frame::Record(_) => Ok(()),
            // The Hub has dropped this subscription. Reconnecting makes a new one.
            Frame::ResyncRequired(_) => Err(unavailable("the Hub asked for a resync")),
            _ => Err(protocol("the Hub sent an answer nobody asked for")),
        }
    }

    /// Sends `request` and returns the first frame that is not a live push.
    async fn ask(&mut self, request: Frame) -> Result<Frame> {
        in_time(async {
            self.send(&[request]).await?;
            loop {
                match self.next().await? {
                    Frame::Node(_) | Frame::NamingOp(_) | Frame::Record(_) => {
                        self.pushed = true;
                    },
                    Frame::ResyncRequired(_) => self.stale = true,
                    Frame::Refusal(code) => {
                        return Err(unavailable(format!("the Hub refused: {}", code.code())));
                    },
                    frame => return Ok(frame),
                }
            }
        })
        .await
    }

    /// The next frame of a counted run. The Hub writes a run without interruption, so
    /// anything else in it is a protocol error.
    async fn streamed(&mut self) -> Result<Frame> {
        match in_time(self.next()).await? {
            frame @ (Frame::Node(_) | Frame::NamingOp(_) | Frame::Record(_)) => Ok(frame),
            _ => Err(protocol("the Hub cut an answer short")),
        }
    }

    // r[impl req-syn-11]
    pub(super) async fn sync(
        &mut self,
        space_id: SpaceId,
        cursor: Option<StreamCursor>,
    ) -> Result<SyncReply> {
        let request = SyncRequest {
            space_id,
            cursor: cursor.clone(),
        };
        let reply = match self.ask(Frame::SyncRequest(request)).await? {
            Frame::SyncReply(reply) if reply.space_id == space_id => reply,
            _ => return Err(protocol("the Hub did not answer a sync request")),
        };
        let current = reply.current;
        Ok(match reply.plan {
            SyncPlan::UpToDate => SyncReply::UpToDate,
            SyncPlan::FrontierDiff => SyncReply::FrontierDiff { current },
            SyncPlan::Deltas => {
                let missed = cursor
                    .filter(|cursor| cursor.epoch == current.epoch)
                    .and_then(|cursor| current.seq.checked_sub(cursor.seq))
                    .ok_or_else(|| protocol("the Hub offered deltas from another cursor"))?;
                let mut frames = Vec::new();
                for _ in 0..missed {
                    frames.push(self.streamed().await?);
                }
                SyncReply::Deltas { frames, current }
            },
        })
    }

    // r[impl req-syn-11]
    pub(super) async fn frontier(
        &mut self,
        space_id: SpaceId,
        leaves: Vec<(TopicId, NodeId)>,
    ) -> Result<FrontierReply> {
        let request = Frame::FrontierRequest(FrontierRequest { space_id, leaves });
        let header = match self.ask(request).await? {
            Frame::FrontierReply(header) if header.space_id == space_id => header,
            _ => return Err(protocol("the Hub did not answer a frontier request")),
        };
        let mut reply = FrontierReply {
            missing_from_client: Vec::new(),
            missing_from_hub: header.missing_from_hub,
            naming_ops: Vec::new(),
            records: Vec::new(),
            governance: header
                .governance
                .into_iter()
                .map(|link| GovernanceChainEntry {
                    wire: link.node,
                    approvals: link.approvals,
                })
                .collect(),
            current: header.current,
            stream: Vec::new(),
            merge_anchors: header.merge_anchors,
        };
        for seq in header.seqs {
            let frame = self.streamed().await?;
            match &frame {
                Frame::Node(node) => reply.missing_from_client.push(node.clone()),
                Frame::NamingOp(op) => reply.naming_ops.push(op.clone()),
                Frame::Record(record) => reply.records.push(record.clone()),
                _ => return Err(protocol("the Hub cut an answer short")),
            }
            reply.stream.push(FrontierFrame { seq, frame });
        }
        Ok(reply)
    }

    // r[impl req-syn-11]
    pub(super) async fn key_log(
        &mut self,
        principal: PrincipalId,
    ) -> Result<Option<PrincipalKeyLog>> {
        let request = Frame::KeyLogRequest(KeyLogRequest { principal });
        match self.ask(request).await? {
            Frame::KeyLogReply(reply) if reply.principal == principal => Ok(reply.log),
            _ => Err(protocol("the Hub did not answer a key log request")),
        }
    }

    /// Submits `frames` and reads the Hub's answer for each write frame in them.
    ///
    /// The Hub judges a session's frames in order and answers each of them: an
    /// accepted write with a `WriteVerdict` (RFC 003 §2.3.2), a refused one
    /// with a `Refusal`. A batch that holds several write frames — a root Post
    /// as its `CreateTopic` plus the node — therefore gets one answer per write
    /// frame, in the same order, even when an earlier one was refused. Reading
    /// all of them is what keeps the session in step: a short read would leave
    /// the next answer queued for some later request.
    ///
    /// The Hub finishes judging every message before it reads the next one, so
    /// the answers arrive in order and nothing else can come before them but a
    /// live push.
    pub(super) async fn submit(&mut self, frames: &[Frame]) -> Result<Vec<WriteAnswer>> {
        let targets = super::write_targets(frames);
        in_time(async {
            self.send(frames).await?;
            let mut answers = Vec::with_capacity(targets.len());
            for _ in 0..targets.len() {
                let mut refusal = None;
                let mut verdict = None;
                'wait: loop {
                    match self.next().await? {
                        Frame::Refusal(code) => {
                            refusal.get_or_insert(code);
                            break 'wait;
                        },
                        Frame::WriteVerdict(answer) => {
                            verdict = Some(answer);
                            break 'wait;
                        },
                        Frame::Node(_) | Frame::NamingOp(_) | Frame::Record(_) => {
                            self.pushed = true;
                        },
                        Frame::ResyncRequired(_) => self.stale = true,
                        _ => {},
                    }
                }
                answers.push(WriteAnswer { refusal, verdict });
            }
            Ok(answers)
        })
        .await
    }
}
