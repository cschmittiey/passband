// SPDX-License-Identifier: Apache-2.0 OR MIT

//! One live member session with a Hub (RFC 003 §2.1, §2.3).
//!
//! Only what founding a Space needs: connect, prove the device, submit signed
//! frames, and learn whether they were accepted. It keeps no cache and does not
//! sync; `passband-core` does that for the apps.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use passband_core::wire::{decode_batch, encode_batch};
use passband_crypto::{EXPORTER_CONTEXT, EXPORTER_LABEL, sign_possession};
use passband_proto::{Frame, Hello, NodeId, SpaceId, StreamCursor, WireNode, canonical_decode};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use crate::Result;
use crate::records::Device;

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// How long any single answer from the Hub may take.
const PATIENCE: Duration = Duration::from_secs(20);
/// Room for the largest response this client asks for: one node plus HTTP headers.
const MAX_RESPONSE: u64 = 256 * 1024;

/// A Hub's address and the certificate roots to trust for it.
pub struct Hub {
    url: Url,
    tls: tokio_rustls::TlsConnector,
}

impl Hub {
    /// `ca` replaces the system's certificate roots with one PEM file.
    pub fn new(origin: &str, ca: Option<&str>) -> Result<Self> {
        // Hybrid key exchange only (RFC 002 §2.4). Every Hub speaks it, and the
        // possession proof already rules out a proxy that ends TLS for the Hub.
        let provider = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?;
        let mut config = match ca {
            Some(path) => {
                let mut roots = rustls::RootCertStore::empty();
                for cert in CertificateDer::pem_file_iter(path)? {
                    roots.add(cert?)?;
                }
                builder.with_root_certificates(roots).with_no_client_auth()
            },
            None => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(
                    rustls_platform_verifier::Verifier::new(provider)?,
                ))
                .with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            url: Url::parse(origin)?,
            tls: Arc::new(config).into(),
        })
    }

    fn authority(&self) -> &str {
        self.url.authority()
    }

    async fn dial(&self) -> Result<Tls> {
        let host = self.url.host_str().ok_or("the Hub URL has no host")?;
        // An IPv6 host is bracketed in a URL and bare everywhere else.
        let host = host.trim_matches(['[', ']']);
        let port = self.url.port_or_known_default().unwrap_or(443);
        let tcp = tokio::net::TcpStream::connect((host, port)).await?;
        Ok(self
            .tls
            .connect(ServerName::try_from(host.to_owned())?, tcp)
            .await?)
    }

    /// Opens a member session in `space` as `device`.
    pub async fn session(&self, device: &Device, space: SpaceId) -> Result<Session> {
        tokio::time::timeout(PATIENCE, self.open_session(device, space))
            .await
            .map_err(|_| "the Hub did not answer in time")?
    }

    async fn open_session(&self, device: &Device, space: SpaceId) -> Result<Session> {
        let mut tls = self.dial().await?;
        let mut exporter = [0; 32];
        tls.get_ref().1.export_keying_material(
            &mut exporter,
            EXPORTER_LABEL,
            Some(EXPORTER_CONTEXT),
        )?;
        // The nonce belongs to this connection, so the upgrade has to reuse it.
        let request = format!(
            "GET /v1/hello-nonce HTTP/1.1\r\nHost: {}\r\n\r\n",
            self.authority()
        );
        tls.write_all(request.as_bytes()).await?;
        let hub_nonce = read_nonce(&mut tls).await?;
        let (socket, _) =
            tokio_tungstenite::client_async(format!("wss://{}/v1/frames", self.authority()), tls)
                .await?;
        let mut session = Session { socket };
        session
            .send(&[Frame::Hello(Hello::Authenticated {
                space_cursors: vec![(space, StreamCursor { epoch: 0, seq: 0 })],
                device_cert: Box::new(device.cert().clone()),
                hub_nonce,
                possession_signature: sign_possession(&hub_nonce, &exporter, |message| {
                    device.sign(message)
                }),
                tls_exporter: Some(exporter.to_vec()),
            })])
            .await?;
        match session.next().await?.into_iter().next() {
            Some(Frame::HelloAck(_)) => Ok(session),
            Some(Frame::Refusal(code)) => Err(format!(
                "the Hub refused this identity ({}). Is the Space registered there, and is the \
                 device certificate still valid?",
                code.code()
            )
            .into()),
            _ => Err("the Hub did not answer Hello".into()),
        }
    }

    /// Reads one public message the way any guest does, with no identity.
    pub async fn public_node(&self, id: NodeId) -> Result<WireNode> {
        let fetch = async {
            let mut tls = self.dial().await?;
            let request = format!(
                "GET /v1/nodes/{} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                id.to_hex(),
                self.authority()
            );
            tls.write_all(request.as_bytes()).await?;
            let mut response = Vec::new();
            tls.take(MAX_RESPONSE).read_to_end(&mut response).await?;
            let body = ok_body(&response).ok_or("the Hub does not serve that message publicly")?;
            Ok(canonical_decode(body)?)
        };
        tokio::time::timeout(PATIENCE, fetch)
            .await
            .map_err(|_| "the Hub did not answer in time")?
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
        if tls.read_buf(&mut response).await? == 0 || response.len() > 8 * 1024 {
            return Err("the Hub sent no Hello nonce".into());
        }
        let Some(start) = body_start(&response) else {
            continue;
        };
        let body = ok_body(&response).ok_or("the Hub does not issue Hello nonces")?;
        if response.len() - start >= 64 {
            return Ok(passband_proto::decode_hex_into(std::str::from_utf8(body)?)?);
        }
    }
}

/// An admitted session.
pub struct Session {
    socket: WebSocketStream<Tls>,
}

impl Session {
    async fn send(&mut self, frames: &[Frame]) -> Result<()> {
        Ok(self
            .socket
            .send(Message::Binary(encode_batch(frames).into()))
            .await?)
    }

    async fn next(&mut self) -> Result<Vec<Frame>> {
        loop {
            match self.socket.next().await.ok_or("the Hub hung up")?? {
                Message::Binary(batch) => return Ok(decode_batch(&batch)?),
                Message::Close(_) => return Err("the Hub closed the session".into()),
                _ => {},
            }
        }
    }

    /// Submits `frames` and waits until the Hub has judged all of them.
    ///
    /// A Hub answers a frame only to refuse it. It reads the next message after it
    /// has finished this one, so a pong with no refusal before it means acceptance.
    ///
    /// # Errors
    /// The refusal's wire code, or a lost connection.
    pub async fn submit(&mut self, frames: &[Frame]) -> Result<()> {
        let judged = async {
            self.send(frames).await?;
            self.socket.send(Message::Ping("judged".into())).await?;
            loop {
                match self.socket.next().await.ok_or("the Hub hung up")?? {
                    Message::Pong(_) => return Ok(()),
                    Message::Binary(batch) => {
                        for frame in decode_batch(&batch)? {
                            if let Frame::Refusal(code) = frame {
                                return Err(format!("the Hub refused this: {}", code.code()).into());
                            }
                        }
                    },
                    Message::Close(_) => return Err("the Hub closed the session".into()),
                    _ => {},
                }
            }
        };
        tokio::time::timeout(PATIENCE, judged)
            .await
            .map_err(|_| "the Hub did not answer in time")?
    }
}
