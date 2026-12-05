// SPDX-License-Identifier: AGPL-3.0-only

//! TCP/TLS 1.3 listener for the HTTP routes and the WebSocket frame fallback
//! (RFC 003 §2.1). QUIC/WebTransport is [`crate::quic`] + [`crate::webtransport`].
//!
//! The TLS config is chosen per handshake from the ClientHello
//! ([`HubTls::config_for`]), so a client that offers `X25519MLKEM768` gets a
//! hybrid-only config even when it sent only a classical key share first. That is
//! this listener's job alone, which is why the ClientHello inspection lives here
//! and not in the router.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::LazyConfigAcceptor;

use crate::http::{HttpState, router};
use crate::hub::LiveHub;
use crate::source_git::SourceMirror;
use crate::store::HubStore;
use crate::tls::HubTls;
use crate::version::BuildInfo;
use crate::ws::{exporter_for, router as ws_router};

/// Listener configuration. Everything is passed in; nothing is read from process
/// globals, so tests can run several Hubs side by side.
#[derive(Clone)]
pub struct ServerConfig {
    pub build: BuildInfo,
    pub source: Option<SourceMirror>,
    /// Concurrent connections, including ones still handshaking.
    pub max_connections: usize,
    /// A peer that has not finished the TLS handshake by then is dropped.
    pub handshake_timeout: Duration,
}

impl ServerConfig {
    /// Defaults for everything but the build identity and source mirror.
    #[must_use]
    pub fn new(build: BuildInfo, source: Option<SourceMirror>) -> Self {
        Self {
            build,
            source,
            max_connections: 4096,
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HubError {
    #[error("listener I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error("invalid MLS delivery frame: {0}")]
    InvalidMlsFrame(&'static str),
    #[error("MLS KeyPackage device is not authorized")]
    KeyPackageDevice(#[source] passband_crypto::CryptoError),
}

pub struct HubServer {
    store: HubStore,
    tls: HubTls,
    cfg: ServerConfig,
    live: Option<LiveHub>,
}

/// A bound, not yet running, listener.
pub struct BoundHub {
    listener: TcpListener,
    tls: Arc<HubTls>,
    app: Router,
    slots: Arc<Semaphore>,
    handshake_timeout: Duration,
}

impl HubServer {
    /// An HTTP-only Hub: no live frame sessions.
    #[must_use]
    pub fn new(store: HubStore, tls: HubTls, cfg: ServerConfig) -> Self {
        Self {
            store,
            tls,
            cfg,
            live: None,
        }
    }

    /// A Hub that also serves live frame sessions on `/v1/frames`.
    #[must_use]
    pub fn with_live(mut self, live: LiveHub) -> Self {
        self.live = Some(live);
        self
    }

    /// Binds the TCP listener (use port 0 in tests, then read `local_addr`).
    pub async fn bind(self, addr: SocketAddr) -> Result<BoundHub, HubError> {
        let state = HttpState {
            store: self.store,
            build: self.cfg.build,
            source: self.cfg.source,
        };
        let app = match self.live {
            Some(live) => router(state).merge(ws_router(live)),
            None => router(state),
        };
        Ok(BoundHub {
            listener: TcpListener::bind(addr).await?,
            tls: Arc::new(self.tls),
            slots: Arc::new(Semaphore::new(self.cfg.max_connections.max(1))),
            handshake_timeout: self.cfg.handshake_timeout,
            app,
        })
    }

    /// Binds and serves until the task is dropped.
    pub async fn serve(self, addr: SocketAddr) -> Result<(), HubError> {
        self.bind(addr).await?.run().await
    }
}

impl BoundHub {
    pub fn local_addr(&self) -> Result<SocketAddr, HubError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept loop. A failed handshake (for example a TLS 1.2-only client) closes
    /// that connection only.
    pub async fn run(self) -> Result<(), HubError> {
        loop {
            // Wait for a free slot before accepting, so excess peers queue in the
            // kernel backlog instead of costing a task each.
            let slot = self
                .slots
                .clone()
                .acquire_owned()
                .await
                .expect("semaphore is never closed");
            let (tcp, peer) = self.listener.accept().await?;
            let tls = self.tls.clone();
            let app = self.app.clone();
            let deadline = self.handshake_timeout;
            tokio::spawn(async move {
                let _slot = slot;
                let handshake = async {
                    let lazy = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp);
                    let start = lazy.await.ok()?;
                    let config = tls.config_for(&start.client_hello());
                    start.into_stream(config).await.ok()
                };
                let Ok(Some(tls)) = tokio::time::timeout(deadline, handshake).await else {
                    return;
                };
                // `REQ-SYN-08` needs the connection's TLS exporter, and the
                // handshake object is the only place it exists. Deriving it here
                // and carrying it in a request extension keeps it out of the
                // router's state and out of every HTTP route that does not need
                // it, and means a handler cannot accidentally recompute it.
                let meta = crate::ws::ConnectionMeta {
                    peer,
                    exporter: exporter_for(&tls),
                };
                let service = TowerToHyperService::new(
                    app.layer(
                        tower::ServiceBuilder::new()
                            .layer(axum::Extension(ConnectInfo(peer)))
                            .layer(axum::Extension(meta)),
                    ),
                );
                // `serve_connection` alone cannot upgrade: axum's
                // `WebSocketUpgrade` answers with a `101`/`200 CONNECT` whose body
                // is taken over by hyper's upgrade machinery, and hyper-util only
                // wires that up in `serve_connection_with_upgrades`. With the
                // plain call `/v1/frames` returns a response no client can turn
                // into a WebSocket, which is exactly the fallback transport
                // RFC 003 §2.1 requires.
                let mut builder = auto::Builder::new(TokioExecutor::new());
                // RFC 8441 extended CONNECT is opt-in in hyper's h2 server, and
                // without it HTTP/2 WebSocket (the other half of the fallback)
                // is refused at the protocol level.
                builder.http2().enable_connect_protocol();
                let _ = builder
                    .serve_connection_with_upgrades(TokioIo::new(tls), service)
                    .await;
            });
        }
    }
}
