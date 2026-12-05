// SPDX-License-Identifier: AGPL-3.0-only

//! TCP/TLS 1.3 listener serving the HTTP routes (RFC 003 §2.1 fallback
//! listener). The QUIC/WebTransport listener and the WS frame session are
//! not implemented yet; both will reuse [`crate::tls::server_config`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::LazyConfigAcceptor;

use crate::http::{HttpState, router};
use crate::source_git::SourceMirror;
use crate::store::HubStore;
use crate::tls::HubTls;
use crate::version::BuildInfo;

/// Listener configuration. Everything is passed in; nothing is read from
/// process globals, so tests can run several Hubs side by side.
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
}

pub struct HubServer {
    store: HubStore,
    tls: HubTls,
    cfg: ServerConfig,
}

/// A bound, not yet running, listener.
pub struct BoundHub {
    listener: TcpListener,
    tls: Arc<HubTls>,
    app: axum::Router,
    slots: Arc<Semaphore>,
    handshake_timeout: Duration,
}

impl HubServer {
    #[must_use]
    pub fn new(store: HubStore, tls: HubTls, cfg: ServerConfig) -> Self {
        Self { store, tls, cfg }
    }

    /// Binds the TCP listener (use port 0 in tests, then read `local_addr`).
    pub async fn bind(self, addr: SocketAddr) -> Result<BoundHub, HubError> {
        Ok(BoundHub {
            listener: TcpListener::bind(addr).await?,
            tls: Arc::new(self.tls),
            slots: Arc::new(Semaphore::new(self.cfg.max_connections.max(1))),
            handshake_timeout: self.cfg.handshake_timeout,
            app: router(HttpState {
                store: self.store,
                build: self.cfg.build,
                source: self.cfg.source,
            }),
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

    /// Accept loop. A failed handshake (for example a TLS 1.2-only client)
    /// closes that connection only.
    pub async fn run(self) -> Result<(), HubError> {
        loop {
            // Wait for a free slot before accepting, so excess peers queue
            // in the kernel backlog instead of costing a task each.
            let slot = self
                .slots
                .clone()
                .acquire_owned()
                .await
                .expect("semaphore is never closed");
            let (tcp, _peer) = self.listener.accept().await?;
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
                let service = TowerToHyperService::new(app);
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    }
}
