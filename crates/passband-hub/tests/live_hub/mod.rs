// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]

//! A real Hub on a real listener, reached through a relay the test can cut, so a lost
//! acknowledgement is a lost packet and not a mock.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::common::seed::{GovernanceSeed, Identity, governance_seed};
use ed25519_consensus::SigningKey;
use passband_core::NodeSigner;
use passband_core::net::HubConfig;
use passband_hub::bootstrap::register_space;
use passband_hub::fanout::Fanout;
use passband_hub::hub::{LiveConfig, LiveHub};
use passband_hub::server::{HubServer, ServerConfig};
use passband_hub::store::HubStore;
use passband_hub::tls::{HubTls, KeyExchangePolicy};
use passband_hub::version::BuildInfo;
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, DeviceCert, GrantId, ImportSeed, PrincipalId,
    Signature, SignedObject, SignedRecord, SpaceId, TopicId,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

pub const NOW: i64 = crate::common::T0 + 60_000;
const EPOCH: u64 = 7;

/// What the relay does with bytes between a client and the Hub.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Link {
    Up,
    /// The client's bytes arrive and the Hub's answers do not.
    Deaf,
    /// Existing connections drop and new ones are refused.
    Down,
}

/// A running Hub, reached through a relay.
pub struct Hub {
    pub store: HubStore,
    pub space: SpaceId,
    steward: Identity,
    addr: SocketAddr,
    pub ca: String,
    pub link: watch::Sender<Link>,
}

impl Hub {
    /// A Hub whose clock stands still at [`NOW`].
    pub async fn start(pool: &PgPool) -> Self {
        Self::start_at(pool, Some(NOW)).await
    }

    /// A Hub at a fixed time, or on the system clock.
    pub async fn start_at(pool: &PgPool, now_ms: Option<i64>) -> Self {
        let store = HubStore::new(pool.clone());
        store.migrate().await.unwrap();
        let steward = Identity::new(1);
        let space = register(&store, &steward).await;

        let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(made.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
        let live = LiveHub::from_store(
            store.clone(),
            Fanout::default(),
            LiveConfig {
                now_ms,
                ..LiveConfig::default()
            },
        );
        let tls = HubTls::new(vec![der], key, KeyExchangePolicy::RequireHybrid).unwrap();
        let config = ServerConfig::new(BuildInfo::current(), None);
        let bound = HubServer::new(store.clone(), tls, config)
            .with_live(live)
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let hub = bound.local_addr().unwrap();
        tokio::spawn(bound.run());

        let (link, state) = watch::channel(Link::Up);
        let addr = relay(hub, state).await;
        Self {
            store,
            space,
            steward,
            addr,
            ca: made.cert.pem(),
            link,
        }
    }

    /// Stores `who`'s key log and, with `caps`, a grant from the steward.
    pub async fn admit(&self, who: &Identity, caps: &[Capability]) {
        self.store
            .store_key_log(&who.state, who.log())
            .await
            .unwrap();
        if !caps.is_empty() {
            let grant = grant(&self.steward, self.space, who.id(), caps);
            self.store
                .append_record(self.space, &SignedRecord::CapabilityGrant { grant })
                .await
                .unwrap();
        }
    }

    pub fn origin(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    pub fn config(&self, who: &Identity, spaces: Vec<SpaceId>) -> HubConfig {
        HubConfig {
            origin: self.origin(),
            device_cert: cert(who),
            signer: Arc::new(Signer::of(who)),
            spaces,
            roots: Some(self.ca.clone().into_bytes()),
        }
    }

    pub async fn seq(&self) -> u64 {
        self.store.space_cursor(self.space).await.unwrap().seq
    }
}

/// Registers the Space `steward` founds, exactly as `passband-hub space register` does.
pub async fn register(store: &HubStore, steward: &Identity) -> SpaceId {
    let GovernanceSeed {
        nodes, approvals, ..
    } = governance_seed(steward);
    let bundle = ImportSeed {
        key_logs: vec![steward.log().clone()],
        governance_nodes: nodes,
        nodes: vec![],
        naming_ops: vec![],
        records: approvals,
        blobs: vec![],
    };
    register_space(store, &bundle, || EPOCH)
        .await
        .unwrap()
        .space
}

fn grant(
    steward: &Identity,
    space: SpaceId,
    subject: PrincipalId,
    caps: &[Capability],
) -> CapabilityGrant {
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject,
        scope: CapabilityScope::Space { id: space },
        capabilities: caps.iter().copied().collect(),
        issued_by: steward.id(),
        issuer_device_seq: crate::common::DEVICE_SEQ,
        issued_at_ms: crate::common::T0 + 200,
        expires_at_ms: None,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = crate::common::sign(&steward.device, &grant);
    grant
}

pub fn cert(who: &Identity) -> DeviceCert {
    who.state
        .device(crate::common::DEVICE_SEQ)
        .unwrap()
        .cert()
        .clone()
}

/// Forwards TCP bytes until the test says otherwise. TLS passes through untouched.
async fn relay(hub: SocketAddr, state: watch::Receiver<Link>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            if *state.borrow() == Link::Down {
                continue;
            }
            tokio::spawn(forward(client, hub, state.clone()));
        }
    });
    addr
}

async fn forward(client: tokio::net::TcpStream, hub: SocketAddr, mut state: watch::Receiver<Link>) {
    let (mut from_client, mut to_client) = client.into_split();
    let hub = tokio::net::TcpStream::connect(hub).await.unwrap();
    let (mut from_hub, mut to_hub) = hub.into_split();
    let deaf = state.clone();
    let up = async move {
        tokio::io::copy(&mut from_client, &mut to_hub)
            .await
            .map(drop)
    };
    let down = async move {
        let mut bytes = [0; 16 * 1024];
        loop {
            let read = from_hub.read(&mut bytes).await?;
            if read == 0 {
                return Ok(());
            }
            if *deaf.borrow() == Link::Up {
                to_client.write_all(&bytes[..read]).await?;
            }
        }
    };
    let _: std::io::Result<()> = tokio::select! {
        result = up => result,
        result = down => result,
        _ = state.wait_for(|link| *link == Link::Down) => Ok(()),
    };
}

pub struct Signer {
    author: PrincipalId,
    device: SigningKey,
}

impl Signer {
    pub fn of(who: &Identity) -> Self {
        Self {
            author: who.id(),
            device: who.device.clone(),
        }
    }
}

impl NodeSigner for Signer {
    fn author(&self) -> PrincipalId {
        self.author
    }

    fn device_seq(&self) -> u32 {
        crate::common::DEVICE_SEQ
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, String> {
        Ok(Signature::Ed25519(self.device.sign(message).to_bytes()))
    }
}

pub fn topic(n: u8) -> TopicId {
    TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x71, 0, 0x90, 0, 0, 0, 0, 0, 0, n])
}

/// Runs blocking client code off the runtime the Hub is on.
pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.unwrap()
}
