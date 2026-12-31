// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]

//! A real Hub on a real listener, reached through a relay the test can cut, so a lost
//! acknowledgement is a lost packet and not a mock.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::common::seed::{GovernanceSeed, Identity, governance_seed_at};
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
    Signature, SignedRecord, SpaceId, TopicId,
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
    genesis: GovernanceSeed,
    addr: SocketAddr,
    pub ca: String,
    pub link: watch::Sender<Link>,
}

impl Hub {
    /// A Hub whose clock stands still at [`NOW`], hosting a Space whose genesis
    /// names this Hub's own origin (`https://localhost:<relay port>`).
    pub async fn start(pool: &PgPool) -> Self {
        Self::start_at(pool, Some(NOW)).await
    }

    /// A Hub at a fixed time, or on the system clock.
    pub async fn start_at(pool: &PgPool, now_ms: Option<i64>) -> Self {
        let store = HubStore::new(pool.clone());
        store.migrate().await.unwrap();
        let steward = Identity::new(1);
        Self::host(store, steward, now_ms).await
    }

    /// A second Hub in its own database, hosting the same Space (`genesis`)
    /// from its signed bytes. Its origin is a different address, so a
    /// successor governance head can name it without naming the founding Hub.
    ///
    /// This is the Hub a failover promotes: separate database, separate
    /// listener, its own origin. `genesis` is the same signed anchor, so the
    /// Space id matches the founder's Hub.
    pub async fn second(pool: &PgPool, genesis: &GovernanceSeed, now_ms: Option<i64>) -> Self {
        let store = HubStore::new(pool.clone());
        store.migrate().await.unwrap();
        let steward = Identity::new(1);
        let (addr, ca, link) = bind(store.clone(), now_ms).await;
        let space = register_bundle(&store, &steward, genesis).await;
        Self {
            store,
            space,
            steward,
            genesis: genesis.clone(),
            addr,
            ca,
            link,
        }
    }

    /// The signed genesis this Hub registered, exactly as `space register`
    /// received it.
    #[must_use]
    pub fn genesis(&self) -> &GovernanceSeed {
        &self.genesis
    }

    /// Binds a listener, registers the steward's fresh Space naming it as the
    /// Active Hub, and returns the Hub over both.
    async fn host(store: HubStore, steward: Identity, now_ms: Option<i64>) -> Self {
        let (addr, ca, link) = bind(store.clone(), now_ms).await;
        let origin = format!("https://localhost:{}", addr.port());
        let genesis = governance_seed_at(&steward, &origin);
        let space = register_bundle(&store, &steward, &genesis).await;
        Self {
            store,
            space,
            steward,
            genesis,
            addr,
            ca,
            link,
        }
    }

    /// Stores `who`'s key log and, with `caps`, a grant from the steward.
    pub async fn admit(&self, who: &Identity, caps: &[Capability]) {
        self.admit_windowed(who, caps, crate::common::T0 + 200, None)
            .await;
    }

    /// Stores `who`'s key log and appends a steward grant with an explicit
    /// window, so a test can place the grant's issue or expiry against a
    /// frame's timestamp (#241).
    pub async fn admit_windowed(
        &self,
        who: &Identity,
        caps: &[Capability],
        issued_at_ms: i64,
        expires_at_ms: Option<i64>,
    ) {
        self.store
            .store_key_log(&who.state, who.log())
            .await
            .unwrap();
        if !caps.is_empty() {
            let grant = grant_windowed(
                &self.steward,
                self.space,
                who.id(),
                caps,
                issued_at_ms,
                expires_at_ms,
            );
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

/// A second, empty PostgreSQL database in the same cluster as `base`, for a
/// Hub that must not share the first one's tables. Returns the pool over it
/// and its name (for the caller to drop).
///
/// `#[sqlx::test]` gives one database per test; a failover test needs two Hub
/// databases, so the second is created here and dropped by the test.
pub async fn scratch_pool(base: &PgPool, label: &str) -> (PgPool, String) {
    use sqlx::Connection as _;
    use sqlx::postgres::PgPoolOptions;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("pb_{label}_{}_{stamp}", std::process::id());
    let options = base.connect_options();
    let mut conn = sqlx::PgConnection::connect_with(options.as_ref())
        .await
        .expect("connect to the test database");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
        .execute(&mut conn)
        .await
        .expect("create the second Hub database");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(options.as_ref().clone().database(&name))
        .await
        .expect("connect to the second Hub database");
    (pool, name)
}

/// Drops a database [`scratch_pool`] created. Best effort: the test is already
/// over, and a leftover empty database is harmless.
pub async fn drop_scratch_pool(base: &PgPool, name: &str) {
    use sqlx::Connection as _;

    let options = base.connect_options();
    let Ok(mut conn) = sqlx::PgConnection::connect_with(options.as_ref()).await else {
        return;
    };
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
    )))
    .execute(&mut conn)
    .await;
}

/// Binds a Hub over `store`, starts its relay, and returns the address clients
/// reach, its PEM certificate, and the relay's link state.
async fn bind(store: HubStore, now_ms: Option<i64>) -> (SocketAddr, String, watch::Sender<Link>) {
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
    let bound = HubServer::new(store, tls, config)
        .with_live(live)
        .bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let hub = bound.local_addr().unwrap();
    tokio::spawn(bound.run());

    let (link, state) = watch::channel(Link::Up);
    let addr = relay(hub, state).await;
    (addr, made.cert.pem(), link)
}

/// Registers the Space `steward` founds with `genesis`'s signed bytes, exactly as
/// `passband-hub space register` does.
async fn register_bundle(
    store: &HubStore,
    steward: &Identity,
    genesis: &GovernanceSeed,
) -> SpaceId {
    let bundle = ImportSeed {
        key_logs: vec![steward.log().clone()],
        governance_nodes: genesis.nodes.clone(),
        nodes: vec![],
        naming_ops: vec![],
        records: genesis.approvals.clone(),
        blobs: vec![],
    };
    register_space(store, &bundle, || EPOCH)
        .await
        .unwrap()
        .space
}

/// Registers the Space `steward` founds, with the fixture's default Active Hub.
pub async fn register(store: &HubStore, steward: &Identity) -> SpaceId {
    let genesis = crate::common::seed::governance_seed(steward);
    register_bundle(store, steward, &genesis).await
}

fn grant(
    steward: &Identity,
    space: SpaceId,
    subject: PrincipalId,
    caps: &[Capability],
) -> CapabilityGrant {
    grant_windowed(steward, space, subject, caps, crate::common::T0 + 200, None)
}

fn grant_windowed(
    steward: &Identity,
    space: SpaceId,
    subject: PrincipalId,
    caps: &[Capability],
    issued_at_ms: i64,
    expires_at_ms: Option<i64>,
) -> CapabilityGrant {
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject,
        scope: CapabilityScope::Space { id: space },
        capabilities: caps.iter().copied().collect(),
        issued_by: steward.id(),
        issuer_device_seq: crate::common::DEVICE_SEQ,
        issued_at_ms,
        expires_at_ms,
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
