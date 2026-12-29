// SPDX-License-Identifier: AGPL-3.0-only

//! The native apps' Hub connection (`passband_core::ffi::HubConnection`) against the real
//! listener (issue #137). `passband-core`'s `uniffi_bindings` test drives the same calls
//! from Swift.
//!
//! Needs `--features passband-core/uniffi`; `scripts/check-all.sh` runs it.

mod common;
mod live_hub;

use std::sync::Arc;

use common::seed::Identity;
use live_hub::{Hub, Signer, blocking, topic};
use passband_core::NodeSigner;
use passband_core::ffi::{
    FfiError, FfiPostTarget, FfiSigner, FfiVisibility, HubConnection, PassbandCore,
};
use passband_proto::{Capability, Signature, canonical_cbor};
use sqlx::PgPool;

/// What an app's keystore does.
struct Keystore(Signer);

impl FfiSigner for Keystore {
    fn author(&self) -> Vec<u8> {
        self.0.author().0.to_vec()
    }

    fn device_seq(&self) -> u32 {
        self.0.device_seq()
    }

    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        match self.0.sign(&message) {
            Ok(Signature::Ed25519(bytes)) => Ok(bytes.to_vec()),
            other => panic!("not an Ed25519 signature: {other:?}"),
        }
    }
}

/// An app: its engine and its connection.
fn app(
    hub: &Hub,
    who: &Identity,
    dir: &std::path::Path,
) -> (Arc<PassbandCore>, Arc<HubConnection>) {
    let signer = Arc::new(Keystore(Signer::of(who)));
    let path = dir.join(format!("{}.sqlite", who.id().to_hex()));
    let core = PassbandCore::open(path.to_str().unwrap().into(), signer.clone()).unwrap();
    let space = hub.space.0.to_vec();
    core.register_space(space.clone(), FfiVisibility::PublicSigned)
        .unwrap();
    let key_log = who.log().entries().iter().map(canonical_cbor).collect();
    let roots = Some(hub.ca.clone().into_bytes());
    let connection = HubConnection::new(hub.origin(), signer, key_log, vec![space], roots).unwrap();
    (core, connection)
}

#[sqlx::test(migrations = false)]
async fn two_native_clients_hold_a_conversation(pool: PgPool) {
    let hub = Hub::start_at(&pool, None).await;
    let (ana, ben) = (Identity::new(2), Identity::new(3));
    hub.admit(&ana, &[Capability::Post]).await;
    hub.admit(&ben, &[Capability::Post]).await;
    let dir = tempfile::tempdir().unwrap();
    let (a, a_hub) = app(&hub, &ana, dir.path());
    let (b, b_hub) = app(&hub, &ben, dir.path());
    let space = hub.space.0.to_vec();
    blocking(move || {
        let texts = |core: &PassbandCore| -> Vec<String> {
            let rows = core.timeline(space.clone()).unwrap();
            rows.into_iter().filter_map(|row| row.text).collect()
        };
        a.sync_with_hub(a_hub.clone()).unwrap();
        b.sync_with_hub(b_hub.clone()).unwrap();
        let general = topic(1).as_bytes().to_vec();
        let opening = FfiPostTarget::NewTopic {
            topic: general.clone(),
            slug: "general".into(),
        };
        let root = a
            .enqueue_text(space.clone(), vec![], "hello".into(), Some(opening), vec![])
            .unwrap();
        let sent = a.flush_outbox_to_hub(a_hub.clone()).unwrap();
        assert_eq!(sent.acked, std::slice::from_ref(&root.node_id));

        assert!(b_hub.wait_for_change(20_000));
        b.sync_with_hub(b_hub.clone()).unwrap();
        assert_eq!(texts(&b), ["hello"]);
        let there = Some(FfiPostTarget::Topic { topic: general });
        b.enqueue_text(
            space.clone(),
            vec![root.node_id],
            "hi".into(),
            there,
            vec![],
        )
        .unwrap();
        assert_eq!(b.flush_outbox_to_hub(b_hub).unwrap().acked.len(), 1);

        assert!(a_hub.wait_for_change(20_000));
        a.sync_with_hub(a_hub).unwrap();
        assert_eq!(texts(&a), ["hello", "hi"]);
    })
    .await;
}
