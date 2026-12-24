// SPDX-License-Identifier: AGPL-3.0-only

use std::{collections::BTreeMap, num::NonZeroU32, time::Duration};

use bytes::Bytes;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Generate},
};
use futures_util::TryStreamExt;
use minicbor::bytes::ByteArray;
use object_store::{ObjectStore, ObjectStoreExt, path::Path};
use passband_crypto::{
    Ciphersuite, DeviceCert, DeviceIdentity, DeviceRecord, DeviceResolver, Group,
    HistoryRecipientKey, HistoryRequest, KeyPackage, LeafIdentity, MlsGroupConfig, NodeVerifier,
    PendingJoin, RoomPolicy, RoomSecurityMode, SealedHistoryBundle, SignedObject, SinceSpec,
    add_member, approve_history_request, create_group, decrypt, encrypt, join_group,
    new_key_package, open_history_bundle, seal_history_bundle,
};
use passband_hub::{
    blobs::{
        BlobError, BlobHash, BlobStore, EncryptedBlobs, HistoryBlobs, LocalBlobStore, S3BlobStore,
    },
    mls::{EncodedCommit, EncodedKeyPackage, MlsService},
    server::HubError,
    store::{HubStore, SignatureVerifier, StoreError, VerifiedNode},
};
use passband_proto::{
    BlobRef, MessagePayload, Node, NodeKind, NodePayload, PROTOCOL_VERSION, PrincipalId, Signature,
    SpaceId, SpaceVisibility, WireNode, canonical_cbor, encode_hex, wire_node,
};
use sqlx::PgPool;

mod s3_fixture;

const SPACE: SpaceId = SpaceId([0x5a; 32]);
const OTHER: SpaceId = SpaceId([0x76; 32]);
const PUBLIC: SpaceId = SpaceId([0x42; 32]);
const NOW: i64 = 1_760_000_000_000;
const CONFIG: MlsGroupConfig = MlsGroupConfig {
    space_id: SPACE,
    ciphersuite: Ciphersuite::XWingChaCha20Poly1305Sha256Ed25519,
    room_policy: RoomPolicy::AnyMember,
    security_mode: RoomSecurityMode::VerifiableAuthorship,
};

#[derive(Default)]
struct Devices(BTreeMap<(PrincipalId, u32), DeviceRecord>);
impl DeviceResolver for Devices {
    fn device(&self, principal: &PrincipalId, seq: u32) -> Option<DeviceRecord> {
        self.0.get(&(*principal, seq)).cloned()
    }
}

impl SignatureVerifier for Devices {
    fn verify(
        &self,
        principal: PrincipalId,
        seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool {
        let Some(device) = self.device(&principal, seq) else {
            return false;
        };
        let Ok(key) = ed25519_consensus::VerificationKey::try_from(device.signer.ed25519) else {
            return false;
        };
        let Signature::Ed25519(signature) = signature else {
            return false;
        };
        key.verify(&(*signature).into(), &[context, digest].concat())
            .is_ok()
    }
}

fn device(n: u8, devices: &mut Devices) -> DeviceIdentity {
    let seed = [n; 32];
    let cert = DeviceCert {
        principal: PrincipalId([n; 32]),
        device_seq: 1,
        device_ed25519: ByteArray::from(
            ed25519_consensus::SigningKey::from(seed)
                .verification_key()
                .to_bytes(),
        ),
        device_ml_dsa_65: None,
        expires_at_ms: 9_000_000_000_000,
    };
    devices.0.insert(
        (cert.principal, cert.device_seq),
        DeviceRecord::from_cert(&cert),
    );
    DeviceIdentity::new(cert, seed).unwrap()
}

fn package(identity: &DeviceIdentity, devices: &Devices) -> (EncodedKeyPackage, PendingJoin) {
    let (bytes, pending) = new_key_package(identity).unwrap();
    let leaf = LeafIdentity {
        principal: identity.principal(),
        device_seq: identity.cert().device_seq,
    };
    (
        EncodedKeyPackage::verify(bytes, leaf, devices, NOW).unwrap(),
        pending,
    )
}

async fn services(pool: &PgPool) -> (HubStore, MlsService) {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    store
        .create_space(SPACE, SpaceVisibility::E2eePrivate, 781)
        .await
        .unwrap();
    store
        .create_space(OTHER, SpaceVisibility::E2eePrivate, 975)
        .await
        .unwrap();
    (store.clone(), MlsService::new(store))
}

#[sqlx::test(migrations = false)]
async fn key_packages_are_issued_once_across_concurrent_fetch_and_republish(pool: PgPool) {
    let (_, ds) = services(&pool).await;
    let mut devices = Devices::default();
    let bob = device(77, &mut devices);
    let (kp, _) = package(&bob, &devices);
    let first = ds.publish_key_package(SPACE, kp.clone()).await.unwrap();
    assert!(
        fetch(&ds, OTHER, &bob, &devices, 1)
            .await
            .unwrap()
            .is_empty()
    );
    let (a, b) = tokio::join!(
        fetch(&ds, SPACE, &bob, &devices, 1),
        fetch(&ds, SPACE, &bob, &devices, 1)
    );
    let received = [a.unwrap(), b.unwrap()].concat();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].bytes(), kp.bytes());
    assert_eq!(
        ds.publish_key_package(SPACE, kp.clone()).await.unwrap(),
        first
    );
    assert!(matches!(
        ds.publish_key_package(OTHER, kp).await,
        Err(HubError::Store(StoreError::KeyPackageScopeConflict))
    ));
    assert!(
        fetch(&ds, SPACE, &bob, &devices, 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        fetch(&ds, OTHER, &bob, &devices, 1)
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrations = false)]
async fn concurrent_real_commits_choose_one_welcome_and_leave_no_gap(pool: PgPool) {
    let (store, ds) = services(&pool).await;
    let mut devices = Devices::default();
    let alice = device(71, &mut devices);
    let bob = device(72, &mut devices);
    let carol = device(73, &mut devices);
    let dave = device(74, &mut devices);
    let mut a = create_group(&CONFIG, &alice).unwrap();
    let mut b = join(&ds, &devices, &mut a, &bob, (1, 1)).await;
    let (carol, _) = new_key_package(&carol).unwrap();
    let (dave, _) = new_key_package(&dave).unwrap();
    let carol = KeyPackage::verify(&carol, &devices, NOW).unwrap();
    let dave = KeyPackage::verify(&dave, &devices, NOW).unwrap();
    let (a_commit, a_welcome) = add_member(&mut a, &carol).unwrap();
    let (b_commit, b_welcome) = add_member(&mut b, &dave).unwrap();
    let by_a = EncodedCommit {
        commit: a_commit,
        welcome: Some(a_welcome),
    };
    let by_b = EncodedCommit {
        commit: b_commit,
        welcome: Some(b_welcome),
    };
    let (left, right) = tokio::join!(
        ds.submit_commit(SPACE, by_a.clone()),
        ds.submit_commit(SPACE, by_b.clone())
    );
    let (winner, losing_package) = match (left, right) {
        (
            Ok((2, 2)),
            Err(HubError::Store(StoreError::MlsEpoch {
                expected: 3,
                got: 2,
            })),
        ) => {
            a.commit_accepted().unwrap();
            b.process_commit(&by_a.commit, &devices, NOW).unwrap();
            (&by_a, dave)
        },
        (
            Err(HubError::Store(StoreError::MlsEpoch {
                expected: 3,
                got: 2,
            })),
            Ok((2, 2)),
        ) => {
            b.commit_accepted().unwrap();
            a.process_commit(&by_b.commit, &devices, NOW).unwrap();
            (&by_b, carol)
        },
        other => panic!("expected exactly one winner and one epoch conflict: {other:?}"),
    };
    let (commit, welcome) = add_member(&mut a, &losing_package).unwrap();
    assert_eq!(
        ds.submit_commit(
            SPACE,
            EncodedCommit {
                commit,
                welcome: Some(welcome)
            }
        )
        .await
        .unwrap(),
        (3, 3)
    );
    assert_eq!(
        ds.submit_commit(SPACE, winner.clone()).await.unwrap(),
        (2, 2)
    );
    let suffix = ds.fetch_commits(SPACE, 1).await.unwrap();
    assert_eq!(
        suffix
            .iter()
            .map(|c| (c.seq, c.commit.epoch))
            .collect::<Vec<_>>(),
        [(2, 1), (3, 2)]
    );
    assert_eq!(&suffix[0].commit, &winner.commit);
    assert_eq!(&suffix[0].welcome, &winner.welcome);
    assert!(ds.fetch_commits(OTHER, 0).await.unwrap().is_empty());
    assert_eq!(store.space_cursor(SPACE).await.unwrap().seq, 3);
    assert_eq!(store.space_cursor(SPACE).await.unwrap().epoch, 781);
}

async fn join(
    ds: &MlsService,
    devices: &Devices,
    inviter: &mut Group,
    invitee: &DeviceIdentity,
    ack: (u64, u64),
) -> Group {
    let (kp, pending) = package(invitee, devices);
    ds.publish_key_package(SPACE, kp).await.unwrap();
    let published = fetch(ds, SPACE, invitee, devices, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let kp = KeyPackage::verify(published.bytes(), devices, NOW).unwrap();
    let (commit, welcome) = add_member(inviter, &kp).unwrap();
    assert_eq!(
        ds.submit_commit(
            SPACE,
            EncodedCommit {
                commit,
                welcome: Some(welcome)
            }
        )
        .await
        .unwrap(),
        ack
    );
    assert_eq!(inviter.commit_accepted().unwrap(), ack.1);
    let stored = ds
        .fetch_commits(SPACE, ack.0 - 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    join_group(pending, &stored.welcome.unwrap(), &CONFIG, devices, NOW).unwrap()
}

#[sqlx::test(migrations = false)]
async fn only_a_signed_unexpired_last_resort_is_reusable(pool: PgPool) {
    use openmls::prelude::{Capabilities, ExtensionType, KeyPackage as RawKeyPackage};
    use passband_crypto::{KeyPackageBytes, PassbandProvider};
    use tls_codec::Serialize;

    let (_, ds) = services(&pool).await;
    let mut devices = Devices::default();
    let bob = device(76, &mut devices);
    let carol = device(77, &mut devices);
    let provider = PassbandProvider::default();
    let (signer, credential) = raw_identity(&bob, [76; 32]);
    let kp = RawKeyPackage::builder()
        .mark_as_last_resort()
        .leaf_node_capabilities(Capabilities::new(
            None,
            // openmls 0.10 treats `None` as an empty list and requires the
            // leaf's own ciphersuite and credential type to be listed
            // (valn0113).
            Some(&[SUITE]),
            Some(&[ExtensionType::LastResort]),
            None,
            Some(&[openmls::prelude::CredentialType::Basic]),
        ))
        .build(SUITE, &provider, &signer, credential)
        .unwrap();
    let bytes = KeyPackageBytes(kp.key_package().tls_serialize_detached().unwrap());
    assert!(matches!(
        EncodedKeyPackage::verify(bytes.clone(), leaf(&carol), &devices, NOW),
        Err(HubError::InvalidMlsFrame("KeyPackage publisher"))
    ));
    let mut damaged = bytes.clone();
    *damaged.0.last_mut().unwrap() ^= 1;
    assert!(matches!(
        EncodedKeyPackage::verify(damaged, leaf(&bob), &devices, NOW),
        Err(HubError::InvalidMlsFrame("KeyPackage verification"))
    ));
    let last = EncodedKeyPackage::verify(bytes, leaf(&bob), &devices, NOW).unwrap();
    assert!(last.is_last_resort());
    let last_ref = ds.publish_key_package(SPACE, last.clone()).await.unwrap();
    let (fresh, _) = package(&bob, &devices);
    ds.publish_key_package(SPACE, fresh.clone()).await.unwrap();
    assert!(
        fetch(&ds, SPACE, &bob, &devices, 0)
            .await
            .unwrap()
            .is_empty()
    );
    let (carol_fresh, _) = package(&carol, &devices);
    ds.publish_key_package(SPACE, carol_fresh.clone())
        .await
        .unwrap();
    let first = fetch(&ds, SPACE, &bob, &devices, 10).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].bytes(), fresh.bytes());
    for _ in 0..2 {
        // Carol still has a fresh package, but it cannot affect Bob's queue.
        let fallback = fetch(&ds, SPACE, &bob, &devices, 10).await.unwrap();
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].bytes(), last.bytes());
    }
    sqlx::query(
        "UPDATE mls_key_packages SET expires_at = statement_timestamp() WHERE package_ref = $1",
    )
    .bind(last_ref.0.as_slice())
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        fetch(&ds, SPACE, &bob, &devices, 1)
            .await
            .unwrap()
            .is_empty()
    );
    let record = devices
        .0
        .get_mut(&(carol.principal(), carol.cert().device_seq))
        .unwrap();
    record.revoked_at_ms = Some(NOW - 1);
    assert!(matches!(
        fetch(&ds, SPACE, &carol, &devices, 1).await,
        Err(HubError::KeyPackageDevice(_))
    ));
    // Model a separate branch with an authorized view: denial did not spend
    // Carol's package, nor did any of the targeted fetches above.
    devices
        .0
        .get_mut(&(carol.principal(), carol.cert().device_seq))
        .unwrap()
        .revoked_at_ms = None;
    let remaining = fetch(&ds, SPACE, &carol, &devices, 1).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].bytes(), carol_fresh.bytes());
}

#[sqlx::test(migrations = false)]
async fn refuses_clear_aad_and_mislabeled_private_frames_before_persistence(pool: PgPool) {
    use openmls::prelude::{
        GroupId, MlsGroup, MlsGroupCreateConfig, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
    };
    use passband_crypto::{CiphertextEnvelope, Commit, PassbandProvider};
    use tls_codec::Serialize;

    let (store, ds) = services(&pool).await;
    let mut devices = Devices::default();
    let bob = device(72, &mut devices);
    let provider = PassbandProvider::default();
    let (signer, credential) = raw_identity(&bob, [72; 32]);
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut group = MlsGroup::new_with_group_id(
        &provider,
        &signer,
        &config,
        GroupId::from_slice(SPACE.as_bytes()),
        credential,
    )
    .unwrap();
    group.set_aad(b"clear private metadata".to_vec());
    let ciphertext_bytes = group
        .create_message(&provider, &signer, b"encrypted payload")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let envelope = CiphertextEnvelope {
        space_id: SPACE,
        epoch: 0,
        topic_id: None,
        sequence_no: None,
        ciphertext_bytes,
    };
    assert!(matches!(
        ds.submit_message(envelope.clone(), leaf(&bob), [1; 16])
            .await,
        Err(HubError::InvalidMlsFrame(
            "PrivateMessage group, epoch, type or clear AAD"
        ))
    ));

    // OpenMLS resets clear AAD after each operation, so only the labels differ.
    let ciphertext_bytes = group
        .create_message(&provider, &signer, b"encrypted payload")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let valid = CiphertextEnvelope {
        ciphertext_bytes,
        ..envelope
    };
    let wrong_space = CiphertextEnvelope {
        space_id: OTHER,
        ..valid.clone()
    };
    let wrong_epoch = CiphertextEnvelope {
        epoch: 1,
        ..valid.clone()
    };
    for wrong in [wrong_space, wrong_epoch] {
        assert!(matches!(
            ds.submit_message(wrong, leaf(&bob), [1; 16]).await,
            Err(HubError::InvalidMlsFrame(
                "PrivateMessage group, epoch, type or clear AAD"
            ))
        ));
    }
    let oversized = CiphertextEnvelope {
        ciphertext_bytes: vec![0; passband_proto::MAX_FRAME_BYTES + 1],
        ..valid.clone()
    };
    assert!(matches!(
        ds.submit_message(oversized, leaf(&bob), [1; 16]).await,
        Err(HubError::InvalidMlsFrame(
            "delivery frame exceeds size limit"
        ))
    ));
    let wrong_kind = EncodedCommit {
        commit: Commit {
            space_id: SPACE,
            epoch: 0,
            bytes: valid.ciphertext_bytes.clone(),
        },
        welcome: None,
    };
    assert!(matches!(
        ds.submit_commit(SPACE, wrong_kind).await,
        Err(HubError::InvalidMlsFrame(
            "PrivateMessage group, epoch, type or clear AAD"
        ))
    ));
    assert_eq!(store.space_cursor(SPACE).await.unwrap().seq, 0);
    assert_eq!(store.space_cursor(OTHER).await.unwrap().seq, 0);
    assert_eq!(
        ds.submit_message(valid, leaf(&bob), [1; 16])
            .await
            .unwrap()
            .seq,
        1
    );
}

const SUITE: openmls::prelude::Ciphersuite =
    openmls::prelude::Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

fn raw_identity(
    identity: &DeviceIdentity,
    seed: [u8; 32],
) -> (
    openmls_basic_credential::SignatureKeyPair,
    openmls::prelude::CredentialWithKey,
) {
    use openmls::prelude::{BasicCredential, CredentialWithKey};
    use openmls_basic_credential::SignatureKeyPair;
    let public = identity.cert().device_ed25519.to_vec();
    let id = [
        identity.principal().as_bytes().as_slice(),
        &identity.cert().device_seq.to_be_bytes(),
    ]
    .concat();
    (
        SignatureKeyPair::from_raw(SUITE.signature_algorithm(), seed.to_vec(), public.clone()),
        CredentialWithKey {
            credential: BasicCredential::new(id).into(),
            signature_key: public.into(),
        },
    )
}

async fn fetch(
    ds: &MlsService,
    space: SpaceId,
    target: &DeviceIdentity,
    devices: &Devices,
    limit: u32,
) -> Result<Vec<EncodedKeyPackage>, HubError> {
    ds.fetch_key_packages(space, leaf(target), limit, devices, NOW)
        .await
}

const MAX_BLOB: usize = 1 << 20;
const HISTORY_TTL: NonZeroU32 = NonZeroU32::new(60).unwrap();

struct Exchange {
    markers: Vec<Vec<u8>>,
    attachment: BlobHash,
    history: BlobHash,
}

// r[verify req-cry-06]
#[sqlx::test(migrations = false)]
async fn local_full_e2ee_exchange_leaves_only_ciphertext_in_postgres_and_on_disk(pool: PgPool) {
    let (store, ds) = services(&pool).await;
    let root = tempfile::tempdir().unwrap();
    let backend = LocalBlobStore::new(root.path()).unwrap();
    let history = backend.history(store.clone(), MAX_BLOB, HISTORY_TTL);
    let attachments = EncryptedBlobs::new(store, backend, MAX_BLOB);
    let done = exchange(&pool, &ds, &attachments, &history).await;

    let files = object_store::local::LocalFileSystem::new_with_prefix(root.path()).unwrap();
    let paths = scan_objects(&files, &done.markers).await;
    assert!(paths.contains(&Path::from(done.attachment.to_string())));
    let history_path = Path::from(format!("history/{}", done.history));
    assert!(paths.contains(&history_path));
    assert_eq!(paths.len(), 2);
    expire_history(&pool, &history, done.history).await;
    assert!(!paths_on(&files).await.contains(&history_path));
    assert!(attachments.get(SPACE, done.attachment).await.is_ok());
}

// r[verify req-cry-06]
#[sqlx::test(migrations = false)]
#[ignore = "requires a dedicated TLS S3 test bucket"]
async fn s3_full_e2ee_exchange_leaves_only_ciphertext_in_postgres_and_objects(pool: PgPool) {
    let (store, ds) = services(&pool).await;
    let (builder, ca, admin) = s3_fixture::fixture();
    let backend = S3BlobStore::new(builder, Some(&ca)).unwrap();
    let history = backend.history(store.clone(), MAX_BLOB, HISTORY_TTL);
    let attachments = EncryptedBlobs::new(store, backend, MAX_BLOB);
    let done = exchange(&pool, &ds, &attachments, &history).await;

    let paths = scan_objects(&admin, &done.markers).await;
    let path = Path::from(done.attachment.to_string());
    let history_path = Path::from(format!("history/{}", done.history));
    assert!(paths.contains(&path));
    assert!(paths.contains(&history_path));
    expire_history(&pool, &history, done.history).await;
    assert!(!paths_on(&admin).await.contains(&history_path));
    assert!(attachments.get(SPACE, done.attachment).await.is_ok());
    admin.delete(&path).await.unwrap();
}

async fn exchange(
    pool: &PgPool,
    ds: &MlsService,
    attachments: &EncryptedBlobs<impl BlobStore>,
    history: &HistoryBlobs<impl ObjectStore>,
) -> Exchange {
    let mut devices = Devices::default();
    let alice = device(91, &mut devices);
    let bob = device(92, &mut devices);
    let mut a = create_group(&CONFIG, &alice).unwrap();
    let mut b = join(ds, &devices, &mut a, &bob, (1, 1)).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://{}/e2ee-link-canary-private",
        listener.local_addr().unwrap()
    );
    let body = format!("searchcanaryp1 correct horse battery staple {url}");
    let thumb = *b"SecretThumbnail0123456789";
    let mime = "image/private-canary";
    let media = b"\x89PNG\r\n\x1a\nMEDIA-BYTES-cat-picture";
    // The test devices hold the key locally: BlobRef has no encrypted-key
    // field yet. The only bytes uploaded are the nonce and AEAD ciphertext.
    let key = [0x91; 32];
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = Nonce::generate();
    let sealed = Bytes::from(
        [
            nonce.as_slice(),
            &cipher.encrypt(&nonce, media.as_slice()).unwrap(),
        ]
        .concat(),
    );
    let attachment = attachments
        .put(SPACE, [43; 32], sealed.clone())
        .await
        .unwrap();
    assert_eq!(attachment, BlobHash::of(&sealed));
    assert!(matches!(
        attachments.get(OTHER, attachment).await,
        Err(BlobError::NotFound)
    ));
    let node = signed_message(
        &alice,
        SPACE,
        &body,
        vec![BlobRef {
            blob_hash: attachment.0.into(),
            mime: mime.into(),
            width: 64,
            height: 32,
            thumbhash: thumb.into(),
            alt_text: "secret-topic-slug".into(),
        }],
    );
    let expected = canonical_cbor(&node);
    let store = HubStore::new(pool.clone());
    store
        .create_space(PUBLIC, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let public = signed_message(
        &alice,
        PUBLIC,
        "unrelated searchable public message",
        vec![],
    );
    store
        .append_node(
            PUBLIC,
            &VerifiedNode::verify(&canonical_cbor(&public), &devices).unwrap(),
        )
        .await
        .unwrap();
    // The actual private plaintext would be a valid signed node, but the
    // plaintext writer refuses it and does not allocate a sequence number.
    let private = VerifiedNode::verify(&expected, &devices).unwrap();
    assert!(matches!(
        store.append_node(SPACE, &private).await,
        Err(StoreError::WrongVisibility)
    ));
    let env = encrypt(&mut a, &node).unwrap();
    let ack = ds
        .submit_message(env.clone(), leaf(&alice), [8; 16])
        .await
        .unwrap();
    assert_eq!(ack.seq, 2);
    // r[verify req-ext-04]
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "the Hub tried to connect to the encrypted message's URL"
    );
    let delivered = ds.fetch_messages(SPACE, 1).await.unwrap().pop().unwrap();
    assert_eq!(delivered.sequence_no, Some(2));
    assert_eq!(delivered.ciphertext_bytes, env.ciphertext_bytes);
    assert_eq!(
        decrypt(&mut b, &delivered, &NodeVerifier::new(&devices)).unwrap(),
        node
    );
    let download = attachments.get(SPACE, attachment).await.unwrap();
    let nonce = Nonce::try_from(&download[..12]).expect("a 12-byte nonce prefix");
    assert_eq!(cipher.decrypt(&nonce, &download[12..]).unwrap(), media);

    let carol = device(93, &mut devices);
    let _c = join(ds, &devices, &mut a, &carol, (3, 2)).await;
    let recipient = HistoryRecipientKey::derive(&[0x70; 32]).unwrap();
    let request = HistoryRequest {
        space_id: SPACE,
        since_ms_or_limit: SinceSpec::Last(10),
        recipient_pub_key: recipient.public().clone(),
    }
    .sign(&carol, NOW + 10);
    let approved = approve_history_request(&a, false, &request, &devices).unwrap();
    let sealed = seal_history_bundle(&approved, std::slice::from_ref(&expected)).unwrap();
    let history_hash = history
        .put(SPACE, Bytes::from(sealed.ciphertext))
        .await
        .unwrap();
    assert!(matches!(
        history.get(OTHER, history_hash).await,
        Err(BlobError::NotFound)
    ));
    assert!(matches!(
        attachments.get(SPACE, history_hash).await,
        Err(BlobError::NotFound)
    ));
    let bundle = open_history_bundle(
        &SealedHistoryBundle {
            ciphertext: history.get(SPACE, history_hash).await.unwrap().to_vec(),
        },
        &recipient,
        &request,
    )
    .unwrap();
    assert_eq!(bundle.entries[0].bytes, expected);
    assert_eq!(ds.fetch_commits(SPACE, 1).await.unwrap()[0].seq, 3);

    let markers = vec![
        b"searchcanaryp1".to_vec(),
        body.into_bytes(),
        url.into_bytes(),
        thumb.to_vec(),
        mime.as_bytes().to_vec(),
        media.to_vec(),
        key.to_vec(),
        b"secret-topic-slug".to_vec(),
        b"privatepromptcanary".to_vec(),
        BlobHash::of(media).0.to_vec(),
        node.envelope.payload_digest.to_vec(),
    ];
    assert!(
        has_marker(&expected, &markers),
        "scan must catch the pre-encryption data"
    );
    scan_postgres(pool, &markers).await;
    let counts: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM dag_nodes WHERE space_id <> $1 AND search_tsv IS NOT NULL),
         (SELECT count(*) FROM mls_commits),
         (SELECT count(*) FROM mls_messages), (SELECT count(*) FROM blobs),
         (SELECT count(*) FROM mls_history_blobs)",
    )
    .bind(SPACE.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(counts, (1, 2, 1, 1, 1));
    let valid: bool = sqlx::query_scalar(
        "SELECT encrypted AND thumbhash IS NULL AND mime_type IS NULL AND storage_key = encode(blob_hash, 'hex')
         FROM blobs WHERE blob_hash = $1",
    ).bind(attachment.0.as_slice()).fetch_one(pool).await.unwrap();
    assert!(valid);
    Exchange {
        markers,
        attachment,
        history: history_hash,
    }
}

fn leaf(device: &DeviceIdentity) -> LeafIdentity {
    LeafIdentity {
        principal: device.principal(),
        device_seq: device.cert().device_seq,
    }
}

fn signed_message(
    device: &DeviceIdentity,
    space_id: SpaceId,
    body: &str,
    attachments: Vec<BlobRef>,
) -> WireNode {
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id,
            parents: vec![],
            author: device.principal(),
            device_seq: device.cert().device_seq,
            authored_at_ms: NOW,
            kind: NodeKind::Message,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [9; 16],
            signature: Signature::Ed25519([0; 64]),
        },
        &NodePayload::Message(MessagePayload {
            body: body.into(),
            quotes: vec![],
            cross_posts: vec![],
            attachments,
            emote_refs: vec![],
        }),
    )
    .unwrap();
    wire.envelope.signature = Signature::Ed25519(
        ed25519_consensus::SigningKey::from([91; 32])
            .sign(&wire.envelope.signing_message())
            .to_bytes(),
    );
    wire
}

fn has_marker(bytes: &[u8], markers: &[Vec<u8>]) -> bool {
    markers.iter().any(|needle| {
        let hex = encode_hex(needle);
        bytes.windows(needle.len()).any(|w| w == needle)
            || bytes.windows(hex.len()).any(|w| w == hex.as_bytes())
    })
}

async fn scan_postgres(pool: &PgPool, markers: &[Vec<u8>]) {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    for name in names {
        // Quoted table identifier from this isolated fixture's own catalog.
        // JSON includes bytea as lowercase hex and the actual tsvector text.
        let sql = format!(
            "SELECT row_to_json(t)::text FROM \"{}\" t",
            name.replace('"', "\"\"")
        );
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_all(pool)
            .await
            .unwrap();
        for row in rows {
            assert!(
                !has_marker(row.as_bytes(), markers),
                "plaintext marker in {name}"
            );
        }
    }
}

async fn paths_on(objects: &impl ObjectStore) -> Vec<Path> {
    objects
        .list(None)
        .map_ok(|r| r.location)
        .try_collect()
        .await
        .unwrap()
}

async fn scan_objects(objects: &impl ObjectStore, markers: &[Vec<u8>]) -> Vec<Path> {
    let paths = paths_on(objects).await;
    for path in &paths {
        assert!(!has_marker(path.as_ref().as_bytes(), markers));
        let object = objects.get(path).await.unwrap();
        assert!(!has_marker(
            format!("{:?}", object.attributes).as_bytes(),
            markers
        ));
        assert!(!has_marker(&object.bytes().await.unwrap(), markers));
    }
    paths
}

async fn expire_history(pool: &PgPool, history: &HistoryBlobs<impl ObjectStore>, hash: BlobHash) {
    let bytes = history.get(SPACE, hash).await.unwrap();
    assert_eq!(history.put(SPACE, bytes.clone()).await.unwrap(), hash);
    sqlx::query(
        "UPDATE mls_history_blobs SET expires_at = statement_timestamp() WHERE blob_hash = $1",
    )
    .bind(hash.0.as_slice())
    .execute(pool)
    .await
    .unwrap();
    assert!(matches!(
        history.get(SPACE, hash).await,
        Err(BlobError::NotFound)
    ));
    assert!(matches!(
        history.put(SPACE, bytes).await,
        Err(BlobError::NotFound)
    ));
    assert_eq!(history.purge_expired(10).await.unwrap(), 1);
    assert_eq!(history.purge_expired(10).await.unwrap(), 0);
}
