// SPDX-License-Identifier: AGPL-3.0-only

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::store::{HubStore, SignatureVerifier, StoreError, VerifiedNode};
use passband_proto::{
    MessagePayload, Node, NodeId, NodeKind, NodePayload, PROTOCOL_VERSION, PrincipalId, Signature,
    SpaceId, SpaceVisibility, WireNode, canonical_cbor, node_id, wire_node,
};
use sqlx::PgPool;
use tokio::{sync::Barrier, task::JoinSet};

use std::sync::Arc;

const SPACE: SpaceId = SpaceId([1; 32]);
const SECOND: SpaceId = SpaceId([2; 32]);
const AUTHOR: PrincipalId = PrincipalId([3; 32]);

fn key() -> SigningKey {
    SigningKey::from([4; 32])
}

struct FixtureVerifier;

impl SignatureVerifier for FixtureVerifier {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool {
        let Signature::Ed25519(bytes) = signature else {
            return false;
        };
        principal == AUTHOR
            && device_seq == u32::MAX
            && VerificationKey::from(&key())
                .verify(&(*bytes).into(), &[context, digest].concat())
                .is_ok()
    }
}

fn message(space: SpaceId, nonce: u32, parents: Vec<NodeId>, body: &str) -> WireNode {
    let payload = NodePayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    });
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            author: AUTHOR,
            parents,
            device_seq: u32::MAX,
            authored_at_ms: 1_700_000_000_000,
            kind: NodeKind::Message,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: u128::from(nonce).to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .unwrap();
    wire.envelope.signature = Signature::Ed25519(
        key()
            .sign(
                &[
                    b"passband:v1:node".as_slice(),
                    node_id(&wire.envelope).as_bytes(),
                ]
                .concat(),
            )
            .to_bytes(),
    );
    wire
}

async fn store(pool: &PgPool) -> HubStore {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    store
}

async fn submit(
    store: &HubStore,
    space: SpaceId,
    wire: &WireNode,
) -> Result<passband_hub::store::AppendAck, StoreError> {
    let bytes = canonical_cbor(wire);
    let verified = VerifiedNode::verify(&bytes, &FixtureVerifier)?;
    store.append_node(space, &verified).await
}

// r[verify req-syn-01]
// r[verify req-syn-07]
#[sqlx::test(migrations = false)]
async fn ten_concurrent_retries_return_one_identity_and_event(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 5)
        .await
        .unwrap();
    let wire = Arc::new(message(SPACE, 7, vec![], "keep this message"));
    let mut tasks = JoinSet::new();
    let barrier = Arc::new(Barrier::new(10));
    for _ in 0..10 {
        let (store, wire, barrier) = (store.clone(), wire.clone(), barrier.clone());
        tasks.spawn(async move {
            barrier.wait().await;
            submit(&store, SPACE, &wire).await.unwrap()
        });
    }
    let expected = node_id(&wire.envelope);
    let mut fresh = 0;
    while let Some(result) = tasks.join_next().await {
        let ack = result.unwrap();
        assert_eq!(ack.node_id, expected);
        assert_eq!(ack.seq, 1);
        fresh += usize::from(!ack.deduplicated);
    }
    assert_eq!(fresh, 1, "only the first write is new");
    assert!(submit(&store, SPACE, &wire).await.unwrap().deduplicated);
    let conflict = submit(&store, SPACE, &message(SPACE, 7, vec![], "different body")).await;
    assert!(matches!(conflict, Err(StoreError::NonceReuse { existing }) if existing == expected));
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM dag_nodes), (SELECT count(*) FROM space_events)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(counts, (1, 1));
    let stored = store.nodes_since(SPACE, 0, 1).await.unwrap();
    assert_eq!(stored[0].envelope, wire.envelope);
    assert_eq!(stored[0].envelope_cbor, canonical_cbor(&wire.envelope));
    assert_eq!(stored[0].payload, wire.payload);
    let device_seq: i32 = sqlx::query_scalar("SELECT device_seq FROM dag_nodes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(u32::from_ne_bytes(device_seq.to_ne_bytes()), u32::MAX);
    assert!(store.nodes_since(SPACE, 1, 1).await.unwrap().is_empty());

    let mut bad = (*wire).clone();
    bad.envelope.signature = Signature::Ed25519([0; 64]);
    assert!(matches!(
        submit(&store, SPACE, &bad).await,
        Err(StoreError::UnverifiedSignature)
    ));
}

#[sqlx::test(migrations = false)]
async fn append_is_gapless_after_rollback_and_under_contention(pool: PgPool) {
    let store = store(&pool).await;
    for space in [SPACE, SECOND] {
        store
            .create_space(space, SpaceVisibility::PublicSigned, 5)
            .await
            .unwrap();
    }
    let missing = NodeId([42; 32]);
    let bad = message(SPACE, 0, vec![missing], "must roll back");
    assert!(
        matches!(submit(&store, SPACE, &bad).await, Err(StoreError::UnknownNode(id)) if id == missing)
    );
    assert!(store.nodes_since(SPACE, 0, 1).await.unwrap().is_empty());

    let mut tasks = JoinSet::new();
    let barrier = Arc::new(Barrier::new(32));
    for worker in 0..32 {
        let (store, barrier) = (store.clone(), barrier.clone());
        tasks.spawn(async move {
            barrier.wait().await;
            for index in (worker..1000).step_by(32) {
                let wire = message(SPACE, index, vec![], "hello");
                assert!(!submit(&store, SPACE, &wire).await.unwrap().deduplicated);
            }
        });
    }
    let other = submit(&store, SECOND, &message(SECOND, 1, vec![], "own counter"))
        .await
        .unwrap();
    assert_eq!(other.seq, 1);
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }

    let seqs: Vec<_> = store
        .nodes_since(SPACE, 0, 1001)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.seq)
        .collect();
    assert_eq!(seqs, (1..=1000).collect::<Vec<_>>());
    let events: Vec<i64> =
        sqlx::query_scalar("SELECT seq FROM space_events WHERE space_id = $1 ORDER BY seq")
            .bind(SPACE.0.as_slice())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(events, (1..=1000).collect::<Vec<_>>());
}

#[sqlx::test(migrations = false)]
async fn advisory_lock_blocks_one_space_without_blocking_another(pool: PgPool) {
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let store = store(&pool).await;
    for space in [SPACE, SECOND] {
        store
            .create_space(space, SpaceVisibility::PublicSigned, 5)
            .await
            .unwrap();
    }
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea, 'hex'), 0))")
        .bind(SPACE.0.as_slice())
        .execute(&mut *held)
        .await
        .unwrap();
    let blocked = {
        let store = store.clone();
        tokio::spawn(async move { submit(&store, SPACE, &message(SPACE, 1, vec![], "wait")).await })
    };
    timeout(Duration::from_secs(5), async {
        loop {
            assert!(
                !blocked.is_finished(),
                "the same-space write escaped the advisory lock"
            );
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
                 AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            submit(&store, SECOND, &message(SECOND, 1, vec![], "no wait"))
                .await
                .unwrap()
                .seq,
            1
        );
    })
    .await
    .expect("writer should queue while the other space progresses");
    assert_eq!(store.space_cursor(SPACE).await.unwrap().seq, 0);
    held.rollback().await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(5), blocked)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .seq,
        1
    );
}

// r[verify req-dag-12]
#[sqlx::test(migrations = false)]
async fn purge_leaves_the_signed_envelope_relationships_and_no_logged_body(pool: PgPool) {
    use passband_hub::store::PurgeReason;
    use passband_proto::{TopicId, node_id_from_signed_bytes};

    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 5)
        .await
        .unwrap();
    let parent = submit(&store, SPACE, &message(SPACE, 1, vec![], "parent"))
        .await
        .unwrap()
        .node_id;
    let child = message(
        SPACE,
        2,
        vec![parent],
        "unique-purge-body https://example.invalid/erase",
    );
    let id = submit(&store, SPACE, &child).await.unwrap().node_id;
    let topic = TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);
    sqlx::query("INSERT INTO topics (topic_id, space_id, slug, default_lens, original_origin) VALUES ($1, $2, 'root', 'stream', $3)")
        .bind(topic.0).bind(SPACE.0.as_slice()).bind(parent.0.as_slice()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO topic_origins (topic_id, node_id) VALUES ($1, $2)")
        .bind(topic.0)
        .bind(parent.0.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO topic_leaves (topic_id, node_id) VALUES ($1, $2)")
        .bind(topic.0)
        .bind(id.0.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let indexed: bool =
        sqlx::query_scalar("SELECT search_tsv IS NOT NULL FROM dag_nodes WHERE node_id = $1")
            .bind(id.0.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        indexed,
        "the purge test must start with a real public search vector"
    );
    let before = store.nodes_since(SPACE, 1, 1).await.unwrap().remove(0);

    store
        .purge_payload(id, PurgeReason::LegalTakedown)
        .await
        .unwrap();
    store
        .purge_payload(id, PurgeReason::LegalTakedown)
        .await
        .unwrap();
    assert!(
        submit(&store, SPACE, &child).await.unwrap().deduplicated,
        "retry is not a way to restore a purged payload"
    );
    let after = store.nodes_since(SPACE, 1, 1).await.unwrap().remove(0);
    assert!(after.payload_purged);
    assert_eq!(after.payload, None);
    assert_eq!(after.envelope_cbor, before.envelope_cbor);
    assert_eq!(after.envelope, before.envelope);
    assert_eq!(
        node_id_from_signed_bytes(&after.envelope_cbor).unwrap(),
        after.node_id
    );
    let Signature::Ed25519(signature) = after.envelope.signature else {
        panic!("fixture uses Ed25519")
    };
    VerificationKey::from(&key())
        .verify(
            &signature.into(),
            &[b"passband:v1:node".as_slice(), after.node_id.as_bytes()].concat(),
        )
        .unwrap();

    let state: (bool, Vec<u8>, Vec<u8>, Vec<u8>, i64) = sqlx::query_as(
        "SELECT d.search_tsv IS NULL, e.parent_id, o.node_id, l.node_id, s.current_seq
         FROM dag_nodes d JOIN dag_edges e ON e.child_id = d.node_id
         JOIN topic_leaves l ON l.node_id = d.node_id JOIN topic_origins o USING (topic_id)
         JOIN spaces s ON s.space_id = d.space_id WHERE d.node_id = $1",
    )
    .bind(id.0.as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        state,
        (true, parent.0.to_vec(), parent.0.to_vec(), id.0.to_vec(), 2)
    );
    let events: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT payload_cbor FROM space_events ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(events, vec![canonical_cbor(&parent), canonical_cbor(&id)]);
}

// r[verify req-cry-06] SQL persistence boundary; real MLS and production
// object adapters are exercised by the downstream M1-08 integration suite.
#[sqlx::test(migrations = false)]
async fn private_storage_has_only_ciphertext_and_routing_metadata(pool: PgPool) {
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::Aead};
    use passband_hub::store::{EncryptedBlob, MlsEnvelope};

    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::E2eePrivate, 5)
        .await
        .unwrap();
    store
        .create_space(SECOND, SpaceVisibility::UnlistedAuthGated, 5)
        .await
        .unwrap();
    let markers = [
        "unique-private-body",
        "https://example.invalid/private",
        "private-blob-bytes",
        "image/x-private",
        "private-thumbhash",
        "private-topic-slug",
        "private-prompt-layer",
    ];
    let plaintext = markers.join("\n");
    let cipher = ChaCha20Poly1305::new(&[17u8; 32].into());
    // Client-side fixture encryption. M1-08 will exercise actual OpenMLS and
    // the real object-store adapters; this test supplies opaque bytes to M1-06.
    let ciphertext = cipher
        .encrypt(&Nonce::from([1u8; 12]), plaintext.as_bytes())
        .unwrap();
    let object = cipher
        .encrypt(&Nonce::from([2u8; 12]), markers[2].as_bytes())
        .unwrap();
    let env = MlsEnvelope {
        epoch: 0,
        submitter_device: &[0x99; 32],
        envelope_nonce: &[0x88; 16],
        ciphertext: &ciphertext,
    };
    assert_eq!(store.append_mls_message(SPACE, env).await.unwrap().seq, 1);
    assert!(
        store
            .append_mls_message(SPACE, env)
            .await
            .unwrap()
            .deduplicated
    );
    assert!(matches!(
        store.append_mls_message(SECOND, env).await,
        Err(StoreError::WrongVisibility)
    ));
    assert!(matches!(
        submit(&store, SPACE, &message(SPACE, 1, vec![], &plaintext)).await,
        Err(StoreError::WrongVisibility)
    ));
    // RFC 003/008 distinguish persisted vectors from query authorization:
    // unlisted signed rooms are indexed but must never be searched by guests.
    submit(
        &store,
        SECOND,
        &message(SECOND, 1, vec![], "unlisted searchable only by members"),
    )
    .await
    .unwrap();
    let unlisted_index: bool = sqlx::query_scalar(
        "SELECT search_tsv @@ plainto_tsquery('simple', 'unlisted searchable') FROM dag_nodes WHERE space_id = $1",
    )
    .bind(SECOND.0.as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(unlisted_index);

    let blob_hash = *blake3::hash(&object).as_bytes();
    let blob_key = passband_proto::encode_hex(&blob_hash);
    let object_store = tempfile::tempdir().unwrap();
    std::fs::write(object_store.path().join(&blob_key), &object).unwrap();
    store
        .register_encrypted_blob(
            SPACE,
            EncryptedBlob {
                ciphertext_hash: blob_hash,
                ciphertext_len: object.len() as u64,
                envelope_ref: *blake3::hash(&ciphertext).as_bytes(),
            },
        )
        .await
        .unwrap();

    assert!(store.nodes_since(SPACE, 0, 10).await.unwrap().is_empty());
    let (row_ciphertext, topic_id): (Vec<u8>, Option<String>) =
        sqlx::query_as("SELECT ciphertext, topic_id::text FROM mls_messages WHERE space_id = $1")
            .bind(SPACE.0.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row_ciphertext, ciphertext);
    assert_eq!(topic_id, None);
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns WHERE table_schema = current_schema()
         AND table_name = 'mls_messages' ORDER BY ordinal_position",
    ).fetch_all(&pool).await.unwrap();
    assert_eq!(
        columns,
        [
            "space_id",
            "seq",
            "epoch",
            "topic_id",
            "submitter_device",
            "envelope_nonce",
            "ciphertext",
            "received_at"
        ]
    );
    let event: (i16, Vec<u8>) =
        sqlx::query_as("SELECT event_kind, payload_cbor FROM space_events WHERE space_id = $1")
            .bind(SPACE.0.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(event, (2, vec![0xf6]));
    let row: (String, bool, Option<String>, Option<Vec<u8>>, i64) = sqlx::query_as(
        "SELECT b.storage_key, b.encrypted, b.mime_type, b.thumbhash, b.size_bytes
         FROM blobs b JOIN blob_refs r USING (blob_hash) WHERE r.space_id = $1",
    )
    .bind(SPACE.0.as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        (blob_key.clone(), true, None, None, object.len() as i64)
    );
    let acl_refs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM blob_refs WHERE space_id = $1 AND blob_hash = $2")
            .bind(SPACE.0.as_slice())
            .bind(blob_hash.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(acl_refs, 1);
    let objects = std::fs::read_dir(object_store.path())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(objects.len(), 1);
    let object_on_disk = std::fs::read(objects[0].path()).unwrap();
    assert_eq!(object_on_disk, object);
    for marker in markers {
        assert!(
            !object_on_disk
                .windows(marker.len())
                .any(|w| w == marker.as_bytes())
        );
    }
    // Inspect every persisted row, including text, bytea (JSON hex encoding),
    // and search vectors, not just the expected ciphertext columns.
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT quote_ident(tablename) FROM pg_tables WHERE schemaname = current_schema()",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let markers_with_hex: Vec<_> = markers
        .iter()
        .map(|s| (*s, passband_proto::encode_hex(s.as_bytes())))
        .collect();
    for table in tables {
        // `table` was produced by Postgres' own `quote_ident` above.
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT to_jsonb(r)::text FROM {table} AS r"
        )))
        .fetch_all(&pool)
        .await
        .unwrap();
        for row in rows {
            for (marker, hex) in &markers_with_hex {
                assert!(
                    !row.contains(marker) && !row.contains(hex),
                    "marker in {table}: {marker}"
                );
            }
        }
    }
    let topic_count: i64 = sqlx::query_scalar("SELECT count(*) FROM topics WHERE space_id = $1")
        .bind(SPACE.0.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(topic_count, 0);

    for (mime, thumbhash) in [
        (Some(markers[3]), None),
        (None, Some(markers[4].as_bytes())),
    ] {
        let hash = [0x45u8; 32];
        let error = sqlx::query(
            "INSERT INTO blobs (blob_hash, size_bytes, encrypted, mime_type, thumbhash, storage_key)
             VALUES ($1, 20, true, $2, $3, $4)",
        ).bind(hash.as_slice()).bind(mime).bind(thumbhash).bind(passband_proto::encode_hex(&hash))
            .execute(&pool).await.unwrap_err();
        assert_eq!(
            error.as_database_error().unwrap().constraint(),
            Some("blobs_encrypted_no_metadata")
        );
    }
    // The database rejects a valid signed-space row redirected into a private
    // Space even if a future writer omits the Rust visibility gate.
    let error = sqlx::query("UPDATE dag_nodes SET space_id = $1 WHERE space_id = $2")
        .bind(SPACE.0.as_slice())
        .bind(SECOND.0.as_slice())
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().unwrap().constraint(),
        Some("hub_space_storage_kind")
    );
}

#[sqlx::test(migrations = false)]
async fn mls_commits_and_messages_share_one_order_but_not_the_stream_epoch(pool: PgPool) {
    use passband_hub::store::{MlsCommit, MlsEnvelope};

    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::E2eePrivate, 42)
        .await
        .unwrap();
    let env = MlsEnvelope {
        epoch: 0,
        submitter_device: &[1; 32],
        envelope_nonce: &[2; 16],
        ciphertext: &[3; 24],
    };
    assert_eq!(store.append_mls_message(SPACE, env).await.unwrap().seq, 1);
    let (first, second) = tokio::join!(
        store.append_mls_commit(
            SPACE,
            MlsCommit {
                epoch: 1,
                commit: &[4; 19],
                welcome: None
            }
        ),
        store.append_mls_commit(
            SPACE,
            MlsCommit {
                epoch: 1,
                commit: &[5; 19],
                welcome: Some(&[6; 20])
            }
        ),
    );
    let (winner, loser) = if first.is_ok() {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(winner.unwrap(), 2);
    assert!(matches!(
        loser,
        Err(StoreError::MlsEpoch {
            expected: 2,
            got: 1
        })
    ));
    assert_eq!(
        store.append_mls_message(SPACE, env).await.unwrap().seq,
        1,
        "old duplicates remain idempotent"
    );
    let changed = MlsEnvelope {
        ciphertext: &[7; 24],
        ..env
    };
    assert!(matches!(
        store.append_mls_message(SPACE, changed).await,
        Err(StoreError::MlsNonceReuse { existing_seq: 1 })
    ));
    let late = MlsEnvelope {
        envelope_nonce: &[8; 16],
        ..env
    };
    assert!(matches!(
        store.append_mls_message(SPACE, late).await,
        Err(StoreError::MlsEpoch {
            expected: 1,
            got: 0
        })
    ));
    assert_eq!(
        store
            .append_mls_message(SPACE, MlsEnvelope { epoch: 1, ..late })
            .await
            .unwrap()
            .seq,
        3
    );
    let head: (i64, i64) = sqlx::query_as("SELECT current_epoch, current_seq FROM spaces")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(head, (42, 3));
    let events: Vec<(i64, i16)> =
        sqlx::query_as("SELECT seq, event_kind FROM space_events ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(events, [(1, 2), (2, 3), (3, 2)]);
}

#[sqlx::test(migrations = false)]
async fn naming_refs_and_the_signed_log_commit_together(pool: PgPool) {
    use passband_hub::store::{NamingPlan, RefChanges, VerifiedNamingOp};
    use passband_proto::{LensKind, MoveEntry, NamingOpKind, SignedNamingOp, Topic, TopicId};

    fn topic(n: u8) -> TopicId {
        TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, n])
    }
    fn sign(op: NamingOpKind) -> SignedNamingOp {
        let mut record = SignedNamingOp {
            op_id: [0; 32].into(),
            space_id: SPACE,
            actor: AUTHOR,
            device_seq: u32::MAX,
            prev_op_id: None,
            authored_at_ms: 1_700_000_000_000,
            op,
            proposal_ref: None,
            signature: Signature::Ed25519([0; 64]),
        };
        let digest = record.compute_op_id();
        record.op_id = digest.into();
        record.signature = Signature::Ed25519(
            key()
                .sign(&[b"passband:v1:naming-op".as_slice(), &digest].concat())
                .to_bytes(),
        );
        record
    }

    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, u64::MAX)
        .await
        .unwrap();
    let a = submit(&store, SPACE, &message(SPACE, 1, vec![], "root"))
        .await
        .unwrap()
        .node_id;
    let b = submit(&store, SPACE, &message(SPACE, 2, vec![a], "branch b"))
        .await
        .unwrap()
        .node_id;
    let c = submit(&store, SPACE, &message(SPACE, 3, vec![a], "branch c"))
        .await
        .unwrap()
        .node_id;
    let d = submit(&store, SPACE, &message(SPACE, 4, vec![b, c], "merge"))
        .await
        .unwrap()
        .node_id;
    let t = topic(1);
    let u = topic(2);
    let create = sign(NamingOpKind::CreateTopic {
        topic_id: t,
        root: a,
        slug: "root".into(),
        default_lens: LensKind::Stream,
    });
    let initial = Topic {
        topic_id: t,
        slug: "root".into(),
        default_lens: LensKind::Stream,
        original_origin: a,
        origins: [a].into(),
        leaves: [d].into(),
    };
    let base = store.space_cursor(SPACE).await.unwrap();
    assert_eq!((base.epoch, base.seq), (u64::MAX, 4));
    let plan = NamingPlan {
        base,
        op_id: create.op_id.into(),
        refs: RefChanges {
            topics: [(t, Some(initial.clone()))].into(),
            ..Default::default()
        },
    };
    let create_bytes = canonical_cbor(&create);
    let verified = VerifiedNamingOp::verify(&create_bytes, &FixtureVerifier).unwrap();
    assert_eq!(
        store.apply_naming(SPACE, &plan, &verified).await.unwrap(),
        5
    );
    assert_eq!(store.leaves(t).await.unwrap(), [d].into());

    let carved = Topic {
        topic_id: u,
        slug: "carved".into(),
        default_lens: LensKind::Custom([32; 32]),
        original_origin: b,
        origins: [b].into(),
        leaves: [d].into(),
    };
    let source = Topic {
        leaves: [c].into(),
        ..initial.clone()
    };
    let ledger = MoveEntry {
        run_root: b,
        from_topic: t,
        to_topic: u,
        from_seat: Some(a),
        to_seat: None,
        node_ids: vec![b, d],
        actor: AUTHOR,
        moved_at_ms: create.authored_at_ms,
    };
    let name = sign(NamingOpKind::Name {
        topic_id: u,
        tops: vec![d],
        slug: carved.slug.clone(),
        default_lens: carved.default_lens,
    });
    let name_bytes = canonical_cbor(&name);
    let verified = VerifiedNamingOp::verify(&name_bytes, &FixtureVerifier).unwrap();
    let mut carve_plan = NamingPlan {
        base,
        op_id: name.op_id.into(),
        refs: RefChanges {
            topics: [(t, Some(source)), (u, Some(carved))].into(),
            merge_homes: [(d, Some(b))].into(),
            move_ledger: [(b, Some(ledger))].into(),
        },
    };
    assert!(matches!(
        store.apply_naming(SPACE, &carve_plan, &verified).await,
        Err(StoreError::StalePlan { .. })
    ));
    carve_plan.base = store.space_cursor(SPACE).await.unwrap();
    // A valid node that is NOT a parent: only the late FK should reject this plan.
    carve_plan.refs.merge_homes.insert(d, Some(a));
    let error = store
        .apply_naming(SPACE, &carve_plan, &verified)
        .await
        .unwrap_err();
    assert!(
        matches!(error, StoreError::Database(e) if e.as_database_error().unwrap().code().as_deref() == Some("23503"))
    );
    assert_eq!(store.leaves(t).await.unwrap(), [d].into());
    assert!(matches!(store.leaves(u).await, Err(StoreError::UnknownTopic(id)) if id == u));
    assert_eq!(store.space_cursor(SPACE).await.unwrap().seq, 5);

    carve_plan.refs.merge_homes.insert(d, Some(b));
    assert_eq!(
        store
            .apply_naming(SPACE, &carve_plan, &verified)
            .await
            .unwrap(),
        6
    );
    assert_eq!(store.leaves(t).await.unwrap(), [c].into());
    assert_eq!(store.leaves(u).await.unwrap(), [d].into());
    type StoredCarve = (Vec<u8>, Vec<Vec<u8>>, Vec<u8>, String, Vec<u8>);
    let stored: StoredCarve = sqlx::query_as(
        "SELECT m.continued_parent, l.node_ids, o.node_id, t.default_lens, e.payload_cbor
         FROM merge_homes m JOIN move_ledger l USING (space_id) JOIN topics t ON t.topic_id = l.to_topic
         JOIN topic_origins o USING (topic_id) JOIN space_events e ON e.space_id = m.space_id AND e.seq = 6",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(
        stored,
        (
            b.0.to_vec(),
            vec![b.0.to_vec(), d.0.to_vec()],
            b.0.to_vec(),
            format!("custom:{}", passband_proto::encode_hex(&[32; 32])),
            name_bytes
        )
    );

    let mut forged = name;
    forged.signature = Signature::Ed25519([0; 64]);
    assert!(matches!(
        VerifiedNamingOp::verify(&canonical_cbor(&forged), &FixtureVerifier),
        Err(StoreError::UnverifiedSignature)
    ));

    let rename = sign(NamingOpKind::Rename {
        topic_id: u,
        slug: "renamed".into(),
    });
    let rename_bytes = canonical_cbor(&rename);
    let rename_op = VerifiedNamingOp::verify(&rename_bytes, &FixtureVerifier).unwrap();
    let mut bad_rename = NamingPlan {
        base: store.space_cursor(SPACE).await.unwrap(),
        op_id: rename.op_id.into(),
        refs: RefChanges::default(),
    };
    bad_rename.refs.merge_homes.insert(d, None);
    assert!(matches!(
        store.apply_naming(SPACE, &bad_rename, &rename_op).await,
        Err(StoreError::InvalidPlan(_))
    ));
    bad_rename.refs = RefChanges::default();
    assert_eq!(
        store
            .apply_naming(SPACE, &bad_rename, &rename_op)
            .await
            .unwrap(),
        7
    );
    assert_eq!(store.leaves(u).await.unwrap(), [d].into());
    let slug: String = sqlx::query_scalar("SELECT slug FROM topics WHERE topic_id = $1")
        .bind(u.0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(slug, "renamed");

    let second_rename = sign(NamingOpKind::Rename {
        topic_id: u,
        slug: "renamed-again".into(),
    });
    let second_bytes = canonical_cbor(&second_rename);
    let second_op = VerifiedNamingOp::verify(&second_bytes, &FixtureVerifier).unwrap();
    let second_plan = NamingPlan {
        base: store.space_cursor(SPACE).await.unwrap(),
        op_id: second_rename.op_id.into(),
        refs: RefChanges::default(),
    };
    assert_eq!(
        store
            .apply_naming(SPACE, &second_plan, &second_op)
            .await
            .unwrap(),
        8
    );

    let after_second = store.space_cursor(SPACE).await.unwrap();
    let retry = NamingPlan {
        base: after_second,
        op_id: rename.op_id.into(),
        refs: RefChanges::default(),
    };
    assert_eq!(
        store.apply_naming(SPACE, &retry, &rename_op).await.unwrap(),
        7,
        "a retry with a current cursor must return the original sequence"
    );
    assert_eq!(
        store
            .apply_naming(SPACE, &bad_rename, &rename_op)
            .await
            .unwrap(),
        7,
        "a retry with the original cursor must also return the original sequence"
    );
    assert_eq!(store.space_cursor(SPACE).await.unwrap(), after_second);
    let slug: String = sqlx::query_scalar("SELECT slug FROM topics WHERE topic_id = $1")
        .bind(u.0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(slug, "renamed-again");
    let events: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT seq, payload_cbor FROM space_events WHERE space_id = $1 AND seq >= 7 ORDER BY seq",
    )
    .bind(SPACE.0.as_slice())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(events, [(7, rename_bytes), (8, second_bytes)]);

    let unname = sign(NamingOpKind::Unname { topic_id: u });
    let unname_bytes = canonical_cbor(&unname);
    let unname_op = VerifiedNamingOp::verify(&unname_bytes, &FixtureVerifier).unwrap();
    let dissolve = NamingPlan {
        base: store.space_cursor(SPACE).await.unwrap(),
        op_id: unname.op_id.into(),
        refs: RefChanges {
            topics: [(u, None), (t, Some(initial))].into(),
            merge_homes: [(d, None)].into(),
            move_ledger: [(b, None)].into(),
        },
    };
    assert_eq!(
        store
            .apply_naming(SPACE, &dissolve, &unname_op)
            .await
            .unwrap(),
        9
    );
    assert_eq!(store.leaves(t).await.unwrap(), [d].into());
    assert!(matches!(store.leaves(u).await, Err(StoreError::UnknownTopic(id)) if id == u));
    let aux: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM merge_homes), (SELECT count(*) FROM move_ledger)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(aux, (0, 0));
}

#[sqlx::test(migrations = false)]
async fn live_post_commits_node_and_frontier_together(pool: PgPool) {
    use passband_hub::store::{PostPlan, RefChanges, VerifiedNamingOp};
    use passband_proto::{LensKind, NamingOpKind, SignedNamingOp, Topic, TopicId};

    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 5)
        .await
        .unwrap();
    let topic_id = TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);
    let wire = message(SPACE, 1, vec![], "root");
    let root_bytes = canonical_cbor(&wire);
    let root = VerifiedNode::verify(&root_bytes, &FixtureVerifier).unwrap();
    let a = root.node_id();
    let mut create = SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: SPACE,
        actor: AUTHOR,
        device_seq: u32::MAX,
        prev_op_id: None,
        authored_at_ms: wire.envelope.authored_at_ms,
        op: NamingOpKind::CreateTopic {
            topic_id,
            root: a,
            slug: "general".into(),
            default_lens: LensKind::Stream,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    let digest = create.compute_op_id();
    create.op_id = digest.into();
    create.signature = Signature::Ed25519(
        key()
            .sign(&[b"passband:v1:naming-op".as_slice(), &digest].concat())
            .to_bytes(),
    );
    let signed_bytes = canonical_cbor(&create);
    let create = VerifiedNamingOp::verify(&signed_bytes, &FixtureVerifier).unwrap();
    let initial = Topic {
        topic_id,
        slug: "general".into(),
        default_lens: LensKind::Stream,
        original_origin: a,
        origins: [a].into(),
        leaves: [a].into(),
    };
    let refs = RefChanges {
        topics: [(topic_id, Some(initial.clone()))].into(),
        ..Default::default()
    };
    let base = store.space_cursor(SPACE).await.unwrap();
    let plan = PostPlan {
        base,
        refs: &refs,
        create_topic: Some(&create),
    };
    assert_eq!(store.append_post(SPACE, &root, plan).await.unwrap().seq, 1);
    assert_eq!(store.space_cursor(SPACE).await.unwrap().seq, 2);
    assert_eq!(store.leaves(topic_id).await.unwrap(), [a].into());
    assert!(
        store
            .append_post(SPACE, &root, plan)
            .await
            .unwrap()
            .deduplicated
    );

    let reply_bytes = canonical_cbor(&message(SPACE, 2, vec![a], "reply"));
    let reply = VerifiedNode::verify(&reply_bytes, &FixtureVerifier).unwrap();
    let next_topic = Topic {
        leaves: [reply.node_id()].into(),
        ..initial
    };
    // The merge-home edge is impossible. The write reaches the foreign key
    // after the node, parent edge, and updated frontier have been inserted.
    let mut refs = RefChanges {
        topics: [(topic_id, Some(next_topic))].into(),
        merge_homes: [(reply.node_id(), Some(reply.node_id()))].into(),
        ..Default::default()
    };
    let plan = PostPlan {
        base,
        refs: &refs,
        create_topic: None,
    };
    assert!(matches!(
        store.append_post(SPACE, &reply, plan).await,
        Err(StoreError::StalePlan { .. })
    ));
    let base = store.space_cursor(SPACE).await.unwrap();
    let error = store
        .append_post(SPACE, &reply, PostPlan { base, ..plan })
        .await
        .unwrap_err();
    assert!(
        matches!(error, StoreError::Database(e) if e.as_database_error().unwrap().code().as_deref() == Some("23503"))
    );
    assert!(store.nodes_since(SPACE, 1, 10).await.unwrap().is_empty());
    assert_eq!(store.leaves(topic_id).await.unwrap(), [a].into());
    assert_eq!(store.space_cursor(SPACE).await.unwrap(), base);

    refs.merge_homes.clear();
    assert_eq!(
        store
            .append_post(
                SPACE,
                &reply,
                PostPlan {
                    base,
                    refs: &refs,
                    create_topic: None
                }
            )
            .await
            .unwrap()
            .seq,
        3
    );
    assert_eq!(
        store.leaves(topic_id).await.unwrap(),
        [reply.node_id()].into()
    );
    let events: Vec<(i64, i16, Vec<u8>)> =
        sqlx::query_as("SELECT seq, event_kind, payload_cbor FROM space_events ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        events,
        [
            (1, 0, canonical_cbor(&a)),
            (2, 1, signed_bytes),
            (3, 0, canonical_cbor(&reply.node_id()))
        ]
    );
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_naming_plan_can_only_write_what_its_own_op_justifies(pool: PgPool) {
    // `apply_naming` is the live naming path; the seeding path has its own test.
    // The write set is checked against the signed op that commits with it, so a
    // plan cannot smuggle a row the op never named — the shape of a bug that would
    // let one principal's `Rename` move another topic, or an `Unname` rename one.
    use passband_hub::store::{NamingPlan, RefChanges, VerifiedNamingOp};
    use passband_proto::{LensKind, NamingOpKind, SignedNamingOp, Topic, TopicId};

    fn topic(n: u8) -> TopicId {
        TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, n])
    }
    fn sign(op: NamingOpKind) -> SignedNamingOp {
        let mut record = SignedNamingOp {
            op_id: [0; 32].into(),
            space_id: SPACE,
            actor: AUTHOR,
            device_seq: u32::MAX,
            prev_op_id: None,
            authored_at_ms: 1_700_000_000_000,
            op,
            proposal_ref: None,
            signature: Signature::Ed25519([0; 64]),
        };
        let digest = record.compute_op_id();
        record.op_id = digest.into();
        record.signature = Signature::Ed25519(
            key()
                .sign(&[b"passband:v1:naming-op".as_slice(), &digest].concat())
                .to_bytes(),
        );
        record
    }

    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let root = submit(&store, SPACE, &message(SPACE, 1, vec![], "root"))
        .await
        .unwrap()
        .node_id;
    let create = sign(NamingOpKind::CreateTopic {
        topic_id: topic(1),
        root,
        slug: "general".into(),
        default_lens: LensKind::Stream,
    });
    let created = Topic {
        topic_id: topic(1),
        slug: "general".into(),
        default_lens: LensKind::Stream,
        original_origin: root,
        origins: [root].into(),
        leaves: [root].into(),
    };
    let create_plan = NamingPlan {
        base: store.space_cursor(SPACE).await.unwrap(),
        op_id: create.op_id.into(),
        refs: RefChanges {
            topics: [(topic(1), Some(created.clone()))].into(),
            ..Default::default()
        },
    };
    let verified = VerifiedNamingOp::verify(&canonical_cbor(&create), &FixtureVerifier).unwrap();
    store
        .apply_naming(SPACE, &create_plan, &verified)
        .await
        .unwrap();

    // A `Rename` that also inserts a second topic the op never named.
    let rename = sign(NamingOpKind::Rename {
        topic_id: topic(1),
        slug: "renamed".into(),
    });
    let smuggled = NamingPlan {
        base: store.space_cursor(SPACE).await.unwrap(),
        op_id: rename.op_id.into(),
        refs: RefChanges {
            topics: [(
                topic(2),
                Some(Topic {
                    topic_id: topic(2),
                    slug: "smuggled".into(),
                    default_lens: LensKind::Stream,
                    original_origin: root,
                    origins: [root].into(),
                    leaves: [root].into(),
                }),
            )]
            .into(),
            ..Default::default()
        },
    };
    let rename_verified =
        VerifiedNamingOp::verify(&canonical_cbor(&rename), &FixtureVerifier).unwrap();
    assert!(
        matches!(
            store.apply_naming(SPACE, &smuggled, &rename_verified).await,
            Err(StoreError::InvalidPlan(_))
        ),
        "a Rename cannot create a topic"
    );

    // And a `Rename` that changes a topic it did not name.
    let other = NamingPlan {
        base: store.space_cursor(SPACE).await.unwrap(),
        op_id: rename.op_id.into(),
        refs: RefChanges {
            topics: [(
                topic(1),
                Some(Topic {
                    slug: "not-the-signed-slug".into(),
                    ..created.clone()
                }),
            )]
            .into(),
            ..Default::default()
        },
    };
    assert!(
        matches!(
            store.apply_naming(SPACE, &other, &rename_verified).await,
            Err(StoreError::InvalidPlan(_))
        ),
        "a Rename cannot write a slug other than the one it signed"
    );
    // A `CreateTopic` plan that also deletes a topic the op never unnamed is the
    // rule only this check can enforce: `apply_refs` deletes whatever the set
    // says, so without the allowance a second signed op could dissolve a topic by
    // quietly carrying an extra `None` row.
    let delete = sign(NamingOpKind::CreateTopic {
        topic_id: topic(3),
        root,
        slug: "elsewhere".into(),
        default_lens: LensKind::Stream,
    });
    let delete_plan = NamingPlan {
        base: store.space_cursor(SPACE).await.unwrap(),
        op_id: delete.op_id.into(),
        refs: RefChanges {
            topics: [
                (topic(1), None),
                (
                    topic(3),
                    Some(Topic {
                        topic_id: topic(3),
                        slug: "elsewhere".into(),
                        default_lens: LensKind::Stream,
                        original_origin: root,
                        origins: [root].into(),
                        leaves: [root].into(),
                    }),
                ),
            ]
            .into(),
            ..Default::default()
        },
    };
    let delete_verified =
        VerifiedNamingOp::verify(&canonical_cbor(&delete), &FixtureVerifier).unwrap();
    assert!(
        matches!(
            store
                .apply_naming(SPACE, &delete_plan, &delete_verified)
                .await,
            Err(StoreError::InvalidPlan(_))
        ),
        "a CreateTopic cannot also dissolve a topic with no signed Unname"
    );

    // None of the refusals wrote anything, so the topic keeps its original slug
    // and there is still exactly one topic.
    let slug: String = sqlx::query_scalar("SELECT slug FROM topics WHERE topic_id = $1")
        .bind(topic(1).0)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(slug, "general");
    let topics: i64 = sqlx::query_scalar("SELECT count(*) FROM topics")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(topics, 1);
}

#[sqlx::test(migrations = false)]
async fn migration_twice_only_applies_once(pool: PgPool) {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    let first = installed_migrations(&pool).await;
    // 0001 hub schema, 0002 append-only modlog (M1-09), 0003 MLS delivery,
    // 0004 principal key log (RFC 002 §2.5.3, needed so a seeded Hub can
    // resolve author devices), 0005 signed records in the Space stream
    // (RFC 002 §2.5.4, §2.5.8 — the row a grant or delegation lives in, which
    // is what makes authority reconstructible from the log), 0006 the exact Hub
    // clock each governance verdict ran on (so a rebuild re-judges a row at the
    // same millisecond the live verdict did, not at PostgreSQL's later
    // transaction-start `created_at`), and 0007 signed labels in the Space stream
    // (RFC 004 §3.3, RFC 008 §4.1.1 — a label is never a DAG node, so it needs its
    // own Space `seq`, which is what `/labels?after=` filters on), and 0008 the
    // Hub's own receipt instant per node (RFC 001 §4.1 — every rhythm value is
    // `min(authored_at_ms, receipt)`, so the clamp needs a receipt the Hub recorded
    // rather than a client assertion it believed), and 0009 the Space's stored
    // governance chain (RFC 002 §4, RFC 008 §4.1.1 `/policy` — the genesis anchor
    // lives in the all-zero sentinel Space and successors parent on it, so the
    // chain is kept apart from `dag_nodes`), and 0010 the append-only
    // merge-anchor history a rebuild reads instead of the pruned `merge_homes`
    // projection (#131).
    assert_eq!(first.len(), 10);
    store.migrate().await.unwrap();
    assert_eq!(installed_migrations(&pool).await, first);

    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        tables,
        [
            "_sqlx_migrations",
            "blob_refs",
            "blobs",
            "dag_edges",
            "dag_node_merge_anchors",
            "dag_nodes",
            "governance_nodes",
            "merge_homes",
            "mls_commits",
            "mls_history_blobs",
            "mls_key_packages",
            "mls_messages",
            "modlog",
            "move_ledger",
            "principal_key_log",
            "principals",
            "space_events",
            "spaces",
            "topic_leaves",
            "topic_origins",
            "topics",
        ]
    );
}

async fn installed_migrations(pool: &PgPool) -> Vec<(i64, String, Vec<u8>)> {
    sqlx::query_as(
        "SELECT version, installed_on::text, checksum FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}
