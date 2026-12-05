// SPDX-License-Identifier: AGPL-3.0-only

use bytes::Bytes;
use object_store::{ObjectStoreExt, path::Path};
use passband_hub::blobs::{BlobError, BlobHash, BlobStore, LocalBlobStore, S3BlobStore};

mod s3_fixture;

async fn conformance(store: &impl BlobStore, bytes: Bytes) -> BlobHash {
    let hash = BlobHash::of(&bytes);
    let other = BlobHash::of(b"incorrect content address");
    let missing = store.get(hash).await;
    assert!(
        matches!(missing, Err(BlobError::NotFound)),
        "unexpected missing-object result: {missing:?}"
    );
    assert!(matches!(
        store.put(other, bytes.clone()).await,
        Err(BlobError::HashMismatch)
    ));
    assert!(matches!(store.get(other).await, Err(BlobError::NotFound)));
    let (a, b) = tokio::join!(
        store.put(hash, bytes.clone()),
        store.put(hash, bytes.clone())
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(store.get(hash).await.unwrap(), bytes);
    store.put(hash, bytes.clone()).await.unwrap();
    assert_eq!(store.get(hash).await.unwrap(), bytes);
    hash
}

async fn rejects_corruption(store: &impl BlobStore, hash: BlobHash, original: Bytes) {
    assert!(matches!(
        store.get(hash).await,
        Err(BlobError::HashMismatch)
    ));
    assert!(matches!(
        store.put(hash, original).await,
        Err(BlobError::HashMismatch)
    ));
}

#[tokio::test]
async fn local_ciphertext_cas_conformance() {
    let tmp = tempfile::tempdir().unwrap();
    let store = LocalBlobStore::new(tmp.path()).unwrap();
    let original = Bytes::from_static(b"blob store sees only opaque bytes");
    let hash = conformance(&store, original.clone()).await;
    let path = tmp.path().join(hash.to_string());
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    std::fs::write(&path, b"corrupted object").unwrap();
    rejects_corruption(&store, hash, original).await;
}

#[tokio::test]
#[ignore = "requires a dedicated TLS S3 test bucket"]
async fn s3_ciphertext_cas_conformance() {
    let (builder, ca, admin) = s3_fixture::fixture();
    let store = S3BlobStore::new(builder, Some(&ca)).unwrap();
    let nonce = tempfile::tempdir().unwrap();
    let original = Bytes::from(format!(
        "opaque test object from {}",
        nonce.path().display()
    ));
    let hash = conformance(&store, original.clone()).await;
    let path = Path::from(hash.to_string());
    assert_eq!(
        admin.get(&path).await.unwrap().bytes().await.unwrap(),
        original
    );
    admin
        .put(&path, Bytes::from_static(b"corrupted object").into())
        .await
        .unwrap();
    rejects_corruption(&store, hash, original).await;
    admin.delete(&path).await.unwrap();
}
