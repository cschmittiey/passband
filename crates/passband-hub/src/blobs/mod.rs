// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 002 §3.3 and RFC 003 §4: the byte boundary for encrypted objects.
//! No key, plaintext digest, filename, MIME type or ThumbHash crosses it.
//! Adapters are operator-configured, never constructed from a room URL.

use std::{fmt, future::Future, num::NonZeroU32, path::Path, sync::Arc, time::Duration};

use bytes::Bytes;
use object_store::{
    ClientOptions, ObjectStore, ObjectStoreExt, PutMode,
    aws::{AmazonS3, AmazonS3Builder, S3ConditionalPut},
    client::{HttpClient, HttpConnector},
    local::LocalFileSystem,
    path::Path as ObjectPath,
};
use passband_proto::SpaceId;
use rustls::pki_types::{CertificateDer, pem::PemObject};

use crate::store::{EncryptedBlob, HubStore, StoreError};

mod history;
pub use history::HistoryBlobs;

/// BLAKE3 of the exact ciphertext bytes, not an inner attachment digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobHash(pub [u8; 32]);

impl BlobHash {
    pub fn of(ciphertext: &[u8]) -> Self {
        Self(*blake3::hash(ciphertext).as_bytes())
    }

    fn path(self) -> ObjectPath {
        ObjectPath::from(self.to_string())
    }
}

impl fmt::Display for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&passband_proto::encode_hex(&self.0))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("ciphertext object not found")]
    NotFound,
    #[error("ciphertext does not match its BLAKE3 address")]
    HashMismatch,
    #[error("ciphertext exceeds the configured object limit")]
    TooLarge,
    #[error("object storage failed")]
    Backend(#[source] object_store::Error),
    #[error("S3 HTTPS client configuration failed")]
    Client(#[from] reqwest::Error),
    #[error("S3 TLS configuration failed")]
    Tls(#[from] rustls::Error),
    #[error("S3 CA PEM must contain valid certificates")]
    InvalidCaPem,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<object_store::Error> for BlobError {
    fn from(error: object_store::Error) -> Self {
        match error {
            object_store::Error::NotFound { .. } => Self::NotFound,
            error => Self::Backend(error),
        }
    }
}

/// Internal content-addressed storage. Use [`EncryptedBlobs`] for room-scoped
/// access; knowing an object's hash does not authorize a network download.
pub trait BlobStore: Send + Sync {
    fn put(
        &self,
        hash: BlobHash,
        bytes: Bytes,
    ) -> impl Future<Output = Result<(), BlobError>> + Send;
    fn get(&self, hash: BlobHash) -> impl Future<Output = Result<Bytes, BlobError>> + Send;
}

/// The root is an existing directory on a Hub-owned volume, not served as a
/// static web path or writable by other users. Writes stage and fsync before
/// publishing the hash-named entry atomically.
pub struct LocalBlobStore(LocalFileSystem);

impl LocalBlobStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, BlobError> {
        Ok(Self(
            LocalFileSystem::new_with_prefix(root)?.with_fsync(true),
        ))
    }

    pub fn history(
        &self,
        store: HubStore,
        max_bytes: usize,
        ttl_secs: NonZeroU32,
    ) -> HistoryBlobs<LocalFileSystem> {
        HistoryBlobs::new(store, self.0.clone(), max_bytes, ttl_secs)
    }
}

impl BlobStore for LocalBlobStore {
    async fn put(&self, hash: BlobHash, bytes: Bytes) -> Result<(), BlobError> {
        put(&self.0, hash, bytes).await
    }

    async fn get(&self, hash: BlobHash) -> Result<Bytes, BlobError> {
        get(&self.0, hash).await
    }
}

/// S3-compatible TLS backend. The bucket must be private and support
/// conditional `PutObject` (`If-None-Match: *`). No client-side redirects.
pub struct S3BlobStore(AmazonS3);

#[derive(Debug)]
struct S3Connector(HttpClient);

impl HttpConnector for S3Connector {
    fn connect(&self, _options: &ClientOptions) -> object_store::Result<HttpClient> {
        Ok(self.0.clone())
    }
}

impl S3BlobStore {
    /// Uses an operator-supplied bucket, endpoint and credentials. Overrides
    /// the builder's HTTP connector with a certificate-verifying TLS 1.3-only
    /// client (and optionally additional trusted PEM roots). TLS, redirects,
    /// proxies and deadlines cannot be changed with S3 builder options.
    pub fn new(builder: AmazonS3Builder, ca_pem: Option<&[u8]>) -> Result<Self, BlobError> {
        // Pin this provider instead of inheriting the application's default;
        // aws-lc's groups offer X25519MLKEM768 first. Still interoperate with
        // operator S3 endpoints that do not offer a hybrid group.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = match ca_pem {
            Some(pem) => {
                let certs = CertificateDer::pem_slice_iter(pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| BlobError::InvalidCaPem)?;
                if certs.is_empty() {
                    return Err(BlobError::InvalidCaPem);
                }
                rustls_platform_verifier::Verifier::new_with_extra_roots(certs, provider.clone())?
            },
            None => rustls_platform_verifier::Verifier::new(provider.clone())?,
        };
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .https_only(true)
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5));
        let connector = S3Connector(HttpClient::new(client.build()?));
        Ok(Self(
            builder
                .with_allow_http(false)
                .with_conditional_put(S3ConditionalPut::ETagMatch)
                .with_http_connector(connector)
                .build()?,
        ))
    }

    pub fn history(
        &self,
        store: HubStore,
        max_bytes: usize,
        ttl_secs: NonZeroU32,
    ) -> HistoryBlobs<AmazonS3> {
        HistoryBlobs::new(store, self.0.clone(), max_bytes, ttl_secs)
    }
}

impl BlobStore for S3BlobStore {
    async fn put(&self, hash: BlobHash, bytes: Bytes) -> Result<(), BlobError> {
        put(&self.0, hash, bytes).await
    }

    async fn get(&self, hash: BlobHash) -> Result<Bytes, BlobError> {
        get(&self.0, hash).await
    }
}

fn check_hash(hash: BlobHash, ciphertext: &[u8]) -> Result<(), BlobError> {
    if BlobHash::of(ciphertext) != hash {
        return Err(BlobError::HashMismatch);
    }
    Ok(())
}

async fn put(store: &impl ObjectStore, hash: BlobHash, ciphertext: Bytes) -> Result<(), BlobError> {
    put_at(store, &hash.path(), hash, ciphertext).await
}

async fn put_at(
    store: &impl ObjectStore,
    path: &ObjectPath,
    hash: BlobHash,
    ciphertext: Bytes,
) -> Result<(), BlobError> {
    check_hash(hash, &ciphertext)?;
    match store
        .put_opts(path, ciphertext.into(), PutMode::Create.into())
        .await
    {
        Ok(_) => Ok(()),
        // Don't overwrite a corrupt object or create another S3 version on a
        // retry. Verify the existing bytes before acknowledging the put.
        Err(object_store::Error::AlreadyExists { .. }) => {
            get_at(store, path, hash).await.map(|_| ())
        },
        Err(error) => Err(error.into()),
    }
}

async fn get(store: &impl ObjectStore, hash: BlobHash) -> Result<Bytes, BlobError> {
    get_at(store, &hash.path(), hash).await
}

async fn get_at(
    store: &impl ObjectStore,
    path: &ObjectPath,
    hash: BlobHash,
) -> Result<Bytes, BlobError> {
    let ciphertext = store.get(path).await?.bytes().await?;
    check_hash(hash, &ciphertext)?;
    Ok(ciphertext)
}

/// Room-scoped encrypted metadata + object persistence. All calls require
/// prior authentication and room authorization by the caller. The only blob
/// names and lengths the DB receives are derived from actual ciphertext.
pub struct EncryptedBlobs<S> {
    store: HubStore,
    objects: S,
    max_bytes: usize,
}

impl<S: BlobStore> EncryptedBlobs<S> {
    pub const fn new(store: HubStore, objects: S, max_bytes: usize) -> Self {
        Self {
            store,
            objects,
            max_bytes,
        }
    }

    /// A reference is an opaque delivery key, not an inner DAG NodeId. Object
    /// persistence precedes the transaction: a failed metadata write can
    /// leave an unreferenced object, never a reference to an unwritten one.
    // r[impl req-cry-06]
    pub async fn put(
        &self,
        space: SpaceId,
        envelope_ref: [u8; 32],
        ciphertext: Bytes,
    ) -> Result<BlobHash, BlobError> {
        self.store.require_private_space(space).await?;
        if ciphertext.len() > self.max_bytes {
            return Err(BlobError::TooLarge);
        }
        let ciphertext_len = u64::try_from(ciphertext.len()).map_err(|_| BlobError::TooLarge)?;
        let hash = BlobHash::of(&ciphertext);
        self.objects.put(hash, ciphertext).await?;
        self.store
            .register_encrypted_blob(
                space,
                EncryptedBlob {
                    ciphertext_hash: hash.0,
                    ciphertext_len,
                    envelope_ref,
                },
            )
            .await?;
        Ok(hash)
    }

    /// No reference in this space means no object lookup, including on S3.
    pub async fn get(&self, space: SpaceId, hash: BlobHash) -> Result<Bytes, BlobError> {
        if !self.store.has_encrypted_blob(space, hash.0).await? {
            return Err(BlobError::NotFound);
        }
        self.objects.get(hash).await
    }
}
