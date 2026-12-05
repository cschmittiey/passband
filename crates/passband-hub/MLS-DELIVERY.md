# MLS delivery and encrypted storage

The Hub stores client-produced MLS records, but never joins the group. `MlsService` is an internal API for an already authenticated and authorized caller. It checks the clear MLS header, rejects nonempty clear AAD, and keeps a Commit and its optional Welcome in one log entry. Only clients can verify that a commit is authentic and that a Welcome matches it. The acknowledgement is `(stream_seq, resulting_mls_epoch)`; the commit on playback retains the original **source** MLS epoch. Neither epoch is the Hub's failover/stream epoch.

`fetch_commits` and `fetch_messages` are projections of the **same** space sequence. A gap in either projection can be an event in the other. Private traffic cannot fall through to the signed DAG or its search index. KeyPackage fetches target one live, certified device in the room; they consume ordinary packages under the space lock. A replay cannot make a spent reference usable again. When the target has no fresh package, only its latest unexpired package with the signed LastResort extension can be reused. These APIs do not define cross-Hub lookup, invite authority, or any network frames for those operations.

## Storage

`EncryptedBlobs` requires room authorization at its caller and checks for a space reference before it looks up the object. Use a private local directory or a dedicated private S3 bucket. Both backends use the BLAKE3 of ciphertext as the key and check the hash before any bytes leave the read path. Local writes stage then atomically create the destination; S3 requires `If-None-Match: *` on `PutObject` and uses verified TLS 1.3. Use operator-provided credentials and an endpoint; pass a PEM root if it uses a private CA. Neither backend accepts filenames, keys, MIME types, ThumbHashes, or plaintext digests. An interrupted upload can leave an unreferenced ciphertext object; do not serve the underlying volume directly. If an object fails its hash check, quarantine it using the storage backend before reuploading verified ciphertext; a normal put cannot overwrite it.

Use `HistoryBlobs` for sealed catch-up bundles (RFC 002 section 3.2). Pass an operator TTL, call `purge_expired` on a schedule and alert on purge errors. Reads are refused after expiry even if the sweep has not run. History uses the `history/` prefix, so purging it cannot remove an attachment. For S3, use an unversioned bucket or expire old versions of this prefix too. As with any object store, configure a backstop for orphaned/failed operations; remote writes may succeed even if their acknowledgement is lost. Bound history transfer concurrency at the caller: each transfer holds a DB connection while it coordinates with the sweep. These are internal services: `passband-hub serve` does not expose new endpoints or run a history sweep by default.

## Real backend tests

With a disposable PostgreSQL database role that can create test databases, `DATABASE_URL=... cargo test -p passband-hub` runs the MLS, local-object, and database checks. The two S3 integration tests require a dedicated disposable bucket (they list objects and overwrite one object to check read integrity). Export `PASSBAND_TEST_S3_ENDPOINT` (HTTPS), `PASSBAND_TEST_S3_BUCKET`, `PASSBAND_TEST_S3_CA_FILE` (PEM), `PASSBAND_TEST_S3_ACCESS_KEY`, and `PASSBAND_TEST_S3_SECRET_KEY` before running:

```sh
cargo test -p passband-hub --test blob_store --test mls_delivery -- --include-ignored
```

The S3 tests use path-style requests in `us-east-1`. They fail if explicitly selected and the fixture is missing. The same adapter conformance checks run on disk and S3. The end-to-end checks run an OpenMLS exchange through the Hub service, open it on the client side, and scan each persisted row and object for plaintext canaries.
