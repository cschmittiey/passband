// SPDX-License-Identifier: AGPL-3.0-only

use object_store::{
    Certificate, ClientOptions,
    aws::{AmazonS3, AmazonS3Builder},
};

/// Dedicated, disposable bucket: tests list it and deliberately damage/delete
/// their own objects. With `--ignored`, missing fixture settings are failures.
pub fn fixture() -> (AmazonS3Builder, Vec<u8>, AmazonS3) {
    let get = |name| std::env::var(name).expect(name);
    let ca = std::fs::read(get("PASSBAND_TEST_S3_CA_FILE")).unwrap();
    let builder = AmazonS3Builder::new()
        .with_endpoint(get("PASSBAND_TEST_S3_ENDPOINT"))
        .with_region("us-east-1")
        .with_bucket_name(get("PASSBAND_TEST_S3_BUCKET"))
        .with_access_key_id(get("PASSBAND_TEST_S3_ACCESS_KEY"))
        .with_secret_access_key(get("PASSBAND_TEST_S3_SECRET_KEY"));
    let admin = builder
        .clone()
        .with_client_options(
            ClientOptions::new().with_root_certificate(Certificate::from_pem(&ca).unwrap()),
        )
        .build()
        .unwrap();
    (builder, ca, admin)
}
