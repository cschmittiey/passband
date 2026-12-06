use std::cell::Cell;
use std::sync::Arc;

use passband_core::unfurl::{HandlerError, HttpFetcher, HttpResponse, Registry, UnfurlError, Url};
use passband_core::{Core, CoreError, NodeSigner, SpaceConfig, SystemEnvironment};
use passband_proto::{PrincipalId, Signature, SpaceId, SpaceVisibility};

struct NoSigning;

impl NodeSigner for NoSigning {
    fn author(&self) -> PrincipalId {
        panic!("preview tried using a signing identity")
    }
    fn device_seq(&self) -> u32 {
        panic!("preview tried accessing a device")
    }
    fn sign(&self, _: &[u8]) -> Result<Signature, String> {
        panic!("preview tried signing")
    }
}

struct SenderFetch(Cell<usize>);

impl HttpFetcher for SenderFetch {
    fn get(&self, url: &Url) -> Result<HttpResponse, HandlerError> {
        self.0.set(self.0.get() + 1);
        Ok(HttpResponse {
            final_url: url.clone(),
            content_type: Some("text/html".into()),
            body: b"<meta property='og:title' content='About the book'>".to_vec(),
        })
    }
}

#[test]
fn sender_preview_uses_local_transport_and_leaves_no_outbox_record() {
    let core = Core::open_in_memory(Arc::new(NoSigning), Arc::new(SystemEnvironment)).unwrap();
    let space_id = SpaceId([1; 32]);
    let url = Url::parse("https://book.example/read").unwrap();
    let registry = Registry::builtin();
    let net = SenderFetch(Cell::new(0));

    assert!(
        matches!(core.unfurl_e2ee_draft(space_id, &url, &registry, &net), Err(UnfurlError::Core(CoreError::UnknownSpace(id))) if id == space_id)
    );
    for visibility in [
        SpaceVisibility::PublicSigned,
        SpaceVisibility::UnlistedAuthGated,
    ] {
        core.register_space(SpaceConfig {
            space_id,
            visibility,
        })
        .unwrap();
        assert!(matches!(
            core.unfurl_e2ee_draft(space_id, &url, &registry, &net),
            Err(UnfurlError::NotE2ee)
        ));
    }
    assert_eq!(net.0.get(), 0);

    core.register_space(SpaceConfig {
        space_id,
        visibility: SpaceVisibility::E2eePrivate,
    })
    .unwrap();
    let card = core
        .unfurl_e2ee_draft(space_id, &url, &registry, &net)
        .unwrap();
    assert_eq!(card.title.as_deref(), Some("About the book"));
    assert_eq!(net.0.get(), 1);
    assert_eq!(core.cache().outbox_len().unwrap(), 0);
    assert!(core.cache().snapshot(space_id).unwrap().nodes.is_empty());
}
