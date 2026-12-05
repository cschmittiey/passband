// SPDX-License-Identifier: AGPL-3.0-only
//! The persisted, append-only modlog (RFC 005 §4, `REQ-AGT-04`).

mod common;

use common::{AUTHOR, FixtureVerifier, key, store};
use passband_hub::modlog::ModlogDraft;
use passband_hub::store::{StoreError, VerifiedNode};
use passband_proto::{
    Decision, DelegationId, DelegationRef, LensKind, Node, NodeId, NodePayload, PROTOCOL_VERSION,
    PrincipalId, ProposalDecision, ProposalPayload, ProposedAction, Signature, SpaceId,
    SpaceVisibility, WireNode, canonical_cbor, node_id, wire_node,
};
use sqlx::PgPool;

const SPACE: SpaceId = SpaceId([0x61; 32]);

fn signed(payload: &NodePayload, nonce: u128) -> WireNode {
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: SPACE,
            parents: vec![],
            author: AUTHOR,
            device_seq: u32::MAX,
            authored_at_ms: 1_700_000_000_000,
            kind: payload.kind(),
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: nonce.to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        payload,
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

async fn append(store: &passband_hub::store::HubStore, wire: &WireNode) -> NodeId {
    let bytes = canonical_cbor(wire);
    let verified = VerifiedNode::verify(&bytes, &FixtureVerifier).unwrap();
    store.append_node(SPACE, &verified).await.unwrap();
    verified.node_id()
}

// r[verify req-agt-04+2]
#[sqlx::test(migrations = false)]
async fn decisions_log_signer_delegator_and_approver_append_only(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 7)
        .await
        .unwrap();
    let on_behalf_of = DelegationRef {
        cert_id: DelegationId::from_bytes([0xce; 32]),
        delegator: PrincipalId([0xde; 32]),
    };
    let proposal = append(
        &store,
        &signed(
            &NodePayload::Proposal(ProposalPayload {
                proposal_id: NodeId([0; 32]),
                target_space: SPACE,
                summary: "carve the tangent".into(),
                action: ProposedAction::NameTopic {
                    tops: vec![NodeId([1; 32])],
                    slug: "tangent".into(),
                    default_lens: LensKind::Stream,
                },
                on_behalf_of: Some(on_behalf_of.clone()),
                expires_at_ms: None,
            }),
            1,
        ),
    )
    .await;
    let mut decision_nodes = vec![];
    for (nonce, decision) in [
        (2, Decision::Approve),
        (
            3,
            Decision::Enacted {
                note: Some("done".into()),
            },
        ),
    ] {
        decision_nodes.push(
            append(
                &store,
                &signed(
                    &NodePayload::ProposalDecision(ProposalDecision {
                        proposal,
                        decision: decision.clone(),
                        plan_digest: [9; 32].into(),
                    }),
                    nonce,
                ),
            )
            .await,
        );
    }
    let draft = ModlogDraft {
        signer: AUTHOR,
        on_behalf_of: Some(on_behalf_of.clone()),
        approver: AUTHOR,
        proposal,
        decision_node: decision_nodes[0],
        decision: Decision::Approve,
        plan_digest: [9; 32],
    };
    let seq = store.append_modlog(SPACE, &draft).await.unwrap();
    // Idempotent retry; a different story for the same decision is refused.
    assert_eq!(store.append_modlog(SPACE, &draft).await.unwrap(), seq);
    let mut changed = draft.clone();
    changed.plan_digest = [8; 32];
    assert!(matches!(
        store.append_modlog(SPACE, &changed).await,
        Err(StoreError::InvalidPlan(_))
    ));
    // The database checks the principals against the stored node authors.
    let mut lie = draft.clone();
    lie.decision_node = decision_nodes[1];
    lie.decision = Decision::Enacted {
        note: Some("done".into()),
    };
    lie.signer = PrincipalId([0x77; 32]);
    assert!(matches!(
        store.append_modlog(SPACE, &lie).await,
        Err(StoreError::InvalidPlan(_))
    ));
    // A direct decision records no on_behalf_of.
    let direct = ModlogDraft {
        on_behalf_of: None,
        decision_node: decision_nodes[1],
        decision: Decision::Enacted {
            note: Some("done".into()),
        },
        ..draft.clone()
    };
    store.append_modlog(SPACE, &direct).await.unwrap();

    let log = store.modlog(SPACE).await.unwrap();
    assert_eq!(log.len(), 2, "exactly one row per decision");
    assert_eq!(log[0].signer, AUTHOR);
    assert_eq!(log[0].approver, AUTHOR);
    assert_eq!(log[0].on_behalf_of, Some(on_behalf_of));
    assert_eq!(log[0].applied_seq, seq);
    assert_eq!(log[1].on_behalf_of, None);
    assert_eq!(
        log[1].decision,
        Decision::Enacted {
            note: Some("done".into())
        }
    );
    assert!(log[0].applied_seq < log[1].applied_seq);

    // Append-only, enforced by the database.
    for statement in [
        "UPDATE modlog SET approver_id = signer_id",
        "DELETE FROM modlog",
        "TRUNCATE modlog",
    ] {
        assert!(
            sqlx::query(statement).execute(&pool).await.is_err(),
            "{statement} must be refused"
        );
    }
    assert_eq!(store.modlog(SPACE).await.unwrap(), log);
}

#[sqlx::test(migrations = false)]
async fn e2ee_spaces_keep_no_plaintext_modlog(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::E2eePrivate, 7)
        .await
        .unwrap();
    let draft = ModlogDraft {
        signer: AUTHOR,
        on_behalf_of: None,
        approver: AUTHOR,
        proposal: NodeId([1; 32]),
        decision_node: NodeId([2; 32]),
        decision: Decision::Dismiss,
        plan_digest: [0; 32],
    };
    assert!(matches!(
        store.append_modlog(SPACE, &draft).await,
        Err(StoreError::WrongVisibility)
    ));
}
