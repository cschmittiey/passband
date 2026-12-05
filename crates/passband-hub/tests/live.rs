// SPDX-License-Identifier: AGPL-3.0-only

//! End-to-end live session behaviour against PostgreSQL: admission, delta sync,
//! write fan-out, and the guards around them (RFC 003 §2.3, §3.2; RFC 008 §4.1).
//!
//! These run against a real store because the whole point is that the fan-out
//! streams what the store committed, in commit order, rather than whatever a
//! dispatching task happened to hand it.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::StreamCursor;
use passband_hub::admission::{ClaimedDevice, sign_possession};
use passband_hub::fanout::{Delivery, Fanout};
use passband_hub::hub::{DeviceResolver, LiveConfig, LiveHub, StaticDevices};
use passband_hub::pump::FrameService;
use passband_hub::session::{
    CloseReason, DeliveryStream, Outgoing, Reaction, Session, SessionHost,
};
use passband_hub::store::{HubStore, SignatureVerifier, VerifiedNode};
use passband_proto::{
    DeviceCert, Frame, Hello, MessagePayload, Node, NodeId, NodeKind, NodePayload,
    PROTOCOL_VERSION, PrincipalId, Signature, SpaceId, SpaceVisibility, StreamCursor as WireCursor,
    WireNode, canonical_cbor, node_id, wire_node,
};
use sqlx::PgPool;

const SPACE: SpaceId = SpaceId([0x41; 32]);
const UNLISTED: SpaceId = SpaceId([0x42; 32]);
const AUTHOR: PrincipalId = PrincipalId([0x43; 32]);
const DEVICE_SEQ: u32 = 7;
const EXPORTER: &[u8] = b"exporter-from-the-handshake";
const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn device_key() -> SigningKey {
    SigningKey::from([0x44; 32])
}

fn claimed_device() -> ClaimedDevice {
    ClaimedDevice {
        principal: AUTHOR,
        device_seq: DEVICE_SEQ,
        ed25519: VerificationKey::from(&device_key()).to_bytes(),
        ml_dsa_65: None,
    }
}

fn devices() -> StaticDevices {
    let mut devices = StaticDevices::default();
    devices.insert(claimed_device());
    devices
}

/// Node signatures checked against the same table the Hub resolves devices from.
struct DeviceSignatures(StaticDevices);

impl SignatureVerifier for DeviceSignatures {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool {
        let Some(device) = self.0.resolve(principal, device_seq) else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(passband_proto::SignatureContext::from_wire)
        else {
            return false;
        };
        passband_crypto::verify_signature(
            context,
            digest,
            &device.ed25519,
            device.ml_dsa_65.as_deref(),
            signature,
        )
        .is_ok()
    }
}

fn signed_message(space: SpaceId, nonce: u32, parents: Vec<NodeId>, body: &str) -> WireNode {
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
            device_seq: DEVICE_SEQ,
            authored_at_ms: 1_700_000_000_000 + i64::from(nonce),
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
        device_key()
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
        .create_space(SPACE, SpaceVisibility::PublicSigned, 3)
        .await
        .unwrap();
    store
        .create_space(UNLISTED, SpaceVisibility::UnlistedAuthGated, 3)
        .await
        .unwrap();
    store
}

fn hub(store: HubStore) -> LiveHub {
    LiveHub::with_devices(store, Fanout::default(), LiveConfig::default(), devices())
}

fn guest_hello(cursor: StreamCursor) -> Hello {
    Hello::Guest {
        space_cursors: vec![(
            SPACE,
            WireCursor {
                epoch: cursor.epoch,
                seq: cursor.seq,
            },
        )],
    }
}

fn member_hello(cursor: StreamCursor, nonce: [u8; 32], exporter: &[u8]) -> Hello {
    let signature = sign_possession(&nonce, exporter, |message| {
        Signature::Ed25519(device_key().sign(message).to_bytes())
    });
    Hello::Authenticated {
        space_cursors: vec![(
            SPACE,
            WireCursor {
                epoch: cursor.epoch,
                seq: cursor.seq,
            },
        )],
        device_cert: Box::new(DeviceCert {
            principal: AUTHOR,
            device_seq: DEVICE_SEQ,
            device_ed25519: minicbor::bytes::ByteArray::from(claimed_device().ed25519),
            device_ml_dsa_65: None,
            expires_at_ms: i64::MAX,
        }),
        hub_nonce: nonce,
        possession_signature: signature,
        tls_exporter: Some(exporter.to_vec()),
    }
}

async fn subscribe(hub: &LiveHub, space: SpaceId) -> DeliveryStream {
    SessionHost::subscribe(hub, space)
        .await
        .expect("the Space's cursor is readable")
}

fn batch(frame: Frame) -> Vec<u8> {
    passband_hub::session::encode_batch(&[Outgoing {
        space: None,
        cursor: None,
        frame: Box::new(frame),
    }])
}

/// The next durable delivery, or a panic naming the wait.
async fn next_durable(stream: &mut DeliveryStream) -> (StreamCursor, Frame) {
    loop {
        let delivery = tokio::time::timeout(Duration::from_secs(5), stream.recv())
            .await
            .expect("a delivery within the timeout")
            .expect("the stream is open");
        if let Delivery::Durable { cursor, frame } = delivery {
            return (cursor, *frame);
        }
    }
}

/// Commits a node straight to the store, as a writer would, and returns its id.
async fn commit(store: &HubStore, wire: &WireNode) -> NodeId {
    let bytes = canonical_cbor(wire);
    let verified = VerifiedNode::verify(&bytes, &DeviceSignatures(devices())).unwrap();
    store.append_node(SPACE, &verified).await.unwrap();
    node_id(&wire.envelope)
}

// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_forged_possession_proof_is_refused_and_subscribes_nothing(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let nonce = hub.issue_nonce(EXPORTER);
    let mut hello = member_hello(StreamCursor::new(3, 0), nonce, EXPORTER);
    if let Hello::Authenticated {
        possession_signature,
        ..
    } = &mut hello
    {
        // A `DeviceCert` is public, so presenting one and signing nothing is
        // exactly the case REQ-SYN-08 names.
        *possession_signature = Signature::Ed25519([0; 64]);
    }
    assert!(
        Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
            .await
            .is_err(),
        "a forged possession proof must be refused"
    );
    assert_eq!(hub.fanout().subscriber_count(), 0, "nothing was subscribed");

    // A genuine proof still works afterwards: the forged attempt must not have
    // consumed the Hub's ability to admit this device.
    let fresh = hub.issue_nonce(EXPORTER);
    let good = member_hello(StreamCursor::new(3, 0), fresh, EXPORTER);
    assert!(
        Session::hello(&hub, PEER, &good, Some(EXPORTER), 0)
            .await
            .is_ok()
    );
}

// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_possession_proof_is_bound_to_its_connection(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let nonce = hub.issue_nonce(EXPORTER);
    let hello = member_hello(StreamCursor::new(3, 0), nonce, EXPORTER);
    // The same bytes on another connection: a captured `Hello` must not work.
    assert!(
        Session::hello(&hub, PEER, &hello, Some(b"another connection"), 0)
            .await
            .is_err(),
        "the proof is bound to the connection it was issued for"
    );
    // And the legitimate client is not locked out by somebody else's attempt.
    assert!(
        Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
            .await
            .is_ok()
    );
}

/// The nonce store must enforce the connection binding on its own, not only via
/// the `Hello`'s own (client-supplied) copy of the exporter: a client that omits
/// `tls_exporter` must still be refused when it presents the nonce on another
/// connection.
// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_proof_with_no_claimed_exporter_is_still_bound_by_the_nonce(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let nonce = hub.issue_nonce(EXPORTER);
    let mut hello = member_hello(StreamCursor::new(3, 0), nonce, EXPORTER);
    if let Hello::Authenticated { tls_exporter, .. } = &mut hello {
        // The client declines to say which connection it is on. The Hub still
        // knows, because the nonce was issued against a specific exporter.
        *tls_exporter = None;
    }
    assert!(
        Session::hello(&hub, PEER, &hello, Some(b"another connection"), 0)
            .await
            .is_err(),
        "the nonce, not the client's claim, binds the proof"
    );
    // On the right connection the same Hello is admitted, so the refusal above is
    // about the connection and not about the missing field.
    assert!(
        Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
            .await
            .is_ok()
    );
}

// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_nonced_proof_is_single_use(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let nonce = hub.issue_nonce(EXPORTER);
    let hello = member_hello(StreamCursor::new(3, 0), nonce, EXPORTER);
    assert!(
        Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
            .await
            .is_ok()
    );
    // Replaying the same admitted `Hello` on the same connection must fail: the
    // nonce was redeemed.
    assert!(
        Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
            .await
            .is_err(),
        "a hello cannot be replayed"
    );
}

// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn a_member_hello_without_an_exporter_is_refused(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let nonce = hub.issue_nonce(EXPORTER);
    let hello = member_hello(StreamCursor::new(3, 0), nonce, EXPORTER);
    // A transport that cannot expose an exporter cannot bind a proof, so it must
    // refuse rather than accept an unbound one.
    assert!(
        Session::hello(&hub, PEER, &hello, None, 0).await.is_err(),
        "an unbound possession proof is not a proof"
    );
}

// r[verify req-syn-02]
#[sqlx::test(migrations = false)]
async fn a_guest_and_a_member_both_receive_the_posted_frame_with_its_cursor(pool: PgPool) {
    let store = store(&pool).await;
    let hub = hub(store.clone());

    // Subscribe before the write, exactly as the pump does after `Hello`.
    let mut guest = subscribe(&hub, SPACE).await;
    let nonce = hub.issue_nonce(EXPORTER);
    let hello = member_hello(StreamCursor::new(3, 0), nonce, EXPORTER);
    let (mut member, reaction) = Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
        .await
        .expect("the member is admitted");
    assert!(
        matches!(reaction.frames[0].frame.as_ref(), Frame::HelloAck(_)),
        "the first frame is the ack"
    );
    let mut member_stream = subscribe(&hub, SPACE).await;

    let wire = signed_message(SPACE, 1, vec![], "hello from a live session");
    let reaction = hub.dispatch(&mut member, Frame::Node(wire.clone())).await;
    assert!(
        reaction.frames.is_empty(),
        "a write is acknowledged by the stream, not by an extra frame"
    );

    let (member_cursor, member_frame) = next_durable(&mut member_stream).await;
    let (guest_cursor, guest_frame) = next_durable(&mut guest).await;
    assert_eq!(member_cursor, guest_cursor, "one cursor for one commit");
    assert_eq!(guest_cursor.epoch, 3);
    assert_eq!(guest_cursor.seq, 1);
    for frame in [&member_frame, &guest_frame] {
        match frame {
            Frame::Node(received) => {
                assert_eq!(node_id(&received.envelope), node_id(&wire.envelope))
            },
            other => panic!("expected a Node frame, got {other:?}"),
        }
    }

    // The next write is published at the next cursor, not re-sent at the first.
    let second = signed_message(SPACE, 2, vec![node_id(&wire.envelope)], "second");
    let reaction = hub.dispatch(&mut member, Frame::Node(second.clone())).await;
    assert!(reaction.frames.is_empty());
    let (cursor, frame) = next_durable(&mut guest).await;
    assert_eq!(cursor.seq, 2);
    match frame {
        Frame::Node(received) => {
            assert_eq!(node_id(&received.envelope), node_id(&second.envelope))
        },
        other => panic!("expected a Node frame, got {other:?}"),
    }
}

/// Two writers that overlap in the store's lock can commit out of call order.
/// The ordered reader publishes the committed log order, not the order the
/// calls happened, which is exactly the review finding this design fixes.
///
/// Both writers are spawned *before* either commits, so the reader is running
/// and its cursor is behind them; that is what makes this a live-ordering test
/// rather than a history test.
// r[verify req-syn-02]
#[sqlx::test(migrations = false)]
async fn frames_are_published_in_commit_order_not_call_order(pool: PgPool) {
    let store = store(&pool).await;
    let hub = hub(store.clone());

    // A member session subscribes, which starts the reader at the current
    // cursor. Both writes below land after that, so both are live events.
    let nonce = hub.issue_nonce(EXPORTER);
    let hello = member_hello(StreamCursor::new(3, 0), nonce, EXPORTER);
    let (mut writer, _) = Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
        .await
        .expect("writer admitted");
    let mut stream = subscribe(&hub, SPACE).await;

    // "second" is committed first, then "first": a publisher that used call
    // order would deliver them the other way round, or drop one.
    let first = signed_message(SPACE, 11, vec![], "first");
    let second = signed_message(SPACE, 12, vec![], "second");
    commit(&store, &second).await;
    commit(&store, &first).await;

    // A live write wakes the reader, which then publishes *everything* committed
    // after its cursor, in log order: seq 1 (second), 2 (first), 3 (third).
    let third = signed_message(SPACE, 13, vec![], "third");
    let reaction = hub.dispatch(&mut writer, Frame::Node(third.clone())).await;
    assert!(reaction.frames.is_empty());

    let mut seqs = Vec::new();
    for _ in 0..3 {
        let (cursor, _) = next_durable(&mut stream).await;
        seqs.push(cursor.seq);
    }
    assert_eq!(
        seqs,
        vec![1, 2, 3],
        "published in commit order (second, first, third), got {seqs:?}"
    );
}

// r[verify req-eco-04]
#[sqlx::test(migrations = false)]
async fn a_guest_write_is_refused_and_its_read_access_survives(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let (guest, _) = Session::hello(
        &hub,
        PEER,
        &guest_hello(StreamCursor::new(3, 0)),
        Some(EXPORTER),
        0,
    )
    .await
    .expect("guest admitted");
    let wire = signed_message(SPACE, 21, vec![], "a guest cannot do this");
    let refused = guest.accept(&batch(Frame::Node(wire)));
    assert!(
        matches!(
            refused,
            Err(Reaction { frames, close: None })
                if matches!(frames[0].frame.as_ref(), Frame::Refusal(_))
        ),
        "a guest write is refused with a code, not a close"
    );
    assert!(
        guest.reads(SPACE),
        "the read stream it may have is untouched"
    );
}

// r[verify req-eco-01]
#[sqlx::test(migrations = false)]
async fn a_guest_asking_for_an_unlisted_space_is_refused(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let hello = Hello::Guest {
        space_cursors: vec![(UNLISTED, WireCursor { epoch: 3, seq: 0 })],
    };
    let refused = Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0).await;
    let Err(reaction) = refused else {
        panic!("an unlisted Space must not be readable by a guest");
    };
    assert!(
        matches!(reaction.frames[0].frame.as_ref(), Frame::Refusal(_)),
        "the guest is refused, with no detail about the Space"
    );
    assert_eq!(hub.fanout().subscriber_count(), 0);
}

/// A `Hello` mid-session would re-admit a live session, so it closes instead.
#[sqlx::test(migrations = false)]
async fn a_second_hello_closes_the_session(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let (guest, _) = Session::hello(
        &hub,
        PEER,
        &guest_hello(StreamCursor::new(3, 0)),
        Some(EXPORTER),
        0,
    )
    .await
    .expect("guest admitted");
    assert!(matches!(
        guest.accept(&batch(Frame::Hello(guest_hello(StreamCursor::new(3, 0))))),
        Err(Reaction {
            close: Some(CloseReason::ProtocolViolation),
            ..
        })
    ));
}

/// A batch that will not decode closes the session: there is no frame to refuse
/// with, and guessing would be worse than closing.
#[sqlx::test(migrations = false)]
async fn an_undecodable_batch_closes_the_session(pool: PgPool) {
    let hub = hub(store(&pool).await);
    let (guest, _) = Session::hello(
        &hub,
        PEER,
        &guest_hello(StreamCursor::new(3, 0)),
        Some(EXPORTER),
        0,
    )
    .await
    .expect("guest admitted");
    assert!(matches!(
        guest.accept(&[0xff, 0xff, 0xff, 0x7f, 0x00]),
        Err(Reaction {
            close: Some(CloseReason::ProtocolViolation),
            ..
        })
    ));
}

/// A reconnect with an old cursor gets exactly the events it missed, in order,
/// and the ack names the cursor it was brought to (RFC 003 §2.3).
// r[verify req-syn-02]
#[sqlx::test(migrations = false)]
async fn a_reconnect_streams_exactly_the_missed_deltas(pool: PgPool) {
    let store = store(&pool).await;
    let hub = hub(store.clone());
    let mut parents = Vec::new();
    for nonce in 0..3 {
        let wire = signed_message(SPACE, 40 + nonce, parents.clone(), "history");
        parents = vec![node_id(&wire.envelope)];
        commit(&store, &wire).await;
    }

    // A client that saw seq 1 asks for the rest.
    let hello = Hello::Guest {
        space_cursors: vec![(SPACE, WireCursor { epoch: 3, seq: 1 })],
    };
    let (_session, reaction) = Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
        .await
        .expect("guest admitted");
    let ack = match reaction.frames[0].frame.as_ref() {
        Frame::HelloAck(ack) => ack,
        other => panic!("expected HelloAck first, got {other:?}"),
    };
    assert_eq!(ack.deltas_available[0].hub_cursor.seq, 3);
    let deltas: Vec<_> = reaction.frames[1..]
        .iter()
        .filter_map(|outgoing| match outgoing.frame.as_ref() {
            Frame::Node(node) => Some(node_id(&node.envelope)),
            _ => None,
        })
        .collect();
    assert_eq!(deltas.len(), 2, "seq 2 and 3, not the whole history");
    assert!(
        reaction.frames[1..]
            .iter()
            .all(|outgoing| outgoing.cursor == Some(StreamCursor::new(3, 3))),
        "every delta reports the cursor the plan reached"
    );
}

/// An epoch change asks for a frontier diff, and the session must **not** claim
/// to have reached the Hub's cursor while it waits for one.
///
/// This is the data-loss case: if the session advanced to the Hub's cursor on a
/// frontier diff, the next live frame would pass `deliver`'s overlap check and
/// be handed to a client whose DAG is missing everything between its old epoch
/// and now — accepted silently, unrecoverable locally.
// r[verify req-syn-02]
#[sqlx::test(migrations = false)]
async fn a_frontier_diff_leaves_the_session_at_the_clients_cursor(pool: PgPool) {
    let store = store(&pool).await;
    let hub = hub(store.clone());
    let mut parents = Vec::new();
    for nonce in 0..3 {
        let wire = signed_message(SPACE, 60 + nonce, parents.clone(), "before the reset");
        parents = vec![node_id(&wire.envelope)];
        commit(&store, &wire).await;
    }

    // The client thinks it is at seq 1 in epoch 3; the Hub has moved on to a new
    // epoch (a failover), so a `seq` delta cannot describe the gap.
    store.reset_epoch(SPACE, 4).await.unwrap();
    let hello = Hello::Guest {
        space_cursors: vec![(SPACE, WireCursor { epoch: 3, seq: 1 })],
    };
    let (session, reaction) = Session::hello(&hub, PEER, &hello, Some(EXPORTER), 0)
        .await
        .expect("guest admitted");

    let ack = match reaction.frames[0].frame.as_ref() {
        Frame::HelloAck(ack) => ack,
        other => panic!("expected HelloAck first, got {other:?}"),
    };
    assert!(
        ack.deltas_available[0].deltas_available,
        "a frontier exchange is owed, so the client must be told to fetch one"
    );
    assert_eq!(
        ack.deltas_available[0].hub_cursor.seq, 1,
        "the ack names the cursor the session actually reached, not the Hub's"
    );
    assert!(
        session.awaiting_frontier(SPACE),
        "the session knows it still owes a frontier exchange"
    );
    assert_eq!(
        session.cursor(SPACE),
        Some(StreamCursor::new(3, 1)),
        "the session stays at the client's cursor, so no live frame can slip past"
    );
    assert_eq!(
        reaction.frames.len(),
        1,
        "a frontier diff sends no delta frames, because Hello carries no leaves"
    );

    // A live frame committed after that point is withheld, not forwarded: the
    // client cannot apply it without the history in between.
    let live = signed_message(SPACE, 99, parents, "after the reset");
    let wire = commit(&store, &live).await;
    assert!(
        session
            .deliver(
                SPACE,
                Delivery::Durable {
                    cursor: StreamCursor::new(4, 4),
                    frame: Box::new(Frame::Node(live)),
                }
            )
            .is_none(),
        "a live frame must not be delivered to a session awaiting a frontier diff ({wire})"
    );

    // A fresh client that already has the new epoch is up to date instead.
    let current = Hello::Guest {
        space_cursors: vec![(SPACE, WireCursor { epoch: 4, seq: 4 })],
    };
    let (fresh, _) = Session::hello(&hub, PEER, &current, Some(EXPORTER), 0)
        .await
        .expect("guest admitted");
    assert!(!fresh.awaiting_frontier(SPACE));
    assert_eq!(fresh.cursor(SPACE), Some(StreamCursor::new(4, 4)));
}
