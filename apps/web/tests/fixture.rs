// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback-only test process; serves the real guest router over the sealed Hub fixture.

use std::{collections::BTreeMap, error::Error, net::Ipv4Addr, time::SystemTime};

use passband_hub::{
    labels::LabelDenial,
    moderation::{RenderOutcome, resolve, resolve_with_denials},
    store::{KeyLogDevices, PurgeReason},
};
use passband_proto::{
    AuthorEvidence, BoardPage, LabelSeverity, LabelTarget, NodeId, NodeKind, PayloadState,
    Signature, WireNode, canonical_cbor, canonical_decode, decode_wire_node, encode_hex, node_id,
};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;

#[path = "../../../crates/passband-hub/tests/tier1/fixture.rs"]
mod fixture;
#[path = "../../../crates/passband-hub/tests/tier1/hub.rs"]
mod hub;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let url = std::env::var("TIER1_DATABASE_URL")?;
    let pool = PgPoolOptions::new().connect(&url).await?;
    let empty: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE relnamespace = current_schema()::regnamespace)",
    )
    .fetch_one(&pool)
    .await?;
    if !empty {
        return Err("use a fresh, empty Tier 1 test database".into());
    }
    let (store, fixture) = hub::loaded(&pool).await;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let devices = store.device_table().await?;
    let now = SystemTime::UNIX_EPOCH.elapsed()?.as_millis().try_into()?;
    let moderation: BTreeMap<_, _> = fixture
        .posts
        .iter()
        .map(|post| {
            let id = node_id(&post.envelope);
            let labels: Vec<_> = fixture.labels_for(id).into_iter().cloned().collect();
            let mode = match resolve(&labels, &devices, now).outcome {
                RenderOutcome::Hidden => "hide",
                RenderOutcome::Blurred => "blur",
                RenderOutcome::Collapsed => "collapse",
                RenderOutcome::Visible => "visible",
            };
            (id.to_hex(), mode)
        })
        .collect();
    let child = fixture
        .posts
        .iter()
        .find_map(|post| {
            let id = node_id(&post.envelope).to_hex();
            (post.envelope.parents.contains(&fixture.merge) && moderation[&id] != "hide")
                .then_some(id)
        })
        .expect("the merge has a visible direct reply");
    let hybrid_labels = fixture
        .labels
        .iter()
        .filter(|entry| matches!(entry.label.signature, Signature::Hybrid { .. }))
        .count();
    let extra = &fixture.extra_label.label;
    let LabelTarget::Node { id: refresh_target } = extra.target else {
        return Err("the sealed refresh control must label a node".into());
    };
    assert_eq!(moderation[&refresh_target.to_hex()], "visible");
    println!(
        "{}",
        json!({
            "origin": format!("http://{}", listener.local_addr()?),
            "space": fixture.space.to_hex(),
            "topicCount": fixture.naming.len(),
            "postCount": fixture.posts.len(),
            "moderation": moderation,
            "labelSchemes": { "ed25519": fixture.labels.len() - hybrid_labels, "hybrid": hybrid_labels },
            "unlisted": fixture::UNLISTED_SPACE.to_hex(),
            "unlistedNode": node_id(&fixture.unlisted[0].envelope).to_hex(),
            "encrypted": fixture::E2EE_SPACE.to_hex(),
            "merge": fixture.merge.to_hex(),
            "mergeParents": [fixture.merge_parents.0.to_hex(), fixture.merge_parents.1.to_hex()],
            "mergeChild": child,
            "purged": fixture.purged.to_hex(),
            "refreshTarget": refresh_target.to_hex(),
            "refreshLabel": extra.reason.as_ref().map_or(extra.code.clone(), |reason| format!("{}: {reason}", extra.code)),

        })
    );
    let app = hub::app(&store);
    let (lines, mut input) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let control = async {
        let mut refreshed = false;
        while let Some(line) = input.recv().await {
            let words: Vec<_> = line.split_whitespace().collect();
            match words[..] {
                ["refresh"] if !refreshed => {
                    // Test driver only, never an HTTP mutation route. The
                    // baseline 500-post run is complete before this update.
                    store.append_label(fixture.space, extra).await?;
                    store
                        .purge_payload(refresh_target, PurgeReason::Redaction)
                        .await?;
                    refreshed = true;
                    println!("{}", json!({"refreshed": true}));
                },
                // The negative-control phase: the harness passes a genuine
                // response from the real router and serves back this result.
                ["tamper", case, bytes] => {
                    let reply = match decode_hex(bytes)
                        .and_then(|bytes| tamper(case, &bytes, &devices, now, &moderation))
                    {
                        Ok(Some((bytes, target))) => json!({
                            "tampered": encode_hex(&bytes),
                            "target": target.map(|id| id.to_hex()),
                        }),
                        Ok(None) => json!({"tampered": null}),
                        Err(error) => json!({"error": error.to_string()}),
                    };
                    println!("{reply}");
                },
                _ => return Err::<(), Box<dyn Error>>(format!("unknown control {line:?}").into()),
            }
        }
        Ok(())
    };
    let server = axum::serve(listener, app).into_future();
    tokio::select! {
        result = server => result?,
        result = control => result?,
    }
    Ok(())
}

type Tampered = Option<(Vec<u8>, Option<NodeId>)>;

/// Decodes a served value and proves its canonical encoding is the exact served
/// bytes, so the one mutation below is the only difference in the response.
fn exact<T>(bytes: &[u8]) -> Result<T, Box<dyn Error>>
where
    T: for<'a> minicbor::Decode<'a, ()> + minicbor::Encode<()>,
{
    let value = canonical_decode(bytes)?;
    if canonical_cbor(&value) != bytes {
        return Err("served bytes do not round-trip".into());
    }
    Ok(value)
}

fn flip(signature: &mut Signature) {
    match signature {
        Signature::Ed25519(bytes) | Signature::Hybrid { ed25519: bytes, .. } => bytes[7] ^= 0x01,
    }
}

fn flip_node(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut wire: WireNode = exact(bytes)?;
    flip(&mut wire.envelope.signature);
    Ok(canonical_cbor(&wire))
}

/// One fail-closed control. `None` means this response has nothing the case can
/// mutate, so the harness keeps the case armed for the next matching response.
fn tamper(
    case: &str,
    bytes: &[u8],
    devices: &KeyLogDevices,
    now: i64,
    moderation: &BTreeMap<String, &str>,
) -> Result<Tampered, Box<dyn Error>> {
    if let Some(change) = case.strip_prefix("keylog-") {
        let mut evidence: AuthorEvidence = exact(bytes)?;
        match change {
            "principal" => evidence.principal.0[0] ^= 0x01,
            "head" => evidence.head_log_seq += 1,
            // The URL and wrapper still name the served head; the entries do not.
            "rollback" if evidence.entries.len() > 1 => drop(evidence.entries.pop()),
            "rollback" => return Ok(None),
            "entry" => flip(&mut evidence.entries.last_mut().ok_or("empty log")?.signature),
            _ => return Err(format!("unknown case {case}").into()),
        }
        return Ok(Some((canonical_cbor(&evidence), None)));
    }
    if case == "node-signature" {
        let target = node_id(&exact::<WireNode>(bytes)?.envelope);
        return Ok(Some((flip_node(bytes)?, Some(target))));
    }
    let mut page: BoardPage = exact(bytes)?;
    let target = match case {
        "entry-signature" => {
            let Some(entry) = page.entries.first_mut() else {
                return Ok(None);
            };
            entry.wire_node = flip_node(&entry.wire_node)?;
            entry.node
        },
        "entry-node" => {
            let [first, second, ..] = &mut page.entries[..] else {
                return Ok(None);
            };
            std::mem::replace(&mut first.node, second.node)
        },
        "forged-hide" => {
            // A real, currently effective label from a labeler this page
            // already names, so its device rule passes for the copy too.
            let Some(donor) = page.entries.iter().flat_map(|e| &e.labels).find(|label| {
                !label.neg
                    && resolve(std::slice::from_ref(*label), devices, now).outcome
                        != RenderOutcome::Visible
            }) else {
                return Ok(None);
            };
            let mut forged = donor.clone();
            let Some(entry) = page.entries.iter_mut().find(|entry| {
                entry.labels.is_empty()
                    && entry.payload_state == PayloadState::Present
                    && moderation.get(&entry.node.to_hex()) == Some(&"visible")
                    && decode_wire_node(&entry.wire_node)
                        .is_ok_and(|wire| wire.envelope.kind == NodeKind::Post)
            }) else {
                return Ok(None);
            };
            forged.target = LabelTarget::Node { id: entry.node };
            forged.severity = LabelSeverity::Hide;
            // The Hub's resolver is the oracle: the copy is refused for its
            // signature alone, not its device, expiry or target.
            let (outcome, denied) =
                resolve_with_denials(std::slice::from_ref(&forged), devices, now);
            if outcome.outcome != RenderOutcome::Visible
                || !matches!(denied[..], [(_, LabelDenial::Signature(_))])
            {
                return Err("the forged Hide is not a signature-only forgery".into());
            }
            entry.labels.push(forged);
            entry.node
        },
        _ => return Err(format!("unknown case {case}").into()),
    };
    Ok(Some((canonical_cbor(&page), Some(target))))
}

fn decode_hex(text: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if text.len() % 2 != 0 {
        return Err("odd hex".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&text[i..i + 2], 16)?))
        .collect()
}
