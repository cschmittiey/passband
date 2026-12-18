// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback-only test process; serves the real guest router over the sealed Hub fixture.

use std::{collections::BTreeMap, error::Error, net::Ipv4Addr, time::SystemTime};

use passband_hub::{
    moderation::{RenderOutcome, resolve},
    store::PurgeReason,
};
use passband_proto::{LabelTarget, Signature, node_id};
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
    let input = tokio::task::spawn_blocking(|| {
        let mut action = String::new();
        std::io::stdin().read_line(&mut action)?;
        Ok::<_, std::io::Error>(action)
    });
    let control = async {
        if input.await??.trim() != "refresh" {
            return Err::<(), Box<dyn Error>>("expected the one sealed refresh control".into());
        }
        // Test driver only, never an HTTP mutation route. The baseline 500-post
        // run is complete before the harness asks for this update.
        store.append_label(fixture.space, extra).await?;
        store
            .purge_payload(refresh_target, PurgeReason::Redaction)
            .await?;
        println!("{}", json!({"refreshed": true}));
        Ok(())
    };
    let server = axum::serve(listener, app).into_future();
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => result?,
        result = control => {
            result?;
            server.await?;
        }
    }
    Ok(())
}
