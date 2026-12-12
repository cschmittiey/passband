// SPDX-License-Identifier: AGPL-3.0-only

//! Measures guest HTTP reads from the same sealed PostgreSQL fixture used by
//! `tier1_reader`. Set `TIER1_DATABASE_URL` to a new, empty test database, then run:
//!
//! ```text
//! cargo run -p passband-hub --example time_tier1_reader -- 1000000
//! ```
//!
//! The optional argument is a decimal **response body** bit rate. Pacing occurs
//! at the client after each chunk on loopback; it is not a packet-level network
//! emulator and does not model loss, RTT, browser rendering, or cryptographic
//! verification CPU. Cold includes one evidence fetch per distinct head; warm
//! reuses those heads. Labels are measured separately from the 50/12 read path.

use std::collections::BTreeSet;
use std::error::Error;
use std::time::{Duration, Instant};

use passband_proto::{
    AuthorEvidence, BoardPage, BoardPolicy, LabelFeed, ReaderCursor, canonical_decode,
};
use sqlx::postgres::PgPoolOptions;

#[path = "../tests/tier1/fixture.rs"]
mod fixture;
#[path = "../tests/tier1/hub.rs"]
mod hub;

struct Meter<'a> {
    client: &'a reqwest::Client,
    origin: &'a str,
    bps: u64,
    bytes: u64,
    requests: usize,
}

impl Meter<'_> {
    async fn get<T: for<'b> minicbor::Decode<'b, ()>>(
        &mut self,
        path: &str,
    ) -> Result<T, Box<dyn Error>> {
        let mut response = self
            .client
            .get(format!("{}{path}", self.origin))
            .send()
            .await?
            .error_for_status()?;
        let start = Instant::now();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            let budget = Duration::from_secs_f64(body.len() as f64 * 8.0 / self.bps as f64);
            if let Some(rest) = budget.checked_sub(start.elapsed()) {
                tokio::time::sleep(rest).await;
            }
        }
        self.requests += 1;
        self.bytes += u64::try_from(body.len())?;
        Ok(canonical_decode(&body)?)
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let bps = std::env::args()
        .nth(1)
        .map_or(Ok(1_000_000), |value| value.parse::<u64>())?;
    if bps == 0 {
        return Err("rate must be positive".into());
    }
    let url = std::env::var("TIER1_DATABASE_URL")?;
    let pool = PgPoolOptions::new().connect(&url).await?;
    let empty: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE relnamespace = current_schema()::regnamespace)",
    ).fetch_one(&pool).await?;
    if !empty {
        return Err("use a fresh, empty Tier 1 test database".into());
    }
    let (store, fixture) = hub::loaded(&pool).await;
    println!(
        "sealed fixture: {} posts, {} authors, label schemes: {:?}",
        fixture.posts.len(),
        fixture.authors.len(),
        fixture.label_schemes()
    );
    println!("response body pacing: {bps} bit/s on loopback; no RTT or packet loss emulation");

    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move { axum::serve(listener, hub::app(&store)).await });
    let client = reqwest::Client::builder().no_proxy().build()?;
    let space = format!("/v1/spaces/{}", fixture::PUBLIC_SPACE.to_hex());
    let board = format!("{space}/board");
    let mut heads = BTreeSet::new();
    for (label, expected_requests) in [("cold", 50), ("warm", 12)] {
        let start = Instant::now();
        let mut meter = Meter {
            client: &client,
            origin: &origin,
            bps,
            bytes: 0,
            requests: 0,
        };
        let _: BoardPage = meter.get(&board).await?;
        let _: BoardPolicy = meter.get(&format!("{space}/policy")).await?;
        let mut cursor: Option<ReaderCursor> = None;
        let mut nodes = BTreeSet::new();
        let mut pages = 0;
        loop {
            let path = match cursor {
                Some(after) => format!(
                    "{board}?limit=50&after={}:{}",
                    after.seq,
                    after.node.to_hex()
                ),
                None => format!("{board}?limit=50"),
            };
            let page: BoardPage = meter.get(&path).await?;
            pages += 1;
            for entry in page.entries {
                if !nodes.insert(entry.node) {
                    return Err("duplicate board entry".into());
                }
            }
            for author in page.evidence {
                if heads.insert((author.principal, author.head_log_seq)) {
                    let evidence: AuthorEvidence = meter
                        .get(&format!(
                            "/v1/keylogs/{}/{}",
                            author.principal.to_hex(),
                            author.head_log_seq
                        ))
                        .await?;
                    if (evidence.principal, evidence.head_log_seq)
                        != (author.principal, author.head_log_seq)
                    {
                        return Err("author evidence did not match the referenced head".into());
                    }
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if (nodes.len(), pages, heads.len(), meter.requests)
            != (fixture::POSTS, 10, fixture::AUTHORS, expected_requests)
        {
            return Err(format!(
                "unexpected board: {} posts, {pages} pages, {} heads, {} requests",
                nodes.len(),
                heads.len(),
                meter.requests
            )
            .into());
        }
        println!(
            "{label}: {} requests, {} response body bytes, {:.3}s",
            meter.requests,
            meter.bytes,
            start.elapsed().as_secs_f64()
        );
    }
    let start = Instant::now();
    let mut meter = Meter {
        client: &client,
        origin: &origin,
        bps,
        bytes: 0,
        requests: 0,
    };
    let feed: LabelFeed = meter.get(&format!("{space}/labels?after=0")).await?;
    println!(
        "labels: {} records, {} requests, {} response body bytes, {:.3}s",
        feed.entries.len(),
        meter.requests,
        meter.bytes,
        start.elapsed().as_secs_f64()
    );
    server.abort();
    Ok(())
}
