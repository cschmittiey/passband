# Security review and threat model — 2026-12-21

- **Reviewed revision:** `5df8877e8516169485e4ffdbc2253519e2851921` (`main`), with fixes rebased onto `d0b9173`.
- **Repository visibility:** public. Passband is pre-release (Milestone 1). The shipped `passband-hub` binary admits no member devices (`main.rs` builds an empty `StaticDevices`) and refuses every `HealPush` (`NoAdmissions`). Several findings below are therefore **latent**: they become reachable when member admission or a seed source is wired, and are labelled so.
- **Method:** six review lanes, each on one attack surface: hub live session path, hub HTTP / Tier 1 reader, hub store and governance, crypto, client core + web + SDKs + MCP, and supply chain. Every finding carries an evidence class:
  - **DEMONSTRATED**: executed. The layer it ran at is stated.
  - **SOURCE-CONFIRMED**: read at a pinned revision.
  - **SUSPECTED**: neither.

  Library behaviour was checked against the exact versions in `Cargo.lock`.

## Summary

| | High | Medium | Low | Info |
|---|---|---|---|---|
| Fixed in this PR | 5 | 5 | 4 | 1 |
| Open (follow-up) | 1 | 5 | 14 | 9 |

All three remotely reachable, pre-authentication denial-of-service defects are fixed here. They are all in the live listener: S1, S2 and S3. So are the two fail-open CI gates, S10 and S14. The largest open item is **O1**: `passband-core` does not verify what a Hub sends. It must be fixed before a real client transport ships (#137, #7).

---

## Threat model

### Assets
1. **Integrity of the signed DAG and naming log.** Authorship, Layer 2 structure and governance must be what principals actually signed.
2. **Confidentiality of non-public Spaces.** `UnlistedAuthGated` plaintext must reach members only. `E2eePrivate` must never be plaintext on a Hub (AGENTS.md rule 3).
3. **Availability of the Hub.** This covers Tier 1 public reads, `/source.git` (the AGPL §13 endpoint), and the live WS / WebTransport streams.
4. **Authority state.** Grants, delegations, revocations, the steward keyset and the modlog.
5. **Device and identity keys** on clients and agents.
6. **The license boundary** (AGENTS.md rule 7) and the **CI gates** that enforce the repo's invariants.

### Actors
| Actor | Capability |
|---|---|
| Anonymous network peer | Reaches TCP 443 and UDP (QUIC) and can complete TLS 1.3. Holds no identity. |
| Guest reader (Tier 2) | Sends `Hello::Guest` and reads `PublicSigned` Spaces. |
| Authenticated device / member | Holds a certified device key. May hold some grants. |
| Capability holder / steward | Holds `ManageCapabilities`, `Moderate`, `DecideProposals`, or a steward seat. |
| Malicious or compromised Active Hub | Controls every byte it serves to clients and mirrors. |
| LLM agent via MCP / agent bridge | Controls tool arguments. Can be prompt-injected through Space content. |
| Contributor or agent PR | Can change code, manifests and workflows, subject to the CI gates. |
| Upstream dependency / GitHub Action | Runs code in CI and on every developer machine. |

### Trust boundaries and what crosses them
1. **Internet → listener (pre-auth).** Before a `Hello` is admitted, the peer controls the TLS handshake timing, the HTTP request head, the WS message size, and the first batch: its length prefix, its zstd body and its frame count. *Controls:* TLS 1.3 only, the hybrid PQC group, a handshake deadline, and now S1, S2, S3 and S11.
2. **Guest session.** Read-only, `PublicSigned` only, and capped per IP and globally (RFC 008 §4.1). *Controls:* `authorize_inbound` refuses every guest write, and now S4 and S6.
3. **Member session.** A possession proof bound to the TLS exporter (`REQ-SYN-08`) shows **who** the client is. It does not show what they may read or write. *Controls:* grants checked for governance, naming and records. This PR adds the read gate (S7) and the kind and authorship rules (S8). The Post/React capability check is still open (O21).
4. **Hub → store.** Every write verifies signatures over the exact bytes received. All SQL uses static, parameterized statements, and sqlx 0.9 makes dynamic SQL a compile error. DB triggers enforce E2EE separation and an append-only modlog.
5. **Hub → client.** RFC 001 and RFC 002 say a client must not have to trust the Hub for authorship. Today `passband-core` does trust it (O1). The web reader does verify (positive control).
6. **LLM → MCP tools.** Tool inputs are attacker-influenced through prompt injection. *Controls:* typed parsers, an `untrusted` body split (REQ-AGT-03), and now S13.
7. **PR → main.** CI gates are the enforcement for AGENTS.md rules 3 and 7. *Controls:* now S10, S14 and S15. Branch protection and dependency scanning are still open (O20).

### Highest-value attack paths (pre-fix)
- **One anonymous host takes the Hub down.** S2 holds every TCP slot with idle TLS connections. S3 blocks every new WebTransport session with one keep-alive peer. S1 makes each pre-Hello batch cost about 750 MiB of RAM per 1.4 KB sent.
- **One member's record stops a Space.** S5 makes any grant or delegation revoke park the Space's live fan-out and refuse returning clients' `Hello`s.
- **A compromised Hub rewrites what clients believe** (O1, open). It can forge nodes and Layer 2 restructures under any principal. Through MCP `approve_proposal`, it can get an agent to sign execution of a fabricated proposal.

---

## Fixed in this PR

**Test coverage.** The first version of this PR claimed a regression test for every fix. That was wrong, and an independent review also found defects in the fixes themselves (see [Review of the fixes](#review-of-the-fixes)). The state now:

- S1 to S14 each have a regression test. S15 is workflow configuration and has none.
- Each was mutation-checked: the fix was broken in a scratch copy and a test failed. S6, S7, S9 and the main S8 rules were checked by the reviewer; the rest by 27 single-change mutants, of which 26 were caught.
- The survivor is S8's refusal of an unknown target. Layer 2 gives the same answer when the target is still missing, so only a race separates the two, and no test reproduces that race.

### S1 — Pre-auth batch decode amplification — High (DEMONSTRATED, pump layer)
- **Defect:**
  - `decode_batch` decompressed a batch up to 16 MiB and then decoded every frame, before checking that the batch was a single `Hello`.
  - A 1,432-byte zstd batch of minimal frames decoded into 2,097,150 `Frame`s, peaking at about 860 MiB RSS. Eight concurrent sessions reached about 1.9 GiB.
  - A guest could repeat this after admission, because guest refusals are non-terminal.
- **Fix** (`session.rs`, `pump.rs`):
  - `MAX_FRAMES_PER_BATCH = 4096`, enforced during decode.
  - The pre-admission batch is capped at `MAX_PRE_ADMISSION_BATCH_BYTES = 32 KiB`, on both the encoded and the decompressed size. The largest `Hello` this Hub would admit (256 Spaces, hybrid certificate and signature) is about 15 KiB.
  - WebTransport applies the cap to the length prefix, before buffering the body.
- **Residual:** a WebSocket message is still buffered up to `MAX_FRAME_BYTES` before the cap applies, because the limit is fixed at the upgrade. The connection caps and `HELLO_TIMEOUT` bound it.
- **Tests:** `a_batch_over_the_frame_count_cap_is_refused`, `a_pre_admission_batch_above_the_cap_is_refused`, `the_largest_admissible_hello_fits_the_pre_admission_cap`, `an_oversized_hello_never_reaches_admission` (through the pump), `an_oversized_announcement_is_refused_before_the_body`.

### S2 — TCP listener had no header, idle or `Hello` deadline and no per-IP cap — High (DEMONSTRATED, full listener)
- **Defect:**
  - The hyper-util `auto::Builder` was built without `.timer(...)`. hyper 1.13 then disables its 30 s `header_read_timeout` (`common/time.rs:73-81`).
  - After the WS upgrade, the first `read_batch` had no deadline.
  - With `max_connections` lowered to 8, idle TLS sockets from one host blocked `/version` for the whole 40 s hold.
- **Fix** (`conn.rs`, `server.rs`, `pump.rs`):
  - A connection with no request in flight and no live session for `idle_timeout` (30 s) is closed, on HTTP/1 and HTTP/2 alike. hyper has no idle deadline for HTTP/2, and answering pings does not count as use.
  - A connection without a live session is wound down after `max_request_age` (10 min) and dropped after `drain_timeout` (5 min), so a peer that never reads its response cannot stay.
  - `TokioTimer` plus an explicit `header_read_timeout` (10 s) for a slow HTTP/1 request head.
  - `HELLO_TIMEOUT` (10 s) on the first batch, and `WRITE_TIMEOUT` (60 s) on each write. Without the second, a peer with a zero HTTP/2 window could block the refusal of its own `Hello` forever.
  - `max_connections_per_ip` (128), claimed before the TLS handshake and counted per /64 for IPv6. A WebSocket keeps its slot after the HTTP/1 upgrade.
- **Residual:**
  - About 32 addresses can still fill all 4,096 slots by reconnecting, and an admitted guest stream is a live session, so it is not closed for idleness. That is bounded by the guest caps (4 per peer, 10,000 in total) and needs a limit in front of the Hub.
- **Tests:** `an_idle_connection_is_closed_on_every_http_version`, `a_responsive_but_idle_http2_client_is_closed`, `a_live_http2_websocket_outlives_the_idle_limit`, `one_peer_cannot_exceed_its_connection_cap` (all on the real TLS listener); `a_peer_that_never_says_hello_is_closed`, `a_peer_that_never_reads_its_refusal_is_dropped` (pump); `conn.rs` unit tests.

### S3 — WebTransport accept loop awaited the QUIC handshake, SETTINGS and CONNECT inline — High (DEMONSTRATED, full listener)
- **Defect:**
  - The loop ran `incoming.await` inline. In wtransport 0.7, awaiting `IncomingSession` covers the QUIC handshake, the HTTP/3 SETTINGS and the CONNECT request (`endpoint.rs:592-630`).
  - One raw QUIC client that only sent keep-alives blocked every new WebTransport session for more than 50 s.
  - PR #82's fixed-defect 9 claimed this was fixed. That fix was incomplete.
- **Fix:** the loop now only calls `endpoint.accept()` and spawns. The whole setup, handshake included, runs under a 15 s deadline in the spawned task.
  - Spawning needs its own bound, so QUIC connections now have the same global and per-peer caps as TCP, charged from the first packet. A peer at its cap whose address is not yet proven is sent a Retry instead of being refused.
  - A connection with no stream open for 30 s is closed.
- **Residual:** a forged UDP source can hold a victim's per-peer budget for up to 15 s at a time, and is forced through a Retry after that.
- **Tests:** `a_quiet_quic_peer_neither_blocks_the_listener_nor_stays`, `one_host_cannot_hold_every_quic_setup_slot` (real QUIC endpoint).

### S4 — Guest `Hello` sent every missed delta as one batch above `MAX_FRAME_BYTES` — High (DEMONSTRATED, pump + PostgreSQL)
- **Defect:**
  - 5,000 events of about 30 KB produced an 81 MB `HelloAck` batch. The Hub's own decoder refuses a batch that large, so a client that far behind could never finish its `Hello`.
  - A single Hello cost about 460 MiB of RAM.
  - `encode_batch` also used `expect` on a size above 4 GiB.
- **Fix:**
  - `encode_batches` splits outbound frames into batches of at most `MAX_OUTBOUND_BATCH_BYTES` (1 MiB).
  - `HelloAck` and authority records go out alone, which keeps RFC 003 §2.2's no-mixed-compression rule (it names capability grants).
  - Every pump write path uses the split encoder.
- **Residual:**
  - `frames_between` still loads the whole delta window into memory (O21).
  - `HelloAck` now arrives before the delta it announces. A client must not save `hub_cursor` until it has the frames. `passband-core` ignores `HelloAck` today, so this belongs in the client transport's contract (#137).
- **Test:** `outbound_frames_split_into_bounded_batches`.

### S5 — A `Record` event halted a Space's live fan-out and refused returning `Hello`s — High, latent (DEMONSTRATED, dispatch + PostgreSQL)
- **Defect:**
  - `frames_between` refused event kinds 4 (Record) and 5 (Label) with `InvalidRow`.
  - One self-signed `DelegationRevoke`, or any legitimate grant, made `plan_sync` fail. It also parked the Space's ordered reader on the same failing range until the Hub restarted.
- **Fix:**
  - A record is delivered in order as `Frame::Record`, as RFC 002 §2.5.4 requires: revocations sit on the ordered stream.
  - A label (which has no `Frame` variant) is skipped.
  - `plan_sync` and the writer check order and advance past skipped positions. `frames_between` checks the log itself for gaps, so a lost event is still refused.
  - `passband-core` accepts a `Record` in a download stream and writes nothing. It used to refuse it as corrupt, which would have failed every client's sync of a Space with a grant.
- **Tests:**
  - `a_record_in_the_stream_does_not_break_delta_sync`: hub; the grant arrives between the topic and the reply.
  - `live_fan_out_delivers_records_and_steps_over_labels`: the real writer.
  - `a_missing_event_is_refused_rather_than_skipped`: hub.
  - `a_record_in_the_download_stream_is_accepted_and_not_ingested`: core.

### S6 — Guest stream caps never held — Medium (DEMONSTRATED)
- **Defect:**
  - `admit_guest` returned only the Space list, so the `GuestPermit` dropped when the call returned. Eight concurrent guests from one IP were admitted with `max_per_ip = 1`.
  - The WebTransport path also created its `CapacityPermit` inside the accept loop, so it dropped on every iteration.
- **Fix:** `GuestAdmission { spaces, permit }`. The permit now lives on the `Session` for its whole life, and the WebTransport double-track is removed.
- **Test:** `a_second_concurrent_guest_stream_from_one_ip_is_shed`.

### S7 — Any admitted device could read any `UnlistedAuthGated` Space — Medium, latent (SOURCE-CONFIRMED)
- **Defect:** `admit_member` returned every Space the client listed. Possession of a device key was treated as membership.
- **Fix:**
  - Without a membership view wired into the live path, a non-public Space fails closed. The member gets the same refusal a guest gets, which does not reveal whether the Space exists.
  - `MAX_MEMBER_SPACES` (256) bounds the per-`Hello` fan-out.
- **Test:** `an_authenticated_device_cannot_read_an_unlisted_space_without_membership`.

### S8 — Live Post accepted a foreign `Edit`, a non-moderator `Redact`, and `Governance` / `SystemEvent` nodes — Medium, latent (DEMONSTRATED)
- **Defect:**
  - Only `layer2::admit`, which checks placement only, ran on the live path.
  - `HealPush` refused the same objects through `GrantAdmission`, so the store's contents depended on which door an object came through.
- **Fix:** `live_kind_rules` enforces RFC 001 §2.3:
  - `Edit` is allowed from the target's author only.
  - `Redact` is allowed from the target's author, or from a holder of `Moderate` at the Hub clock.
  - `Governance` and `SystemEvent` nodes are not accepted on the live Post path.
  - A target the Space does not hold is refused, so it cannot arrive between the check and the write.
- **Residual:** `Moderate` is read just before the write, not in the same transaction. A revocation that lands in between is missed for that one `Redact`.
- **Test:** `a_live_foreign_edit_redact_or_governance_node_is_refused`.

### S9 — A refused `ProposalDecision` evicted the approver's held execution op — Medium, latent (DEMONSTRATED)
- **Defect:**
  - `dispatch_decision` removed the held op before checking the decider's authority.
  - An ungranted member could send one bogus decision per open proposal. Each genuine approval then failed with `DisconnectedRun`.
- **Fix:** the hold is peeked during authorization and removed only on the commit path.
- **Test:** `a_refused_decision_does_not_evict_the_approvers_held_execution_op`.

### S10 — `check-licenses.sh` was fail-open — Medium (DEMONSTRATED, script layer)
- **Defect:** the script grepped `crates/*/Cargo.toml` text for copyleft *names*. It never read a dependency's declared license. Five crafted manifests passed:
  - a path dependency on `passband-hub`;
  - a `package =` rename;
  - a table-form dependency;
  - a target-specific table;
  - a GPL relicense outside `crates/`.
- **Fix:**
  - `scripts/check-licenses.py` reads `cargo metadata --locked` for all five workspaces and checks every member's `license` field.
  - It walks each dual-licensed member's full resolve closure (normal, build and dev) and requires a permissive way to comply with every dependency's SPDX expression. Packages are visited by ID, so every version of a crate is checked.
  - The SPDX parser honours precedence and parentheses, and treats the deprecated `/` as OR. An unrecognized license or a malformed expression fails closed.
  - It refuses any dual-licensed member linking against the AGPL hub.
- **Tests:** `scripts/test-check-licenses.py` (18 tests) runs in CI and covers:
  - a GPL-only dependency reached directly, renamed, in table form, target-specific, and transitively through a permissive crate;
  - a GPL second version of a permissive crate, under several hash seeds;
  - hub linking;
  - a relicensed member outside `crates/`;
  - SPDX precedence: `GPL-2.0-only AND (MIT OR Apache-2.0)` is refused;
  - clean controls.

### S11 — WebSocket accepted 64 MiB messages — Low (SOURCE-CONFIRMED)
- **Defect:** tungstenite's defaults allowed `max_message_size` of 64 MiB before the 16 MiB prefix check.
- **Fix:** `max_message_size` and `max_frame_size` are set to `MAX_FRAME_BYTES + 4`, which meets RFC 003 §2.2.
- **Test:** `an_oversized_websocket_frame_is_refused_from_its_header`.

### S12 — FTS search snippet returned attacker HTML next to its `<b>` markup — Low, latent stored XSS (DEMONSTRATED)
- **Fix:** FTS5 now emits `char(2)` / `char(3)` sentinels. The whole snippet is HTML-escaped, and then the sentinels are expanded to `<b>` / `</b>`, always balanced.
- **Tests:** `a_search_snippet_escapes_attacker_html_and_keeps_its_highlight_tags`, `a_body_with_highlight_sentinels_cannot_unbalance_the_markup`.

### S13 — A non-ASCII `plan_digest` panicked the MCP server — Low (DEMONSTRATED)
- **Defect:** a byte-length check followed by byte slicing panicked mid-character. That killed the stdio session, and the input is reachable by prompt injection.
- **Fix:** every byte must be a hex digit.
- **Test:** in `mcp_smoke.rs`, the server answers the next request.

### S14 — `check-exports.py` missed `static`, `async`, `get`, `set` and field members — Low (DEMONSTRATED, script layer)
- **Defect:** the read-only reader gate passed a `.d.ts` exposing writer statics and getters. wasm-bindgen 0.2.130 emits all of these forms.
- **Fix:** the parser accepts member modifiers, collects fields, and fails on any top-level `export` line that is not an allowed declaration.
- **Tests:** `browser/scripts/test_check_exports.py`, wired into `browser/scripts/check.sh`.

### S15 — `ci.yml` and `browser-wasm.yml` had no `permissions:` block — Info
- **Fix:** top-level `permissions: contents: read`, so a change to the repository default cannot silently give PR jobs a write token.

Resolved on `main` during the review: Renovate #76 moved `serde_json` to 1.0.157, `time` to 0.3.55 and `ctutils` to 0.4.9. Those covered the RustSec advisories that lane 6 found reachable at library level.

---

## Open — recommended follow-ups

Ordered by suggested fix priority. Each line is shaped as a ready-to-file issue.

| ID | Sev | Evidence | Finding | Suggested fix |
|---|---|---|---|---|
| **O1** | **High** (latent until a transport ships) | DEMONSTRATED (engine, stub transport) | `passband-core` stores Hub-sent nodes and applies naming ops with **no** signature, payload-binding or authority check. A zero-signature `CreateTopic` "by" another principal is applied. On the Rust-struct transport path the payload digest is never checked. This violates REQ-CRY-01 and REQ-DAG-13. Chained with MCP `approve_proposal`, an agent can be made to sign execution of a fabricated proposal. | Add a verifier stage before every store, as the web reader's `trust.rs` already does, and make `ingest_*` take a `Verified<…>` newtype. Make it a hard acceptance criterion on #137 and #7. |
| O2 | Medium | DEMONSTRATED (crypto unit) | A valid `DelegationRevoke` is dropped when the device that signed it is later revoked, or when the verifier cannot resolve that device. The delegation then authorizes again. RFC 002 §2.5.4 (forward-only rule) and §2.5.5 ("Revocation is permanent") conflict here. | **Amend RFC 002 first** (AGENTS.md rule 1): authority-reducing records are exempt. Then honour a revoke signed by any ever-certified device, and return a "cannot check" error rather than `Ok`. |
| O3 | Medium (latent) | DEMONSTRATED (function) | A `Proposal` merged through `HealPush` bypasses `ProposalEngine::submit`. A wrong-space or far-future proposal then makes every later `rebuild_authority` fail, which bricks the Space's governance. | Route governance kinds on `HealPush` and `ImportSeed` through the engine, or refuse them there. Make the rebuild skip and report a bad row instead of failing. |
| O4 | Medium (latent) | DEMONSTRATED (store) | Authority replay re-verifies stored proposals against `StreamAdmission`. Revoking a proposer's device afterwards fails the rebuild. This blocks wiring `KeyLogDevices` (O10). | Replay proposals and votes with `RuleOneOnly`, as records already are. |
| O5 | Medium | SOURCE-CONFIRMED | The key-log fork rule is missing, and the Hub keeps the first-arriving branch. A thief can block the owner's `RootRotate`. | Tracked: **#61**. |
| O6 | Medium | SOURCE-CONFIRMED | Fan-out walks every subscriber of every Space under one global mutex and deep-clones each frame per subscriber. | Index subscribers by `SpaceId`, publish `Arc<Frame>`, and bound per-subscriber queues in bytes. |
| O7 | Low | DEMONSTRATED | Naming ops have no future-skew bound. A Rename dated 2100 wins every timestamp-ordered replay, and `seed_naming` then refuses later `HealPush`es. | Land #142. Refuse `authored_at_ms > now + MAX_FUTURE_SKEW_MS` with `ClockSkew`. |
| O8 | Low | DEMONSTRATED | A live `Vote` needs no capability, while the heal path charges `DecideProposals`. | Pin a ballot capability in RFC 005 §4.3 and enforce it on both paths. |
| O9 | Low | SOURCE-CONFIRMED | Revocation fan-out reaches only the Spaces the submitting session reads. | Index the Spaces that hold each `cert_id`, and require the revoke to land in all of them. |
| O10 | Low (documented interim) | SOURCE-CONFIRMED | The live verifier hard-codes no expiry and no revocation. | Wire `KeyLogDevices` after O4. |
| O11 | Low | SOURCE-CONFIRMED | A grant dated up to 5 minutes ahead outranks later revocations, and a `Superseded` grant is acknowledged as success. | Supersede by admission order, and bound `issued_at_ms` to at most now. |
| O12 | Low | SOURCE-CONFIRMED | Every write rebuilds the full Space state and authority (O(N)). The `HealPush` readiness loop is O(n²). | Cache per cursor and fold events incrementally. Cap nodes per `HealPush`. Add a partial index on records. |
| O13 | Low | DEMONSTRATED (unit) | The unrate-limited `/v1/hello-nonce` can evict a victim's pending nonce, and each eviction costs O(4096). | Rate-limit the endpoint, cap nonces per connection, or adopt #180's in-band challenge. |
| O14 | Low | SOURCE-CONFIRMED | `AttemptLimiter` is never pruned, so it grows with every new peer. (Its IPv6 key is now the /64.) | Prune periodically. |
| O15 | Low | DEMONSTRATED | `current_handle_claim` gives different answers depending on input order when claims equivocate. | Scan for the maximum verified `claim_seq` first. |
| O16 | Low (RFC gap) | DEMONSTRATED | Whole-script confusable handles (for example Cyrillic `аррӏе.com`) are shown as verified. | Add a UTS #39 skeleton check against ASCII, and amend RFC 002 §2.5.6. |
| O17 | Low | SOURCE-CONFIRMED | The device seed and the HPKE private key are `Clone` and never zeroized. | Use `Zeroizing` or `ZeroizeOnDrop`, make the types non-`Clone`, and share them through `Arc`. |
| O18 | Low | SOURCE-CONFIRMED | The web reader accepts whatever key-log head a page names, so a Hub can roll back to a head from before a revocation. | Keep a per-principal high-water mark per `Reader`. |
| O19 | Low | SOURCE-CONFIRMED | The agent-bridge responder has no deadline and no output cap, and inherits the operator's environment. | Add a deadline with kill, cap stdout at `MAX_NODE_BYTES`, and spawn with `env_clear()`. |
| O20 | Low | DEMONSTRATED (`gh` API) | Supply chain and repository settings, listed after this table. | See the list after this table. |
| O21 | Info | various | Smaller items, listed after this table. | See the list after this table. |

**O20 — supply chain and repository settings:**
- No `cargo audit` / `cargo deny` job in CI.
- Dependabot alerts, secret scanning and push protection are all off.
- `main` protection is checks-only: no required review, admins not enforced, and `browser-wasm` and the MLS vectors are not required checks.
- Renovate automerges lockfile and crypto updates, and runs a floating image tag with write scopes.
- `dtolnay/rust-toolchain@stable` is not pinned, and there is no `rust-toolchain.toml`.
- The npm/Playwright install has no lockfile and runs under `sudo`.

**O21 — smaller items:**
- MLS leaf signatures use `verify_strict`, not ZIP 215. Document this in RFC 002 §3.1.1.
- `PrincipalKeyLog::new` skips per-entry validation, so `principal_id()` can panic. There is no production caller.
- `LensNode` has no depth bound, and the lens runtime does not exist yet.
- `passband-core` stores E2EE payloads ingested after a Space transitions to E2EE. This is client-local.
- `Registry::unfurl(HubPublic)` is `pub` and can bypass `unfurl_public`.
- MCP `approve_proposal` has no local capability ceiling, and its `plan_digest` is caller-supplied (#80).
- Labels have no labeler-authorization gate at ingest, and `moderation::resolve` has none either.
- The MLS delivery service has no submitter binding (#83).
- `frames_between` loads the whole delta window into memory; it should page.
- Live Post, React and Crystallize have no capability check. This needs RFC 005's member-default grants decided first.
- `used_order.remove(0)` is O(n); use a `VecDeque`.
- The exporter context differs from RFC 9266 `tls-exporter`. Record that in RFC 003 §2.3.

---

## Review of the fixes

A second reviewer (a fresh agent of the same model family, so a weaker check than a different one) read the first version of this PR and requested changes. Two reviewers from other model families were tried first and could not run. It found four blocking defects, all fixed above:

1. **S2 was open for HTTP/2.** An idle HTTP/2 connection was still held after 20 s.
2. **S1 refused valid clients.** The first cap (8 KiB) was smaller than a member `Hello` with 200 Spaces, or a hybrid one with 100.
3. **S10 still failed open.** Packages were deduplicated by name, so a GPL second version of a permissive crate passed in 14 of 30 runs.
4. **The test-coverage claim was false.** S2, S3 and S11 had no tests.

Fixing those turned up two more of the same kind, also fixed: writes had no deadline (S2), and a WebSocket gave its slots back at the HTTP/1 upgrade (S2).

A second re-review ran out of model quota partway through. Its probes confirmed the four blockers were closed, and found one more of the same kind: a QUIC peer was charged only after its handshake, so one host could still hold every WebTransport setup slot. Fixed as part of S3, with a test.

A **post-merge** review of `cf3d274` (the `reviewer` profile) found five more groups of defects in the fixes, all fixed in a follow-up PR:

1. **S5:** a label inside a delta made `passband-core` reject the whole sync (its `sync_space` requires one frame per missed seq). A range containing a label is now answered with a frontier diff. Test: the label case in `live_fan_out_delivers_records_and_steps_over_labels`.
2. **S9:** a held execution op blocked an authorized `Dismiss` (`only an approval executes`). Only `Approve` now loads the held op, and a committed decision clears it. Test: `a_dismissal_succeeds_while_an_execution_op_is_held`.
3. **S3:** the wrong-path WebTransport 404 was outside the setup deadline and could hold a slot forever. Now bounded. Covered by the design test, not a live repro.
4. **S10:** the license gate was still fail-open three ways: an optional/feature-gated dependency was invisible to a default-feature resolve; an excluded or standalone crate was never checked; the quoted `["workspace"]` header was not discovered. All three fixed, with tests, and a `WITH` exception now has to be a real SPDX exception.
5. **S8:** `SystemEvent` was refused as Hub-only although RFC 001 §2.3 makes it a normal Layer 1 node, and a non-author `Redact` ignored a topic-scoped `Moderate`. Both fixed; tests: the SystemEvent case in `a_live_foreign_edit_redact_or_governance_node_is_refused`, `a_topic_scoped_moderator_can_redact_in_that_topic`.

Also fixed from that review: the writer reset its retry counter on every cursor read (a persistent read error retried forever); `check-exports.py` let a public `constructor` and a `static` member of an allowed name through; the S11 test did not discriminate (it now sends proper continuation frames and fails with the caps removed).

Still open, tracked: #191 (O1 — `passband-core` trusts what a Hub sends; the review says it should be a native blocker of #137 and #7), #209 (MSRV drift), and the S3 residual that a forged UDP source can hold a peer's budget for repeated 15 s setup windows.

---

## Refuted hypotheses (do not re-derive)

- **SQL injection (Hub and core):**
  - All 119 Hub queries are static strings with `$n` binds. sqlx 0.9.1 `SqlSafeStr` makes dynamic SQL a compile error unless `AssertSqlSafe` is used, and it is not used anywhere.
  - Core uses `params!` and `?n`. Its two `format!` SQL strings iterate constant identifiers.
- **SSRF in `passband-sdk-handler`:** DEMONSTRATED refused for:
  - hex, octal and short IPv4 forms;
  - IPv4-mapped and IPv4-compatible IPv6, NAT64, 6to4;
  - cloud metadata names and addresses, with and without a trailing dot;
  - userinfo, `\`-before-`@`, IDN, zone IDs;
  - non-https schemes.

  DNS rebinding is closed by the pinned resolver plus a peer-address check. Redirect hops are re-checked (cap 4), and one 5 s deadline covers DNS and the body.
- **Canonical CBOR aliases and `NodeId` divergence, deep nesting, preallocation from length headers:** DEMONSTRATED refused. Nesting is capped at 64, and length headers are walked before any allocation.
- **Cross-context signature reuse, hybrid signatures accepted on one half, ML-DSA hint malleability, ZIP 215:** DEMONSTRATED and SOURCE-CONFIRMED correct.
- **Nonce and `Hello` replay across connections, and a `tls_exporter = None` bypass:** DEMONSTRATED refused.
- **Guest writes through a catch-all, and `HealPush` / `ImportSeed` in production:** refused. `ImportSeed` is refused in `HubMode::Live`, and `NoAdmissions` is the default.
- **Purged-payload resurrection, and a `search_tsv` leak across a visibility change:** refused by DB constraints and triggers.
- **Web reader DOM XSS:** none. It uses `createElement` + `textContent` only, a strict CSP, and `fetch` with `credentials: omit` and `redirect: error`.
- **Workflow script injection, `pull_request_target`, action SHA spoofing:** none. All three SHA pins resolve to their claimed tags.
- **Secrets in the tree or history:** a regex scan of 1,474 files and 345 commits found 0 hits.

## Positive controls (do not re-litigate)

- TLS 1.3 only, with hybrid `X25519MLKEM768` forced per ClientHello. `max_early_data_size = 0` on TCP and QUIC (REQ-SYN-06).
- Signatures are verified over the exact received bytes before storage. One context-carrying verify path.
- ZIP 215 is pinned (ed25519-consensus 2.1.0). Small-order keys are barred at enrollment.
- E2EE separation is enforced in both code (`require_visibility`) and DB triggers.
- The modlog is append-only through triggers and cross-checked against signed payloads.
- Governance verdicts are taken under the Space advisory lock, with the cursor re-checked on append.
- The web reader is a real verifier: exact-bytes signatures, label signatures, governance-chain recomputation.
- `unsafe_code = "forbid"` workspace-wide. UniFFI wraps every export in `catch_unwind`.
- Third-party actions are SHA-pinned, the default workflow token is read-only, and binary downloads are checksum-verified.

## Limitations

- **Hub HTTP / Tier 1 reader lane:** the delegated lane failed on an upstream model error. Its surface was reviewed directly by the coordinator instead: route set, paging bounds (`MAX_PAGE_POSTS` refused rather than clamped), and the governance chain. Expect less depth here than in the other lanes.
- **Socket layer:**
  - S1 ran at the pump layer with an in-memory socket. The socket → `decode_batch` path was confirmed by source reading.
  - S4 used one Space. The 64-Space figure is extrapolated.
- **Build profile:** all PoCs were debug builds. RSS figures are macOS `ru_maxrss` and include allocator retention.
- **Not covered:** fuzzing; the Swift, Kotlin and Xcode shells; org-level GitHub policies. Advisory data came from OSV.dev on 2026-12-21, not `cargo audit`.
