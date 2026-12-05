# Requirement → test map (`passband-crypto`)

Every normative requirement this crate claims carries a `r[impl req-…]` marker at
the implementation site and an `r[verify req-…]` marker above the test that proves
it, so `tracey query rule req-cry-NN` lists both sides. This file is the human
index on top of that: for each `REQ-CRY-*` the crate is responsible for, the named
tests a reviewer can run to check the claim mechanically.

```text
cargo test -p passband-crypto                          # the whole suite
cargo test -p passband-crypto --test conformance       # pinned cross-implementation fixtures
cargo test -p passband-crypto --test properties        # proptest + mutation sweeps
cargo test -p passband-crypto --test end_to_end        # the full genesis → revocation walk
cargo test -p passband-crypto --no-default-features    # the PQ-off path
cargo test -p passband-crypto --test requirements_map    # this file, checked against the tree
```

The conventions the table relies on (deliberately unnumbered: the count drifted
twice when it was written out):

- **Fixtures are literals, never generated.** `tests/common/fixtures.rs` holds every
  pinned hex value. `examples/gen_fixtures.rs` regenerates it and is *never* called
  from a test, so a change to our own encoder cannot silently move an expectation:
  drift shows up as a failing assertion.
- **A mutation test is only worth its name if the pristine record verifies first.**
  Each sweep asserts that, and rejects a `MlDsaUnsupported` / `MissingMlDsa65Key`
  refusal as a pass, so "cannot check" can never look like "forged".
- **No test reads the clock, the network, or unseeded randomness.** Every key comes
  from a fixed seed byte, every timestamp is a literal, and the fixture generator
  signs with the deterministic FIPS 204 variant. `tests/determinism.rs` enforces
  this structurally over every file under `tests/` **and** over the `#[cfg(test)]`
  modules inside `src/` (`src/lib.rs`, `src/contexts.rs`) — `cargo test` runs those
  unit tests too, so leaving them unscanned would prove less than the criterion
  claims. Both halves of the source list are checked against the directory rather
  than against a hand-maintained count, so a new file cannot slip past the scan.
  The proptest block pins an explicit `RngSeed::Fixed` rather than accepting
  proptest's default `Random` seed.
- **An `Option` field is swept in both directions.** A sweep whose fixture starts at
  `None` never exercises the encoding where the key is present, and the map length
  changes with it. Every optional signed field (`Node::target`,
  `SignedNamingOp::proposal_ref`) therefore has an absent → present mutation and a
  second pristine record, with the field present, carrying present → different and
  present → absent mutations.
- **`(N tests)` means every `#[test]` in that file**, not just the ones carrying an
  `r[verify]` marker. Marker counts are a different number and belong to
  `tracey query rule req-cry-NN`, which owns them. `tests/requirements_map.rs`
  asserts both halves mechanically: every `mod::*` count equals the file's
  `#[test]` tally, and every `mod::test_name` cited below resolves to a real `fn`.
- **Replay authenticates, so key-log fixtures are really signed.** Every
  `IdentityState` comes from `replay_key_log`, which checks each entry's hybrid
  signature against the keys RFC 002 §2.5.3 names for its operation and refuses an
  ineligible (small-order or off-curve) enrolled Ed25519 key. A fixture with filler
  signature bytes is a forged log and is refused. So the suites that build identities
  (`keylog_replay`, `agent_policy`, `delegation_policy`, `governance_policy`) need
  real ML-DSA-65 signing and are gated on `ml-dsa`; with the feature off, replay
  answers `MlDsaUnsupported` ("cannot check"), never a verdict.
- **Two sweeps are gated on `ml-dsa`.** `mutating_any_signed_keylog_field_*` and
  `mutating_any_signed_handle_claim_*` need a real hybrid signature to start from: a
  key-log entry and a handle claim are hybrid-signed by the wire contract, so with
  the feature off their pristine signature would be structural filler and "it
  verifies" would be a lie. Those two types' mutation sweeps therefore do not run
  in `--no-default-features`; the signature-free types cover the feature-off path.

## REQ-CRY-01 — invalid or mismatched node signatures are rejected

| test | what it pins |
| --- | --- |
| `node_verification::*` (13 tests) | device rules, expiry, wrong principal, wrong device_seq |
| `node_bytes::*` (4 tests) | verification over exact received bytes, not a re-encode |
| `verifier_with_keylog::a_replayed_key_log_resolves_devices_and_revocation_ends_verification` | a replayed log plus the verifier compose |
| `end_to_end::genesis_through_delegation_to_revocation_walks_the_whole_public_api` | the same node verifies, then stops verifying after revocation |
| `properties::mutating_any_signed_node_field_fails_verification` | every signed node field, plus `target` in both `Option` directions |
| `keylog_replay::an_appended_device_signed_by_a_foreign_root_is_refused` | a device key cannot be grafted onto a real principal's log, so its nodes cannot be authored |

## REQ-CRY-03 — OpenMLS X-Wing roundtrip

| test | what it pins |
| --- | --- |
| `mls_groups::*` (11 tests) | a 1:1 DM; a 10-member group (13 devices: three members have two) that adds, talks, removes a principal's every device (the removed devices cannot open the next epoch), and keeps going; in-epoch loss and reordering; a device that missed commits refusing out-of-order ones and recovering from the Hub's log in order; a pre-commit message opening after the commit; two commits competing for one epoch resolving to the Hub's order; a commit refused for a missing key log (or misrouted into the application slot) still applying on retry; a message from a future epoch answering "catch up"; state surviving serialization and refusing the wrong device; only certified live devices as leaves; the `REQ-CRY-06` Hub-view scan |
| `mls_interop::*` (4 tests) | the RustCrypto-backed provider and upstream's libcrux X-Wing provider share one group, X-Wing crossing both ways; a raw OpenMLS member cannot pass off another author's node as its own or commit an uncertified device in; a public (plaintext or external) handshake is refused before processing; no suite but `0x004D` negotiates |

The MLS suites draw HPKE and ratchet randomness from OpenMLS's provider RNG inside
the library (it is an `OpenMlsProvider` parameter, not a global). No assertion
depends on a random value: only on what opens, what verifies, and which typed
refusal comes back, so the "no unseeded randomness in tests" rule above still holds
for what the tests themselves compute.

## REQ-CRY-04 — history bundle integrity

| test | what it pins |
| --- | --- |
| `history_bundle::*` (11 tests) | every byte of every forwarded node (and of its declared `NodeId`), flipped two ways, is rejected naming that node; each tamper family has its own refusal (signature, decode, id mismatch, non-member, duplicate, revoked device); every byte of the sealed blob fails to open; a bundle opens only as the answer to its own signed request; `EphemeralDeniable` refuses instead of downgrading; room policy; a removed approver, a sibling device of the joiner, and another room's node are all refused; revocation inside a bundle follows RFC 002 §2.5.4's rule-1 fallback; the request's recipient key is bound by the joiner's signature |

A tampered payload byte is a `Decode` refusal, not a separate one: `WireNode`
decoding checks the payload digest itself, and the payload is not in the `NodeId`
preimage.

## REQ-CRY-06 — zero plaintext leakage (related: the crypto half)

| test | what it pins |
| --- | --- |
| `mls_groups::nothing_a_hub_stores_for_an_e2ee_room_contains_plaintext` | the key package, commit, welcome, envelope, signed history request, and sealed bundle a Hub receives contain no body, URL, media bytes, thumbhash, MIME type, slug, or plaintext digest, raw or hex, and neither do their `Debug` dumps |

The requirement names an integration test over Hub Postgres tables and the blob
store, which this crate cannot run, so the test carries `r[related req-cry-06]`,
not `verify`. The Hub half is `crates/passband-hub/tests/postgres.rs` (M1-06), and
M1-08 sends real output of this module through it.

## REQ-CRY-05 — steward threshold enforcement

| test | what it pins |
| --- | --- |
| `governance_policy::*` (19 tests) | distinctness on `steward`, author must be seated, rotated-out stewards, duplicate ballots counted once, including one steward approving from two devices (different bytes, one vote); a non-counting approval is set aside with its reason, so junk relayed beside a node cannot veto it; "cannot check" only when the uncheckable approvals could change the verdict |
| `lib::quorum_counts_only_distinct_seated_stewards` | non-stewards cannot inflate quorum |
| `lib::malformed_keysets_are_refused` | zero threshold, threshold > N, duplicate seats |
| `end_to_end::steward_quorum_and_agent_attestation_hold_alongside_the_delegation_walk` | 2-of-3 accepts, 1 ballot does not |
| `properties::mutating_any_signed_attestation_or_ballot_field_fails_verification` | the ballot signs only the governance node's `NodeId`; the same sweep also covers attestation, revoke, grant, and naming fields (incl. `proposal_ref` both ways) |

## REQ-CRY-07 — Ed25519 validation agreement (ZIP 215)

| test | what it pins |
| --- | --- |
| `zip215::published_taming_the_many_eddsas_vectors_match_zip215` | the 12 published vectors |
| `zip215::each_zip215_rule_change_is_pinned` | 11 derived rows, one per rule change |
| `zip215::non_canonical_s_is_rejected_for_a_real_signature` | `s >= L` malleability |
| `verifier_with_keylog::the_log_root_signature_is_checkable_with_the_pinned_rule` | a real signature checked with the pinned rule |
| `no_bypass::only_the_primitive_module_constructs_verification_keys` | no module can install a second Ed25519 rule |
| `key_eligibility::*` (3 tests) | enrollment refuses small-order keys (#43) without moving any published verdict; a small-order key is forged with no secret |

## REQ-CRY-08 — signature context separation

| test | what it pins |
| --- | --- |
| `cross_context::*` (5 tests) | a signature for one type does not verify as another; the full 11 × 12 context matrix with exact variants, `label` presented as `node` by name; every wire string round-trips |
| `contexts::contexts_match_proto_and_are_pairwise_unambiguous` | the register matches proto, no prefix collisions |
| `fixture_consistency::contexts_fixture_matches_the_pinned_wire_table` | the pinned table, 12 distinct messages per digest |
| `fixture_consistency::contexts_fixture_is_prefix_free` | prefix-freedom, plus the reserved `device-cert` context refusing every signature |
| `no_bypass::every_verifying_module_goes_through_the_context_helper` | structural: no bypass path exists |
| `properties::every_signed_type_refuses_its_signature_under_another_context` | 9 signed types × 11 wrong contexts |
| `conformance::genesis_fixture_signs_under_the_key_log_context` | the pinned genesis signature refuses three other contexts |

## REQ-CRY-09 — handle verification (both directions)

| test | what it pins |
| --- | --- |
| `handle_verification::*` (16 tests) | forward record vs signed claim, UTS #46, UTS #39 homographs, equivocation |
| `fixture_consistency::handle_claim_fixture_signs_its_unsigned_form` | the pinned claim and its digest |
| `end_to_end::steward_quorum_and_agent_attestation_hold_alongside_the_delegation_walk` | `current_handle_claim` under the active root |

The RFC binds handles in a root-signed `HandleClaim` (RFC 002 §2.1, §2.5.6), not
the genesis entry: a handle can change without moving `PrincipalId`.

## REQ-CRY-10 — delegation certificate enforcement

| test | what it pins |
| --- | --- |
| `delegation_policy::*` (26 tests) | signature, window, scope, action allow-list, revocation, re-delegation |
| `conformance::delegation_chain_second_principal_derives_from_its_own_genesis` | the delegate is a real principal, not a placeholder id |
| `conformance::delegation_chain_fixture_ids_and_signatures_are_pinned` | both legs' `cert_id` and Ed25519 signature, and refusal under the node context |
| `fixture_consistency::delegation_fixture_id_covers_no_signature_or_id` | `cert_id` covers `unsigned(cert)` only |
| `end_to_end::genesis_through_delegation_to_revocation_walks_the_whole_public_api` | issue → authorize → out-of-scope refusal → re-delegation refusal → revoke |
| `properties::mutating_any_signed_certificate_field_fails_verification` | every signed certificate field |

`cert_id` is deliberately **not** in the mutation sweep: it is the derived digest
(RFC 002 §2.5.5), so it is not signed, and a stale one is caught by `validate()` on
decode instead.

## REQ-CRY-11 — key-log rotation and device revocation

| test | what it pins |
| --- | --- |
| `keylog_replay::*` (27 tests) | genesis placement, hash links, device_seq monotonicity, revoke-as-mark; the signer of each op (genesis by itself, devices by the active root, rotation by the standby), both hybrid halves, and enrollment eligibility |
| `golden_keylog::*` (2 tests) | proto's codec vector derives its `PrincipalId` but is refused by replay (placeholder keys); the signed fixture replays to the committed identity |
| `conformance::genesis_fixture_reproduces_principal_id` | `PrincipalId` from the pinned genesis, independently re-derived |
| `fixture_consistency::key_log_fixture_replays_from_pinned_digests` | every entry digest and hash link pinned |
| `fixture_consistency::key_log_fixture_rotation_is_pre_committed` | the standby commitment, before and after rotation |
| `end_to_end::genesis_through_delegation_to_revocation_walks_the_whole_public_api` | rotate, then revoke, then the node stops verifying |
| `properties::replay_is_idempotent_for_arbitrary_logs` | replay is a pure function of the entries |
| `properties::rotation_replay_is_idempotent` | a rotated log replays to the same state twice |

## REQ-CRY-12 — deterministic `SpaceId` derivation

| test | what it pins |
| --- | --- |
| `space_id::space_id_is_the_genesis_node_id_byte_for_byte` | `SpaceId == NodeId(genesis)`, no second hash |
| `space_id::the_genesis_preimage_and_digest_are_pinned` | the frozen preimage and its BLAKE3 |
| `space_id::the_committed_m1_01_governance_node_derives_the_same_id` | proto's independently committed governance node |
| `space_id::the_derivation_ignores_signature_bytes_and_follows_content` | signature-absent preimage, six content mutations |
| `space_id::non_canonical_genesis_bytes_are_refused_rather_than_re_encoded` | no re-encode path |
| `fixture_consistency::space_id_fixture_is_the_genesis_node_id` | sentinel vs derived id |
| `properties::principal_id_is_invariant_under_construction_route` | (identity half) construction route cannot move the id |
| `end_to_end::genesis_through_delegation_to_revocation_walks_the_whole_public_api` | a real genesis governance node founds the space |
| `mls_groups::a_two_party_dm_agrees_on_keys_and_talks_both_ways` | the MLS `group_id` is exactly the 32 `SpaceId` bytes, on the creator and on the joiner |
| `mls_interop::a_rustcrypto_device_and_a_libcrux_device_share_an_xwing_group` | an independent OpenMLS client sees the same `group_id` |

The MLS `group_id == SpaceId` clause is implemented by `create_group` /
`join_group` (M1-05); a welcome for another group is refused.

## Requirements deliberately out of scope for this crate

- `REQ-CRY-02` (transport PQC) — hub/client transport, not `passband-crypto`.
  `REQ-CRY-06`'s Postgres/blob-store half is the Hub's (see above).
- `REQ-CRY-13` (signed-record preimage vectors) — owned by `passband-proto`; this
  crate consumes those preimages and never re-derives them. `fixture_consistency`
  re-checks them from the raw bytes as an independent implementation would, but the
  requirement itself is proto's.

  One nuance so the file does not contradict itself: the crate carries **no**
  `r[impl req-cry-13]`, but `properties::every_signed_type_round_trips_through_canonical_cbor`
  does carry an `r[verify req-cry-13]`. That is deliberate. A `verify` reference is
  a test that *proves* the rule; a downstream consumer re-encoding proto's bytes
  byte-identically is real evidence for the vectors even though the vectors
  themselves are proto's to define. `tracey query validate` stays clean because the
  `impl` side lives in proto. It does not move the coverage number for this crate.

## What the pinned fixtures cover

`tests/common/fixtures.rs`, all generated once by `examples/gen_fixtures.rs`:

- `principal_id` of a known genesis entry (`PRINCIPAL_ID`, plus the independent
  domain-prefixed BLAKE3)
- `SpaceId` of a known genesis node (`GENESIS_PREIMAGE` / `GENESIS_SPACE_ID` live in
  `tests/space_id.rs`; the fixture file does not duplicate them)
- a fully replayed key log with rotations **and** revocations (`KEY_LOG_CBOR`:
  genesis, device issue, revoke, rotate)
- a real-key signed node (`NODE_CBOR`, `NODE_ID`, both hybrid halves)
- a delegation chain (`CERT_A_TO_B_CBOR`, `CERT_B_TO_C_CBOR`, with the second
  principal's own genesis, device, and `PrincipalId`)

`tests/conformance.rs` asserts each of those byte for byte and re-derives the
derived values independently; `tests/fixture_consistency.rs` does the same without
touching the crate's verification API at all, so the two failures mean different
things.
