# Proposal: how sync preserves cross-topic merge placement (`#88`)

**Status:** proposal for owner decision — **nothing here is implemented, and no RFC
text is changed in this PR.**
**Issue:** [#88](https://github.com/cschmittiey/passband/issues/88)
**Touches, once accepted:** RFC 001 §2.4/§3.3/§3.6/§5, RFC 003 §2.3/§3.1
**Why a standalone document:** [PR #83](https://github.com/cschmittiey/passband/pull/110)
already rewrites RFC 003 §2.3 line 45 — the "It MUST also deliver Layer 2 state
as the verified `SignedNamingOp` suffix" paragraph, which is exactly the sentence
the §5 clarification below has to amend. Landing a second rewrite of that
paragraph in another PR would make both unreviewable, so the contract change is
spelled out here and left for the owner to apply — or to reject — as one piece.
This is the *only* line that forces the separation, and it is worth being exact
about the rest: #83's other RFC 003 hunk starts at line 68 but changes
`mls_key_packages` and `mls_messages`, so the `merge_homes` row on lines 66-68 is
untouched context there; and #83's one RFC 001 hunk is at line 169 (§4,
refusals), not in §5 (234-280), which is where this decision's requirement text
would land.

---

## 1. Why this matters to humans

Two people talking in different rooms of the same community can write one message
that answers both conversations at once. Passband calls that a **merge**, and it
puts the message in exactly one room so every reader can still answer "where does
this belong?" without guessing.

The **pure engine** gets that right: handed a `target_topic`,
`passband_dag::ops::post` records which parent the message continues. **No mirror
or client that syncs from the Hub can learn that choice.** The message arrives,
is searchable, and shows up in the flat timeline — but it belongs to no room at
all. It is not in any room's stream, it is not in any room's frontier, and a later
rename of its thread behaves differently on the Hub than on everybody's copy.

One thing a reader should know before the alternatives, because it changes what
"fix" means: **today's live Hub refuses a cross-topic merge outright.** It never
receives a `target_topic` (no frame carries one — #69), so it answers
`UnattachedReply` rather than guessing a room (§2.5). The divergence in §2.3 is
therefore a *latent* contract gap, not something a user can trigger: nothing on
`origin/main` can create such a merge on a Hub yet. That is the good order of
events — the wire contract gets decided before the behaviour is switched on,
rather than repaired afterwards.

Measured on `origin/main` today, this is not a cosmetic gap. Take the two copies
the contract is *supposed* to keep identical: a Hub that holds the anchor (as the
engine would once admission accepts the merge) and a mirror that syncs from it. A
mirror that receives the merge and then receives a perfectly valid, correctly
signed `Name` op for it **refuses that op and drops it**. The copy with the anchor
has three topics afterwards; the mirror has two, forever. That is the silent
divergence [`REQ-SYN-02`](../rfcs/003-hubs-sync-and-mirrors.md) exists to forbid,
and it is the reason this needs a wire decision rather than a client-side
workaround.

Somebody has to decide **which room a cross-topic message belongs to, and how
every other copy learns that choice without trusting the Hub.** That is this
document.

---

## 2. What is on the wire today (measured, not assumed)

### 2.1 The engine picks an anchor at post time

A `Post` names a `target_topic` beside the signed node — a Layer 2 request field,
deliberately not part of the node or its `NodeId`
([RFC 001 §2.4, line 97](../rfcs/001-dag-and-naming.md)). When the node's parents
span topics, the Hub records which parent the node continues:

> **`merge_homes`** — "**which parent** (not which topic!) the node continues"
> — [RFC 001 §3.1, line 123](../rfcs/001-dag-and-naming.md)

The rule is mechanical: `merge_homes[node]` = *the first parent, in `parents`
order, that `target_topic` owns* (RFC 001 §2.4; implemented at
`crates/passband-dag/src/ops.rs:195-221`, stored at `:219`).

That code path is the **pure engine**, and it only runs when a `target_topic`
reaches it. Two things stop it on the live Hub today: no frame carries
`target_topic` (#69), and `crate::layer2::admit` — which is what a live `Post`
actually calls (`crates/passband-hub/src/hub.rs:311`) — takes no `target_topic`
argument at all and answers `UnattachedReply` for any multi-parent node whose
parents do not already share one home. So the row this section describes is
produced by the engine, and a live Hub currently refuses the request before the
engine ever sees it (§2.5). The proposal has to make that row *creatable and
transmissible*; it does not get to assume either half already works.

`passband_dag::ownership::resolve` needs that row. Without it a split node is
`OwnershipDefect::SplitWithoutMergeHome` and **has no home at all**
(`crates/passband-dag/src/ownership.rs`, rule 3).

### 2.2 Nothing carries the anchor to a mirror

Three independent checks, all on `origin/main`:

| What a mirror receives | Does it carry the anchor? |
| --- | --- |
| `Frame::Node(WireNode)` | No. `WireNode` is `{envelope, payload}`; the `Node` map has CBOR keys `0`–`11` and **no topic field** (RFC 001 §2.2 key table). |
| `FrontierReply.naming_ops` / `Frame::NamingOp` | No. `NamingOpKind`'s five variants (`CreateTopic`, `Name`, `Move`, `Rename`, `Unname`) are all *carvers*. None records a post-time placement. |
| `Frame::HelloAck` / `SyncStatus` | No. Cursors and status only. |

RFC 003 §2.3 (line 45) already requires that a frontier diff *"MUST also deliver
Layer 2 state as the verified `SignedNamingOp` suffix (or snapshot plus suffix)"*.
The Hub satisfies that requirement literally — it ships the whole op log
(`crates/passband-hub/src/store/sync.rs`, `NAMING_LOG`) — and it still cannot
convey the anchor, because **the anchor is not a naming op.** That is the gap:
the requirement is met and the contract is still incomplete.

There is also no `Layer2State` frame to fall back on: the type exists in
`passband-proto` and is used by state persistence, but no `Frame` variant carries
it.

### 2.3 The measured divergence

Two top-level topics, then one merge, then one legitimate carve. `A` = `general`
(root `a`), `B` = `nix` (root `b`), merge `m` with `parents = [b, a]` posted into
`A`.

The "Hub" column is what the **pure engine** produces when it is handed
`target_topic = A`; a live Hub does not get that far today and refuses at step 3
(`UnattachedReply`, §2.5), which is why this is a latent gap rather than a
currently-reachable bug. The "fresh mirror" column is measured on
`origin/main` `6064762`.

| Step | Engine, given `target_topic = A` | Fresh mirror (today) |
| --- | --- | --- |
| Post root `a` into `NewTopic(A)` | `A.origins = {a}` | identical |
| Post root `b` into `NewTopic(B)` | `B.origins = {b}` | identical |
| Post merge `m`, `parents = [b,a]`, into `A` | `merge_homes[m] = a`; `home(m) = A`; `A.leaves = {m}` | **defect `SplitWithoutMergeHome { m }`; `home(m) = None`; `A.leaves = {a}`** |
| `Name(tops=[m], slug="merged")` | `Ok` → topic `C` exists | **`Err(UnknownNode { m })` → op skipped; no `C`** |
| Rooms afterwards | `A`, `B`, `C` | `A`, `B` |

`m` is still in the mirror's timeline and in full-text search, so nothing is
"lost" in the user-visible sense. It is simply in no room — which is why a
"did the message arrive?" check would call this healthy.

The last row is the serious one. `passband-dag`'s replay deliberately **skips an
op that no longer satisfies §3.4 rather than corrupting the partition**
(RFC 001 §3.6, `crates/passband-dag/src/replay.rs`), so the mirror does not error
out and retry — it accepts a lower Layer 2 state and moves on. The two copies now
disagree about the *set of topics*, permanently, with every signature valid.

This is also why the existing regression test
(`a_cross_topic_merge_is_reported_not_silently_dropped`, `passband-core`) is
correct as written: reporting the defect beats guessing a room. It is a *good*
tripwire on a contract that cannot currently be satisfied. Note what that test
does and does not prove: it drives a **test double** (`FakeHub` in
`passband-core/tests/engine.rs:195`) that stores whatever node it is handed and
never calls `layer2::admit`. So it pins the mirror's behaviour, which is real, but
it cannot detect that no live Hub would ever accept the merge in the first place —
which is exactly the gap §2.5 measures.

### 2.4 What a reversal needs the anchor for

RFC 001 §3.3 has `Unname` choose each run's destination from the `merge_homes`
anchor first, and fall back to `parents[0]`'s home only when no anchor exists. For
the merge above those are **different topics**: the anchor says `A`, `parents[0]`
says `B`. §3.4 (line 154) states outright why the anchor must survive a carve:

> "That anchor is the record `Unname` reads to choose its destination, so
> re-deriving it from `parents` order would silently move the node to a
> different topic on reversal."

A copy that never had the anchor cannot restore anything. Given an anchor the
engine performs the round trip: `Name(m)` then `Unname(C)` returns `m` to `A`. On
a mirror the `Name` was skipped (§2.3), so `Unname(C)` answers `UnknownTopic` and
the round trip never happens. I want to be careful about what that is:
`REQ-DAG-06` is written against a *sequence of naming ops replayed by the pure
engine*, and on any copy holding the anchor the engine satisfies it. What the
mirror loses is the **reversibility property the requirement exists to protect**
for this node — not the requirement's own words. The precise harm is that
`A`/`B`/`C` vs `A`/`B` are different topic sets, which is `REQ-SYN-02`'s
"byte-identical local DAG and topic state" failing on a signed, valid, untouched
stream. The defect is not "a missing row"; it is a copy that silently holds less
Layer 2 state than the Hub it synced from.

### 2.5 The live Hub cannot create the anchor either — measured

This is the part that changes the shape of the fix, and it was not in #88's
original framing. Run a two-topic state and post a cross-topic merge through the
live admission path, and the two paths disagree:

```text
pure ops::post(target_topic = A)  => Ok, merge_homes[m] = a
live layer2::admit(m, [b, a])     => Err(Refused(UnattachedReply { suggested_topic: None }))
```

`layer2::admit` (`crates/passband-hub/src/layer2.rs:89`) is the only thing the
live `Post` handler calls to compute Layer 2 (`hub.rs:311` → `plan_post`), and its
signature has no `target_topic` parameter. For a multi-parent node it calls
`shared_home` (`layer2.rs:133`), and when the parents do not all live in one topic
it refuses — with a comment saying exactly why: *"a multi-parent merge would need
the client to name the continuing side, which `Frame` cannot express yet."*

So there are **two** gaps, not one, and a reader who fixes only the one in #88
ships a contract nobody can satisfy:

1. **Admission gap.** No way to *express* the choice: `Frame` has no
   `target_topic`, so `admit` cannot be told the anchor. (#69.)
2. **Transmission gap.** No way to *carry* the chosen anchor to a mirror once it
   exists. (This proposal; #78 gates the live naming path.)

Gap 1 is upstream of gap 2 in the sense that a Hub that refuses the merge never
produces an anchor to transmit. They are independent code changes and should be
separate PRs, but the RFC text must cover both or it will describe a state the
implementation cannot reach. §3.4 and §7 record this as a prerequisite rather than
leaving it implied.

---

## 3. The decision

> **The anchor must travel as an actor-signed `SignedNamingOp`, submitted by the
> posting client alongside the `Post`, replayed by every mirror through the
> existing pure path.**

Call it `NamingOpKind::PlaceMerge { node, continued_parent }`, tag `5` (the next
free tag; `0`–`4` are taken).

### 3.1 Why the alternatives lose — on RFC text, not taste

The issue named three candidates. Working through them changed my mind about one
and eliminated two, and there is a fourth worth recording because it is the
tempting one.

**(b) an optional `home` field in the signed envelope — reject.**
It costs only ~34 bytes, but `NodeId = BLAKE3(canonical_cbor(node_without_signature))`
covers *every envelope byte* (RFC 001 §2.1). Adding a field changes the `NodeId`
of every merge, and the repo pins exactly that: `node-merge-message.hex` is a
committed golden vector (`REQ-WIRE-01`) built from `wire(NodeKind::Message, 2)` —
a two-parent merge whose bytes and id are asserted byte-for-byte. Any envelope
field on a merge changes it. Worse than the fixture churn, it breaks the Layer
1/Layer 2 split the whole design rests on: §2.4 is explicit that the topic is
*"a Layer 2 request field, not part of the node or its `NodeId`"*. The 34 bytes
were never the objection; the `NodeId` is.

**(d) carry `target_topic` to mirrors and re-derive — reject, and this is the
important one.** It looks free: the anchor is a pure function of `(parents,
target_topic)`, so a mirror that knew `target_topic` could compute the anchor
exactly, with no new op type and no new signature. Two problems kill it.
First, `target_topic` is not authenticated on the wire. A relay that sets a
different `target_topic` steers the merge into a different *legal* room, and two
mirrors then disagree — the same `REQ-SYN-02`/`REQ-SYN-04` failure, now
attacker-triggered rather than accidental. Second, the only ways to authenticate
it are to sign it into the node (that is (b), rejected) or to have the Hub vouch
for it — and `REQ-DAG-13` plus RFC 003 §1.2 forbid mirrors trusting the Active
Hub's Layer 2 state blindly. Authenticating a placement *is* signing a placement,
which is (a). So (d) is not an alternative to (a); it is (a) with the signature
left off.

**(c) the posting client emits the naming op — accept, as the mechanism.** This
is not a competitor to (a); it is *who signs it*. It has to be the poster: only
they know the `target_topic` they chose, and RFC 001 §3.6 makes ops
*actor-signed*, so a Hub-signed placement would be a Hub forging a Layer 2 entry
under its own identity — exactly what `REQ-DAG-13` refuses. So (a) is the record
and (c) is the signer.

**(a) a signed naming op — recommend.** The argument for it is that the *record*
fits the existing Layer 2 shape, not that the plumbing is finished. What it
genuinely reuses: `SignedNamingOp` framing, the `passband:v1:naming-op` signing
context (`store/naming.rs:316`), the `Layer2Allowance` write-set check, replay
through `passband-dag`'s single pure path, and idempotence by `op_id`
(`dag/src/replay.rs:57` short-circuits on `report.applied`).

Three things §3.1 previously implied were ready are not, and the owner should see
all three before accepting:

**1. The capability must be `Post`, and the live paths will *not* do that by
default.** Placing a message is not carving a topic, so the op belongs behind
`Capability::Post` in the destination topic. I checked this the only way that
counts: added the variant and compiled the whole workspace with
`--all-targets --keep-going`, then read every `E0004`. Six sites fail to compile,
and five of those are exhaustive `src` matches that force the decision; the table
below adds two live-write sites that fail *silently* instead, because each has a
catch-all the compiler never sees:

| site | shape today | what a new variant does |
| --- | --- | --- |
| `crates/passband-dag/src/replay.rs:77` (`apply`, fn at `:76`) | exhaustive, no `_` | compiler forces the decision |
| `crates/passband-core/src/engine.rs:1161` (`apply_naming`, fn at `:1156`) | exhaustive, no `_` | compiler forces the decision |
| `crates/passband-hub/src/proposals/mod.rs:951` (`apply_naming`) | exhaustive, no `_` | compiler forces the decision |
| `crates/passband-hub/src/store/naming.rs:130` (`Layer2Allowance::from_ops`, fn at `:127`) | exhaustive, no `_` | compiler forces the decision |
| `crates/passband-hub/src/seed.rs:303` (`capability_for_naming`, fn at `:302`) | exhaustive, no `_` | compiler forces the decision |
| `crates/passband-hub/src/fanout.rs:469` (`authorize_inbound`) | `_ => Capability::NameTopic` | silently `NameTopic` — wrong |
| `crates/passband-hub/src/sync.rs:179` (`admit_naming` default) | refuses with `NameTopic` | silently `NameTopic` — wrong |

`crates/passband-dag/tests/sequence.rs:99` also fails to compile, but it is a test
sweep that panics on any op that is not a carve, so it needs an arm and no
decision; it is excluded from the count above for that reason.

The compiler catches five, and that is the good news the previous draft
understated: the two **replay** paths (`dag/src/replay.rs`,
`core/src/engine.rs`) are among them, so the pure path this proposal routes every
mirror through cannot silently inherit the wrong arm — it will not build until
someone decides. The two that matter for a *live* write (`fanout`,
`admit_naming`) are exactly the two it does not, and those are the ones that
would ship the wrong capability. Adopting this contract therefore includes
converting both catch-alls to explicit arms gated on `Post`, and that is a code
change this PR does not make. (`seed.rs`'s two `admit_naming` impls at `:157` and
`:276` delegate to `capability_for_naming`, so they inherit the decision for free;
`store/naming.rs:623`'s `let NamingOpKind::CreateTopic { .. } = … else` does not
participate, because it is a `let`-`else`, not a match.)

**2. The live naming path is closed today.** `hub.rs:582` refuses *every* live
`NamingOp` unconditionally with `RefusalCode::DisconnectedRun`, naming #78 as the
missing admission. A posting client cannot submit a `PlaceMerge` — or any naming
op — live today. **#78 is a hard prerequisite of option (a)**, not a follow-up.

**3. A `Post` cannot currently carry a second op at all.** `PostPlan`
(`store/naming.rs:292`) has exactly one optional op, `create_topic`, and
`append_post` asserts it is a `CreateTopic` whose root is the new node
(`naming.rs:625`). "Submitted alongside the `Post`" is therefore a schema change
to `PostPlan`, not a call-site tweak: either a second optional field, or a
general `Vec<VerifiedNamingOp>`. That is small but it is not free, and it is what
makes the op atomic with the node it places.

None of this weakens (a). It means (a) is a *contract* with a known
implementation bill: #69 for admission, #78 for live writes, plus the two
catch-all conversions and the `PostPlan` widening.

### 3.2 What the op looks like

```rust
NamingOpKind::PlaceMerge {
    node: NodeId,              // the multi-parent node being placed
    continued_parent: NodeId,  // MUST be one of node's parents (REQ-DAG-04)
} = 5,
```

Three invariants the op must enforce on both live apply and replay:

1. `continued_parent` **MUST** be a member of `node.parents`
   (`REQ-DAG-04` already requires this of the row; the op inherits it).
2. `node` **MUST** be a topology node with `parents.len() >= 2` whose parents
   actually span topics. A single-parent node needs no anchor, and neither does a
   multi-parent node whose parents all share one home — `ownership::resolve` gives
   those a home without a row.
3. `continued_parent`'s topic must be the topic `node` ends up in — i.e. the
   anchor must be *consistent with itself*, which is the same self-consistency
   §3.4 already demands when it re-points an anchor after a carve.

A `PlaceMerge` whose anchor is already set to a different parent is refused at
admission with a new typed code, `RefusalCode::MergeAnchorConflict` (tag `16`;
`0`–`13` and `15` are taken, `14` is the Proposal sub-code), rather than
last-write-wins. On replay, if a log somehow contains two, the one with the lower
`(authored_at_ms, op_id)` wins and the other is skipped — so the outcome cannot
depend on arrival order.

### 3.3 Replay, precisely

This is the part the issue asks to define, and the good news is that no new
ordering rule is needed.

- **Ordering.** `PlaceMerge` sorts by the existing
  `(prev_op_id causal edges, authored_at_ms, op_id)` rule (RFC 001 §3.6) with no
  special case.
- **Ahead of its node.** The op names a node that may not have arrived yet —
  delta frames are `seq`-ordered while ops are emitted after nodes, and a
  frontier diff can legitimately send the op in an earlier batch. `passband-core`
  already has the exact mechanism: an op whose referenced node is absent is
  stored unapplied (`unapplied_op_count`) and retried once the batch is complete
  (`retry_unapplied_ops`, `crates/passband-core/src/sync.rs`). `PlaceMerge` uses
  that path unchanged.
- **Before the carve that depends on it.** A `Name`/`Move` that lands on an
  already-split node must run *after* its anchor exists. Because the anchor is
  part of the state the pure functions read, this falls out of ordering for free:
  an earlier `PlaceMerge` applies, a later one does not, and a carve that arrives
  first is skipped-and-retried rather than applied against missing state — the
  same treatment an op ahead of its node already gets.
- **Idempotence, and the exact contract the replay arm owes.** Applying the same
  log twice is a no-op, because setting `merge_homes[node] = continued_parent`
  when it already holds that value changes nothing. That is a property of the
  *return value*, not of the mutation, so the arm at
  `crates/passband-dag/src/replay.rs:77` must return:

  | state it finds | return | consequence |
  | --- | --- | --- |
  | `merge_homes[node]` already `== continued_parent` | `Ok(false)` | not in `report.applied`; a second pass adds nothing |
  | row absent, node present, parents split | `Ok(true)` after inserting | op recorded in `report.applied`, Layer 2 rewritten once |
  | node absent from the state | `Err(RefusalCode::UnknownNode)` | lands in `report.skipped`, `applied` stays `0`, retried when the node arrives |
  | a *different* anchor already set | `Err(RefusalCode::MergeAnchorConflict)` after §3.2's ordering rule | skipped, so arrival order cannot decide the winner |

  `Ok(true)` unconditionally is the failure mode to avoid: it would put the op in
  `report.applied` on every pass, rewrite Layer 2 for an unchanged partition, and
  break the assertion `crates/passband-dag/tests/sequence.rs:366` makes about
  `Rename` ("an already-applied Rename is skipped"). One honest side effect of
  `Ok(false)`, which I measured rather than reasoned about: the op stays at
  `applied = 0` in the client's `naming_ops` table forever, so
  `unapplied_op_count` stays above zero and `replay_naming_log` re-replays the
  whole log on every later batch. In a probe that ingests a `CreateTopic` and
  then a `Rename` to the slug the topic already has, the `Rename` returns
  `Ingest::Skipped`, `unapplied_op_count` reads `1`, and
  `retry_unapplied_ops` returns `Ok(0)` while the count stays at `1` — idle cost,
  not a wrong partition. That is also today's behaviour for a `Rename` whose slug
  is already equal and an `Unname` of an already-dissolved topic
  (`replay.rs:111`, `:123`), which is why the `Rename` test above passes rather
  than looping. Matching it is the conservative choice; special-casing
  `PlaceMerge` to mark itself applied would put it out of step with the two ops
  it behaves like — and §3.5's cost bound assumes one op per merge, not a
  per-batch re-replay.
- **Interaction with `prune_merge_homes` — the one real trap.** Ownership
  maintenance drops a `merge_homes` row whenever the node's parents stop spanning
  topics, and repairs one whose anchor has left the node's home (`ops.rs:601`,
  `REQ-DAG-04`). `PlaceMerge` must therefore be *ordered*, not *re-asserted*.
  Ordering is enough: an op's `authored_at_ms` is the post time, which is
  necessarily earlier than any carve that later moves the node, so a from-scratch
  replay applies `PlaceMerge` first and then lets §3.4's "already split before the
  carve" arm re-point the anchor — which is exactly what the engine does when it
  places a merge. What
  must *not* happen is a second, conflicting `PlaceMerge` arriving for the same
  node at a later time and overwriting the carve's re-pointing: that is what
  `MergeAnchorConflict` (§3.2) refuses, and it is why I put the conflict rule in
  the op rather than relying on ordering alone. A defensive "re-assert the anchor
  on every replay pass" would be wrong for the same reason — it would undo a
  legitimate carve on the Hub, where `REQ-DAG-06` currently holds.
- **Determinism.** The op carries no clock and no ordering hint beyond
  `authored_at_ms`, and the anchor is *inside* the signed bytes, so two mirrors
  replaying the same log cannot derive different partitions. This is the property
  (d) could not offer.

### 3.4 Backward compatibility

There is an uncomfortable truth here that the owner should see plainly:
**`Frame` carries no version, and there is no protocol negotiation today.**
`PROTOCOL_VERSION` gates the `Node` envelope (`crates/passband-proto/src/node.rs`)
and nothing else; ALPN selects a transport, not a protocol version. So a new
`NamingOpKind` tag reaches an old mirror as an unknown tag inside an existing
frame and fails the whole frame's decode — a hard error, not a skipped op.

Recommended handling, in order:

1. **v1 clients keep working, and stay refused for this one case.** A v1 client
   cannot sign a `PlaceMerge` it does not know about. Today's Hub behaviour for
   it is to **refuse the merge outright** with `UnattachedReply` (§2.5) — it
   never derived the anchor, because no `target_topic` reached `admit`. That
   refusal is the *honest* state: nothing is silently mis-placed, and the
   alternative (have the Hub fabricate an op it cannot sign, or guess a room) is
   worse than a refusal the user can see.
2. **v2 clients must carry the op.** When `PROTOCOL_VERSION` bumps, a cross-topic
   `Post` without a matching `PlaceMerge` is refused with `UnattendedMerge`
   (or fold it into the existing `UnattachedReply { suggested_topic }`, which
   already covers "you named a topic that owns none of your parents" — I lean to
   folding, since one code for "placement unresolved" is easier to teach than
   two, and §2.5 shows the Hub already answers with that code for this shape).
3. **A version field on `Frame` (or in `Hello`) is the real prerequisite.** I am
   not smuggling it in here; it is a bigger decision than #88 and deserves its own
   issue. Flagging it because without it, step 2 changes the wire in a way old
   peers cannot decline gracefully.

**Prerequisites, stated as issues rather than implied.** Adopting (a) is not
implementable until two open issues land, and the owner should weigh them as part
of the decision:

- **#69** — the admission gap. `Frame` has no `target_topic`, so `layer2::admit`
  cannot be told the anchor and refuses the merge (§2.5). Without this, no Hub
  ever produces a `merge_homes` row of this shape to transmit, and the op has
  nothing to record.
- **#78** — the live-write gap. `hub.rs:582` refuses *every* live `NamingOp` with
  `DisconnectedRun`, so even a perfect `PlaceMerge` cannot be submitted today.

Both are pre-existing and independently motivated; recording them here is about
not letting a reader conclude the only missing piece is a CBOR tag.

**Already-mirrored spaces heal, once the op can be posted.** A `PlaceMerge` may be
posted *retroactively* for a node that is already unplaced — a mirror that synced
before the fix, or a node that arrived through a `HealPush`/seed without its anchor.
Replay then repairs the partition on every copy, and `replay_naming_log` leaves a
skipped op at `applied = 0` so it is retried on the next pass rather than lost. That
makes the change additive: no migration, no re-sync, no `epoch` bump. This is the
one place the prerequisites bite — a retroactive op is itself a live `NamingOp`, so
it needs #78 to be submittable at all.

### 3.5 Cost

Measured with the real encoders (`canonical_cbor` over the actual types) by
adding the variant and encoding it. The envelope matters, so all three shapes are
tabulated rather than picking the flattering one: a `SignedNamingOp` usually
carries both `prev_op_id` and `proposal_ref`, and the committed fixtures set both
(`crates/passband-proto/tests/common/mod.rs:220,223`).

| `SignedNamingOp` envelope | `PlaceMerge` | `Rename` (reference) |
| --- | --- | --- |
| `prev_op_id: None`, `proposal_ref: None` | **253** | 210 |
| `prev_op_id: Some`, `proposal_ref: None` | **286** | 243 |
| both set — the committed fixture shape | **319** | 276 |

The `Rename` column is not a second measurement of a different thing: at the
fixture shape it lands on **276 B**, which is exactly the byte length of the
committed `naming-rename.hex` vector. That cross-check is how I know the envelope
in these numbers is the real one and not a convenient reconstruction.

Supporting rows, same measurement:

| Item | Bytes |
| --- | --- |
| One extra parent on a `Node` **envelope** (248 → 282 B) | 34 |
| One extra parent on the whole `WireNode` (429 → 463 B) | 34 |
| A `PlaceMerge` payload alone, without envelope or signature | 70 |
| (reference) RFC 003's own per-message budget figure | ~172 |

So a merge costs about **1.5 messages at the minimal envelope and 1.85 at the
realistic one (319 B ÷ ~172 B)** — once per merge, and **zero for every ordinary
reply**. Against `REQ-SYN-03`'s 2.5 s / 1,000-message target that is noise either
way. If the hybrid signature lands, a `PlaceMerge` gains the same 3,309 B
ML-DSA-65 component every other signed record gains — a property of the
signature, not of this decision.

---

## 4. The convergence check this decision has to pass

The acceptance test for whatever the owner picks — expressed as the two-topic
case from §2.3, with the fix in place:

```text
A = general (root a)   B = nix (root b)   m.parents = [b, a]

1. Post a → NewTopic(A)                    Hub: A.origins={a}
2. Post b → NewTopic(B)                    Hub: B.origins={b}
3. Post m, target_topic=A, + PlaceMerge{m, a}
                                           Hub: merge_homes[m]=a, home(m)=A,
                                                A.leaves={m}
4. Name(tops=[m], slug="merged", id=C)     Hub: Ok → C
5. Unname(C)                               Hub: m returns to A  (NOT B)

A fresh mirror replaying 1–5 through passband-dag MUST reach:
   home(m) = A, merge_homes[m] = a,
   A.leaves/B.leaves byte-identical to the Hub,
   topics == {A, B} after step 5,
   zero OwnershipDefect entries,
   and zero skipped ops in ReplayReport.
```

The clause today's code fails is not the last one — a *mirror* fails at step 4
(`Name` skipped), while a *live Hub* never reaches step 3 at all (`UnattachedReply`,
§2.5). Both belong in the check, because "the Hub accepted it" is itself part of
what has to be true before a mirror can converge. I would want this as a
conformance test with both halves asserted (`REQ-SYN-04` for the mirror half,
`REQ-DAG-04` for the row), and the Hub half is what makes it fail *loudly* rather
than silently passing on a mirror that never got the merge. Step 5 is the
`parents[0]` trap from §2.4 — a mirror that re-derives the anchor lands `m` in `B`
and would pass a naive "did the node come back?" check while being in the wrong
room.

---

## 5. Draft requirement text (for the owner to apply to RFC 001 §5)

Not marked `r[...]`: tracey only scans `rfcs/*.md`, and a marker in `docs/` would
look like coverage without being coverage. These are drafts to paste into §5 when
the decision is accepted, then `tracey bump`-ed.

> **`REQ-DAG-15` Merge placement is on the wire:** A multi-parent node whose
> parents span topics MUST have its `merge_homes` anchor carried as an
> actor-signed `SignedNamingOp::PlaceMerge`, submitted with the `Post` that
> created it and replayed by every Mirror and client. An implementation that
> derives the anchor from an unsigned request field MUST NOT claim `REQ-DAG-04`
> for such a node.

A second draft belongs beside it, because §2.5's admission gap is on the other
side of the same sentence — the Hub currently cannot *accept* the merge it would
have to record:

> **`REQ-DAG-16` Admission must accept the placement it records:** A Hub MUST
> admit a multi-parent `Post` whose parents span topics when the submitting client
> names the continuing topic, and MUST record the resulting `merge_homes` row.
> Answering `UnattachedReply` for a node the client has correctly placed is not
> conformant once `PlaceMerge` exists, because it makes `REQ-DAG-15`'s anchor
> impossible to produce.

And one clarifying sentence for RFC 003 §2.3 (line 45), whose "Layer 2 state as
the verified `SignedNamingOp` suffix" currently reads as sufficient:

> Layer 2 state delivered under this rule includes every `PlaceMerge` op
> (`REQ-DAG-15`); a `merge_homes` row derived from a request field is not
> reproducible from the log and MUST NOT be served as Layer 2 state.

---

## 6. What this PR does not do

- **No code.** No `PlaceMerge` variant, no refusal code, no test, and no
  `layer2::admit` change. This is the contract decision the issue asks for, and
  the code follows it in its own PR. I did *temporarily* add the variant three
  times — to measure §3.5, to make the compiler enumerate every dispatch site in
  §3.1, and to probe the `Ok(false)` / `applied = 0` behaviour in §3.3 — and every
  probe was reverted; the tree carries only this document.
- **No guessed placements.** I did not add a "pick the lowest topic id" fallback
  anywhere, and I am not proposing one: §3.4 is explicit that a guessed anchor
  moves a node on reversal.
- **No RFC edits.** Deliberately none. The one hard reason is RFC 003 §2.3
  line 45, which #83 is rewriting in place right now; the `merge_homes` row is
  *not* edited by #83 (its second hunk starts at line 68 but changes the MLS
  tables), and no open PR touches RFC 001 §5 — those could have been edited
  directly in a smaller diff, and the note at the top says so rather than
  overstating the collision. The draft text in §5 is for the owner.
- **No claim that sync is implemented.** It is not, for this node shape; the
  defect is reported and pinned by a passing test, which is the honest state. I
  also do not claim the Hub *creates* the anchor — it refuses the merge (§2.5).
- **No merge and no closing of #88.**

## 7. Open sub-questions for the owner

1. **Who may post a retroactive `PlaceMerge`** for a node already unplaced?
   *Recommendation:* the node's author (`Capability::Post` in the anchor's
   topic), because the anchor is their placement choice, not a moderator's.
2. **One refusal code or two** for "cross-topic post with no anchor" —
   `UnattendedMerge` vs folding into `UnattachedReply`. *Recommendation:* fold;
   fewer codes to teach, and the existing one already means "your topic owns none
   of your parents".
3. **Where the `Frame` version field belongs** (`Hello` vs a frame header) —
   genuinely out of scope for #88 but blocks step 2 of §3.4, so it needs an issue
   before the `PROTOCOL_VERSION` bump.
4. **Should `PlaceMerge` be canonical for single-parent nodes too?** i.e. use it
   as the general "placement record" instead of only for splits.
   *Recommendation:* no — `REQ-DAG-04` is scoped to multi-parent nodes and a
   record per reply would be 253 B for nothing.
5. **Does `PlaceMerge` carry the topic, or only the parent?** As drafted it names
   `continued_parent` only, and the topic is *derived* as that parent's home at
   replay time. That is the smaller op and it matches `merge_homes`'s own shape
   (RFC 001 §3.1: "which parent, not which topic"). The cost is that if a carve
   later moves that parent to another topic, the op no longer says which room the
   merge was posted into. §3.3 argues ordering covers this, but the owner should
   confirm the derived form is intended, since naming a topic as well would be
   redundant *most* of the time and authoritative exactly once.
6. **Should the two gaps ship as one decision or two?** §2.5 shows admission (#69)
   and transmission (#78) are separate code paths with separate issues. Treating
   this document as the transmission half and #69 as its sibling keeps each PR
   reviewable; folding them together would put a `Frame` change and a naming-op
   change in one diff. *Recommendation:* keep them separate, but land the RFC text
   for both together so the contract is never half-true.
