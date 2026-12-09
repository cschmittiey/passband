# Proposal: how sync preserves cross-topic merge placement (`#88`)

**Status:** proposal for owner decision — **nothing here is implemented, and no RFC
text is changed in this PR.**
**Issue:** [#88](https://github.com/cschmittiey/passband/issues/88)
**Touches, once accepted:** RFC 001 §2.4/§3.3/§3.6/§5, RFC 003 §2.3/§3.1
**Why a standalone document:** [PR #83](https://github.com/cschmittiey/passband/pull/110)
already rewrites RFC 003 §2.3's "It MUST also deliver Layer 2 state as the
verified `SignedNamingOp` suffix" paragraph in place, which is exactly the sentence
the §5 clarification below has to amend. Landing a second rewrite of that
paragraph in another PR would make both unreviewable, so the contract change is
spelled out here and left for the owner to apply — or to reject — as one piece.
This is the *only* line that forces the separation, and it is worth being exact
about the rest. Offsets in a sibling PR move on every one of its commits, so the
citations below are by quoted text and by the #83 head as it stood when this was
written, rather than by line number. #83's other RFC 003 hunk rewrites the
`mls_key_packages` and `mls_messages` rows of §2.3's schema list, so the
`merge_homes` row beside them is untouched context there; and #83's one RFC 001
hunk is the `Refusals outside the naming layer` sentence in §4 (`Mls` and its
sub-codes), not §5, which is where this decision's requirement text would land.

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

There is a second, quieter way the copies drift apart, and it is not about the
merge at all: **a copy has to replay the Hub's history in the Hub's order.** A Hub
numbers every event in one sequence, and that sequence *is* the order it applied
them. Today the replay code instead sorts naming ops by the authoring device's
clock. A device whose clock is a few seconds behind is enough to make a fresh copy
put a carve before the thing it carves, skip it, and end up with a different set
of rooms than the Hub it copied. The same goes for when a message and a carve land
next to each other. Nothing reports it. That code gap is tracked as #131, and the
contract below now says plainly what it has to do: replay in the Hub's sequence
order, and only fall back to clock order for a Space that has lost its sequence
altogether.

Somebody has to decide **which room a cross-topic message belongs to, how every
other copy learns that choice without trusting the Hub, and in what order the
copies replay it.** That is this document.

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

RFC 003 §2.3 already requires that a frontier diff *"MUST also deliver Layer 2
state as the verified `SignedNamingOp` suffix (or snapshot plus suffix)"*.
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
out for the user — it accepts a lower Layer 2 state and moves on. (Core does
re-offer that stored-but-unapplied op on each later batch, but the state never
gains the anchor, so it is skipped every time.) The two copies now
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
implementation bill: #69 for admission, #78 for live writes, #131 for `seq`-order
replay, plus the two catch-all conversions and the `PostPlan` widening.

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
last-write-wins. On replay, if a stream somehow contains two (a `HealPush` or a
seed can carry an op the live Hub never admitted), the **first one in space `seq`
order wins** and the later one is skipped. That is exactly what the live Hub did
when it applied them: an earlier draft of this section said "the lower
`(authored_at_ms, op_id)` tuple wins", and that is wrong, because client
timestamps are not submission order (RFC 001 §2.5 keeps old timestamps valid) and
a timestamp winner can disagree with the anchor the Hub actually holds. §3.3 has
the details.

### 3.3 Replay, precisely

This is the part the issue asks to define. An earlier draft said no new ordering
rule was needed and leaned on the `(prev_op_id, authored_at_ms, op_id)` order. The
round-3 review showed that was wrong. The fix needs no new rule either, because
**RFC 001 §3.6 already fixes the order.** `prev_op_id` is an *"optional causal
hint; total order is fixed by space seq or recovery replay"*
([line 183](../rfcs/001-dag-and-naming.md)), and the
`(prev_op_id causal edges, authored_at_ms, op_id)` order is reserved for a Space
*"rebuilt post-hoc from a union of client caches **without an unbroken `seq`
stream**"* (line 201). The code uses the recovery order everywhere, even where a
`seq` stream exists. That code gap is filed as **#131**, and this proposal
depends on it: it is an implementation prerequisite alongside #69 and #78 (§3.4).

#### 3.3.1 Why timestamp order fails where a `seq` exists

On `origin/main`, `passband_dag::replay` is a single pass
(`crates/passband-dag/src/replay.rs:46-71`) that always re-sorts by
`deterministic_order` (`:51`, fn at `:133`). Core signs every naming op with
`prev_op_id: None` (`crates/passband-core/src/engine.rs:609`), so the client
clock is the only ordering signal left. `HubStore::seed_naming` replays its stored
log plus the fresh ops exactly once (`crates/passband-hub/src/store/naming.rs:477`).
Now take the two-topic case with one skewed clock, which is legal: RFC 001 §2.5
rule 5 keeps old timestamps valid.

| space `seq` | event | `authored_at_ms` |
| --- | --- | --- |
| `n` | `Post m` + `PlaceMerge { m, a }` | 2000 |
| `n+1` | `Name(tops=[m])` → `C` (author's clock is behind) | 1000 |

The live Hub applies them in `seq` order and ends with `{A, B, C}`. A replay that
re-sorts by timestamp runs `Name` first. `m` has no anchor yet, so `Name` fails
with `UnknownNode` and is skipped. Then `PlaceMerge` applies, and the one pass
ends with `{A, B}` plus a skipped op. Conflicts go the same way: if `Q`
(t=2000) was sequenced before a conflicting `P` (t=1000), the Hub keeps `Q`, an
incremental replay that already applied `Q` keeps `Q`, and a fresh replay keeps
`P`. None of this is specific to `PlaceMerge`. A `Rename` whose timestamp sorts
before the `Name` that created its topic hits `UnknownTopic` at
`replay.rs:116` and is skipped the same way today.

#### 3.3.2 The rule: replay the stream in `seq` order

Wherever an unbroken `seq` stream exists, Layer 2 is replayed in **space `seq`
order** and never re-sorted. That covers every copy that reads a Hub stream:
Mirror sync, client delta and frontier catch-up, and the stored prefix in
`HubStore::seed_naming`. `seq` order
is exactly the order the live Hub applied, so fresh replay and incremental replay
are the same computation by construction, whatever any clock says. The §3.3.1
case replays as `PlaceMerge` then `Name`, and every copy ends with `{A, B, C}`.

**"`seq` order" means the stream, not only the op log.** This is a finding from
round 4, measured with a throwaway `passband-dag` probe (deleted). It is a
**pure-engine defect probe for #131's node/op interleaving, not an acceptance
stream**: it posts `q` without a `PlaceMerge`, which is exactly the unsigned
`target_topic` re-derivation this proposal rejects for a real copy, so a
conforming mirror could *not* obtain the good row from this stream. Its only job
is to isolate the ordering bug with the op under test absent. Take one topic
`general` with root `a` and two replies `x` and `m`. In `seq` order,
`Name(tops=[m])` creates `c`, and then a merge `q` with `parents = [m, x]` is
posted into `general`:

| how the copy applies it | `home(q)` | `merge_homes[q]` | skipped ops |
| --- | --- | --- | --- |
| live, nodes and ops at their `seq` | `general` | `x` | — |
| op log replayed over the full node set (every replay today) | **`c`** | **`m`** | 0 |
| replay with nodes and ops interleaved by `seq` | `general` | `x` | 0 |

When `q` is already present as `Name` runs, `q` is not yet split. The descendant
closure therefore takes it into `c`, and §3.4 rule 3 records anchor `m`. Nothing
is skipped and no defect is reported: the node silently ends up in the wrong room.
Today's live Hub cannot reach this state, because `q` is a cross-topic merge and
gets `UnattachedReply` (§2.5). So it is latent, exactly like `m`. It becomes
reachable the moment #69 lands.

**The conforming version of the same stream carries `PlaceMerge { q, x }`, and it
is the one §4's Case 3 asserts.** Collected with the same probe, applying the
proposal's own contract at `seq` order:

| copy state | `home(q)` | `merge_homes[q]` |
| --- | --- | --- |
| `q` inserted at its `seq`, unplaced (the shape a mirror has *before* the op) | **none** — not in the partition at all, while `general` still owns 2 of the 3 nodes | none |
| `PlaceMerge { q, x }` applied by the arm (§3.3.5) | `general` | `x` |

The first row is the important one, and it corrects an earlier claim in this
document. A copy that arrives at `seq k+4` the way a mirror actually can — the
node inserted from the stream, the anchor withheld until the op is seen — does not
land `q` in `c`; `ownership::resolve` leaves `q` **unplaced** until an anchor
exists, because both `c` and `general` are legal homes for it and it refuses to
guess. So the divergence a wrong replay produces is the *whole* difference
between `{home: c, anchor: m}` and `{home: general, anchor: x}`, and the correct
one is reached by inserting exactly one row. `PlaceMerge` therefore does not need
to undo a mis-applied carve on a conforming copy: it supplies the only row that
was ever missing. The temptation to undo a carve only appears on a copy that
already mis-applied an op — which is the middle row above, i.e. a #131 defect,
and is where a second symptom shows up: an anchor that cannot be written
without re-pointing a node a carve already moved. A replay that sorts only the
*ops* by `seq` still diverges, so **nodes must be inserted at their `seq` too.** The Hub
already numbers both from one sequence (`dag_nodes.seq` and `space_events.seq`,
RFC 003 §3.1, both from `next_seq`). #131's current text says "takes ops in seq
order", and I have flagged this on it.

What a copy needs in order to do that, on `origin/main`:

- **Hub:** has the order. The naming log reads `ORDER BY seq`
  (`store/sync.rs:29`, `store/naming.rs:794`), and so do the node reads.
- **Client cache:** does not keep it. `naming_ops` has no `seq` column and
  reloads `ORDER BY rowid` (`crates/passband-core/src/lib.rs:953`). That is
  first-insert order, and it differs from `seq` for an op the client authored
  before the Hub sequenced it.
- **Frontier diff:** delivers nodes and the naming log as two separate lists
  (`FrontierReply`), and `causal_order` places every op after every node
  (`crates/passband-core/src/sync.rs:165`). That is the full-node-set shape in
  the middle row above.

Carrying the interleaving is #131's to design. The contract here only needs the
rule.

#### 3.3.3 What `ReplayReport` means on the `seq` path

Each op has exactly one outcome at its `seq` position, and that outcome is
**final**:

| outcome | when | final? |
| --- | --- | --- |
| applied (`Ok(true)`) | the op changed Layer 2 | yes |
| no-op (`Ok(false)`) | the state already matched the op's postcondition (§3.3.5) | yes |
| skipped (`Err`, in `report.skipped`) | the op fails §3.4 *at its position* | yes. Every copy holds the same state at that position, so every copy skips it. It is never retried later, because applying it later is an out-of-order apply, which is the §3.3.1 divergence. |
| *not an outcome:* referenced node absent | the copy holds an incomplete prefix | Under `seq` order a node always precedes any op that names it, so an absent node means a gap. The replayer stops at that `seq` and resumes there once the gap is filled; the fetch path has to fill the gap rather than hand over a later batch. It MUST NOT mark the op skipped and continue past it. |

So `ReplayReport.skipped` is final for the pass and for that prefix, and no retry
loop is needed. On the `seq` path this replaces two behaviours. The first is
Core's store-unapplied-then-retry mechanism (`applied = 0`, `retry_unapplied_ops`
at `lib.rs:773`, `replay_naming_log` at `:908`), which re-applies a stored op
after ops sequenced later. The second is this document's own earlier claim that a
carve arriving before its anchor is "skipped-and-retried". Both stay legitimate
on the recovery path (§3.3.6), where there is no order to violate.

#### 3.3.4 Conflicts and pre-existing anchors

Under `seq` order the **first-sequenced** placement wins. A later conflicting
`PlaceMerge` is `Err(MergeAnchorConflict)`: skipped and final on replay, and
refused at admission when it is live. The outcomes match, and they match **from
empty and over an already-replayed state alike**, because a copy's state at `seq`
`n` is the same either way: it is the result of the same prefix. No arrival-order
independence is claimed for the `seq` path, because none is needed: a `seq` stream
has exactly one order. A `PlaceMerge` compares against whatever anchor the
state holds at its position. An equal anchor gives `Ok(false)`, and a different
one is a conflict. That holds whether the anchor came from an earlier
`PlaceMerge` or from a carve that re-pointed it (§3.4 rule 3), so a late or
retroactive op can never undo a carve.

#### 3.3.5 The replay arm's contract

Applying the same stream twice is a no-op, because setting
`merge_homes[node] = continued_parent` when it already holds that value changes
nothing. That is a property of the *return value*, not of the mutation, so the
arm at `crates/passband-dag/src/replay.rs:77` must return:

| state it finds | return | consequence |
| --- | --- | --- |
| `merge_homes[node]` already `== continued_parent` | `Ok(false)` | not in `report.applied`; a second pass adds nothing |
| row absent, node present, parents split | `Ok(true)` after inserting | op recorded in `report.applied`, Layer 2 rewritten once — measured: the node goes from **unplaced** to its anchor's topic (Case 3) |
| node absent from the state | `Err(RefusalCode::UnknownNode)` | on the `seq` path this is a gap: stop and resume (§3.3.3); on the recovery path it is skipped |
| a *different* anchor already set | `Err(RefusalCode::MergeAnchorConflict)` | skipped and final; the first-sequenced placement stands (§3.3.4) |

Returning `Ok(true)` unconditionally is the failure mode to avoid. It would put
the op in `report.applied` on every pass, rewrite Layer 2 for an unchanged
partition, and break the assertion that `crates/passband-dag/tests/sequence.rs:366`
makes about `Rename` ("an already-applied Rename is skipped"). One side effect of
`Ok(false)` on today's code, measured in round 3: the op stays at `applied = 0` in
the client's `naming_ops` table, so `unapplied_op_count` stays above zero and
`replay_naming_log` re-replays the whole log on every later batch. In the probe, a
`Rename` to the slug the topic already had returned `Ingest::Skipped`,
`unapplied_op_count` read `1`, and `retry_unapplied_ops` returned `Ok(0)`. That is
idle cost, not a wrong partition, and it is today's behaviour for an equal-slug
`Rename` and for an already-dissolved `Unname` too. It is also a symptom of the
retry loop §3.3.3 retires on the `seq` path. Once every outcome is final, nothing
waits at `applied = 0`.

**Interaction with `prune_merge_homes`.** Ownership maintenance drops a
`merge_homes` row whenever the node's parents stop spanning topics. It also
repairs a row whose anchor has left the node's home (`ops.rs:601`,
`REQ-DAG-04`). So `PlaceMerge` must be *ordered*, not *re-asserted*, and `seq`
supplies the order. `PlaceMerge` commits in the same transaction as its `Post`
(§3.1 item 3), so its `seq` is adjacent to the node's. It therefore precedes every
op that can name the node, since no carve can reference `m` before `m` is in the
stream. That holds regardless of `authored_at_ms`. An earlier draft argued this
from the timestamp ("necessarily earlier than any carve"), and that argument was
wrong (§3.3.1). After `PlaceMerge`, §3.4's "already split before the carve" arm
re-points the anchor exactly as the engine does live. A defensive "re-assert the
anchor on every replay pass" would undo a legitimate carve on the Hub, where
`REQ-DAG-06` holds.

**Determinism.** The anchor sits *inside* the signed bytes, and the order is the
Hub's `seq`. Neither depends on a client clock, so two copies replaying the same
stream cannot derive different partitions. Option (d) could not offer this.

#### 3.3.6 The `seq`-less recovery path is best-effort, and §4 does not cover it

A Space rebuilt without an unbroken `seq` stream replays by
`(prev_op_id causal edges, authored_at_ms, op_id)`, skipping any op that no longer
satisfies §3.4 (RFC 001 §3.6, line 201). That covers RFC 003 §1.4 resurrection
from client caches in Import/Seed mode. Under that order a skewed clock can still
skip a dependent carve, as in the §3.3.1 example. Core signs `prev_op_id: None`,
so no causal hint rescues it. **A rebuilt Space may therefore legitimately differ
from the Hub it replaces, and §4's convergence check covers `seq` replay only.**
So this proposal deliberately adds **no causal-ancestry requirement** for dependent
carves and **no fixed-point loop**: the `seq` is the dependency, `prev_op_id` stays
an optional hint, and every `prev_op_id: None` writer stays as it is. Adding a
causal edge for carves would be a writer change on every client, and a fixed-point
loop would paper over an order that already exists. Two consequences are worth
writing down rather than leaving for an implementer to discover:

- **A stream must record the order it was applied in.** Any Hub stream that
  copies will later replay by `seq` has to be one whose `seq` order reproduces the
  Layer 2 rows the Hub committed. Today `seed_naming` breaks that: it replays the
  combined log in timestamp order (`store/naming.rs:477`) and then appends the
  fresh ops with new `seq`s in *upload* order (`:501-503`). For a live Hub merging
  a `HealPush`, the natural fix is to replay the stored prefix in `seq` order,
  apply the healed suffix after it in recovery order, and assign the suffix's
  `seq`s in the order it was applied. Seed mode is harder. Every stored op there
  is itself recovered, and today's re-replay of the whole log in recovery order is
  what keeps uploads order-independent. The choice is between sequencing in
  applied order on each upload and re-sequencing when the Hub leaves seed mode.
  That belongs to #131 and the owner (§7), not to this document.
- **`REQ-SYN-10`'s wording is ambiguous on exactly this point** (§7).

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
implementable until these open issues land, and the owner should weigh them as
part of the decision:

- **#69** — the admission gap. `Frame` has no `target_topic`, so `layer2::admit`
  cannot be told the anchor and refuses the merge (§2.5). Without this, no Hub
  ever produces a `merge_homes` row of this shape to transmit, and the op has
  nothing to record.
- **#78** — the live-write gap. `hub.rs:582` refuses *every* live `NamingOp` with
  `DisconnectedRun`, so even a perfect `PlaceMerge` cannot be submitted today.
- **#131** — the replay-order gap. `passband_dag::replay` re-sorts by client
  timestamp even where a `seq` stream exists, and a Mirror, a seed or a catch-up
  therefore does not reproduce the Hub's own application order (§3.3.1). Every
  convergence claim in §4 rests on `seq`-order replay, so this is a prerequisite
  of the *guarantee*, not just of the op. It also owns carrying the node/op
  interleaving to a copy and making a stream's `seq` order match the order it was
  applied in (§3.3.6).

All three are pre-existing and independently motivated; recording them here is
about not letting a reader conclude the only missing piece is a CBOR tag.

**Already-mirrored spaces heal only from the op's `seq` forward, and that is worth
being exact about.** A `PlaceMerge` may be posted *retroactively* for a node that
is already unplaced — a mirror that synced before the fix, or a node that arrived
through a `HealPush`/seed without its anchor. On the `seq` path that op takes the
next `seq`, so:

- A node that is merely **unplaced** gets its anchor, and every copy that replays
  the stream applies the op at that position. From there on the copies agree, and
  a later carve of the node works. So it is additive: no migration, no re-sync, no
  `epoch` bump. This is the common case today — nothing on `origin/main` can create
  such an anchor live (§2.5), so the nodes needing one are exactly the unplaced
  ones.
- A carve that was **already skipped** because the anchor did not exist at its
  `seq` stays skipped and final (§3.3.3). A late op cannot retroactively apply it,
  because that is precisely the out-of-order apply §3.3.1 shows diverging. The
  repair is a new signed op (re-running the `Name`) at a fresh `seq`, which is
  ordinary Layer 2 traffic, not a special case. An earlier draft claimed replay
  "leaves a skipped op at `applied = 0` so it is retried on the next pass"; that
  was true of the timestamp path, where a late-sorting anchor could rescue it by
  accident, and it is not the contract `seq` order gives.

Either way the prerequisites bite: a retroactive op is itself a live `NamingOp`,
so it needs #78 to be submittable at all.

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

The acceptance test for whatever the owner picks. It is the two-topic case from
§2.3 with the fix in place, **replayed in space `seq` order** (§3.3.2).

**Case 1 — the merge, then a carve, then a reversal.**

```text
A = general (root a)   B = nix (root b)   m.parents = [b, a]   m.authored_at_ms = 2000

seq n+0  Post a → NewTopic(A)                Hub: A.origins={a}
seq n+1  Post b → NewTopic(B)                Hub: B.origins={b}
seq n+2  Post m, target_topic=A, + PlaceMerge{m, a}
                                             Hub: merge_homes[m]=a, home(m)=A,
                                                  A.leaves={m}
seq n+3  Name(tops=[m], slug="merged", id=C) Hub: Ok → C
seq n+4  Unname(C)                           Hub: m returns to A  (NOT B)

A fresh mirror replaying the stream through passband-dag MUST reach:
   home(m) = A, merge_homes[m] = a,
   A.leaves/B.leaves byte-identical to the Hub,
   topics == {A, B} after the Unname,
   zero OwnershipDefect entries,
   and zero skipped ops in ReplayReport.
```

**Case 2 — the same stream, with the carve's clock behind the merge's.** This is
the round-3 defect, and it is legal: RFC 001 §2.5 rule 5 accepts old timestamps, so
`Name` at the later `seq` can carry an earlier `authored_at_ms`. Nothing about the
expected result changes, which is the point.

```text
seq n+2  PlaceMerge{m, a}      authored_at_ms = 2000
seq n+3  Name(tops=[m]) → C    authored_at_ms = 1000    (author's clock is behind)

seq-order replay: PlaceMerge applies at n+2, Name applies at n+3  → {A, B, C}
timestamp replay: Name runs first, skipped for UnknownNode, then PlaceMerge
                  → {A, B} plus a skipped op                      ← the defect
```

**Case 3 — a merge posted after a carve, so the node/op interleaving matters.**
`q` at `seq k+4` has `parents = [m, x]` with `m` already carried into `c` by the
carve at `k+3` and `x` still home in `general`. So its parents span topics, and
draft `REQ-DAG-15` requires its anchor to travel as `PlaceMerge { q, x }`; the
stream below is written that way. What a mirror must get out of it is
`merge_homes[q] = x`, and it faces a different failure from Cases 1 and 2: before
`PlaceMerge` lands, `q` is a legal member of *either* `c` or `general`, so
`ownership::resolve` leaves it **unplaced** rather than guessing (measured in
§3.3.2). A copy that replays the whole ops log over the full node set resolves it
the wrong way *before* the op arrives, and the anchor then has to re-point a node
a carve already moved. That is the interleaving bug (#131).

```text
seq k+0  Post a → NewTopic(general)
seq k+1  Post x, parents=[a] into general
seq k+2  Post m, parents=[a] into general
seq k+3  Name(tops=[m]) → c
seq k+4  Post q, parents=[m, x], into general  + PlaceMerge{q, x}
                                               (m is already in c by now)

MUST reach: home(q) = general, merge_homes[q] = x
```

For comparison only, the same stream **with the `PlaceMerge` removed** is the
pure-engine defect probe from §3.3.2: replaying only the ops over the full node
set then gives `home(q) = c`, `merge_homes[q] = m` — with zero skipped ops and
zero defects, i.e. silent. That stream is not an acceptance case: a real mirror
could only obtain `merge_homes[q] = x` from it by re-deriving the anchor from the
unsigned `target_topic`, which is the option this proposal rejects. It stays in
the document because it is the only measured evidence for #131's interleaving
bug, not because a conforming copy may produce it.

Today's code fails Case 1 at the `Name` on a *mirror* (`Name` skipped) and at step 3
on a *live Hub* (`UnattachedReply`, §2.5). Cases 2 and 3 fail for a different,
upstream reason: the replay is not in `seq` order at all (#131). All three belong
in the check, because "the Hub accepted it" and "the copy replayed it in the Hub's
order" are both part of what has to be true before a mirror can converge. I would
want this as a conformance test with each half asserted (`REQ-SYN-04` for the
mirror half, `REQ-DAG-04` for the row), and the Hub half is what makes it fail
*loudly* rather than silently passing on a mirror that never got the merge. The
`Unname` is the `parents[0]` trap from §2.4: a mirror that re-derives the anchor
lands `m` in `B` and would pass a naive "did the node come back?" check while being
in the wrong room.

**What this section deliberately does not cover.** A Space rebuilt without an
unbroken `seq` stream (RFC 003 §1.4, Import/Seed) is replayed in recovery order
and may legitimately differ from the Hub it replaces. Cases 1–3 are claims about a
`seq` stream, and the recovery path is out of scope by RFC 001 §3.6's own wording
(§3.3.6).

---

## 5. Draft requirement text (for the owner to apply to RFC 001 §5)

Not marked `r[...]`: tracey only scans `rfcs/*.md`, and a marker in `docs/` would
look like coverage without being coverage. These are drafts to paste into §5 when
the decision is accepted, then `tracey bump`-ed.

> **`REQ-DAG-15` Merge placement is on the wire:** A multi-parent node whose
> parents span topics MUST have its `merge_homes` anchor carried as an
> actor-signed `SignedNamingOp` whose `op` is
> `NamingOpKind::PlaceMerge { node, continued_parent }`, replayed by every Mirror
> and client. A new node's op MUST be submitted with the `Post` that created it, in
> the same transaction; a node already unplaced MAY instead carry a later
> `PlaceMerge`, which places it retroactively from that op's `seq` forward (§3.4)
> and never re-applies a carve that was already skipped. An implementation that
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

And one clarifying sentence for RFC 003 §2.3, whose "Layer 2 state as
the verified `SignedNamingOp` suffix" currently reads as sufficient:

> Layer 2 state delivered under this rule includes every `PlaceMerge` op
> (`REQ-DAG-15`); a `merge_homes` row derived from a request field is not
> reproducible from the log and MUST NOT be served as Layer 2 state.

**No new ordering requirement is needed, and that is deliberate.** RFC 001 §3.6
already says the total order "is fixed by space seq or recovery replay"
(line 183), and reserves the timestamp order for a rebuild without an unbroken
`seq` stream (line 201). §3.3 is an application of that sentence, not an addition
to it: the defect is #131 implementing only the second half. One clarifying
sentence in §3.6 would still help an implementer, because "fixed by space seq"
does not say that nodes and ops interleave on the same sequence (§3.3.2):

> Within a Space that has an unbroken `seq` stream, Mirror sync, client catch-up
> and Hub recovery MUST replay Layer 2 in space `seq` order with nodes and ops
> interleaved as they were sequenced, and MUST NOT re-sort that stream. An op that
> fails §3.4 at its position is skipped permanently. The
> `(prev_op_id, authored_at_ms, op_id)` order applies only to a Space rebuilt
> without an unbroken `seq` stream (RFC 003 §1.4), whose result may legitimately
> differ from the Hub it replaces.

This proposal does **not** change any `prev_op_id` writer. Core's
`prev_op_id: None` (`engine.rs:609`) is fine under `seq` order, and no timestamp
is treated as submission order anywhere in §3.

---

## 6. What this PR does not do

- **No code.** No `PlaceMerge` variant, no refusal code, no test, and no
  `layer2::admit` change. This is the contract decision the issue asks for, and
  the code follows it in its own PR. I did *temporarily* add the variant three
  times — to measure §3.5, to make the compiler enumerate every dispatch site in
  §3.1, and to probe the `Ok(false)` / `applied = 0` behaviour in §3.3 — and I ran
  one throwaway pure-`passband-dag` test for the node/op interleaving in §3.3.2;
  every probe was reverted and the tree carries only this document.
- **No guessed placements.** I did not add a "pick the lowest topic id" fallback
  anywhere, and I am not proposing one: §3.4 is explicit that a guessed anchor
  moves a node on reversal.
- **No RFC edits.** Deliberately none. The one hard reason is RFC 003 §2.3's
  "It MUST also deliver Layer 2 state as the verified `SignedNamingOp` suffix"
  paragraph, which #83 is rewriting in place right now (at the #83 head when
  this was written); the `merge_homes` row is *not* edited by #83 (its other
  §2.3 hunk rewrites the `mls_key_packages`/`mls_messages` rows of the schema
  list), and no open PR touches RFC 001 §5 — those could have been edited
  directly in a smaller diff, and the note at the top says so rather than
  overstating the collision. The draft text in §5 is for the owner to apply.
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
   merge was posted into. §3.3.5 argues the op's `seq` position covers this — it
   precedes every carve that can move the parent — but the owner should confirm
   the derived form is intended, since naming a topic as well would be redundant
   *most* of the time and authoritative exactly once.
6. **Should the gaps ship as one decision or several?** §2.5 shows admission (#69)
   and transmission (#78) are separate code paths with separate issues, and
   replay order (#131) is a third. Treating this document as the transmission
   half, #69 as its sibling and #131 as the harness both convergence claims rest
   on keeps each PR reviewable; folding them together would put a `Frame` change,
   a naming-op change and a replay-entry-point change in one diff.
   *Recommendation:* keep them separate, but land the RFC text for all of them
   together so the contract is never half-true.
7. **Seed-mode sequencing (§3.3.6).** A Hub in Import/Seed mode must end up with a
   stream whose `seq` order reproduces the Layer 2 rows it committed, so a later
   Mirror can replay it. Today it appends recovered ops in upload order while
   applying them in timestamp order. Does the owner want `seq`s assigned in applied
   order on each upload, or a re-sequencing pass when the Hub leaves seed mode?
   *Recommendation:* undecided — it depends on whether seed mode may rewrite
   `seq`, which is the same question RFC 003 §2.3's `epoch` bump answers for
   failover. It belongs to #131.
8. **`REQ-SYN-10`'s "identical" (§3.3.6).** As written, a client-seeded
   replacement MUST "reconstruct an identical DAG and single-home topic partition
   for all recovered nodes". Read strictly, that is unachievable on the recovery
   path, whose order is best-effort and may legitimately differ from the lost Hub.
   *Recommendation:* scope "identical" to the recovered op set (every copy of the
   same caches agrees, and every signature verifies) and state separately that the
   result may differ from the lost Hub. That is a decision for the owner, and this
   document does not assume it in §4.
