# Proposal: how sync preserves cross-topic merge placement (`#88`)

**Status:** proposal for owner decision — **nothing here is implemented, and no RFC
text is changed in this PR.**
**Issue:** [#88](https://github.com/cschmittiey/passband/issues/88)
**Touches, once accepted:** RFC 001 §2.4/§3.3/§3.6/§5, RFC 003 §2.3/§3.1
**Why a standalone document:** [PR #83](https://github.com/cschmittiey/passband/pull/110)
already edits RFC 003 §2.3 (line 45) and the `merge_homes` row in RFC 003 §3.1
(line 68), which are exactly the two lines this decision has to change. Landing
the amendment in a second PR that rewrites the same paragraphs would make both
unreviewable, so the contract change is spelled out here and left for the owner
to apply — or to reject — as one piece.

---

## 1. Why this matters to humans

Two people talking in different rooms of the same community can write one message
that answers both conversations at once. Passband calls that a **merge**, and it
puts the message in exactly one room so every reader can still answer "where does
this belong?" without guessing.

The Hub gets that right. **Every mirror and every client that syncs from the Hub
gets it wrong.** The message arrives, is searchable, and shows up in the flat
timeline — but it belongs to no room at all. It is not in any room's stream, it
is not in any room's frontier, and a later rename of its thread behaves
differently on the Hub than on everybody's copy.

Measured on `origin/main` today, this is not a cosmetic gap. A mirror that
receives the merge and then receives a perfectly valid, correctly signed
`Name` op for it **refuses that op and drops it**. The Hub has three topics
afterwards; the mirror has two, forever. That is the silent divergence
[`REQ-SYN-02`](../rfcs/003-hubs-sync-and-mirrors.md) exists to forbid, and it is
the reason this needs a wire decision rather than a client-side workaround.

Somebody has to decide **which room a cross-topic message belongs to, and how
every other copy learns that choice without trusting the Hub.** That is this
document.

---

## 2. What is on the wire today (measured, not assumed)

### 2.1 The Hub picks an anchor at post time

A `Post` names a `target_topic` beside the signed node — a Layer 2 request field,
deliberately not part of the node or its `NodeId`
([RFC 001 §2.4, line 97](../rfcs/001-dag-and-naming.md)). When the node's parents
span topics, the Hub records which parent the node continues:

> **`merge_homes`** — "**which parent** (not which topic!) the node continues"
> — [RFC 001 §3.1, line 123](../rfcs/001-dag-and-naming.md)

The rule is mechanical: `merge_homes[node]` = *the first parent, in `parents`
order, that `target_topic` owns* (RFC 001 §2.4; implemented at
`crates/passband-dag/src/ops.rs:195-221`, stored at `:219`).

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

| Step | Hub | Fresh mirror (today) |
| --- | --- | --- |
| Post root `a` into `NewTopic(A)` | `A.origins = {a}` | identical |
| Post root `b` into `NewTopic(B)` | `B.origins = {b}` | identical |
| Post merge `m`, `parents = [b,a]`, into `A` | `merge_homes[m] = a`; `home(m) = A`; `A.leaves = {m}` | **defect `SplitWithoutMergeHome { m }`; `home(m) = None`; `A.leaves = {a}`** |
| `Name(tops=[m], slug="merged")` | `Ok` → topic `C` exists | **`Err(UnknownNode { m })` → op skipped; no `C`** |
| Rooms afterwards | `A`, `B`, `C` | `A`, `B` |

`m` is still in the mirror's timeline and in full-text search, so nothing is
"lost" in the user-visible sense — which is exactly why this went unnoticed. It
is simply in no room.

The last row is the serious one. `passband-dag`'s replay deliberately **skips an
op that no longer satisfies §3.4 rather than corrupting the partition**
(RFC 001 §3.6, `crates/passband-dag/src/replay.rs`), so the mirror does not error
out and retry — it accepts a lower Layer 2 state and moves on. The two copies now
disagree about the *set of topics*, permanently, with every signature valid.

This is also why the existing regression test
(`a_cross_topic_merge_is_reported_not_silently_dropped`, `passband-core`) is
correct as written: reporting the defect beats guessing a room. It is a *good*
tripwire on a contract that cannot currently be satisfied.

### 2.4 What a reversal needs the anchor for

RFC 001 §3.3 has `Unname` choose each run's destination from the `merge_homes`
anchor first, and fall back to `parents[0]`'s home only when no anchor exists. For
the merge above those are **different topics**: the anchor says `A`, `parents[0]`
says `B`. §3.4 (line 154) states outright why the anchor must survive a carve:

> "That anchor is the record `Unname` reads to choose its destination, so
> re-deriving it from `parents` order would silently move the node to a
> different topic on reversal."

A copy that never had the anchor cannot restore anything. On the Hub, `Name(m)`
then `Unname(C)` returns `m` to `A`; on a mirror the `Name` was skipped (§2.3), so
`Unname(C)` answers `UnknownTopic` and the round trip never happens. I want to be
careful about what that is: `REQ-DAG-06` is written against a *sequence of naming
ops replayed by the pure engine*, and on the Hub that engine satisfies it. What
the mirror loses is the **reversibility property the requirement exists to
protect** for this node — not the requirement's own words. The precise harm is
that `A`/`B`/`C` vs `A`/`B` are different topic sets, which is `REQ-SYN-02`'s
"byte-identical local DAG and topic state" failing on a signed, valid, untouched
stream. The defect is not "a missing row"; it is a copy that silently holds less
Layer 2 state than the Hub it synced from.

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

**(a) a signed naming op — recommend.** It reuses machinery that already exists
and is already tested: `SignedNamingOp` framing, the `passband:v1:naming-op`
context, capability checks (`Capability::Post` in the destination topic, not
`NameTopic` — placing a message is not carving a topic), replay through
`passband-dag`'s single pure path, and idempotence by `op_id`.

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
   actually span topics. A single-parent node needs no anchor; a node whose
   parents share one home inverts to rule 2 of §3.2 and needs none either.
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
- **Idempotence.** Applying the same log twice is a no-op, because setting
  `merge_homes[node] = continued_parent` when it already holds that value
  changes nothing. This matches how `Rename`/`Unname` already behave.
- **Interaction with `prune_merge_homes` — the one real trap.** Ownership
  maintenance drops a `merge_homes` row whenever the node's parents stop spanning
  topics, and repairs one whose anchor has left the node's home (`ops.rs:601`,
  `REQ-DAG-04`). `PlaceMerge` must therefore be *ordered*, not *re-asserted*.
  Ordering is enough: an op's `authored_at_ms` is the post time, which is
  necessarily earlier than any carve that later moves the node, so a from-scratch
  replay applies `PlaceMerge` first and then lets §3.4's "already split before the
  carve" arm re-point the anchor — which is exactly what the Hub did live. What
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

1. **v1 clients keep working, and stay broken for this one case.** A v1 client
   cannot sign a `PlaceMerge` it does not know about. The Hub keeps today's
   behaviour for it: accept the Post, derive the anchor from `target_topic`, and
   let mirrors report `SplitWithoutMergeHome`. That is today's state, and it is
   the *honest* one — the alternative is having the Hub fabricate an op it cannot
   sign.
2. **v2 clients must carry the op.** When `PROTOCOL_VERSION` bumps, a cross-topic
   `Post` without a matching `PlaceMerge` is refused with `UnattendedMerge`
   (or fold it into the existing `UnattachedReply { suggested_topic }`, which
   already covers "you named a topic that owns none of your parents" — I lean to
   folding, since one code for "placement unresolved" is easier to teach than
   two).
3. **A version field on `Frame` (or in `Hello`) is the real prerequisite.** I am
   not smuggling it in here; it is a bigger decision than #88 and deserves its own
   issue. Flagging it because without it, step 2 changes the wire in a way old
   peers cannot decline gracefully.

**Already-mirrored spaces heal.** A `PlaceMerge` may be posted *retroactively* for
a node that is already unplaced; replay then repairs the partition on every copy.
That makes the change additive: no migration, no re-sync, no `epoch` bump.

### 3.5 Cost

Measured with the real encoders (`canonical_cbor` over the actual types):

| Item | Bytes |
| --- | --- |
| One extra parent on a `Node` (248 → 282 B) | 34 |
| A full `PlaceMerge` `SignedNamingOp`, Ed25519-signed | **253** |
| (reference) a `Rename` op, same envelope | 210 |
| (reference) RFC 003's own per-message budget figure | ~172 |

So a merge costs about one and a half extra messages, **once per merge, zero for
every ordinary reply**. Against `REQ-SYN-03`'s 2.5 s / 1,000-message target that
is noise. If the hybrid signature lands, a `PlaceMerge` gains the same 3,309 B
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

That last clause is the one today's code fails at step 4, and it is the check I
would want as a conformance test (`REQ-SYN-04` for the mirror half, `REQ-DAG-04`
for the row). Step 5 is the `parents[0]` trap from §2.4 — a mirror that
re-derives the anchor lands `m` in `B` and would pass a naive "did the node come
back?" check while being in the wrong room.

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

And one clarifying sentence for RFC 003 §2.3 (line 45), whose "Layer 2 state as
the verified `SignedNamingOp` suffix" currently reads as sufficient:

> Layer 2 state delivered under this rule includes every `PlaceMerge` op
> (`REQ-DAG-15`); a `merge_homes` row derived from a request field is not
> reproducible from the log and MUST NOT be served as Layer 2 state.

---

## 6. What this PR does not do

- **No code.** No `PlaceMerge` variant, no refusal code, no test. This is the
  contract decision the issue asks for, and the code follows it in its own PR.
- **No guessed placements.** I did not add a "pick the lowest topic id" fallback
  anywhere, and I am not proposing one: §3.4 is explicit that a guessed anchor
  moves a node on reversal.
- **No RFC edits.** Deliberately none, to keep clear of #83 on the two exact
  lines involved (§3.1 above). The draft text in §5 is for the owner.
- **No claim that sync is implemented.** It is not, for this node shape; the
  defect is reported and pinned by a passing test, which is the honest state.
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
