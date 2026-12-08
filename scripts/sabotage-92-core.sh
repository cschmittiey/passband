#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Sabotage runs for the #92 core surface. Each mutation removes one guard and
# must make the named test FAIL. A "MISSED" line means the test does not bite.
#
# Usage: scripts/sabotage-92-core.sh   (from anywhere; it cds to the repo root)
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

# Snapshot the tree instead of `git checkout`: the point of the sweep is to
# mutate *uncommitted* work too, and `git checkout` would silently throw it away.
SNAP="$(mktemp -d)"
mkdir -p "$SNAP"
cp -R crates/passband-core/src "$SNAP/"
restore() { rm -rf crates/passband-core/src; cp -R "$SNAP/src" crates/passband-core/src; }
trap 'restore; rm -rf "$SNAP"' EXIT

run() {
  local label="$1" test="$2"
  local out
  out="$(cargo test -p passband-core --test engine "$test" -- --exact 2>&1)"
  if printf '%s' "$out" | grep -q '^test result: FAILED'; then
    printf 'CAUGHT   %s\n' "$label"
  elif printf '%s' "$out" | grep -qE '^error(\[E[0-9]+\])?:'; then
    printf 'BROKEN   %s  <-- the mutation did not compile\n' "$label"
  elif printf '%s' "$out" | grep -q 'test result: ok. 0 passed'; then
    printf 'BROKEN   %s  <-- the test name did not match anything\n' "$label"
  else
    printf 'MISSED   %s  <-- the test does not bite\n' "$label"
    printf '%s\n' "$out" | tail -8
  fi
  restore
}

mutate() { python3 - "$@"; }

# 0. #94: the draft is not validated with the decoder's own function.
mutate <<'PY'
p='crates/passband-core/src/engine.rs'
s=open(p).read()
s=s.replace("""        envelope
            .validate()
            .map_err(|error| CoreError::InvalidDraft(error.to_string()))?;""","""        // SABOTAGE""")
s=s.replace("""        passband_proto::decode_wire_node(&canonical_cbor(&wire))
            .map_err(|error| CoreError::InvalidDraft(error.to_string()))?;""","""        // SABOTAGE""")
open(p,'w').write(s)
PY
run "#94: no decoder validation before persist" an_over_limit_draft_is_refused_and_the_outbox_stays_usable

# 1. target_topic no longer reaches the transport.
mutate <<'PY'
p='crates/passband-core/src/engine.rs'
s=open(p).read()
s=s.replace("""            let post = SignedPost {
                node: wire.clone(),
                target: write.target_topic.clone(),
            };""","""            let post = SignedPost::without_target(wire.clone());""")
open(p,'w').write(s)
PY
run "target_topic dropped from submit" topic_leaves_is_the_frontier_and_a_send_continues_it_exactly

# 2. §2.4 is not checked locally: the wrong-topic reply is queued.
mutate <<'PY'
p='crates/passband-core/src/engine.rs'
s=open(p).read()
s=s.replace("""        if let Some(target) = &draft.target_topic {
            self.check_post_target(space, &draft, target)?;
        }""","""        // SABOTAGE""")
s=s.replace("""    fn check_post_target(""","""    #[allow(dead_code)]
    fn check_post_target(""")
open(p,'w').write(s)
PY
run "no local UnattachedReply check" a_reply_that_names_another_topics_topic_is_refused_before_it_is_queued

# 3. target_topic not stored: it survives in memory but not a restart.
mutate <<'PY'
p='crates/passband-core/src/outbox.rs'
s=open(p).read()
s=s.replace("""            write.target_topic.as_ref().map(crate::target::encode),""",
"""            None::<Option<Vec<u8>>>,""")
open(p,'w').write(s)
PY
run "target_topic not persisted" a_queued_draft_remembers_its_target_topic_across_a_restart

# 4. quotes not encoded into the payload.
mutate <<'PY'
p='crates/passband-core/src/engine.rs'
s=open(p).read()
s=s.replace("""            passband_proto::MessagePayload {
                body: body.to_owned(),
                quotes,
                cross_posts: Vec::new(),
                attachments: Vec::new(),
                emote_refs: Vec::new(),
            },
        ));
        draft""","""            passband_proto::MessagePayload {
                body: body.to_owned(),
                quotes: Vec::new(),
                cross_posts: Vec::new(),
                attachments: Vec::new(),
                emote_refs: Vec::new(),
            },
        ));
        let _ = quotes;
        draft""")
open(p,'w').write(s)
PY
run "quotes dropped from the signed payload" quotes_are_encoded_into_the_signed_payload_and_read_back_on_the_row

# 5. parents not carried on the row.
mutate <<'PY'
p='crates/passband-core/src/engine.rs'
s=open(p).read()
s=s.replace("""        parents: wire.envelope.parents,""","""        parents: Vec::new(),""")
open(p,'w').write(s)
PY
run "parents dropped from the timeline row" a_plain_text_row_carries_its_parents_and_an_empty_quote_list

# 6. an annotation target that is itself an annotation is accepted.
mutate <<'PY'
p='crates/passband-core/src/engine.rs'
s=open(p).read()
s=s.replace("""        if target_wire.envelope.kind.is_annotation() {
            return Err(CoreError::InvalidDraft(format!(
                "annotation target {target} is itself an annotation"
            )));
        }""","""        // SABOTAGE""")
open(p,'w').write(s)
PY
run "annotation-on-annotation accepted" an_annotations_payload_kinds_are_queued_and_decoded_by_core

# 7. a system event has no text again.
mutate <<'PY'
p='crates/passband-core/src/search.rs'
s=open(p).read()
s=s.replace("""        Ok(passband_proto::NodePayload::SystemEvent(event)) => system_event_text(&event),""",
"""        Ok(passband_proto::NodePayload::SystemEvent(_)) => return None,""")
open(p,'w').write(s)
PY
run "system events render as nothing" a_system_event_has_a_display_string_not_an_empty_row

# 8. the refusal code is dropped: a refused op reports success instead of the
#    typed code a UI attaches inline. (Just deleting the check is equivalent
#    today, because the read-back comparison below catches a diverging apply —
#    but the *code* is what a shell shows, so that is the part that must bite.)
mutate <<'PY'
p='crates/passband-core/src/engine.rs'
s=open(p).read()
s=s.replace("""            let touched = apply_naming(&mut probe, &op, ctx)?;""","""            let touched = match apply_naming(&mut probe, &op, ctx) {
                Ok(touched) => touched,
                Err(_) => None,
            };""")
open(p,'w').write(s)
PY
run "naming op applied without the check" preview_and_name_agree_and_a_whole_topic_or_a_root_is_refused_with_its_node

# 9. what gets signed diverges from what was checked (a different slug), so a
#    replayed log derives a different partition than the live apply.
mutate <<'PY'
p='crates/passband-core/src/engine.rs'
s=open(p).read()
s=s.replace("""            authored_at_ms: ctx.at_ms,
            op,
            proposal_ref: None,""","""            authored_at_ms: ctx.at_ms,
            op: match op {
                NamingOpKind::Name {
                    topic_id, tops, slug, default_lens,
                } => NamingOpKind::Name {
                    topic_id,
                    tops,
                    slug: format!("{slug}-signed"),
                    default_lens,
                },
                other => other,
            },
            proposal_ref: None,""")
open(p,'w').write(s)
PY
run "signed op diverges from the applied one" a_naming_op_is_signed_and_replays_to_the_same_partition

restore
echo "sabotage sweep done"
