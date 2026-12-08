#!/usr/bin/env python3
"""Verify RFC 002 §3.4.11's worked vectors actually mean what §3.4.3 says.

This is a *spec* check, not an implementation: it reads the markdown table out
of the RFC, decodes each hex with a strict canonical-CBOR decoder written here,
and then validates the decoded value against the frame grammar §3.4.3 declares
plus the cross-field rules §3.4.2, §3.4.6 and §3.4.8 state. It exists because
the vectors are the only evidence the section offers for its own grammar: a
vector that decodes canonically but into a shape the grammar forbids is worse
than no vector, since a later `passband-proto` implementation would be told to
reproduce the wrong bytes.

Checks performed on every row:
  * the strict decoder rejects non-shortest integer/length forms, indefinite
    lengths, and trailing bytes (RFC 003 §6, `REQ-WIRE-02`);
  * re-encoding the decoded value reproduces the hex byte-for-byte;
  * the declared byte count matches the hex length;
  * the value is `[tag, payload]` and payload has the field count and field
    types §3.4.3 declares for that tag;
  * the cross-field rules hold: no gap in the sync batch (§3.4.2 rule 1),
    a commit ack carries the source epoch (§3.4.6), a commit that addresses
    devices carries a Welcome and vice versa (§3.4.6 rule 7), chunk offsets are
    monotone and the last chunk completes `total_len` (§3.4.8 rules 2 and 3);
  * the normative prose agrees with the vectors and with itself: acceptance
    criterion 6's `expected` is the source epoch plus one, acceptance criterion
    10 asserts the put-side `bundle_hash == BLAKE3(sealed)` check, §3.4.10's
    header admits the one exemption its own bullet grants, §3.4.7 refuses only
    on facts the Hub is allowed to know and never promises a reply no frame can
    carry, §3.4.4 states the trigger for both mandatory key-package refusals,
    OQ-CRY-11 reads as decided rather than open, `MlsWelcomeFetch.after_seq` is
    an exclusive cursor whose empty batch is not a delivery, and acceptance
    criteria 5 and 7 assert the cursor boundary and the full nonce key. A vector
    set can decode perfectly and still be contradicted by the sentence that
    tells an implementer what to assert; that class of defect is checked here
    too.

Usage: scripts/check-mls-vectors.py [path/to/002-identity-and-crypto.md]
       scripts/check-mls-vectors.py --self-test

Exit status 0 when every row passes, 1 otherwise. A defect is always reported
as a `FAIL` line naming the rule it breaks; the script never lets a malformed
row raise through, because a traceback tells a contributor which Python line
broke, not which part of §3.4 their vector contradicts. `--self-test` proves
that property by mutating the committed table in memory and asserting each
known defect class produces a message instead of an exception.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RFC = ROOT / "rfcs" / "002-identity-and-crypto.md"

# --- strict canonical CBOR ---------------------------------------------------


class NonCanonical(ValueError):
    """Raised for anything a strict decoder must reject (REQ-WIRE-02)."""


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    if n < 65536:
        return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    if n < 2**32:
        return bytes([major << 5 | 26]) + n.to_bytes(4, "big")
    if n < 2**64:
        return bytes([major << 5 | 27]) + n.to_bytes(8, "big")
    raise ValueError(f"integer {n} does not fit u64")


def encode(value) -> bytes:  # noqa: ANN001 - tiny CBOR value union
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        return _head(3, len(value)) + value.encode()
    if isinstance(value, list):
        return _head(4, len(value)) + b"".join(encode(v) for v in value)
    raise TypeError(f"cannot encode {type(value).__name__}")


_SHORTEST = {24: (1, 24), 25: (2, 256), 26: (4, 65536), 27: (8, 2**32)}


def decode(buf: bytes, i: int = 0):  # noqa: ANN201 - returns (value, next index)
    if i >= len(buf):
        raise NonCanonical("truncated")
    ib = buf[i]
    major, ai = ib >> 5, ib & 0x1F
    i += 1
    if ai < 24:
        arg = ai
    elif ai in _SHORTEST:
        width, smallest = _SHORTEST[ai]
        arg = int.from_bytes(buf[i : i + width], "big")
        i += width
        if arg < smallest:
            raise NonCanonical(f"non-shortest integer ({width}-byte form)")
    else:
        raise NonCanonical(f"reserved or indefinite additional info {ai}")

    if major == 0:
        return arg, i
    if major == 1:
        return -1 - arg, i
    if major in (2, 3):
        if i + arg > len(buf):
            raise NonCanonical("truncated string")
        raw = buf[i : i + arg]
        return (raw if major == 2 else raw.decode("utf-8")), i + arg
    if major == 4:
        out = []
        for _ in range(arg):
            item, i = decode(buf, i)
            out.append(item)
        return out, i
    if major == 7:
        if arg == 20:
            return False, i
        if arg == 21:
            return True, i
        if arg == 22:
            return None, i
        raise NonCanonical(f"unsupported simple value {arg}")
    raise NonCanonical(f"unsupported major type {major}")


# --- extraction --------------------------------------------------------------

TABLE_HEADER = "| # | Frame | Bytes | Canonical hex |"
TABLE_END = "Row byte lengths are the CBOR body only."


def load_rows(path: Path) -> dict[int, tuple[str, int, str]]:
    return load_rows_from(path.read_text(encoding="utf-8"))


def load_rows_from(text: str) -> dict[int, tuple[str, int, str]]:
    start = text.index(TABLE_HEADER)
    end = text.index(TABLE_END)
    rows: dict[int, tuple[str, int, str]] = {}
    for line in text[start:end].splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 4 and cells[0].isdigit():
            rows[int(cells[0])] = (cells[1].strip("`"), int(cells[2]), cells[3].strip("`"))
    return rows


# --- validation --------------------------------------------------------------

# field count of each ML frame's payload, from §3.4.3
PAYLOAD_FIELDS = {
    11: 2, 12: 4, 13: 2, 14: 6, 15: 4, 16: 7, 17: 2,
    18: 2, 19: 3, 20: 3, 21: 4, 22: 2, 23: 3, 24: 6, 25: 4, 26: 4, 27: 5,
}

REFUSAL_ARITY = {  # Mls sub-code -> number of fields after the sub-tag
    0: 1, 1: 2, 2: 3, 3: 2, 4: 2, 5: 1, 6: 2, 7: 2, 8: 2, 9: 3, 10: 2,
}


class Checker:
    def __init__(self) -> None:
        self.failures: list[str] = []

    def check(self, condition: bool, message: str) -> None:
        if not condition:
            self.failures.append(message)

    # -- primitives --
    @staticmethod
    def is_u32(value) -> bool:  # noqa: ANN001
        return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**32

    @staticmethod
    def is_u64(value) -> bool:  # noqa: ANN001
        return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**64

    @classmethod
    def is_bytes(cls, value, length=None) -> bool:  # noqa: ANN001
        return isinstance(value, bytes) and (length is None or len(value) == length)

    def device(self, value, where: str) -> None:  # noqa: ANN001
        self.check(
            isinstance(value, list) and len(value) == 2,
            f"{where}: device reference must be [principal, device_seq], got {value!r}",
        )
        if isinstance(value, list) and len(value) == 2:
            self.check(self.is_bytes(value[0], 32), f"{where}: principal must be bstr(32)")
            self.check(self.is_u32(value[1]), f"{where}: device_seq must be u32")

    def cursor(self, value, where: str) -> None:  # noqa: ANN001
        self.check(
            isinstance(value, list) and len(value) == 2,
            f"{where}: StreamCursor must be the two-element array [epoch, seq], got {value!r}",
        )
        if isinstance(value, list) and len(value) == 2:
            self.check(
                self.is_u64(value[0]) and self.is_u64(value[1]),
                f"{where}: StreamCursor fields must be u64",
            )

    # -- per-tag shape --
    def check_frame(self, number: int, value) -> None:  # noqa: ANN001
        self.check(
            isinstance(value, list) and len(value) == 2,
            f"row {number}: a frame is [tag, payload], got {value!r}",
        )
        if not isinstance(value, list) or len(value) != 2:
            return
        tag, body = value
        self.check(isinstance(body, list), f"row {number}: payload must be an array")
        if not isinstance(body, list):
            return

        if tag == 9:
            self._check_refusal(number, body)
            return

        self.check(tag in PAYLOAD_FIELDS, f"row {number}: unknown frame tag {tag}")
        if tag not in PAYLOAD_FIELDS:
            return
        want = PAYLOAD_FIELDS[tag]
        self.check(
            len(body) == want,
            f"row {number}: tag {tag} payload must carry {want} fields, got {len(body)}",
        )
        if len(body) != want:
            return
        self.check(self.is_bytes(body[0], 32), f"row {number}: space_id must be bstr(32)")

        if tag == 11:
            for i, entry in enumerate(body[1]):
                self.check(
                    isinstance(entry, list) and len(entry) == 2
                    and self.is_bytes(entry[0]) and isinstance(entry[1], bool),
                    f"row {number}: packages[{i}] must be [package: bstr, last_resort: bool]",
                )
        elif tag == 12:
            self.device(body[1], f"row {number} target")
            self.check(
                self.is_u32(body[2]) and body[2] <= 32,
                f"row {number}: limit must be a u32 not above 32, got {body[2]!r}",
            )
            self.check(self.is_bytes(body[3], 16), f"row {number}: caller_nonce must be bstr(16)")
        elif tag == 13:
            for i, entry in enumerate(body[1]):
                self.check(
                    isinstance(entry, list) and len(entry) == 4
                    and self.is_bytes(entry[0], 32) and self.is_bytes(entry[1])
                    and isinstance(entry[2], bool) and isinstance(entry[3], int),
                    f"row {number}: packages[{i}] must be a KeyPackageEntry",
                )
        elif tag == 14:
            self.check(self.is_u64(body[1]), f"row {number}: source_epoch must be u64")
            self.check(self.is_bytes(body[2], 16), f"row {number}: caller_nonce must be bstr(16)")
            self.check(self.is_bytes(body[3]), f"row {number}: commit must be bstr")
            self.check(
                body[4] is None or self.is_bytes(body[4]),
                f"row {number}: welcome must be bstr or null, got {type(body[4]).__name__}",
            )
            self.check(isinstance(body[5], list), f"row {number}: addressed must be an array")
            for i, entry in enumerate(body[5] if isinstance(body[5], list) else []):
                self.device(entry, f"row {number} addressed[{i}]")
        elif tag == 15:
            self.check(self.is_u64(body[1]), f"row {number}: group_epoch must be u64")
            self.check(self.is_bytes(body[2], 16), f"row {number}: caller_nonce must be bstr(16)")
            self.check(self.is_bytes(body[3]), f"row {number}: ciphertext must be bstr")
        elif tag == 16:
            self.check(self.is_bytes(body[1], 16), f"row {number}: caller_nonce must be bstr(16)")
            self.check(self.is_u64(body[2]), f"row {number}: seq must be u64")
            self.check(body[3] in (0, 1), f"row {number}: kind must be 0 (commit) or 1 (message)")
            self.check(self.is_u64(body[4]), f"row {number}: epoch must be u64")
            self.check(isinstance(body[5], bool), f"row {number}: deduplicated must be bool")
            self.check(
                body[6] is None or self.is_bytes(body[6], 32),
                f"row {number}: governance_head must be bstr(32) or null",
            )
        elif tag == 17:
            self.check(self.is_u64(body[1]), f"row {number}: after_seq must be u64")
        elif tag == 18:
            for i, entry in enumerate(body[1]):
                self.check(
                    isinstance(entry, list) and len(entry) == 3
                    and self.is_u64(entry[0]) and self.is_u64(entry[1])
                    and self.is_bytes(entry[2]),
                    f"row {number}: welcomes[{i}] must be [seq: u64, source_epoch: u64, welcome: bstr]",
                )
        elif tag == 19:
            self.cursor(body[1], f"row {number} stream")
            self.check(self.is_u32(body[2]), f"row {number}: max_events must be u32")
        elif tag == 20:
            self.cursor(body[1], f"row {number} stream")
            self.check(isinstance(body[2], list), f"row {number}: events must be an array")
            for i, entry in enumerate(body[2] if isinstance(body[2], list) else []):
                self.check(
                    isinstance(entry, list) and len(entry) == 4 and entry[0] in (0, 1)
                    and self.is_u64(entry[1]) and self.is_u64(entry[2])
                    and self.is_bytes(entry[3]),
                    f"row {number}: events[{i}] must be an MlsEvent",
                )
        elif tag == 21:
            self.check(self.is_bytes(body[1], 32), f"row {number}: bundle_hash must be bstr(32)")
            self.check(self.is_u64(body[2]), f"row {number}: len must be u64")
            self.check(self.is_bytes(body[3]), f"row {number}: sealed must be bstr")
            self.check(
                body[2] == len(body[3]),
                f"row {number}: len {body[2]} does not match the {len(body[3])}-byte sealed bundle",
            )
        elif tag == 22:
            self.check(self.is_bytes(body[1], 32), f"row {number}: bundle_hash must be bstr(32)")
        elif tag == 23:
            self.check(self.is_bytes(body[1], 32), f"row {number}: bundle_hash must be bstr(32)")
            self.check(self.is_bytes(body[2]), f"row {number}: sealed must be bstr")
        elif tag == 24:
            self.check(self.is_bytes(body[1], 32), f"row {number}: ciphertext_hash must be bstr(32)")
            self.check(self.is_u64(body[2]), f"row {number}: offset must be u64")
            self.check(self.is_u64(body[3]) and body[3] > 0, f"row {number}: total_len must be a positive u64")
            self.check(self.is_bytes(body[4]), f"row {number}: chunk must be bstr")
            self.check(isinstance(body[5], bool), f"row {number}: last must be bool")
        elif tag == 25:
            self.check(self.is_bytes(body[1], 32), f"row {number}: ciphertext_hash must be bstr(32)")
            self.check(self.is_u64(body[2]), f"row {number}: offset must be u64")
            self.check(self.is_u32(body[3]), f"row {number}: want must be u32")
        elif tag == 26:
            self.check(self.is_bytes(body[1], 32), f"row {number}: ciphertext_hash must be bstr(32)")
            self.check(self.is_u64(body[2]), f"row {number}: received must be u64")
            self.check(
                body[3] is None or self.is_u64(body[3]),
                f"row {number}: total_len must be u64 or null",
            )
        elif tag == 27:
            self.check(self.is_bytes(body[1], 32), f"row {number}: ciphertext_hash must be bstr(32)")
            self.check(self.is_u64(body[2]), f"row {number}: offset must be u64")
            self.check(self.is_bytes(body[3]), f"row {number}: chunk must be bstr")
            self.check(isinstance(body[4], bool), f"row {number}: last must be bool")

    def _check_refusal(self, number: int, body) -> None:  # noqa: ANN001
        self.check(
            len(body) == 2 and body[0] == 16,
            f"row {number}: Refusal Mls must be [16, [sub, ...]], got {body!r}",
        )
        if len(body) != 2 or body[0] != 16 or not isinstance(body[1], list):
            return
        args = body[1]
        self.check(bool(args), f"row {number}: an Mls refusal needs at least a sub-code")
        if not args:
            return
        sub = args[0]
        self.check(sub in REFUSAL_ARITY, f"row {number}: unknown Mls sub-code {sub}")
        if sub not in REFUSAL_ARITY:
            return
        want = REFUSAL_ARITY[sub]
        self.check(
            len(args) == want,
            f"row {number}: Mls sub-code {sub} carries {want - 1} field(s), got {len(args) - 1}",
        )
        if len(args) != want:
            return
        if sub in (6, 8):
            self.check(
                self.is_bytes(args[1], 32),
                f"row {number}: Mls sub-code {sub} must echo a bstr(32) hash",
            )
        if sub == 10:
            self.device(args[1], f"row {number} DeviceNotEligible")
        if sub == 9:
            self.check(
                self.is_u64(args[1]) and self.is_u64(args[2]),
                f"row {number}: ChunkOutOfOrder offsets must be u64",
            )


def _criteria(text: str) -> dict[int, str]:
    """The numbered acceptance criteria of §3.4.13, by number."""
    section = text.split("#### 3.4.13 Acceptance criteria for the later real-session implementation", 1)
    if len(section) != 2:
        return {}
    body = section[1].split("\n## ", 1)[0]
    marks = list(re.finditer(r"(?m)^(\d+)\. \*\*", body))
    out: dict[int, str] = {}
    for i, mark in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(body)
        out[int(mark.group(1))] = body[mark.start() : end]
    return out


def _section(text: str, start: str, end: str) -> str:
    try:
        return text.split(start, 1)[1].split(end, 1)[0]
    except IndexError:
        return ""


def _prose_contract(checker: Checker, text: str) -> Checker:
    """Rules that tie §3.4's normative prose to the vectors and to itself.

    A decode check cannot see a contradiction between two sentences, and four
    review rounds each found one: an acceptance criterion that kept an old
    epoch rule after the normative rule *and* the golden vector had been
    corrected, a section header that denied an exemption its own bullet grants,
    a refusal that presupposed a fact the same section forbids the Hub to
    learn, and then a set of completeness defects — an open question the owner
    had already decided, a put promising a reply no frame can carry, a hash
    nothing bound to the bytes it names, and two mandatory refusal vectors with
    no rule anywhere that emits them. Each is cheap to state, so each is stated
    here — the point is that the next contributor who reverts one gets a `FAIL`
    naming the section instead of a reviewer noticing it again.
    """
    criteria = _criteria(text)

    criterion6 = criteria.get(6)
    if criterion6 is None:
        checker.check(False, "acceptance criterion 6: not found in §3.4.13")
    else:
        checker.check(
            "plus one" in criterion6,
            "acceptance criterion 6 must state that `expected` is the source epoch plus one — "
            "the epoch to re-stage from (§3.4.6 rule 2, golden row 24 [2, 8, 7]). Naming the "
            "source epoch itself contradicts both the rule and the vector",
        )
        # The exact regression: a bare equality claim on `expected`, which is what
        # round 1 corrected in rule 2 and round 3 found still sitting here.
        tail = criterion6.split("equal to the source epoch", 1)
        bare = len(tail) == 2 and "plus one" not in tail[1][:40]
        checker.check(
            not bare,
            "acceptance criterion 6 says `expected` is \"equal to the source epoch\" without "
            "\"plus one\"; §3.4.6 rule 2 and golden row 24 both put expected at got + 1",
        )
        checker.check(
            "`got`" in criterion6,
            "acceptance criterion 6 must name `got` as the source epoch that was refused, "
            "not only `expected` (§3.4.6 rule 2)",
        )
        # Round 5: the multi-epoch-stale case, where expected != got + 1.
        checker.check(
            "two epochs back" in criterion6 or "multi-epoch" in criterion6,
            "acceptance criterion 6 only asserts the adjacent race; §3.4.6 rule 2 defines "
            "`expected` as the Space's current group epoch, so a submit several epochs stale "
            "must be asserted too or an implementation can satisfy the letter with got + 1",
        )

    header = re.search(r"`REQ-CRY-20`\. No frame here is exempt[^\n]*", text)
    if header is None:
        checker.check(False, "§3.4.10: the REQ-CRY-20 opening sentence was not found")
    else:
        checker.check(
            "except" in header.group(0),
            "§3.4.10's opening sentence denies any exemption, but bullet 4 of that subsection "
            "and REQ-CRY-20 both name `MlsWelcomeFetch` as exactly one (§3.4.5): it must say "
            "\"except as a bullet below states\"",
        )

    history = _section(text, "#### 3.4.7 History delivery", "#### 3.4.8")
    checker.check(
        bool(history),
        "§3.4.7 History delivery: section not found",
    )
    checker.check(
        "already-consumed" not in history,
        "§3.4.7 refuses an `already-consumed` bundle, but nothing in §3.4 consumes one and the "
        "recipient is inside the seal, so a per-recipient single-use rule is not expressible "
        "at the Hub (OQ-CRY-11)",
    )
    checker.check(
        "HPKE open" in history,
        "§3.4.7 forbids the Hub to infer the recipient, so it must name the enforceable "
        "observable — the non-addressee fails at the HPKE open — rather than a Hub-side refusal "
        "on a fact the Hub cannot see",
    )

    criterion10 = criteria.get(10)
    if criterion10 is None:
        checker.check(False, "acceptance criterion 10: not found in §3.4.13")
    else:
        checker.check(
            "HPKE open" in criterion10,
            "acceptance criterion 10 must bind recipient refusal to the seal (the HPKE open), "
            "not to a Hub that §3.4.7 forbids from knowing the recipient",
        )
        checker.check(
            "CiphertextHashMismatch" in criterion10,
            "acceptance criterion 10 must assert the put-side `bundle_hash == BLAKE3(sealed)` "
            "check (§3.4.7), because without it a corrupt upload and an unauthorized fetch "
            "produce the same observable",
        )

    # --- round 4: a question the owner answered, a reply no frame carries,
    # a hash nothing binds, and refusal codes with no trigger ----------------

    oq11 = re.search(r"(?m)^- \*\*OQ-CRY-11[^\n]*", text)
    if oq11 is None:
        checker.check(False, "OQ-CRY-11: not found in §6 Open Questions")
    else:
        checker.check(
            "Resolved" in oq11.group(0),
            "OQ-CRY-11 is still written as an open question, but the owner decided it on "
            "2026-12-08 (§3.4.7, seal-enforced recipient binding, single use client-side "
            "only). An RFC that asks a question the owner has answered gets it re-raised",
        )
    checker.check(
        "left open rather than chosen here" not in text,
        "OQ-CRY-11 still says the decision was \"left open rather than chosen here\"; the "
        "owner chose it, so the entry must read as resolved (§3.4.7)",
    )
    checker.check(
        "whether a deployment wants a stronger" not in text,
        "§3.4.7 still offers Hub-enforced recipient binding as an undecided option; that was "
        "rejected by owner decision and OQ-CRY-11 records it as resolved",
    )

    checker.check(
        "returns its `bundle_hash`" not in history,
        "§3.4.7 says `MlsHistoryBundlePut` returns its `bundle_hash`, but `bundle_hash` is a "
        "request field and no frame answers a put (`MlsAck.kind` is only 0/1): a put is "
        "fire-and-forget, as `MlsKeyPackagePublish` is",
    )
    checker.check(
        "fire-and-forget" in history,
        "§3.4.7 must state that `MlsHistoryBundlePut` is fire-and-forget, so no implementer "
        "waits for a reply the grammar cannot send",
    )
    checker.check(
        "BLAKE3(sealed)" in history and "CiphertextHashMismatch" in history,
        "§3.4.7 never binds `bundle_hash` to the bytes: mirror §3.4.8 rule 3 by checking "
        "`bundle_hash == BLAKE3(sealed)` at put and refusing a mismatch with "
        "`Mls(CiphertextHashMismatch { ciphertext_hash: bundle_hash })`, or the non-addressee's "
        "failed HPKE open means both \"wrong recipient\" and \"corrupt upload\"",
    )

    # Every mandatory refusal vector needs a rule that emits it. These two used
    # to appear only in the §3.4.9 grammar and their own vector rows, so no
    # implementer could decide when to send either.
    keypackages = _section(text, "#### 3.4.4 Per-device KeyPackage consumption", "#### 3.4.5")
    checker.check(
        bool(keypackages),
        "§3.4.4 Per-device KeyPackage consumption: section not found",
    )
    for code, trigger in (
        (
            "KeyPackageLimitExceeded",
            "§3.4.4 never states when `Mls(KeyPackageLimitExceeded { limit })` (tag 4) is "
            "returned, yet criterion 13 makes vector 26 a byte-exact fixture: it must say a "
            "fetch with `limit > 32` is that refusal, and that an empty inventory is an empty "
            "`MlsKeyPackageBatch`",
        ),
        (
            "DeviceNotEligible",
            "§3.4.4 never states when `Mls(DeviceNotEligible { principal, device_seq })` "
            "(tag 10) is returned, yet criterion 13 makes vector 32 a byte-exact fixture: it "
            "must say a publish whose leaf credential is not an active certified device is "
            "that refusal, and that a fetch never returns it",
        ),
    ):
        checker.check(code in keypackages, trigger)
        section = text.split("#### 3.4.9 Refusal codes", 1)[-1]
        grammar = section.split("```text", 1)[-1].split("```", 1)[0]
        checker.check(
            f"; {code}" in grammar,
            f"§3.4.9's grammar does not name {code} on its sub-code line, so tag 4/10 has no "
            f"declared meaning",
        )

    criterion1 = criteria.get(1)
    if criterion1 is None:
        checker.check(False, "acceptance criterion 1: not found in §3.4.13")
    else:
        for code in ("KeyPackageLimitExceeded", "DeviceNotEligible"):
            checker.check(
                code in criterion1,
                f"acceptance criterion 1 must assert {code}, so the mandatory vector that "
                f"encodes it has an acceptance test rather than only a rule",
            )

    # --- round 5: the join path, the refusal matrix, hint lifetime, and the
    # idempotency key -------------------------------------------------------
    welcome = _section(text, "#### 3.4.5 Welcome routing", "#### 3.4.6")
    checker.check(bool(welcome), "§3.4.5 Welcome routing: section not found")

    # F3: hint retention must be bounded and must not be tied to the commit.
    checker.check(
        "discarded with the commit" not in text and "MUST NOT persist past it" not in text,
        "§3.4.5/REQ-CRY-15 still tie a Welcome hint's lifetime to the commit (\"discarded with "
        "the commit\", \"MUST NOT persist past it\"), but commits stay replayable, so that "
        "defines no delivery window at all — it must be first successful fetch or the TTL",
    )
    checker.check(
        "Welcome TTL" in welcome,
        "§3.4.5 must pin a concrete Welcome-hint lifetime (first successful fetch, or the "
        "Welcome TTL — the same operator interval as history bundles), not leave it undefined",
    )
    checker.check(
        "first `MlsWelcomeFetch`" in welcome or "first successful fetch" in welcome,
        "§3.4.5 must end the hint's life on the addressed device's first successful fetch, "
        "otherwise a joiner re-fetches a Welcome it already joined with and the Hub keeps the "
        "per-device graph OQ-CRY-8 asks about for the whole TTL",
    )

    # F2: one outcome matrix, and no existence oracle for a hint-less non-member.
    for phrase, why in (
        (
            "Mls(WelcomeNotAddressed)",
            "§3.4.5/§3.4.13 no longer say what a hint-less *member* gets",
        ),
        (
            "the caller has no role",
            "§3.4.5 must distinguish a hint-less member (WelcomeNotAddressed) from a hint-less "
            "no-role caller (the uniform NotEncryptedSpace), or a non-member can use "
            "`MlsWelcomeFetch` to test whether a Space exists",
        ),
    ):
        checker.check(
            phrase in welcome,
            f"§3.4.5's refusal matrix: {why}",
        )

    criterion4 = criteria.get(4)
    if criterion4 is None:
        checker.check(False, "acceptance criterion 4: not found in §3.4.13")
    else:
        checker.check(
            "`invited`" in criterion4 and "§3.4.14" in criterion4,
            "acceptance criterion 4 must assert the joiner through the `invited` role of §3.4.14; "
            "without it criterion 4 refuses the very publish and Welcome fetch criterion 5 needs",
        )
        checker.check(
            "cannot yet assert" not in criterion4 and "join path is unresolved" not in criterion4,
            "acceptance criterion 4 still describes the join path as unresolved, but the owner "
            "decided it on 2026-12-08 (§3.4.14, the `invited` role)",
        )
        checker.check(
            "purged" in criterion4 and "lapses" in criterion4,
            "acceptance criterion 4 must assert both ends of the `invited` role (§3.4.14): the "
            "purge of unconsumed packages after the first successful Welcome fetch, and the "
            "refusal after the invite lapses",
        )

    # F1: the join path is decided — one pre-membership role, two frames.
    checker.check(
        "#### 3.4.14" in text,
        "§3.4 has no subsection defining how a joiner publishes the KeyPackages an `Add` "
        "requires; F1 was decided as the `invited` role and must be specified",
    )
    join = _section(text, "#### 3.4.14", "\n## ")
    checker.check(
        "`invited`" in join and "exactly **two frames**" in join,
        "§3.4.14 must define the single pre-membership `invited` role and state that it permits "
        "exactly two frames (own-device `MlsKeyPackagePublish`, `MlsWelcomeFetch`)",
    )
    for phrase, why in (
        ("#71", "must leave invite *issuance* to #71 rather than specify it"),
        ("RFC 008 §7.1", "must name RFC 008 §7.1's access modes as the sources of the role"),
        ("purged", "must purge the device's unconsumed packages in the Space when the role ends"),
        ("Ending `invited` grants nothing", "must say ending the role does not make the Hub promote the device to member"),
        ("byte-identical", "must state that no frame or vector byte changes"),
    ):
        checker.check(phrase in join, f"§3.4.14 {why}")
    checker.check(
        "Owner decision" not in join and "owner decision**" not in join
        and "cannot yet say" not in join,
        "§3.4.14 still presents the join path as an open owner decision; it was decided on "
        "2026-12-08 as the `invited` role",
    )
    req20 = re.search(r"\*\*`REQ-CRY-20`[^\n]*", text)
    if req20 is None:
        checker.check(False, "REQ-CRY-20: not found in §5")
    else:
        checker.check(
            "`invited`" in req20.group(0) and "exactly two frames" in req20.group(0)
            and "exactly one exemption" not in req20.group(0),
            "REQ-CRY-20 must state the announce exception as the `invited` role reaching exactly "
            "two frames, not as a single `MlsWelcomeFetch` exemption",
        )
    oq12 = re.search(r"(?m)^- \*\*OQ-CRY-12[^\n]*", text)
    if oq12 is None:
        checker.check(False, "OQ-CRY-12: not found in §6 Open Questions")
    else:
        checker.check(
            "Hub-wide" in oq12.group(0) and "vector row 1" in oq12.group(0),
            "OQ-CRY-12 must record the deferred per-device Hub-wide KeyPackage storage "
            "(publish without `space_id`, which changes vector row 1), not the decided join path",
        )
    checker.check(
        "whatever its role state" not in text,
        "criterion 5 still serves a hinted Welcome \"whatever its role state\"; the role check "
        "precedes the hint lookup, so a hinted caller with no role gets `Mls(NotEncryptedSpace)` "
        "(§3.4.5)",
    )
    checker.check(
        "but the caller holds no role" in welcome,
        "§3.4.5's matrix must have a row for a hinted caller with no role (a lapsed invite) "
        "answered with the uniform `Mls(NotEncryptedSpace)`, or a dead invite becomes an oracle",
    )

    # F5: idempotency key and per-kind equality.
    ack = _section(text, "#### 3.4.6 Commit and application cursors", "#### 3.4.7")
    checker.check(
        "(space, caller_nonce)" not in text,
        "§3.4.6/REQ-CRY-17 still key idempotency on `(space, caller_nonce)`, which omits the "
        "authenticated device: RFC 003 scopes it by `(space_id, submitter_device, "
        "envelope_nonce)`, and device B reusing device A's nonce must be a distinct submit",
    )
    checker.check(
        "device_seq" in ack and "caller_nonce" in ack,
        "§3.4.6 rule 3 must key idempotency on the authenticated `(principal, device_seq)` plus "
        "the caller nonce",
    )
    checker.check(
        "kind" in ack,
        "§3.4.6 rule 3 must say whether `kind` separates the commit and message nonce "
        "namespaces; leaving it unstated lets a commit silently shadow a message",
    )
    checker.check(
        "`welcome` and `addressed`" in ack or "source_epoch`, `commit`, `welcome`" in ack,
        "§3.4.6 rule 3 must define request equality per kind: a commit's fields are "
        "`source_epoch`, `commit`, `welcome` and `addressed`, so \"same ciphertext\" is not an "
        "equality test for it and a changed Welcome would be silently dropped",
    )
    req17 = re.search(r"\*\*`REQ-CRY-17`[^\n]*", text)
    if req17 is None:
        checker.check(False, "REQ-CRY-17: not found in §5")
    else:
        checker.check(
            "device_seq" in req17.group(0) and "kind" in req17.group(0),
            "REQ-CRY-17 still keys idempotency without the authenticated device and the submit "
            "kind, so the normative requirement contradicts §3.4.6 rule 3",
        )

    # F7: "no reply" contradicts the refusals the same section requires.
    for banned, why in (
        (
            "the Hub sends no reply",
            "§3.4.7 says the Hub sends no reply to a history put, but the same bullets require "
            "`Mls(CiphertextHashMismatch)`, `Mls(NotEncryptedSpace)`, `PermissionDenied` and a "
            "deposed-Hub refusal; it must say no *success acknowledgement*",
        ),
        (
            "no frame answers it",
            "acceptance criterion 10 says no frame answers a history put, which is false for a "
            "failed put; it must say no *success* acknowledgement and name the refusal",
        ),
    ):
        checker.check(banned not in text, why)
    checker.check(
        "no success acknowledgement" in text,
        "§3.4.7 and criterion 10 must say a history put has no *success* acknowledgement, with "
        "a failed put answered by the applicable `Refusal`",
    )

    # F6: the enumeration comparison must be device-to-device, not device-to-Space.
    checker.check(
        "indistinguishable from a fetch for a device in a Space the caller may not read" not in text,
        "§3.4.4 rule 5/REQ-CRY-14 compare an empty inventory to a Space the caller may not "
        "read, but those answers are deliberately different (an empty batch vs "
        "`Mls(NotEncryptedSpace)`); the property is device-to-device indistinguishability",
    )
    checker.check(
        "unknown `device_seq`" in keypackages or "never published" in keypackages,
        "§3.4.4 rule 5 must name the cases that share one empty batch — exhausted stock, "
        "unknown `device_seq`, and a device that never published here — so the empty-batch "
        "answer is testable",
    )

    # --- round 7: the cursor boundary and the nonce key's full shape --------
    # Round 5 asked for acceptance coverage of the idempotency key and round 7
    # found criterion 7 byte-for-byte unchanged while the normative rule grew, so
    # an implementation could satisfy every criterion by keying on
    # `(space, nonce)`. Same class for `after_seq`: the frame carried a cursor the
    # matrix never mentioned, so two hubs could differ on whether a Welcome at
    # exactly the cursor is served, and on whether an empty batch ends the role.

    checker.check(
        "strictly greater" in welcome,
        "§3.4.5 never says whether `after_seq` is inclusive or exclusive: it must define the "
        "eligible set as Welcomes sequenced at a seq *strictly greater* than `after_seq`, or an "
        "implementation that returns the Welcome at exactly the cursor contradicts one that "
        "does not",
    )
    checker.check(
        "not a delivery" in welcome,
        "§3.4.5 must state that an empty `MlsWelcomeBatch` is not a delivery — otherwise a "
        "cursor-filtered fetch that returns nothing retires the hint, ends `invited` and purges "
        "the joiner's packages (§3.4.14), so a joiner loses its only Welcome by asking early",
    )
    checker.check(
        "empty** `welcomes` array" in welcome or "empty** `welcomes` array" in text,
        "§3.4.5's matrix must name what a role-holding addressee gets when every matching hint "
        "is at or below the cursor: a well-formed `MlsWelcomeBatch` with an empty `welcomes` "
        "array, not a refusal",
    )
    join_section = _section(text, "#### 3.4.14 The join path", "\n## ")
    checker.check(
        "non-empty `MlsWelcomeBatch`" in join_section,
        "§3.4.14 ends the `invited` role on the first fetch \"that returns a Welcome\", which an "
        "empty batch must not do: it must say the role ends on a **non-empty** `MlsWelcomeBatch`",
    )
    checker.check(
        "`after_seq` MUST be an exclusive cursor" in text,
        "REQ-CRY-15 must carry the `after_seq` boundary as a normative requirement, not only as "
        "§3.4.5 prose; the cursor is on the wire",
    )

    criterion5 = criteria.get(5)
    if criterion5 is None:
        checker.check(False, "acceptance criterion 5: not found in §3.4.13")
    else:
        for present, why in (
            (
                "after_seq" in criterion5 and "S - 1" in criterion5,
                "criterion 5 tests no nonzero cursor, so the `after_seq` boundary is unasserted: "
                "it must fetch at `after_seq = S` (empty batch, nothing ends) and then at "
                "`after_seq = S - 1` (the Welcome, hint retired, role ended) for a Welcome at "
                "`seq = S`",
            ),
            (
                "empty" in criterion5,
                "criterion 5 must assert that the fetch at the cursor returns an empty "
                "`welcomes` array rather than the Welcome, and that it ends nothing",
            ),
            (
                "is not a delivery" in criterion5,
                "criterion 5 must say plainly that an empty batch is not a delivery, so an "
                "implementer does not retire the hint or end the role on it",
            ),
        ):
            checker.check(present, why)

    criterion7 = criteria.get(7)
    if criterion7 is None:
        checker.check(False, "acceptance criterion 7: not found in §3.4.13")
    else:
        for present, why in (
            (
                "same* principal" in criterion7 or "same principal" in criterion7,
                "criterion 7 must assert that two authenticated devices may reuse one nonce "
                "independently (§3.4.6 rule 3); without it a hub keyed on `(space, nonce)` "
                "passes every criterion and refuses a legitimate second device's submit as "
                "`NonceReuse`",
            ),
            (
                "kind" in criterion7 and "namespace" in criterion7,
                "criterion 7 must assert that the commit and message nonce namespaces are "
                "independent, so a hub whose key omits `kind` fails rather than silently "
                "shadowing one submit with the other",
            ),
            (
                "deduplicated = true" in criterion7 and "epoch advanced" in criterion7,
                "criterion 7 must assert that an identical commit retry deduplicates even after "
                "the epoch advanced, which is what makes §3.4.6's dedup-before-epoch-check "
                "ordering testable",
            ),
            (
                "NonceReuse" in criterion7 and "`welcome`" in criterion7,
                "criterion 7 must assert that the same commit key with a changed `welcome` or "
                "`addressed` set is `Mls(NonceReuse { existing_seq })` and stores nothing, or a "
                "changed Welcome can be silently dropped",
            ),
        ):
            checker.check(present, why)
    checker.check(
        "precedes the epoch check" in ack,
        "§3.4.6 rule 3 must state that the deduplication lookup runs before rule 1's "
        "source-epoch check: otherwise a retry of a commit that already landed is refused as "
        "stale, and rule 6's \"re-send only submits it holds no ack for\" cannot be implemented",
    )
    req16 = re.search(r"\*\*`REQ-CRY-16`[^\n]*", text)
    rule1 = re.search(r"(?m)^1\. \*\*A commit is labeled[^\n]*", text)
    for found, why in (
        (
            req16 is not None and "equal retry" in req16.group(0),
            "REQ-CRY-16 still says an off-epoch commit is refused, without the equal-retry "
            "carve-out REQ-CRY-17 needs: a normative requirement that refuses what another "
            "normative requirement promises to re-acknowledge is unsatisfiable",
        ),
        (
            rule1 is not None and "equal retry" in rule1.group(0),
            "§3.4.6 rule 1 states the off-epoch refusal without the equal-retry exception of "
            "rule 3, so the two rules read as contradictory",
        ),
    ):
        checker.check(found, why)

    return checker


def run(text: str) -> tuple[int, list[str], dict[int, tuple[str, int, str]]]:
    """Check the vector table in `text`. Returns (exit, failures, rows)."""
    rows = load_rows_from(text)
    checker = Checker()
    checker.check(len(rows) == 32, f"expected 32 vectors in the table, found {len(rows)}")

    decoded: dict[int, list] = {}
    for number, (name, claimed, hex_bytes) in sorted(rows.items()):
        try:
            raw = bytes.fromhex(hex_bytes)
        except ValueError as exc:
            checker.failures.append(f"row {number}: hex does not parse ({exc})")
            continue
        checker.check(
            len(raw) == claimed,
            f"row {number} ({name}): declares {claimed} bytes, hex is {len(raw)}",
        )
        try:
            value, index = decode(raw)
        except NonCanonical as exc:
            checker.failures.append(f"row {number} ({name}): not canonical CBOR: {exc}")
            continue
        checker.check(
            index == len(raw),
            f"row {number} ({name}): {len(raw) - index} trailing byte(s) after the value",
        )
        if index == len(raw):
            checker.check(
                encode(value) == raw,
                f"row {number} ({name}): re-encoding does not reproduce the hex",
            )
        checker.check_frame(number, value)
        if isinstance(value, list):
            decoded[number] = value

    checker = _cross_field(checker, decoded)
    checker = _prose_contract(checker, text)
    return (1 if checker.failures else 0), checker.failures, rows


SELF_TEST_CASES = (
    "a bare-integer stream (round-1 defect 2)",
    "a deleted table row",
    "a non-contiguous sync batch (round-1 defect 3)",
    "a blob chunk at the wrong offset (round-1 defect 4)",
    "a commit ack carrying the destination epoch (round-1 defect 5)",
    "a Welcome that disagrees with addressed (round-1 defect 6)",
    "the acceptance criterion's tag range",
    "a criterion 6 that names the source epoch as `expected` (round-3 defect 1)",
    "a §3.4.10 header denying the exemption (round-3 defect 2)",
    "a §3.4.7 refusal the Hub cannot enforce (round-3 defect 3)",
    "OQ-CRY-11 written as an open question (round-4 defect 1)",
    "a history put promising a reply (round-4 defect 2)",
    "a bundle hash bound to nothing (round-4 defect 3)",
    "a mandatory refusal with no trigger (round-4 defect 4)",
    "a hint lifetime tied to the commit (round-5 defect 3)",
    "a hint-less non-member answered like a member (round-5 defect 2)",
    "idempotency keyed without the device (round-5 defect 5)",
    "a history put with no reply at all (round-5 defect 7)",
    "an enumeration claim comparing a device to a Space (round-5 defect 6)",
    "the join path reverted to an open gap (round-6 F1)",
    "the announce exception widened back to a bare exemption (round-6 F1)",
    "an `invited` role that never ends (round-6 F1)",
    "a hinted Welcome served to a caller with no role (round-6 F1/F2)",
    "OQ-CRY-12 still asking the decided join-path question (round-6 F1)",
    "an inclusive `after_seq` boundary (round-7 defect 2)",
    "an empty Welcome batch treated as a delivery (round-7 defect 2)",
    "a criterion 5 that never asserts an empty-batch result (round-7 defect 2)",
    "a criterion 5 with no nonzero cursor (round-7 defect 2)",
    "a criterion 7 that never asserts the device in the key (round-7 defect 1)",
    "a dedup lookup after the epoch check (round-7 defect 1)",
    "a normative refusal that re-refuses a duplicate (round-7 defect 1)",
)


def _self_test(path: Path) -> int:
    """Prove each known defect class yields a `FAIL` line, never a traceback.

    The property under test is not "these vectors pass" but "a contributor who
    reintroduces a named defect is told which rule they broke". So every case
    here mutates the committed table, and the assertion is that the run returns
    1 with at least one failure message and no exception.
    """
    text = path.read_text(encoding="utf-8")
    rows = load_rows_from(text)
    base_exit, base_failures, _ = run(text)
    problems = []
    if base_exit != 0 or base_failures:
        problems.append(f"the committed table does not pass: {base_failures}")
    print(f"baseline: exit {base_exit}, {len(base_failures)} failure(s)")

    def replace_row(number: int, value: list) -> str:
        name, _, old_hex = rows[number]
        raw = encode(value)
        return text.replace(
            f"| {number} | `{name}` | {len(bytes.fromhex(old_hex))} | `{old_hex}` |",
            f"| {number} | `{name}` | {len(raw)} | `{raw.hex()}` |",
        )

    # 1. bare-int `stream`: row 11's cursor replaced by its seq (round-1 defect 2)
    row11 = decode(bytes.fromhex(rows[11][2]))[0]
    stream = row11[1][1]

    def payload_of(number: int) -> list:
        value = decode(bytes.fromhex(rows[number][2]))[0]
        assert isinstance(value, list) and isinstance(value[1], list)
        return value[1]

    cases = {
        "a bare-integer stream (round-1 defect 2)": replace_row(
            11, [19, [row11[1][0], stream[1], row11[1][2]]]
        ),
        "a deleted table row": "".join(
            line for line in text.splitlines(keepends=True) if not line.startswith("| 17 |")
        ),
        "a non-contiguous sync batch (round-1 defect 3)": replace_row(
            13, [20, [row11[1][0], [0, 40], [[0, 41, 7, b"\xc0\xff\xee\x01"],
                                             [1, 43, 8, b"\xde\xad\xbe\xef"]]]]
        ),
        "a blob chunk at the wrong offset (round-1 defect 4)": replace_row(
            18, [24, [*payload_of(18)[:2], 196608, 262144, b"Z" * 16, True]]
        ),
        "a commit ack carrying the destination epoch (round-1 defect 5)": replace_row(
            7, [16, [*payload_of(7)[:4], 8, *payload_of(7)[5:]]]
        ),
        # `welcome: null` while `addressed` still names a device: §3.4.6 rule 7
        "a Welcome that disagrees with addressed (round-1 defect 6)": replace_row(
            4, [14, [*payload_of(4)[:4], None, payload_of(4)[5]]]
        ),
        # --- round 3: prose that contradicts the vectors or itself -----------
        "a criterion 6 that names the source epoch as `expected` (round-3 defect 1)": text.replace(
            "`expected` is the Space's current group epoch — in this single-race case the "
            "source epoch plus one — and `got` is the source epoch it submitted",
            "`expected` is equal to the source epoch and `got` is the source epoch it submitted",
        ),
        "a §3.4.10 header denying the exemption (round-3 defect 2)": text.replace(
            "No frame here is exempt from an existing rule **except as a bullet below states**,",
            "No frame here is exempt from an existing rule,",
        ),
        "a §3.4.7 refusal the Hub cannot enforce (round-3 defect 3)": text.replace(
            "An unknown, expired, or otherwise unavailable bundle",
            "An unknown, expired, already-consumed, or otherwise unavailable bundle",
        ).replace(
            "The observable is that the non-addressee's HPKE open fails.",
            "The observable is that the non-addressee is refused.",
        ),
        # --- round 4: completeness of the contract a later impl is built on --
        "OQ-CRY-11 written as an open question (round-4 defect 1)": text.replace(
            "- **OQ-CRY-11** *(Resolved → §3.4.7, owner decision 2026-12-08)*",
            "- **OQ-CRY-11 Hub-enforced history-bundle recipient binding.**",
        ),
        "a history put promising a reply (round-4 defect 2)": text.replace(
            "**fire-and-forget in the success case**: the Hub sends **no success acknowledgement**",
            "**fire-and-forget**: the Hub sends no reply",
        ),
        "a bundle hash bound to nothing (round-4 defect 3)": text.replace(
            "the Hub MUST check `bundle_hash == BLAKE3(sealed)` before it stores a bundle",
            "the Hub stores the bundle unverified",
        ),
        "a mandatory refusal with no trigger (round-4 defect 4)": text.replace(
            "`limit` MUST be at most 32; a Hub MAY return fewer. **A request for more is the one "
            "thing `Mls(KeyPackageLimitExceeded { limit })` means**",
            "`limit` MUST be at most 32; a Hub MAY return fewer.",
        ).replace(
            "**The publish-side refusal is `Mls(DeviceNotEligible { principal, device_seq })`**",
            "The publish-side refusal is implementation-defined",
        ),
        # --- round 5: the join path, the matrix, hint life, idempotency ------
        "a hint lifetime tied to the commit (round-5 defect 3)": text.replace(
            "**A hint has a bounded lifetime, and it is not the commit's.**",
            "Hints MUST be discarded with the commit they accompany. They are not history and "
            "MUST NOT persist past it.",
        ).replace(
            "the Welcome TTL — the same operator-configured interval the Hub already applies to "
            "history bundles (`HistoryBlobs`'s `ttl_secs`), so one operator setting bounds both "
            "ephemeral namespaces",
            "the commit's replay window",
        ),
        "a hint-less non-member answered like a member (round-5 defect 2)": text.replace(
            "  - **No hint names the session's own device, and the caller has a role in the Space** "
            "→ `Mls(WelcomeNotAddressed)`.",
            "  - **No hint names the session's own device** → `Mls(WelcomeNotAddressed)` whatever "
            "the caller's role.",
        ).replace(
            "  - **No hint names the session's own device, and the caller has no role** → the "
            "uniform `Mls(NotEncryptedSpace)` of §3.4.9,",
            "  A non-member is refused with the uniform `Mls(NotEncryptedSpace)` of §3.4.9,",
        ),
        "idempotency keyed without the device (round-5 defect 5)": text.replace(
            "The key is **`(space, principal, device_seq, kind, caller_nonce)`**",
            "The key is **`(space, caller_nonce)`**",
        ),
        "a history put with no reply at all (round-5 defect 7)": text.replace(
            "**fire-and-forget in the success case**: the Hub sends **no success acknowledgement**",
            "**fire-and-forget**: the Hub sends no reply",
        ),
        "an enumeration claim comparing a device to a Space (round-5 defect 6)": text.replace(
            "A fetch for a device whose fresh stock is exhausted, a fetch for a `device_seq` that "
            "is unknown to this Space, a fetch for a `(principal, device_seq)` that never "
            "published here, and a fetch for a device that holds neither `invited` nor a member "
            "role in this Space — including one whose invite has ended (§3.4.14) — MUST all "
            "return the same well-formed `MlsKeyPackageBatch`",
            "A fetch for a device with no packages MUST be indistinguishable from a fetch for a "
            "device in a Space the caller may not read, and returns the same well-formed "
            "`MlsKeyPackageBatch`",
        ),
        # --- round 6: the owner's join-path decision, the `invited` role ------
        "the join path reverted to an open gap (round-6 F1)": text.replace(
            "#### 3.4.14 The join path: one pre-membership role, `invited`",
            "#### 3.4.14 The join path: what this contract cannot yet say",
        ).replace(
            "The role permits exactly **two frames** in `S`",
            "An owner decision may permit some frames in `S`",
        ),
        "the announce exception widened back to a bare exemption (round-6 F1)": text.replace(
            "with exactly one exception, and it is a role rather than a frame-level carve-out: a "
            "device holding the single pre-membership `invited` role (§3.4.14) has no cursor to "
            "announce, so it may reach exactly two frames in that Space",
            "with exactly one exemption: `MlsWelcomeFetch`, gated on a hint, and any device may "
            "also reach",
        ),
        "an `invited` role that never ends (round-6 F1)": text.replace(
            "At that moment the device's **unconsumed** packages in `S` are purged",
            "After that the device's packages in `S` stay available",
        ).replace(
            "Assert the expiry path separately with a second device whose invite lapses before "
            "any fetch",
            "The invite has no expiry path to assert for a second device",
        ),
        "a hinted Welcome served to a caller with no role (round-6 F1/F2)": text.replace(
            "the hinted D gets `MlsWelcomeBatch` while it holds `invited` or a member role",
            "the hinted D gets `MlsWelcomeBatch` whatever its role state",
        ).replace(
            "  - **A hint names the session's own device, but the caller holds no role in the "
            "Space** →",
            "  - **A hint names the session's own device, with or without a role** →",
        ),
        "OQ-CRY-12 still asking the decided join-path question (round-6 F1)": text.replace(
            "- **OQ-CRY-12 Per-device Hub-wide KeyPackage storage.** Per-device Hub-wide KeyPackage "
            "storage (publish without `space_id`), fetched under the same invited/member gate. "
            "Matches rule 2's global consumption and OQ-CRY-6's cross-Hub fetch; deferred because "
            "it changes the publish frame and vector row 1.",
            "- **OQ-CRY-12 The pre-membership join path.** Owner decision required before any "
            "implementation of criterion 5 can be written.",
        ),
        # --- round 7: the cursor boundary and the nonce key's full shape ------
        "an inclusive `after_seq` boundary (round-7 defect 2)": text.replace(
            "The **eligible** subset is those candidates whose Welcome was sequenced at a `seq` "
            "**strictly greater** than `after_seq`",
            "The **eligible** subset is those candidates whose Welcome was sequenced at a `seq` "
            "greater than or equal to `after_seq`",
        ),
        "an empty Welcome batch treated as a delivery (round-7 defect 2)": text.replace(
            "  - **Only a non-empty batch is a delivery.** A `MlsWelcomeBatch` whose `welcomes` "
            "array is non-empty retires exactly the hints it returned and, for an `invited` "
            "device, ends the role and purges that device's unconsumed packages in `S` "
            "(§3.4.14). An **empty** `MlsWelcomeBatch` is not a delivery and changes nothing: no "
            "hint is retired, no role ends, no package is purged. This is what makes a "
            "cursor-filtered call safe to repeat, and it is what criterion 5 asserts.",
            "  - **Every `MlsWelcomeBatch` is a delivery.** A batch retires exactly the hints it "
            "matched, whatever its `welcomes` array contains.",
        ).replace(
            "The role ends at the earlier of two events: the first `MlsWelcomeFetch` that "
            "**returns that device a non-empty `MlsWelcomeBatch`** for `S` — the same delivery "
            "that retires the hint (§3.4.5, `REQ-CRY-15`) — or the expiry of the invite that "
            "granted it. A call that answers `MlsWelcomeBatch` with an **empty** `welcomes` "
            "array is not a delivery (§3.4.5), so a joiner whose only Welcome sits at or below "
            "its cursor keeps `invited` and keeps its packages until it fetches above the cursor "
            "or the invite expires.",
            "The role ends at the earlier of two events: the first `MlsWelcomeFetch` for `S`, or "
            "the expiry of the invite that granted it.",
        ),
        "a criterion 5 that never asserts an empty-batch result (round-7 defect 2)": text.replace(
            "returns `MlsWelcomeBatch` with an **empty** `welcomes` array, leaves the hint "
            "un-retired, keeps D2 `invited` and keeps its unconsumed packages fetchable by a "
            "member — an empty batch is not a delivery (§3.4.5);",
            "returns `MlsWelcomeBatch`, leaves the hint un-retired and keeps D2 `invited`;",
        ),
        "a criterion 5 with no nonzero cursor (round-7 defect 2)": text.replace(
            "D2's next fetch at `after_seq = S - 1` returns the Welcome",
            "D2's next fetch returns the Welcome",
        ),
        "a criterion 7 that never asserts the device in the key (round-7 defect 1)": text.replace(
            "   - **Two authenticated devices may reuse one nonce.** Devices A and B of the *same* "
            "principal both submit, each with `caller_nonce = N` and identical semantic fields. "
            "Both are accepted and receive **different** `seq`s, each with `deduplicated = "
            "false`: the key includes the authenticated `(principal, device_seq)` from `Hello`, "
            "so B's submit is a distinct submit and must never be deduplicated against A's or "
            "refused as `NonceReuse`. Then have B re-send its identical submit and assert it "
            "returns B's own `seq`, not A's.",
            "   - **Nonces are unique per Space.** A second submit with an already-used nonce is "
            "deduplicated or refused.",
        ),
        "a dedup lookup after the epoch check (round-7 defect 1)": text.replace(
            "   **The deduplication lookup precedes the epoch check of rule 1.** A retry equal to "
            "a commit already sequenced at `seq` returns that `seq` with `deduplicated = true`, "
            "and is **not** refused with `Mls(EpochChanged)` even though its `source_epoch` is no "
            "longer the Space's current group epoch.",
            "   **The epoch check precedes the deduplication lookup.** A retry of a commit whose "
            "`source_epoch` is no longer current is refused with `Mls(EpochChanged)`.",
        ),
        "a normative refusal that re-refuses a duplicate (round-7 defect 1)": text.replace(
            " — except that a submit which `REQ-CRY-17`'s idempotency lookup recognises as an "
            "equal retry of a commit already sequenced for that device and nonce is "
            "re-acknowledged with its original `seq` rather than refused.",
            ".",
        ).replace(
            " The one exception is not a second commit: rule 3's idempotency lookup runs first, "
            "so an **equal retry** of a commit this device already sequenced is answered with "
            "that commit's original `seq` and `deduplicated = true` instead of being refused, "
            "even though its `source_epoch` is now stale.",
            "",
        ),
    }

    for label, mutated in cases.items():
        if mutated == text:
            problems.append(f"{label}: the mutation did not change the table")
            continue
        try:
            code, failures, _ = run(mutated)
        except Exception as exc:  # noqa: BLE001 - a raise is the defect under test
            problems.append(f"{label}: raised {type(exc).__name__}: {exc}")
            continue
        if code != 1 or not failures:
            problems.append(f"{label}: exit {code} with {len(failures)} failure(s), expected 1 and >=1")
            continue
        print(f"  ok  {label}: {len(failures)} FAIL line(s) — {failures[0]}")

    # 7. the acceptance criterion must enumerate the whole MLS tag range
    criterion = re.search(r"\*\*Golden vectors\.\*\*(.*?)\n", text, re.S)
    if criterion is None:
        problems.append("acceptance criterion 13: not found in the RFC")
    else:
        cited = re.findall(r"tags (\d+)\D+(\d+)", criterion.group(1))
        if cited != [("11", "27")]:
            problems.append(
                f"acceptance criterion 13 cites tag ranges {cited}, expected [('11', '27')] — "
                f"§3.4.3 says tags 11–27 are the MLS range"
            )
        else:
            print("  ok  the acceptance criterion's tag range: 11–27")

    for problem in problems:
        print(f"FAIL {problem}", file=sys.stderr)
    print(f"{len(SELF_TEST_CASES)} self-test case(s), {len(problems)} failure(s)")
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    if len(argv) > 1 and argv[1] == "--self-test":
        return _self_test(Path(argv[2]) if len(argv) > 2 else DEFAULT_RFC)
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT_RFC
    code, failures, rows = run(path.read_text(encoding="utf-8"))
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    print(f"{len(rows)} vectors checked, {len(failures)} failure(s)")
    return code


def _row(checker: Checker, d: dict[int, list], number: int, tag: int, fields: int):
    """The payload of row `number`, when it is a `[tag, payload]` frame whose
    payload has `fields` fields; otherwise a `FAIL` and `None`.

    A row that is absent or structurally wrong is itself the defect this script
    exists to name (§3.4.3), so it is reported and its rule is skipped. Nothing
    here may raise: a traceback names a Python line, not the rule broken.
    """
    value = d.get(number)
    if value is None:
        checker.check(False, f"row {number}: absent from the table, so the rule anchored on it cannot be checked")
        return None
    if not isinstance(value, list) or len(value) != 2:
        checker.check(False, f"row {number}: a frame is [tag, payload], got {value!r}")
        return None
    if value[0] != tag:
        checker.check(False, f"row {number}: expected frame tag {tag}, got {value[0]!r}")
        return None
    payload = value[1]
    if not isinstance(payload, list) or len(payload) != fields:
        got = len(payload) if isinstance(payload, list) else type(payload).__name__
        checker.check(False, f"row {number}: tag {tag} payload must carry {fields} fields, got {got}")
        return None
    return payload


def _stream_cursor(value):
    """`value` when it is a `[epoch: u64, seq: u64]` StreamCursor, else None.

    Silent: `check_frame` already reports a malformed `stream` per row with the
    §3.4.3 wording, so reporting it again here would only duplicate the message.
    """
    if (
        isinstance(value, list) and len(value) == 2
        and Checker.is_u64(value[0]) and Checker.is_u64(value[1])
    ):
        return value
    return None


def _events(value):
    """`value` when it is a list of `MlsEvent`s with a u64 seq, else None."""
    if not isinstance(value, list) or not value:
        return None
    if not all(isinstance(e, list) and len(e) == 4 and Checker.is_u64(e[1]) for e in value):
        return None
    return value


def _cross_field(checker: Checker, d: dict[int, list]) -> Checker:
    """The rules the section states about the vectors' relationships.

    Every access goes through `_row`/`_stream_cursor`/`_events`, so a row that
    is missing or shaped wrong is reported as the defect it is and its rule is
    skipped. Two of these rules used to raise instead: a bare-integer `stream`
    gave `TypeError` at the cursor unpack and a deleted table row gave
    `KeyError`, both with zero `FAIL` lines on the way out.
    """
    request = _row(checker, d, 11, 19, 3)
    cursor = _stream_cursor(request[1]) if request is not None else None
    after_seq = cursor[1] if cursor is not None else None
    if cursor is not None:
        for number in (12, 13):
            batch = _row(checker, d, number, 20, 3)
            if batch is None:
                continue
            batch_cursor = _stream_cursor(batch[1])
            checker.check(
                batch_cursor == cursor,
                f"row {number}: stream {batch[1]!r} does not match the request's {cursor!r}",
            )
            seqs = [event[1] for event in _events(batch[2]) or []]
            if not seqs:
                checker.check(False, f"row {number}: events must be a non-empty list of MlsEvent; §3.4.2 rule 1")
                continue
            checker.check(
                seqs[0] == after_seq + 1,
                f"row {number}: batch starts at seq {seqs[:1]}, so it skips or replays "
                f"(cursor was {after_seq}); §3.4.2 rule 1 forbids a gap",
            )
            checker.check(
                seqs == list(range(seqs[0], seqs[0] + len(seqs))),
                f"row {number}: seqs {seqs} are not contiguous; §3.4.2 rule 1 forbids a gap",
            )

    commit = _row(checker, d, 4, 14, 6)
    commit_source = commit[1] if commit is not None and Checker.is_u64(commit[1]) else None
    if commit_source is not None:
        for number in (7, 8):
            ack = _row(checker, d, number, 16, 7)
            if ack is None:
                continue
            checker.check(ack[3] == 0, f"row {number}: kind must be 0 (commit), got {ack[3]!r}")
            if ack[3] == 0 and Checker.is_u64(ack[4]):
                checker.check(
                    ack[4] == commit_source,
                    f"row {number}: commit ack carries epoch {ack[4]}, but §3.4.6 says the source "
                    f"epoch ({commit_source}); row 4 submitted exactly that",
                )
    message = _row(checker, d, 5, 15, 4)
    message_epoch = message[1] if message is not None and Checker.is_u64(message[1]) else None
    acknowledgement = _row(checker, d, 6, 16, 7)
    if acknowledgement is not None:
        checker.check(
            acknowledgement[3] == 1, f"row 6: kind must be 1 (message), got {acknowledgement[3]!r}"
        )
        if acknowledgement[3] == 1 and message_epoch is not None and Checker.is_u64(acknowledgement[4]):
            checker.check(
                acknowledgement[4] == message_epoch,
                f"row 6: message ack carries epoch {acknowledgement[4]}, not the group epoch {message_epoch}",
            )

    for number, value in d.items():
        if not isinstance(value, list) or len(value) != 2 or value[0] != 14:
            continue
        payload = value[1]
        if not isinstance(payload, list) or len(payload) != 6 or not isinstance(payload[5], list):
            continue  # check_frame owns the arity/type message for this row
        has_welcome = payload[4] is not None
        checker.check(
            has_welcome == (len(payload[5]) > 0),
            f"row {number}: a Welcome and its addressed devices must agree "
            f"(welcome={has_welcome}, {len(payload[5])} addressed); §3.4.6 rule 7",
        )

    first = _row(checker, d, 17, 24, 6)
    last = _row(checker, d, 18, 24, 6)
    if first is not None and last is not None:
        checker.check(
            first[0] == last[0] and first[1] == last[1],
            "rows 17/18: the two chunks name different (space, ciphertext_hash)",
        )
        if Checker.is_u64(first[2]):
            checker.check(first[2] == 0, f"row 17: the first chunk must be at offset 0, got {first[2]}")
        if Checker.is_u64(first[2]) and Checker.is_bytes(first[4]):
            accepted = first[2] + len(first[4])
            checker.check(
                last[2] == accepted,
                f"row 18: offset {last[2]!r} but {accepted} byte(s) were accepted; §3.4.8 rule 2 "
                f"requires offset == accepted",
            )
        checker.check(
            first[3] == last[3],
            f"rows 17/18: total_len disagrees ({first[3]!r} vs {last[3]!r})",
        )
        checker.check(first[5] is False, "row 17: last must be false")
        checker.check(last[5] is True, "row 18: last must be true")
        completes = False
        ended = "an unencodable chunk"
        if Checker.is_u64(last[2]) and Checker.is_bytes(last[4]):
            ended = f"{last[2] + len(last[4])}"
            completes = Checker.is_u64(last[3]) and last[2] + len(last[4]) == last[3]
        checker.check(
            completes,
            f"row 18: last chunk ends at {ended} but total_len is {last[3]!r}; "
            f"§3.4.8 rule 3 requires the last chunk to complete the declared length",
        )

    get = _row(checker, d, 19, 25, 4)
    data = _row(checker, d, 21, 27, 5)
    if get is not None and data is not None:
        checker.check(
            get[2] == data[2],
            f"rows 19/21: CiphertextBlobData echoes offset {data[2]!r}, but the get named {get[2]!r}",
        )
    ack = _row(checker, d, 20, 26, 4)
    if ack is not None and last is not None and Checker.is_u64(last[3]):
        checker.check(
            ack[2] == last[3],
            f"row 20: received {ack[2]!r} should equal the completed total_len {last[3]!r}",
        )
    epoch_changed = _row(checker, d, 24, 9, 2)
    if epoch_changed is not None and commit_source is not None:
        args = epoch_changed[1]
        want = [commit_source + 1, commit_source]
        checker.check(
            isinstance(args, list) and len(args) == 3 and args[0] == 2 and args[1:] == want,
            "row 24: EpochChanged carries {expected, got} = {epoch to re-stage from, epoch submitted}; "
            f"expected [2, {want[0]}, {want[1]}], found {args if isinstance(args, list) else args!r}",
        )
    out_of_order = _row(checker, d, 31, 9, 2)
    if out_of_order is not None and last is not None and Checker.is_u64(last[2]):
        args = out_of_order[1]
        checker.check(
            isinstance(args, list) and len(args) == 3 and args[0] == 9 and args[1] == last[2],
            f"row 31: ChunkOutOfOrder should name the expected offset {last[2]!r}, got "
            f"{args[1:] if isinstance(args, list) else args!r}",
        )
    return checker


if __name__ == "__main__":
    sys.exit(main(sys.argv))
