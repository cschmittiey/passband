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
    monotone and the last chunk completes `total_len` (§3.4.8 rules 2 and 3).

Usage: scripts/check-mls-vectors.py [path/to/002-identity-and-crypto.md]
Exit status 0 when every row passes, 1 otherwise.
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
    text = path.read_text(encoding="utf-8")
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


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT_RFC
    rows = load_rows(path)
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

    if len(decoded) == len(rows):
        checker = _cross_field(checker, decoded)

    for failure in checker.failures:
        print(f"FAIL {failure}", file=sys.stderr)
    print(f"{len(rows)} vectors checked, {len(checker.failures)} failure(s)")
    return 1 if checker.failures else 0


def _cross_field(checker: Checker, d: dict[int, list]) -> Checker:
    """The rules the section states about the vectors' relationships."""
    request = d[11][1]
    stream, after_seq = request[1], request[1][1]
    for number in (12, 13):
        batch = d[number][1]
        checker.check(
            batch[1] == stream,
            f"row {number}: stream {batch[1]!r} does not match the request's {stream!r}",
        )
        seqs = [event[1] for event in batch[2]]
        checker.check(
            bool(seqs) and seqs[0] == after_seq + 1,
            f"row {number}: batch starts at seq {seqs[:1]}, so it skips or replays "
            f"(cursor was {after_seq}); §3.4.2 rule 1 forbids a gap",
        )
        checker.check(
            bool(seqs) and seqs == list(range(seqs[0], seqs[0] + len(seqs))),
            f"row {number}: seqs {seqs} are not contiguous; §3.4.2 rule 1 forbids a gap",
        )

    commit_source = d[4][1][1]
    for number in (7, 8):
        ack = d[number][1]
        checker.check(ack[3] == 0, f"row {number}: kind must be 0 (commit)")
        checker.check(
            ack[4] == commit_source,
            f"row {number}: commit ack carries epoch {ack[4]}, but §3.4.6 says the source "
            f"epoch ({commit_source}); row 4 submitted exactly that",
        )
    message_epoch = d[5][1][1]
    acknowledgement = d[6][1]
    checker.check(acknowledgement[3] == 1, "row 6: kind must be 1 (message)")
    checker.check(
        acknowledgement[4] == message_epoch,
        f"row 6: message ack carries epoch {acknowledgement[4]}, not the group epoch {message_epoch}",
    )

    for number, value in d.items():
        if value[0] == 14:
            payload = value[1]
            has_welcome = payload[4] is not None
            checker.check(
                has_welcome == (len(payload[5]) > 0),
                f"row {number}: a Welcome and its addressed devices must agree "
                f"(welcome={has_welcome}, {len(payload[5])} addressed); §3.4.6 rule 7",
            )

    first, last = d[17][1], d[18][1]
    checker.check(
        first[0] == last[0] and first[1] == last[1],
        "rows 17/18: the two chunks name different (space, ciphertext_hash)",
    )
    checker.check(first[2] == 0, f"row 17: the first chunk must be at offset 0, got {first[2]}")
    accepted = first[2] + len(first[4])
    checker.check(
        last[2] == accepted,
        f"row 18: offset {last[2]} but {accepted} byte(s) were accepted; §3.4.8 rule 2 requires "
        f"offset == accepted",
    )
    checker.check(
        first[3] == last[3],
        f"rows 17/18: total_len disagrees ({first[3]} vs {last[3]})",
    )
    checker.check(not first[5], "row 17: last must be false")
    checker.check(last[5], "row 18: last must be true")
    checker.check(
        last[2] + len(last[4]) == last[3],
        f"row 18: last chunk ends at {last[2] + len(last[4])} but total_len is {last[3]}; "
        f"§3.4.8 rule 3 requires the last chunk to complete the declared length",
    )

    checker.check(
        d[19][1][2] == d[21][1][2],
        "rows 19/21: CiphertextBlobData must echo the offset its get named",
    )
    checker.check(
        d[20][1][2] == last[3],
        f"row 20: received {d[20][1][2]} should equal the completed total_len {last[3]}",
    )
    checker.check(
        d[24][1][1][1:] == [commit_source + 1, commit_source],
        "row 24: EpochChanged carries {expected, got} = {epoch to re-stage from, epoch submitted}; "
        f"expected {[commit_source + 1, commit_source]}, found {d[24][1][1][1:]}",
    )
    checker.check(
        d[31][1][1][1] == last[2],
        f"row 31: ChunkOutOfOrder should name the expected offset {last[2]}",
    )
    return checker


if __name__ == "__main__":
    sys.exit(main(sys.argv))
