"""Question screening and row assembly.

A question names a service, a floor on tainted writes and a cap on rows.
Screening is strict: exactly the three keys ``service``/``min_writes``/
``take``, a service shaped like ``svc-[a-z]{3,7}``, an integer floor in
``0..8`` (booleans are not integers here) and an integer cap in ``1..12``.
A refused question moves nothing: it is not counted, charged or cached.

Only tainted attempts count.  The writes column counts them per path, the
widest column is the largest segment count among them, paths below the floor
are dropped (a path with no tainted write is never a hit, even at floor 0),
and the full ranked list is ordered by writes, then width, then name before
the cap is applied -- so a ``take=2`` answer is always the head of the
``take=6`` answer for the same question.
"""

from __future__ import annotations

import re

from . import Tally

_SUBJECT = re.compile(r"^svc-[a-z]{3,7}$")

#: Documented spans for the question parameters (the boundary probes use
#: ``max + 1``: 9 for the floor and 13 for the cap).
FLOOR_MIN = 0
FLOOR_MAX = 8
TAKE_MIN = 1
TAKE_MAX = 12

_SPEC_KEYS = frozenset(("service", "min_writes", "take"))


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != _SPEC_KEYS:
        return False, "spec_keys"
    subject = spec["service"]
    if not isinstance(subject, str) or not _SUBJECT.match(subject):
        return False, "spec_service"
    floor = spec["min_writes"]
    if isinstance(floor, bool) or not isinstance(floor, int):
        return False, "spec_floor"
    if floor < FLOOR_MIN or floor > FLOOR_MAX:
        return False, "spec_floor_range"
    take = spec["take"]
    if isinstance(take, bool) or not isinstance(take, int):
        return False, "spec_take"
    if take < TAKE_MIN or take > TAKE_MAX:
        return False, "spec_take_range"
    return True, ""


def _service_slots(index, subject):
    """Return ``path -> [writes, widest]`` for one service.

    Uses the table's precomputed aggregate when present and falls back to
    deriving it from the records for hand-built or older indexes.
    """
    agg = index.get("agg")
    if agg is not None:
        return agg.get(subject, {})
    slots = {}
    for record in index.get("records", []):
        if record["service"] != subject or record["verdict"] != "tainted":
            continue
        slot = slots.setdefault(record["path"], [0, 0])
        slot[0] += 1
        if record["segments"] > slot[1]:
            slot[1] = record["segments"]
    return slots


def run(index, memo, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    subject = spec["service"]
    floor = spec["min_writes"]
    take = spec["take"]
    key = (subject, floor, take)

    ready = memo.take(key)
    if ready is not None:
        # A hot-zone hit does no table work and charges no units.
        return ready

    slots = _service_slots(index, subject)
    rows = []
    for path, slot in slots.items():
        tally.charge(1)  # one grouped path slot examined
        writes, widest = slot[0], slot[1]
        if writes < floor:
            continue
        rows.append({"path": path, "writes": writes, "widest": widest})

    # Rank the whole eligible list first; only then apply the cap.
    rows.sort(key=lambda row: (-row["writes"], -row["widest"], row["path"]))
    if len(rows) > take:
        rows = rows[:take]
    tally.charge(len(rows))  # one unit per delivered row

    memo.hold(key, rows)
    return rows
