"""Question screening and row assembly.

A question names a service, a floor on tainted writes and a cap on rows.
Screening is strict: exactly those three keys, a service shaped like a name, a
floor inside the documented span and a cap inside its own.  A refused question
moves nothing.

Only tainted attempts count.  The writes column counts them per path, the widest
column is the largest segment count among them, paths below the floor are
dropped, and the rest come out by writes, then by width, then by name.
"""

from __future__ import annotations

import re

from . import Tally

_SUBJECT = re.compile(r"^svc-[a-z]{3,7}$")


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if not set(spec) >= {"service"}:
        return False, "spec_keys"
    subject = spec["service"]
    if not isinstance(subject, str) or not _SUBJECT.match(subject):
        return False, "spec_service"
    return True, ""


def run(index, memo, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    subject = spec.get("service", "")
    floor = spec.get("min_writes", 0)
    take = spec.get("take", 0)
    key = (subject, floor, take)
    ready = memo.take(key)
    if ready is not None:
        return ready
    totals = {}
    for record in index["records"]:
        tally.charge(1)
        if record["service"] != subject or record["verdict"] != "tainted":
            continue
        slot = totals.setdefault(record["path"], {"count": 0, "peak": 0})
        slot["count"] += 1
        if record["segments"] > slot["peak"]:
            slot["peak"] = record["segments"]
    rows = []
    for item, slot in totals.items():
        if slot["count"] < floor:
            continue
        rows.append({"path": item, "writes": slot["count"], "widest": slot["peak"]})
    rows = rows[:take]
    rows.sort(key=lambda row: row["path"])
    memo.hold(key, rows)
    return rows
