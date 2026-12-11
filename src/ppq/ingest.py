"""Intake for the merge audit.

One attempt is four ``|`` separated facts: service, key path, segment count and
effect.  The service is a short name, the path is a bare identifier or a
double underscore name, the segment count is one to seven and the effect is
``clean`` or ``tainted``.

An attempt is taken whole or refused under the first rule it broke; a refused
attempt never reaches the table.
"""

from __future__ import annotations

import re

from . import Tally, EFFECTS

_SUBJECT = re.compile(r"^svc-[a-z]{3,7}$")
_ITEM = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{2,23}$")


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        parts = line.strip().split("|")
        if len(parts) != 4:
            refuse("bad_shape")
            continue
        subject, item, metric_text, verdict = parts
        if not _ITEM.match(item):
            refuse("bad_path")
            continue
        if not metric_text.isdigit():
            refuse("bad_segments")
            continue
        metric = int(metric_text)
        if metric < 1 or metric > 7:
            refuse("bad_segments")
            continue
        if verdict not in EFFECTS:
            refuse("bad_verdict")
            continue
        tally.charge(5)
        records.append(
            {
                "id": len(records),
                "service": subject,
                "path": item,
                "segments": metric,
                "verdict": verdict,
            }
        )
    return records, refused
