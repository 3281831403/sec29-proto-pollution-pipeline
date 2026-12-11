"""Intake for the merge audit.

One attempt is four ``|`` separated facts: service, key path, segment count and
effect.  The service is a short name, the path is a bare identifier or a
double underscore name, the segment count is one to seven and the effect is
``clean`` or ``tainted``.

An attempt is taken whole or refused under the first rule it broke; a refused
attempt never reaches the table.  The five refusal codes, in check order, are
``bad_shape`` (not exactly four fields), ``bad_service`` (service name outside
``svc-[a-z]{3,7}``), ``bad_path`` (key identifier outside the identifier
grammar), ``bad_segments`` (segment count not a digit in 1..7) and
``bad_verdict`` (effect not one of :data:`EFFECTS`).
"""

from __future__ import annotations

import re

from . import Tally, EFFECTS

_SUBJECT = re.compile(r"^svc-[a-z]{3,7}$")
_ITEM = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{2,23}$")


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``.

    ``records`` is the dense, arrival-ordered admitted list (``id`` is the
    zero-based admission ordinal).  ``refused`` maps each refusal code to the
    number of attempts rejected under that code.
    """
    tally = Tally() if tally is None else tally
    records = []
    refused = {}
    # The field vocabulary is tiny; keep one string object per distinct value
    # inside this batch so a 3400-line corpus does not retain thousands of
    # equal split substrings.  Values and therefore every answer stay identical.
    canonical = {}

    def canon(value):
        kept = canonical.get(value)
        if kept is None:
            canonical[value] = value
            return value
        return kept

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        # One abstract unit to examine each attempted line.
        tally.charge(1)
        if not isinstance(line, str):
            refuse("bad_shape")
            continue
        parts = line.strip().split("|")
        if len(parts) != 4:
            refuse("bad_shape")
            continue
        subject, item, metric_text, verdict = parts
        if not _SUBJECT.match(subject):
            refuse("bad_service")
            continue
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
        # One unit to assemble and admit the fact set.
        tally.charge(1)
        records.append(
            {
                "id": len(records),
                "service": canon(subject),
                "path": canon(item),
                "segments": metric,
                "verdict": canon(verdict),
            }
        )
    return records, refused
