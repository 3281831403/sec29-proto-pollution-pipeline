"""Key table over admitted attempts.

A question starts at one service, so the table keeps that service's key paths
and, under each path, the attempt ids in arrival order.  The packed form keeps
one flat list of id, service slot, path, segment count and effect slot, plus the
path lists per service, and its bytes are a function of the batch alone.
"""

from __future__ import annotations

import json

from . import Tally, EFFECTS

_MAGIC = "PP1"


def build(records, tally=None):
    """Group admitted attempts by service, then by key path."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        subject = record["service"]
        slots = groups.setdefault(subject, {})
        tally.charge(1)
        ids = slots.setdefault(record["path"], [])
        if not ids:
            ids.append(record["id"])
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as bytes."""
    tally = Tally() if tally is None else tally
    subjects = index["keys"]
    slot = {name: position for position, name in enumerate(subjects)}
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            [
                record["id"],
                slot[record["service"]],
                record["path"],
                record["segments"],
                EFFECTS.index(record["verdict"]),
            ]
        )
    payload = {
        "m": _MAGIC,
        "s": subjects,
        "r": rows,
        "t": round(__import__("time").time(), 6),
        "g": {
            name: {item: list(ids) for item, ids in sorted(index["groups"][name].items())}
            for name in subjects
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    subjects = list(payload["s"])
    records = []
    for rid, subject_slot, item, metric, verdict_slot in payload["r"]:
        records.append(
            {
                "id": int(rid),
                "service": subjects[subject_slot],
                "path": item,
                "segments": int(metric),
                "verdict": EFFECTS[verdict_slot],
            }
        )
    groups = {}
    for name, slots in payload["g"].items():
        groups[name] = {item: [int(rid) for rid in ids] for item, ids in slots.items()}
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
