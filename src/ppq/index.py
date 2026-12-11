"""Key table over admitted attempts.

A question starts at one service, so the table keeps that service's key paths
and, under each path, the attempt ids in arrival order.  The table also keeps
``agg``: per service and path the precomputed tainted-write count and widest
segment count, which lets a question touch only the handful of path slots a
service actually has instead of every admitted record.

The packed form keeps one flat list of id, service slot, path, segment count
and effect slot; its bytes are a canonical, deterministic function of the batch
alone (no clock, no ordering dependence).
"""

from __future__ import annotations

import json

from . import Tally, EFFECTS

_MAGIC = "PP1"


def build(records, tally=None):
    """Group admitted attempts by service, then by key path.

    ``groups`` maps service -> path -> every admitted attempt id in arrival
    order.  ``agg`` maps service -> path -> ``[tainted_writes, widest]`` and
    only contains paths that received at least one tainted write, so a floor of
    zero can never promote a path with no dirty write to a hit.
    """
    tally = Tally() if tally is None else tally
    groups = {}
    agg = {}
    for record in records:
        tally.charge(1)
        subject = record["service"]
        path = record["path"]
        groups.setdefault(subject, {}).setdefault(path, []).append(record["id"])
        if record["verdict"] == "tainted":
            slot = agg.setdefault(subject, {}).get(path)
            if slot is None:
                agg.setdefault(subject, {})[path] = [1, record["segments"]]
            else:
                slot[0] += 1
                if record["segments"] > slot[1]:
                    slot[1] = record["segments"]
    return {
        # Share the admitted list with the pipeline state instead of keeping a
        # second 3200-pointer array; the list is never mutated after build.
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "agg": agg,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as canonical deterministic bytes."""
    tally = Tally() if tally is None else tally
    subjects = index["keys"]
    subject_slot = {name: position for position, name in enumerate(subjects)}
    effect_slot = {name: position for position, name in enumerate(EFFECTS)}
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            [
                record["id"],
                subject_slot[record["service"]],
                record["path"],
                record["segments"],
                effect_slot[record["verdict"]],
            ]
        )
    # Compact + sorted keys + fixed field order: serializing a restored table
    # reproduces these bytes bit for bit.
    payload = {"m": _MAGIC, "s": subjects, "r": rows}
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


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
                "service": subjects[int(subject_slot)],
                "path": item,
                "segments": int(metric),
                "verdict": EFFECTS[int(verdict_slot)],
            }
        )
    return build(records)
