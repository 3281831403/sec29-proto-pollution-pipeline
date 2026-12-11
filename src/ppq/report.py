"""Batch summary.

Eleven fixed keys and nothing else: what was taken, what was refused and why,
how many records the table holds, how many services the batch covers, the
request/served counters, the two memo store counters, the busiest services and
a version.  The text form is the same document with sorted keys; it contains no
clock or randomness, so two runs over the same batch render identically.
"""

from __future__ import annotations

import json


def _busiest(index):
    """The up-to-three busiest services by tainted-write volume.

    Ties break on the service name ascending, so the order is a pure function
    of the batch.
    """
    counts = {}
    for record in index["records"]:
        if record["verdict"] != "tainted":
            continue
        key = record["service"]
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def build(state):
    """Collect the counters for a batch."""
    stats = state["stats"]
    store = state["memo"].stats()
    index = state["index"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(sorted(stats.get("reject_reasons", {}).items())),
        "records": len(index["records"]),
        "services": len(index["keys"]),
        "requests": int(stats.get("requests", 0)),
        "served": int(stats.get("served", 0)),
        "memo_hits": int(store["hits"]),
        "memo_misses": int(store["misses"]),
        "busiest_services": _busiest(index),
        "version": "1",
    }


def render(report):
    """Render a summary as deterministic text."""
    return json.dumps(report, indent=1, sort_keys=True)
