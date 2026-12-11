"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The batch is generated here, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The last line
repeats the readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ppq import EFFECTS, Tally, cache, index, pipeline, query  # noqa: E402

CORPUS = 340
BAD = 20
QUERIES = 28
CAPACITY = 6

LARGE_CORPUS = 3400
LARGE_BAD = 200
LARGE_QUERIES = 280

ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

SUBJECTS = (
    "svc-api",
    "svc-web",
    "svc-auth",
    "svc-bill",
    "svc-cache",
    "svc-jobs",
    "svc-mail",
    "svc-search",
)
ITEMS = (
    "__proto__",
    "constructor",
    "prototype",
    "toString",
    "valueOf",
    "hasOwnProperty",
    "__defineGetter__",
    "__lookupSetter__",
    "length",
)
FLOORS = (0, 1, 2, 3, 4)
TAKES = (1, 2, 3, 4, 6)
CAPACITIES = (0, 1, 2, 6)

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "services",
    "requests",
    "served",
    "memo_hits",
    "memo_misses",
    "busiest_services",
    "version",
}

_SUBJECT_RE = re.compile("^svc-[a-z]{3,7}$")
_ITEM_RE = re.compile("^[A-Za-z_][A-Za-z0-9_]{2,23}$")


def make_lines(seed, n):
    """Deterministic merge audit: services first, then a seeded spread."""
    rng = random.Random(seed)
    out = []
    for position in range(n):
        if position < len(SUBJECTS):
            subject = SUBJECTS[position]
        else:
            subject = rng.choice(SUBJECTS)
        item = rng.choice(ITEMS)
        verdict = "tainted" if rng.random() < 0.55 else "clean"
        out.append("|".join([
            subject,
            item,
            str(rng.randint(1, 7)),
            verdict,
        ]))
    return out


def bad_lines():
    """Twenty broken attempts, four for each refusal code."""
    return [
        "a|b|c",
        "svc-api|__proto__|3|tainted|extra",
        "",
        "   ",
        "SVC-API|__proto__|3|tainted",
        "svc_api|__proto__|3|tainted",
        "svc-|__proto__|3|tainted",
        "service|__proto__|3|tainted",
        "svc-api|__proto__!|3|tainted",
        "svc-api|9bad|3|tainted",
        "svc-api|__proto proto__|3|tainted",
        "svc-api||3|tainted",
        "svc-api|__proto__|0|tainted",
        "svc-api|__proto__|8|tainted",
        "svc-api|__proto__|x|tainted",
        "svc-api|__proto__|-1|tainted",
        "svc-api|__proto__|3|TAINTED",
        "svc-api|__proto__|3|dirty",
        "svc-api|__proto__|3|tainted_x",
        "svc-api|__proto__|3|",
    ]


def malformed_24():
    """Twenty four broken lines spread over the five refusal codes."""
    return [
        "a|b|c",
        "svc-api|__proto__|3",
        "svc-api|__proto__|3|tainted|extra",
        "",
        "  ",
        "SVC-API|__proto__|3|tainted",
        "svc_api|__proto__|3|tainted",
        "svc-|__proto__|3|tainted",
        "svc-verylongname|__proto__|3|tainted",
        "service|__proto__|3|tainted",
        "svc-api|__proto__!|3|tainted",
        "svc-api|9bad|3|tainted",
        "svc-api|__proto proto__|3|tainted",
        "svc-api||3|tainted",
        "svc-api|a|3|tainted",
        "svc-api|__proto__|0|tainted",
        "svc-api|__proto__|8|tainted",
        "svc-api|__proto__|x|tainted",
        "svc-api|__proto__|-1|tainted",
        "svc-api|__proto__| 3|tainted",
        "svc-api|__proto__|3|TAINTED",
        "svc-api|__proto__|3|dirty",
        "svc-api|__proto__|3|",
        "svc-api|__proto__|3|taint",
    ]


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 4:
            continue
        subject, item, metric_text, verdict = parts
        if not _SUBJECT_RE.match(subject):
            continue
        if not _ITEM_RE.match(item):
            continue
        if not metric_text.isdigit() or not 1 <= int(metric_text) <= 7:
            continue
        if verdict not in EFFECTS:
            continue
        records.append(
            {
                "id": len(records),
                "service": subject,
                "path": item,
                "segments": int(metric_text),
                "verdict": verdict,
            }
        )
    return records


def reference_rows(records, spec):
    """Independent answer to one question, from records only."""
    groups = {}
    for record in records:
        if record["service"] != spec["service"]:
            continue
        slot = groups.setdefault(record["path"], {"count": 0, "peak": 0})
        if record["verdict"] != "tainted":
            continue
        slot["count"] += 1
        if record["segments"] > slot["peak"]:
            slot["peak"] = record["segments"]
    rows = [
        {"path": item, "writes": slot["count"], "widest": slot["peak"]}
        for item, slot in groups.items()
        if slot["count"] >= spec["min_writes"]
    ]
    rows.sort(key=lambda row: (-row["writes"], -row["widest"], row["path"]))
    return rows[: spec["take"]]


def spec_at(subject, floor, take):
    return {"service": subject, "min_writes": floor, "take": take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        out.append(spec_at(rng.choice(SUBJECTS), rng.choice(FLOORS),
                           take if take is not None else rng.choice(TAKES)))
    return out


def f1(got, want):
    got_items = {row["path"] for row in got}
    want_items = {row["path"] for row in want}
    if not want_items:
        return 1.0 if not got_items else 0.0
    if not got_items:
        return 0.0
    common = len(got_items & want_items)
    if not common:
        return 0.0
    precision = common / len(got_items)
    recall = common / len(want_items)
    return 2 * precision * recall / (precision + recall)


BAD_SPECS = [
    "not a question",
    None,
    9,
    {},
    {"service": SUBJECTS[0], "min_writes": 1},
    {"service": SUBJECTS[0], "min_writes": 1, "take": 3, "path": 1},
    {"service": "", "min_writes": 1, "take": 3},
    {"path": SUBJECTS[0], "min_writes": 1, "take": 3},
    {"service": SUBJECTS[0].upper(), "min_writes": 1, "take": 3},
    {"service": SUBJECTS[0], "min_writes": -1, "take": 3},
    {"service": SUBJECTS[0], "min_writes": 8 + 1, "take": 3},
    {"service": SUBJECTS[0], "min_writes": 1, "take": 0},
    {"service": SUBJECTS[0], "min_writes": 1, "take": 12 + 1},
    {"service": SUBJECTS[0], "min_writes": True, "take": 3},
]



def readings():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    tally = Tally()
    state = pipeline.open_batch(lines, capacity=CAPACITY, tally=tally)
    out.append(("intake units", tally.units, "<=", 1701))
    report = pipeline.summary(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("summary keys", len(report), "==", len(EXPECTED_FIELDS)))
    data = index.serialize(state["index"])
    out.append(("payload bytes", len(data), "<=", 11023))
    out.append(("same payload", 1 if index.serialize(state["index"]) == data else 0, "==", 1))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["rows"], reference_rows(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", 0.95))
    out.append(("question units", asked["tally"].units, "<=", 1380))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    tight_scores = []
    for spec in make_specs(32, QUERIES, take=1):
        tight_scores.append(f1(pipeline.ask(tight, spec)["rows"], reference_rows(reference, spec)))
    out.append(("take1 units", tight["tally"].units, "<=", 1397))
    out.append(("take1 overlap", round(sum(tight_scores) / len(tight_scores), 4), ">=", 0.95))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [spec_at(SUBJECTS[i % 3], FLOORS[i % len(FLOORS)], 5) for i in range(max(1, CAPACITY - 1))]
    before = warm["tally"].units
    first = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", 0.05))
    wrong = sum(
        1 for spec, rows in zip(warm_specs, second)
        if rows != reference_rows(reference, spec)
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.ask(large, spec)["rows"], reference_rows(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4), ">=", 0.95))
    out.append(("tenfold units", large["tally"].units, "<=", 115376))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", 1538856))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("faulty refused", pipeline.summary(faulty)["rejected"], "==", BAD))

    probe = pipeline.open_batch(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))

    restored = index.deserialize(data)
    mismatch = 0
    for spec in make_specs(33, 6):
        if query.run(restored, cache.Memo(4), spec) != reference_rows(reference, spec):
            mismatch += 1
    out.append(("roundtrip mismatch", mismatch, "==", 0))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - a shipped build may raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit), "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
