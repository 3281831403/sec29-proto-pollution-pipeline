"""Configuration merge audit.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "service": str, "path": str, "segments": int,
              "verdict": str}
    Row    = {"path": str, "writes": int, "widest": int}
    Spec   = {"service": str, "min_writes": int, "take": int}

One line is one merge attempt seen by the policy layer: which service received
it, which key path it tried to write, how many path segments that key has, and
whether the merge was allowed or marked tainted.  A row is one key path on one
service: how many tainted writes landed on it and the widest path behind them.

Every stage charges abstract work units for what it touches.  A caller may hand
in a :class:`Tally`; without one the stage keeps a throw-away counter.
"""

from __future__ import annotations

__all__ = ["Tally", "EFFECTS", "__version__"]

__version__ = "1"

#: The two verdicts an attempt may carry, in stable slot order.
EFFECTS = ("clean", "tainted")


class Tally:
    """Counts abstract work units charged by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
