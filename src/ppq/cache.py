"""Bounded store for answered row lists.

Keys are the triple a caller asks with.  A stored list never leaves the store by
reference: ``take`` and ``hold`` both copy the list and every row dict, so a
caller mutating a returned answer cannot poison a later conclusion.

The store is an LRU with a hard capacity invariant: after :meth:`hold` the number
of entries is never above ``capacity`` (capacity ``0`` stores nothing).  Which
entries survive an eviction depends only on arrival/access order; the answer
for any key is recomputed identically on a miss, so order never changes a row.
"""

from __future__ import annotations

from collections import OrderedDict


class Memo:
    """A bounded LRU store for assembled answers."""

    def __init__(self, capacity=6):
        self.capacity = int(capacity)
        self._items = OrderedDict()
        self.hits = 0
        self.misses = 0

    def take(self, key):
        """Return a defensive copy of a cached answer, or ``None`` on a miss."""
        if key in self._items:
            self.hits += 1
            self._items.move_to_end(key)
            return [dict(row) for row in self._items[key]]
        self.misses += 1
        return None

    def hold(self, key, rows):
        """Store defensive copies of ``rows`` under ``key`` under the cap."""
        if self.capacity <= 0:
            return
        stored = [dict(row) for row in rows]
        if key in self._items:
            self._items[key] = stored
            self._items.move_to_end(key)
            return
        # Evict least-recently-used entries until there is room for the new key.
        while len(self._items) >= self.capacity:
            self._items.popitem(last=False)
        self._items[key] = stored

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._items)}
