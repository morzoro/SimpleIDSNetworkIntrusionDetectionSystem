"""Sliding time-window counters used by the rate-based detectors."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Hashable, Iterable


class SlidingWindowCounter:
    """Counts events per key within the last `window` seconds."""

    def __init__(self, window: float) -> None:
        self.window = window
        self._events: dict[Hashable, deque[float]] = defaultdict(deque)

    def add(self, key: Hashable, timestamp: float) -> int:
        """Record an event and return how many events the key has in the window."""
        events = self._events[key]
        events.append(timestamp)
        self._expire(events, timestamp)
        return len(events)

    def reset(self, key: Hashable) -> None:
        self._events.pop(key, None)

    def prune(self, now: float) -> None:
        """Drop keys with no recent events so memory stays bounded."""
        for key in list(self._events):
            events = self._events[key]
            self._expire(events, now)
            if not events:
                del self._events[key]

    def __len__(self) -> int:
        return len(self._events)

    def __contains__(self, key: Hashable) -> bool:
        return key in self._events

    def _expire(self, events: deque[float], now: float) -> None:
        cutoff = now - self.window
        while events and events[0] < cutoff:
            events.popleft()


class SlidingWindowSet:
    """Tracks distinct values per key within the last `window` seconds.

    Used e.g. for port scans: "how many *different* ports did this source touch?"
    """

    def __init__(self, window: float) -> None:
        self.window = window
        # key -> value -> last time seen
        self._seen: dict[Hashable, dict[Hashable, float]] = defaultdict(dict)

    def add(self, key: Hashable, value: Hashable, timestamp: float) -> int:
        """Record a value and return the number of distinct values in the window."""
        values = self._seen[key]
        values[value] = timestamp
        self._expire(values, timestamp)
        return len(values)

    def values(self, key: Hashable) -> Iterable[Hashable]:
        return list(self._seen.get(key, {}))

    def reset(self, key: Hashable) -> None:
        self._seen.pop(key, None)

    def prune(self, now: float) -> None:
        for key in list(self._seen):
            values = self._seen[key]
            self._expire(values, now)
            if not values:
                del self._seen[key]

    def __len__(self) -> int:
        return len(self._seen)

    def _expire(self, values: dict[Hashable, float], now: float) -> None:
        cutoff = now - self.window
        for value in [v for v, ts in values.items() if ts < cutoff]:
            del values[value]
