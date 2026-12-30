"""Hippocampal Replay Engine for memory pruning and lesson crystallization."""

from __future__ import annotations

from collections import Counter
from typing import Any


class ReplayEngine:
    """Replays agent events in reverse to prune noise and extract patterns."""

    def __init__(self) -> None:
        self._events: list[dict[str, str]] = []
        self._lessons: list[dict[str, Any]] = []

    def record(
        self,
        event_type: str,
        target: str,
        outcome: str = "ok",
    ) -> dict[str, str]:
        """Append a raw event to the replay buffer."""
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("Replay 'event_type' must be a non-empty string.")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Replay 'target' must be a non-empty string.")
        if not isinstance(outcome, str) or not outcome.strip():
            raise ValueError("Replay 'outcome' must be a non-empty string.")

        entry = {
            "event_type": event_type.strip(),
            "target": target.strip(),
            "outcome": outcome.strip(),
        }
        self._events.append(entry)
        return entry

    def replay_and_consolidate(self, min_count: int = 2) -> dict[str, Any]:
        """Reverse-replay buffered events, prune noise, and save lessons."""
        if not isinstance(min_count, int) or min_count <= 0:
            raise ValueError("Replay 'min_count' must be a positive integer.")

        counts: Counter[tuple[str, str, str]] = Counter()
        for entry in reversed(self._events):
            key = (entry["event_type"], entry["target"], entry["outcome"])
            counts[key] += 1

        new_lessons: list[dict[str, Any]] = []
        pruned = 0
        for (event_type, target, outcome), count in counts.most_common():
            if count >= min_count:
                new_lessons.append(
                    {
                        "pattern": f"{event_type}:{target}:{outcome}",
                        "event_type": event_type,
                        "target": target,
                        "outcome": outcome,
                        "count": count,
                    }
                )
            else:
                pruned += count

        replayed_count = len(self._events)
        self._events.clear()
        self._lessons.extend(new_lessons)
        return {
            "replayed": replayed_count,
            "pruned": pruned,
            "new_lessons": new_lessons,
            "total_lessons": len(self._lessons),
        }

    def status(self) -> dict[str, Any]:
        """Return pending event buffer count and crystallized lessons."""
        return {
            "pending_events": len(self._events),
            "lessons": list(self._lessons),
        }
