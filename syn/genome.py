"""Epigenetic trait genome that adapts agent behavior to user feedback."""

from __future__ import annotations

from typing import Any

_FEEDBACK_DELTAS: dict[str, dict[str, float]] = {
    "undo": {"caution": 0.10, "verification": 0.10, "speed": -0.05},
    "rollback": {"caution": 0.10, "verification": 0.10, "speed": -0.05},
    "commit": {"speed": 0.05, "caution": -0.02},
    "approve": {"speed": 0.05, "caution": -0.02},
    "error": {"verification": 0.12, "caution": 0.08, "speed": -0.05},
    "refactor": {"abstraction": 0.08},
}


class EpigeneticGenome:
    """Stores bounded cognitive trait weights updated by feedback events."""

    def __init__(self) -> None:
        self._generation = 0
        self._traits: dict[str, float] = {
            "caution": 0.5,
            "speed": 0.5,
            "verification": 0.5,
            "abstraction": 0.5,
        }

    def apply_feedback(self, event: str) -> dict[str, Any]:
        """Mutate trait weights in response to a feedback event."""
        if not isinstance(event, str):
            raise ValueError("Feedback 'event' must be a string.")

        key = event.strip().lower()
        deltas = _FEEDBACK_DELTAS.get(key)
        if deltas is None:
            raise ValueError(
                f"Unsupported feedback event: {event!r}. "
                f"Allowed: {sorted(_FEEDBACK_DELTAS.keys())}"
            )

        for trait, delta in deltas.items():
            updated = self._traits[trait] + delta
            self._traits[trait] = round(max(0.0, min(1.0, updated)), 3)

        self._generation += 1
        return self.profile()

    def profile(self) -> dict[str, Any]:
        """Return the current generation and trait weights."""
        return {
            "generation": self._generation,
            "traits": dict(self._traits),
        }
