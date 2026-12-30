"""Unit tests for EpigeneticGenome adaptive trait weights."""

from __future__ import annotations

import unittest

from syn.genome import EpigeneticGenome


class TestEpigeneticGenome(unittest.TestCase):
    """Test suite for feedback-driven trait adaptation."""

    def test_undo_strengthens_caution_and_verification(self) -> None:
        genome = EpigeneticGenome()
        prof = genome.apply_feedback("undo")
        self.assertEqual(prof["generation"], 1)
        self.assertGreater(prof["traits"]["caution"], 0.5)
        self.assertGreater(prof["traits"]["verification"], 0.5)
        self.assertLess(prof["traits"]["speed"], 0.5)

    def test_commit_increases_speed_and_clamps_bounds(self) -> None:
        genome = EpigeneticGenome()
        for _ in range(25):
            prof = genome.apply_feedback("commit")
        self.assertEqual(prof["traits"]["speed"], 1.0)
        self.assertEqual(prof["traits"]["caution"], 0.0)

    def test_invalid_feedback_raises(self) -> None:
        genome = EpigeneticGenome()
        with self.assertRaises(ValueError):
            genome.apply_feedback("unknown_signal")


if __name__ == "__main__":
    unittest.main()
