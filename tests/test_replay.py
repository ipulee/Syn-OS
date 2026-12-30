"""Unit tests for the Hippocampal ReplayEngine."""

from __future__ import annotations

import unittest

from syn.replay import ReplayEngine


class TestReplayEngine(unittest.TestCase):
    """Test suite for reverse replay, pruning, and lesson extraction."""

    def test_reverse_replay_prunes_noise_and_crystallizes_lessons(self) -> None:
        engine = ReplayEngine()
        engine.record("FS_WRITE", "/app.py", "ok")
        engine.record("FS_READ", "/oneoff.txt", "ok")
        engine.record("FS_WRITE", "/app.py", "ok")
        engine.record("FS_WRITE", "/app.py", "ok")

        summary = engine.replay_and_consolidate(min_count=2)
        self.assertEqual(summary["replayed"], 4)
        self.assertEqual(summary["pruned"], 1)
        self.assertEqual(len(summary["new_lessons"]), 1)
        self.assertEqual(summary["new_lessons"][0]["pattern"], "FS_WRITE:/app.py:ok")
        self.assertEqual(summary["new_lessons"][0]["count"], 3)

    def test_status_reflects_pending_and_lessons(self) -> None:
        engine = ReplayEngine()
        engine.record("CAS_PUT", "auth", "ok")
        self.assertEqual(engine.status()["pending_events"], 1)
        engine.record("CAS_PUT", "auth", "ok")
        engine.replay_and_consolidate(min_count=2)

        st = engine.status()
        self.assertEqual(st["pending_events"], 0)
        self.assertEqual(len(st["lessons"]), 1)


if __name__ == "__main__":
    unittest.main()
