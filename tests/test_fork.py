"""Unit tests for ShadowFrameManager transactional state control."""

from __future__ import annotations

import unittest

from syn.fork import ForkError, ShadowFrameManager
from syn.fs import SynFS


class TestShadowFrameManager(unittest.TestCase):
    """Test suite for fork, commit, and rollback behavior."""

    def test_fork_and_rollback_restores_state(self) -> None:
        fs = SynFS({"/app.py": "v1"})
        manager = ShadowFrameManager()

        frame = manager.fork(fs, label="try-edit")
        self.assertEqual(manager.depth, 1)
        self.assertEqual(frame.label, "try-edit")

        fs.write("/app.py", "broken")
        fs.write("/temp.py", "junk")

        rolled = manager.rollback(fs)
        self.assertEqual(rolled.frame_id, frame.frame_id)
        self.assertEqual(manager.depth, 0)
        self.assertEqual(fs.read("/app.py"), "v1")
        self.assertFalse(fs.exists("/temp.py"))

    def test_fork_and_commit_keeps_changes(self) -> None:
        fs = SynFS({"/app.py": "v1"})
        manager = ShadowFrameManager()

        frame = manager.fork(fs, label="good-edit")
        fs.write("/app.py", "v2")

        committed = manager.commit()
        self.assertEqual(committed.frame_id, frame.frame_id)
        self.assertFalse(manager.has_active_frame)
        self.assertEqual(fs.read("/app.py"), "v2")

    def test_nested_shadow_frames(self) -> None:
        fs = SynFS({"/state.txt": "base"})
        manager = ShadowFrameManager()

        manager.fork(fs, label="outer")
        fs.write("/state.txt", "outer-edit")

        manager.fork(fs, label="inner")
        fs.write("/state.txt", "inner-bad")
        self.assertEqual(len(manager.list_frames()), 2)

        manager.rollback(fs)
        self.assertEqual(fs.read("/state.txt"), "outer-edit")

        manager.rollback(fs)
        self.assertEqual(fs.read("/state.txt"), "base")

    def test_commit_without_frame_raises(self) -> None:
        manager = ShadowFrameManager()
        with self.assertRaises(ForkError):
            manager.commit()

    def test_rollback_without_frame_raises(self) -> None:
        fs = SynFS()
        manager = ShadowFrameManager()
        with self.assertRaises(ForkError):
            manager.rollback(fs)


if __name__ == "__main__":
    unittest.main()
