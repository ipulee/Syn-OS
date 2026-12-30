"""Unit tests for the pause/resume ContinuationQueue."""

from __future__ import annotations

import unittest

from syn.queue import ContinuationQueue
from syn.types import SyscallResponse


class TestContinuationQueue(unittest.TestCase):
    """Test suite for atomic single-step task execution."""

    def test_enqueue_and_single_step_tick(self) -> None:
        q = ContinuationQueue()
        q.enqueue("FS_WRITE", {"path": "/a.txt", "content": "1"}, label="step1")
        q.enqueue("FS_READ", {"path": "/a.txt"}, label="step2")

        calls: list[str] = []

        def dispatch(name: str, args: dict) -> SyscallResponse:
            calls.append(name)
            return SyscallResponse.success("r", {"echo": args.get("path")})

        t1 = q.tick(dispatch)
        self.assertTrue(t1["executed"])
        self.assertEqual(t1["remaining"], 1)
        self.assertEqual(calls, ["FS_WRITE"])

        t2 = q.tick(dispatch)
        self.assertTrue(t2["executed"])
        self.assertEqual(t2["remaining"], 0)
        self.assertEqual(calls, ["FS_WRITE", "FS_READ"])

    def test_tick_on_empty_queue(self) -> None:
        q = ContinuationQueue()
        res = q.tick(lambda name, args: SyscallResponse.success("r", {}))
        self.assertFalse(res["executed"])
        self.assertEqual(res["remaining"], 0)

    def test_snapshot_and_restore_across_pause(self) -> None:
        q1 = ContinuationQueue()
        q1.enqueue("FS_LIST", {}, label="list-step")
        snap = q1.snapshot()

        q2 = ContinuationQueue()
        q2.restore(snap)
        self.assertEqual(q2.status()["pending"], 1)

        out = q2.tick(lambda name, args: SyscallResponse.success("r", {"ok": True}))
        self.assertTrue(out["executed"])
        self.assertEqual(q2.status()["completed"], 1)

    def test_invalid_enqueue_rejected(self) -> None:
        q = ContinuationQueue()
        with self.assertRaises(ValueError):
            q.enqueue("")
        with self.assertRaises(ValueError):
            q.enqueue("QUEUE_TICK")


if __name__ == "__main__":
    unittest.main()
