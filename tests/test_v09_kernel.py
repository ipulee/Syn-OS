"""Integration tests for syn-os v0.9 ContinuationQueue and ANSI parser."""

from __future__ import annotations

import unittest

from syn.kernel import SynKernel
from syn.types import ErrorCode


class TestSynKernelV09(unittest.TestCase):
    """Test suite for pause/resume queue and ANSI spatial grid syscalls."""

    def test_queue_push_tick_and_status_syscalls(self) -> None:
        kernel = SynKernel()
        push = kernel.syscall(
            "QUEUE_PUSH",
            {
                "syscall": "FS_WRITE",
                "args": {"path": "/q.txt", "content": "tick-ok"},
                "label": "write-step",
            },
        )
        self.assertTrue(push.ok)
        self.assertEqual(push.data["pending_count"], 1)

        tick = kernel.syscall("QUEUE_TICK")
        self.assertTrue(tick.ok)
        self.assertTrue(tick.data["executed"])
        self.assertTrue(tick.data["item"]["ok"])

        status = kernel.syscall("QUEUE_STATUS")
        self.assertTrue(status.ok)
        self.assertEqual(status.data["pending"], 0)
        self.assertEqual(status.data["completed"], 1)

        content = kernel.syscall("FS_READ", {"path": "/q.txt"})
        self.assertEqual(content.data["content"], "tick-ok")

    def test_ansi_parse_syscall_extracts_spatial_widgets(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall(
            "ANSI_PARSE",
            {"buffer": "\x1b[32mHost:\x1b[0m local\n[Connect]\n"},
        )
        self.assertTrue(res.ok)
        kinds = [el["kind"] for el in res.data["elements"]]
        self.assertIn("field", kinds)
        self.assertIn("button", kinds)

    def test_queue_rejects_recursive_tick(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall("QUEUE_PUSH", {"syscall": "QUEUE_TICK"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.INVALID_ARGS.value)


if __name__ == "__main__":
    unittest.main()
