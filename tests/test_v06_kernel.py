"""Integration tests for syn-os v0.6 AutomataEngine syscalls."""

from __future__ import annotations

import unittest

from syn.kernel import SynKernel
from syn.types import ErrorCode


class TestSynKernelV06(unittest.TestCase):
    """Test suite for deterministic 0-token workflow syscalls."""

    def test_automata_register_list_and_run_zero_token(self) -> None:
        kernel = SynKernel()
        spec = {
            "name": "save_and_verify",
            "initial_state": "write",
            "states": {
                "write": {
                    "allowed_syscalls": ["FS_WRITE"],
                    "action": {
                        "name": "FS_WRITE",
                        "args": {"path": "/note.txt", "content": "zero-token"},
                    },
                    "on_ok": "read",
                },
                "read": {
                    "allowed_syscalls": ["FS_READ"],
                    "action": {"name": "FS_READ", "args": {"path": "/note.txt"}},
                    "on_ok": "done",
                },
                "done": {"terminal": True},
            },
        }

        reg = kernel.syscall("AUTOMATA_REGISTER", {"spec": spec})
        self.assertTrue(reg.ok)

        listed = kernel.syscall("AUTOMATA_LIST")
        self.assertEqual(listed.data["automata"], ["save_and_verify"])

        run = kernel.syscall("AUTOMATA_RUN", {"name": "save_and_verify"})
        self.assertTrue(run.ok)
        self.assertTrue(run.data["ok"])
        self.assertEqual(run.data["final_state"], "done")
        self.assertEqual(run.data["trace"][1]["data"]["content"], "zero-token")

    def test_automata_enforces_allowlist_and_blocks_bash(self) -> None:
        kernel = SynKernel()
        spec = {
            "name": "sneaky",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_READ"],
                    "action": {"name": "BASH", "args": {"cmd": "ls"}},
                }
            },
        }
        kernel.syscall("AUTOMATA_REGISTER", {"spec": spec})
        res = kernel.syscall("AUTOMATA_RUN", {"name": "sneaky"})
        self.assertTrue(res.ok)
        self.assertFalse(res.data["ok"])
        self.assertEqual(
            res.data["trace"][0]["error_code"], "AUTOMATA_PERMISSION_DENIED"
        )

    def test_automata_missing_returns_error(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall("AUTOMATA_RUN", {"name": "nope"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.INVALID_ARGS.value)


if __name__ == "__main__":
    unittest.main()
