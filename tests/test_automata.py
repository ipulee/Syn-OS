"""Unit tests for the deterministic AutomataEngine."""

from __future__ import annotations

import unittest

from syn.automata import AutomataEngine, AutomataError
from syn.types import ErrorCode, SyscallResponse


class TestAutomataEngine(unittest.TestCase):
    """Test suite for compiled 0-token FSM workflow execution."""

    def test_register_and_run_linear_workflow(self) -> None:
        engine = AutomataEngine()
        meta = engine.register(
            {
                "name": "write_then_read",
                "initial_state": "write",
                "states": {
                    "write": {
                        "allowed_syscalls": ["FS_WRITE"],
                        "action": {
                            "name": "FS_WRITE",
                            "args": {"path": "/a.txt", "content": "ok"},
                        },
                        "on_ok": "done",
                    },
                    "done": {"terminal": True},
                },
            }
        )
        self.assertEqual(meta["state_count"], 2)

        calls: list[str] = []

        def fake_dispatch(name: str, args: dict) -> SyscallResponse:
            calls.append(name)
            return SyscallResponse.success("r1", {"path": args["path"]})

        result = engine.run("write_then_read", fake_dispatch)
        self.assertTrue(result["ok"])
        self.assertEqual(result["final_state"], "done")
        self.assertEqual(calls, ["FS_WRITE"])

    def test_per_state_allowlist_blocks_disallowed_syscall(self) -> None:
        engine = AutomataEngine()
        engine.register(
            {
                "name": "bad_scope",
                "initial_state": "s1",
                "states": {
                    "s1": {
                        "allowed_syscalls": ["FS_READ"],
                        "action": {"name": "FS_DELETE", "args": {"path": "/a"}},
                    }
                },
            }
        )

        called = False

        def fake_dispatch(name: str, args: dict) -> SyscallResponse:
            nonlocal called
            called = True
            return SyscallResponse.success("r1", {})

        result = engine.run("bad_scope", fake_dispatch)
        self.assertFalse(result["ok"])
        self.assertFalse(called)
        self.assertEqual(result["trace"][0]["error_code"], "AUTOMATA_PERMISSION_DENIED")

    def test_error_transition_and_retry_budget(self) -> None:
        engine = AutomataEngine()
        engine.register(
            {
                "name": "retry_flow",
                "initial_state": "attempt",
                "states": {
                    "attempt": {
                        "action": {"name": "FS_READ", "args": {"path": "/missing"}},
                        "on_ok": "done",
                        "on_error": "attempt",
                        "max_retries": 2,
                    },
                    "done": {"terminal": True},
                },
            }
        )

        count = 0

        def fail_dispatch(name: str, args: dict) -> SyscallResponse:
            nonlocal count
            count += 1
            return SyscallResponse.failure("r", ErrorCode.NOT_FOUND, "missing")

        result = engine.run("retry_flow", fail_dispatch)
        self.assertFalse(result["ok"])
        self.assertEqual(count, 3)  # 1 initial + 2 retries

    def test_invalid_spec_rejected(self) -> None:
        engine = AutomataEngine()
        with self.assertRaises(AutomataError):
            engine.register({"name": "", "initial_state": "a", "states": {"a": {}}})
        with self.assertRaises(AutomataError):
            engine.register(
                {"name": "x", "initial_state": "missing", "states": {"a": {}}}
            )

    def test_recursive_automata_run_rejected(self) -> None:
        engine = AutomataEngine()
        with self.assertRaises(AutomataError):
            engine.register(
                {
                    "name": "loop",
                    "initial_state": "s1",
                    "states": {
                        "s1": {"action": {"name": "AUTOMATA_RUN", "args": {"name": "loop"}}}
                    },
                }
            )


if __name__ == "__main__":
    unittest.main()
