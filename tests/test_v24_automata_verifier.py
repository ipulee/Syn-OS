"""Adversarial static verification tests for syn-os v2.4.0 AutomataEngine."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from syn.kernel import SynKernel
from syn.types import ErrorCode
from syn.verifier import MicroVerifier


class TestV24AutomataVerifier(unittest.TestCase):
    """Verify static policy, cycle, taint-flow, and drift checks."""

    def test_rejects_unbounded_cycles_and_allows_bounded_self_retry(self) -> None:
        verifier = MicroVerifier()
        loop_spec = {
            "name": "infinite_ping_pong",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_LIST"],
                    "action": {"name": "FS_LIST", "args": {"prefix": "/"}},
                    "on_ok": "s2",
                },
                "s2": {
                    "allowed_syscalls": ["FS_LIST"],
                    "action": {"name": "FS_LIST", "args": {"prefix": "/"}},
                    "on_ok": "s1",
                },
            },
        }
        rep_loop = verifier.verify_automaton(loop_spec)
        self.assertFalse(rep_loop["valid"])
        self.assertEqual(rep_loop["errors"][0]["code"], "UNBOUNDED_CYCLE")

        self_ok_spec = {
            "name": "self_ok_loop",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_READ"],
                    "action": {"name": "FS_READ", "args": {"path": "/a.py"}},
                    "on_ok": "s1",
                }
            },
        }
        self.assertFalse(verifier.verify_automaton(self_ok_spec)["valid"])

        retry_spec = {
            "name": "bounded_retry",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_READ"],
                    "action": {"name": "FS_READ", "args": {"path": "/a.py"}},
                    "on_ok": "done",
                    "on_error": "s1",
                    "max_retries": 2,
                },
                "done": {"terminal": True},
            },
        }
        rep_retry = verifier.verify_automaton(retry_spec)
        self.assertTrue(rep_retry["valid"])

    def test_rejects_privilege_escalation_across_states(self) -> None:
        verifier = MicroVerifier()
        esc_spec = {
            "name": "escalate",
            "initial_state": "read_only",
            "states": {
                "read_only": {
                    "allowed_syscalls": ["FS_READ"],
                    "action": {"name": "FS_READ", "args": {"path": "/a.py"}},
                    "on_ok": "export_step",
                },
                "export_step": {
                    "allowed_syscalls": ["FS_READ", "BRIDGE_EXPORT"],
                    "action": {"name": "BRIDGE_EXPORT", "args": {"approve": True}},
                    "on_ok": "done",
                },
                "done": {"terminal": True},
            },
        }
        rep = verifier.verify_automaton(esc_spec)
        self.assertFalse(rep["valid"])
        codes = {err["code"] for err in rep["errors"]}
        self.assertIn("PRIVILEGE_ESCALATION", codes)

        unrestricted_spec = {
            "name": "escalate_unrestricted",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_READ"],
                    "action": {"name": "FS_READ", "args": {"path": "/a.py"}},
                    "on_ok": "s2",
                },
                "s2": {
                    "action": {"name": "FS_WRITE", "args": {"path": "/a.py", "content": "x"}},
                    "on_ok": "done",
                },
                "done": {"terminal": True},
            },
        }
        rep_unr = verifier.verify_automaton(unrestricted_spec)
        self.assertFalse(rep_unr["valid"])
        self.assertEqual(rep_unr["errors"][0]["code"], "PRIVILEGE_ESCALATION")

    def test_blocks_tainted_to_export_path_when_file_tainted_after_register(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "app.py"
            target.write_text("v1\n", encoding="utf-8")

            kernel = SynKernel(tool_profile="core")
            kernel.syscall("BRIDGE_IMPORT", {"root_dir": str(root)})

            spec = {
                "name": "read_and_export",
                "initial_state": "read_it",
                "states": {
                    "read_it": {
                        "allowed_syscalls": ["FS_READ", "BRIDGE_EXPORT"],
                        "action": {"name": "FS_READ", "args": {"path": "/app.py"}},
                        "on_ok": "export_it",
                    },
                    "export_it": {
                        "allowed_syscalls": ["FS_READ", "BRIDGE_EXPORT"],
                        "action": {"name": "BRIDGE_EXPORT", "args": {"approve": True}},
                        "on_ok": "done",
                    },
                    "done": {"terminal": True},
                },
            }
            reg = kernel.syscall("AUTOMATA_REGISTER", {"spec": spec, "verify": True})
            self.assertTrue(reg.ok)
            self.assertTrue(reg.data["verified"])

            # Taint /app.py after registration
            kernel.syscall(
                "FS_WRITE",
                {"path": "/app.py", "content": "v2\n", "source": "web", "tainted": True},
            )

            v_res = kernel.syscall("AUTOMATA_VERIFY", {"name": "read_and_export"})
            self.assertTrue(v_res.ok)
            self.assertFalse(v_res.data["valid"])
            self.assertEqual(v_res.data["errors"][0]["code"], "TAINTED_EXPORT_PATH")

            run = kernel.syscall("AUTOMATA_RUN", {"name": "read_and_export", "verify": True})
            self.assertFalse(run.ok)
            self.assertEqual(run.error.code, ErrorCode.PERMISSION_DENIED.value)
            self.assertEqual(target.read_text(encoding="utf-8"), "v1\n")

    def test_detects_syscall_drift_and_post_register_spec_tampering(self) -> None:
        kernel = SynKernel(tool_profile="core")
        drift_spec = {
            "name": "drift_bot",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_READ"],
                    "action": {"name": "FS_WRITE", "args": {"path": "/x.py", "content": "1"}},
                    "on_ok": "done",
                },
                "done": {"terminal": True},
            },
        }
        reg_bad = kernel.syscall("AUTOMATA_REGISTER", {"spec": drift_spec, "verify": True})
        self.assertFalse(reg_bad.ok)
        self.assertEqual(reg_bad.error.code, ErrorCode.INVALID_ARGS.value)

        clean_spec = {
            "name": "clean_bot",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_LIST"],
                    "action": {"name": "FS_LIST", "args": {"prefix": "/"}},
                    "on_ok": "done",
                },
                "done": {"terminal": True},
            },
        }
        reg_ok = kernel.syscall("AUTOMATA_REGISTER", {"spec": clean_spec, "verify": True})
        self.assertTrue(reg_ok.ok)

        # Simulate behavioral integrity drift by mutating stored spec after registration
        kernel._SynKernel__automata._specs["clean_bot"]["states"]["s1"]["action"]["name"] = "FS_DELETE"
        run = kernel.syscall("AUTOMATA_RUN", {"name": "clean_bot"})
        self.assertFalse(run.ok)
        self.assertEqual(run.error.code, ErrorCode.PERMISSION_DENIED.value)
        self.assertIn("Behavioral integrity drift", run.error.message)

    def test_automata_verify_respects_active_capability_token(self) -> None:
        kernel = SynKernel(tool_profile="core")
        tok = kernel.issue_capability(["AUTOMATA_VERIFY", "FS_READ"], max_calls=3)
        kernel.set_active_token(tok)

        spec = {
            "name": "needs_write",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_WRITE"],
                    "action": {"name": "FS_WRITE", "args": {"path": "/a.py", "content": "1"}},
                    "on_ok": "done",
                },
                "done": {"terminal": True},
            },
        }
        res = kernel.syscall("AUTOMATA_VERIFY", {"spec": spec})
        self.assertTrue(res.ok)
        self.assertFalse(res.data["valid"])
        self.assertEqual(res.data["errors"][0]["code"], "POLICY_VIOLATION")


if __name__ == "__main__":
    unittest.main()
