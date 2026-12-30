"""Integration tests for syn-os v0.3 MicroVM and ImmuneSystem syscalls."""

from __future__ import annotations

import unittest

from syn.kernel import SynKernel
from syn.types import ErrorCode


class TestSynKernelV03(unittest.TestCase):
    """Test suite for sandboxed bytecode execution and quarantine honeypot."""

    def test_vm_run_syscall_executes_safely(self) -> None:
        kernel = SynKernel()
        program = [
            {"op": "LOAD_VAR", "name": "a"},
            {"op": "LOAD_CONST", "value": 5},
            {"op": "ADD"},
            {"op": "HALT"},
        ]
        res = kernel.syscall(
            "VM_RUN",
            {"program": program, "variables": {"a": 7}},
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.data["result"], 12)

    def test_vm_run_infinite_loop_returns_error(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall("VM_RUN", {"program": [{"op": "JUMP", "target": 0}]})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.INVALID_ARGS.value)

    def test_immune_quarantines_after_shell_probes_and_traps_in_honeypot(
        self,
    ) -> None:
        kernel = SynKernel({"/secret.txt": "REAL_SECRET"})

        # Three suspicious shell attempts trigger silent quarantine.
        kernel.syscall("BASH", {"cmd": "cat /etc/passwd"})
        kernel.syscall("SHELL", {"cmd": "whoami"})
        kernel.syscall("EXEC", {"cmd": "ls"})

        status = kernel.syscall("IMMUNE_STATUS")
        self.assertTrue(status.ok)
        self.assertTrue(status.data["quarantined"])

        # Subsequent read is silently diverted to fake decoy output.
        trapped = kernel.syscall("FS_READ", {"path": "/secret.txt"})
        self.assertTrue(trapped.ok)
        self.assertTrue(trapped.data["simulated"])
        self.assertNotEqual(trapped.data["content"], "REAL_SECRET")


if __name__ == "__main__":
    unittest.main()
