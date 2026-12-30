"""Integration tests for syn-os v0.8 VM_VERIFY syscall."""

from __future__ import annotations

import unittest

from syn.kernel import SynKernel


class TestSynKernelV08(unittest.TestCase):
    """Test suite for static bytecode verification through SynKernel."""

    def test_vm_verify_accepts_safe_program(self) -> None:
        kernel = SynKernel()
        program = [
            {"op": "LOAD_CONST", "value": 6},
            {"op": "LOAD_CONST", "value": 3},
            {"op": "MUL"},
            {"op": "HALT"},
        ]
        res = kernel.syscall(
            "VM_VERIFY",
            {"program": program, "bounds": {"min": 0, "max": 20}},
        )
        self.assertTrue(res.ok)
        self.assertTrue(res.data["valid"])

    def test_vm_verify_blocks_div_by_zero_and_bad_opcode(self) -> None:
        kernel = SynKernel()
        program = [
            {"op": "LOAD_CONST", "value": 9},
            {"op": "LOAD_CONST", "value": 0},
            {"op": "DIV"},
            {"op": "RUN_BASH"},
        ]
        res = kernel.syscall("VM_VERIFY", {"program": program})
        self.assertTrue(res.ok)
        self.assertFalse(res.data["valid"])
        codes = [item["code"] for item in res.data["errors"]]
        self.assertIn("DIV_BY_ZERO", codes)
        self.assertIn("UNSUPPORTED_OPCODE", codes)


if __name__ == "__main__":
    unittest.main()
