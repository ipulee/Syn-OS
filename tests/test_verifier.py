"""Unit tests for the static MicroVerifier."""

from __future__ import annotations

import unittest

from syn.verifier import MicroVerifier


class TestMicroVerifier(unittest.TestCase):
    """Test suite for pre-execution bytecode safety checks."""

    def test_valid_program_passes_verification(self) -> None:
        verifier = MicroVerifier()
        program = [
            {"op": "LOAD_CONST", "value": 10},
            {"op": "LOAD_CONST", "value": 2},
            {"op": "DIV"},
            {"op": "HALT"},
        ]
        report = verifier.verify(program, bounds={"min": 0, "max": 10})
        self.assertTrue(report["valid"])
        self.assertEqual(report["errors"], [])

    def test_detects_division_by_zero_statically(self) -> None:
        verifier = MicroVerifier()
        program = [
            {"op": "LOAD_CONST", "value": 5},
            {"op": "LOAD_CONST", "value": 0},
            {"op": "DIV"},
            {"op": "HALT"},
        ]
        report = verifier.verify(program)
        self.assertFalse(report["valid"])
        codes = [err["code"] for err in report["errors"]]
        self.assertIn("DIV_BY_ZERO", codes)

    def test_detects_stack_underflow_and_bad_jump(self) -> None:
        verifier = MicroVerifier()
        program = [
            {"op": "ADD"},
            {"op": "JUMP", "target": 99},
        ]
        report = verifier.verify(program)
        self.assertFalse(report["valid"])
        codes = [err["code"] for err in report["errors"]]
        self.assertIn("STACK_UNDERFLOW", codes)
        self.assertIn("INVALID_JUMP", codes)

    def test_detects_undefined_variable_and_disallowed_opcode(self) -> None:
        verifier = MicroVerifier()
        program = [
            {"op": "LOAD_VAR", "name": "missing"},
            {"op": "EXEC_SHELL"},
        ]
        report = verifier.verify(program)
        self.assertFalse(report["valid"])
        codes = [err["code"] for err in report["errors"]]
        self.assertIn("UNDEFINED_VAR", codes)
        self.assertIn("UNSUPPORTED_OPCODE", codes)

    def test_detects_contract_bound_violation(self) -> None:
        verifier = MicroVerifier()
        program = [
            {"op": "LOAD_CONST", "value": 200},
            {"op": "HALT"},
        ]
        report = verifier.verify(program, bounds={"min": 0, "max": 100})
        self.assertFalse(report["valid"])
        self.assertEqual(report["errors"][0]["code"], "BOUND_VIOLATION")


if __name__ == "__main__":
    unittest.main()
