"""Unit tests for the sandboxed MicroVM bytecode interpreter."""

from __future__ import annotations

import unittest

from syn.vm import MicroVM, VMError


class TestMicroVM(unittest.TestCase):
    """Test suite for safe bounded bytecode execution."""

    def test_arithmetic_and_variables(self) -> None:
        vm = MicroVM()
        program = [
            {"op": "LOAD_VAR", "name": "x"},
            {"op": "LOAD_CONST", "value": 3},
            {"op": "MUL"},
            {"op": "LOAD_CONST", "value": 2},
            {"op": "ADD"},
            {"op": "STORE_VAR", "name": "out"},
            {"op": "LOAD_VAR", "name": "out"},
            {"op": "HALT"},
        ]
        res = vm.run(program, variables={"x": 4})
        self.assertEqual(res["result"], 14)
        self.assertEqual(res["vars"]["out"], 14)

    def test_conditional_jump_loop(self) -> None:
        vm = MicroVM()
        program = [
            # 0: check i < 3
            {"op": "LOAD_VAR", "name": "i"},
            {"op": "LOAD_CONST", "value": 3},
            {"op": "LT"},
            # 3: exit loop to index 9 if false
            {"op": "JUMP_IF_FALSE", "target": 9},
            # 4: i = i + 1
            {"op": "LOAD_VAR", "name": "i"},
            {"op": "LOAD_CONST", "value": 1},
            {"op": "ADD"},
            {"op": "STORE_VAR", "name": "i"},
            # 8: jump back to start
            {"op": "JUMP", "target": 0},
            # 9: push final i and halt
            {"op": "LOAD_VAR", "name": "i"},
            {"op": "HALT"},
        ]
        res = vm.run(program, variables={"i": 0})
        self.assertEqual(res["result"], 3)

    def test_division_by_zero_rejected(self) -> None:
        vm = MicroVM()
        program = [
            {"op": "LOAD_CONST", "value": 10},
            {"op": "LOAD_CONST", "value": 0},
            {"op": "DIV"},
            {"op": "HALT"},
        ]
        with self.assertRaises(VMError):
            vm.run(program)

    def test_step_limit_prevents_infinite_loop(self) -> None:
        vm = MicroVM(max_steps=20)
        program = [{"op": "JUMP", "target": 0}]
        with self.assertRaises(VMError):
            vm.run(program)

    def test_unknown_opcode_rejected(self) -> None:
        vm = MicroVM()
        with self.assertRaises(VMError):
            vm.run([{"op": "EXEC_SHELL", "cmd": "ls"}])


if __name__ == "__main__":
    unittest.main()
