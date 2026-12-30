"""Safe bounded stack-based Micro-Bytecode VM for syn-os.

Executes structured opcode instructions entirely in memory with zero access
to Python's `exec()`, `eval()`, host imports, or the physical filesystem.
"""

from __future__ import annotations

from typing import Any


class VMError(RuntimeError):
    """Raised when bytecode validation or execution fails."""


SUPPORTED_OPCODES = frozenset(
    {
        "LOAD_CONST",
        "LOAD_VAR",
        "STORE_VAR",
        "ADD",
        "SUB",
        "MUL",
        "DIV",
        "EQ",
        "GT",
        "LT",
        "JUMP",
        "JUMP_IF_FALSE",
        "HALT",
    }
)


class MicroVM:
    """Tiny sandboxed bytecode interpreter with strict step limits."""

    def __init__(self, max_steps: int = 1000) -> None:
        if not isinstance(max_steps, int) or max_steps <= 0:
            raise VMError("max_steps must be a positive integer.")
        self.max_steps = max_steps

    def run(
        self,
        program: list[dict[str, Any]],
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a list of opcode dictionaries and return structured state."""
        if not isinstance(program, list) or not program:
            raise VMError("Program must be a non-empty list of instructions.")

        env: dict[str, Any] = dict(variables) if variables else {}
        stack: list[Any] = []
        ip = 0
        steps = 0

        while 0 <= ip < len(program):
            steps += 1
            if steps > self.max_steps:
                raise VMError(f"Execution exceeded max_steps limit ({self.max_steps}).")

            inst = program[ip]
            if not isinstance(inst, dict):
                raise VMError(f"Instruction at index {ip} must be a dictionary.")

            op = inst.get("op")
            if not isinstance(op, str) or op not in SUPPORTED_OPCODES:
                raise VMError(f"Unsupported opcode at index {ip}: {op!r}")

            if op == "HALT":
                break
            if op == "LOAD_CONST":
                value = inst.get("value")
                if not isinstance(value, (int, float, str, bool)) and value is not None:
                    raise VMError("LOAD_CONST only accepts primitive values.")
                stack.append(value)
                ip += 1
            elif op == "LOAD_VAR":
                name = inst.get("name")
                if not isinstance(name, str) or name not in env:
                    raise VMError(f"Undefined variable: {name!r}")
                stack.append(env[name])
                ip += 1
            elif op == "STORE_VAR":
                name = inst.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise VMError("STORE_VAR requires a non-empty string 'name'.")
                env[name] = self._pop(stack, op)
                ip += 1
            elif op in {"ADD", "SUB", "MUL", "DIV", "EQ", "GT", "LT"}:
                right = self._pop(stack, op)
                left = self._pop(stack, op)
                stack.append(self._binary_op(op, left, right))
                ip += 1
            elif op == "JUMP":
                ip = self._target(inst, len(program))
            elif op == "JUMP_IF_FALSE":
                cond = self._pop(stack, op)
                if not cond:
                    ip = self._target(inst, len(program))
                else:
                    ip += 1

        result = stack[-1] if stack else None
        return {"result": result, "steps": steps, "vars": env}

    @staticmethod
    def _pop(stack: list[Any], op: str) -> Any:
        if not stack:
            raise VMError(f"Stack underflow on opcode {op}.")
        return stack.pop()

    @staticmethod
    def _target(inst: dict[str, Any], length: int) -> int:
        target = inst.get("target")
        if not isinstance(target, int) or not (0 <= target < length):
            raise VMError(f"Invalid jump target: {target!r}")
        return target

    @staticmethod
    def _binary_op(op: str, left: Any, right: Any) -> Any:
        if op == "ADD":
            return left + right
        if op == "SUB":
            return left - right
        if op == "MUL":
            return left * right
        if op == "DIV":
            if right == 0:
                raise VMError("Division by zero blocked by MicroVM.")
            return left / right
        if op == "EQ":
            return left == right
        if op == "GT":
            return left > right
        if op == "LT":
            return left < right
        raise VMError(f"Unknown binary opcode: {op}")
