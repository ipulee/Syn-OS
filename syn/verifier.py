"""Static safety and contract verifier for MicroVM bytecode programs.

Performs lightweight abstract interpretation before execution to catch:
- unsupported opcodes
- out-of-range jump targets
- stack underflow
- undefined variables
- statically provable division by zero
- simple numeric min/max contract violations on constant results
"""

from __future__ import annotations

from typing import Any

from syn.vm import SUPPORTED_OPCODES

_UNKNOWN = object()


class MicroVerifier:
    """Bounded static verifier for MicroVM bytecode programs."""

    def verify(
        self,
        program: list[dict[str, Any]],
        initial_vars: list[str] | dict[str, Any] | None = None,
        bounds: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Statically inspect a MicroVM program and return structured findings."""
        errors: list[dict[str, Any]] = []
        if not isinstance(program, list) or not program:
            return {
                "valid": False,
                "checked_instructions": 0,
                "errors": [
                    {
                        "index": -1,
                        "code": "INVALID_PROGRAM",
                        "message": "Program must be a non-empty list of instructions.",
                    }
                ],
            }

        known_vars: dict[str, Any] = {}
        if isinstance(initial_vars, dict):
            for key, val in initial_vars.items():
                if isinstance(key, str):
                    known_vars[key] = val
        elif isinstance(initial_vars, list):
            for key in initial_vars:
                if isinstance(key, str):
                    known_vars[key] = _UNKNOWN

        # Abstract stack holding known constant values or `_UNKNOWN`.
        stack: list[Any] = []
        length = len(program)

        for idx, inst in enumerate(program):
            if not isinstance(inst, dict):
                errors.append(
                    self._err(idx, "INVALID_INSTRUCTION", "Instruction must be a dict.")
                )
                continue

            op = inst.get("op")
            if not isinstance(op, str) or op not in SUPPORTED_OPCODES:
                errors.append(
                    self._err(idx, "UNSUPPORTED_OPCODE", f"Unsupported opcode: {op!r}")
                )
                continue

            if op == "LOAD_CONST":
                stack.append(inst.get("value"))
            elif op == "LOAD_VAR":
                name = inst.get("name")
                if not isinstance(name, str) or name not in known_vars:
                    errors.append(
                        self._err(idx, "UNDEFINED_VAR", f"Variable not defined: {name!r}")
                    )
                    stack.append(_UNKNOWN)
                else:
                    stack.append(known_vars[name])
            elif op == "STORE_VAR":
                name = inst.get("name")
                if not isinstance(name, str) or not name.strip():
                    errors.append(
                        self._err(idx, "INVALID_VAR_NAME", "STORE_VAR needs string 'name'.")
                    )
                if not stack:
                    errors.append(
                        self._err(idx, "STACK_UNDERFLOW", "Stack underflow on STORE_VAR.")
                    )
                else:
                    val = stack.pop()
                    if isinstance(name, str) and name.strip():
                        known_vars[name] = val
            elif op in {"ADD", "SUB", "MUL", "DIV", "EQ", "GT", "LT"}:
                if len(stack) < 2:
                    errors.append(
                        self._err(idx, "STACK_UNDERFLOW", f"Stack underflow on {op}.")
                    )
                    stack.clear()
                    stack.append(_UNKNOWN)
                else:
                    right = stack.pop()
                    left = stack.pop()
                    if op == "DIV" and right == 0:
                        errors.append(
                            self._err(idx, "DIV_BY_ZERO", "Provable division by zero.")
                        )
                        stack.append(_UNKNOWN)
                    else:
                        stack.append(self._eval_const(op, left, right))
            elif op == "JUMP":
                target = inst.get("target")
                if not isinstance(target, int) or not (0 <= target < length):
                    errors.append(
                        self._err(idx, "INVALID_JUMP", f"Jump target out of range: {target!r}")
                    )
            elif op == "JUMP_IF_FALSE":
                if not stack:
                    errors.append(
                        self._err(idx, "STACK_UNDERFLOW", "Stack underflow on JUMP_IF_FALSE.")
                    )
                else:
                    stack.pop()
                target = inst.get("target")
                if not isinstance(target, int) or not (0 <= target < length):
                    errors.append(
                        self._err(idx, "INVALID_JUMP", f"Jump target out of range: {target!r}")
                    )
            elif op == "HALT":
                break

        if bounds and stack and stack[-1] is not _UNKNOWN:
            top = stack[-1]
            if isinstance(top, (int, float)) and not isinstance(top, bool):
                min_val = bounds.get("min")
                max_val = bounds.get("max")
                if min_val is not None and top < min_val:
                    errors.append(
                        self._err(
                            length - 1,
                            "BOUND_VIOLATION",
                            f"Constant result {top} is below min {min_val}.",
                        )
                    )
                if max_val is not None and top > max_val:
                    errors.append(
                        self._err(
                            length - 1,
                            "BOUND_VIOLATION",
                            f"Constant result {top} exceeds max {max_val}.",
                        )
                    )

        return {
            "valid": not errors,
            "checked_instructions": length,
            "errors": errors,
        }

    @staticmethod
    def _eval_const(op: str, left: Any, right: Any) -> Any:
        if left is _UNKNOWN or right is _UNKNOWN:
            return _UNKNOWN
        try:
            if op == "ADD":
                return left + right
            if op == "SUB":
                return left - right
            if op == "MUL":
                return left * right
            if op == "DIV":
                return left / right
            if op == "EQ":
                return left == right
            if op == "GT":
                return left > right
            if op == "LT":
                return left < right
        except TypeError:
            return _UNKNOWN
        return _UNKNOWN

    @staticmethod
    def _err(index: int, code: str, message: str) -> dict[str, Any]:
        return {"index": index, "code": code, "message": message}
