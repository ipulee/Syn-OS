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

from collections import deque
import hashlib
import json
from typing import Any

from syn.automata import AutomataEngine, AutomataError
from syn.fs import InvalidPathError, normalize_virtual_path
from syn.vm import SUPPORTED_OPCODES

_UNKNOWN = object()
_UNTRUSTED_SOURCES = frozenset({"untrusted", "web", "external", "foreign_agent"})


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

    @staticmethod
    def _automaton_err(state: str, code: str, message: str) -> dict[str, Any]:
        return {"state": state, "code": code, "message": message}

    def verify_automaton(
        self,
        spec: dict[str, Any],
        *,
        tainted_paths: set[str] | frozenset[str] | list[str] | None = None,
        allowed_syscalls: set[str] | frozenset[str] | list[str] | None = None,
        path_prefix: str | None = None,
    ) -> dict[str, Any]:
        """Statically verify an AutomataEngine state graph before execution."""
        errors: list[dict[str, Any]] = []
        engine = AutomataEngine()
        try:
            normalized = engine.validate(spec)
        except AutomataError as exc:
            return {
                "valid": False,
                "spec_hash": "",
                "checked_states": 0,
                "reachable_states": [],
                "errors": [self._automaton_err("", "INVALID_SPEC", str(exc))],
            }

        canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
        spec_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        states: dict[str, dict[str, Any]] = normalized["states"]
        initial: str = normalized["initial_state"]

        raw_declared = spec.get("declared_syscalls")
        declared_top: set[str] | None = None
        if raw_declared is not None:
            if not isinstance(raw_declared, list) or not all(
                isinstance(s, str) and s.strip() for s in raw_declared
            ):
                errors.append(
                    self._automaton_err(
                        "",
                        "INVALID_SPEC",
                        "Top-level 'declared_syscalls' must be a list of strings.",
                    )
                )
            else:
                declared_top = {s.strip() for s in raw_declared}

        policy_syscalls = (
            {s.strip() for s in allowed_syscalls}
            if allowed_syscalls is not None
            else None
        )
        norm_prefix: str | None = None
        if path_prefix is not None:
            try:
                norm_prefix = normalize_virtual_path(path_prefix).rstrip("/") or "/"
            except InvalidPathError as exc:
                errors.append(
                    self._automaton_err("", "INVALID_POLICY", str(exc))
                )

        norm_tainted: set[str] = set()
        if tainted_paths:
            for item in tainted_paths:
                if isinstance(item, str):
                    try:
                        norm_tainted.add(normalize_virtual_path(item))
                    except InvalidPathError:
                        continue

        # 1. Reachability & Unbounded Cycle Detection (excluding bounded self-retry on_error)
        reachable: list[str] = []
        color: dict[str, int] = {}
        reported_cycles: set[tuple[str, str]] = set()

        def _dfs(node: str) -> None:
            color[node] = 1
            reachable.append(node)
            cfg = states[node]
            edges: list[str] = []
            if cfg["on_ok"] is not None:
                edges.append(cfg["on_ok"])
            if cfg["on_error"] is not None and cfg["on_error"] != node:
                edges.append(cfg["on_error"])
            for nxt in edges:
                nxt_color = color.get(nxt, 0)
                if nxt_color == 1:
                    pair = (node, nxt)
                    if pair not in reported_cycles:
                        reported_cycles.add(pair)
                        errors.append(
                            self._automaton_err(
                                node,
                                "UNBOUNDED_CYCLE",
                                f"Unbounded transition cycle detected: '{node}' -> '{nxt}'.",
                            )
                        )
                elif nxt_color == 0:
                    _dfs(nxt)
            color[node] = 2

        _dfs(initial)

        # 2. Declared-vs-Actual Syscall Drift, Policy Scope & Privilege Escalation
        for state_name in reachable:
            cfg = states[state_name]
            state_allowed = cfg["allowed_syscalls"]
            action = cfg["action"]

            if action is not None:
                action_name = action["name"]
                if state_allowed is not None and action_name not in state_allowed:
                    errors.append(
                        self._automaton_err(
                            state_name,
                            "SYSCALL_DRIFT",
                            f"Action '{action_name}' is not in state allowed_syscalls {state_allowed}.",
                        )
                    )
                if declared_top is not None and action_name not in declared_top:
                    errors.append(
                        self._automaton_err(
                            state_name,
                            "SYSCALL_DRIFT",
                            f"Action '{action_name}' is not in top-level declared_syscalls.",
                        )
                    )
                if policy_syscalls is not None and action_name not in policy_syscalls:
                    errors.append(
                        self._automaton_err(
                            state_name,
                            "POLICY_VIOLATION",
                            f"Action '{action_name}' exceeds active policy allowed_syscalls.",
                        )
                    )
                if norm_prefix is not None and norm_prefix != "/":
                    arg_path = action["args"].get("path")
                    if isinstance(arg_path, str):
                        try:
                            norm_arg = normalize_virtual_path(arg_path)
                            in_scope = norm_arg == norm_prefix or norm_arg.startswith(
                                norm_prefix + "/"
                            )
                            if not in_scope:
                                errors.append(
                                    self._automaton_err(
                                        state_name,
                                        "PATH_SCOPE_VIOLATION",
                                        f"Path '{norm_arg}' escapes policy prefix '{norm_prefix}'.",
                                    )
                                )
                        except InvalidPathError as exc:
                            errors.append(
                                self._automaton_err(
                                    state_name, "PATH_SCOPE_VIOLATION", str(exc)
                                )
                            )

            if declared_top is not None and state_allowed is not None:
                extra_decl = sorted(set(state_allowed) - declared_top)
                if extra_decl:
                    errors.append(
                        self._automaton_err(
                            state_name,
                            "SYSCALL_DRIFT",
                            f"State allowed_syscalls {extra_decl} exceed top-level declared_syscalls.",
                        )
                    )

            for key in ("on_ok", "on_error"):
                nxt = cfg[key]
                if nxt is None or nxt == state_name:
                    continue
                nxt_cfg = states[nxt]
                if nxt_cfg["action"] is None or state_allowed is None:
                    continue
                nxt_allowed = nxt_cfg["allowed_syscalls"]
                if nxt_allowed is None:
                    errors.append(
                        self._automaton_err(
                            nxt,
                            "PRIVILEGE_ESCALATION",
                            f"Transition '{state_name}' -> '{nxt}' widens restricted syscalls to unrestricted.",
                        )
                    )
                else:
                    widened = sorted(set(nxt_allowed) - set(state_allowed))
                    if widened:
                        errors.append(
                            self._automaton_err(
                                nxt,
                                "PRIVILEGE_ESCALATION",
                                f"Transition '{state_name}' -> '{nxt}' widens allowed_syscalls with {widened}.",
                            )
                        )

        # 3. Information-Flow Tainted-to-Export Path Analysis
        visited_taint: set[tuple[str, bool]] = {(initial, False)}
        queue: deque[tuple[str, bool]] = deque([(initial, False)])
        reported_taint_states: set[str] = set()

        while queue:
            cur_state, is_tainted = queue.popleft()
            cfg = states[cur_state]
            action = cfg["action"]
            next_tainted = is_tainted

            if action is not None:
                aname = action["name"]
                aargs = action["args"]
                if aname == "FS_READ" and isinstance(aargs.get("path"), str):
                    try:
                        if normalize_virtual_path(aargs["path"]) in norm_tainted:
                            next_tainted = True
                    except InvalidPathError:
                        pass
                elif aname == "FS_WRITE":
                    if (
                        aargs.get("tainted") is True
                        or aargs.get("source") in _UNTRUSTED_SOURCES
                    ):
                        next_tainted = True
                elif aname == "BRIDGE_IMPORT":
                    if aargs.get("source") in _UNTRUSTED_SOURCES:
                        next_tainted = True

                if (
                    aname == "BRIDGE_EXPORT"
                    and next_tainted
                    and not aargs.get("allow_tainted", False)
                    and cur_state not in reported_taint_states
                ):
                    reported_taint_states.add(cur_state)
                    errors.append(
                        self._automaton_err(
                            cur_state,
                            "TAINTED_EXPORT_PATH",
                            "Reachable path flows tainted data into BRIDGE_EXPORT without allow_tainted=True.",
                        )
                    )

            for key in ("on_ok", "on_error"):
                nxt = cfg[key]
                if nxt is not None and (nxt, next_tainted) not in visited_taint:
                    visited_taint.add((nxt, next_tainted))
                    queue.append((nxt, next_tainted))

        return {
            "valid": not errors,
            "spec_hash": spec_hash,
            "checked_states": len(states),
            "reachable_states": reachable,
            "errors": errors,
        }
