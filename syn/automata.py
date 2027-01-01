"""Deterministic finite-state automata (FSM) engine for 0-token workflows."""

from __future__ import annotations

import copy
from typing import Any, Callable

from syn.types import SyscallResponse

SyscallDispatcher = Callable[[str, dict[str, Any]], SyscallResponse]


class AutomataError(RuntimeError):
    """Raised when an automaton specification or execution fails."""


class AutomataEngine:
    """Registers and executes deterministic syscall workflows with 0 LLM tokens.

    Each state can restrict allowed syscalls, execute one typed syscall action,
    route deterministically on success or error, and bound retry loops.
    """

    def __init__(self) -> None:
        self._specs: dict[str, dict[str, Any]] = {}

    def list_automata(self) -> list[str]:
        """Return sorted names of registered automata."""
        return sorted(self._specs.keys())

    def get_spec(self, name: str) -> dict[str, Any]:
        """Return a deep copy of a registered automaton specification."""
        if not isinstance(name, str) or name.strip() not in self._specs:
            raise AutomataError(f"Automaton not found: {name!r}")
        return copy.deepcopy(self._specs[name.strip()])

    def validate(self, spec: dict[str, Any]) -> dict[str, Any]:
        """Validate and return a normalized copy of an automaton spec."""
        if not isinstance(spec, dict):
            raise AutomataError("Automaton spec must be a dictionary.")

        name = spec.get("name")
        if not isinstance(name, str) or not name.strip():
            raise AutomataError("Automaton 'name' must be a non-empty string.")
        clean_name = name.strip()

        states = spec.get("states")
        if not isinstance(states, dict) or not states:
            raise AutomataError("Automaton 'states' must be a non-empty dictionary.")

        initial = spec.get("initial_state")
        if not isinstance(initial, str) or initial not in states:
            raise AutomataError("Automaton 'initial_state' must exist in 'states'.")

        max_steps = spec.get("max_steps", 50)
        if not isinstance(max_steps, int) or max_steps <= 0:
            raise AutomataError("Automaton 'max_steps' must be a positive integer.")

        normalized_states: dict[str, dict[str, Any]] = {}
        for state_name, cfg in states.items():
            if not isinstance(state_name, str) or not state_name.strip():
                raise AutomataError("State name must be a non-empty string.")
            if not isinstance(cfg, dict):
                raise AutomataError(f"State '{state_name}' config must be a dict.")

            allowed = cfg.get("allowed_syscalls")
            if allowed is not None:
                if not isinstance(allowed, list) or not all(
                    isinstance(item, str) and item.strip() for item in allowed
                ):
                    raise AutomataError(
                        f"State '{state_name}' allowed_syscalls must be a list of strings."
                    )

            action = cfg.get("action")
            if action is not None:
                if not isinstance(action, dict):
                    raise AutomataError(
                        f"State '{state_name}' action must be a dictionary."
                    )
                action_name = action.get("name")
                if not isinstance(action_name, str) or not action_name.strip():
                    raise AutomataError(
                        f"State '{state_name}' action 'name' must be a non-empty string."
                    )
                if action_name.strip() == "AUTOMATA_RUN":
                    raise AutomataError(
                        "Recursive AUTOMATA_RUN inside an automaton is disallowed."
                    )
                action_args = action.get("args", {})
                if not isinstance(action_args, dict):
                    raise AutomataError(
                        f"State '{state_name}' action 'args' must be a dictionary."
                    )

            for key in ("on_ok", "on_error"):
                target = cfg.get(key)
                if target is not None and (
                    not isinstance(target, str) or target not in states
                ):
                    raise AutomataError(
                        f"State '{state_name}' transition '{key}' target not found: {target!r}"
                    )

            max_retries = cfg.get("max_retries", 0)
            if not isinstance(max_retries, int) or max_retries < 0:
                raise AutomataError(
                    f"State '{state_name}' max_retries must be a non-negative integer."
                )

            normalized_states[state_name] = {
                "allowed_syscalls": list(allowed) if allowed is not None else None,
                "action": (
                    {
                        "name": action["name"].strip(),
                        "args": copy.deepcopy(action.get("args", {})),
                    }
                    if action is not None
                    else None
                ),
                "on_ok": cfg.get("on_ok"),
                "on_error": cfg.get("on_error"),
                "max_retries": max_retries,
                "terminal": bool(cfg.get("terminal", False)),
            }

        return {
            "name": clean_name,
            "initial_state": initial,
            "max_steps": max_steps,
            "states": normalized_states,
        }

    def register(self, spec: dict[str, Any]) -> dict[str, Any]:
        """Validate and store a compiled automaton specification."""
        clean = self.validate(spec)
        self._specs[clean["name"]] = clean
        return {
            "name": clean["name"],
            "initial_state": clean["initial_state"],
            "state_count": len(clean["states"]),
            "max_steps": clean["max_steps"],
        }

    def run(self, name: str, dispatcher: SyscallDispatcher) -> dict[str, Any]:
        """Execute a registered automaton deterministically via `dispatcher`."""
        if not isinstance(name, str) or name.strip() not in self._specs:
            raise AutomataError(f"Automaton not found: {name!r}")

        spec = self._specs[name.strip()]
        states = spec["states"]
        current = spec["initial_state"]
        max_steps = spec["max_steps"]
        retries_used: dict[str, int] = {}
        trace: list[dict[str, Any]] = []

        for step in range(1, max_steps + 1):
            cfg = states[current]
            if cfg["terminal"] and cfg["action"] is None:
                trace.append({"step": step, "state": current, "status": "TERMINAL"})
                return {
                    "name": spec["name"],
                    "ok": True,
                    "final_state": current,
                    "steps": step,
                    "trace": trace,
                }

            action = cfg["action"]
            if action is None:
                trace.append({"step": step, "state": current, "status": "DONE"})
                return {
                    "name": spec["name"],
                    "ok": True,
                    "final_state": current,
                    "steps": step,
                    "trace": trace,
                }

            action_name = action["name"]
            allowed = cfg["allowed_syscalls"]
            if allowed is not None and action_name not in allowed:
                trace.append(
                    {
                        "step": step,
                        "state": current,
                        "action": action_name,
                        "ok": False,
                        "error_code": "AUTOMATA_PERMISSION_DENIED",
                    }
                )
                return {
                    "name": spec["name"],
                    "ok": False,
                    "final_state": current,
                    "steps": step,
                    "trace": trace,
                }

            response = dispatcher(action_name, copy.deepcopy(action["args"]))
            trace.append(
                {
                    "step": step,
                    "state": current,
                    "action": action_name,
                    "ok": response.ok,
                    "data": response.data if response.ok else None,
                    "error_code": (
                        response.error.code
                        if not response.ok and response.error is not None
                        else None
                    ),
                }
            )

            if response.ok:
                next_state = cfg["on_ok"]
                if next_state is None:
                    return {
                        "name": spec["name"],
                        "ok": True,
                        "final_state": current,
                        "steps": step,
                        "trace": trace,
                    }
                current = next_state
            else:
                next_state = cfg["on_error"]
                if next_state is None:
                    return {
                        "name": spec["name"],
                        "ok": False,
                        "final_state": current,
                        "steps": step,
                        "trace": trace,
                    }
                if next_state == current:
                    used = retries_used.get(current, 0)
                    if used >= cfg["max_retries"]:
                        return {
                            "name": spec["name"],
                            "ok": False,
                            "final_state": current,
                            "steps": step,
                            "trace": trace,
                        }
                    retries_used[current] = used + 1
                current = next_state

        raise AutomataError(
            f"Automaton '{spec['name']}' exceeded max_steps ({max_steps})."
        )
