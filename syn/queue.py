"""Atomic Continuation Queue for pause/resume micro-step agent execution."""

from __future__ import annotations

from collections import deque
import copy
from typing import Any, Callable
import uuid

from syn.types import SyscallResponse

SyscallDispatcher = Callable[[str, dict[str, Any]], SyscallResponse]


class ContinuationQueue:
    """Queues typed syscalls and executes one atomic step per tick.

    Designed for mobile/constrained runtimes (such as Termux on Android)
    where execution may be paused or frozen between ticks.
    """

    def __init__(self) -> None:
        self._pending: deque[dict[str, Any]] = deque()
        self._completed: list[dict[str, Any]] = []

    def enqueue(
        self,
        syscall_name: str,
        args: dict[str, Any] | None = None,
        label: str = "",
    ) -> dict[str, Any]:
        """Add one atomic syscall task to the continuation queue."""
        if not isinstance(syscall_name, str) or not syscall_name.strip():
            raise ValueError("Queue 'syscall' must be a non-empty string.")
        if args is not None and not isinstance(args, dict):
            raise ValueError("Queue 'args' must be a dictionary.")

        clean_name = syscall_name.strip()
        if clean_name == "QUEUE_TICK":
            raise ValueError("Recursive QUEUE_TICK task is disallowed.")

        item = {
            "task_id": uuid.uuid4().hex[:10],
            "label": str(label).strip() or clean_name,
            "syscall": clean_name,
            "args": copy.deepcopy(args) if args else {},
        }
        self._pending.append(item)
        return {
            "queued": copy.deepcopy(item),
            "pending_count": len(self._pending),
        }

    def tick(self, dispatcher: SyscallDispatcher) -> dict[str, Any]:
        """Execute at most one pending task and record its result."""
        if not self._pending:
            return {"executed": False, "item": None, "remaining": 0}

        item = self._pending.popleft()
        response = dispatcher(item["syscall"], copy.deepcopy(item["args"]))
        record = {
            "task_id": item["task_id"],
            "label": item["label"],
            "syscall": item["syscall"],
            "ok": response.ok,
            "data": response.data if response.ok else None,
            "error_code": (
                response.error.code
                if not response.ok and response.error is not None
                else None
            ),
        }
        self._completed.append(record)
        return {
            "executed": True,
            "item": record,
            "remaining": len(self._pending),
        }

    def status(self) -> dict[str, Any]:
        """Return queue counts and completed task summaries."""
        return {
            "pending": len(self._pending),
            "completed": len(self._completed),
            "pending_tasks": [copy.deepcopy(t) for t in self._pending],
            "completed_tasks": copy.deepcopy(self._completed),
        }

    def snapshot(self) -> dict[str, Any]:
        """Export a JSON-safe snapshot for saving across process pauses."""
        return {
            "pending": [copy.deepcopy(t) for t in self._pending],
            "completed": copy.deepcopy(self._completed),
        }

    def restore(self, state: dict[str, Any]) -> None:
        """Restore queue state from a previously saved snapshot."""
        if not isinstance(state, dict):
            raise ValueError("Queue snapshot must be a dictionary.")
        pending = state.get("pending", [])
        completed = state.get("completed", [])
        if not isinstance(pending, list) or not isinstance(completed, list):
            raise ValueError("Queue snapshot fields must be lists.")
        self._pending = deque(copy.deepcopy(pending))
        self._completed = copy.deepcopy(completed)
