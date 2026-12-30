"""Typed syscall contracts and privilege definitions for syn-os."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any
import uuid


class PrivilegeRing(IntEnum):
    """Execution privilege levels for the micro-kernel boundary.

    Ring 0 is reserved for internal kernel operations.
    Ring 3 is the sandboxed level assigned to autonomous agents.
    """

    KERNEL = 0
    AGENT = 3


class ErrorCode(str, Enum):
    """Structured error codes returned by SynKernel syscalls."""

    UNKNOWN_SYSCALL = "UNKNOWN_SYSCALL"
    INVALID_ARGS = "INVALID_ARGS"
    INVALID_PATH = "INVALID_PATH"
    NOT_FOUND = "NOT_FOUND"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    FORK_ERROR = "FORK_ERROR"
    SYNTAX_ERROR = "SYNTAX_ERROR"
    INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclass(frozen=True)
class SyscallError:
    """Structured error payload returned inside a failed SyscallResponse."""

    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the error to a plain JSON-safe dictionary."""
        return {
            "code": self.code,
            "message": self.message,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class SyscallRequest:
    """Typed request sent to SynKernel instead of raw shell strings."""

    name: str
    args: dict[str, Any] = field(default_factory=dict)
    ring: PrivilegeRing = PrivilegeRing.AGENT
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the request to a plain JSON-safe dictionary."""
        return {
            "request_id": self.request_id,
            "args": dict(self.args),
            "ring": int(self.ring),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> SyscallRequest:
        """Build a SyscallRequest from a structured dictionary."""
        if not isinstance(payload, dict):
            raise ValueError("Syscall payload must be a dictionary.")

        name = payload.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Syscall 'name' must be a non-empty string.")

        args = payload.get("args", {})
        if not isinstance(args, dict):
            raise ValueError("Syscall 'args' must be a dictionary.")

        raw_ring = payload.get("ring", PrivilegeRing.AGENT)
        try:
            ring = PrivilegeRing(raw_ring)
        except ValueError as exc:
            raise ValueError(f"Unsupported privilege ring: {raw_ring!r}") from exc

        request_id = payload.get("request_id")
        if request_id is None:
            request_id = uuid.uuid4().hex
        elif not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("Syscall 'request_id' must be a non-empty string.")

        return cls(
            name=name.strip(),
            args=dict(args),
            ring=ring,
            request_id=request_id.strip(),
        )


@dataclass(frozen=True)
class SyscallResponse:
    """Structured response returned by SynKernel after handling a syscall."""

    ok: bool
    request_id: str
    data: Any = None
    error: SyscallError | None = None

    @classmethod
    def success(cls, request_id: str, data: Any = None) -> SyscallResponse:
        """Create a successful syscall response."""
        return cls(ok=True, request_id=request_id, data=data, error=None)

    @classmethod
    def failure(
        cls,
        request_id: str,
        code: ErrorCode | str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> SyscallResponse:
        """Create a failed syscall response with a structured error."""
        code_value = code.value if isinstance(code, ErrorCode) else str(code)
        return cls(
            ok=False,
            request_id=request_id,
            data=None,
            error=SyscallError(
                code=code_value,
                message=message,
                details=dict(details) if details else {},
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the response to a plain JSON-safe dictionary."""
        return {
            "ok": self.ok,
            "request_id": self.request_id,
            "data": self.data,
            "error": self.error.to_dict() if self.error is not None else None,
        }
