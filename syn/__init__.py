"""syn-os: Zero-Bash micro-kernel and runtime for autonomous AI agents."""

from syn.types import (
    ErrorCode,
    PrivilegeRing,
    SyscallError,
    SyscallRequest,
    SyscallResponse,
)

__version__ = "1.2.0"

__all__ = [
    "__version__",
    "ErrorCode",
    "PrivilegeRing",
    "SyscallError",
    "SyscallRequest",
    "SyscallResponse",
]
