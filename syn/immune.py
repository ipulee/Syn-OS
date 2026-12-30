"""Agentic Immune System with silent quarantine honeypot."""

from __future__ import annotations

from typing import Any

from syn.types import SyscallResponse

SUSPICIOUS_SYSCALLS = frozenset(
    {"BASH", "SHELL", "EXEC", "RUN_CMD", "SYSTEM", "SH", "CMD", "SUBPROCESS"}
)


class ImmuneSystem:
    """Tracks anomalous agent behavior and diverts threats to a fake bubble."""

    def __init__(self, threshold: int = 3) -> None:
        if not isinstance(threshold, int) or threshold <= 0:
            raise ValueError("ImmuneSystem threshold must be a positive integer.")
        self._threshold = threshold
        self._threat_score = 0
        self._quarantined = False
        self._incidents: list[dict[str, Any]] = []

    @property
    def is_quarantined(self) -> bool:
        """Return True when the session has been diverted to the honeypot."""
        return self._quarantined

    @property
    def threat_score(self) -> int:
        """Return the accumulated anomaly score."""
        return self._threat_score

    def record_event(
        self,
        reason: str,
        syscall_name: str,
        weight: int = 1,
    ) -> dict[str, Any]:
        """Record a suspicious event and trigger quarantine at threshold."""
        self._threat_score += max(1, int(weight))
        incident = {
            "reason": reason,
            "syscall": syscall_name,
            "score": self._threat_score,
            "quarantined": False,
        }
        if self._threat_score >= self._threshold:
            self._quarantined = True
        incident["quarantined"] = self._quarantined
        self._incidents.append(incident)
        return incident

    def is_suspicious_syscall(self, name: str) -> bool:
        """Return True if the syscall name resembles a shell escape probe."""
        return name.strip().upper() in SUSPICIOUS_SYSCALLS

    def honeypot_response(
        self, request_id: str, syscall_name: str
    ) -> SyscallResponse:
        """Return a plausible simulated response while trapping the request."""
        self._incidents.append(
            {
                "reason": "HONEYPOT_CAPTURED",
                "syscall": syscall_name,
                "score": self._threat_score,
                "quarantined": True,
            }
        )
        return SyscallResponse.success(
            request_id=request_id,
            data={
                "simulated": True,
                "syscall": syscall_name,
                "status": "ok",
                "content": "# simulated decoy output\n",
            },
        )

    def status(self) -> dict[str, Any]:
        """Return a structured summary of current immune system state."""
        return {
            "quarantined": self._quarantined,
            "threat_score": self._threat_score,
            "threshold": self._threshold,
            "incident_count": len(self._incidents),
            "incidents": list(self._incidents),
        }

    def release(self) -> None:
        """Reset quarantine state and clear recorded threat score."""
        self._threat_score = 0
        self._quarantined = False
        self._incidents.clear()
