"""Information-flow taint and provenance tracking for syn-os."""

from __future__ import annotations

import copy
from typing import Any

TRUSTED_SOURCES = frozenset({"trusted", "user", "workspace"})
UNTRUSTED_SOURCES = frozenset({"untrusted", "web", "external", "foreign_agent"})
ALL_SOURCES = TRUSTED_SOURCES | UNTRUSTED_SOURCES


class ProvenanceTracker:
    """Tracks data origin and taint propagation across SynFS and Ring 3 reads.

    Follows information-flow control principles:
    - Files written from untrusted sources (or flagged unsafe) are tainted.
    - Reading a tainted file taints the active session's read context.
    - Subsequent writes inherit taint from the active read context (or explicit
      `derived_from` dependencies), preventing stealthy data laundering.
    """

    def __init__(self) -> None:
        self._files: dict[str, dict[str, Any]] = {}
        self._session_taint: set[str] = set()

    def mark_file(
        self,
        path: str,
        *,
        source: str = "trusted",
        tainted: bool = False,
        derived_from: list[str] | None = None,
        reasons: list[str] | None = None,
    ) -> dict[str, Any]:
        """Record or propagate provenance metadata for a virtual file path."""
        clean_source = source.strip().lower() if isinstance(source, str) else ""
        if clean_source not in ALL_SOURCES:
            raise ValueError(
                f"Unsupported provenance source: {source!r}. "
                f"Allowed: {sorted(ALL_SOURCES)}"
            )
        if not isinstance(tainted, bool):
            raise ValueError("'tainted' must be a boolean.")

        tainted_by: set[str] = set()
        reason_list: list[str] = [str(r) for r in (reasons or []) if str(r).strip()]

        if clean_source in UNTRUSTED_SOURCES:
            tainted_by.add(f"source:{clean_source}")
            reason_list.append(f"untrusted_source:{clean_source}")

        if tainted:
            tainted_by.add(path)
            reason_list.append("explicit_taint")

        if derived_from is not None:
            if not isinstance(derived_from, list) or not all(
                isinstance(item, str) for item in derived_from
            ):
                raise ValueError("'derived_from' must be a list of virtual paths.")
            for dep in derived_from:
                dep_info = self._files.get(dep)
                if dep_info and dep_info["tainted"]:
                    tainted_by.add(dep)
                    tainted_by.update(dep_info["tainted_by"])
                    reason_list.append(f"derived_from:{dep}")

        if self._session_taint:
            tainted_by.update(self._session_taint)
            for src_path in sorted(self._session_taint):
                reason_list.append(f"session_read:{src_path}")

        final_tainted = bool(tainted_by)
        record = {
            "path": path,
            "source": clean_source,
            "tainted": final_tainted,
            "tainted_by": sorted(tainted_by) if final_tainted else [],
            "reasons": list(dict.fromkeys(reason_list)) if final_tainted else [],
        }
        self._files[path] = record
        return copy.deepcopy(record)

    def record_read(self, path: str) -> dict[str, Any] | None:
        """Record a file read; taints the active session if the file is tainted."""
        info = self._files.get(path)
        if info and info["tainted"]:
            self._session_taint.add(path)
            return copy.deepcopy(info)
        return copy.deepcopy(info) if info else None

    def delete_file(self, path: str) -> None:
        """Remove provenance metadata when a virtual file is deleted."""
        self._files.pop(path, None)

    def get_file(self, path: str) -> dict[str, Any]:
        """Return provenance record for `path` (defaults to clean/trusted)."""
        info = self._files.get(path)
        if info is None:
            return {
                "path": path,
                "source": "trusted",
                "tainted": False,
                "tainted_by": [],
                "reasons": [],
            }
        return copy.deepcopy(info)

    def is_tainted(self, path: str) -> bool:
        """Return True if `path` currently carries taint."""
        info = self._files.get(path)
        return bool(info and info["tainted"])

    def status(self) -> dict[str, Any]:
        """Return summary of active session taint and all tainted files."""
        tainted_files = {
            path: copy.deepcopy(info)
            for path, info in sorted(self._files.items())
            if info["tainted"]
        }
        return {
            "session_tainted": bool(self._session_taint),
            "session_sources": sorted(self._session_taint),
            "tainted_file_count": len(tainted_files),
            "tainted_files": tainted_files,
        }

    def snapshot(self) -> dict[str, Any]:
        """Return an isolated deep copy of file provenance and session taint."""
        return {
            "files": copy.deepcopy(self._files),
            "session_taint": sorted(self._session_taint),
        }

    def restore(self, state: dict[str, Any]) -> None:
        """Restore file provenance and session taint from a snapshot."""
        self._files = copy.deepcopy(state.get("files", {}))
        self._session_taint = set(state.get("session_taint", []))
