"""Transactional shadow-frame manager for syn-os state forking."""

from __future__ import annotations

from dataclasses import dataclass
import uuid

from syn.fs import SynFS


class ForkError(RuntimeError):
    """Raised when a shadow-frame transaction operation is invalid."""


@dataclass(frozen=True)
class ShadowFrame:
    """Immutable snapshot frame representing a saved SynFS state."""

    frame_id: str
    label: str
    snapshot: dict[str, str]


class ShadowFrameManager:
    """Manages a LIFO stack of shadow frames for transactional state control."""

    def __init__(self) -> None:
        self._stack: list[ShadowFrame] = []

    @property
    def depth(self) -> int:
        """Return the number of active nested shadow frames."""
        return len(self._stack)

    @property
    def has_active_frame(self) -> bool:
        """Return True if at least one shadow frame is active."""
        return bool(self._stack)

    def fork(self, fs: SynFS, label: str = "shadow") -> ShadowFrame:
        """Push a new shadow frame containing a snapshot of SynFS."""
        if not isinstance(label, str) or not label.strip():
            raise ForkError("Frame label must be a non-empty string.")

        frame = ShadowFrame(
            frame_id=uuid.uuid4().hex[:12],
            label=label.strip(),
            snapshot=fs.snapshot(),
        )
        self._stack.append(frame)
        return frame

    def commit(self) -> ShadowFrame:
        """Commit the active shadow frame, keeping current SynFS changes."""
        if not self._stack:
            raise ForkError("No active shadow frame to commit.")
        return self._stack.pop()

    def rollback(self, fs: SynFS) -> ShadowFrame:
        """Discard changes and restore SynFS to the active shadow frame."""
        if not self._stack:
            raise ForkError("No active shadow frame to rollback.")
        frame = self._stack.pop()
        fs.restore(frame.snapshot)
        return frame

    def list_frames(self) -> list[dict[str, str]]:
        """Return summaries of active shadow frames from oldest to newest."""
        return [
            {"frame_id": frame.frame_id, "label": frame.label}
            for frame in self._stack
        ]
