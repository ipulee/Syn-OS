"""Isolated in-memory virtual filesystem (SynFS) for syn-os."""

from __future__ import annotations

import copy
import posixpath
from typing import Any


class InvalidPathError(ValueError):
    """Raised when a virtual filesystem path violates sandbox rules."""


class VirtualFileNotFoundError(FileNotFoundError):
    """Raised when a requested virtual file does not exist."""


def normalize_virtual_path(path: str) -> str:
    """Validate and normalize a virtual POSIX-style path inside SynFS.

    All paths must be absolute virtual paths starting with '/', contain no
    null bytes or backslashes, and must not use '..' traversal segments.
    """
    if not isinstance(path, str) or not path.strip():
        raise InvalidPathError("Path must be a non-empty string.")

    if "\x00" in path:
        raise InvalidPathError("Path must not contain null bytes.")

    if "\\" in path:
        raise InvalidPathError("Path must use forward slashes only.")

    if not path.startswith("/"):
        raise InvalidPathError("Path must be absolute and start with '/'.")

    parts = path.split("/")
    if ".." in parts:
        raise InvalidPathError("Path traversal ('..') is not allowed.")

    normalized = posixpath.normpath(path)
    if not normalized.startswith("/"):
        raise InvalidPathError("Normalized path must stay inside virtual root '/'.")

    return normalized


class SynFS:
    """Pure in-memory virtual filesystem with zero physical disk access."""

    def __init__(self, initial_files: dict[str, str] | None = None) -> None:
        self._files: dict[str, str] = {}
        if initial_files:
            for path, content in initial_files.items():
                self.write(path, content)

    def write(self, path: str, content: str) -> dict[str, Any]:
        """Write UTF-8 text content to a virtual file path."""
        normalized = normalize_virtual_path(path)
        if normalized == "/":
            raise InvalidPathError("Cannot write directly to virtual root '/'.")
        if not isinstance(content, str):
            raise ValueError("File content must be a string.")

        self._files[normalized] = content
        return {"path": normalized, "size": len(content)}

    def read(self, path: str) -> str:
        """Read text content from a virtual file path."""
        normalized = normalize_virtual_path(path)
        if normalized not in self._files:
            raise VirtualFileNotFoundError(f"Virtual file not found: {normalized}")
        return self._files[normalized]

    def delete(self, path: str) -> dict[str, Any]:
        """Delete a virtual file path from SynFS."""
        normalized = normalize_virtual_path(path)
        if normalized not in self._files:
            raise VirtualFileNotFoundError(f"Virtual file not found: {normalized}")
        del self._files[normalized]
        return {"path": normalized, "deleted": True}

    def exists(self, path: str) -> bool:
        """Return True if a virtual file exists at the given path."""
        normalized = normalize_virtual_path(path)
        return normalized in self._files

    def list_files(self, prefix: str = "/") -> list[str]:
        """Return sorted virtual file paths matching the given prefix."""
        normalized_prefix = normalize_virtual_path(prefix)
        if normalized_prefix == "/":
            return sorted(self._files.keys())

        prefix_with_slash = f"{normalized_prefix}/"
        return sorted(
            path
            for path in self._files
            if path == normalized_prefix or path.startswith(prefix_with_slash)
        )

    def snapshot(self) -> dict[str, str]:
        """Return an isolated deep copy of all virtual files."""
        return copy.deepcopy(self._files)

    def restore(self, state: dict[str, str]) -> None:
        """Replace all virtual files with an isolated copy of a snapshot."""
        if not isinstance(state, dict):
            raise ValueError("Snapshot state must be a dictionary.")
        self._files = copy.deepcopy(state)
