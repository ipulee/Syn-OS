"""Safe project bridge between a real directory and virtual SynFS.

Follows the shadow-workspace pattern:
1. Import text files from a chosen root directory into SynFS (skipping secrets).
2. Review unified diffs generated purely in memory.
3. Export changes back to disk ONLY when `approve=True` is explicitly provided.
"""

from __future__ import annotations

import copy
import difflib
from pathlib import Path
from typing import Any

from syn.fs import SynFS

_IGNORED_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".mypy_cache",
        "data",
        "backups",
        "exports",
    }
)
_SENSITIVE_NAMES = frozenset({".env", "id_rsa", "id_ed25519", "credentials.json"})
_SENSITIVE_SUFFIXES = frozenset(
    {".pem", ".key", ".p12", ".pfx", ".pyc", ".db", ".db-wal", ".db-shm", ".sqlite"}
)
_DEFERRED_EXEC_NAMES = frozenset(
    {".bashrc", ".bash_profile", ".profile", ".zshrc", ".mcp.json"}
)
_DEFERRED_EXEC_PATHS = frozenset(
    {".vscode/tasks.json", ".vscode/settings.json"}
)
_DEFERRED_EXEC_PREFIXES = (".git/hooks/", ".github/workflows/")


class WorkspaceBridge:
    """Safely imports, diffs, and human-approved-exports a project folder."""

    def __init__(self, max_file_bytes: int = 262_144) -> None:
        self._max_file_bytes = max_file_bytes
        self._root: Path | None = None
        self._baseline: dict[str, str] = {}

    @staticmethod
    def _is_deferred_exec(rel_path: Path) -> bool:
        posix = rel_path.as_posix().lower()
        name = rel_path.name.lower()
        if name in _DEFERRED_EXEC_NAMES or posix in _DEFERRED_EXEC_PATHS:
            return True
        return any(posix.startswith(prefix) for prefix in _DEFERRED_EXEC_PREFIXES)

    def _is_blocked(self, rel_path: Path) -> bool:
        if self._is_deferred_exec(rel_path):
            return True
        for part in rel_path.parts:
            if part in _IGNORED_DIRS or part.lower().startswith(".aider"):
                return True
        name = rel_path.name.lower()
        if name in _SENSITIVE_NAMES or name.startswith(".env."):
            return True
        if rel_path.suffix.lower() in _SENSITIVE_SUFFIXES:
            return True
        return False

    def import_dir(
        self,
        root_dir: str,
        fs: SynFS,
        max_preview: int = 20,
    ) -> dict[str, Any]:
        """Import allowed UTF-8 text files from `root_dir` into SynFS."""
        if not isinstance(root_dir, str) or not root_dir.strip():
            raise ValueError("BRIDGE_IMPORT requires a non-empty 'root_dir'.")

        root = Path(root_dir).expanduser().resolve()
        if not root.exists() or not root.is_dir():
            raise ValueError(f"Directory does not exist: {root}")

        imported: list[str] = []
        skipped: list[str] = []
        baseline: dict[str, str] = {}

        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            try:
                resolved = path.resolve()
                resolved.relative_to(root)
            except ValueError:
                skipped.append(str(path))
                continue

            rel = path.relative_to(root)
            if self._is_blocked(rel):
                skipped.append(rel.as_posix())
                continue

            if path.stat().st_size > self._max_file_bytes:
                skipped.append(rel.as_posix())
                continue

            try:
                content = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                skipped.append(rel.as_posix())
                continue

            vpath = "/" + rel.as_posix()
            fs.write(vpath, content)
            baseline[vpath] = content
            imported.append(vpath)

        limit = max(0, int(max_preview))
        self._root = root
        self._baseline = copy.deepcopy(baseline)
        return {
            "root": str(root),
            "imported_count": len(imported),
            "skipped_count": len(skipped),
            "imported": imported[:limit],
            "skipped": skipped[:limit],
            "imported_truncated": len(imported) > limit,
            "skipped_truncated": len(skipped) > limit,
        }

    def diff(self, fs: SynFS) -> dict[str, Any]:
        """Return unified diffs between imported baseline and current SynFS."""
        if self._root is None:
            raise ValueError("No project imported yet. Call BRIDGE_IMPORT first.")

        current = fs.snapshot()
        all_paths = sorted(set(self._baseline.keys()) | set(current.keys()))
        changes: list[dict[str, str]] = []
        diff_chunks: list[str] = []

        for vpath in all_paths:
            old = self._baseline.get(vpath)
            new = current.get(vpath)
            if old == new:
                continue

            if old is None:
                status = "added"
            elif new is None:
                status = "deleted"
            else:
                status = "modified"

            changes.append({"path": vpath, "status": status})
            unified = "".join(
                difflib.unified_diff(
                    (old or "").splitlines(keepends=True),
                    (new or "").splitlines(keepends=True),
                    fromfile=f"a{vpath}",
                    tofile=f"b{vpath}",
                )
            )
            if unified:
                diff_chunks.append(unified)

        return {
            "root": str(self._root),
            "change_count": len(changes),
            "changes": changes,
            "unified_diff": "".join(diff_chunks),
        }

    def export(self, fs: SynFS, approve: bool = False) -> dict[str, Any]:
        """Write SynFS changes back to disk only when `approve=True`."""
        if self._root is None:
            raise ValueError("No project imported yet. Call BRIDGE_IMPORT first.")
        if approve is not True:
            raise ValueError(
                "BRIDGE_EXPORT blocked: explicit approve=True is required."
            )

        current = fs.snapshot()
        all_paths = sorted(set(self._baseline.keys()) | set(current.keys()))
        written: list[str] = []
        deleted: list[str] = []

        for vpath in all_paths:
            old = self._baseline.get(vpath)
            new = current.get(vpath)
            if old == new:
                continue

            rel = Path(vpath.lstrip("/"))
            if self._is_deferred_exec(rel):
                raise ValueError(f"Refusing deferred-execution path: {vpath}")
            if self._is_blocked(rel):
                raise ValueError(f"Refusing to modify protected path: {vpath}")

            target = (self._root / rel).resolve()
            try:
                target.relative_to(self._root)
            except ValueError as exc:
                raise ValueError(f"Path escapes project root: {vpath}") from exc

            if new is None:
                if target.exists():
                    target.unlink()
                    deleted.append(vpath)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(new, encoding="utf-8")
                written.append(vpath)

        self._baseline = copy.deepcopy(current)
        return {
            "root": str(self._root),
            "written": written,
            "deleted": deleted,
        }
