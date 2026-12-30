"""Multi-branch time-travel engine for speculative agent reasoning."""

from __future__ import annotations

import copy
from typing import Any

from syn.fork import ForkError
from syn.fs import SynFS


class BranchManager:
    """Manages named workspace branches for parallel speculative experiments."""

    DEFAULT_BRANCH = "main"

    def __init__(self) -> None:
        self._current: str = self.DEFAULT_BRANCH
        self._branches: dict[str, dict[str, str]] = {self.DEFAULT_BRANCH: {}}

    @property
    def current_branch(self) -> str:
        """Return the name of the currently active branch."""
        return self._current

    def list_branches(self) -> list[str]:
        """Return sorted names of all existing branches."""
        return sorted(self._branches.keys())

    def create_branch(
        self,
        name: str,
        fs: SynFS,
        from_branch: str | None = None,
    ) -> dict[str, Any]:
        """Create a new branch cloned from the active or specified branch."""
        clean_name = self._validate_name(name)
        if clean_name in self._branches:
            raise ForkError(f"Branch already exists: {clean_name}")

        # Sync active workspace state before cloning.
        self._branches[self._current] = fs.snapshot()

        source_name = (
            self._validate_name(from_branch)
            if from_branch is not None
            else self._current
        )
        if source_name not in self._branches:
            raise ForkError(f"Source branch not found: {source_name}")

        self._branches[clean_name] = copy.deepcopy(self._branches[source_name])
        return {
            "branch": clean_name,
            "from_branch": source_name,
            "current": self._current,
        }

    def checkout(self, name: str, fs: SynFS) -> dict[str, Any]:
        """Save current SynFS state and switch to the target branch."""
        clean_name = self._validate_name(name)
        if clean_name not in self._branches:
            raise ForkError(f"Branch not found: {clean_name}")

        self._branches[self._current] = fs.snapshot()
        self._current = clean_name
        fs.restore(self._branches[clean_name])
        return {"current": self._current}

    def merge(
        self,
        source_branch: str,
        target_branch: str,
        fs: SynFS,
    ) -> dict[str, Any]:
        """Merge source branch state into target branch."""
        src = self._validate_name(source_branch)
        dst = self._validate_name(target_branch)

        self._branches[self._current] = fs.snapshot()
        if src not in self._branches:
            raise ForkError(f"Source branch not found: {src}")
        if dst not in self._branches:
            raise ForkError(f"Target branch not found: {dst}")

        self._branches[dst] = copy.deepcopy(self._branches[src])
        if self._current == dst:
            fs.restore(self._branches[dst])

        return {
            "source": src,
            "target": dst,
            "current": self._current,
        }

    def prune(self, name: str) -> dict[str, Any]:
        """Delete an inactive non-main branch."""
        clean_name = self._validate_name(name)
        if clean_name == self.DEFAULT_BRANCH:
            raise ForkError("Cannot prune the default 'main' branch.")
        if clean_name == self._current:
            raise ForkError(f"Cannot prune active branch: {clean_name}")
        if clean_name not in self._branches:
            raise ForkError(f"Branch not found: {clean_name}")

        del self._branches[clean_name]
        return {"pruned": clean_name, "branches": self.list_branches()}

    @staticmethod
    def _validate_name(name: str) -> str:
        if not isinstance(name, str) or not name.strip():
            raise ForkError("Branch name must be a non-empty string.")
        return name.strip()
