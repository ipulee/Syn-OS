"""Unit tests for BranchManager parallel speculative branches."""

from __future__ import annotations

import unittest

from syn.branch import BranchManager
from syn.fork import ForkError
from syn.fs import SynFS


class TestBranchManager(unittest.TestCase):
    """Test suite for creating, switching, merging, and pruning branches."""

    def test_create_checkout_isolates_branches(self) -> None:
        fs = SynFS({"/app.py": "base\n"})
        bm = BranchManager()

        bm.create_branch("thought/a", fs)
        bm.create_branch("thought/b", fs)

        bm.checkout("thought/a", fs)
        fs.write("/app.py", "approach A\n")

        bm.checkout("thought/b", fs)
        self.assertEqual(fs.read("/app.py"), "base\n")
        fs.write("/app.py", "approach B\n")

        bm.checkout("main", fs)
        self.assertEqual(fs.read("/app.py"), "base\n")

    def test_merge_winner_into_main(self) -> None:
        fs = SynFS({"/app.py": "base\n"})
        bm = BranchManager()

        bm.create_branch("thought/win", fs)
        bm.checkout("thought/win", fs)
        fs.write("/app.py", "winner\n")

        bm.checkout("main", fs)
        bm.merge("thought/win", "main", fs)
        self.assertEqual(fs.read("/app.py"), "winner\n")

    def test_prune_loser_branch(self) -> None:
        fs = SynFS()
        bm = BranchManager()
        bm.create_branch("thought/lose", fs)
        result = bm.prune("thought/lose")
        self.assertEqual(result["pruned"], "thought/lose")
        self.assertEqual(bm.list_branches(), ["main"])

    def test_cannot_prune_main_or_active_branch(self) -> None:
        fs = SynFS()
        bm = BranchManager()
        bm.create_branch("thought/active", fs)
        bm.checkout("thought/active", fs)

        with self.assertRaises(ForkError):
            bm.prune("main")
        with self.assertRaises(ForkError):
            bm.prune("thought/active")

    def test_missing_branch_raises(self) -> None:
        fs = SynFS()
        bm = BranchManager()
        with self.assertRaises(ForkError):
            bm.checkout("ghost", fs)
        with self.assertRaises(ForkError):
            bm.merge("ghost", "main", fs)


if __name__ == "__main__":
    unittest.main()
