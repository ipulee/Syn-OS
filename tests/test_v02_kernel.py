"""Integration tests for syn-os v0.2 CAS-FS and branching syscalls."""

from __future__ import annotations

import unittest

from syn.kernel import SynKernel
from syn.types import ErrorCode


class TestSynKernelV02(unittest.TestCase):
    """Test suite for v0.2 semantic inode and branch syscalls."""

    def test_cas_syscalls_roundtrip_and_history(self) -> None:
        kernel = SynKernel()

        r1 = kernel.syscall(
            "CAS_PUT",
            {
                "intent": "hash password safely",
                "content": "def h(p): return p\n",
                "tags": ["auth", "hash"],
            },
        )
        self.assertTrue(r1.ok)
        inode = r1.data["inode_id"]

        r2 = kernel.syscall(
            "CAS_PUT",
            {
                "intent": "hash password with salt",
                "content": "def h(p, s): return p + s\n",
                "tags": ["auth", "salt"],
                "inode_id": inode,
            },
        )
        self.assertTrue(r2.ok)

        found = kernel.syscall("CAS_SEARCH", {"query": "salt"})
        self.assertTrue(found.ok)
        self.assertEqual(len(found.data["matches"]), 1)

        latest = kernel.syscall("CAS_GET", {"inode_id": inode})
        self.assertTrue(latest.ok)
        self.assertIn("p + s", latest.data["content"])

        hist = kernel.syscall("CAS_HISTORY", {"inode_id": inode})
        self.assertTrue(hist.ok)
        self.assertEqual(len(hist.data["revisions"]), 2)

    def test_branch_syscalls_parallel_experiment_and_merge(self) -> None:
        kernel = SynKernel({"/app.py": "v0\n"})

        self.assertTrue(kernel.syscall("BRANCH_CREATE", {"name": "exp/a"}).ok)
        self.assertTrue(kernel.syscall("BRANCH_CREATE", {"name": "exp/b"}).ok)

        kernel.syscall("BRANCH_CHECKOUT", {"name": "exp/a"})
        kernel.syscall("FS_WRITE", {"path": "/app.py", "content": "winner\n"})

        kernel.syscall("BRANCH_CHECKOUT", {"name": "exp/b"})
        kernel.syscall("FS_WRITE", {"path": "/app.py", "content": "loser\n"})

        kernel.syscall("BRANCH_CHECKOUT", {"name": "main"})
        self.assertTrue(
            kernel.syscall(
                "BRANCH_MERGE", {"source": "exp/a", "target": "main"}
            ).ok
        )
        self.assertTrue(kernel.syscall("BRANCH_PRUNE", {"name": "exp/b"}).ok)

        final_file = kernel.syscall("FS_READ", {"path": "/app.py"})
        self.assertEqual(final_file.data["content"], "winner\n")

        listed = kernel.syscall("BRANCH_LIST")
        self.assertEqual(listed.data["branches"], ["exp/a", "main"])

    def test_branch_prune_main_returns_fork_error(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall("BRANCH_PRUNE", {"name": "main"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.FORK_ERROR.value)

    def test_cas_missing_returns_not_found(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall("CAS_GET", {"rev_id": 404})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.NOT_FOUND.value)


if __name__ == "__main__":
    unittest.main()
