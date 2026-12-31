"""Integration tests for syn-os v2.0.0 core profile and rich MEM_QUERY."""

from __future__ import annotations

import unittest

from syn.kernel import CORE_SYSCALLS, SynKernel
from syn.types import ErrorCode


class TestSynKernelV20(unittest.TestCase):
    """Test suite for v2.0.0 focused profile and AST signature extraction."""

    def test_mem_query_returns_args_doc_and_parent(self) -> None:
        source = (
            'class Auth:\n'
            '    """Handles session checks."""\n'
            '    def verify(self, token, strict=True):\n'
            '        """Validate a user token."""\n'
            '        return bool(token) and strict\n'
        )
        kernel = SynKernel({"/auth.py": source})
        res = kernel.syscall("MEM_QUERY", {"type": "function", "name": "verify"})
        self.assertTrue(res.ok)
        match = res.data["matches"][0]
        self.assertEqual(match["parent"], "Auth")
        self.assertEqual(match["args"], ["self", "token", "strict"])
        self.assertEqual(match["doc"], "Validate a user token.")

    def test_core_profile_restricts_syscalls(self) -> None:
        kernel = SynKernel(tool_profile="core")
        listed = kernel.list_syscalls()
        self.assertEqual(set(listed), CORE_SYSCALLS)
        self.assertNotIn("HDC_BIND", listed)
        self.assertNotIn("GENOME_FEEDBACK", listed)

        blocked = kernel.syscall("HDC_STATS")
        self.assertFalse(blocked.ok)
        self.assertEqual(blocked.error.code, ErrorCode.UNKNOWN_SYSCALL.value)

        allowed = kernel.syscall("FS_LIST")
        self.assertTrue(allowed.ok)

    def test_mem_query_compact_and_pagination(self) -> None:
        source = (
            "def f1(a):\n    '''First.'''\n    return a\n"
            "def f2(b):\n    '''Second.'''\n    return b\n"
            "def f3(c):\n    '''Third.'''\n    return c\n"
        )
        kernel = SynKernel({"/mods.py": source}, tool_profile="core")

        page1 = kernel.syscall(
            "MEM_QUERY",
            {"type": "function", "limit": 2, "offset": 0, "compact": True},
        )
        self.assertTrue(page1.ok)
        self.assertEqual(page1.data["total_matches"], 3)
        self.assertTrue(page1.data["truncated"])
        self.assertEqual([m["name"] for m in page1.data["matches"]], ["f1", "f2"])
        self.assertNotIn("doc", page1.data["matches"][0])
        self.assertNotIn("args", page1.data["matches"][0])

        page2 = kernel.syscall(
            "MEM_QUERY",
            {"type": "function", "limit": 2, "offset": 2, "compact": True},
        )
        self.assertTrue(page2.ok)
        self.assertFalse(page2.data["truncated"])
        self.assertEqual([m["name"] for m in page2.data["matches"]], ["f3"])

    def test_mem_query_cache_invalidates_on_write_and_rollback(self) -> None:
        kernel = SynKernel({"/app.py": "def alpha():\n    return 1\n"}, tool_profile="core")

        first = kernel.syscall("MEM_QUERY", {"type": "function"})
        self.assertEqual([m["name"] for m in first.data["matches"]], ["alpha"])

        kernel.syscall("SYS_FORK", {"label": "edit"})
        kernel.syscall("FS_WRITE", {"path": "/app.py", "content": "def beta():\n    return 2\n"})
        edited = kernel.syscall("MEM_QUERY", {"type": "function"})
        self.assertEqual([m["name"] for m in edited.data["matches"]], ["beta"])

        kernel.syscall("SYS_ROLLBACK")
        restored = kernel.syscall("MEM_QUERY", {"type": "function"})
        self.assertEqual([m["name"] for m in restored.data["matches"]], ["alpha"])

    def test_mem_query_rejects_invalid_pagination_args(self) -> None:
        kernel = SynKernel(tool_profile="core")
        for bad_args in (
            {"limit": 0},
            {"limit": True},
            {"offset": -1},
            {"compact": "yes"},
        ):
            res = kernel.syscall("MEM_QUERY", bad_args)
            self.assertFalse(res.ok)
            self.assertEqual(res.error.code, ErrorCode.INVALID_ARGS.value)


if __name__ == "__main__":
    unittest.main()
