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


if __name__ == "__main__":
    unittest.main()
