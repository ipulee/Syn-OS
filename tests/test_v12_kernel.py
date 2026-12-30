"""Integration tests for syn-os v1.2 WorkspaceBridge syscalls."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from syn.kernel import SynKernel
from syn.types import ErrorCode


class TestSynKernelV12(unittest.TestCase):
    """Test suite for safe shadow-workspace import, diff, and export."""

    def test_bridge_import_diff_export_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "hello.py"
            target.write_text("msg = 'old'\n", encoding="utf-8")

            kernel = SynKernel()
            imp = kernel.syscall("BRIDGE_IMPORT", {"root_dir": str(root)})
            self.assertTrue(imp.ok)
            self.assertEqual(imp.data["imported"], ["/hello.py"])

            kernel.syscall(
                "FS_WRITE",
                {"path": "/hello.py", "content": "msg = 'new'\n"},
            )
            diff = kernel.syscall("BRIDGE_DIFF")
            self.assertTrue(diff.ok)
            self.assertEqual(diff.data["change_count"], 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "msg = 'old'\n")

            exp = kernel.syscall("BRIDGE_EXPORT", {"approve": True})
            self.assertTrue(exp.ok)
            self.assertEqual(target.read_text(encoding="utf-8"), "msg = 'new'\n")

    def test_bridge_export_without_approve_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("safe\n", encoding="utf-8")

            kernel = SynKernel()
            kernel.syscall("BRIDGE_IMPORT", {"root_dir": str(root)})
            kernel.syscall("FS_WRITE", {"path": "/a.txt", "content": "changed\n"})

            denied = kernel.syscall("BRIDGE_EXPORT", {"approve": False})
            self.assertFalse(denied.ok)
            self.assertEqual(denied.error.code, ErrorCode.INVALID_ARGS.value)


if __name__ == "__main__":
    unittest.main()
