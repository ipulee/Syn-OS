"""Unit tests for WorkspaceBridge safe import, diff, and export."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from syn.bridge import WorkspaceBridge
from syn.fs import SynFS


class TestWorkspaceBridge(unittest.TestCase):
    """Test suite for shadow-workspace import/diff/export safety."""

    def test_import_skips_sensitive_and_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('hi')\n", encoding="utf-8")
            (root / ".env").write_text("SECRET=123\n", encoding="utf-8")
            (root / "key.pem").write_text("PRIVATE\n", encoding="utf-8")
            (root / "big.txt").write_text("x" * 200, encoding="utf-8")

            fs = SynFS()
            bridge = WorkspaceBridge(max_file_bytes=100)
            res = bridge.import_dir(str(root), fs)

            self.assertEqual(res["imported"], ["/app.py"])
            self.assertIn(".env", res["skipped"])
            self.assertIn("key.pem", res["skipped"])
            self.assertIn("big.txt", res["skipped"])
            self.assertTrue(fs.exists("/app.py"))
            self.assertFalse(fs.exists("/.env"))

    def test_diff_shows_unified_changes_without_touching_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app.py"
            app.write_text("x = 1\n", encoding="utf-8")

            fs = SynFS()
            bridge = WorkspaceBridge()
            bridge.import_dir(str(root), fs)
            fs.write("/app.py", "x = 2\n")
            fs.write("/new.py", "y = 3\n")

            rep = bridge.diff(fs)
            self.assertEqual(rep["change_count"], 2)
            self.assertIn("-x = 1", rep["unified_diff"])
            self.assertIn("+x = 2", rep["unified_diff"])
            # Real file remains unchanged until explicit approved export.
            self.assertEqual(app.read_text(encoding="utf-8"), "x = 1\n")

    def test_export_requires_explicit_approve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("v1\n", encoding="utf-8")

            fs = SynFS()
            bridge = WorkspaceBridge()
            bridge.import_dir(str(root), fs)
            fs.write("/app.py", "v2\n")

            with self.assertRaises(ValueError):
                bridge.export(fs, approve=False)
            self.assertEqual((root / "app.py").read_text(encoding="utf-8"), "v1\n")

    def test_export_writes_only_approved_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("v1\n", encoding="utf-8")
            (root / "old.py").write_text("bye\n", encoding="utf-8")

            fs = SynFS()
            bridge = WorkspaceBridge()
            bridge.import_dir(str(root), fs)
            fs.write("/app.py", "v2\n")
            fs.delete("/old.py")

            res = bridge.export(fs, approve=True)
            self.assertEqual(res["written"], ["/app.py"])
            self.assertEqual(res["deleted"], ["/old.py"])
            self.assertEqual((root / "app.py").read_text(encoding="utf-8"), "v2\n")
            self.assertFalse((root / "old.py").exists())

    def test_export_blocks_deferred_execution_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("ok\n", encoding="utf-8")

            fs = SynFS()
            bridge = WorkspaceBridge()
            bridge.import_dir(str(root), fs)

            dangerous_paths = [
                "/.github/workflows/evil.yml",
                "/.git/hooks/pre-commit",
                "/.bashrc",
                "/.vscode/tasks.json",
                "/.mcp.json",
            ]
            for dpath in dangerous_paths:
                with self.subTest(dpath=dpath):
                    fs.write(dpath, "evil\n")
                    with self.assertRaises(ValueError):
                        bridge.export(fs, approve=True)
                    fs.delete(dpath)

    def test_import_caps_preview_lists_to_save_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(5):
                (root / f"f{idx}.py").write_text(f"x={idx}\n", encoding="utf-8")

            fs = SynFS()
            bridge = WorkspaceBridge()
            res = bridge.import_dir(str(root), fs, max_preview=2)
            self.assertEqual(res["imported_count"], 5)
            self.assertEqual(len(res["imported"]), 2)
            self.assertTrue(res["imported_truncated"])


if __name__ == "__main__":
    unittest.main()
