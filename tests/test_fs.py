"""Unit tests for SynFS virtual filesystem."""

from __future__ import annotations

import unittest

from syn.fs import (
    InvalidPathError,
    SynFS,
    VirtualFileNotFoundError,
)


class TestSynFS(unittest.TestCase):
    """Test suite for isolated SynFS operations."""

    def test_write_and_read(self) -> None:
        fs = SynFS()
        meta = fs.write("/src/app.py", "print('ok')\n")
        self.assertEqual(meta["path"], "/src/app.py")
        self.assertEqual(meta["size"], len("print('ok')\n"))
        self.assertEqual(fs.read("/src/app.py"), "print('ok')\n")
        self.assertTrue(fs.exists("/src/app.py"))

    def test_delete_file(self) -> None:
        fs = SynFS({"/tmp/a.txt": "hello"})
        result = fs.delete("/tmp/a.txt")
        self.assertEqual(result, {"path": "/tmp/a.txt", "deleted": True})
        self.assertFalse(fs.exists("/tmp/a.txt"))

    def test_list_files_and_prefix(self) -> None:
        fs = SynFS(
            {
                "/src/a.py": "a",
                "/src/sub/b.py": "b",
                "/docs/readme.md": "doc",
            }
        )
        self.assertEqual(
            fs.list_files("/"),
            ["/docs/readme.md", "/src/a.py", "/src/sub/b.py"],
        )
        self.assertEqual(fs.list_files("/src"), ["/src/a.py", "/src/sub/b.py"])
        self.assertEqual(fs.list_files("/none"), [])

    def test_read_missing_raises(self) -> None:
        fs = SynFS()
        with self.assertRaises(VirtualFileNotFoundError):
            fs.read("/missing.py")

    def test_delete_missing_raises(self) -> None:
        fs = SynFS()
        with self.assertRaises(VirtualFileNotFoundError):
            fs.delete("/missing.py")

    def test_invalid_paths_rejected(self) -> None:
        fs = SynFS()
        bad_paths = [
            "",
            "relative/path.py",
            "/src/../etc/passwd",
            "/bad\\slash.py",
            "/null\x00byte.py",
        ]
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(InvalidPathError):
                    fs.write(bad, "x")
        with self.assertRaises(InvalidPathError):
            fs.write("/", "root")

    def test_snapshot_and_restore_isolation(self) -> None:
        fs = SynFS({"/a.txt": "v1"})
        snap = fs.snapshot()
        fs.write("/a.txt", "v2")
        fs.write("/b.txt", "new")
        self.assertEqual(snap, {"/a.txt": "v1"})

        fs.restore(snap)
        self.assertEqual(fs.read("/a.txt"), "v1")
        self.assertFalse(fs.exists("/b.txt"))


if __name__ == "__main__":
    unittest.main()
