"""Integration unit tests for SynKernel."""

from __future__ import annotations

import unittest

from syn.kernel import SynKernel
from syn.types import ErrorCode, SyscallRequest


class TestSynKernel(unittest.TestCase):
    """Test suite for SynKernel typed syscall boundary."""

    def test_fs_syscalls_roundtrip(self) -> None:
        kernel = SynKernel()

        res_write = kernel.syscall(
            "FS_WRITE",
            {"path": "/src/demo.py", "content": "x = 1\n"},
        )
        self.assertTrue(res_write.ok)

        res_read = kernel.syscall("FS_READ", {"path": "/src/demo.py"})
        self.assertTrue(res_read.ok)
        self.assertEqual(res_read.data["content"], "x = 1\n")

        res_list = kernel.syscall("FS_LIST", {"prefix": "/src"})
        self.assertTrue(res_list.ok)
        self.assertEqual(res_list.data["files"], ["/src/demo.py"])

        res_del = kernel.syscall("FS_DELETE", {"path": "/src/demo.py"})
        self.assertTrue(res_del.ok)
        self.assertTrue(res_del.data["deleted"])

    def test_transactional_fork_rollback_and_commit(self) -> None:
        kernel = SynKernel({"/app.py": "stable\n"})

        res_fork = kernel.syscall("SYS_FORK", {"label": "experiment"})
        self.assertTrue(res_fork.ok)
        self.assertEqual(res_fork.data["depth"], 1)

        kernel.syscall("FS_WRITE", {"path": "/app.py", "content": "broken\n"})
        res_rollback = kernel.syscall("SYS_ROLLBACK")
        self.assertTrue(res_rollback.ok)
        self.assertEqual(res_rollback.data["depth"], 0)

        res_read = kernel.syscall("FS_READ", {"path": "/app.py"})
        self.assertEqual(res_read.data["content"], "stable\n")

        kernel.syscall("SYS_FORK", {"label": "good"})
        kernel.syscall("FS_WRITE", {"path": "/app.py", "content": "upgraded\n"})
        res_commit = kernel.syscall("SYS_COMMIT")
        self.assertTrue(res_commit.ok)

        res_after = kernel.syscall("FS_READ", {"path": "/app.py"})
        self.assertEqual(res_after.data["content"], "upgraded\n")

    def test_mem_query_finds_class_and_function(self) -> None:
        source = (
            "class User:\n"
            "    def login(self):\n"
            "        return True\n\n"
            "def helper():\n"
            "    return 1\n"
        )
        kernel = SynKernel({"/src/user.py": source})

        res_class = kernel.syscall("MEM_QUERY", {"type": "class", "name": "User"})
        self.assertTrue(res_class.ok)
        self.assertEqual(len(res_class.data["matches"]), 1)
        self.assertEqual(res_class.data["matches"][0]["line"], 1)

        res_fn = kernel.syscall("MEM_QUERY", {"type": "function"})
        self.assertTrue(res_fn.ok)
        names = [item["name"] for item in res_fn.data["matches"]]
        self.assertEqual(names, ["login", "helper"])

    def test_mem_query_handles_syntax_error_gracefully(self) -> None:
        kernel = SynKernel({"/bad.py": "def broken(:\n"})
        res = kernel.syscall("MEM_QUERY", {"path": "/bad.py"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.SYNTAX_ERROR.value)

    def test_unknown_or_bash_syscall_rejected(self) -> None:
        kernel = SynKernel()
        for banned in ("BASH", "SHELL", "EXEC", "RUN_CMD"):
            with self.subTest(banned=banned):
                res = kernel.syscall(banned, {"cmd": "rm -rf /"})
                self.assertFalse(res.ok)
                self.assertEqual(res.error.code, ErrorCode.UNKNOWN_SYSCALL.value)

    def test_invalid_path_returns_structured_error(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall("FS_READ", {"path": "/../etc/passwd"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.INVALID_PATH.value)

    def test_missing_file_returns_not_found(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall("FS_READ", {"path": "/missing.py"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.NOT_FOUND.value)

    def test_request_from_dict_and_invalid_payload(self) -> None:
        kernel = SynKernel()
        req = SyscallRequest(name="FS_LIST", args={"prefix": "/"})
        self.assertTrue(kernel.syscall(req).ok)
        self.assertTrue(kernel.syscall({"name": "FS_LIST", "args": {}}).ok)

        bad_res = kernel.syscall({"name": ""})
        self.assertFalse(bad_res.ok)
        self.assertEqual(bad_res.error.code, ErrorCode.INVALID_ARGS.value)


if __name__ == "__main__":
    unittest.main()
