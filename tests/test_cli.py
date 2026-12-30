"""Unit tests for the syn-os CLI and JSON-line REPL."""

from __future__ import annotations

import io
import json
import unittest

import syn
from syn.__main__ import run_cli


class TestSynCLI(unittest.TestCase):
    """Test suite for `python3 -m syn` entrypoints."""

    def test_version_flag(self) -> None:
        out = io.StringIO()
        code = run_cli(["--version"], output_stream=out)
        self.assertEqual(code, 0)
        self.assertIn(f"syn-os {syn.__version__}", out.getvalue())

    def test_list_flag(self) -> None:
        out = io.StringIO()
        code = run_cli(["--list"], output_stream=out)
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertIn("FS_READ", data["syscalls"])
        self.assertIn("MEM_QUERY", data["syscalls"])
        self.assertIn("VM_RUN", data["syscalls"])

    def test_single_call_json_flag(self) -> None:
        out = io.StringIO()
        payload = json.dumps({"name": "FS_LIST", "args": {}})
        code = run_cli(["--call", payload], output_stream=out)
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["data"]["files"], [])

    def test_repl_processes_lines_and_handles_bad_json(self) -> None:
        inp = io.StringIO(
            '{"name": "FS_WRITE", "args": {"path": "/a.txt", "content": "hi"}}\n'
            'not-json\n'
            '{"name": "FS_READ", "args": {"path": "/a.txt"}}\n'
            'quit\n'
        )
        out = io.StringIO()
        code = run_cli([], input_stream=inp, output_stream=out)
        self.assertEqual(code, 0)

        lines = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0]["ok"])
        self.assertFalse(lines[1]["ok"])
        self.assertEqual(lines[1]["error"]["code"], "INVALID_ARGS")
        self.assertTrue(lines[2]["ok"])
        self.assertEqual(lines[2]["data"]["content"], "hi")


if __name__ == "__main__":
    unittest.main()
