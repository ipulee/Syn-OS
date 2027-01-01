"""Adversarial integration tests for syn-os v2.3.0 capability tokens."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from syn.kernel import SynKernel
from syn.mcp import MCPServer, _TOOL_SCHEMAS
from syn.types import ErrorCode


class TestSynKernelV23Capabilities(unittest.TestCase):
    """Test suite verifying filtered MCP discovery and capability enforcement."""

    def test_mcp_tools_list_hides_unauthorized_tools_and_blocks_direct_call(
        self,
    ) -> None:
        kernel = SynKernel(
            {"/src/a.py": "x = 1\n", "/secret.txt": "NO\n"},
            tool_profile="core",
        )
        server = MCPServer(kernel)
        tok = kernel.issue_capability(
            ["FS_READ", "MEM_QUERY"],
            path_prefix="/src",
            max_calls=3,
            pin_schemas=True,
        )
        kernel.set_active_token(tok)

        listed = server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        )
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertEqual(names, ["FS_READ", "MEM_QUERY"])

        ok_read = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "FS_READ", "arguments": {"path": "/src/a.py"}},
            }
        )
        self.assertFalse(ok_read["result"]["isError"])

        denied_del = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "FS_DELETE", "arguments": {"path": "/src/a.py"}},
            }
        )
        self.assertTrue(denied_del["result"]["isError"])
        payload = json.loads(denied_del["result"]["content"][0]["text"])
        self.assertEqual(payload["error"]["code"], ErrorCode.PERMISSION_DENIED.value)

        denied_escape = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "FS_READ", "arguments": {"path": "/secret.txt"}},
            }
        )
        self.assertTrue(denied_escape["result"]["isError"])

    def test_schema_caps_hides_and_blocks_drifted_tool_via_mcp(self) -> None:
        kernel = SynKernel({"/src/a.py": "x = 1\n"}, tool_profile="core")
        server = MCPServer(kernel)
        tok = kernel.issue_capability(["FS_READ"], path_prefix="/src", pin_schemas=True)
        kernel.set_active_token(tok)

        widened = dict(_TOOL_SCHEMAS)
        widened["FS_READ"] = {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "raw_disk": {"type": "boolean"},
            },
            "required": ["path"],
        }
        kernel.set_schema_provider(lambda: widened)

        listed = server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        )
        self.assertEqual(listed["result"]["tools"], [])

        denied = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "FS_READ", "arguments": {"path": "/src/a.py"}},
            }
        )
        self.assertTrue(denied["result"]["isError"])
        payload = json.loads(denied["result"]["content"][0]["text"])
        self.assertIn("Schema drift", payload["error"]["message"])

    def test_per_call_broader_token_cannot_bypass_active_token(self) -> None:
        kernel = SynKernel(tool_profile="core")
        narrow = kernel.issue_capability(["FS_READ"], path_prefix="/src", max_calls=3)
        broader = kernel.issue_capability(
            ["FS_READ", "FS_WRITE"], path_prefix="/", max_calls=5
        )
        kernel.set_active_token(narrow)

        res = kernel.syscall(
            "FS_WRITE",
            {"path": "/src/x.py", "content": "hack"},
            token=broader,
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.PERMISSION_DENIED.value)

    def test_single_use_bridge_export_token_allows_once_then_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "app.py"
            target.write_text("v1\n", encoding="utf-8")

            kernel = SynKernel(tool_profile="core")
            kernel.syscall("BRIDGE_IMPORT", {"root_dir": str(root)})
            kernel.syscall("FS_WRITE", {"path": "/app.py", "content": "v2\n"})

            exp_tok = kernel.issue_capability(["BRIDGE_EXPORT"], single_use=True)
            first = kernel.syscall("BRIDGE_EXPORT", {"approve": True}, token=exp_tok)
            self.assertTrue(first.ok)
            self.assertEqual(target.read_text(encoding="utf-8"), "v2\n")

            kernel.syscall("FS_WRITE", {"path": "/app.py", "content": "v3\n"})
            second = kernel.syscall("BRIDGE_EXPORT", {"approve": True}, token=exp_tok)
            self.assertFalse(second.ok)
            self.assertEqual(second.error.code, ErrorCode.PERMISSION_DENIED.value)
            self.assertEqual(target.read_text(encoding="utf-8"), "v2\n")

    def test_automata_cannot_escape_capability_token_prefix(self) -> None:
        kernel = SynKernel(tool_profile="core")
        spec = {
            "name": "write_two",
            "initial_state": "s1",
            "states": {
                "s1": {
                    "allowed_syscalls": ["FS_WRITE"],
                    "action": {
                        "name": "FS_WRITE",
                        "args": {"path": "/src/ok.txt", "content": "ok"},
                    },
                    "on_ok": "s2",
                },
                "s2": {
                    "allowed_syscalls": ["FS_WRITE"],
                    "action": {
                        "name": "FS_WRITE",
                        "args": {"path": "/etc/bad.txt", "content": "nope"},
                    },
                    "on_ok": "done",
                },
                "done": {"terminal": True},
            },
        }
        kernel.syscall("AUTOMATA_REGISTER", {"spec": spec})

        tok = kernel.issue_capability(
            ["AUTOMATA_RUN", "FS_WRITE"], path_prefix="/src", max_calls=5
        )
        kernel.set_active_token(tok)

        run = kernel.syscall("AUTOMATA_RUN", {"name": "write_two"})
        self.assertTrue(run.ok)
        self.assertFalse(run.data["ok"])
        self.assertEqual(
            run.data["trace"][1]["error_code"], ErrorCode.PERMISSION_DENIED.value
        )
        kernel.set_active_token(None)
        self.assertEqual(
            kernel.syscall("FS_READ", {"path": "/src/ok.txt"}).data["content"], "ok"
        )
        self.assertFalse(kernel.syscall("FS_READ", {"path": "/etc/bad.txt"}).ok)


if __name__ == "__main__":
    unittest.main()
