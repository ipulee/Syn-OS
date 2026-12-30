"""Unit tests for the pure-Python MCP stdio server."""

from __future__ import annotations

import io
import json
import unittest

import syn
from syn.kernel import SynKernel
from syn.mcp import MCP_PROTOCOL_VERSION, MCPServer


class TestMCPServer(unittest.TestCase):
    """Test suite for JSON-RPC 2.0 MCP protocol handling."""

    def test_initialize_and_notification(self) -> None:
        server = MCPServer(SynKernel())
        reply = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertIsNotNone(reply)
        self.assertEqual(reply["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertEqual(reply["result"]["serverInfo"]["name"], "syn-os")
        self.assertEqual(reply["result"]["serverInfo"]["version"], syn.__version__)

        notif = server.handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        self.assertIsNone(notif)

    def test_tools_list_exposes_kernel_syscalls(self) -> None:
        kernel = SynKernel()
        server = MCPServer(kernel)
        reply = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [tool["name"] for tool in reply["result"]["tools"]]
        self.assertEqual(names, kernel.list_syscalls())
        self.assertIn("MEM_QUERY", names)
        self.assertIn("AUTOMATA_RUN", names)

    def test_tools_call_executes_syscall_and_reports_errors(self) -> None:
        server = MCPServer(SynKernel())
        ok_reply = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "FS_WRITE",
                    "arguments": {"path": "/mcp.txt", "content": "connected"},
                },
            }
        )
        self.assertFalse(ok_reply["result"]["isError"])
        payload = json.loads(ok_reply["result"]["content"][0]["text"])
        self.assertTrue(payload["ok"])

        err_reply = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "BASH", "arguments": {"cmd": "ls"}},
            }
        )
        self.assertTrue(err_reply["result"]["isError"])

    def test_unknown_method_and_parse_error(self) -> None:
        server = MCPServer(SynKernel())
        inp = io.StringIO(
            "not-json\n"
            '{"jsonrpc":"2.0","id":9,"method":"unknown/op"}\n'
        )
        out = io.StringIO()
        code = server.serve_stdio(input_stream=inp, output_stream=out)
        self.assertEqual(code, 0)

        lines = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
