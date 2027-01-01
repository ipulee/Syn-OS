"""Pure-Python MCP (Model Context Protocol) stdio server for syn-os.

Speaks JSON-RPC 2.0 over stdin/stdout so MCP clients (Claude Desktop,
Claude Code, Antigravity, etc.) can invoke typed SynKernel syscalls directly
without raw Bash/shell access.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

import syn
from syn.kernel import SynKernel

MCP_PROTOCOL_VERSION = "2024-11-05"

_TOOL_DESCRIPTIONS: dict[str, str] = {
    "FS_WRITE": "Write text content to an isolated virtual file path in SynFS.",
    "FS_READ": "Read text content from an isolated virtual file path in SynFS.",
    "FS_DELETE": "Delete a virtual file path from SynFS.",
    "FS_LIST": "List virtual file paths under an optional prefix in SynFS.",
    "SYS_FORK": "Create a transactional shadow frame snapshot before editing.",
    "SYS_COMMIT": "Commit the active shadow frame so changes persist.",
    "SYS_ROLLBACK": "Discard changes and restore SynFS to the active shadow frame.",
    "MEM_QUERY": "Find Python classes/functions and line numbers using AST.",
    "CAS_PUT": "Store immutable content by intent and tags in SQLite CAS-FS.",
    "CAS_GET": "Fetch an immutable CAS-FS revision by rev_id or inode_id.",
    "CAS_SEARCH": "Search CAS-FS semantic inodes by intent, tags, or content.",
    "CAS_HISTORY": "List immutable revision history for a CAS-FS inode_id.",
    "BRANCH_CREATE": "Create a new speculative workspace branch.",
    "BRANCH_CHECKOUT": "Switch active workspace to a named branch.",
    "BRANCH_MERGE": "Merge source branch state into target branch.",
    "BRANCH_PRUNE": "Delete an inactive non-main branch.",
    "BRANCH_LIST": "List all workspace branches and the active branch.",
    "VM_RUN": "Execute bounded bytecode inside the sandboxed MicroVM.",
    "VM_VERIFY": "Statically verify a MicroVM program before execution.",
    "IMMUNE_STATUS": "Inspect anomaly score, incidents, and quarantine status.",
    "IPC_ENCODE": "Encode an agent signal into a 32-byte binary IPC hex frame.",
    "IPC_DECODE": "Decode and verify a 32-byte binary IPC hex frame.",
    "GENOME_FEEDBACK": "Update adaptive trait weights with user feedback.",
    "GENOME_PROFILE": "Return current adaptive trait profile.",
    "REPLAY_RECORD": "Record an event into the hippocampal replay buffer.",
    "REPLAY_RUN": "Reverse-replay buffered events and crystallize lessons.",
    "AUTOMATA_REGISTER": "Register a compiled 0-token FSM workflow spec.",
    "AUTOMATA_RUN": "Execute a registered 0-token FSM workflow.",
    "AUTOMATA_LIST": "List registered 0-token automata workflows.",
    "AUTOMATA_VERIFY": "Statically verify an AutomataEngine state graph for cycles, escalation, taint flow, and drift.",
    "HDC_BIND": "XOR-bind two 10,000-bit binary concept hypervectors.",
    "HDC_BUNDLE": "Majority-vote bundle concept hypervectors into a prototype.",
    "HDC_QUERY": "Find concepts most similar to a label in HDC memory.",
    "HDC_STATS": "Return HDC memory dimension, count, and byte estimate.",
    "QUEUE_PUSH": "Enqueue one atomic syscall task into ContinuationQueue.",
    "QUEUE_TICK": "Execute a single queued atomic task.",
    "QUEUE_STATUS": "Inspect pending and completed queue tasks.",
    "ANSI_PARSE": "Parse an ANSI text buffer into 2D button/field coordinates.",
    "BRIDGE_IMPORT": "Import allowed text files from a project folder into SynFS (skips secrets).",
    "BRIDGE_DIFF": "Show unified diffs between imported baseline and current SynFS.",
    "BRIDGE_EXPORT": "Export approved SynFS changes back to disk (requires approve=true).",
    "GUARD_SANITIZE": "Strip hidden ANSI escapes and invisible Unicode override chars.",
    "GUARD_SCAN": "Scan untrusted text for prompt-injection and exfiltration patterns.",
    "AUDIT_LOG": "Inspect recent append-only SQLite syscall audit records.",
    "PROVENANCE_STATUS": "Inspect active session taint and tainted virtual file provenance.",
}


_READ_ONLY_TOOLS = frozenset(
    {
        "FS_READ",
        "FS_LIST",
        "MEM_QUERY",
        "CAS_GET",
        "CAS_SEARCH",
        "CAS_HISTORY",
        "BRANCH_LIST",
        "VM_VERIFY",
        "IMMUNE_STATUS",
        "IPC_ENCODE",
        "IPC_DECODE",
        "GENOME_PROFILE",
        "AUTOMATA_LIST",
        "AUTOMATA_VERIFY",
        "HDC_QUERY",
        "HDC_STATS",
        "QUEUE_STATUS",
        "ANSI_PARSE",
        "BRIDGE_DIFF",
        "GUARD_SANITIZE",
        "GUARD_SCAN",
        "AUDIT_LOG",
        "PROVENANCE_STATUS",
    }
)

_DESTRUCTIVE_TOOLS = frozenset(
    {"FS_DELETE", "BRANCH_PRUNE", "SYS_ROLLBACK", "BRIDGE_EXPORT"}
)


def _schema(
    properties: dict[str, Any] | None = None,
    required: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties or {},
        "required": required or [],
        "additionalProperties": True,
    }


_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "FS_WRITE": _schema(
        {
            "path": {"type": "string"},
            "content": {"type": "string"},
            "source": {"type": "string", "default": "trusted"},
            "tainted": {"type": "boolean", "default": False},
            "derived_from": {"type": "array", "items": {"type": "string"}},
        },
        ["path", "content"],
    ),
    "FS_READ": _schema({"path": {"type": "string"}}, ["path"]),
    "FS_DELETE": _schema({"path": {"type": "string"}}, ["path"]),
    "FS_LIST": _schema({"prefix": {"type": "string", "default": "/"}}),
    "SYS_FORK": _schema({"label": {"type": "string", "default": "shadow"}}),
    "SYS_COMMIT": _schema(),
    "SYS_ROLLBACK": _schema(),
    "MEM_QUERY": _schema(
        {
            "type": {"type": "string", "enum": ["any", "class", "function"]},
            "name": {"type": "string"},
            "path": {"type": "string"},
            "limit": {"type": "integer"},
            "offset": {"type": "integer", "default": 0},
            "compact": {"type": "boolean", "default": False},
        }
    ),
    "CAS_PUT": _schema(
        {
            "intent": {"type": "string"},
            "content": {"type": "string"},
            "tags": {"type": "array", "items": {"type": "string"}},
            "branch": {"type": "string"},
            "inode_id": {"type": "string"},
        },
        ["intent", "content"],
    ),
    "CAS_GET": _schema(
        {
            "rev_id": {"type": "integer"},
            "inode_id": {"type": "string"},
            "branch": {"type": "string"},
        }
    ),
    "CAS_SEARCH": _schema(
        {"query": {"type": "string"}, "branch": {"type": "string"}},
        ["query"],
    ),
    "CAS_HISTORY": _schema(
        {"inode_id": {"type": "string"}, "branch": {"type": "string"}},
        ["inode_id"],
    ),
    "BRANCH_CREATE": _schema(
        {"name": {"type": "string"}, "from_branch": {"type": "string"}},
        ["name"],
    ),
    "BRANCH_CHECKOUT": _schema({"name": {"type": "string"}}, ["name"]),
    "BRANCH_MERGE": _schema(
        {"source": {"type": "string"}, "target": {"type": "string"}},
        ["source"],
    ),
    "BRANCH_PRUNE": _schema({"name": {"type": "string"}}, ["name"]),
    "BRANCH_LIST": _schema(),
    "VM_RUN": _schema(
        {
            "program": {"type": "array", "items": {"type": "object"}},
            "variables": {"type": "object"},
        },
        ["program"],
    ),
    "VM_VERIFY": _schema(
        {
            "program": {"type": "array", "items": {"type": "object"}},
            "variables": {"type": "object"},
            "bounds": {"type": "object"},
        },
        ["program"],
    ),
    "IMMUNE_STATUS": _schema(),
    "IPC_ENCODE": _schema(
        {
            "status": {"type": "integer"},
            "intent": {"type": "integer"},
            "pointer": {"type": "integer"},
            "tag": {"type": "string"},
        },
        ["status", "intent"],
    ),
    "IPC_DECODE": _schema({"frame_hex": {"type": "string"}}, ["frame_hex"]),
    "GENOME_FEEDBACK": _schema({"event": {"type": "string"}}, ["event"]),
    "GENOME_PROFILE": _schema(),
    "REPLAY_RECORD": _schema(
        {
            "event_type": {"type": "string"},
            "target": {"type": "string"},
            "outcome": {"type": "string"},
        },
        ["event_type", "target"],
    ),
    "REPLAY_RUN": _schema({"min_count": {"type": "integer", "default": 2}}),
    "AUTOMATA_REGISTER": _schema(
        {
            "spec": {"type": "object"},
            "verify": {"type": "boolean", "default": False},
        },
        ["spec"],
    ),
    "AUTOMATA_RUN": _schema(
        {
            "name": {"type": "string"},
            "verify": {"type": "boolean", "default": False},
        },
        ["name"],
    ),
    "AUTOMATA_LIST": _schema(),
    "AUTOMATA_VERIFY": _schema(
        {
            "spec": {"type": "object"},
            "name": {"type": "string"},
        }
    ),
    "HDC_BIND": _schema(
        {
            "a": {"type": "string"},
            "b": {"type": "string"},
            "store_as": {"type": "string"},
        },
        ["a", "b"],
    ),
    "HDC_BUNDLE": _schema(
        {
            "labels": {"type": "array", "items": {"type": "string"}},
            "store_as": {"type": "string"},
        },
        ["labels"],
    ),
    "HDC_QUERY": _schema(
        {"label": {"type": "string"}, "top_k": {"type": "integer", "default": 5}},
        ["label"],
    ),
    "HDC_STATS": _schema(),
    "QUEUE_PUSH": _schema(
        {
            "syscall": {"type": "string"},
            "args": {"type": "object"},
            "label": {"type": "string"},
        },
        ["syscall"],
    ),
    "QUEUE_TICK": _schema(),
    "QUEUE_STATUS": _schema(),
    "ANSI_PARSE": _schema({"buffer": {"type": "string"}}, ["buffer"]),
    "BRIDGE_IMPORT": _schema(
        {
            "root_dir": {"type": "string"},
            "max_preview": {"type": "integer", "default": 20},
            "source": {"type": "string", "default": "workspace"},
            "scan_taint": {"type": "boolean", "default": True},
        },
        ["root_dir"],
    ),
    "BRIDGE_DIFF": _schema(),
    "BRIDGE_EXPORT": _schema(
        {
            "approve": {"type": "boolean"},
            "allow_tainted": {"type": "boolean", "default": False},
        },
        ["approve"],
    ),
    "GUARD_SANITIZE": _schema({"text": {"type": "string"}}, ["text"]),
    "GUARD_SCAN": _schema({"text": {"type": "string"}}, ["text"]),
    "AUDIT_LOG": _schema({"limit": {"type": "integer", "default": 20}}),
    "PROVENANCE_STATUS": _schema(),
}


def _tool_annotations(name: str) -> dict[str, bool]:
    read_only = name in _READ_ONLY_TOOLS
    return {
        "readOnlyHint": read_only,
        "destructiveHint": name in _DESTRUCTIVE_TOOLS,
        "idempotentHint": read_only,
        "openWorldHint": False,
    }


def build_tool_list(kernel: SynKernel) -> list[dict[str, Any]]:
    """Build enriched MCP tools/list entries with schemas and annotations."""
    tools: list[dict[str, Any]] = []
    for name in kernel.list_syscalls():
        tools.append(
            {
                "name": name,
                "description": _TOOL_DESCRIPTIONS.get(
                    name, f"Invoke synthetic syscall {name}."
                ),
                "inputSchema": _TOOL_SCHEMAS.get(name, _schema()),
                "annotations": _tool_annotations(name),
            }
        )
    return tools


class MCPServer:
    """Minimal JSON-RPC 2.0 MCP server backed by a single SynKernel instance."""

    def __init__(self, kernel: SynKernel) -> None:
        self.kernel = kernel
        self.kernel.set_schema_provider(lambda: dict(_TOOL_SCHEMAS))

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one decoded JSON-RPC 2.0 message and return a reply dict."""
        if not isinstance(msg, dict):
            return self._error_response(None, -32600, "Invalid Request")

        msg_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if not isinstance(method, str):
            return self._error_response(msg_id, -32600, "Invalid Request")

        # Notifications carry no id and expect no reply.
        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            # Return protocol handshake expected by sam-agent.
            if not isinstance(params, dict):
                params = {}
            requested_version = params.get("protocolVersion")
            return self._result_response(
                msg_id,
                {
                    "protocolVersion": requested_version
                    if isinstance(requested_version, str) and requested_version.strip()
                    else MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "syn-os",
                        "version": syn.__version__,
                    },
                },
            )

        if method == "ping":
            return self._result_response(msg_id, {})

        if method == "server/discover":
            return self._result_response(
                msg_id,
                {
                    "serverInfo": {
                        "name": "syn-os",
                        "version": syn.__version__,
                    },
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "tools": build_tool_list(self.kernel),
                },
            )

        if method in {"tools/list", "list_tools"}:
            return self._result_response(
                msg_id,
                {"tools": build_tool_list(self.kernel)},
            )

        if method in {"tools/call", "call_tool"}:
            if not isinstance(params, dict):
                return self._error_response(msg_id, -32602, "Invalid params")
            # Support both standard MCP params and flat arguments if any client varies.
            tool_name = params.get("name") or params.get("tool")
            arguments = params.get("arguments") or params.get("args") or {}
            if not isinstance(tool_name, str) or not tool_name.strip():
                return self._error_response(msg_id, -32602, "Missing tool name")
            if not isinstance(arguments, dict):
                return self._error_response(msg_id, -32602, "Arguments must be a dict")

            response = self.kernel.syscall(tool_name, arguments)
            payload = response.to_dict()
            return self._result_response(
                msg_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False),
                        }
                    ],
                    "structuredContent": payload,
                    "isError": not response.ok,
                },
            )

        return self._error_response(msg_id, -32601, f"Method not found: {method}")

    def serve_stdio(
        self,
        input_stream: TextIO | None = None,
        output_stream: TextIO | None = None,
    ) -> int:
        """Serve JSON-RPC 2.0 MCP requests line by line over stdio."""
        inp = input_stream if input_stream is not None else sys.stdin
        out = output_stream if output_stream is not None else sys.stdout

        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                reply = self._error_response(None, -32700, f"Parse error: {exc.msg}")
                out.write(json.dumps(reply, ensure_ascii=False) + "\n")
                out.flush()
                continue

            reply = self.handle_message(msg)
            if reply is not None:
                out.write(json.dumps(reply, ensure_ascii=False) + "\n")
                out.flush()
        return 0

    @staticmethod
    def _result_response(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error_response(msg_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": code, "message": message},
        }
