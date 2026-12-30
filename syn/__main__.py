"""Command-line and JSON-line REPL entrypoint for syn-os."""

from __future__ import annotations

import argparse
import json
import sys
from typing import TextIO

import syn
from syn.kernel import SynKernel
from syn.mcp import MCPServer
from syn.types import ErrorCode, SyscallResponse


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="syn-os",
        description="Zero-Bash synthetic micro-kernel for autonomous AI agents.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print syn-os version and exit.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="Print allowed synthetic syscalls as JSON and exit.",
    )
    parser.add_argument(
        "--db",
        default=":memory:",
        help="SQLite path for persistent CAS-FS storage (default: :memory:).",
    )
    parser.add_argument(
        "--call",
        default=None,
        help="Execute a single JSON syscall payload and print JSON response.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Run as a pure-Python MCP stdio server (JSON-RPC 2.0).",
    )
    parser.add_argument(
        "--profile",
        choices=("all", "core"),
        default="all",
        help="Expose all syscalls ('all') or only the 18 focused core syscalls ('core').",
    )
    return parser


def _dispatch_json_line(kernel: SynKernel, line: str) -> str:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        err = SyscallResponse.failure(
            request_id="invalid-json",
            code=ErrorCode.INVALID_ARGS,
            message=f"Invalid JSON input: {exc.msg}",
        )
        return json.dumps(err.to_dict(), ensure_ascii=False)

    response = kernel.syscall(payload)
    return json.dumps(response.to_dict(), ensure_ascii=False)


def run_cli(
    argv: list[str] | None = None,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
) -> int:
    """Run the syn-os CLI or interactive JSON-line REPL."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    out = output_stream if output_stream is not None else sys.stdout
    inp = input_stream if input_stream is not None else sys.stdin

    if args.version:
        out.write(f"syn-os {syn.__version__}\n")
        return 0

    kernel = SynKernel(cas_db_path=args.db, tool_profile=args.profile)

    if args.list:
        out.write(json.dumps({"syscalls": kernel.list_syscalls()}, ensure_ascii=False) + "\n")
        return 0

    if args.call is not None:
        out.write(_dispatch_json_line(kernel, args.call) + "\n")
        return 0

    if args.mcp:
        return MCPServer(kernel).serve_stdio(input_stream=inp, output_stream=out)

    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        if line.lower() in {"exit", "quit"}:
            break
        out.write(_dispatch_json_line(kernel, line) + "\n")
    return 0


def main() -> None:
    """Console script entry point."""
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
