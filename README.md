# syn-os

Zero-dependency, pure-Python micro-kernel and runtime for autonomous AI agents.

Instead of forcing AI agents to type fragile 1970s shell/Bash strings, `syn-os` provides a typed **synthetic syscall** boundary, isolated virtual storage, transactional state-forking, a sandboxed bytecode VM, and a silent quarantine honeypot — all built strictly with the Python standard library.

## Features

- **Zero-Bash `SynKernel` (`v0.1`)** — Typed syscall dispatcher (`SyscallRequest` / `SyscallResponse`) with Ring 0/3 separation and AST-based `MEM_QUERY` symbol lookup.
- **Isolated `SynFS` (`v0.1`)** — In-memory virtual filesystem with strict path traversal protection.
- **Shadow Frames (`v0.1`)** — Transactional `SYS_FORK`, `SYS_COMMIT`, and `SYS_ROLLBACK`.
- **`CAS-FS` (`v0.2`)** — Immutable SQLite content-addressable semantic inode store with SHA-256 deduplication and full revision history.
- **Time-Travel Branching (`v0.2`)** — Named parallel branches (`BRANCH_CREATE`, `BRANCH_CHECKOUT`, `BRANCH_MERGE`, `BRANCH_PRUNE`) for speculative experiments.
- **`MicroVM` (`v0.3`)** — Bounded stack-based bytecode interpreter with step limits and zero `exec()` / `eval()`.
- **`ImmuneSystem` (`v0.3`)** — Anomaly scoring that silently diverts repeated shell/traversal probes into a fake honeypot bubble.
- **Binary IPC (`v0.4`)** — Checksummed fixed 32-byte agent-to-agent frames via `struct` + `zlib`.
- **Epigenetic Genome (`v0.4`)** — Adaptive behavioral trait weights updated by feedback (`undo`, `commit`, `error`, `refactor`).
- **Hippocampal Replay (`v0.4`)** — Reverse-replay memory pruning and pattern consolidation.
- **CLI & JSON-line REPL (`v0.5`)** — Run directly with `python3 -m syn`.
- **Automata Engine (`v0.6`)** — Compiled deterministic 0-token FSM workflows (`AUTOMATA_REGISTER`, `AUTOMATA_RUN`, `AUTOMATA_LIST`) with per-state syscall allowlists and retry budgets.
- **HDC Binary Memory (`v0.7`)** — 10,000-bit hyperdimensional associative memory (`HDC_BIND`, `HDC_BUNDLE`, `HDC_QUERY`, `HDC_STATS`) using XOR binding and Hamming similarity (~1.25 KB per concept).
- **Micro-Verifier (`v0.8`)** — Static safety and bounds checker (`VM_VERIFY`) catching division by zero, stack underflow, invalid jumps, undefined vars, and disallowed opcodes before `MicroVM` runs.
- **Continuation Queue (`v0.9`)** — Pause/resume single-step task execution (`QUEUE_PUSH`, `QUEUE_TICK`, `QUEUE_STATUS`) resilient to mobile OS freezes.
- **ANSI Spatial Parser (`v0.9`)** — Pure-Python ANSI escape stripper and 2D button/field coordinate extractor (`ANSI_PARSE`) without vision models.
- **MCP Server (`v1.0`–`v1.1`)** — Pure-Python JSON-RPC 2.0 stdio server (`python3 -m syn --mcp`) with rich tool schemas, risk annotations, `structuredContent`, and `server/discover`.
- **Workspace Bridge (`v1.2`)** — Safe shadow-workspace bridge (`BRIDGE_IMPORT`, `BRIDGE_DIFF`, `BRIDGE_EXPORT`) skipping secrets and requiring explicit `approve=true` before modifying real files.
- **Guard & Audit Firewall (`v1.3`)** — Hidden ANSI/Unicode sanitizer (`GUARD_SANITIZE`), prompt-injection scanner (`GUARD_SCAN`), and append-only SQLite syscall audit log (`AUDIT_LOG`).
- **Benchmarks (`v1.4`)** — Reproducible pure-Python suite (`bench/run_bench.py`) measuring token estimates, byte savings, and latency.

## Requirements

- Python 3.10+ (tested on Android Termux Python 3.14 aarch64)
- **Zero external dependencies** (standard library only)

## Quickstart

```bash
# Check version
python3 -m syn --version

# List allowed synthetic syscalls
python3 -m syn --list

# Run a single syscall
python3 -m syn --call '{"name":"FS_LIST","args":{}}'

# Start interactive JSON-line REPL (type `quit` to exit)
python3 -m syn

# Run as an MCP stdio server (Claude / Antigravity / MCP clients)
python3 -m syn --mcp
```

### Connecting to Claude / Antigravity (MCP)

Add this to your client's MCP server configuration:

```json
{
  "mcpServers": {
    "syn-os": {
      "command": "python3",
      "args": ["-m", "syn", "--mcp"]
    }
  }
}
```

### Python API Example

```python
from syn.kernel import SynKernel

kernel = SynKernel({
    "/src/user.py": "class User:\n    def login(self):\n        return True\n"
})

# Structured symbol lookup instead of grep
print(kernel.syscall("MEM_QUERY", {"type": "class", "name": "User"}).to_dict())

# Shell execution is blocked and tracked by the immune system
print(kernel.syscall("BASH", {"cmd": "ls -la"}).to_dict())
```

## Running Tests

```bash
python3 -m unittest discover -s tests
```

## Running Benchmarks

```bash
python3 bench/run_bench.py
```
