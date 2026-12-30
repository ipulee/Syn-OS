# syn-os

Zero-dependency, pure-Python **Zero-Bash sandbox and MCP runtime** for AI agents — built and tested on Android Termux for phones and 512 MB RAM servers.

Instead of giving an AI agent raw shell strings (`bash`, `subprocess`) or requiring Docker/Firecracker, `syn-os` provides an isolated in-memory workspace with typed syscalls, human-approved diffs, deferred-execution protection, hidden-text sanitization, and deterministic 0-token workflows.

## Recommended Usage (`--profile core`)

Use `--profile core` when connecting MCP clients (such as [`sam-agent`](https://github.com/ipulee/sam-agent) or Claude) so the model only sees **18 focused, production-oriented tools** instead of experimental modules:

```bash
python3 -m syn --mcp --profile core --db data/syn.db
```

### Core Tool Groups (18 syscalls)
- **Virtual Workspace (`SynFS`):** `FS_READ`, `FS_WRITE`, `FS_DELETE`, `FS_LIST`
- **Shadow Transactions:** `SYS_FORK`, `SYS_COMMIT`, `SYS_ROLLBACK`
- **AST Symbol Query:** `MEM_QUERY` (returns class parent, parameter names, line spans, and first docstring line)
- **Safe Project Bridge:** `BRIDGE_IMPORT`, `BRIDGE_DIFF`, `BRIDGE_EXPORT` (skips `.env`/keys, blocks deferred-execution files like `.git/hooks/*`, `.github/workflows/*`, `.bashrc`, `.vscode/tasks.json`, `.mcp.json`, and requires `approve=true`)
- **Guard & Audit Firewall:** `GUARD_SANITIZE`, `GUARD_SCAN` (detects injection, exfil, and leaked API key patterns), `AUDIT_LOG`, `IMMUNE_STATUS`
- **0-Token Workflows:** `AUTOMATA_REGISTER`, `AUTOMATA_RUN`, `AUTOMATA_LIST`

### Experimental Modules (`--profile all`, default for dev/tests)
Kept for research and backwards compatibility, **not recommended for daily agent context**:
`CAS-FS` (`syn/cas.py`), `BranchManager` (`syn/branch.py`), `MicroVM` & `MicroVerifier` (`syn/vm.py`, `syn/verifier.py`), 32-byte binary `IPC` (`syn/ipc.py`), `EpigeneticGenome` (`syn/genome.py`), `ReplayEngine` (`syn/replay.py`), 10k-bit `HDCMemory` (`syn/hdc.py`), `ContinuationQueue` (`syn/queue.py`), and `ANSI` grid parser (`syn/ansi.py`).

## What `syn-os` Does NOT Do (Honest Limitations)
- It is **not** a kernel/VM-level isolation boundary like Firecracker or Docker; it only constrains tools exposed through `SynKernel`.
- `MEM_QUERY` currently parses **Python source via `ast`** only (not JS/TS/Rust/Go).
- `MicroVM` executes a small custom opcode set, not arbitrary Python programs.
- `GUARD_SCAN` uses regex heuristics — it reduces risk but cannot guarantee 100% prompt-injection immunity.
- Current benchmark numbers come from a **synthetic 20-file Python workspace** using a `ceil(len(text)/4)` offline token estimate, not real provider billing logs yet.

## Offline Benchmark (Android Termux, Python 3.14)
```text
MEM_QUERY  :   49 tok vs 1450 tok (hemat 96.62%, 23.164 ms)
CAS_SEARCH :   87 tok vs 1450 tok (hemat 94.0%, 1.358 ms)
AUTOMATA   : 10 runs | 0 LLM token | avg 0.421 ms/run
BINARY IPC :   32 B   vs  125 B   (hemat 74.4%)
```

## Quickstart & Tests
```bash
python3 -m syn --profile core --list
python3 -m unittest discover -s tests
python3 bench/run_bench.py
```

## License
MIT — see `LICENSE`.
