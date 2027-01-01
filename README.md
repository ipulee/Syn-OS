# syn-os

Zero-dependency, pure-Python **Zero-Bash sandbox and MCP runtime** for AI agents — built and tested on Android Termux for phones and 512 MB RAM servers.

Instead of giving an AI agent raw shell strings (`bash`, `subprocess`) or requiring Docker/Firecracker, `syn-os` provides an isolated in-memory workspace with typed syscalls, human-approved diffs, deferred-execution protection, hidden-text sanitization, and deterministic 0-token workflows.

## Recommended Usage (`--profile core`)

Use `--profile core` when connecting MCP clients (such as [`sam-agent`](https://github.com/ipulee/sam-agent) or Claude) so the model only sees **19 focused, production-oriented tools** instead of experimental modules:

```bash
python3 -m syn --mcp --profile core --db data/syn.db
```

### Core Tool Groups (19 syscalls)
- **Virtual Workspace (`SynFS`):** `FS_READ`, `FS_WRITE`, `FS_DELETE`, `FS_LIST`
- **Shadow Transactions:** `SYS_FORK`, `SYS_COMMIT`, `SYS_ROLLBACK`
- **AST Symbol Query:** `MEM_QUERY` (returns class parent, parameter names, line spans, and first docstring line)
- **Safe Project Bridge:** `BRIDGE_IMPORT`, `BRIDGE_DIFF`, `BRIDGE_EXPORT` (skips `.env`/keys, blocks deferred-execution files like `.git/hooks/*`, `.github/workflows/*`, `.bashrc`, `.vscode/tasks.json`, `.mcp.json`, `.aider*`, `data/`/`backups/`/`exports/`, `.db*`, and requires `approve=true`)
- **Guard, Provenance & Audit Firewall:** `GUARD_SANITIZE`, `GUARD_SCAN` (detects injection, exfil, and leaked API key patterns), `PROVENANCE_STATUS` (information-flow taint tracking blocking tainted `BRIDGE_EXPORT`), `AUDIT_LOG`, `IMMUNE_STATUS`
- **0-Token Workflows:** `AUTOMATA_REGISTER`, `AUTOMATA_RUN`, `AUTOMATA_LIST`

### Experimental Modules (`--profile all`, default for dev/tests)
Kept for research and backwards compatibility, **not recommended for daily agent context**:
`CAS-FS` (`syn/cas.py`), `BranchManager` (`syn/branch.py`), `MicroVM` & `MicroVerifier` (`syn/vm.py`, `syn/verifier.py`), 32-byte binary `IPC` (`syn/ipc.py`), `EpigeneticGenome` (`syn/genome.py`), `ReplayEngine` (`syn/replay.py`), 10k-bit `HDCMemory` (`syn/hdc.py`), `ContinuationQueue` (`syn/queue.py`), and `ANSI` grid parser (`syn/ansi.py`).

## What `syn-os` Does NOT Do (Honest Limitations)
- It is **not** a kernel/VM-level isolation boundary like Firecracker or Docker; it only constrains tools exposed through `SynKernel`.
- `MEM_QUERY` currently parses **Python source via `ast`** only (not JS/TS/Rust/Go); the **first cold parse** across 65 files still takes ~1.12 s on Termux before the per-`sha256` AST cache warms up (~2.7–2.9 ms warm).
- Broad unfiltered `MEM_QUERY` calls (`all_classes` or 43-symbol files even with `compact=true`) exceed a 3,000-character MCP Output Sieve unless bounded with `limit` (e.g., `compact=true, limit=25`) or narrowed by `name`.
- `MicroVM` executes a small custom opcode set, not arbitrary Python programs.
- `GUARD_SCAN` uses regex heuristics — it reduces risk but cannot guarantee 100% prompt-injection immunity.
- `ProvenanceTracker` enforces file- and session-level taint propagation (reading a tainted file taints subsequent `FS_WRITE`s in that session until `SYS_ROLLBACK` or a clean `BRANCH_CHECKOUT`), not per-variable runtime tainting.
- `CapabilityManager` (`syn/capability.py`) is a Ring 0 Python host API (intentionally not exposed as a Ring 3 MCP tool so injected agents cannot mint tokens); when a token is active, `MCPServer` filters `tools/list` and `SynKernel` enforces invocation budgets, path prefixes, revocation, and schema-hash pins (`anti-SchemaCaps`).
- Token numbers below use a transparent offline estimate (`ceil(len(text)/4)`), not real provider billing logs.

## Real-World Benchmark (Android Termux, Python 3.14.11)
Measured against a real 65-file Python package (`sam-agent/sam`, 506,023 chars / ~126,506 tokens full dump):
```text
BRIDGE_IMPORT               : 118.241 ms (65 .py files, 65 skipped)
class:ICMStore(cold)        :    1 match |   86 tok (  343 c, hemat 99.93%) | 1120.708 ms
class:ICMStore(warm)        :    1 match |   86 tok (  343 c, hemat 99.93%) |    2.871 ms
fn:retrieve_subgraph(warm)  :    1 match |   98 tok (  389 c, hemat 99.92%) |    2.681 ms
file:/memory/icm_store.py   :   43 match | 2393 tok ( 9572 c, hemat 98.11%) |    0.502 ms [> 3000c sieve]
file:compact                :   43 match | 1046 tok ( 4182 c, hemat 99.17%) |    0.387 ms [> 3000c sieve]
all_classes                 :   71 match | 3395 tok (13578 c, hemat 97.32%) |    2.730 ms [> 3000c sieve]
all_classes(compact,25)     :   25 match |  564 tok ( 2256 c, hemat 99.55%) |    2.664 ms
```

Synthetic suite (`python3 bench/run_bench.py`):
```text
MEM_QUERY  :   56 tok vs 1450 tok (hemat 96.14%, 13.648 ms)
CAS_SEARCH :   87 tok vs 1450 tok (hemat 94.0%, 1.103 ms)
AUTOMATA   : 10 runs | 0 LLM token | avg 0.324 ms/run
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
