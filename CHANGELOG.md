# Changelog

All notable changes to `syn-os` are documented in this file.

## [2.2.0] - 2026-12-31

### Added
- **Information-Flow Taint & Provenance Tracking (`syn/provenance.py`, `PROVENANCE_STATUS`):**
  - Tracks file origins (`trusted`, `user`, `workspace` vs `untrusted`, `web`, `external`, `foreign_agent`) and explicit `derived_from` dependencies.
  - Reading a tainted file via `FS_READ` taints the active session so subsequent `FS_WRITE` calls inherit taint and cannot be self-laundered by passing `tainted=False`.
  - `BRIDGE_IMPORT` scans imported files with `scan_text()` and auto-taints flagged files; `BRIDGE_DIFF` annotates `tainted` and `tainted_by`; `BRIDGE_EXPORT` blocks tainted changes with `PERMISSION_DENIED` unless `allow_tainted=True` is explicitly passed.
  - `SYS_FORK`/`COMMIT`/`ROLLBACK` and `BRANCH_*` isolate and restore provenance snapshots cleanly.
- **Adversarial CaMeL-Style Tests (`tests/test_v22_kernel.py`):** Verifies stealth taint blocking (zero regex triggers), clean sibling exports, rollback recovery, and branch isolation (`136` unit tests total).

## [2.1.0] - 2026-12-31

### Added
- **Per-File SHA-256 Lazy AST Cache (`syn/kernel.py`):** Caches parsed Python symbol tables by `(path, sha256(source))`, automatically invalidating on edits, rollbacks, or branch checkouts (cuts warm 65-file `MEM_QUERY` latency from ~1120 ms to ~2.7–2.9 ms on Termux).
- **Bounded `MEM_QUERY` (`limit`, `offset`, `compact`):** Supports pagination (`total_matches`, `truncated`) and compact output (`path`, `type`, `name`, `line`) exposed in the `MEM_QUERY` MCP schema so wide queries fit inside a 3,000-character MCP Output Sieve.
- **Cold vs Warm Real Benchmark (`bench/run_bench.py`):** Compares cold vs warm `MEM_QUERY`, `compact`, and `limit=25` against real local Python directories.

### Fixed
- **Aider Artifact Ignore (`syn/bridge.py`):** `WorkspaceBridge` now skips `.aider*` history/cache files and directories on import/export.

## [2.0.1] - 2026-12-30

### Added
- `bench/run_bench.py --target <dir>` mode to benchmark `MEM_QUERY` against real local Python directories (`--class`, `--fn`, `--file`, `--sieve-chars`).
- Optional `max_preview` argument forwarded through `SynKernel` and documented in the `BRIDGE_IMPORT` MCP schema.

### Fixed
- `WorkspaceBridge.import_dir()` caps preview lists (`imported` and `skipped`) with `max_preview=20` by default to prevent oversized MCP responses.
- `WorkspaceBridge` explicitly ignores runtime directories (`data`, `backups`, `exports`) and SQLite files (`.db`, `.db-wal`, `.db-shm`, `.sqlite`).
- Updated benchmark report header to display `syn.__version__` dynamically instead of hardcoded `v1.4.0`.

### Changed
- Updated `README.md` with real Termux Python 3.14.11 benchmark measurements (65 `.py` files) and honest AST latency / Output Sieve limitations.

## [2.0.0] - 2026-12-29

### Added
- `--profile core` exposing 18 focused production syscalls (`FS_*`, `SYS_*`, `MEM_QUERY`, `BRIDGE_*`, `GUARD_*`, `AUDIT_LOG`, `IMMUNE_STATUS`, `AUTOMATA_*`) while keeping experimental modules under `--profile all`.
- Richer `MEM_QUERY` AST metadata (parent class, parameter names, line spans, first docstring line).
- Deferred-execution path protection on `BRIDGE_IMPORT` / `BRIDGE_EXPORT` (`.git/hooks/*`, `.github/workflows/*`, `.bashrc`, `.vscode/tasks.json`, `.mcp.json`).
- API key leak detection and redaction patterns in `syn/guard.py`.
- `pyproject.toml`, MIT `LICENSE`, and GitHub Actions CI workflow (Python 3.10, 3.12, 3.14).

## [0.1.0 - 1.4.0]

Iterative development of the zero-dependency micro-kernel prototypes: `SynFS`, shadow-frame fork/rollback, `CAS-FS`, `BranchManager`, `MicroVM` & `MicroVerifier`, `ImmuneSystem`, 32-byte binary IPC, `EpigeneticGenome`, `ReplayEngine`, `AutomataEngine`, 10k-bit `HDCMemory`, `ContinuationQueue`, ANSI spatial parser, `WorkspaceBridge`, `AuditLog`, and pure-Python MCP stdio server.
