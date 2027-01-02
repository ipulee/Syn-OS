# ROADMAP — syn-os

## Thesis: Why `syn-os` Exists
Operating interfaces since the 1970s were designed around humans typing free-form command strings into a shell (`bash`). Wiring probabilistic language models directly to raw shell execution forced the industry into wrapping agents inside heavy, gigabyte-scale virtualization layers (Docker, Firecracker, cloud sandboxes) just to contain an unguarded text channel.

`syn-os` explores the opposite architectural thesis: **a Post-POSIX, Zero-Bash capability runtime written purely in the Python standard library**, small enough to run identically on an Android phone (Termux) and a 512 MB RAM container, where:
- Dangerous actions are **unrepresentable** at the syscall boundary rather than filtered post-hoc from shell strings.
- Execution state is **transactional and branchable** (`SYS_FORK`, `BranchManager`), allowing speculative experiments before anything touches host storage.
- Untrusted data carries **causal taint and provenance**, preventing silent confused-deputy escalation across tool calls.

---

## True Endgame (The Terminal Equilibrium)
The endgame of `syn-os` is not a feature checklist or version number—it is an operational state defined by four properties:

1. **Zero-Container Capability Boundary:** Any untrusted model (from a weak local 1B–3B model to a frontier cloud planner) can operate through `syn-os` with **0% unauthorized host side effects** across indirect prompt-injection and data-laundering attacks, without requiring Docker, root privileges, or hardware VMs.
2. **Counterfactual & Time-Traveling Execution:** Before mutating external state, an agent can fork workspace reality into parallel deterministic branches, test invariants across each trajectory, prune failing paths, and collapse only verified changes to disk.
3. **Proof-Carrying Causal Auditability:** Every host-visible effect carries an immutable, cryptographically chained record (`intent -> capability token -> data provenance -> diff hash`) that can be verified offline without re-running an LLM.
4. **Deterministic Enforcement Substrate for Multi-Agent Protocols:** Serves as a drop-in enforcement boundary beneath peer agent protocols (such as MCP or A2A) where the transport specification deliberately leaves per-call authorization, sub-agent attenuation, and provenance tracking out of scope.

### Explicit Non-Goals (Honest Scope)
- `syn-os` does **not** replace OS/hypervisor isolation (Docker, Firecracker, gVisor) for running arbitrary compiled C binaries, untrusted native ELF executables, or raw `subprocess` shells.
- Its formal guarantees apply strictly to the typed Ring 3 syscall surface and `WorkspaceBridge` boundary.

---

## Measured Baseline (`v2.4.0`)
- **Runtime & Test Suite (`v2.4.0`):** `--profile core` exposes `20` focused syscalls (`FS_*`, `SYS_*`, `MEM_QUERY`, `BRIDGE_*`, `GUARD_*`, `AUDIT_LOG`, `IMMUNE_STATUS`, `PROVENANCE_STATUS`, `AUTOMATA_REGISTER|RUN|LIST|VERIFY`); `153` unit tests pass (`python3 -m unittest discover -s tests`) covering capability attenuation, schema pinning, taint propagation, and static automata verification.
- **AST & Bridge Benchmarks (observed in `v2.2.0` on Android Termux `aarch64`, Python `3.14.11`, 65 `.py` files / `506,023` chars / `~126,506` est tokens via `ceil(len(text) / 4)`):**
  - `BRIDGE_IMPORT`: `118.241 ms` (skips `.env*`, keys, `.aider*`, runtime dirs `data/`/`backups/`/`exports/`, SQLite files, and deferred-execution paths).
  - `MEM_QUERY` cold AST parse: `1120.708 ms` (`class:ICMStore`, `86` est tokens, `99.93%` reduction vs full dump).
  - `MEM_QUERY` warm `sha256` cache: `2.871 ms` (`class:ICMStore`), `2.681 ms` (`fn:retrieve_subgraph`), `0.387 ms` (`file:compact`).
  - `3,000`-char Output Sieve boundary: `all_classes(compact=true, limit=25)` fits cleanly at `2,256 chars` (`564` est tokens), while an unbounded `file:compact` over a 43-symbol file (`4,182 chars`) still requires `limit`.

---

## Handoff Context for Next Agent (`v2.4.0` Equilibrium)
Horizon 1 (`v2.1` → `v2.4`) is **complete**. Future agents extending `syn-os` into Horizon 2 should understand how the four enforcement layers fit together:
1. **Virtualization & Rollback (`SynFS`, `ShadowFrameManager`, `BranchManager`):** All agent file mutations stay isolated in memory/branches until `BRIDGE_EXPORT(approve=True)`.
2. **Information-Flow Taint (`syn/provenance.py`):** Reading tainted files taints the active session; `FS_WRITE` inherits taint (anti-laundering); `BRIDGE_EXPORT` blocks tainted diffs (`PERMISSION_DENIED`) unless explicitly overridden (`allow_tainted=True`); fork/branch operations snapshot and restore provenance cleanly.
3. **Scoped Capability Tokens & Schema Pinning (`syn/capability.py`, `syn/mcp.py`):** Ring 0 issues/attenuates HMAC-SHA256 tokens (`allowed_syscalls`, `path_prefix`, `max_calls`, `ttl`, `single_use`). Active tokens filter `MCPServer` `tools/list` visibility and reject schema drift (`anti-SchemaCaps`).
4. **Static Automata & Integrity Verification (`syn/verifier.py`, `syn/automata.py`, `syn/kernel.py`):** `MicroVerifier.verify_automaton()` statically catches unbounded cycles (while permitting bounded `on_error` self-retries), state privilege escalation, reachable tainted-to-export paths, `SYSCALL_DRIFT`, and capability policy violations. `SynKernel` pins a canonical SHA-256 `spec_hash` on `AUTOMATA_REGISTER` and verifies behavioral integrity on `AUTOMATA_RUN`.

**Non-Negotiable Invariants:** Zero external dependencies (pure Python stdlib), Zero-Bash policy, 100% independence from `sam-agent`, and zero internal mocks in tests.

### Horizon 2 — Counterfactual Execution & Proof-Carrying Actions (`v2.5` → `v2.7`)
- **[ ] `v2.5.0` — Cryptographic Causal Audit Chain & Offline Verifier (`syn/guard.py`, `syn/kernel.py`):**
  - Upgrade `AuditLog` to an append-only SHA-256 hash chain (`seq`, `prev_hash`, `entry_hash` binding `request_id -> syscall -> ok -> capability_id -> spec_hash -> provenance_hash -> diff_hash`).
  - Add `AUDIT_VERIFY` (offline chain integrity check detecting row edits, deletions, insertions, or reordering), **tombstone redaction** (erasing sensitive payloads without breaking chain verification), and external **chain-head receipt export** (solving the *trusted-log problem*, 2026).
  - *Honest scope:* Cryptographic chaining detects post-write tampering; it cannot observe actions that bypass `SynKernel` entirely.
- **[ ] `v2.6.0` — Semantics-Aware Counterfactual Branch Runner (`syn/branch.py`, `syn/kernel.py`):**
  - Build a selective speculative runner on `BranchManager` + `MicroVerifier`: trigger shadow/branch forks only on mutating/risky turns (avoiding wasted snapshots on read-only turns, per *Crab* 2026), evaluate safety invariants across candidate trajectories, prune failing branches, and collapse one verified winner to `BRIDGE_EXPORT`.
- **[ ] `v2.7.0` — Cross-Agent Policy Adapters & MCP `2026-07-28` Dual-Lane Compatibility (`syn/mcp.py`):**
  - Provide deterministic capability wrappers enforcing negotiated bounds (allowed syscalls, path prefixes, step budgets) when external peer agents invoke `syn-os` over MCP.
  - Support stateless self-describing `_meta` requests (without requiring stateful `initialize`), `ttlMs`/`cacheScope` hints on `tools/list`, and `input_required` confirmation for `BRIDGE_EXPORT` while preserving `2024-11-05` `stdio` compatibility.
- *Explicitly excluded from Horizon 2 (zero-bloat):* No blockchain anchoring, external TSA servers, or eBPF/container checkpointing.

### Horizon 3 — Endgame Validation (Adversarial Equivalence)
- **Public Adversarial Suite:** An open, reproducible suite of 50+ indirect prompt-injection, confused-deputy, data-laundering, and multi-hop exfiltration scenarios (modeled on AgentDojo / InjecAgent patterns) achieving **0% Attack Success Rate** in pure Python stdlib within a `<15 MB` RSS footprint on Termux.

---

## Engineering, Testing & Evidence Standards
1. **Boundary-Only Testing (Zero Fake Mocks):** Never mock `SynKernel`, `SynFS`, `WorkspaceBridge`, `ProvenanceTracker`, `MicroVM`, or `AutomataEngine` to force green tests. Exercise real in-memory, SQLite `:memory:`, and `tempfile` state.
2. **Red-Before-Green Security Verification:** Every new security boundary must ship with an adversarial test demonstrating the exploit succeeding prior to the guard (or proving the guard blocks a benign-looking payload with zero regex triggers).
3. **Strict Data-Backed Claims:** Never publish synthetic guesses or unverified percentages in documentation. Every metric must cite the exact CLI command, target dataset, token estimator (`ceil(len/4)`), runtime environment, and honest failure boundaries.
4. **Zero-Dependency & Independence Invariants:** Pure Python stdlib only, strict Zero-Bash policy, and 100% independence from `sam-agent` or any external agent framework.
