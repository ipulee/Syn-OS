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

## Measured Baseline (`v2.2.0`)
Observed on Android Termux (`aarch64`, Python `3.14.11`) against a real 65-file Python codebase (`506,023` chars / `~126,506` estimated tokens via `ceil(len(text) / 4)`):

- `BRIDGE_IMPORT`: `118.241 ms` (skips `.env*`, keys, `.aider*`, runtime dirs `data/`/`backups/`/`exports/`, SQLite files, and deferred-execution paths).
- `MEM_QUERY` cold AST parse: `1120.708 ms` (`class:ICMStore`, `86` est tokens, `99.93%` reduction vs full dump).
- `MEM_QUERY` warm `sha256` cache: `2.871 ms` (`class:ICMStore`), `2.681 ms` (`fn:retrieve_subgraph`), `0.387 ms` (`file:compact`).
- `3,000`-char Output Sieve boundary: `all_classes(compact=true, limit=25)` fits cleanly at `2,256 chars` (`564` est tokens), while an unbounded `file:compact` over a 43-symbol file (`4,182 chars`) still requires `limit`.
- Core profile surface: `19` syscalls (`--profile core`), `136` passing unit tests (`python3 -m unittest discover -s tests`).

---

## Execution Horizons

### Horizon 1 — Core Runtime Hardening (`v2.1` → `v2.4`)
- **[x] `v2.1.0` — Low-Latency & Context-Bounded Inspection:**
  - Per-file `sha256` lazy AST cache in `SynKernel`, automatically invalidated on writes, rollbacks, and branch switches.
  - `limit`, `offset`, and `compact` pagination in `MEM_QUERY` exposed via MCP schemas.
  - `.aider*`, runtime directory, and SQLite file exclusions in `WorkspaceBridge`.
- **[x] `v2.2.0` — Information-Flow Taint & Provenance Tracking:**
  - `ProvenanceTracker` (`syn/provenance.py`) tracking source trust (`trusted`, `user`, `workspace` vs `untrusted`, `web`, `external`, `foreign_agent`) and explicit `derived_from` edges.
  - Session-level read-to-write taint propagation blocking self-laundering (`tainted=False` cannot clear session taint).
  - Automatic `scan_text()` tainting on `BRIDGE_IMPORT`, taint metadata on `BRIDGE_DIFF`, `PERMISSION_DENIED` export blocking on tainted changes (unless explicitly overridden via `allow_tainted=True`), shadow/branch provenance isolation, and `PROVENANCE_STATUS` syscall.
- **[ ] `v2.3.0` — Scoped Capability Tokens, Schema Pinning & Attenuation:**
  - Replace session-wide ambient authority with offline-verifiable, HMAC-chained capability tokens (`allowed_syscalls`, argument constraints like `path_prefix`, `max_calls`, `ttl`, inspired by IETF AATs 2026).
  - Bind tokens to exact tool schema/argument-constraint hashes (*anti-SchemaCaps*, Nov 2026) so silent tool/schema changes cannot widen authority.
  - Enforce monotonic attenuation across delegated sub-agents and `AutomataEngine` workflows, and require single-use target-bound tokens for high-risk mutations (`BRIDGE_EXPORT`, `FS_DELETE`) while keeping reads sub-millisecond.
  - Pair invocation-time enforcement with **permission-filtered `tools/list` visibility** inside `MCPServer` when a capability token is active (closing the probe-leakage gap identified in *Zero-Trust Authorization and Discovery for Enterprise MCP*, Sep 2026).
- **[ ] `v2.4.0` — Static Policy & Automata Verification:**
  - Extend `MicroVerifier` to statically validate `AutomataEngine` state graphs prior to execution (detecting unbounded cycles, privilege escalation across states, tainted-to-export paths, and declared-vs-actual syscall integrity drift modeled on behavioral integrity verification, 2026).

### Horizon 2 — Counterfactual Execution & Proof-Carrying Actions
- **Cryptographic Causal Audit Chain:** Hash-chained `AuditLog` entries binding `request_id -> capability_id -> provenance_hash -> diff_hash` for offline tamper-evident verification.
- **Counterfactual Branch Runner:** Deterministic multi-branch evaluation that runs invariant checks across parallel speculative branches before collapsing a verified winner to `BRIDGE_EXPORT`.
- **Cross-Agent Policy Adapters:** Deterministic capability wrappers enforcing negotiated bounds when external agents invoke `syn-os` over MCP.
- **MCP `2026-07-28` Stateless Core Compatibility (Optional):** Evaluate aligning `syn/mcp.py`'s default protocol version and discovery metadata with the stateless MCP `2026-07-28` specification without breaking `2024-11-05` clients.

### Horizon 3 — Endgame Validation (Adversarial Equivalence)
- **Public Adversarial Suite:** An open, reproducible suite of 50+ indirect prompt-injection, confused-deputy, data-laundering, and multi-hop exfiltration scenarios (modeled on AgentDojo / InjecAgent patterns) achieving **0% Attack Success Rate** in pure Python stdlib within a `<15 MB` RSS footprint on Termux.

---

## Engineering, Testing & Evidence Standards
1. **Boundary-Only Testing (Zero Fake Mocks):** Never mock `SynKernel`, `SynFS`, `WorkspaceBridge`, `ProvenanceTracker`, `MicroVM`, or `AutomataEngine` to force green tests. Exercise real in-memory, SQLite `:memory:`, and `tempfile` state.
2. **Red-Before-Green Security Verification:** Every new security boundary must ship with an adversarial test demonstrating the exploit succeeding prior to the guard (or proving the guard blocks a benign-looking payload with zero regex triggers).
3. **Strict Data-Backed Claims:** Never publish synthetic guesses or unverified percentages in documentation. Every metric must cite the exact CLI command, target dataset, token estimator (`ceil(len/4)`), runtime environment, and honest failure boundaries.
4. **Zero-Dependency & Independence Invariants:** Pure Python stdlib only, strict Zero-Bash policy, and 100% independence from `sam-agent` or any external agent framework.
