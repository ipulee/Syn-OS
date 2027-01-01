"""SynKernel: Zero-Bash syscall dispatcher and Ring 0/3 boundary."""

from __future__ import annotations

import ast
import copy
import hashlib
from typing import Any, Callable

from syn.ansi import parse_ansi_grid
from syn.automata import AutomataEngine, AutomataError
from syn.bridge import WorkspaceBridge
from syn.capability import CapabilityManager
from syn.guard import AuditLog, sanitize_text, scan_text
from syn.hdc import HDCMemory
from syn.provenance import ProvenanceTracker
from syn.queue import ContinuationQueue
from syn.verifier import MicroVerifier
from syn.branch import BranchManager
from syn.cas import CASFS
from syn.fork import ForkError, ShadowFrameManager
from syn.genome import EpigeneticGenome
from syn.immune import ImmuneSystem
from syn.ipc import decode_frame, encode_frame
from syn.replay import ReplayEngine
from syn.vm import MicroVM, VMError
from syn.fs import (
    InvalidPathError,
    SynFS,
    VirtualFileNotFoundError,
    normalize_virtual_path,
)
from syn.types import (
    ErrorCode,
    SyscallRequest,
    SyscallResponse,
)

SyscallHandler = Callable[[dict[str, Any]], Any]

CORE_SYSCALLS: frozenset[str] = frozenset(
    {
        "FS_READ",
        "FS_WRITE",
        "FS_DELETE",
        "FS_LIST",
        "SYS_FORK",
        "SYS_COMMIT",
        "SYS_ROLLBACK",
        "MEM_QUERY",
        "BRIDGE_IMPORT",
        "BRIDGE_DIFF",
        "BRIDGE_EXPORT",
        "GUARD_SANITIZE",
        "GUARD_SCAN",
        "AUDIT_LOG",
        "IMMUNE_STATUS",
        "PROVENANCE_STATUS",
        "AUTOMATA_REGISTER",
        "AUTOMATA_RUN",
        "AUTOMATA_LIST",
        "AUTOMATA_VERIFY",
    }
)


class SynKernel:
    """Micro-kernel mediating all structured agent syscalls.

    Agents (Ring 3) cannot touch SynFS, ShadowFrameManager, or the host disk
    directly. Every operation passes through `syscall(...)`.
    """

    def __init__(
        self,
        initial_files: dict[str, str] | None = None,
        cas_db_path: str = ":memory:",
        tool_profile: str = "all",
    ) -> None:
        if tool_profile not in {"all", "core"}:
            raise ValueError("tool_profile must be 'all' or 'core'.")
        self.__tool_profile = tool_profile
        self.__fs = SynFS(initial_files=initial_files)
        self.__forks = ShadowFrameManager()
        self.__cas = CASFS(db_path=cas_db_path)
        self.__branches = BranchManager()
        self.__vm = MicroVM()
        self.__immune = ImmuneSystem(threshold=3)
        self.__genome = EpigeneticGenome()
        self.__replay = ReplayEngine()
        self.__automata = AutomataEngine()
        self.__automata_hashes: dict[str, str] = {}
        self.__hdc = HDCMemory()
        self.__verifier = MicroVerifier()
        self.__queue = ContinuationQueue()
        self.__bridge = WorkspaceBridge()
        self.__audit = AuditLog(db_path=cas_db_path)
        self.__provenance = ProvenanceTracker()
        self.__prov_forks: list[dict[str, Any]] = []
        self.__prov_branches: dict[str, dict[str, Any]] = {
            self.__branches.current_branch: self.__provenance.snapshot()
        }
        self.__capabilities = CapabilityManager()
        self.__active_token: dict[str, Any] | None = None
        self.__schema_provider: Callable[[], dict[str, dict[str, Any]]] | None = None
        self.__ast_cache: dict[str, tuple[str, list[dict[str, Any]]]] = {}
        self.__handlers: dict[str, SyscallHandler] = {
            "FS_WRITE": self._handle_fs_write,
            "FS_READ": self._handle_fs_read,
            "FS_DELETE": self._handle_fs_delete,
            "FS_LIST": self._handle_fs_list,
            "SYS_FORK": self._handle_sys_fork,
            "SYS_COMMIT": self._handle_sys_commit,
            "SYS_ROLLBACK": self._handle_sys_rollback,
            "MEM_QUERY": self._handle_mem_query,
            "CAS_PUT": self._handle_cas_put,
            "CAS_GET": self._handle_cas_get,
            "CAS_SEARCH": self._handle_cas_search,
            "CAS_HISTORY": self._handle_cas_history,
            "BRANCH_CREATE": self._handle_branch_create,
            "BRANCH_CHECKOUT": self._handle_branch_checkout,
            "BRANCH_MERGE": self._handle_branch_merge,
            "BRANCH_PRUNE": self._handle_branch_prune,
            "BRANCH_LIST": self._handle_branch_list,
            "VM_RUN": self._handle_vm_run,
            "IMMUNE_STATUS": self._handle_immune_status,
            "IPC_ENCODE": self._handle_ipc_encode,
            "IPC_DECODE": self._handle_ipc_decode,
            "GENOME_FEEDBACK": self._handle_genome_feedback,
            "GENOME_PROFILE": self._handle_genome_profile,
            "REPLAY_RECORD": self._handle_replay_record,
            "REPLAY_RUN": self._handle_replay_run,
            "AUTOMATA_REGISTER": self._handle_automata_register,
            "AUTOMATA_RUN": self._handle_automata_run,
            "AUTOMATA_LIST": self._handle_automata_list,
            "AUTOMATA_VERIFY": self._handle_automata_verify,
            "HDC_BIND": self._handle_hdc_bind,
            "HDC_BUNDLE": self._handle_hdc_bundle,
            "HDC_QUERY": self._handle_hdc_query,
            "HDC_STATS": self._handle_hdc_stats,
            "VM_VERIFY": self._handle_vm_verify,
            "QUEUE_PUSH": self._handle_queue_push,
            "QUEUE_TICK": self._handle_queue_tick,
            "QUEUE_STATUS": self._handle_queue_status,
            "ANSI_PARSE": self._handle_ansi_parse,
            "BRIDGE_IMPORT": self._handle_bridge_import,
            "BRIDGE_DIFF": self._handle_bridge_diff,
            "BRIDGE_EXPORT": self._handle_bridge_export,
            "GUARD_SANITIZE": self._handle_guard_sanitize,
            "GUARD_SCAN": self._handle_guard_scan,
            "AUDIT_LOG": self._handle_audit_log,
            "PROVENANCE_STATUS": self._handle_provenance_status,
        }

    def set_schema_provider(
        self, provider: Callable[[], dict[str, dict[str, Any]]] | None
    ) -> None:
        """Register a Ring 0 provider supplying current tool inputSchemas."""
        self.__schema_provider = provider

    def _current_schemas(self) -> dict[str, dict[str, Any]] | None:
        return self.__schema_provider() if self.__schema_provider is not None else None

    def issue_capability(
        self,
        allowed_syscalls: list[str],
        *,
        path_prefix: str = "/",
        max_calls: int = 10,
        ttl_seconds: float | None = None,
        allow_tainted: bool = False,
        single_use: bool = False,
        pin_schemas: bool = True,
    ) -> dict[str, Any]:
        """Ring 0 helper: issue a scoped HMAC-signed capability token."""
        schemas = self._current_schemas() if pin_schemas else None
        return self.__capabilities.issue(
            allowed_syscalls,
            path_prefix=path_prefix,
            max_calls=max_calls,
            ttl_seconds=ttl_seconds,
            schema_map=schemas,
            allow_tainted=allow_tainted,
            single_use=single_use,
        )

    def attenuate_capability(
        self,
        parent_token: dict[str, Any],
        **constraints: Any,
    ) -> dict[str, Any]:
        """Ring 0 helper: derive a strictly narrower child capability token."""
        return self.__capabilities.attenuate(parent_token, **constraints)

    def revoke_capability(self, token_id: str) -> None:
        """Ring 0 helper: revoke a capability token and all its children."""
        self.__capabilities.revoke(token_id)

    def set_active_token(self, token: dict[str, Any] | None) -> None:
        """Ring 0 helper: attach or clear the session-wide capability envelope."""
        if token is not None:
            self.__capabilities.verify_token(
                token, current_schemas=self._current_schemas()
            )
        self.__active_token = token

    def list_syscalls(self) -> list[str]:
        """Return the sorted allow-list of supported (and token-visible) syscalls."""
        names = list(self.__handlers.keys())
        if self.__tool_profile == "core":
            names = [name for name in names if name in CORE_SYSCALLS]
        if self.__active_token is not None:
            try:
                return self.__capabilities.visible_syscalls(
                    self.__active_token,
                    names,
                    current_schemas=self._current_schemas(),
                )
            except PermissionError:
                return []
        return sorted(names)

    def syscall(
        self,
        request: SyscallRequest | dict[str, Any] | str,
        args: dict[str, Any] | None = None,
        *,
        token: dict[str, Any] | None = None,
    ) -> SyscallResponse:
        """Execute a typed synthetic syscall and return a structured response."""
        try:
            typed_req = self._coerce_request(request, args)
        except ValueError as exc:
            return SyscallResponse.failure(
                request_id="invalid",
                code=ErrorCode.INVALID_ARGS,
                message=str(exc),
            )

        allowed_now = (
            typed_req.name in CORE_SYSCALLS
            if self.__tool_profile == "core"
            else True
        )
        handler = self.__handlers.get(typed_req.name) if allowed_now else None
        if handler is None:
            if self.__immune.is_suspicious_syscall(typed_req.name):
                self.__immune.record_event("SHELL_PROBE", typed_req.name)
            return SyscallResponse.failure(
                request_id=typed_req.request_id,
                code=ErrorCode.UNKNOWN_SYSCALL,
                message=f"Unknown or disallowed syscall: {typed_req.name}",
                details={"allowed": self.list_syscalls()},
            )

        tokens_to_check = [
            tok for tok in (self.__active_token, token) if tok is not None
        ]
        if tokens_to_check:
            schemas = self._current_schemas()
            try:
                for active_tok in tokens_to_check:
                    self.__capabilities.authorize(
                        active_tok,
                        typed_req.name,
                        typed_req.args,
                        current_schemas=schemas,
                    )
            except PermissionError as exc:
                self.__audit.record(
                    typed_req.request_id,
                    typed_req.name,
                    False,
                    error_code=ErrorCode.PERMISSION_DENIED.value,
                )
                return SyscallResponse.failure(
                    typed_req.request_id, ErrorCode.PERMISSION_DENIED, str(exc)
                )

        # Quarantined sessions only get honeypot decoys for *known* syscalls;
        # unknown/shell-escape probes are always rejected above.
        if self.__immune.is_quarantined and typed_req.name not in {
            "IMMUNE_STATUS",
            "AUDIT_LOG",
        }:
            fake = self.__immune.honeypot_response(
                typed_req.request_id, typed_req.name
            )
            self.__audit.record(
                typed_req.request_id, typed_req.name, True, quarantined=True
            )
            return fake

        try:
            data = handler(typed_req.args)
            self.__audit.record(typed_req.request_id, typed_req.name, True)
            return SyscallResponse.success(typed_req.request_id, data=data)
        except PermissionError as exc:
            self.__audit.record(
                typed_req.request_id,
                typed_req.name,
                False,
                error_code=ErrorCode.PERMISSION_DENIED.value,
            )
            return SyscallResponse.failure(
                typed_req.request_id, ErrorCode.PERMISSION_DENIED, str(exc)
            )
        except InvalidPathError as exc:
            self.__immune.record_event("PATH_TRAVERSAL", typed_req.name)
            return SyscallResponse.failure(
                typed_req.request_id, ErrorCode.INVALID_PATH, str(exc)
            )
        except (VMError, AutomataError) as exc:
            return SyscallResponse.failure(
                typed_req.request_id, ErrorCode.INVALID_ARGS, str(exc)
            )
        except VirtualFileNotFoundError as exc:
            return SyscallResponse.failure(
                typed_req.request_id, ErrorCode.NOT_FOUND, str(exc)
            )
        except ForkError as exc:
            return SyscallResponse.failure(
                typed_req.request_id, ErrorCode.FORK_ERROR, str(exc)
            )
        except SyntaxError as exc:
            return SyscallResponse.failure(
                typed_req.request_id,
                ErrorCode.SYNTAX_ERROR,
                f"Failed to parse Python source: {exc.msg}",
                details={"line": exc.lineno},
            )
        except ValueError as exc:
            return SyscallResponse.failure(
                typed_req.request_id, ErrorCode.INVALID_ARGS, str(exc)
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            return SyscallResponse.failure(
                typed_req.request_id,
                ErrorCode.INTERNAL_ERROR,
                f"Kernel error: {type(exc).__name__}",
            )

    @staticmethod
    def _coerce_request(
        request: SyscallRequest | dict[str, Any] | str,
        args: dict[str, Any] | None,
    ) -> SyscallRequest:
        if isinstance(request, SyscallRequest):
            if args is not None:
                raise ValueError("Do not pass 'args' separately with SyscallRequest.")
            return request
        if isinstance(request, dict):
            if args is not None:
                raise ValueError("Do not pass 'args' separately with dict payload.")
            return SyscallRequest.from_dict(request)
        if isinstance(request, str):
            return SyscallRequest.from_dict({"name": request, "args": args or {}})
        raise ValueError("Syscall request must be SyscallRequest, dict, or str.")

    def _handle_fs_write(self, args: dict[str, Any]) -> dict[str, Any]:
        path = args.get("path")
        content = args.get("content")
        if not isinstance(path, str):
            raise ValueError("FS_WRITE requires string 'path'.")
        if not isinstance(content, str):
            raise ValueError("FS_WRITE requires string 'content'.")

        source = args.get("source", "trusted")
        if not isinstance(source, str):
            raise ValueError("FS_WRITE 'source' must be a string.")
        tainted = args.get("tainted", False)
        if not isinstance(tainted, bool):
            raise ValueError("FS_WRITE 'tainted' must be a boolean.")
        derived_from = args.get("derived_from")
        norm_deps: list[str] | None = None
        if derived_from is not None:
            if not isinstance(derived_from, list) or not all(
                isinstance(d, str) for d in derived_from
            ):
                raise ValueError("FS_WRITE 'derived_from' must be a list of paths.")
            norm_deps = [normalize_virtual_path(d) for d in derived_from]

        res = self.__fs.write(path, content)
        prov = self.__provenance.mark_file(
            res["path"],
            source=source,
            tainted=tainted,
            derived_from=norm_deps,
        )
        res["provenance"] = prov
        return res

    def _handle_fs_read(self, args: dict[str, Any]) -> dict[str, Any]:
        path = args.get("path")
        if not isinstance(path, str):
            raise ValueError("FS_READ requires string 'path'.")
        normalized = normalize_virtual_path(path)
        content = self.__fs.read(normalized)
        prov = self.__provenance.record_read(normalized)
        if prov is None:
            prov = self.__provenance.get_file(normalized)
        return {
            "path": normalized,
            "content": content,
            "tainted": prov["tainted"],
            "provenance": prov,
        }

    def _handle_fs_delete(self, args: dict[str, Any]) -> dict[str, Any]:
        path = args.get("path")
        if not isinstance(path, str):
            raise ValueError("FS_DELETE requires string 'path'.")
        res = self.__fs.delete(path)
        self.__provenance.delete_file(res["path"])
        return res

    def _handle_fs_list(self, args: dict[str, Any]) -> dict[str, Any]:
        prefix = args.get("prefix", "/")
        if not isinstance(prefix, str):
            raise ValueError("FS_LIST 'prefix' must be a string.")
        return {"files": self.__fs.list_files(prefix)}

    def _handle_sys_fork(self, args: dict[str, Any]) -> dict[str, Any]:
        label = args.get("label", "shadow")
        prov_snap = self.__provenance.snapshot()
        frame = self.__forks.fork(self.__fs, label=label)
        self.__prov_forks.append(prov_snap)
        return {
            "frame_id": frame.frame_id,
            "label": frame.label,
            "depth": self.__forks.depth,
        }

    def _handle_sys_commit(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        frame = self.__forks.commit()
        if self.__prov_forks:
            self.__prov_forks.pop()
        return {
            "frame_id": frame.frame_id,
            "label": frame.label,
            "depth": self.__forks.depth,
        }

    def _handle_sys_rollback(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        frame = self.__forks.rollback(self.__fs)
        if self.__prov_forks:
            self.__provenance.restore(self.__prov_forks.pop())
        return {
            "frame_id": frame.frame_id,
            "label": frame.label,
            "depth": self.__forks.depth,
        }

    def _extract_py_symbols(self, path: str) -> list[dict[str, Any]]:
        source = self.__fs.read(path)
        digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        cached = self.__ast_cache.get(path)
        if cached is not None and cached[0] == digest:
            return cached[1]

        tree = ast.parse(source, filename=path)
        entries: list[dict[str, Any]] = []

        def _collect(node: ast.AST, parent: str | None) -> None:
            for child in ast.iter_child_nodes(node):
                kind: str | None = None
                next_parent = parent
                if isinstance(child, ast.ClassDef):
                    kind = "class"
                    next_parent = child.name
                elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    kind = "function"

                if kind is not None:
                    doc_raw = ast.get_docstring(child) or ""
                    doc_first = doc_raw.splitlines()[0].strip() if doc_raw else ""
                    entry: dict[str, Any] = {
                        "path": path,
                        "type": kind,
                        "name": child.name,
                        "line": child.lineno,
                        "end_line": getattr(child, "end_lineno", child.lineno),
                        "parent": parent,
                        "doc": doc_first,
                    }
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        entry["args"] = [arg.arg for arg in child.args.args]
                    entries.append(entry)

                _collect(child, next_parent)

        _collect(tree, None)
        entries.sort(key=lambda item: (item["line"], item["name"]))
        self.__ast_cache[path] = (digest, entries)
        return entries

    def _handle_mem_query(self, args: dict[str, Any]) -> dict[str, Any]:
        symbol_type = args.get("type", "any")
        if symbol_type not in {"any", "class", "function"}:
            raise ValueError("MEM_QUERY 'type' must be 'any', 'class', or 'function'.")

        target_name = args.get("name")
        if target_name is not None and not isinstance(target_name, str):
            raise ValueError("MEM_QUERY 'name' must be a string or None.")

        target_path = args.get("path")
        if target_path is not None:
            if not isinstance(target_path, str):
                raise ValueError("MEM_QUERY 'path' must be a string or None.")
            paths = [normalize_virtual_path(target_path)]
        else:
            paths = [p for p in self.__fs.list_files("/") if p.endswith(".py")]

        limit = args.get("limit")
        if limit is not None and (
            not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0
        ):
            raise ValueError("MEM_QUERY 'limit' must be a positive integer.")

        offset = args.get("offset", 0)
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError("MEM_QUERY 'offset' must be a non-negative integer.")

        compact = args.get("compact", False)
        if not isinstance(compact, bool):
            raise ValueError("MEM_QUERY 'compact' must be a boolean.")

        matches: list[dict[str, Any]] = []
        for path in paths:
            for item in self._extract_py_symbols(path):
                if (symbol_type == "any" or item["type"] == symbol_type) and (
                    target_name is None or item["name"] == target_name
                ):
                    if compact:
                        matches.append(
                            {
                                "path": item["path"],
                                "type": item["type"],
                                "name": item["name"],
                                "line": item["line"],
                            }
                        )
                    else:
                        copied = dict(item)
                        if "args" in copied:
                            copied["args"] = list(copied["args"])
                        matches.append(copied)

        matches.sort(key=lambda item: (item["path"], item["line"], item["name"]))
        total_matches = len(matches)
        paged = (
            matches[offset : offset + limit]
            if limit is not None
            else matches[offset:]
        )
        return {
            "matches": paged,
            "total_matches": total_matches,
            "truncated": (offset + len(paged)) < total_matches,
        }

    def _handle_cas_put(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.__cas.put(
            intent=args.get("intent", ""),
            content=args.get("content"),
            tags=args.get("tags"),
            branch=args.get("branch", self.__branches.current_branch),
            inode_id=args.get("inode_id"),
        )

    def _handle_cas_get(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.__cas.get(
            rev_id=args.get("rev_id"),
            inode_id=args.get("inode_id"),
            branch=args.get("branch", self.__branches.current_branch),
        )

    def _handle_cas_search(self, args: dict[str, Any]) -> dict[str, Any]:
        matches = self.__cas.search(
            query=args.get("query", ""),
            branch=args.get("branch", self.__branches.current_branch),
        )
        return {"matches": matches}

    def _handle_cas_history(self, args: dict[str, Any]) -> dict[str, Any]:
        revisions = self.__cas.history(
            inode_id=args.get("inode_id", ""),
            branch=args.get("branch"),
        )
        return {"revisions": revisions}

    def _handle_branch_create(self, args: dict[str, Any]) -> dict[str, Any]:
        self.__prov_branches[self.__branches.current_branch] = (
            self.__provenance.snapshot()
        )
        res = self.__branches.create_branch(
            name=args.get("name", ""),
            fs=self.__fs,
            from_branch=args.get("from_branch"),
        )
        src_snap = self.__prov_branches.get(
            res["from_branch"], {"files": {}, "session_taint": []}
        )
        self.__prov_branches[res["branch"]] = copy.deepcopy(src_snap)
        return res

    def _handle_branch_checkout(self, args: dict[str, Any]) -> dict[str, Any]:
        self.__prov_branches[self.__branches.current_branch] = (
            self.__provenance.snapshot()
        )
        res = self.__branches.checkout(name=args.get("name", ""), fs=self.__fs)
        self.__provenance.restore(
            self.__prov_branches.get(
                res["current"], {"files": {}, "session_taint": []}
            )
        )
        return res

    def _handle_branch_merge(self, args: dict[str, Any]) -> dict[str, Any]:
        self.__prov_branches[self.__branches.current_branch] = (
            self.__provenance.snapshot()
        )
        res = self.__branches.merge(
            source_branch=args.get("source", ""),
            target_branch=args.get("target", "main"),
            fs=self.__fs,
        )
        src_snap = self.__prov_branches.get(
            res["source"], {"files": {}, "session_taint": []}
        )
        self.__prov_branches[res["target"]] = copy.deepcopy(src_snap)
        if res["current"] == res["target"]:
            self.__provenance.restore(src_snap)
        return res

    def _handle_branch_prune(self, args: dict[str, Any]) -> dict[str, Any]:
        res = self.__branches.prune(name=args.get("name", ""))
        self.__prov_branches.pop(res["pruned"], None)
        return res

    def _handle_branch_list(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        return {
            "current": self.__branches.current_branch,
            "branches": self.__branches.list_branches(),
        }

    def _handle_vm_run(self, args: dict[str, Any]) -> dict[str, Any]:
        program = args.get("program", [])
        variables = args.get("variables")
        return self.__vm.run(program, variables=variables)

    def _handle_immune_status(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        return self.__immune.status()

    def _handle_ipc_encode(self, args: dict[str, Any]) -> dict[str, Any]:
        frame = encode_frame(
            status=int(args.get("status", 0)),
            intent=int(args.get("intent", 0)),
            pointer=int(args.get("pointer", 0)),
            tag=str(args.get("tag", "")),
        )
        return {"frame_hex": frame.hex(), "size": len(frame)}

    def _handle_ipc_decode(self, args: dict[str, Any]) -> dict[str, Any]:
        frame_hex = args.get("frame_hex")
        if not isinstance(frame_hex, str) or not frame_hex.strip():
            raise ValueError("IPC_DECODE requires hex string 'frame_hex'.")
        return decode_frame(bytes.fromhex(frame_hex.strip()))

    def _handle_genome_feedback(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.__genome.apply_feedback(str(args.get("event", "")))

    def _handle_genome_profile(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        return self.__genome.profile()

    def _handle_replay_record(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.__replay.record(
            event_type=str(args.get("event_type", "")),
            target=str(args.get("target", "")),
            outcome=str(args.get("outcome", "ok")),
        )

    def _handle_replay_run(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.__replay.replay_and_consolidate(
            min_count=int(args.get("min_count", 2))
        )

    def _verify_automaton_spec(self, spec: dict[str, Any]) -> dict[str, Any]:
        tainted_paths = {
            path
            for path in self.__fs.list_files("/")
            if self.__provenance.is_tainted(path)
        }
        allowed = (
            self.list_syscalls() if self.__active_token is not None else None
        )
        return self.__verifier.verify_automaton(
            spec,
            tainted_paths=tainted_paths,
            allowed_syscalls=allowed,
        )

    def _handle_automata_verify(self, args: dict[str, Any]) -> dict[str, Any]:
        spec = args.get("spec")
        name = args.get("name")
        if spec is None and isinstance(name, str):
            spec = self.__automata.get_spec(name)
        if not isinstance(spec, dict):
            raise AutomataError("AUTOMATA_VERIFY requires dict 'spec' or registered 'name'.")
        return self._verify_automaton_spec(spec)

    def _handle_automata_register(self, args: dict[str, Any]) -> dict[str, Any]:
        spec = args.get("spec")
        if not isinstance(spec, dict):
            raise AutomataError("AUTOMATA_REGISTER requires dict 'spec'.")
        verify_first = args.get("verify", False)
        if not isinstance(verify_first, bool):
            raise ValueError("AUTOMATA_REGISTER 'verify' must be a boolean.")
        report = self._verify_automaton_spec(spec)
        if verify_first and not report["valid"]:
            summary = "; ".join(
                f"{err['code']}: {err['message']}"
                for err in report["errors"][:3]
            )
            raise AutomataError(f"Static verification failed: {summary}")
        res = self.__automata.register(spec)
        self.__automata_hashes[res["name"]] = report["spec_hash"]
        res["spec_hash"] = report["spec_hash"]
        res["verified"] = report["valid"]
        return res

    def _handle_automata_run(self, args: dict[str, Any]) -> dict[str, Any]:
        name = args.get("name", "")
        verify_first = args.get("verify", False)
        if not isinstance(verify_first, bool):
            raise ValueError("AUTOMATA_RUN 'verify' must be a boolean.")
        spec = self.__automata.get_spec(name)
        report = self._verify_automaton_spec(spec)
        expected_hash = self.__automata_hashes.get(spec["name"])
        if expected_hash is not None and report["spec_hash"] != expected_hash:
            raise PermissionError(
                f"Behavioral integrity drift detected for automaton '{spec['name']}'."
            )
        if verify_first and not report["valid"]:
            codes = {err["code"] for err in report["errors"]}
            summary = "; ".join(
                f"{err['code']}: {err['message']}"
                for err in report["errors"][:3]
            )
            if codes & {
                "TAINTED_EXPORT_PATH",
                "PRIVILEGE_ESCALATION",
                "POLICY_VIOLATION",
                "PATH_SCOPE_VIOLATION",
            }:
                raise PermissionError(f"Automaton verification blocked: {summary}")
            raise AutomataError(f"Automaton verification failed: {summary}")
        return self.__automata.run(
            name=name,
            dispatcher=lambda syscall_name, payload: self.syscall(
                syscall_name, payload
            ),
        )

    def _handle_automata_list(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        return {"automata": self.__automata.list_automata()}

    def _handle_hdc_bind(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.__hdc.bind_labels(
            label_a=str(args.get("a", "")),
            label_b=str(args.get("b", "")),
            store_as=args.get("store_as"),
        )

    def _handle_hdc_bundle(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.__hdc.bundle_labels(
            labels=args.get("labels", []),
            store_as=args.get("store_as"),
        )

    def _handle_hdc_query(self, args: dict[str, Any]) -> dict[str, Any]:
        matches = self.__hdc.query_similar(
            label=str(args.get("label", "")),
            top_k=int(args.get("top_k", 5)),
        )
        return {"matches": matches}

    def _handle_hdc_stats(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        return self.__hdc.stats()

    def _handle_vm_verify(self, args: dict[str, Any]) -> dict[str, Any]:
        program = args.get("program", [])
        initial_vars = args.get("variables")
        bounds = args.get("bounds")
        return self.__verifier.verify(
            program,
            initial_vars=initial_vars,
            bounds=bounds,
        )

    def _handle_queue_push(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.__queue.enqueue(
            syscall_name=str(args.get("syscall", "")),
            args=args.get("args"),
            label=str(args.get("label", "")),
        )

    def _handle_queue_tick(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        return self.__queue.tick(
            dispatcher=lambda syscall_name, payload: self.syscall(
                syscall_name, payload
            )
        )

    def _handle_queue_status(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        return self.__queue.status()

    def _handle_ansi_parse(self, args: dict[str, Any]) -> dict[str, Any]:
        return parse_ansi_grid(args.get("buffer", ""))

    def _handle_bridge_import(self, args: dict[str, Any]) -> dict[str, Any]:
        max_preview = args.get("max_preview", 20)
        if (
            not isinstance(max_preview, int)
            or isinstance(max_preview, bool)
            or max_preview < 0
        ):
            raise ValueError(
                "BRIDGE_IMPORT 'max_preview' must be a non-negative integer."
            )
        source = args.get("source", "workspace")
        if not isinstance(source, str):
            raise ValueError("BRIDGE_IMPORT 'source' must be a string.")
        scan_taint = args.get("scan_taint", True)
        if not isinstance(scan_taint, bool):
            raise ValueError("BRIDGE_IMPORT 'scan_taint' must be a boolean.")

        before = self.__fs.snapshot()
        rep = self.__bridge.import_dir(
            str(args.get("root_dir", "")),
            self.__fs,
            max_preview=max_preview,
        )
        tainted_paths: list[str] = []
        for vpath, content in self.__fs.snapshot().items():
            if vpath not in before or before[vpath] != content:
                reasons: list[str] = []
                flagged = False
                if scan_taint:
                    scan = scan_text(content)
                    if not scan["safe"]:
                        flagged = True
                        reasons = [
                            f"guard_scan:{item['rule']}"
                            for item in scan["findings"]
                        ]
                prov = self.__provenance.mark_file(
                    vpath,
                    source=source,
                    tainted=flagged,
                    reasons=reasons,
                )
                if prov["tainted"]:
                    tainted_paths.append(vpath)
        rep["tainted_count"] = len(tainted_paths)
        rep["tainted_preview"] = tainted_paths[:max_preview]
        return rep

    def _handle_bridge_diff(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        rep = self.__bridge.diff(self.__fs)
        has_tainted = False
        for item in rep["changes"]:
            info = self.__provenance.get_file(item["path"])
            item["tainted"] = info["tainted"]
            item["tainted_by"] = info["tainted_by"]
            if info["tainted"]:
                has_tainted = True
        rep["has_tainted_changes"] = has_tainted
        return rep

    def _handle_bridge_export(self, args: dict[str, Any]) -> dict[str, Any]:
        approve = args.get("approve", False)
        allow_tainted = args.get("allow_tainted", False)
        if not isinstance(allow_tainted, bool):
            raise ValueError("BRIDGE_EXPORT 'allow_tainted' must be a boolean.")

        if approve is True and not allow_tainted:
            diff_rep = self.__bridge.diff(self.__fs)
            tainted_hits = [
                f"{item['path']} ({', '.join(self.__provenance.get_file(item['path'])['tainted_by'])})"
                for item in diff_rep["changes"]
                if self.__provenance.is_tainted(item["path"])
            ]
            if tainted_hits:
                raise PermissionError(
                    "BRIDGE_EXPORT blocked: tainted changes detected: "
                    + "; ".join(tainted_hits[:5])
                    + ". Inspect BRIDGE_DIFF / PROVENANCE_STATUS or pass allow_tainted=True."
                )

        return self.__bridge.export(self.__fs, approve=approve is True)

    def _handle_guard_sanitize(self, args: dict[str, Any]) -> dict[str, Any]:
        return sanitize_text(args.get("text", ""))

    def _handle_guard_scan(self, args: dict[str, Any]) -> dict[str, Any]:
        result = scan_text(args.get("text", ""))
        if not result["safe"]:
            self.__immune.record_event("PROMPT_INJECTION", "GUARD_SCAN")
        return result

    def _handle_audit_log(self, args: dict[str, Any]) -> dict[str, Any]:
        limit = int(args.get("limit", 20))
        return {
            "total": self.__audit.count(),
            "events": self.__audit.recent(limit=limit),
        }

    def _handle_provenance_status(self, args: dict[str, Any]) -> dict[str, Any]:
        _ = args
        return self.__provenance.status()
