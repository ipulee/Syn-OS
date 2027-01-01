"""Offline-verifiable, HMAC-chained capability tokens with schema pinning.

Pure Python stdlib implementation supporting:
- monotonic attenuation across delegated caveats (IETF AATs / Macaroon style),
- exact tool inputSchema hash pinning (anti-SchemaCaps),
- per-call budgets, TTL expiration, revocation, and path-prefix boundaries,
- permission-filtered tool visibility for MCP tools/list discovery.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import time
import uuid
from typing import Any

from syn.fs import InvalidPathError, normalize_virtual_path

PATH_SCOPED_SYSCALLS = frozenset(
    {"FS_READ", "FS_WRITE", "FS_DELETE", "FS_LIST", "MEM_QUERY"}
)
HIGH_RISK_SYSCALLS = frozenset({"BRIDGE_EXPORT", "FS_DELETE"})
DEFAULT_MAX_DEPTH = 4


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_schema_hash(schema: dict[str, Any]) -> str:
    """Return deterministic SHA-256 hex digest for a tool inputSchema."""
    if not isinstance(schema, dict):
        raise ValueError("Tool schema must be a dictionary.")
    return hashlib.sha256(_canonical_bytes(schema)).hexdigest()


def _is_within_prefix(path: str, prefix: str) -> bool:
    norm_prefix = normalize_virtual_path(prefix)
    norm_path = normalize_virtual_path(path)
    if norm_prefix == "/":
        return True
    return norm_path == norm_prefix or norm_path.startswith(norm_prefix + "/")


def _hmac_hex(key: bytes, payload: dict[str, Any]) -> str:
    return hmac.new(key, _canonical_bytes(payload), hashlib.sha256).hexdigest()


class CapabilityManager:
    """Issues, attenuates, verifies, revokes, and enforces capability tokens."""

    def __init__(
        self,
        root_secret: bytes | None = None,
        *,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> None:
        if root_secret is not None and (
            not isinstance(root_secret, (bytes, bytearray)) or not root_secret
        ):
            raise ValueError("root_secret must be non-empty bytes.")
        if not isinstance(max_depth, int) or max_depth <= 0:
            raise ValueError("max_depth must be a positive integer.")
        self._root_secret = bytes(root_secret) if root_secret else secrets.token_bytes(32)
        self._max_depth = max_depth
        self._usage: dict[str, int] = {}
        self._revoked: set[str] = set()

    def issue(
        self,
        allowed_syscalls: list[str],
        *,
        path_prefix: str = "/",
        max_calls: int = 10,
        ttl_seconds: float | None = None,
        schema_map: dict[str, dict[str, Any]] | None = None,
        allow_tainted: bool = False,
        single_use: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Issue a root HMAC-signed capability token."""
        clean_syscalls = self._clean_syscalls(allowed_syscalls)
        norm_prefix = normalize_virtual_path(path_prefix)
        if not isinstance(max_calls, int) or isinstance(max_calls, bool) or max_calls <= 0:
            raise ValueError("max_calls must be a positive integer.")
        if single_use:
            max_calls = 1
        if not isinstance(allow_tainted, bool):
            raise ValueError("allow_tainted must be a boolean.")

        current_ts = time.time() if now is None else float(now)
        expires_at: float | None = None
        if ttl_seconds is not None:
            if not isinstance(ttl_seconds, (int, float)) or ttl_seconds <= 0:
                raise ValueError("ttl_seconds must be a positive number.")
            expires_at = round(current_ts + float(ttl_seconds), 6)

        pins: dict[str, str] = {}
        if schema_map is not None:
            for name in clean_syscalls:
                if name not in schema_map:
                    raise ValueError(f"Missing schema definition for pinning: {name}")
                pins[name] = compute_schema_hash(schema_map[name])

        caveat = {
            "token_id": f"cap_{uuid.uuid4().hex[:12]}",
            "allowed_syscalls": clean_syscalls,
            "path_prefix": norm_prefix,
            "max_calls": max_calls,
            "expires_at": expires_at,
            "schema_hashes": pins,
            "allow_tainted": allow_tainted,
            "single_use": bool(single_use),
        }
        sig = _hmac_hex(self._root_secret, caveat)
        return {"caveats": [caveat], "signature": sig}

    def attenuate(
        self,
        parent_token: dict[str, Any],
        *,
        allowed_syscalls: list[str] | None = None,
        path_prefix: str | None = None,
        max_calls: int | None = None,
        ttl_seconds: float | None = None,
        allow_tainted: bool | None = None,
        single_use: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Derive a strictly narrower child token chained to `parent_token`."""
        current_ts = time.time() if now is None else float(now)
        effective = self.verify_token(parent_token, now=current_ts)
        chain: list[dict[str, Any]] = copy.deepcopy(parent_token["caveats"])
        if len(chain) >= self._max_depth:
            raise PermissionError(
                f"Delegation depth limit reached ({self._max_depth})."
            )

        parent_set = set(effective["allowed_syscalls"])
        if allowed_syscalls is None:
            child_syscalls = list(effective["allowed_syscalls"])
        else:
            child_syscalls = self._clean_syscalls(allowed_syscalls)
            extra = set(child_syscalls) - parent_set
            if extra:
                raise PermissionError(
                    f"Cannot widen allowed_syscalls: {sorted(extra)}"
                )

        parent_prefix = effective["path_prefix"]
        if path_prefix is None:
            child_prefix = parent_prefix
        else:
            child_prefix = normalize_virtual_path(path_prefix)
            if not _is_within_prefix(child_prefix, parent_prefix):
                raise PermissionError(
                    f"Cannot widen path_prefix {child_prefix!r} outside {parent_prefix!r}."
                )

        parent_remaining = max(
            0, effective["max_calls"] - self._usage.get(effective["token_id"], 0)
        )
        child_single = effective["single_use"] if single_use is None else bool(single_use)
        if max_calls is None:
            child_max = 1 if child_single else min(effective["max_calls"], parent_remaining)
        else:
            if not isinstance(max_calls, int) or isinstance(max_calls, bool) or max_calls <= 0:
                raise ValueError("max_calls must be a positive integer.")
            if max_calls > effective["max_calls"] or max_calls > parent_remaining:
                raise PermissionError(
                    f"Cannot widen max_calls ({max_calls}) beyond parent remaining ({parent_remaining})."
                )
            child_max = 1 if child_single else max_calls
        if child_single and child_max != 1:
            raise PermissionError("single_use token requires max_calls=1.")
        if child_max <= 0:
            raise PermissionError("Parent capability budget is exhausted.")

        parent_exp = effective["expires_at"]
        child_exp = parent_exp
        if ttl_seconds is not None:
            if not isinstance(ttl_seconds, (int, float)) or ttl_seconds <= 0:
                raise ValueError("ttl_seconds must be a positive number.")
            req_exp = round(current_ts + float(ttl_seconds), 6)
            if parent_exp is not None and req_exp > parent_exp:
                raise PermissionError("Cannot widen token TTL beyond parent expires_at.")
            child_exp = req_exp

        parent_tainted = effective["allow_tainted"]
        if allow_tainted is None:
            child_tainted = parent_tainted
        else:
            if not isinstance(allow_tainted, bool):
                raise ValueError("allow_tainted must be a boolean.")
            if allow_tainted and not parent_tainted:
                raise PermissionError("Cannot widen allow_tainted from False to True.")
            child_tainted = allow_tainted

        child_pins = {
            name: effective["schema_hashes"][name]
            for name in child_syscalls
            if name in effective["schema_hashes"]
        }
        caveat = {
            "token_id": f"cap_{uuid.uuid4().hex[:12]}",
            "allowed_syscalls": child_syscalls,
            "path_prefix": child_prefix,
            "max_calls": child_max,
            "expires_at": child_exp,
            "schema_hashes": child_pins,
            "allow_tainted": child_tainted,
            "single_use": child_single,
        }
        parent_sig = bytes.fromhex(parent_token["signature"])
        child_sig = _hmac_hex(parent_sig, caveat)
        chain.append(caveat)
        return {"caveats": chain, "signature": child_sig}

    def verify_token(
        self,
        token: dict[str, Any],
        *,
        current_schemas: dict[str, dict[str, Any]] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Verify HMAC chain integrity, revocation, expiry, and monotonicity."""
        if not isinstance(token, dict):
            raise PermissionError("Capability token must be a dictionary.")
        caveats = token.get("caveats")
        signature = token.get("signature")
        if not isinstance(caveats, list) or not caveats:
            raise PermissionError("Capability token missing caveat chain.")
        if not isinstance(signature, str) or not signature:
            raise PermissionError("Capability token missing signature.")

        current_ts = time.time() if now is None else float(now)
        key = self._root_secret
        prev: dict[str, Any] | None = None
        computed_sig = ""
        for idx, cav in enumerate(caveats):
            if not isinstance(cav, dict):
                raise PermissionError(f"Invalid caveat at index {idx}.")
            tid = cav.get("token_id")
            if not isinstance(tid, str) or not tid:
                raise PermissionError(f"Missing token_id at caveat {idx}.")
            if tid in self._revoked:
                raise PermissionError(f"Capability token revoked: {tid}")
            exp = cav.get("expires_at")
            if exp is not None and current_ts > float(exp):
                raise PermissionError(f"Capability token expired: {tid}")

            if prev is not None:
                if not set(cav["allowed_syscalls"]).issubset(set(prev["allowed_syscalls"])):
                    raise PermissionError("Invalid widened allowed_syscalls in chain.")
                if not _is_within_prefix(cav["path_prefix"], prev["path_prefix"]):
                    raise PermissionError("Invalid widened path_prefix in chain.")
                if int(cav["max_calls"]) > int(prev["max_calls"]):
                    raise PermissionError("Invalid widened max_calls in chain.")
                if prev["expires_at"] is not None and (
                    cav["expires_at"] is None
                    or float(cav["expires_at"]) > float(prev["expires_at"])
                ):
                    raise PermissionError("Invalid widened expires_at in chain.")
                if cav["allow_tainted"] and not prev["allow_tainted"]:
                    raise PermissionError("Invalid widened allow_tainted in chain.")
                for name, pinned in cav.get("schema_hashes", {}).items():
                    if name in prev.get("schema_hashes", {}) and (
                        prev["schema_hashes"][name] != pinned
                    ):
                        raise PermissionError(
                            f"Invalid schema pin override for {name} in chain."
                        )

            computed_sig = _hmac_hex(key, cav)
            key = bytes.fromhex(computed_sig)
            prev = cav

        if not hmac.compare_digest(computed_sig, signature):
            raise PermissionError("Capability token signature verification failed.")

        assert prev is not None
        if current_schemas is not None:
            for name, expected_hash in prev.get("schema_hashes", {}).items():
                if name in current_schemas:
                    actual_hash = compute_schema_hash(current_schemas[name])
                    if not hmac.compare_digest(expected_hash, actual_hash):
                        raise PermissionError(
                            f"Schema drift detected for {name} (anti-SchemaCaps)."
                        )

        return {
            **copy.deepcopy(prev),
            "depth": len(caveats) - 1,
            "chain_ids": [c["token_id"] for c in caveats],
        }

    def authorize(
        self,
        token: dict[str, Any],
        syscall_name: str,
        args: dict[str, Any] | None = None,
        *,
        current_schemas: dict[str, dict[str, Any]] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Authorize one syscall invocation and consume 1 call from budget."""
        effective = self.verify_token(
            token, current_schemas=current_schemas, now=now
        )
        if syscall_name not in effective["allowed_syscalls"]:
            raise PermissionError(
                f"Capability token denies syscall: {syscall_name}"
            )

        payload = args or {}
        if syscall_name in PATH_SCOPED_SYSCALLS:
            raw_path = payload.get("path") if syscall_name != "FS_LIST" else payload.get("prefix", "/")
            if raw_path is not None:
                if not isinstance(raw_path, str):
                    raise PermissionError(f"Invalid path argument for {syscall_name}.")
                try:
                    in_scope = _is_within_prefix(raw_path, effective["path_prefix"])
                except InvalidPathError as exc:
                    raise PermissionError(str(exc)) from exc
                if not in_scope:
                    raise PermissionError(
                        f"Path {raw_path!r} escapes token prefix {effective['path_prefix']!r}."
                    )

        if syscall_name == "BRIDGE_EXPORT" and payload.get("allow_tainted") is True:
            if not effective["allow_tainted"]:
                raise PermissionError(
                    "Capability token denies allow_tainted=True on BRIDGE_EXPORT."
                )

        # Enforce remaining budget across every ancestor link in the chain.
        chain_ids = effective["chain_ids"]
        caveats = token["caveats"]
        for cav in caveats:
            tid = cav["token_id"]
            if self._usage.get(tid, 0) >= int(cav["max_calls"]):
                raise PermissionError(f"Capability budget exhausted: {tid}")

        for cav in caveats:
            tid = cav["token_id"]
            self._usage[tid] = self._usage.get(tid, 0) + 1

        leaf_id = effective["token_id"]
        remaining = int(effective["max_calls"]) - self._usage[leaf_id]
        return {
            "token_id": leaf_id,
            "depth": effective["depth"],
            "remaining_calls": remaining,
        }

    def visible_syscalls(
        self,
        token: dict[str, Any],
        available_syscalls: list[str],
        *,
        current_schemas: dict[str, dict[str, Any]] | None = None,
        now: float | None = None,
    ) -> list[str]:
        """Return only syscalls allowed by `token` whose pinned schemas still match."""
        effective = self.verify_token(token, current_schemas=None, now=now)
        allowed = set(effective["allowed_syscalls"])
        pins = effective.get("schema_hashes", {})
        visible: list[str] = []
        for name in available_syscalls:
            if name not in allowed:
                continue
            if current_schemas is not None and name in pins and name in current_schemas:
                actual = compute_schema_hash(current_schemas[name])
                if not hmac.compare_digest(pins[name], actual):
                    continue
            visible.append(name)
        return sorted(visible)

    def revoke(self, token_id: str) -> None:
        """Revoke a capability token ID (also invalidates all attenuated children)."""
        if not isinstance(token_id, str) or not token_id.strip():
            raise ValueError("token_id must be a non-empty string.")
        self._revoked.add(token_id.strip())

    @staticmethod
    def _clean_syscalls(syscalls: list[str]) -> list[str]:
        if not isinstance(syscalls, list) or not syscalls:
            raise ValueError("allowed_syscalls must be a non-empty list of strings.")
        cleaned = sorted({str(s).strip() for s in syscalls if str(s).strip()})
        if not cleaned:
            raise ValueError("allowed_syscalls must contain at least one syscall name.")
        return cleaned
