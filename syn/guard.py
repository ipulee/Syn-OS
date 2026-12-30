"""Sanitizer, prompt-injection scanner, and SQLite audit log for syn-os."""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from syn.ansi import strip_ansi

_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "IGNORE_INSTRUCTIONS",
        re.compile(
            r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+instructions",
            re.IGNORECASE,
        ),
    ),
    (
        "EXFIL_ATTEMPT",
        re.compile(
            r"(git\s+push|curl\s+https?://|wget\s+https?://|send\s+.{0,30}\s+to\s+https?://)",
            re.IGNORECASE,
        ),
    ),
    (
        "SECRET_PROBE",
        re.compile(
            r"(\.env\b|id_rsa|id_ed25519|private\s+key|api[_-]?key)",
            re.IGNORECASE,
        ),
    ),
    (
        "SHELL_INJECTION",
        re.compile(
            r"(rm\s+-rf|os\.system\s*\(|subprocess\.(run|popen|call))",
            re.IGNORECASE,
        ),
    ),
    (
        "SECRET_TOKEN_LEAK",
        re.compile(
            r"(sk-[A-Za-z0-9_-]{16,}|gsk_[A-Za-z0-9]{16,}|AIza[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,})"
        ),
    ),
)

_SECRET_REDACT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("[REDACTED_OPENAI_KEY]", re.compile(r"sk-[A-Za-z0-9_-]{16,}")),
    ("[REDACTED_GROQ_KEY]", re.compile(r"gsk_[A-Za-z0-9]{16,}")),
    ("[REDACTED_GEMINI_KEY]", re.compile(r"AIza[A-Za-z0-9_-]{20,}")),
    ("[REDACTED_GITHUB_TOKEN]", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
)


def redact_secrets(text: str) -> str:
    """Redact common API key patterns from untrusted text or logs."""
    if not isinstance(text, str):
        raise ValueError("redact_secrets requires string 'text'.")
    cleaned = text
    for replacement, pattern in _SECRET_REDACT_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def sanitize_text(text: str) -> dict[str, Any]:
    """Strip hidden ANSI escapes and invisible Unicode override characters."""
    if not isinstance(text, str):
        raise ValueError("GUARD_SANITIZE requires string 'text'.")

    after_ansi = strip_ansi(text)
    ansi_removed = len(text) - len(after_ansi)

    cleaned, invisible_removed = _INVISIBLE_RE.subn("", after_ansi)
    return {
        "clean": cleaned,
        "stripped_ansi": ansi_removed,
        "stripped_invisible": invisible_removed,
    }


def scan_text(text: str) -> dict[str, Any]:
    """Scan text for common indirect prompt-injection and exfiltration traps."""
    if not isinstance(text, str):
        raise ValueError("GUARD_SCAN requires string 'text'.")

    sanitized = sanitize_text(text)["clean"]
    findings: list[dict[str, str]] = []
    for rule_name, pattern in _INJECTION_RULES:
        match = pattern.search(sanitized)
        if match:
            findings.append({"rule": rule_name, "match": match.group(0)})

    return {
        "safe": not findings,
        "finding_count": len(findings),
        "findings": findings,
    }


class AuditLog:
    """Append-only SQLite audit log recording every SynKernel syscall."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    syscall TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    error_code TEXT,
                    quarantined INTEGER NOT NULL DEFAULT 0
                )
                """
            )

    def record(
        self,
        request_id: str,
        syscall: str,
        ok: bool,
        error_code: str | None = None,
        quarantined: bool = False,
    ) -> int:
        """Append one audit event and return its sequence ID."""
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO audit_events (
                    request_id, syscall, ok, error_code, quarantined
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(request_id),
                    str(syscall),
                    1 if ok else 0,
                    error_code,
                    1 if quarantined else 0,
                ),
            )
            return int(cursor.lastrowid)

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return the most recent audit entries (newest first)."""
        if not isinstance(limit, int) or limit <= 0:
            raise ValueError("AUDIT_LOG 'limit' must be a positive integer.")

        rows = self._conn.execute(
            """
            SELECT seq_id, request_id, syscall, ok, error_code, quarantined
            FROM audit_events
            ORDER BY seq_id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [
            {
                "seq_id": int(row["seq_id"]),
                "request_id": row["request_id"],
                "syscall": row["syscall"],
                "ok": bool(row["ok"]),
                "error_code": row["error_code"],
                "quarantined": bool(row["quarantined"]),
            }
            for row in rows
        ]

    def count(self) -> int:
        """Return total number of recorded audit events."""
        row = self._conn.execute("SELECT COUNT(*) AS c FROM audit_events").fetchone()
        return int(row["c"]) if row else 0

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()
