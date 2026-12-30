"""Content-Addressable Semantic Filesystem (CAS-FS) backed by SQLite."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any
import uuid

from syn.fs import VirtualFileNotFoundError


def _hash_content(content: str) -> str:
    """Return the SHA-256 hex digest for UTF-8 content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


class CASFS:
    """Immutable semantic inode store persisted in SQLite.

    Blobs are deduplicated by SHA-256 content hash, and every update appends
    a new immutable revision instead of overwriting previous content.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS objects (
                    content_hash TEXT PRIMARY KEY,
                    content TEXT NOT NULL,
                    size INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revisions (
                    rev_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inode_id TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    parent_rev INTEGER,
                    FOREIGN KEY(content_hash) REFERENCES objects(content_hash)
                )
                """
            )

    def put(
        self,
        intent: str,
        content: str,
        tags: list[str] | None = None,
        branch: str = "main",
        inode_id: str | None = None,
    ) -> dict[str, Any]:
        """Store content as an immutable semantic inode revision."""
        if not isinstance(intent, str) or not intent.strip():
            raise ValueError("CAS 'intent' must be a non-empty string.")
        if not isinstance(content, str):
            raise ValueError("CAS 'content' must be a string.")
        if not isinstance(branch, str) or not branch.strip():
            raise ValueError("CAS 'branch' must be a non-empty string.")

        clean_tags: list[str] = []
        if tags is not None:
            if not isinstance(tags, list) or not all(
                isinstance(tag, str) for tag in tags
            ):
                raise ValueError("CAS 'tags' must be a list of strings.")
            clean_tags = sorted({tag.strip() for tag in tags if tag.strip()})

        clean_branch = branch.strip()
        clean_intent = intent.strip()
        resolved_inode = (
            inode_id.strip()
            if isinstance(inode_id, str) and inode_id.strip()
            else uuid.uuid4().hex[:12]
        )

        parent_row = self._conn.execute(
            """
            SELECT rev_id FROM revisions
            WHERE inode_id = ? AND branch = ?
            ORDER BY rev_id DESC LIMIT 1
            """,
            (resolved_inode, clean_branch),
        ).fetchone()
        parent_rev = int(parent_row["rev_id"]) if parent_row else None

        digest = _hash_content(content)
        with self._conn:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO objects (content_hash, content, size)
                VALUES (?, ?, ?)
                """,
                (digest, content, len(content)),
            )
            cursor = self._conn.execute(
                """
                INSERT INTO revisions (
                    inode_id, branch, intent, tags_json, content_hash, parent_rev
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    resolved_inode,
                    clean_branch,
                    clean_intent,
                    json.dumps(clean_tags),
                    digest,
                    parent_rev,
                ),
            )
            rev_id = int(cursor.lastrowid)

        return {
            "rev_id": rev_id,
            "inode_id": resolved_inode,
            "branch": clean_branch,
            "intent": clean_intent,
            "tags": clean_tags,
            "content_hash": digest,
            "parent_rev": parent_rev,
            "size": len(content),
        }

    def get(
        self,
        rev_id: int | None = None,
        inode_id: str | None = None,
        branch: str = "main",
    ) -> dict[str, Any]:
        """Fetch an immutable semantic inode revision by rev_id or inode_id."""
        if rev_id is not None:
            row = self._conn.execute(
                """
                SELECT r.*, o.content, o.size
                FROM revisions r
                JOIN objects o ON o.content_hash = r.content_hash
                WHERE r.rev_id = ?
                """,
                (int(rev_id),),
            ).fetchone()
        elif isinstance(inode_id, str) and inode_id.strip():
            row = self._conn.execute(
                """
                SELECT r.*, o.content, o.size
                FROM revisions r
                JOIN objects o ON o.content_hash = r.content_hash
                WHERE r.inode_id = ? AND r.branch = ?
                ORDER BY r.rev_id DESC LIMIT 1
                """,
                (inode_id.strip(), branch.strip()),
            ).fetchone()
        else:
            raise ValueError("CAS get requires 'rev_id' or 'inode_id'.")

        if row is None:
            raise VirtualFileNotFoundError("Semantic inode revision not found.")

        return self._row_to_dict(row, include_content=True)

    def search(self, query: str, branch: str = "main") -> list[dict[str, Any]]:
        """Search latest semantic inodes in a branch by intent, tags, or content."""
        if not isinstance(query, str) or not query.strip():
            raise ValueError("CAS 'query' must be a non-empty string.")

        needle = query.strip().lower()
        rows = self._conn.execute(
            """
            SELECT r.*, o.content, o.size
            FROM revisions r
            JOIN objects o ON o.content_hash = r.content_hash
            WHERE r.rev_id IN (
                SELECT MAX(rev_id) FROM revisions
                WHERE branch = ?
                GROUP BY inode_id
            )
            ORDER BY r.rev_id DESC
            """,
            (branch.strip(),),
        ).fetchall()

        matches: list[dict[str, Any]] = []
        for row in rows:
            tags = json.loads(row["tags_json"])
            haystack = " ".join(
                [row["intent"], " ".join(tags), row["content"]]
            ).lower()
            if needle in haystack:
                matches.append(self._row_to_dict(row, include_content=False))
        return matches

    def history(
        self, inode_id: str, branch: str | None = None
    ) -> list[dict[str, Any]]:
        """Return the immutable revision history for a semantic inode."""
        if not isinstance(inode_id, str) or not inode_id.strip():
            raise ValueError("CAS 'inode_id' must be a non-empty string.")

        if branch is not None:
            rows = self._conn.execute(
                """
                SELECT r.*, o.size
                FROM revisions r
                JOIN objects o ON o.content_hash = r.content_hash
                WHERE r.inode_id = ? AND r.branch = ?
                ORDER BY r.rev_id ASC
                """,
                (inode_id.strip(), branch.strip()),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT r.*, o.size
                FROM revisions r
                JOIN objects o ON o.content_hash = r.content_hash
                WHERE r.inode_id = ?
                ORDER BY r.rev_id ASC
                """,
                (inode_id.strip(),),
            ).fetchall()

        if not rows:
            raise VirtualFileNotFoundError(f"Inode not found: {inode_id}")

        return [self._row_to_dict(row, include_content=False) for row in rows]

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    @staticmethod
    def _row_to_dict(
        row: sqlite3.Row, include_content: bool
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "rev_id": int(row["rev_id"]),
            "inode_id": row["inode_id"],
            "branch": row["branch"],
            "intent": row["intent"],
            "tags": json.loads(row["tags_json"]),
            "content_hash": row["content_hash"],
            "parent_rev": row["parent_rev"],
            "size": int(row["size"]),
        }
        if include_content:
            payload["content"] = row["content"]
        return payload
