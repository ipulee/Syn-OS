"""Unit tests for CASFS immutable semantic inode store."""

from __future__ import annotations

import unittest

from syn.cas import CASFS
from syn.fs import VirtualFileNotFoundError


class TestCASFS(unittest.TestCase):
    """Test suite for SQLite-backed CAS-FS operations."""

    def setUp(self) -> None:
        self.cas = CASFS(":memory:")

    def tearDown(self) -> None:
        self.cas.close()

    def test_put_and_get_latest_and_revision(self) -> None:
        v1 = self.cas.put(
            intent="validate user token",
            content="def check(tok): return bool(tok)\n",
            tags=["auth", "token"],
        )
        v2 = self.cas.put(
            intent="validate user token strictly",
            content="def check(tok): return len(tok) > 5\n",
            tags=["auth", "security"],
            inode_id=v1["inode_id"],
        )

        self.assertEqual(v2["parent_rev"], v1["rev_id"])

        latest = self.cas.get(inode_id=v1["inode_id"])
        self.assertEqual(latest["rev_id"], v2["rev_id"])
        self.assertIn("len(tok)", latest["content"])

        old = self.cas.get(rev_id=v1["rev_id"])
        self.assertEqual(old["content"], "def check(tok): return bool(tok)\n")

    def test_deduplication_and_immutable_history(self) -> None:
        first = self.cas.put(intent="hello helper", content="x = 1\n")
        second = self.cas.put(
            intent="hello helper unchanged",
            content="x = 1\n",
            inode_id=first["inode_id"],
        )
        self.assertEqual(first["content_hash"], second["content_hash"])
        self.assertNotEqual(first["rev_id"], second["rev_id"])

        hist = self.cas.history(first["inode_id"])
        self.assertEqual(len(hist), 2)
        self.assertEqual(hist[0]["rev_id"], first["rev_id"])
        self.assertEqual(hist[1]["rev_id"], second["rev_id"])

    def test_search_by_intent_and_tags(self) -> None:
        self.cas.put(
            intent="calculate invoice total",
            content="def total(items): return sum(items)\n",
            tags=["billing", "math"],
        )
        self.cas.put(
            intent="verify login session",
            content="def verify(s): return s is not None\n",
            tags=["auth"],
        )

        billing = self.cas.search("billing")
        self.assertEqual(len(billing), 1)
        self.assertEqual(billing[0]["intent"], "calculate invoice total")

        auth = self.cas.search("login")
        self.assertEqual(len(auth), 1)
        self.assertEqual(auth[0]["intent"], "verify login session")

    def test_missing_record_raises(self) -> None:
        with self.assertRaises(VirtualFileNotFoundError):
            self.cas.get(rev_id=999)
        with self.assertRaises(VirtualFileNotFoundError):
            self.cas.history("does-not-exist")

    def test_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.cas.put(intent="", content="x")
        with self.assertRaises(ValueError):
            self.cas.search("")
        with self.assertRaises(ValueError):
            self.cas.get()


if __name__ == "__main__":
    unittest.main()
