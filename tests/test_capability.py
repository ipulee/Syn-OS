"""Adversarial unit tests for HMAC-chained capability tokens and schema pinning."""

from __future__ import annotations

import copy
import unittest

from syn.capability import CapabilityManager


class TestCapabilityManager(unittest.TestCase):
    """Verify monotonic attenuation, anti-tampering, SchemaCaps, and filtering."""

    def test_issue_and_authorize_scoped_token(self) -> None:
        schemas = {
            "FS_READ": {"type": "object", "properties": {"path": {"type": "string"}}},
            "FS_WRITE": {"type": "object", "properties": {"path": {"type": "string"}}},
        }
        mgr = CapabilityManager(root_secret=b"test-root-secret")
        tok = mgr.issue(
            ["FS_READ", "FS_WRITE"],
            path_prefix="/src",
            max_calls=2,
            schema_map=schemas,
        )
        ok = mgr.authorize(tok, "FS_READ", {"path": "/src/app.py"}, current_schemas=schemas)
        self.assertEqual(ok["remaining_calls"], 1)

        with self.assertRaises(PermissionError):
            mgr.authorize(tok, "FS_DELETE", {"path": "/src/app.py"}, current_schemas=schemas)

    def test_attenuate_narrows_and_blocks_widening(self) -> None:
        mgr = CapabilityManager(root_secret=b"secret-key")
        parent = mgr.issue(
            ["FS_READ", "FS_WRITE"],
            path_prefix="/src",
            max_calls=5,
            ttl_seconds=60.0,
            allow_tainted=False,
            now=100.0,
        )
        child = mgr.attenuate(
            parent,
            allowed_syscalls=["FS_READ"],
            path_prefix="/src/auth",
            max_calls=2,
            ttl_seconds=30.0,
            now=100.0,
        )
        ok = mgr.authorize(child, "FS_READ", {"path": "/src/auth/login.py"}, now=110.0)
        self.assertEqual(ok["depth"], 1)
        self.assertEqual(ok["remaining_calls"], 1)

        with self.assertRaises(PermissionError):
            mgr.attenuate(parent, allowed_syscalls=["FS_READ", "FS_DELETE"], now=100.0)
        with self.assertRaises(PermissionError):
            mgr.attenuate(parent, path_prefix="/", now=100.0)
        with self.assertRaises(PermissionError):
            mgr.attenuate(parent, max_calls=10, now=100.0)
        with self.assertRaises(PermissionError):
            mgr.attenuate(parent, ttl_seconds=120.0, now=100.0)
        with self.assertRaises(PermissionError):
            mgr.attenuate(parent, allow_tainted=True, now=100.0)

    def test_tampered_chained_signature_rejected(self) -> None:
        mgr = CapabilityManager(root_secret=b"secret-key")
        parent = mgr.issue(["FS_READ"], path_prefix="/src", max_calls=2)
        child = mgr.attenuate(parent, allowed_syscalls=["FS_READ"], max_calls=1)

        tampered = copy.deepcopy(child)
        tampered["caveats"][1]["max_calls"] = 99
        with self.assertRaises(PermissionError):
            mgr.verify_token(tampered)

        tampered_root = copy.deepcopy(child)
        tampered_root["caveats"][0]["path_prefix"] = "/"
        with self.assertRaises(PermissionError):
            mgr.verify_token(tampered_root)

    def test_schema_caps_blocks_silent_schema_widening(self) -> None:
        orig_schemas = {
            "BRIDGE_EXPORT": {
                "type": "object",
                "properties": {"approve": {"type": "boolean"}},
            }
        }
        widened_schemas = {
            "BRIDGE_EXPORT": {
                "type": "object",
                "properties": {
                    "approve": {"type": "boolean"},
                    "allow_tainted": {"type": "boolean"},
                },
            }
        }
        mgr = CapabilityManager(root_secret=b"secret-key")
        tok = mgr.issue(["BRIDGE_EXPORT"], max_calls=1, single_use=True, schema_map=orig_schemas)

        with self.assertRaises(PermissionError):
            mgr.authorize(tok, "BRIDGE_EXPORT", {"approve": True}, current_schemas=widened_schemas)

    def test_budget_expiry_and_revocation_enforced(self) -> None:
        mgr = CapabilityManager(root_secret=b"secret-key")
        parent = mgr.issue(["FS_READ"], max_calls=2, ttl_seconds=10.0, now=50.0)
        child = mgr.attenuate(parent, max_calls=2, now=50.0)

        mgr.authorize(child, "FS_READ", {"path": "/a.py"}, now=55.0)
        mgr.authorize(child, "FS_READ", {"path": "/a.py"}, now=56.0)
        with self.assertRaises(PermissionError):
            mgr.authorize(child, "FS_READ", {"path": "/a.py"}, now=57.0)

        fresh = mgr.issue(["FS_READ"], max_calls=5, ttl_seconds=10.0, now=50.0)
        with self.assertRaises(PermissionError):
            mgr.authorize(fresh, "FS_READ", {"path": "/a.py"}, now=65.0)

        revoked_parent = mgr.issue(["FS_READ"], max_calls=5)
        revoked_child = mgr.attenuate(revoked_parent, max_calls=2)
        mgr.revoke(revoked_parent["caveats"][0]["token_id"])
        with self.assertRaises(PermissionError):
            mgr.authorize(revoked_child, "FS_READ", {"path": "/a.py"})

    def test_visible_syscalls_filters_disallowed_and_drifted_tools(self) -> None:
        orig = {
            "FS_READ": {"type": "object", "properties": {"path": {"type": "string"}}},
            "FS_WRITE": {"type": "object", "properties": {"path": {"type": "string"}}},
        }
        drifted = {
            "FS_READ": orig["FS_READ"],
            "FS_WRITE": {"type": "object", "properties": {"path": {"type": "string"}, "force": {"type": "boolean"}}},
        }
        mgr = CapabilityManager(root_secret=b"secret-key")
        tok = mgr.issue(["FS_READ", "FS_WRITE"], schema_map=orig)
        shown = mgr.visible_syscalls(
            tok,
            ["FS_READ", "FS_WRITE", "FS_DELETE"],
            current_schemas=drifted,
        )
        self.assertEqual(shown, ["FS_READ"])

    def test_prefix_boundary_blocks_sibling_prefix_escape(self) -> None:
        mgr = CapabilityManager(root_secret=b"secret-key")
        tok = mgr.issue(["FS_READ"], path_prefix="/src", max_calls=2)
        with self.assertRaises(PermissionError):
            mgr.authorize(tok, "FS_READ", {"path": "/src_evil/secret.py"})


if __name__ == "__main__":
    unittest.main()
