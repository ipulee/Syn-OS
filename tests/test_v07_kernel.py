"""Integration tests for syn-os v0.7 HDC binary memory syscalls."""

from __future__ import annotations

import unittest

from syn.kernel import SynKernel
from syn.types import ErrorCode


class TestSynKernelV07(unittest.TestCase):
    """Test suite for 10,000-bit hyperdimensional memory syscalls."""

    def test_hdc_bind_and_query_syscalls(self) -> None:
        kernel = SynKernel()
        bound = kernel.syscall(
            "HDC_BIND",
            {"a": "usa", "b": "dollar", "store_as": "usa_currency"},
        )
        self.assertTrue(bound.ok)
        self.assertEqual(bound.data["label"], "usa_currency")

        # Unbinding `usa_currency` with `usa` recovers `dollar` with 1.0 match.
        kernel.syscall(
            "HDC_BIND",
            {"a": "usa_currency", "b": "usa", "store_as": "recovered"},
        )
        matches = kernel.syscall("HDC_QUERY", {"label": "recovered", "top_k": 1})
        self.assertTrue(matches.ok)
        self.assertEqual(matches.data["matches"][0]["label"], "dollar")
        self.assertEqual(matches.data["matches"][0]["similarity"], 1.0)

    def test_hdc_bundle_and_stats_syscalls(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall(
            "HDC_BUNDLE",
            {"labels": ["read", "write", "delete"], "store_as": "fs_ops"},
        )
        self.assertTrue(res.ok)
        self.assertGreater(res.data["member_similarities"]["read"], 0.7)

        st = kernel.syscall("HDC_STATS")
        self.assertTrue(st.ok)
        self.assertEqual(st.data["dim"], 10_000)
        self.assertEqual(st.data["count"], 4)

    def test_hdc_invalid_args_returns_error(self) -> None:
        kernel = SynKernel()
        res = kernel.syscall("HDC_BUNDLE", {"labels": []})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, ErrorCode.INVALID_ARGS.value)


if __name__ == "__main__":
    unittest.main()
