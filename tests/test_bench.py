"""Unit tests for the syn-os benchmark suite."""

from __future__ import annotations

import unittest

from bench.run_bench import run_benchmarks


class TestSynBenchmarks(unittest.TestCase):
    """Test suite verifying benchmark outputs are well-formed and accurate."""

    def test_benchmarks_return_positive_savings(self) -> None:
        metrics = run_benchmarks()
        self.assertGreater(metrics["mem_query"]["savings_pct"], 50.0)
        self.assertGreater(metrics["cas_search"]["savings_pct"], 50.0)
        self.assertEqual(metrics["automata"]["execution_llm_tokens"], 0)
        self.assertEqual(metrics["automata"]["runs"], 10)

    def test_ipc_frame_is_smaller_than_json_message(self) -> None:
        metrics = run_benchmarks()
        ipc = metrics["binary_ipc"]
        self.assertEqual(ipc["ipc_bytes"], 32)
        self.assertGreater(ipc["savings_pct"], 50.0)


if __name__ == "__main__":
    unittest.main()
