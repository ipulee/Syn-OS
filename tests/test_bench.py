"""Unit tests for the syn-os benchmark suite."""

from __future__ import annotations

import unittest

from pathlib import Path
import tempfile

from bench.run_bench import run_benchmarks, run_real_benchmark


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

    def test_real_benchmark_measures_target_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "alpha.py").write_text(
                "class Alpha:\n    def run(self):\n        return 1\n",
                encoding="utf-8",
            )
            (root / "beta.py").write_text(
                "def helper(x):\n    return x + 1\n",
                encoding="utf-8",
            )
            metrics = run_real_benchmark(
                root,
                class_name="Alpha",
                fn_name="helper",
                query_file="/alpha.py",
            )
        self.assertEqual(metrics["py_files"], 2)
        labels = [c["label"] for c in metrics["cases"]]
        self.assertIn("class:Alpha", labels)
        self.assertIn("function:helper", labels)
        self.assertIn("file:/alpha.py", labels)
        self.assertIn("all_classes", labels)


if __name__ == "__main__":
    unittest.main()
