"""Pure-Python benchmark suite comparing syn-os syscalls vs naive baselines.

Token counts use a transparent offline estimate (`ceil(len(text) / 4)` chars
per token) so the benchmark runs anywhere with zero external dependencies.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import sys
import time
from typing import Any

# Allow running directly as `python3 bench/run_bench.py`.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from syn.ipc import encode_frame
from syn.kernel import SynKernel


def _approx_tokens(text: str) -> int:
    return max(1, math.ceil(len(text) / 4))


def _pct_saved(baseline: int, optimized: int) -> float:
    if baseline <= 0:
        return 0.0
    return round((1.0 - (optimized / baseline)) * 100.0, 2)


def _build_demo_workspace(num_files: int = 20) -> dict[str, str]:
    files: dict[str, str] = {}
    for idx in range(num_files):
        class_name = "UserService" if idx == 7 else f"ModuleService{idx}"
        body = (
            f'"""Synthetic module {idx} for benchmark comparison."""\n\n'
            f"class {class_name}:\n"
            f"    def handle_request_{idx}(self, payload):\n"
            f"        data = dict(payload or {{}})\n"
            f"        data['module'] = {idx}\n"
            f"        data['status'] = 'processed'\n"
            f"        return data\n\n"
            f"def helper_{idx}(value):\n"
            f"    return f'result-{{value}}-{idx}'\n"
        )
        files[f"/src/mod_{idx:02d}.py"] = body
    return files


def run_benchmarks() -> dict[str, Any]:
    """Execute syn-os benchmarks and return structured metrics."""
    files = _build_demo_workspace(num_files=20)
    kernel = SynKernel(initial_files=files)

    # 1. MEM_QUERY vs naive full-workspace dump.
    naive_dump = "".join(files.values())
    naive_tokens = _approx_tokens(naive_dump)

    t0 = time.perf_counter()
    mem_res = kernel.syscall("MEM_QUERY", {"type": "class", "name": "UserService"})
    mem_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    mem_text = json.dumps(mem_res.to_dict(), ensure_ascii=False)
    mem_tokens = _approx_tokens(mem_text)

    # 2. CAS_SEARCH vs scanning all stored documents.
    for idx, content in enumerate(files.values()):
        tags = ["billing", "invoice"] if idx == 12 else [f"mod{idx}"]
        kernel.syscall(
            "CAS_PUT",
            {
                "intent": f"billing calculator {idx}" if idx == 12 else f"service module {idx}",
                "content": content,
                "tags": tags,
            },
        )

    t1 = time.perf_counter()
    cas_res = kernel.syscall("CAS_SEARCH", {"query": "billing"})
    cas_ms = round((time.perf_counter() - t1) * 1000.0, 3)
    cas_text = json.dumps(cas_res.to_dict(), ensure_ascii=False)
    cas_tokens = _approx_tokens(cas_text)

    # 3. AUTOMATA_RUN (0 execution tokens across 10 runs).
    kernel.syscall(
        "AUTOMATA_REGISTER",
        {
            "spec": {
                "name": "bench_flow",
                "initial_state": "write",
                "states": {
                    "write": {
                        "allowed_syscalls": ["FS_WRITE"],
                        "action": {
                            "name": "FS_WRITE",
                            "args": {"path": "/bench.txt", "content": "ok"},
                        },
                        "on_ok": "read",
                    },
                    "read": {
                        "allowed_syscalls": ["FS_READ"],
                        "action": {"name": "FS_READ", "args": {"path": "/bench.txt"}},
                        "on_ok": "done",
                    },
                    "done": {"terminal": True},
                },
            }
        },
    )
    t2 = time.perf_counter()
    for _ in range(10):
        kernel.syscall("AUTOMATA_RUN", {"name": "bench_flow"})
    auto_total_ms = round((time.perf_counter() - t2) * 1000.0, 3)

    # 4. 32-byte binary IPC vs verbose JSON message.
    verbose_json = json.dumps(
        {
            "status": "success",
            "message": "Authentication token verified for workspace session",
            "intent": "auth_ok",
            "pointer": 1024,
        }
    )
    ipc_frame = encode_frame(status=0, intent=42, pointer=1024, tag="auth_ok")

    return {
        "mem_query": {
            "baseline_tokens_est": naive_tokens,
            "synos_tokens_est": mem_tokens,
            "savings_pct": _pct_saved(naive_tokens, mem_tokens),
            "latency_ms": mem_ms,
        },
        "cas_search": {
            "baseline_tokens_est": naive_tokens,
            "synos_tokens_est": cas_tokens,
            "savings_pct": _pct_saved(naive_tokens, cas_tokens),
            "latency_ms": cas_ms,
        },
        "automata": {
            "runs": 10,
            "execution_llm_tokens": 0,
            "total_ms": auto_total_ms,
            "avg_ms": round(auto_total_ms / 10.0, 3),
        },
        "binary_ipc": {
            "json_bytes": len(verbose_json.encode("utf-8")),
            "ipc_bytes": len(ipc_frame),
            "savings_pct": _pct_saved(len(verbose_json.encode("utf-8")), len(ipc_frame)),
        },
    }


def _print_report(metrics: dict[str, Any]) -> None:
    mq = metrics["mem_query"]
    cs = metrics["cas_search"]
    au = metrics["automata"]
    ip = metrics["binary_ipc"]

    print("=== syn-os v1.4.0 Benchmark Report ===")
    print(
        f"MEM_QUERY  : {mq['synos_tokens_est']:>4} tok vs {mq['baseline_tokens_est']:>4} tok "
        f"(hemat {mq['savings_pct']}%, {mq['latency_ms']} ms)"
    )
    print(
        f"CAS_SEARCH : {cs['synos_tokens_est']:>4} tok vs {cs['baseline_tokens_est']:>4} tok "
        f"(hemat {cs['savings_pct']}%, {cs['latency_ms']} ms)"
    )
    print(
        f"AUTOMATA   : {au['runs']} runs | 0 LLM token | avg {au['avg_ms']} ms/run"
    )
    print(
        f"BINARY IPC : {ip['ipc_bytes']:>4} B   vs {ip['json_bytes']:>4} B   "
        f"(hemat {ip['savings_pct']}%)"
    )


if __name__ == "__main__":
    _print_report(run_benchmarks())
