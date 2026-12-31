"""Pure-Python benchmark suite comparing syn-os syscalls vs naive baselines.

Token counts use a transparent offline estimate (`ceil(len(text) / 4)` chars
per token) so the benchmark runs anywhere with zero external dependencies.
"""

from __future__ import annotations

import argparse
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

import syn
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

    print(f"=== syn-os v{syn.__version__} Benchmark Report (synthetic) ===")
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


def run_real_benchmark(
    target_dir: str | Path,
    *,
    class_name: str | None = None,
    fn_name: str | None = None,
    query_file: str | None = None,
    sieve_chars: int = 3000,
) -> dict[str, Any]:
    """Benchmark MEM_QUERY on a real local Python directory (core profile)."""
    target = Path(target_dir).expanduser().resolve()
    kernel = SynKernel(tool_profile="core")

    t_imp = time.perf_counter()
    imp = kernel.syscall("BRIDGE_IMPORT", {"root_dir": str(target)})
    import_ms = round((time.perf_counter() - t_imp) * 1000.0, 3)
    if not imp.ok:
        raise RuntimeError(
            f"BRIDGE_IMPORT failed: {imp.error.message if imp.error else 'error'}"
        )

    listed = kernel.syscall("FS_LIST", {"prefix": "/"})
    py_paths = [p for p in (listed.data or {}).get("files", []) if p.endswith(".py")]
    baseline_text = "".join(
        kernel.syscall("FS_READ", {"path": p}).data["content"] for p in py_paths
    )
    baseline_tokens = _approx_tokens(baseline_text)

    specs: list[tuple[str, dict[str, Any]]] = []
    if class_name:
        specs.append((f"class:{class_name}(cold)", {"type": "class", "name": class_name}))
        specs.append((f"class:{class_name}(warm)", {"type": "class", "name": class_name}))
    if fn_name:
        specs.append((f"fn:{fn_name}(warm)", {"type": "function", "name": fn_name}))
    if query_file:
        vpath = query_file if query_file.startswith("/") else f"/{query_file}"
        specs.append((f"file:{vpath}", {"type": "any", "path": vpath}))
        specs.append((f"file:compact", {"type": "any", "path": vpath, "compact": True}))
    specs.append(("all_classes", {"type": "class"}))
    specs.append(("all_classes(compact,25)", {"type": "class", "compact": True, "limit": 25}))

    cases: list[dict[str, Any]] = []
    for label, args in specs:
        t0 = time.perf_counter()
        res = kernel.syscall("MEM_QUERY", args)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        payload_text = json.dumps(res.to_dict(), ensure_ascii=False)
        tokens_est = _approx_tokens(payload_text)
        matches = (res.data or {}).get("matches", []) if res.ok else []
        cases.append(
            {
                "label": label,
                "ok": res.ok,
                "match_count": len(matches),
                "chars": len(payload_text),
                "tokens_est": tokens_est,
                "savings_pct": _pct_saved(baseline_tokens, tokens_est),
                "latency_ms": latency_ms,
                "exceeds_sieve": len(payload_text) > sieve_chars,
            }
        )

    return {
        "version": syn.__version__,
        "target": str(target),
        "imported_count": int(imp.data.get("imported_count", 0)),
        "skipped_count": int(imp.data.get("skipped_count", 0)),
        "py_files": len(py_paths),
        "import_ms": import_ms,
        "baseline_chars": len(baseline_text),
        "baseline_tokens_est": baseline_tokens,
        "sieve_chars": sieve_chars,
        "cases": cases,
    }


def _print_real_report(metrics: dict[str, Any]) -> None:
    print(f"=== syn-os v{metrics['version']} Real MEM_QUERY Benchmark ===")
    print(
        f"Target     : {metrics['target']} "
        f"({metrics['py_files']} .py files, {metrics['skipped_count']} skipped)"
    )
    print(f"Import     : {metrics['import_ms']} ms (BRIDGE_IMPORT)")
    print(
        f"Baseline   : {metrics['baseline_tokens_est']} tok est "
        f"({metrics['baseline_chars']} chars full .py dump)"
    )
    for c in metrics["cases"]:
        sieve = f" [> {metrics['sieve_chars']}c sieve]" if c["exceeds_sieve"] else ""
        status = "OK" if c["ok"] else "ERR"
        print(
            f"{c['label']:<32} {status} | {c['match_count']:>3} match | "
            f"{c['tokens_est']:>5} tok ({c['chars']:>5} c, hemat {c['savings_pct']:>6}%) | "
            f"{c['latency_ms']} ms{sieve}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="syn-os offline benchmark suite.")
    parser.add_argument("--target", default=None, help="Run real MEM_QUERY benchmark on folder.")
    parser.add_argument("--class", dest="class_name", default=None, help="Class name to query.")
    parser.add_argument("--fn", dest="fn_name", default=None, help="Function/method name to query.")
    parser.add_argument("--file", dest="query_file", default=None, help="Virtual .py path to inspect.")
    parser.add_argument("--sieve-chars", type=int, default=3000, help="Output Sieve char limit.")
    args = parser.parse_args(argv)
    if args.target:
        _print_real_report(
            run_real_benchmark(
                args.target,
                class_name=args.class_name,
                fn_name=args.fn_name,
                query_file=args.query_file,
                sieve_chars=args.sieve_chars,
            )
        )
    else:
        _print_report(run_benchmarks())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
