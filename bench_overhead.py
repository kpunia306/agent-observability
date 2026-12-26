"""Overhead benchmark comparing tracing OFF vs ON (30 KB and 256 KB realistic payloads)."""

import json
from pathlib import Path
import tempfile
import time
import httpx

import agent_obs
from agent_obs.sdk import AgentObserver, ObsConfig


def _build_realistic_payload(target_bytes: int) -> dict:
    # Realistic mix of chat messages, Python code (with `:`, `=`, `token`), and spec text.
    snippet = (
        "def parse_config(token: str, limit: int = 10) -> dict:\n"
        "    # sample spec rule: loops iterate while x < limit\n"
        "    items = [i * 2 for i in range(limit) if i % 2 == 0]\n"
        "    return {'ok': True, 'count': len(items), 'mode': 'local'}\n"
    )
    repeats = max(1, target_bytes // len(snippet))
    large_body = (snippet * repeats)[:target_bytes]
    return {
        "model": "agent-qwen",
        "temperature": 0.0,
        "max_tokens": 512,
        "messages": [
            {"role": "system", "content": "Follow the specification strictly and output valid code."},
            {"role": "user", "content": large_body},
        ],
    }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int((len(sorted_vals) - 1) * pct)))
    return sorted_vals[idx]


def _run_mode(
    label: str,
    payload: dict,
    iters: int,
    *,
    obs: AgentObserver,
) -> dict[str, float]:
    resp_body = json.dumps(
        {
            "choices": [{"message": {"role": "assistant", "content": "def f(): return 1"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1200, "completion_tokens": 24, "total_tokens": 1224},
        }
    ).encode("utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=resp_body, headers={"Content-Type": "application/json"})

    transport = httpx.MockTransport(handler)
    raw_client = httpx.Client(transport=transport)
    client = obs.wrap_client(raw_client)

    try:
        # Warmup (2 calls outside timing)
        with obs.start_run("bench", name="warmup"):
            for _ in range(2):
                client.post("http://localhost:11434/v1/chat/completions", json=payload)

        latencies_ms: list[float] = []
        with obs.start_run("bench", run_type="benchmark", name=f"overhead-{label}"):
            for _ in range(iters):
                t0 = time.perf_counter_ns()
                r = client.post("http://localhost:11434/v1/chat/completions", json=payload)
                assert r.status_code == 200
                latencies_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
            t_exit0 = time.perf_counter_ns()
        exit_flush_ms = (time.perf_counter_ns() - t_exit0) / 1_000_000.0
    finally:
        raw_client.close()

    latencies_ms.sort()
    return {
        "p50_ms": round(_percentile(latencies_ms, 0.50), 3),
        "p95_ms": round(_percentile(latencies_ms, 0.95), 3),
        "exit_flush_ms": round(exit_flush_ms, 3),
    }


def run_benchmark() -> dict[str, dict[str, dict[str, float]]]:
    results: dict[str, dict[str, dict[str, float]]] = {}
    for size_label, size_bytes, iters in (("30KB", 30 * 1024, 150), ("256KB", 256 * 1024, 80)):
        payload = _build_realistic_payload(size_bytes)
        actual_kb = round(len(json.dumps(payload)) / 1024.0, 1)
        size_results: dict[str, dict[str, float]] = {}

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            modes = [
                ("off", AgentObserver(ObsConfig(db_path=tmp / "off.db", enabled=False))),
                ("on_content", AgentObserver(ObsConfig(db_path=tmp / "on.db", enabled=True, store_content=True))),
                ("on_no_content", AgentObserver(ObsConfig(db_path=tmp / "nocontent.db", enabled=True, store_content=False))),
                ("broken_db", AgentObserver(ObsConfig(db_path=tmp, enabled=True, store_content=True))),
            ]
            for name, obs in modes:
                try:
                    size_results[name] = _run_mode(f"{size_label}_{name}", payload, iters, obs=obs)
                finally:
                    obs.shutdown()

        off_p50 = size_results["off"]["p50_ms"]
        off_p95 = size_results["off"]["p95_ms"]
        for name, row in size_results.items():
            row["overhead_p50_ms"] = round(row["p50_ms"] - off_p50, 3)
            row["overhead_p95_ms"] = round(row["p95_ms"] - off_p95, 3)
            row["payload_kb"] = actual_kb
            row["iters"] = iters
        results[size_label] = size_results
    return results


if __name__ == "__main__":
    data = run_benchmark()
    for size_label, rows in data.items():
        sample = next(iter(rows.values()))
        print(f"=== Payload {size_label} (serialized ~{sample['payload_kb']} KB, n={int(sample['iters'])} steps) ===")
        for mode, m in rows.items():
            print(
                f"  {mode:14s} | step p50={m['p50_ms']:7.3f} ms (overhead {m['overhead_p50_ms']:+7.3f} ms) | "
                f"p95={m['p95_ms']:7.3f} ms (overhead {m['overhead_p95_ms']:+7.3f} ms) | "
                f"exit={m['exit_flush_ms']:7.3f} ms"
            )
