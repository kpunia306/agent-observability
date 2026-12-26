"""Tests for Phase 5 dashboard, stats exclusions, cached token/cost omission, approval-wait omission, and localhost security."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

import agent_obs
from agent_obs import (
    build_dashboard_overview,
    compute_latency_stats,
    compute_model_stats,
    detect_slow_steps,
    import_jsonl,
    load_prices,
    save_prices,
)
from agent_obs.server import create_server


class TestPhase5DashboardAndStats(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db_path = self.tmp / "obs.db"
        self.prices_path = self.tmp / "prices.json"

    def tearDown(self) -> None:
        agent_obs.shutdown(timeout=1.0)
        self._tmp.cleanup()

    def _p2_row(self, **overrides):
        row = {
            "timestamp": "2026-12-26T10:00:00+00:00",
            "run_id": "run_p5",
            "mode": "invented",
            "task_id": "w01_first_squares",
            "task_type": "write",
            "task_difficulty": "easy",
            "trial": 0,
            "model": "agent-qwen",
            "base_url": "http://localhost:11434/v1",
            "temperature": 0.6,
            "max_tokens": 512,
            "seed": 0,
            "variant_difficulty": "easy",
            "llm_seed": None,
            "include_spec": True,
            "variant": {"difficulty": "easy"},
            "prompt": "p",
            "prompt_messages": [{"role": "user", "content": "p"}],
            "raw_reply": "ok",
            "finish_reason": "stop",
            "extracted_code": "display(1)",
            "passed": True,
            "passed_cases": 5,
            "total_cases": 5,
            "error_type": "passed",
            "detail": "",
            "extra_stdout": "",
            "max_steps": 100,
            "total_steps": 20,
            "usage": {"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500},
            "cache_hit": False,
            "llm_elapsed_sec": 2.0,
            "eval_elapsed_sec": 0.02,
            "condition": "easy_spec",
        }
        row.update(overrides)
        return row

    def test_excludes_fake_models_smoke_dev_logs_cached_tokens_and_approval_wait(self) -> None:
        # Real Phase 5 priced remote + cached remote + python approval-wait + local Project 1
        real_log = self.tmp / "easy_spec.jsonl"
        real_log.write_text(
            "\n".join(
                [
                    # Live priced remote call ($0.0020)
                    json.dumps(self._p2_row(seed=0, model="gpt-4o-mini", base_url="https://api.openai.com/v1", cache_hit=False, llm_elapsed_sec=15.0)),
                    # Cached repeat of same model -> MUST NOT add tokens or cost
                    json.dumps(self._p2_row(seed=1, model="gpt-4o-mini", base_url="https://api.openai.com/v1", cache_hit=True, llm_elapsed_sec=0.0)),
                    # Unpriced remote model -> excluded from priced USD sums
                    json.dumps(self._p2_row(seed=2, model="mystery-remote", base_url="https://api.example.com/v1", cache_hit=False, llm_elapsed_sec=1.5)),
                    # Python mode with 45s human approval wait -> MUST stay out of latency & slow steps
                    json.dumps(self._p2_row(seed=None, mode="python", condition="python", variant=None, variant_difficulty=None, cache_hit=False, llm_elapsed_sec=1.0, eval_elapsed_sec=45.0)),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        # Smoke / dev / fake / dummy logs that MUST be excluded by default
        smoke_log = self.tmp / "phase4_smoke3.jsonl"
        smoke_log.write_text(json.dumps(self._p2_row(seed=9, passed=False, error_type="wrong_output", condition=None)) + "\n", encoding="utf-8")
        py_base_log = self.tmp / "python_baseline.jsonl"
        py_base_log.write_text(json.dumps(self._p2_row(seed=None, mode="python", condition=None)) + "\n", encoding="utf-8")
        fake_log = self.tmp / "eval_after_nudge.jsonl"
        fake_log.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-23T10:00:00+00:00",
                    "model": "fake-eval",
                    "base_url": "http://localhost:11434/v1",
                    "workspace": "/tmp/ws",
                    "task": "test",
                    "exit_code": 0,
                    "status": "completed",
                    "iterations": 1,
                    "elapsed_sec": 1.0,
                    "tokens": {"calls": 1, "api_prompt_total": 9999, "api_completion_total": 9999},
                    "tool_calls": [],
                    "final_output": "ok",
                    "errors": [],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        dummy_log = self.tmp / "dummy.jsonl"
        dummy_log.write_text(
            json.dumps(self._p2_row(mode="dummy", model="dummy-zero", condition="dummy", passed=False, error_type="wrong_output", usage={}, llm_elapsed_sec=0.0)) + "\n",
            encoding="utf-8",
        )

        for p in (real_log, smoke_log, py_base_log, fake_log, dummy_log):
            import_jsonl(self.db_path, p)

        save_prices(
            self.prices_path,
            {
                "local_default": {"input_per_1m": 0.0, "output_per_1m": 0.0},
                "models": {"gpt-4o-mini": {"input_per_1m": 1.0, "output_per_1m": 2.0}},
            },
        )
        ptable = load_prices(self.prices_path)
        conn = sqlite3.connect(self.db_path)
        try:
            ov = build_dashboard_overview(conn, price_table=ptable, include_dev=False)
            s = ov["stats"]["overall"]
            # Only the 4 rows from easy_spec.jsonl (not smoke, python_baseline, fake-eval, or dummy-zero)
            self.assertEqual(s["total_runs"], 4)
            self.assertNotIn("fake-eval", ov["stats"]["by_model"])
            self.assertNotIn("dummy-zero", ov["stats"]["by_model"])
            # Cached run excluded from billed token total (3 live runs * 1500 = 4500, NOT 6000)
            self.assertEqual(s["token_runs_n"], 3)
            self.assertEqual(s["cached_only_runs"], 1)
            self.assertEqual(s["cached_calls"], 1)
            self.assertEqual(s["total_tokens"], 4500)
            # Only gpt-4o-mini live call ($0.002) + python local call ($0.00) priced; cached=0 tok, mystery-remote=unpriced
            self.assertEqual(s["unpriced_runs"], 1)
            self.assertEqual(s["estimated_cost_usd"], 0.002)

            # Approval wait (45,000 ms) excluded from BOTH latency stats AND slow steps!
            lat = ov["latency"]
            self.assertLessEqual(lat["max_ms"], 15000.0)
            self.assertEqual(lat["by_step_type"]["eval"]["count"], 3)  # excludes the python 45s eval
            slow = detect_slow_steps(conn, threshold_ms=10_000.0)
            self.assertEqual(len(slow), 1)
            self.assertEqual(slow[0]["step_type"], "llm")
            self.assertEqual(slow[0]["duration_ms"], 15000.0)

            # Every chart reports exact sample size n (cached call excluded from cost_n & tokens_n)
            ch = ov["charts"]
            self.assertEqual(ch["latency_n"], lat["count"])
            self.assertEqual(ch["tokens_n"], 3)
            self.assertEqual(ch["cached_excluded_calls"], 1)
            self.assertEqual(ch["outcomes_n"], 4)
            self.assertEqual(ch["cost_n"], 2)  # 1 live gpt-4o-mini + 1 live python local (cached excluded, remote unpriced excluded)

            # Including dev shows all 8 runs
            ov_all = build_dashboard_overview(conn, price_table=ptable, include_dev=True)
            self.assertEqual(ov_all["stats"]["overall"]["total_runs"], 8)
            self.assertIn("fake-eval", ov_all["stats"]["by_model"])
            self.assertIn("dummy-zero", ov_all["stats"]["by_model"])
        finally:
            conn.close()

    def test_server_host_check_xss_safety_and_live_apis(self) -> None:
        # Insert one run with XSS payload in prompt/output and NULL step timing
        p1_log = self.tmp / "eval_after_nudge.jsonl"
        p1_log.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-23T10:00:00+00:00",
                    "model": "agent-qwen",
                    "base_url": "http://localhost:11434/v1",
                    "workspace": "/tmp/ws",
                    "task": "<script>alert(1)</script>",
                    "exit_code": 0,
                    "status": "completed",
                    "iterations": 1,
                    "elapsed_sec": 1.2,
                    "tokens": {"calls": 0, "est_prompt_total": 100, "api_prompt_total": 0, "api_completion_total": 0},
                    "tool_calls": [
                        {"step": 1, "name": "read_file", "arguments": '{"path":"a.py"}', "result": "<img src=x onerror=alert(2)>"}
                    ],
                    "final_output": "ok",
                    "errors": [],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        import_jsonl(self.db_path, p1_log)

        static_dir = Path(__file__).resolve().parent.parent / "agent_obs" / "static"
        html = (static_dir / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("outerHTML", html)
        self.assertNotIn("insertAdjacentHTML", html)
        self.assertNotIn("document.write", html)
        self.assertIn("/static/chart.umd.min.js", html)
        self.assertNotIn("https://cdn", html)
        self.assertIn("n =", html)
        self.assertTrue((static_dir / "chart.umd.min.js").stat().st_size > 100_000)

        srv = create_server(db_path=self.db_path, port=0, prices_path=self.prices_path)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        try:
            # 1. Host header validation blocks DNS rebinding
            c_evil = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            c_evil.request("GET", "/api/overview", headers={"Host": "evil.example.com"})
            r_evil = c_evil.getresponse()
            r_evil.read()
            c_evil.close()
            self.assertEqual(r_evil.status, 403)

            # 2. Localhost HTML & static Chart.js
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            c.request("GET", "/")
            r_html = c.getresponse()
            body_html = r_html.read().decode("utf-8")
            self.assertEqual(r_html.status, 200)
            self.assertIn("Agent Observability", body_html)

            c.request("GET", "/static/chart.umd.min.js")
            r_js = c.getresponse()
            js_bytes = r_js.read()
            self.assertEqual(r_js.status, 200)
            self.assertGreater(len(js_bytes), 100_000)

            # 3. Overview & run detail APIs
            c.request("GET", "/api/overview")
            ov = json.loads(c.getresponse().read())
            self.assertEqual(ov["charts"]["outcomes_n"], 1)
            self.assertEqual(ov["charts"]["unrecorded_n"], 1)

            c.request("GET", "/api/runs")
            runs_res = json.loads(c.getresponse().read())
            self.assertEqual(len(runs_res["runs"]), 1)
            rid = runs_res["runs"][0]["id"]
            self.assertEqual(runs_res["runs"][0]["cost"]["label"], "not recorded")

            c.request("GET", f"/api/runs/{rid}")
            det = json.loads(c.getresponse().read())
            self.assertIsNone(det["steps"][0]["duration_ms"])

            # 4. Prices POST & cross-origin guard
            c.request("POST", "/api/prices", body=b'{"models":{}}', headers={"Host": f"127.0.0.1:{port}", "Origin": "https://evil.com", "Content-Type": "application/json"})
            r_csrf = c.getresponse()
            r_csrf.read()
            self.assertEqual(r_csrf.status, 403)

            c.request("POST", "/api/prices", body=json.dumps({"models": {"my-model": {"input_per_1m": 0.5, "output_per_1m": 1.5}}}).encode(), headers={"Content-Type": "application/json"})
            r_save = c.getresponse()
            saved = json.loads(r_save.read())
            self.assertEqual(r_save.status, 200)
            self.assertEqual(saved["models"]["my-model"]["input_per_1m"], 0.5)
            c.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
