"""Tests for Phase 6 analytics, filters, overlap detection, detectors, and dashboard HTML/APIs."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest

from agent_obs import (
    build_dashboard_overview,
    compute_latency_over_time,
    compute_model_stats,
    compute_tool_error_rates,
    create_server,
    detect_max_iterations,
    detect_ollama_overlaps,
    detect_stuck_loops,
    import_jsonl,
)
from agent_obs.prices import load_prices
from agent_obs.store import apply_event, connect_sqlite, init_schema


class Phase6DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.db_path = self.tmp / "obs.db"
        self.prices_path = self.tmp / "prices.json"
        conn = connect_sqlite(self.db_path)
        init_schema(conn)
        conn.close()

    def tearDown(self) -> None:
        self._td.cleanup()

    def _p2_row(
        self,
        *,
        ts: str,
        task_id: str,
        condition: str,
        seed: int | None,
        passed: bool,
        llm_sec: float,
        eval_sec: float = 0.01,
        mode: str = "invented",
        model: str = "agent-qwen",
        base_url: str = "http://localhost:11434/v1",
        cache_hit: bool = False,
        pt: int | None = 200,
        ct: int | None = 50,
    ) -> dict:
        return {
            "run_id": f"r_{condition}",
            "condition": condition,
            "mode": mode,
            "task_id": task_id,
            "task_type": "write",
            "variant_difficulty": "easy" if "easy" in condition else "hard",
            "seed": seed,
            "trial": 0,
            "model": model,
            "base_url": base_url,
            "timestamp": ts,
            "llm_elapsed_sec": llm_sec,
            "eval_elapsed_sec": eval_sec,
            "cache_hit": cache_hit,
            "passed": passed,
            "error_type": "passed" if passed else "wrong_output",
            "usage": {"prompt_tokens": pt, "completion_tokens": ct} if pt is not None else {},
            "prompt": "spec prompt",
            "raw_reply": "code",
        }

    def test_no_pooled_pass_rate_and_all_zero_cost(self) -> None:
        p2_log = self.tmp / "mixed_conds.jsonl"
        rows = [
            self._p2_row(ts="2026-12-26T08:00:00Z", task_id="w01", condition="easy_spec", seed=0, passed=True, llm_sec=1.0),
            self._p2_row(ts="2026-12-26T08:01:00Z", task_id="w02", condition="hard_spec", seed=1, passed=False, llm_sec=1.2),
            self._p2_row(ts="2026-12-26T08:02:00Z", task_id="w01", condition="easy_nospec", seed=0, passed=False, llm_sec=0.8),
        ]
        p2_log.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        import_jsonl(self.db_path, p2_log)

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            ptable = load_prices(self.prices_path, create_if_missing=True)
            stats = compute_model_stats(conn, price_table=ptable)
            # Never pool pass rates across overall, by_source, or by_model
            self.assertIsNone(stats["overall"]["pass_rate"])
            self.assertIsNone(stats["by_source"]["invented-lang-bench"]["pass_rate"])
            self.assertIsNone(stats["by_model"]["agent-qwen"]["pass_rate"])
            # Per condition ONLY
            self.assertEqual(stats["by_condition"]["easy_spec"]["pass_rate"], 1.0)
            self.assertEqual(stats["by_condition"]["hard_spec"]["pass_rate"], 0.0)
            self.assertEqual(stats["by_condition"]["easy_nospec"]["pass_rate"], 0.0)

            ov = build_dashboard_overview(conn, price_table=ptable)
            cbm = ov["charts"]["cost_by_model"]
            self.assertTrue(cbm["all_zero"])
            self.assertTrue(ov["tables"]["all_zero_cost"])
            self.assertEqual(cbm["n"], 3)
            self.assertEqual(cbm["total_cost_usd"], 0.0)
        finally:
            conn.close()

    def test_ollama_overlap_detection_and_approval_wait_in_slowest_runs(self) -> None:
        p2_log = self.tmp / "overlap_and_wait.jsonl"
        rows = [
            # Process A run 1: [09:00:00, 09:00:05] -> overlaps Process B!
            self._p2_row(ts="2026-12-26T09:00:00Z", task_id="w01", condition="easy_spec", seed=0, passed=True, llm_sec=5.0),
            # Process B run 2: [09:00:02, 09:00:08] -> overlaps Process A!
            self._p2_row(ts="2026-12-26T09:00:02Z", task_id="w02", condition="easy_spec", seed=1, passed=True, llm_sec=6.0),
            # Serial run 3: [09:05:00, 09:05:12] -> no overlap, slowest real non-wait run (12s)
            self._p2_row(ts="2026-12-26T09:05:00Z", task_id="w03", condition="hard_spec", seed=0, passed=True, llm_sec=12.0),
            # Python approval-wait run 4: 1s LLM + 90s approval wait -> effective duration must be ~1s, not 91s!
            self._p2_row(
                ts="2026-12-26T09:10:00Z", task_id="w04", condition="python", seed=None, passed=True,
                llm_sec=1.0, eval_sec=90.0, mode="python",
            ),
            # Cached run starting during Process A/B should NOT be marked unreliable and should NOT cause overlap
            self._p2_row(
                ts="2026-12-26T09:05:01Z", task_id="w05", condition="easy_spec", seed=2, passed=False,
                llm_sec=0.05, cache_hit=True,
            ),
            # Remote endpoint overlapping serial run 3 -> NOT local Ollama overlap
            self._p2_row(
                ts="2026-12-26T09:05:03Z", task_id="w06", condition="hard_spec", seed=3, passed=True,
                llm_sec=4.0, model="gpt-4o-mini", base_url="https://api.openai.com/v1",
            ),
        ]
        p2_log.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        import_jsonl(self.db_path, p2_log)

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            ovl_runs, ovl_steps = detect_ollama_overlaps(conn)
            self.assertEqual(len(ovl_runs), 2)
            self.assertEqual(len(ovl_steps), 2)

            ptable = load_prices(self.prices_path, create_if_missing=True)
            ov = build_dashboard_overview(conn, price_table=ptable)
            self.assertTrue(ov["overlap"]["latency_unreliable"])
            self.assertEqual(ov["overlap"]["unreliable_runs_n"], 2)
            self.assertEqual(ov["overlap"]["unreliable_steps_n"], 2)
            self.assertTrue(ov["latency"]["latency_unreliable"])
            self.assertEqual(ov["latency"]["unreliable_count"], 2)
            self.assertNotIn("reliable_p50_ms", ov["latency"])
            llm_st = ov["latency"]["by_step_type"]["llm"]
            self.assertEqual(llm_st["unreliable_count"], 2)
            self.assertEqual(llm_st["reliable_count"], 3)
            self.assertNotIn("reliable_p50_ms", llm_st)

            # Filtering down to just task w01 (one single run) MUST STILL remember its Ollama overlap!
            ov_w01 = build_dashboard_overview(conn, price_table=ptable, task_id="w01")
            self.assertTrue(ov_w01["overlap"]["latency_unreliable"])
            self.assertEqual(ov_w01["overlap"]["unreliable_runs_n"], 1)

            # Slowest runs excludes python approval wait (90s -> eff ~1s), so 12s serial run is #1!
            slow_runs = ov["tables"]["slowest_runs"]
            self.assertEqual(slow_runs[0]["name"], "w03")
            self.assertFalse(slow_runs[0]["latency_unreliable"])
            py_entry = next(r for r in slow_runs if r["name"] == "w04")
            self.assertAlmostEqual(py_entry["excluded_wait_ms"], 90000.0, delta=1.0)
            self.assertLess(py_entry["duration_ms"], 2000.0)
        finally:
            conn.close()

    def test_filters_tool_errors_max_iterations_latency_over_time_and_timeline_html(self) -> None:
        # Project 1 log with tool errors + max_iterations + NULL step durations
        p1_log = self.tmp / "eval_after_nudge.jsonl"
        p1_rows = [
            {
                "timestamp": "2026-12-24T10:00:00+00:00",
                "model": "agent-qwen",
                "base_url": "http://localhost:11434/v1",
                "workspace": "/tmp/ws1",
                "task": "Fix alpha bug",
                "exit_code": 1,
                "status": "max_iterations",
                "iterations": 10,
                "elapsed_sec": 15.0,
                "tokens": {"calls": 3, "est_prompt_total": 1000, "api_prompt_total": 900, "api_completion_total": 200},
                "tool_calls": [
                    {"step": 1, "name": "read_file", "arguments": '{"path":"a.py"}', "result": "def f(): pass"},
                    {"step": 2, "name": "run_command", "arguments": '{"cmd":"python -m unittest"}', "result": "[exit_code: 1]\nFAIL"},
                    {"step": 3, "name": "edit_file", "arguments": '{}', "result": "Tool call denied by user."},
                ],
                "final_output": "max_iterations reached",
                "errors": ["Reached max iterations"],
            },
            {
                "timestamp": "2026-12-25T11:00:00+00:00",
                "model": "qwen2.5-coder",
                "base_url": "http://localhost:11434/v1",
                "workspace": "/tmp/ws2",
                "task": "Fix beta bug",
                "exit_code": 0,
                "status": "completed",
                "iterations": 2,
                "elapsed_sec": 4.0,
                "tokens": {"calls": 1, "est_prompt_total": 300, "api_prompt_total": 310, "api_completion_total": 40},
                "tool_calls": [
                    {"step": 1, "name": "run_command", "arguments": '{"cmd":"python -m unittest"}', "result": "[exit_code: 0]\nOK"},
                ],
                "final_output": "done",
                "errors": [],
            },
        ]
        p1_log.write_text("\n".join(json.dumps(r) for r in p1_rows) + "\n", encoding="utf-8")
        p2_log = self.tmp / "p2.jsonl"
        p2_rows = [
            self._p2_row(ts="2026-12-26T08:59:00Z", task_id="w01", condition="easy_spec", seed=0, passed=True, llm_sec=1.5),
            self._p2_row(ts="2026-12-26T09:10:00Z", task_id="w02", condition="easy_spec", seed=1, passed=False, llm_sec=2.5),
        ]
        p2_log.write_text("\n".join(json.dumps(r) for r in p2_rows) + "\n", encoding="utf-8")
        import_jsonl(self.db_path, p1_log)
        import_jsonl(self.db_path, p2_log)

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            # Max iterations detector
            max_its = detect_max_iterations(conn)
            self.assertEqual(len(max_its), 1)
            self.assertEqual(max_its[0]["status"], "max_iterations")
            self.assertEqual(max_its[0]["iterations"], 10)

            # Error rate by tool
            ter = compute_tool_error_rates(conn)
            self.assertEqual(ter["total_n"], 4)
            self.assertEqual(ter["total_errors"], 2)  # 1 failed run_command + 1 denied edit_file
            by_t = {x["tool"]: x for x in ter["tools"]}
            self.assertEqual(by_t["run_command"]["total_calls"], 2)
            self.assertEqual(by_t["run_command"]["error_calls"], 1)
            self.assertEqual(by_t["run_command"]["error_rate_pct"], 50.0)
            self.assertEqual(by_t["edit_file"]["error_rate_pct"], 100.0)
            self.assertEqual(by_t["read_file"]["error_rate_pct"], 0.0)

            # Latency over time
            lot = compute_latency_over_time(conn)
            self.assertEqual(lot["total_n"], 4)  # 2 llm + 2 eval steps from p2
            self.assertGreaterEqual(len(lot["points"]), 2)
        finally:
            conn.close()

        # Verify UI HTML features & HTTP filters
        html = (Path(__file__).resolve().parent.parent / "agent_obs" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("Serial LLM comparison", html)
        self.assertIn("Pass Rates by Condition (not pooled)", html)
        self.assertNotIn("Scored Pass Rate", html)
        self.assertIn("Duration: not recorded", html)
        self.assertIn("dur-track", html)
        self.assertIn("chLatencyTime", html)
        self.assertIn("chTokensRun", html)
        self.assertIn("chToolErr", html)
        self.assertIn("costZeroBox", html)
        self.assertIn("max_iterations", html)

        srv = create_server(db_path=self.db_path, port=0, prices_path=self.prices_path)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            # Filter seed=0 explicitly (falsy 0 bug guard!)
            c.request("GET", "/api/runs?seed=0")
            res_seed0 = json.loads(c.getresponse().read())
            self.assertEqual(len(res_seed0["runs"]), 1)
            self.assertEqual(res_seed0["runs"][0]["tags"]["seed"], 0)

            c.request("GET", "/api/overview?model=qwen2.5-coder&date_from=2026-12-25&date_to=2026-12-25")
            ov_f = json.loads(c.getresponse().read())
            self.assertEqual(ov_f["stats"]["overall"]["total_runs"], 1)
            self.assertEqual(ov_f["charts"]["error_rate_by_tool"]["total_errors"], 0)

            c.request("GET", "/api/overview?condition=easy_spec&task_id=w02")
            ov_tag = json.loads(c.getresponse().read())
            self.assertEqual(ov_tag["stats"]["overall"]["total_runs"], 1)
            self.assertEqual(ov_tag["stats"]["by_condition"]["easy_spec"]["pass_rate"], 0.0)

            # Bad filter validation -> 400
            c.request("GET", "/api/runs?seed=notanint")
            r_bad1 = c.getresponse()
            r_bad1.read()
            self.assertEqual(r_bad1.status, 400)

            c.request("GET", "/api/overview?date_from=not-a-date")
            r_bad2 = c.getresponse()
            r_bad2.read()
            self.assertEqual(r_bad2.status, 400)
            c.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_serial_20s_3s_20s_no_overlap_and_dummy_end_timestamp(self) -> None:
        serial_log = self.tmp / "serial_20_3_20.jsonl"
        rows = [
            self._p2_row(ts="2026-12-26T10:00:00+00:00", task_id="w01", condition="easy_spec", seed=0, passed=True, llm_sec=20.0, eval_sec=0.01),
            self._p2_row(ts="2026-12-26T10:00:20.020000+00:00", task_id="w02", condition="easy_spec", seed=0, passed=True, llm_sec=3.0, eval_sec=0.01),
            self._p2_row(ts="2026-12-26T10:00:23.040000+00:00", task_id="w03", condition="easy_spec", seed=0, passed=True, llm_sec=20.0, eval_sec=0.01),
        ]
        serial_log.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        import_jsonl(self.db_path, serial_log)

        dummy_log = self.tmp / "dummy.jsonl"
        dummy_row = self._p2_row(
            ts="2026-12-26T08:58:00+00:00", task_id="w01", condition="dummy", seed=0,
            passed=False, llm_sec=0.0, eval_sec=0.25, mode="dummy", model="dummy-zero", base_url="", pt=None, ct=None,
        )
        dummy_log.write_text(json.dumps(dummy_row) + "\n", encoding="utf-8")
        import_jsonl(self.db_path, dummy_log)

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            ovl_runs, ovl_steps = detect_ollama_overlaps(conn)
            self.assertEqual(ovl_runs, set())
            self.assertEqual(ovl_steps, set())
            d_row = conn.execute("SELECT started_at, ended_at FROM runs WHERE model = 'dummy-zero'").fetchone()
            self.assertEqual(d_row[0], "2026-12-26T08:57:59.750000+00:00")
            self.assertEqual(d_row[1], "2026-12-26T08:58:00+00:00")
        finally:
            conn.close()

    def test_stuck_loops_failing_nonconsecutive_and_repeated_ok_reads_allowed(self) -> None:
        conn = connect_sqlite(self.db_path)
        try:
            def _add_run(run_id: str, steps: list[tuple[str, str, str]]) -> None:
                apply_event(conn, {
                    "kind": "run_start",
                    "payload": {
                        "id": run_id, "source": "cli-coding-agent", "run_type": "agent", "name": run_id,
                        "status": "max_iterations", "model": "agent-qwen", "base_url": "http://localhost:11434/v1",
                        "started_at": "2026-12-26T12:00:00+00:00",
                    },
                })
                for seq, (tname, sig, st) in enumerate(steps, start=1):
                    apply_event(conn, {
                        "kind": "step",
                        "payload": {
                            "id": f"{run_id}:s{seq}", "run_id": run_id, "seq": seq, "iteration": seq,
                            "step_type": "tool", "name": tname, "status": st, "call_signature": sig,
                        },
                    })
                conn.commit()

            # 1. A-B-A-B with only 2 failures -> not 3+ failures yet
            _add_run("r_abab2", [("edit_file", "sig_A", "error"), ("read_file", "sig_B", "ok"), ("edit_file", "sig_A", "error"), ("read_file", "sig_B", "ok")])
            self.assertEqual(detect_stuck_loops(conn, run_id="r_abab2"), [])

            # 2. Alternating A-B-A-B-A-B where A fails 3 times -> flagged once; B (3x ok) is NOT flagged
            _add_run("r_abab3", [
                ("edit_file", "sig_A", "error"), ("read_file", "sig_B", "ok"),
                ("edit_file", "sig_A", "error"), ("read_file", "sig_B", "ok"),
                ("edit_file", "sig_A", "error"), ("read_file", "sig_B", "ok"),
            ])
            f3 = detect_stuck_loops(conn, run_id="r_abab3")
            self.assertEqual(len(f3), 1)
            self.assertEqual(f3[0]["call_signature"], "sig_A")
            self.assertEqual(f3[0]["count"], 3)
            self.assertEqual(f3[0]["first_seq"], 1)
            self.assertEqual(f3[0]["last_seq"], 5)
            self.assertEqual(f3[0]["reason"], "repeated_failure")

            # 3. Repeated successful reads with edits between them -> NOT flagged
            _add_run("r_ok_reads", [
                ("read_file", "sig_read_a", "ok"), ("edit_file", "sig_edit_1", "ok"),
                ("read_file", "sig_read_a", "ok"), ("edit_file", "sig_edit_2", "ok"),
                ("read_file", "sig_read_a", "ok"),
            ])
            self.assertEqual(detect_stuck_loops(conn, run_id="r_ok_reads"), [])

            # 4. Consecutive identical failures -> single deduplicated consecutive finding
            _add_run("r_consec_err", [
                ("edit_file", "sig_C", "error"), ("edit_file", "sig_C", "error"), ("edit_file", "sig_C", "error"),
            ])
            fc = detect_stuck_loops(conn, run_id="r_consec_err")
            self.assertEqual(len(fc), 1)
            self.assertEqual(fc[0]["reason"], "consecutive")

            # 5. Successful edit_file or write_file resets failure count: fail, edit, fail, edit, fail, edit, pass -> NOT flagged
            _add_run("r_edit_resets", [
                ("run_command", "sig_cmd", "error"),
                ("edit_file", "sig_e1", "ok"),
                ("run_command", "sig_cmd", "error"),
                ("edit_file", "sig_e2", "ok"),
                ("run_command", "sig_cmd", "error"),
                ("write_file", "sig_w3", "ok"),
                ("run_command", "sig_cmd", "ok"),
            ])
            self.assertEqual(detect_stuck_loops(conn, run_id="r_edit_resets"), [])

            # 6. 3 failed edit_file calls with only read_file calls between them still ARE flagged
            _add_run("r_3_err_edits_reads", [
                ("edit_file", "sig_bad_edit", "error"),
                ("read_file", "sig_r1", "ok"),
                ("edit_file", "sig_bad_edit", "error"),
                ("read_file", "sig_r2", "ok"),
                ("edit_file", "sig_bad_edit", "error"),
            ])
            f_er = detect_stuck_loops(conn, run_id="r_3_err_edits_reads")
            self.assertEqual(len(f_er), 1)
            self.assertEqual(f_er[0]["call_signature"], "sig_bad_edit")
            self.assertEqual(f_er[0]["count"], 3)
            self.assertEqual(f_er[0]["reason"], "repeated_failure")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
