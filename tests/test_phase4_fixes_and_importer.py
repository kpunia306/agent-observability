"""Tests for tool-output redaction, iteration exclusions, latency/stuck-loop queries, and Phase 4 JSONL importer."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

import agent_obs
from agent_obs import (
    compute_latency_stats,
    compute_model_stats,
    detect_stuck_loops,
    import_jsonl,
)
from agent_obs.sanitize import REDACTED, redact_string


def _load_p1_file_tools():
    p1_dir = Path("/Users/krishpunia/.gemini/antigravity/scratch/cli-coding-agent")
    p1_tools = p1_dir / "file_tools.py"
    if not p1_tools.is_file():
        return None
    added = str(p1_dir) not in sys.path
    if added:
        sys.path.insert(0, str(p1_dir))
    try:
        spec = importlib.util.spec_from_file_location("p1_file_tools", p1_tools)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if added and str(p1_dir) in sys.path:
            sys.path.remove(str(p1_dir))


class TestToolOutputRedactionAndIterations(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db_path = self.tmp / "obs.db"

    def tearDown(self) -> None:
        agent_obs.shutdown(timeout=1.0)
        self._tmp.cleanup()

    def test_synthetic_search_and_line_anchors_redact_secrets_keep_code(self) -> None:
        search_out = "\n".join(
            [
                "config/app.conf:12: API_KEY=my_live_secret_987",
                "config/app.conf:13: DB_PASSWORD=pass with spaces",
                "config/app.yml:14: client_secret: yaml_secret_token",
                "config/app.txt:15: token=\"clipped_unclosed_secret_prefix",
                "src/auth.py:12: token = tokens",
                "src/auth.py:13: def verify(token: str, api_key: str) -> bool:",
                "src/auth.py:14:     return token == api_key",
            ]
        )
        red_search = redact_string(search_out)
        self.assertNotIn("my_live_secret_987", red_search)
        self.assertNotIn("pass with spaces", red_search)
        self.assertNotIn("yaml_secret_token", red_search)
        self.assertNotIn("clipped_unclosed_secret_prefix", red_search)
        self.assertIn(f"config/app.conf:12: API_KEY={REDACTED}", red_search)
        self.assertIn(f"config/app.conf:13: DB_PASSWORD={REDACTED}", red_search)
        self.assertIn(f"config/app.yml:14: client_secret: {REDACTED}", red_search)
        self.assertIn("src/auth.py:12: token = tokens", red_search)
        self.assertIn("src/auth.py:13: def verify(token: str, api_key: str) -> bool:", red_search)
        self.assertIn("src/auth.py:14:     return token == api_key", red_search)

        anchors = (
            "[line anchors] "
            "L1: DB_PASSWORD=top_secret_val | "
            "L2: client_secret: sec_yaml_99 | "
            "L3: api_key = \"sk_clipped_anchor | "
            "L4: def check(token: str): | "
            "L5: token = tokens"
        )
        red_anchors = redact_string(anchors)
        self.assertNotIn("top_secret_val", red_anchors)
        self.assertNotIn("sec_yaml_99", red_anchors)
        self.assertNotIn("sk_clipped_anchor", red_anchors)
        self.assertIn(f"L1: DB_PASSWORD={REDACTED}", red_anchors)
        self.assertIn(f"L2: client_secret: {REDACTED}", red_anchors)
        self.assertIn("L4: def check(token: str): | L5: token = tokens", red_anchors)

    def test_real_project1_read_file_and_search_output(self) -> None:
        ft = _load_p1_file_tools()
        if ft is None:
            self.skipTest("cli-coding-agent/file_tools.py not present")

        ws = self.tmp / "ws"
        ws.mkdir()
        (ws / "settings.conf").write_text(
            "API_KEY=real_file_key_abcdef\n"
            "DB_PASSWORD=my spaced secret\n"
            "client_secret: yaml_real_sec\n"
            "token = \"quoted_very_long_secret_1234567890\"\n",
            encoding="utf-8",
        )
        auth_src = (
            "from typing import Optional\n\n"
            "def verify_header(token: str, api_key: Optional[str] = None) -> bool:\n"
            "    token = tokens\n"
            "    if api_key == 'expected_literal':\n"
            "        return token == api_key\n"
            "    return False\n"
        )
        (ws / "auth.py").write_text(auth_src, encoding="utf-8")

        raw_read_secret = ft.read_file(ws, "settings.conf")
        red_read_secret = redact_string(raw_read_secret)
        for leaked in ("real_file_key_abcdef", "my spaced secret", "yaml_real_sec", "quoted_very_long"):
            self.assertNotIn(leaked, red_read_secret)
        self.assertIn(f"API_KEY={REDACTED}", red_read_secret)
        self.assertIn(f"DB_PASSWORD={REDACTED}", red_read_secret)
        self.assertIn(f"client_secret: {REDACTED}", red_read_secret)

        raw_read_code = ft.read_file(ws, "auth.py")
        self.assertEqual(redact_string(raw_read_code), raw_read_code)

        raw_search_secret = ft.search(ws, "API_KEY|DB_PASSWORD|client_secret|quoted_very_long", "settings.conf")
        red_search_secret = redact_string(raw_search_secret)
        for leaked in ("real_file_key_abcdef", "my spaced secret", "yaml_real_sec", "quoted_very_long"):
            self.assertNotIn(leaked, red_search_secret)
        self.assertIn("settings.conf:1: API_KEY=[REDACTED]", red_search_secret)

        raw_search_code = ft.search(ws, "token|api_key", "auth.py")
        self.assertEqual(redact_string(raw_search_code), raw_search_code)

    def test_iteration_rows_have_null_call_signature_and_excluded_from_metrics(self) -> None:
        agent_obs.configure(db_path=self.db_path, store_content=True, enabled=True)

        # Run 1: 4 identical iterations + alternating safe tool calls (NOT a stuck loop)
        with agent_obs.start_run(source="cli-coding-agent", name="clean run") as r1:
            clean_id = r1.run_id
            for step_idx in range(1, 5):
                with r1.step("iteration", "same_iter_name", iteration=step_idx):
                    tool_name = "read_file" if step_idx % 2 else "edit_file"
                    with r1.step("tool", tool_name, iteration=step_idx, input={"path": "a.py"}) as ts:
                        ts.set_output("ok")
        # Run 2: 3 identical read_file calls across 3 iterations with llm calls in between (STUCK!)
        with agent_obs.start_run(source="cli-coding-agent", name="stuck run") as r2:
            stuck_id = r2.run_id
            for step_idx in range(1, 4):
                with r2.step("iteration", f"iter_{step_idx}", iteration=step_idx):
                    with r2.step(
                        "llm",
                        "chat.completions",
                        iteration=step_idx,
                        input=[{"role": "user", "content": f"step {step_idx}"}],
                    ) as ls:
                        ls.set_output("call read_file")
                    with r2.step("tool", "read_file", iteration=step_idx, input={"path": "same.py"}) as ts:
                        ts.set_output("same content")

        self.assertTrue(agent_obs.flush(timeout=2.0))
        agent_obs.shutdown(timeout=1.0)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            iter_sigs = [
                r["call_signature"]
                for r in conn.execute("SELECT call_signature FROM steps WHERE step_type = 'iteration'")
            ]
            self.assertEqual(len(iter_sigs), 7)
            self.assertTrue(all(sig is None for sig in iter_sigs))

            # Inject a legacy pre-fix iteration row WITH fake call_signature and huge duration, plus a cached LLM hit
            conn.execute(
                """
                INSERT INTO steps (id, run_id, seq, iteration, step_type, name, status, duration_ms, cache_hit, call_signature)
                VALUES ('legacy_iter', ?, 99, 99, 'iteration', 'iter_legacy', 'ok', 999999.0, 0, 'legacy_dup_sig'),
                       ('legacy_iter2', ?, 100, 100, 'iteration', 'iter_legacy', 'ok', 999999.0, 0, 'legacy_dup_sig'),
                       ('legacy_iter3', ?, 101, 101, 'iteration', 'iter_legacy', 'ok', 999999.0, 0, 'legacy_dup_sig'),
                       ('cached_llm', ?, 102, 102, 'llm', 'chat.completions', 'cache_hit', 0.1, 1, 'cache_sig')
                """,
                (clean_id, clean_id, clean_id, clean_id),
            )
            conn.commit()

            lat_clean = compute_latency_stats(conn, run_id=clean_id)
            self.assertEqual(lat_clean["count"], 4)  # only the 4 tool steps, NOT the 4+3 iterations or cached_llm
            self.assertLess(lat_clean["max_ms"], 5000.0)
            self.assertNotIn("iteration", lat_clean["by_step_type"])
            self.assertEqual(compute_latency_stats(conn, step_type="iteration")["count"], 0)

            stuck_clean = detect_stuck_loops(conn, run_id=clean_id)
            self.assertEqual(stuck_clean, [])

            stuck_r2 = detect_stuck_loops(conn, run_id=stuck_id)
            self.assertEqual(len(stuck_r2), 1)
            self.assertEqual(stuck_r2[0]["name"], "read_file")
            self.assertEqual(stuck_r2[0]["count"], 3)
            self.assertEqual(stuck_r2[0]["step_type"], "tool")
        finally:
            conn.close()


class TestPhase4Importer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db_path = self.tmp / "obs.db"

    def tearDown(self) -> None:
        agent_obs.shutdown(timeout=1.0)
        self._tmp.cleanup()

    def _p1_row(self, **overrides):
        row = {
            "timestamp": "2026-12-23T10:00:00+00:00",
            "model": "agent-qwen",
            "base_url": "http://localhost:11434/v1",
            "workspace": "/tmp/ws1",
            "task": "Fix bug in nums.py",
            "exit_code": 0,
            "status": "completed",
            "iterations": 2,
            "elapsed_sec": 3.5,
            "tokens": {"est_prompt_total": 500, "api_prompt_total": 480, "api_completion_total": 40, "calls": 2},
            "tool_calls": [
                {"step": 1, "name": "read_file", "arguments": '{"path":"cfg.txt"}', "from_text": False, "result": "API_KEY=sec123"},
                {"step": 2, "name": "run_command", "arguments": '{"command":"python3 -m unittest"}', "from_text": False, "result": "[exit_code: 2]\nFAILED"},
            ],
            "final_output": "Done",
            "errors": [],
        }
        row.update(overrides)
        return row

    def _p2_row(self, **overrides):
        row = {
            "timestamp": "2026-12-26T10:00:00+00:00",
            "run_id": "20261226T100000Z",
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
            "llm_seed": 100,
            "include_spec": True,
            "variant": {"difficulty": "easy"},
            "prompt": "Write squares program DB_PASSWORD=leak_here",
            "prompt_messages": [{"role": "user", "content": "Write squares"}],
            "raw_reply": "print(1)",
            "finish_reason": "stop",
            "extracted_code": "print(1)",
            "passed": False,
            "passed_cases": 2,
            "total_cases": 5,
            "error_type": "wrong_output",
            "detail": "case 2 mismatch",
            "extra_stdout": "",
            "max_steps": 10000,
            "total_steps": 120,
            "usage": {"prompt_tokens": 300, "completion_tokens": 50, "total_tokens": 350},
            "cache_hit": False,
            "llm_elapsed_sec": 2.5,
            "eval_elapsed_sec": 0.02,
            "condition": "easy_spec",
        }
        row.update(overrides)
        return row

    def test_project1_and_project2_import_redaction_nulls_and_bad_lines(self) -> None:
        p1_log = self.tmp / "p1.jsonl"
        p1_lines = [
            json.dumps(self._p1_row()),
            json.dumps(
                self._p1_row(
                    timestamp="2026-12-23T10:05:00+00:00",
                    status="unverified",
                    exit_code=1,
                    tokens={"est_prompt_total": 600, "api_prompt_total": 0, "api_completion_total": 0, "calls": 0},
                    tool_calls=[
                        {"step": 1, "name": "edit_file", "arguments": "{}", "from_text": True, "result": "Tool call denied by user."}
                    ],
                    errors=["Unverified: tests not run"],
                )
            ),
            "{not valid json",
            "12345",
            json.dumps({"unexpected": "object"}),
        ]
        p1_log.write_text("\n".join(p1_lines) + "\n", encoding="utf-8")

        res1 = import_jsonl(self.db_path, p1_log)
        self.assertEqual(res1["imported"], 2)
        self.assertEqual(res1["skipped"], 0)
        self.assertEqual(res1["failed"], 3)

        p2_log = self.tmp / "p2.jsonl"
        p2_lines = [
            json.dumps(self._p2_row(passed=True, passed_cases=5, total_cases=5, error_type="passed", detail="")),
            json.dumps(self._p2_row(seed=1, mode="python", passed=False, passed_cases=0, total_cases=5, error_type="wrong_output", cache_hit=True, llm_elapsed_sec=0.0, eval_elapsed_sec=6.2)),
            json.dumps(self._p2_row(seed=2, mode="dummy", model="dummy", usage={}, passed=False, passed_cases=0, total_cases=5, error_type="wrong_output")),
            json.dumps(self._p2_row(seed=3, passed="not_a_bool")),
        ]
        p2_log.write_text("\n".join(p2_lines) + "\n", encoding="utf-8")

        res2 = import_jsonl(self.db_path, p2_log)
        self.assertEqual(res2["imported"], 3)
        self.assertEqual(res2["skipped"], 0)
        self.assertEqual(res2["failed"], 1)

        # Second import skips all valid entries
        res2_again = import_jsonl(self.db_path, p2_log)
        self.assertEqual(res2_again["imported"], 0)
        self.assertEqual(res2_again["skipped"], 3)
        self.assertEqual(res2_again["failed"], 1)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            # Project 1 completed must NEVER become eval_pass
            eval_pass_p1 = conn.execute(
                "SELECT s.* FROM scores s JOIN runs r ON r.id = s.run_id "
                "WHERE r.source = 'cli-coding-agent' AND s.name = 'eval_pass'"
            ).fetchall()
            self.assertEqual(eval_pass_p1, [])

            # Project 1 tool step timings & tokens MUST be NULL, secret redacted, non-zero exit_code marked error
            p1_steps = conn.execute(
                "SELECT st.* FROM steps st JOIN runs r ON r.id = st.run_id "
                "WHERE r.source = 'cli-coding-agent' ORDER BY r.started_at, st.seq"
            ).fetchall()
            self.assertEqual(len(p1_steps), 3)
            for s in p1_steps:
                self.assertIsNone(s["started_at"])
                self.assertIsNone(s["ended_at"])
                self.assertIsNone(s["duration_ms"])
                self.assertIsNone(s["prompt_tokens"])
                self.assertIsNone(s["completion_tokens"])
                self.assertIsNone(s["total_tokens"])
                self.assertEqual(s["token_source"], "not_recorded")
            self.assertNotIn("sec123", p1_steps[0]["output_json"])
            self.assertEqual(p1_steps[1]["status"], "error")
            self.assertEqual(p1_steps[1]["error"], "exit_code 2")
            self.assertEqual(p1_steps[2]["status"], "denied")

            # Project 1 unrecorded tokens (calls=0) -> NULL
            unrec = conn.execute(
                "SELECT prompt_tokens, completion_tokens, total_tokens, token_source, status FROM runs WHERE status = 'unverified'"
            ).fetchone()
            self.assertIsNone(unrec["prompt_tokens"])
            self.assertIsNone(unrec["total_tokens"])
            self.assertEqual(unrec["token_source"], "not_recorded")

            # Project 2 eval_pass directly from 'passed'
            p2_scores = conn.execute(
                "SELECT sc.value, sc.label, r.status, r.prompt_tokens, r.token_source "
                "FROM scores sc JOIN runs r ON r.id = sc.run_id "
                "WHERE r.source = 'invented-lang-bench' AND sc.name = 'eval_pass' "
                "ORDER BY r.id"
            ).fetchall()
            self.assertEqual(len(p2_scores), 3)
            vals = sorted(r["value"] for r in p2_scores)
            self.assertEqual(vals, [0.0, 0.0, 1.0])

            # Dummy mode empty usage -> NULL
            dummy_run = conn.execute(
                "SELECT prompt_tokens, total_tokens, token_source FROM runs WHERE model = 'dummy'"
            ).fetchone()
            self.assertIsNone(dummy_run["prompt_tokens"])
            self.assertIsNone(dummy_run["total_tokens"])
            self.assertEqual(dummy_run["token_source"], "not_recorded")

            # Cached Python eval step marks cache_hit=1 and includes_approval_wait
            py_eval = conn.execute(
                "SELECT st.cache_hit, st.step_type, st.meta_json FROM steps st "
                "JOIN runs r ON r.id = st.run_id WHERE r.id != '' AND json_extract(r.tags_json, '$.mode') = 'python' ORDER BY st.seq"
            ).fetchall()
            self.assertEqual(py_eval[0]["cache_hit"], 1)
            self.assertTrue(json.loads(py_eval[1]["meta_json"])["includes_approval_wait"])
        finally:
            conn.close()

    def test_skip_runs_already_traced_live_with_and_without_obs_run_id(self) -> None:
        agent_obs.configure(db_path=self.db_path, store_content=True, enabled=True)
        with agent_obs.start_run(
            source="cli-coding-agent",
            name="live task A",
            model="agent-qwen",
            tags={"workspace": "/tmp/wsA"},
        ) as r_live_id:
            live_id_1 = r_live_id.run_id
            r_live_id.set_iterations(1)
            r_live_id.set_status("completed")

        with agent_obs.start_run(
            source="cli-coding-agent",
            name="live task B",
            model="agent-qwen",
            tags={"workspace": "/tmp/wsB"},
        ) as r_live_legacy:
            r_live_legacy.set_iterations(2)
            r_live_legacy.set_status("completed")
            legacy_ts = r_live_legacy._started_at

        self.assertTrue(agent_obs.flush(timeout=2.0))
        agent_obs.shutdown(timeout=1.0)

        # Build JSONL with: (1) obs_run_id matching live_id_1, (2) legacy row without obs_run_id matching r_live_legacy timestamp, (3) non-live row
        dt_legacy = datetime.fromisoformat(legacy_ts) + timedelta(milliseconds=1)
        jsonl_path = self.tmp / "overlap.jsonl"
        rows = [
            self._p1_row(obs_run_id=live_id_1, task="live task A", timestamp="2026-12-26T00:00:00+00:00"),
            self._p1_row(task="live task B", workspace="/tmp/wsB", iterations=2, timestamp=dt_legacy.isoformat()),
            self._p1_row(task="offline only", workspace="/tmp/wsOffline", timestamp="2026-12-25T09:00:00+00:00"),
        ]
        jsonl_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

        res = import_jsonl(self.db_path, jsonl_path)
        self.assertEqual(res["imported"], 1)
        self.assertEqual(res["skipped"], 2)
        self.assertEqual(res["failed"], 0)

        conn = sqlite3.connect(self.db_path)
        try:
            total_runs = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            self.assertEqual(total_runs, 3)  # 2 live + 1 offline, NO duplicates
        finally:
            conn.close()

    def test_import_store_content_false_omits_prompts_keeps_call_signatures(self) -> None:
        p1_log = self.tmp / "nocontent.jsonl"
        rows = [
            self._p1_row(
                task="SECRET_PROMPT_DO_NOT_STORE",
                workspace="/Users/private/secret_ws",
                tool_calls=[
                    {"step": 1, "name": "read_file", "arguments": '{"path":"foo.py"}', "from_text": False, "result": "SECRET_FILE_BODY"},
                    {"step": 2, "name": "read_file", "arguments": '{"path":"foo.py"}', "from_text": False, "result": "SECRET_FILE_BODY"},
                    {"step": 3, "name": "read_file", "arguments": '{"path":"bar.py"}', "from_text": False, "result": "SECRET_FILE_BODY"},
                ],
                errors=["SECRET_ERROR_BODY"],
            )
        ]
        p1_log.write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")
        res = import_jsonl(self.db_path, p1_log, store_content=False)
        self.assertEqual(res["imported"], 1)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            run_row = conn.execute("SELECT name, error, tags_json FROM runs").fetchone()
            self.assertNotIn("SECRET_PROMPT", run_row["name"])
            self.assertNotIn("SECRET_ERROR", run_row["error"] or "")
            self.assertNotIn("private/secret_ws", run_row["tags_json"])

            sigs = [
                (r["input_json"], r["output_json"], r["call_signature"])
                for r in conn.execute("SELECT input_json, output_json, call_signature FROM steps ORDER BY seq")
            ]
            self.assertEqual(len(sigs), 3)
            for inp, outp, sig in sigs:
                self.assertEqual(json.loads(inp), "[CONTENT_OMITTED]")
                self.assertEqual(json.loads(outp), "[CONTENT_OMITTED]")
                self.assertIsNotNone(sig)
            self.assertEqual(sigs[0][2], sigs[1][2])
            self.assertNotEqual(sigs[0][2], sigs[2][2])
        finally:
            conn.close()

    def test_imported_nonzero_run_command_marked_error(self) -> None:
        log_path = self.tmp / "run_cmd_codes.jsonl"
        row = self._p1_row(
            tool_calls=[
                {"step": 1, "name": "run_command", "arguments": '{"command":"true"}', "from_text": False, "result": "[exit_code: 0]\n--- stdout ---\nok"},
                {"step": 2, "name": "run_command", "arguments": '{"command":"false"}', "from_text": False, "result": "[exit_code: 1]\n--- stderr ---\nfail"},
                {"step": 3, "name": "run_command", "arguments": '{"command":"nope"}', "from_text": False, "result": "[exit_code: 127]\nnot found"},
                {"step": 4, "name": "run_command", "arguments": '{"command":"kill"}', "from_text": False, "result": "[exit_code: -9]"},
                {"step": 5, "name": "run_command", "arguments": '{"command":"sleep"}', "from_text": False, "result": "Error: command timed out after 30s."},
            ]
        )
        log_path.write_text(json.dumps(row) + "\n", encoding="utf-8")
        res = import_jsonl(self.db_path, log_path)
        self.assertEqual(res["imported"], 1)
        self.assertEqual(res["failed"], 0)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT seq, status, error, meta_json FROM steps ORDER BY seq").fetchall()
            self.assertEqual([(r["status"], r["error"]) for r in rows[:4]], [
                ("ok", None),
                ("error", "exit_code 1"),
                ("error", "exit_code 127"),
                ("error", "exit_code -9"),
            ])
            self.assertEqual(json.loads(rows[1]["meta_json"])["exit_code"], 1)
            self.assertEqual(rows[4]["status"], "error")
        finally:
            conn.close()

    def test_dummy_runs_and_copied_logs_excluded_from_model_and_latency_stats(self) -> None:
        orig_log = self.tmp / "eval_after_nudge.jsonl"
        copy_log = self.tmp / "eval_runs.jsonl"
        p2_real = self.tmp / "p2_real.jsonl"
        p2_dummy = self.tmp / "dummy.jsonl"

        p1_rows = [
            json.dumps(self._p1_row(timestamp="2026-12-23T10:00:00+00:00")),
            json.dumps(self._p1_row(timestamp="2026-12-23T10:02:00+00:00", workspace="/tmp/ws2")),
        ]
        orig_log.write_text("\n".join(p1_rows) + "\n", encoding="utf-8")
        copy_log.write_text("\n".join(p1_rows) + "\n", encoding="utf-8")

        p2_real.write_text(
            "\n".join(
                [
                    json.dumps(self._p2_row(seed=0, passed=True, error_type="passed", condition="easy_spec", llm_elapsed_sec=2.0, eval_elapsed_sec=0.1)),
                    json.dumps(self._p2_row(seed=1, passed=False, error_type="wrong_output", condition="easy_spec", llm_elapsed_sec=4.0, eval_elapsed_sec=0.1)),
                    json.dumps(self._p2_row(seed=2, passed=False, error_type="approval_denied", condition="python", mode="python", llm_elapsed_sec=3.0, eval_elapsed_sec=5.0)),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        p2_dummy.write_text(
            json.dumps(
                self._p2_row(
                    seed=0,
                    mode="dummy",
                    model="dummy",
                    condition="dummy",
                    passed=False,
                    error_type="wrong_output",
                    usage={},
                    llm_elapsed_sec=0.0,
                    eval_elapsed_sec=0.0001,
                )
            )
            + "\n",
            encoding="utf-8",
        )

        self.assertEqual(import_jsonl(self.db_path, orig_log)["imported"], 2)
        copy_res = import_jsonl(self.db_path, copy_log)
        self.assertEqual((copy_res["imported"], copy_res["skipped"], copy_res["failed"]), (0, 2, 0))
        self.assertEqual(import_jsonl(self.db_path, p2_real)["imported"], 3)
        self.assertEqual(import_jsonl(self.db_path, p2_dummy)["imported"], 1)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            stats = compute_model_stats(conn)
            self.assertNotIn("dummy", stats["by_model"])
            self.assertNotIn("dummy", stats["by_condition"])
            self.assertEqual(stats["by_source"]["cli-coding-agent"]["total_runs"], 2)  # NOT 4 from copy_log
            self.assertEqual(stats["by_condition"]["easy_spec"]["scored_runs"], 2)
            self.assertEqual(stats["by_condition"]["easy_spec"]["passed_runs"], 1)
            self.assertEqual(stats["by_condition"]["easy_spec"]["pass_rate"], 0.5)
            self.assertEqual(stats["by_condition"]["python"]["excluded_runs"], 1)
            self.assertEqual(stats["by_condition"]["python"]["scored_runs"], 0)

            stats_with_dummy = compute_model_stats(conn, exclude_dummy=False)
            self.assertIn("dummy", stats_with_dummy["by_model"])

            lat_no_dummy = compute_latency_stats(conn)
            lat_with_wait = compute_latency_stats(conn, exclude_approval_wait=False)
            lat_with_dummy = compute_latency_stats(conn, exclude_dummy=False, exclude_approval_wait=False)
            self.assertEqual(lat_no_dummy["count"], 5)  # 2*2 invented steps + 1 python llm step (approval-wait eval excluded)
            self.assertEqual(lat_with_wait["count"], 6)
            self.assertEqual(lat_with_dummy["count"], 8)  # adds 2 dummy steps
        finally:
            conn.close()

    def test_skip_project2_runs_already_traced_live_with_obs_run_id(self) -> None:
        agent_obs.configure(db_path=self.db_path, store_content=True, enabled=True)
        with agent_obs.start_run(source="invented-lang-bench", run_type="benchmark_trial", name="w01_first_squares", model="agent-qwen") as r_live:
            live_id = r_live.run_id
            r_live.set_status("completed")
        self.assertTrue(agent_obs.flush(timeout=2.0))
        agent_obs.shutdown(timeout=1.0)

        p2_log = self.tmp / "p2_live.jsonl"
        p2_log.write_text(json.dumps(self._p2_row(obs_run_id=live_id, passed=True, error_type="passed")) + "\n", encoding="utf-8")
        res = import_jsonl(self.db_path, p2_log)
        self.assertEqual((res["imported"], res["skipped"], res["failed"]), (0, 1, 0))


if __name__ == "__main__":
    unittest.main()
