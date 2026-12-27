"""Phase 8 readiness tests covering schema, redaction, broken-DB isolation, app equivalence, and every detector."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

import httpx

import agent_obs
from agent_obs import (
    AgentObserver,
    ObsConfig,
    detect_failed_steps,
    detect_max_iterations,
    detect_ollama_overlaps,
    detect_slow_steps,
    detect_stuck_loops,
    import_jsonl,
)
from agent_obs.store import apply_event, connect_sqlite, init_schema


class Phase8ReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.db_path = self.tmp / "obs.db"

    def tearDown(self) -> None:
        agent_obs.shutdown(timeout=1.0)
        self._td.cleanup()

    def test_schema_tables_indexes_fk_cascade_and_null_defaults(self) -> None:
        conn = connect_sqlite(self.db_path)
        try:
            init_schema(conn)
            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            self.assertTrue({"runs", "steps", "scores"}.issubset(tables))

            indexes = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
            }
            self.assertTrue(
                {
                    "idx_runs_started_at",
                    "idx_runs_filters",
                    "idx_steps_run_seq",
                    "idx_steps_sig",
                    "idx_scores_run",
                }.issubset(indexes)
            )
            self.assertEqual(str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower(), "wal")
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)

            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO steps (id, run_id, seq, step_type, name, status) VALUES ('s_orphan', 'missing', 1, 'tool', 'read_file', 'ok')"
                )

            conn.execute(
                "INSERT INTO runs (id, source, run_type, name, status) VALUES ('r1', 'cli-coding-agent', 'agent', 't', 'completed')"
            )
            conn.execute(
                "INSERT INTO steps (id, run_id, seq, step_type, name, status) VALUES ('s1', 'r1', 1, 'tool', 'read_file', 'ok')"
            )
            conn.execute(
                "INSERT INTO scores (id, run_id, step_id, name, value, created_at) VALUES ('sc1', 'r1', 's1', 'eval_pass', 1.0, '2026-12-27T00:00:00Z')"
            )

            r_row = conn.execute("SELECT * FROM runs WHERE id='r1'").fetchone()
            s_row = conn.execute("SELECT * FROM steps WHERE id='s1'").fetchone()
            self.assertIsNone(r_row["prompt_tokens"])
            self.assertIsNone(r_row["duration_ms"])
            self.assertEqual(r_row["token_source"], "not_recorded")
            self.assertIsNone(s_row["duration_ms"])
            self.assertEqual(s_row["token_source"], "not_recorded")

            conn.execute("DELETE FROM runs WHERE id='r1'")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM steps").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM scores").fetchone()[0], 0)
        finally:
            conn.close()

    def test_redaction_live_and_import_preserves_code(self) -> None:
        code_line = "def check(token: str, user) -> str:\n    return user.password or get_token()\n"
        secret_tok = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWx"
        gh_tok = "ghp_1234567890abcdefghijKLMNOPQRSTUV"
        hf_tok = "hf_abcdefghijklmnopqrstuvwxyz123456"

        obs = AgentObserver(ObsConfig(db_path=self.db_path, store_content=True, flush_timeout=1.0))
        try:
            with obs.start_run(
                "cli-coding-agent",
                name=f"run with {secret_tok}",
                model="agent-qwen",
                tags={"api_key": "super_secret_val", "safe": code_line},
            ) as run:
                with run.step(
                    "tool",
                    "read_file",
                    input={"authorization": f"Bearer {gh_tok}", "code": code_line},
                ) as st:
                    st.set_output(f"DB_PASSWORD=my pass phrase\nHF={hf_tok}\n{code_line}")
            obs.flush(timeout=2.0)
        finally:
            obs.shutdown()

        # Also redact through JSONL importer
        log_path = self.tmp / "eval_runs.jsonl"
        log_path.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-27T10:00:00+00:00",
                    "model": "agent-qwen",
                    "base_url": "http://localhost:11434/v1",
                    "workspace": "/tmp/ws",
                    "task": f"export API_KEY={secret_tok}",
                    "exit_code": 0,
                    "status": "completed",
                    "iterations": 1,
                    "elapsed_sec": 1.0,
                    "tokens": {"calls": 1, "api_prompt_total": 10, "api_completion_total": 5},
                    "tool_calls": [
                        {
                            "step": 1,
                            "name": "read_file",
                            "arguments": json.dumps({"client_secret": "hidden_value", "path": "a.py"}),
                            "result": f"[line anchors] L1: OPENAI_API_KEY={secret_tok}\n{code_line}",
                        }
                    ],
                    "final_output": f"Authorization: Basic dXNlcjpwYXNz\n{code_line}",
                    "errors": [],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        import_jsonl(self.db_path, log_path)

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            blob = json.dumps(
                [dict(r) for r in conn.execute("SELECT * FROM runs").fetchall()]
                + [dict(s) for s in conn.execute("SELECT * FROM steps").fetchall()]
            )
            for leaked in (secret_tok, gh_tok, hf_tok, "super_secret_val", "hidden_value", "my pass phrase", "dXNlcjpwYXNz"):
                self.assertNotIn(leaked, blob)
            self.assertIn("token: str", blob)
            self.assertIn("user.password", blob)
            self.assertIn("get_token()", blob)
        finally:
            conn.close()

    def test_broken_db_never_crashes_full_lifecycle(self) -> None:
        dir_db = self.tmp / "not_a_file"
        dir_db.mkdir()
        corrupt_db = self.tmp / "corrupt.db"
        corrupt_db.write_bytes(b"corrupt sqlite header bytes" * 10)
        parent_file = self.tmp / "file_as_parent"
        parent_file.write_text("x", encoding="utf-8")

        for bad_path in (dir_db, corrupt_db, parent_file / "nested.db"):
            obs = AgentObserver(ObsConfig(db_path=bad_path, flush_timeout=0.2))
            try:
                raw = httpx.Client(
                    transport=httpx.MockTransport(
                        lambda _req: httpx.Response(
                            200,
                            json={
                                "choices": [{"message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}],
                                "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
                            },
                        )
                    )
                )
                client = obs.wrap_client(raw)
                with obs.start_run("cli-coding-agent", name="broken-db-check", model="agent-qwen") as run:
                    resp = client.post("http://localhost:11434/v1/chat/completions", json={"model": "agent-qwen", "messages": []})
                    with run.step("tool", "list_dir", input={"path": "."}) as st:
                        st.set_output("a.py")
                    run.score("eval_pass", 1.0, label="passed")
                obs.flush(timeout=0.3)
                raw.close()
                self.assertEqual(resp.json()["choices"][0]["message"]["content"], "done")
            finally:
                obs.shutdown()

    def test_app_loop_output_identical_tracing_on_off_and_broken_db(self) -> None:
        def _transport(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            turn = len(body["messages"])
            if turn == 1:
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "calc", "arguments": "{\"x\": 6}"}}],
                                },
                                "finish_reason": "tool_calls",
                            }
                        ],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 8, "total_tokens": 28},
                    },
                )
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"role": "assistant", "content": "answer=36"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 30, "completion_tokens": 4, "total_tokens": 34},
                },
            )

        def run_mini_app(obs: AgentObserver) -> tuple[str, dict[str, object]]:
            stdout_buf = io.StringIO()
            raw = httpx.Client(transport=httpx.MockTransport(_transport))
            client = obs.wrap_client(raw)
            try:
                with contextlib.redirect_stdout(stdout_buf), obs.start_run("cli-coding-agent", name="mini-app", model="agent-qwen") as run:
                    msgs = [{"role": "user", "content": "square 6"}]
                    r1 = client.post("http://localhost:11434/v1/chat/completions", json={"model": "agent-qwen", "messages": msgs}).json()
                    tc = r1["choices"][0]["message"]["tool_calls"][0]
                    args = json.loads(tc["function"]["arguments"])
                    with run.step("tool", tc["function"]["name"], input=args) as st:
                        tool_res = args["x"] * args["x"]
                        st.set_output(str(tool_res))
                    print(f"tool={tool_res}")
                    msgs.append({"role": "tool", "content": str(tool_res)})
                    r2 = client.post("http://localhost:11434/v1/chat/completions", json={"model": "agent-qwen", "messages": msgs}).json()
                    reply = r2["choices"][0]["message"]["content"]
                    print(f"final={reply}")
                    run.score("eval_pass", 1.0, label="passed")
                obs.flush(timeout=1.5)
                return stdout_buf.getvalue(), {"reply": reply, "tool_res": tool_res}
            finally:
                raw.close()

        broken_dir = self.tmp / "broken_dir"
        broken_dir.mkdir()
        cfgs = {
            "off": ObsConfig(db_path=self.tmp / "off.db", enabled=False),
            "on": ObsConfig(db_path=self.tmp / "on.db", enabled=True, store_content=True),
            "nocontent": ObsConfig(db_path=self.tmp / "noc.db", enabled=True, store_content=False),
            "broken": ObsConfig(db_path=broken_dir, enabled=True, store_content=True),
        }
        results: dict[str, tuple[str, dict[str, object]]] = {}
        for mode, cfg in cfgs.items():
            obs = AgentObserver(cfg)
            try:
                results[mode] = run_mini_app(obs)
            finally:
                obs.shutdown()

        baseline = results["off"]
        self.assertEqual(baseline, ("tool=36\nfinal=answer=36\n", {"reply": "answer=36", "tool_res": 36}))
        for mode in ("on", "nocontent", "broken"):
            self.assertEqual(results[mode], baseline, msg=f"output differed in mode={mode}")

    def test_detect_failed_steps_statuses_and_exclusions(self) -> None:
        conn = connect_sqlite(self.db_path)
        init_schema(conn)
        try:
            with conn:
                apply_event(
                    conn,
                    {
                        "kind": "run_start",
                        "payload": {
                            "id": "r_real",
                            "source": "cli-coding-agent",
                            "run_type": "agent",
                            "name": "real",
                            "status": "failed",
                            "model": "agent-qwen",
                            "started_at": "2026-12-27T10:00:00+00:00",
                        },
                    },
                )
                for seq, (st_status, name) in enumerate(
                    [
                        ("ok", "list_dir"),
                        ("error", "edit_file"),
                        ("timeout", "run_command"),
                        ("denied", "write_file"),
                        ("lost", "read_file"),
                        ("cache_hit", "chat.completions"),
                    ],
                    start=1,
                ):
                    apply_event(
                        conn,
                        {
                            "kind": "step",
                            "payload": {
                                "id": f"r_real:s:{seq}",
                                "run_id": "r_real",
                                "seq": seq,
                                "step_type": "llm" if name == "chat.completions" else "tool",
                                "name": name,
                                "status": st_status,
                                "error": f"{st_status} err" if st_status != "ok" else None,
                            },
                        },
                    )
                apply_event(
                    conn,
                    {
                        "kind": "run_start",
                        "payload": {
                            "id": "r_dummy",
                            "source": "invented-lang-bench",
                            "run_type": "benchmark_trial",
                            "name": "dummy",
                            "status": "failed",
                            "model": "dummy-zero",
                            "started_at": "2026-12-27T10:01:00+00:00",
                        },
                    },
                )
                apply_event(
                    conn,
                    {
                        "kind": "step",
                        "payload": {
                            "id": "r_dummy:s:1",
                            "run_id": "r_dummy",
                            "seq": 1,
                            "step_type": "eval",
                            "name": "eval_solution",
                            "status": "error",
                            "error": "dummy fail",
                        },
                    },
                )

            found = detect_failed_steps(conn, exclude_dummy=True, exclude_dev=True)
            self.assertEqual([x["status"] for x in found], ["error", "timeout", "denied", "lost"])
            self.assertEqual([x["id"] for x in found], ["r_real:s:2", "r_real:s:3", "r_real:s:4", "r_real:s:5"])

            all_found = detect_failed_steps(conn, exclude_dummy=False, exclude_dev=False)
            self.assertEqual(len(all_found), 5)
        finally:
            conn.close()

    def test_all_detectors_work_together_on_one_db(self) -> None:
        conn = connect_sqlite(self.db_path)
        init_schema(conn)
        try:
            with conn:
                for rid, st, dur, start_iso, iters in (
                    ("r_ov1", "max_iterations", 20_000.0, "2026-12-27T11:00:00+00:00", 10),
                    ("r_ov2", "completed", 15_000.0, "2026-12-27T11:00:05+00:00", 2),
                ):
                    apply_event(
                        conn,
                        {
                            "kind": "run_start",
                            "payload": {
                                "id": rid,
                                "source": "cli-coding-agent",
                                "run_type": "agent",
                                "name": rid,
                                "status": st,
                                "model": "agent-qwen",
                                "base_url": "http://localhost:11434/v1",
                                "started_at": start_iso,
                                "duration_ms": dur,
                                "iterations": iters,
                            },
                        },
                    )
                for seq in (1, 2, 3):
                    apply_event(
                        conn,
                        {
                            "kind": "step",
                            "payload": {
                                "id": f"r_ov1:s:{seq}",
                                "run_id": "r_ov1",
                                "seq": seq,
                                "step_type": "tool",
                                "name": "edit_file",
                                "status": "error",
                                "duration_ms": 12_000.0 if seq == 1 else 200.0,
                                "call_signature": "sig_same_edit",
                                "error": "old_text not found",
                            },
                        },
                    )
                apply_event(
                    conn,
                    {
                        "kind": "step",
                        "payload": {
                            "id": "r_ov2:s:1",
                            "run_id": "r_ov2",
                            "seq": 1,
                            "step_type": "llm",
                            "name": "chat.completions",
                            "status": "ok",
                            "started_at": "2026-12-27T11:00:05+00:00",
                            "duration_ms": 15_000.0,
                        },
                    },
                )

            self.assertEqual([x["run_id"] for x in detect_stuck_loops(conn)], ["r_ov1"])
            self.assertEqual({x["id"] for x in detect_slow_steps(conn, threshold_ms=10_000.0)}, {"r_ov1:s:1", "r_ov2:s:1"})
            self.assertEqual(len(detect_failed_steps(conn)), 3)
            self.assertEqual([x["run_id"] for x in detect_max_iterations(conn)], ["r_ov1"])
            ov_runs, _ = detect_ollama_overlaps(conn)
            self.assertEqual(ov_runs, {"r_ov1", "r_ov2"})
        finally:
            conn.close()

    def test_cli_module_invocation_emits_no_runtime_warning(self) -> None:
        from agent_obs import create_server, import_jsonl

        self.assertTrue(callable(create_server))
        self.assertTrue(callable(import_jsonl))
        repo_root = str(Path(__file__).resolve().parent.parent)
        for mod in ("agent_obs.server", "agent_obs.importer"):
            res = subprocess.run(
                [sys.executable, "-W", "error", "-m", mod, "--help"],
                cwd=repo_root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, msg=f"{mod} stderr: {res.stderr}")
            self.assertNotIn("RuntimeWarning", res.stderr)


if __name__ == "__main__":
    unittest.main()
