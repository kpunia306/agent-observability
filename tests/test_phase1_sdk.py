"""Phase 1 tests: SQLite schema, dual queues, lock resilience, redaction, and SDK core."""

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

import agent_obs
from agent_obs.sanitize import (
    CONTENT_OMITTED,
    REDACTED,
    REDACTED_KEY_BLOCK,
    cap_payload,
    compute_call_signature,
    load_or_create_hmac_key,
    redact_string,
    redact_value,
    truncate_text,
)
from agent_obs.sdk import AgentObserver, ObsConfig
from agent_obs.store import BackgroundWriter, connect_sqlite, init_schema


class _FakeResp:
    def __init__(self, status_code: int, body: dict | str) -> None:
        self.status_code = status_code
        self._body = body
        self.text = json.dumps(body) if isinstance(body, dict) else str(body)

    def json(self) -> object:
        if isinstance(self._body, dict):
            return self._body
        raise ValueError("not json")


class _FakeHTTPClient:
    def __init__(self, responses: list[_FakeResp | Exception]) -> None:
        self._responses = list(responses)
        self.calls: list[dict] = []
        self.entered = False
        self.exited = False

    def __enter__(self) -> "_FakeHTTPClient":
        self.entered = True
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        self.exited = True
        return False

    def post(self, url: str, *args, **kwargs):
        self.calls.append({"url": url, "json": kwargs.get("json")})
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


class TestPhase1Sanitize(unittest.TestCase):
    def test_dict_key_redaction_nested_lists_and_json_strings(self) -> None:
        payload = {
            "api_key": "short-key",
            "nested": {"client_secret": "cs-xyz", "db_password": "pw1"},
            "secret": ["item1", {"inner_field": "secret-list-item", "nested_list": ["item2"]}],
            "credentials": {"username": "admin", "items": ["val1", "val2"]},
            "prompt_tokens": 110,
            "token_source": "api",
            "max_tokens": 1024,
            "arguments": json.dumps(
                {
                    "path": "auth.py",
                    "token": "inline-secret-999",
                    "headers": {"Authorization": "Bearer supersecrettoken123"},
                    "code": "def verify(token: str) -> bool:\n    return bool(token)",
                }
            ),
        }
        cleaned = redact_value(payload)
        self.assertEqual(cleaned["api_key"], REDACTED)
        self.assertEqual(cleaned["nested"]["client_secret"], REDACTED)
        self.assertEqual(cleaned["nested"]["db_password"], REDACTED)
        self.assertEqual(cleaned["secret"][0], REDACTED)
        self.assertEqual(cleaned["secret"][1]["inner_field"], REDACTED)
        self.assertEqual(cleaned["secret"][1]["nested_list"][0], REDACTED)
        self.assertEqual(cleaned["credentials"]["username"], REDACTED)
        self.assertEqual(cleaned["credentials"]["items"], [REDACTED, REDACTED])
        self.assertEqual(cleaned["prompt_tokens"], 110)
        self.assertEqual(cleaned["token_source"], "api")
        self.assertEqual(cleaned["max_tokens"], 1024)

        inner_args = json.loads(cleaned["arguments"])
        self.assertEqual(inner_args["path"], "auth.py")
        self.assertEqual(inner_args["token"], REDACTED)
        self.assertIn(REDACTED, inner_args["headers"]["Authorization"])
        self.assertEqual(inner_args["code"], "def verify(token: str) -> bool:\n    return bool(token)")

    def test_provider_keys_export_yaml_and_code_preservation(self) -> None:
        sample = "\n".join(
            [
                "google=AIzaSyDummyGoogleKey1234567890abcdefghijk",
                "aws=AKIAIOSFODNN7EXAMPLE",
                "hf=hf_DummyHuggingFaceToken1234567890abc",
                "-----BEGIN RSA PRIVATE KEY-----",
                "MIIEowIBAAKCAQEAtestprivatekeybody",
                "-----END RSA PRIVATE KEY-----",
                "POSTGRES_PASSWORD=super_secret_pw_99",
                "export DB_PASSWORD=cli_secret_99 python3 app.py --flag",
                'export API_KEY="spaced secret" && pytest',
                "client_secret: unquoted_yaml_secret_123",
                "  - api_key: unquoted_yaml_api_val",
                "  aws_secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY",
                "def check(token: str, password: str | None = None, secret: bytes = b''):",
                "    token = tokens",
                "    use(token=tokens)",
                "    api_key: Optional[str] = None",
                "    client_secret: dict[str, Any] | None = None",
                "    return token.strip()",
            ]
        )
        out = redact_string(sample)
        for leaked in (
            "AIzaSyDummyGoogleKey",
            "AKIAIOSFODNN7EXAMPLE",
            "hf_DummyHuggingFaceToken",
            "MIIEowIBAAKCAQEAtestprivatekeybody",
            "super_secret_pw_99",
            "cli_secret_99",
            "spaced secret",
            "unquoted_yaml_secret_123",
            "unquoted_yaml_api_val",
            "wJalrXUtnFEMI",
        ):
            self.assertNotIn(leaked, out)

        self.assertIn(REDACTED_KEY_BLOCK, out)
        self.assertIn("POSTGRES_PASSWORD=[REDACTED]", out)
        self.assertIn("export DB_PASSWORD=[REDACTED] python3 app.py --flag", out)
        self.assertIn('export API_KEY="[REDACTED]" && pytest', out)
        self.assertIn("client_secret: [REDACTED]", out)
        self.assertIn("- api_key: [REDACTED]", out)
        self.assertIn("def check(token: str, password: str | None = None, secret: bytes = b''):", out)
        self.assertIn("token = tokens", out)
        self.assertIn("use(token=tokens)", out)
        self.assertIn("api_key: Optional[str] = None", out)
        self.assertIn("client_secret: dict[str, Any] | None = None", out)

    def test_per_message_head_and_tail_capping(self) -> None:
        msg0_content = "UNIQUE_HEAD_" + ("A" * 3000) + "_UNIQUE_TAIL"
        payload = {
            "messages": [
                {"role": "system", "content": msg0_content},
                {"role": "user", "content": "final user question stays intact"},
            ]
        }
        capped = cap_payload(payload, max_field_chars=200)
        first, second = capped["messages"][0]["content"], capped["messages"][1]["content"]
        self.assertLessEqual(len(first), 200)
        self.assertTrue(first.startswith("UNIQUE_HEAD_"))
        self.assertTrue(first.endswith("_UNIQUE_TAIL"))
        self.assertIn("[TRUNCATED ", first)
        self.assertEqual(second, "final user question stays intact")
        self.assertEqual(truncate_text("short", 100), "short")

    def test_hmac_call_signature_key_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            key_path = Path(td) / ".agent_obs_hmac.key"
            key1 = load_or_create_hmac_key(key_path)
            key2 = load_or_create_hmac_key(key_path)
            self.assertEqual(key1, key2)
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

            sig_a = compute_call_signature("edit_file", {"path": "x.py", "token": "[REDACTED]"}, key1)
            sig_other = compute_call_signature("edit_file", {"path": "x.py", "token": "[REDACTED]"}, b"k" * 32)
            self.assertEqual(len(sig_a), 64)
            self.assertNotEqual(sig_a, sig_other)


class TestPhase1StoreAndSDK(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "obs.db"

    def tearDown(self) -> None:
        agent_obs.shutdown()
        self.tmp.cleanup()

    def test_schema_pragmas_and_null_token_defaults(self) -> None:
        conn = connect_sqlite(self.db_path)
        try:
            init_schema(conn)
            self.assertEqual(str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower(), "wal")
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 100)
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)

            conn.execute("INSERT INTO runs (id, source, run_type, name, status) VALUES ('r1', 'cli', 'agent', 't', 'completed')")
            conn.execute("INSERT INTO steps (id, run_id, seq, step_type, name, status) VALUES ('s1', 'r1', 1, 'tool', 'list_dir', 'ok')")
            run_row = conn.execute("SELECT * FROM runs WHERE id = 'r1'").fetchone()
            step_row = conn.execute("SELECT * FROM steps WHERE id = 's1'").fetchone()
            self.assertIsNone(run_row["prompt_tokens"])
            self.assertIsNone(run_row["completion_tokens"])
            self.assertIsNone(run_row["total_tokens"])
            self.assertEqual(run_row["token_source"], "not_recorded")
            self.assertIsNone(step_row["started_at"])
            self.assertIsNone(step_row["duration_ms"])
            self.assertIsNone(step_row["prompt_tokens"])
            self.assertEqual(step_row["token_source"], "not_recorded")
        finally:
            conn.close()

    def test_never_drop_run_start_or_run_end_when_step_queue_full(self) -> None:
        obs = AgentObserver(ObsConfig(db_path=self.db_path, queue_size=3, flush_timeout=0.05))
        try:
            writer = obs._get_writer()
            assert writer is not None
            writer._pause_gate.clear()

            with obs.start_run("cli-coding-agent", name="burst-test", model="agent-qwen") as run:
                run_id = run.run_id
                for i in range(15):
                    with run.step("tool", "list_dir", input={"path": f"dir_{i}"}) as st:
                        st.set_output("ok")

            writer._pause_gate.set()
            self.assertTrue(obs.flush(timeout=2.0))
            stats = obs.get_stats()
            # step 0 uses 2 slots (start+end), step 1 uses 1 slot (start), so 1 step_end + 13 step_starts drop.
            self.assertEqual(stats["dropped_queue_full"], 14)
        finally:
            obs.shutdown()

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["status"], "completed")
            self.assertIsNotNone(row["ended_at"])
            self.assertEqual(row["dropped_events"], 14)
            step_cnt = conn.execute("SELECT COUNT(*) FROM steps WHERE run_id = ?", (run_id,)).fetchone()[0]
            self.assertEqual(step_cnt, 2)
        finally:
            conn.close()

    def test_one_bad_event_does_not_lose_rest_of_batch(self) -> None:
        writer = BackgroundWriter(self.db_path, queue_size=100)
        try:
            conn = connect_sqlite(self.db_path)
            init_schema(conn)
            batch = [
                {"kind": "run_start", "order_id": 1, "payload": {"id": "good_1", "source": "t", "run_type": "agent", "name": "1", "status": "completed"}},
                {"kind": "step_start", "order_id": 2, "payload": {"id": "bad_fk", "run_id": "missing", "seq": 1, "step_type": "tool", "name": "x", "status": "running"}},
                "corrupt_non_dict_event",
                {"kind": "run_start", "order_id": 4, "payload": {"id": "good_2", "source": "t", "run_type": "agent", "name": "2", "status": "completed"}},
            ]
            writer._write_batch(conn, batch)  # type: ignore[arg-type]
            stats = writer.get_stats()
            self.assertEqual(stats["written_events"], 2)
            self.assertEqual(stats["dropped_bad_events"], 2)
            self.assertEqual([r["id"] for r in conn.execute("SELECT id FROM runs ORDER BY id").fetchall()], ["good_1", "good_2"])
            conn.close()
        finally:
            writer.close()

    def test_nested_steps_across_batches_with_strict_fk_check(self) -> None:
        agent_obs.configure(db_path=self.db_path, enabled=True, store_content=True)
        with agent_obs.start_run("cli-coding-agent", name="nested-flush") as run:
            run_id = run.run_id
            with agent_obs.step("iteration", "outer_iter", iteration=1) as parent:
                parent_id = parent.step_id
                with agent_obs.step("tool", "inner_child", input={"a": 1}) as child:
                    child_id = child.step_id
                    with agent_obs.step("llm", "grandchild", input={"b": 2}) as grand:
                        grand_id = grand.step_id
                self.assertTrue(agent_obs.flush(timeout=2.0))
                conn = connect_sqlite(self.db_path, read_only=True)
                try:
                    rows = conn.execute("SELECT id, parent_step_id, status FROM steps WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
                    self.assertEqual([r["id"] for r in rows], [parent_id, child_id, grand_id])
                    self.assertEqual(rows[0]["status"], "running")
                    self.assertEqual(rows[1]["parent_step_id"], parent_id)
                    self.assertEqual(rows[2]["parent_step_id"], child_id)
                finally:
                    conn.close()

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(agent_obs.get_stats()["dropped_bad_events"], 0)
            p_row = conn.execute("SELECT status, duration_ms FROM steps WHERE id = ?", (parent_id,)).fetchone()
            self.assertEqual(p_row["status"], "ok")
            self.assertIsNotNone(p_row["duration_ms"])
        finally:
            conn.close()

    def test_locked_db_keeps_run_lifecycle_counts_dropped_steps_and_recovers(self) -> None:
        init_conn = connect_sqlite(self.db_path)
        init_schema(init_conn)
        init_conn.close()

        blocker = sqlite3.connect(str(self.db_path), timeout=0.5, isolation_level=None)
        blocker.execute("BEGIN EXCLUSIVE")
        obs = AgentObserver(ObsConfig(db_path=self.db_path, flush_timeout=0.05))
        try:
            with obs.start_run("cli-coding-agent", name="during-lock") as r1:
                r1_id = r1.run_id
                with r1.step("tool", "list_dir", input={"path": "."}) as s1:
                    s1.set_output("file.py")
                with r1.step("tool", "read_file", input={"path": "file.py"}) as s2:
                    s2.set_output("pass")
            # Wait > 2x busy_timeout while lock is STILL held so all batches hit lock and hold run_start/run_end.
            self.assertFalse(obs.flush(timeout=0.75))
            stats_locked = obs.get_stats()
            self.assertFalse(stats_locked["disabled"])
            self.assertGreaterEqual(stats_locked["dropped_db_errors"], 2)

            blocker.execute("ROLLBACK")
            blocker.close()
            blocker = None

            self.assertTrue(obs.flush(timeout=2.0))
            stats = obs.get_stats()
            self.assertFalse(stats["disabled"])

            with obs.start_run("cli-coding-agent", name="after-lock") as r2:
                r2_id = r2.run_id
                with r2.step("tool", "list_dir", input={"path": "."}) as s3:
                    s3.set_output("recovered.py")
            self.assertTrue(obs.flush(timeout=2.0))
        finally:
            if blocker is not None:
                try:
                    blocker.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                blocker.close()
            obs.shutdown()

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            row1 = conn.execute("SELECT * FROM runs WHERE id = ?", (r1_id,)).fetchone()
            self.assertIsNotNone(row1)
            self.assertEqual(row1["status"], "completed")
            self.assertIsNotNone(row1["ended_at"])
            self.assertEqual(row1["dropped_events"], 2)

            row2 = conn.execute("SELECT * FROM runs WHERE id = ?", (r2_id,)).fetchone()
            self.assertIsNotNone(row2)
            self.assertEqual(row2["status"], "completed")
            self.assertEqual(row2["dropped_events"], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM steps WHERE run_id = ?", (r2_id,)).fetchone()[0], 1)
        finally:
            conn.close()

    def test_configure_from_env_never_raises_on_bad_values(self) -> None:
        keys = ("OBS_DB_PATH", "OBS_ENABLED", "OBS_MAX_FIELD_CHARS", "OBS_QUEUE_SIZE", "OBS_FLUSH_TIMEOUT")
        prev = {k: os.environ.get(k) for k in keys}
        try:
            os.environ["OBS_DB_PATH"] = str(self.db_path)
            os.environ["OBS_ENABLED"] = "1"
            os.environ["OBS_MAX_FIELD_CHARS"] = "not_an_int"
            os.environ["OBS_QUEUE_SIZE"] = "-10"
            os.environ["OBS_FLUSH_TIMEOUT"] = "nan"
            cfg = agent_obs.configure_from_env()
            self.assertEqual(cfg.max_field_chars, 16_000)
            self.assertEqual(cfg.queue_size, 1000)
            self.assertEqual(cfg.flush_timeout, 2.0)

            with agent_obs.start_run("test", name="env-fallback") as r:
                rid = r.run_id
                with agent_obs.step("tool", "ok"):
                    pass
            conn = connect_sqlite(self.db_path, read_only=True)
            try:
                self.assertEqual(conn.execute("SELECT status FROM runs WHERE id = ?", (rid,)).fetchone()[0], "completed")
            finally:
                conn.close()
        finally:
            for k, val in prev.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val

    def test_nested_steps_usage_estimates_errors_and_wrap_client(self) -> None:
        agent_obs.configure(db_path=self.db_path, max_field_chars=500, enabled=True, store_content=True)
        fake = _FakeHTTPClient(
            [
                _FakeResp(200, {"choices": [{"message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 25, "total_tokens": 125}}),
                _FakeResp(200, {"choices": [{"message": {"role": "assistant", "content": "estimated reply"}, "finish_reason": "stop"}]}),
                _FakeResp(400, {"error": "bad request"}),
            ]
        )

        with agent_obs.start_run("cli-coding-agent", name="demo", model="agent-qwen") as run:
            run_id = run.run_id
            with agent_obs.wrap_client(fake) as client:
                with agent_obs.step("iteration", "iter_1", iteration=1) as parent_st:
                    parent_id = parent_st.step_id
                    r1 = client.post("http://localhost:11434/v1/chat/completions", headers={"Authorization": "Bearer real-token-secret"}, json={"model": "agent-qwen", "messages": [{"role": "user", "content": "api_key: unquoted_s3cr3t"}]})
                    self.assertEqual(r1.status_code, 200)
                    r2 = client.post("http://localhost:11434/v1/chat/completions", json={"model": "agent-qwen", "messages": [{"role": "user", "content": "hello"}]})
                    self.assertEqual(r2.status_code, 200)
                r3 = client.post("http://localhost:11434/v1/chat/completions", json={"model": "agent-qwen", "messages": [{"role": "user", "content": "fail"}]})
                self.assertEqual(r3.status_code, 400)

            with self.assertRaises(RuntimeError):
                with agent_obs.step("tool", "edit_file", input={"path": "a.py", "token": "mysecret"}):
                    raise RuntimeError("tool boom")
            run.score("eval_pass", 1.0, label="passed")

        self.assertTrue(fake.entered)
        self.assertTrue(fake.exited)

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            r = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
            self.assertEqual(r["status"], "completed")
            self.assertEqual(r["token_source"], "mixed")
            self.assertGreater(r["prompt_tokens"], 100)
            self.assertGreater(r["completion_tokens"], 25)

            steps = conn.execute("SELECT * FROM steps WHERE run_id = ? ORDER BY seq", (run_id,)).fetchall()
            self.assertEqual([s["name"] for s in steps], ["iter_1", "chat.completions", "chat.completions", "chat.completions", "edit_file"])
            self.assertIsNone(steps[0]["parent_step_id"])
            self.assertEqual(steps[1]["parent_step_id"], parent_id)
            self.assertEqual(steps[2]["parent_step_id"], parent_id)
            self.assertIsNone(steps[3]["parent_step_id"])
            self.assertEqual(steps[1]["token_source"], "api")
            self.assertEqual(steps[1]["total_tokens"], 125)
            self.assertNotIn("unquoted_s3cr3t", steps[1]["input_json"])
            self.assertNotIn("real-token-secret", steps[1]["input_json"])
            self.assertEqual(steps[2]["token_source"], "estimated")
            self.assertGreater(steps[2]["prompt_tokens"], 0)
            self.assertEqual(steps[3]["status"], "error")
            self.assertIsNone(steps[3]["prompt_tokens"])
            self.assertEqual(steps[3]["token_source"], "not_recorded")
            self.assertEqual(steps[4]["status"], "error")
            self.assertIn("tool boom", steps[4]["error"])
            self.assertNotIn("mysecret", steps[4]["input_json"])
            score_row = conn.execute("SELECT * FROM scores WHERE run_id = ?", (run_id,)).fetchone()
            self.assertEqual(score_row["name"], "eval_pass")
            self.assertEqual(score_row["value"], 1.0)
        finally:
            conn.close()

    def test_store_content_false_omits_payload_but_keeps_hmac_signature(self) -> None:
        agent_obs.configure(db_path=self.db_path, store_content=False, enabled=True)
        with agent_obs.start_run("cli-coding-agent", name="secret task"):
            with agent_obs.step("tool", "read_file", input={"path": ".env"}) as st1:
                st1.set_output("API_KEY=secret123")
            with agent_obs.step("tool", "read_file", input={"path": ".env"}) as st2:
                st2.set_output("API_KEY=secret456")

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            self.assertEqual(conn.execute("SELECT * FROM runs LIMIT 1").fetchone()["name"], CONTENT_OMITTED)
            steps = conn.execute("SELECT * FROM steps ORDER BY seq").fetchall()
            self.assertEqual(steps[0]["input_json"], CONTENT_OMITTED)
            self.assertEqual(steps[0]["output_json"], CONTENT_OMITTED)
            self.assertEqual(steps[0]["call_signature"], steps[1]["call_signature"])
            self.assertEqual(len(steps[0]["call_signature"]), 64)
        finally:
            conn.close()

    def test_trace_step_decorator_and_disabled_mode(self) -> None:
        @agent_obs.trace_step("tool")
        def add_nums(a: int, b: int) -> int:
            return a + b

        old_env, old_db = os.environ.get("OBS_ENABLED"), os.environ.get("OBS_DB_PATH")
        try:
            os.environ["OBS_ENABLED"] = "0"
            os.environ["OBS_DB_PATH"] = str(self.db_path)
            agent_obs.configure_from_env()
            with agent_obs.start_run("test", name="disabled"):
                self.assertEqual(add_nums(2, 3), 5)
            self.assertFalse(self.db_path.exists())
        finally:
            for k, v in (("OBS_ENABLED", old_env), ("OBS_DB_PATH", old_db)):
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

        agent_obs.configure(db_path=self.db_path, enabled=True, store_content=True)
        with self.assertRaises(ValueError):
            with agent_obs.start_run("test", name="failing-run") as run:
                fail_run_id = run.run_id
                self.assertEqual(add_nums(4, 5), 9)
                raise ValueError("app error")

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (fail_run_id,)).fetchone()
            self.assertEqual(row["status"], "error")
            self.assertIn("ValueError: app error", row["error"])
            self.assertIsNone(row["prompt_tokens"])
            self.assertEqual(row["token_source"], "not_recorded")
            step = conn.execute("SELECT * FROM steps WHERE run_id = ?", (fail_run_id,)).fetchone()
            self.assertEqual(step["name"], "add_nums")
            self.assertEqual(step["output_json"], "9")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
