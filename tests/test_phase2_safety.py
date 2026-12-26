"""Phase 2 safety & reliability tests: lost steps, strict no-content, redaction, <=0.5s lock exit, broken DBs, and HTTP equivalence."""

import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

import agent_obs
from agent_obs.sanitize import CONTENT_OMITTED, REDACTED, redact_string, redact_value
from agent_obs.sdk import AgentObserver, ObsConfig
from agent_obs.store import connect_sqlite


def _make_mock_transport(records: list[dict]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        records.append({"path": request.url.path, "payload": payload})
        mode = payload.get("test_case", "ok_usage")

        if mode == "ok_usage":
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 11, "completion_tokens": 4, "total_tokens": 15},
                },
            )
        if mode == "ok_no_usage":
            return httpx.Response(
                200,
                json={"choices": [{"message": {"role": "assistant", "content": "ok_est"}, "finish_reason": "stop"}]},
            )
        if mode == "http_500":
            return httpx.Response(
                500,
                text=f"server failure echoing prompt: {payload['messages'][0]['content']}",
            )
        if mode == "timeout":
            raise httpx.ReadTimeout("simulated timeout", request=request)
        if mode == "malformed_json":
            return httpx.Response(
                200,
                content=b"{not_valid_json",
                headers={"Content-Type": "application/json"},
            )
        raise AssertionError(f"unexpected test_case: {mode}")

    return httpx.MockTransport(handler)


class TestPhase2Safety(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "obs.db"

    def tearDown(self) -> None:
        agent_obs.shutdown()
        # Restore writable perms before tempdir cleanup in case a test chmodded files/dirs.
        for path in [self.root, *self.root.rglob("*")]:
            try:
                if path.is_dir():
                    os.chmod(path, 0o755)
                else:
                    os.chmod(path, 0o644)
            except OSError:
                pass
        self.tmp.cleanup()

    def test_lost_step_end_becomes_lost_status_on_queue_full(self) -> None:
        obs = AgentObserver(ObsConfig(db_path=self.db_path, queue_size=2, flush_timeout=0.5))
        try:
            with obs.start_run("cli-coding-agent", name="lost-step-queue") as run:
                run_id = run.run_id
                with run.step("tool", "read_file", input={"path": "a.py"}) as st:
                    lost_step_id = st.step_id
                    # Commit step_start ('running') to SQLite before flooding step queue.
                    obs.flush(timeout=1.0)
                    writer = obs._get_writer()
                    assert writer is not None
                    writer._pause_gate.clear()
                    # Fill step_queue (size=2) so st.__exit__()'s step_end drops on queue.Full.
                    for i in range(2):
                        writer._step_queue.put_nowait(
                            {
                                "kind": "step",
                                "payload": {
                                    "id": f"filler_{i}",
                                    "run_id": run_id,
                                    "seq": 100 + i,
                                    "step_type": "tool",
                                    "name": "noop",
                                    "status": "ok",
                                },
                                "order_id": 900 + i,
                            }
                        )
                writer._pause_gate.set()

            obs.flush(timeout=1.5)
            conn = connect_sqlite(self.db_path, read_only=True)
            try:
                run_row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
                step_row = conn.execute("SELECT * FROM steps WHERE id = ?", (lost_step_id,)).fetchone()
                self.assertEqual(run_row["status"], "completed")
                self.assertGreaterEqual(run_row["dropped_events"], 1)
                self.assertIsNotNone(step_row)
                self.assertEqual(step_row["status"], "lost")
            finally:
                conn.close()
        finally:
            obs.shutdown()

    def test_lost_step_end_becomes_lost_status_on_db_lock(self) -> None:
        obs = AgentObserver(ObsConfig(db_path=self.db_path, flush_timeout=0.5))
        lock_conn = None
        try:
            with obs.start_run("cli-coding-agent", name="lost-step-lock") as run:
                run_id = run.run_id
                with run.step("tool", "edit_file", input={"path": "x.py"}) as st:
                    lost_step_id = st.step_id
                    # Commit run_start and step_start ('running') before locking DB.
                    obs.flush(timeout=1.0)
                    lock_conn = sqlite3.connect(str(self.db_path), timeout=0.5, isolation_level=None)
                    lock_conn.execute("BEGIN IMMEDIATE")
                # Here step_end attempted write against locked DB and was dropped.
                t0 = time.monotonic()
            exit_elapsed = time.monotonic() - t0
            self.assertLessEqual(exit_elapsed, 0.5)

            lock_conn.rollback()
            lock_conn.close()
            lock_conn = None
            self.assertTrue(obs.flush(timeout=2.0))

            conn = connect_sqlite(self.db_path, read_only=True)
            try:
                run_row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
                step_row = conn.execute("SELECT * FROM steps WHERE id = ?", (lost_step_id,)).fetchone()
                self.assertEqual(run_row["status"], "completed")
                self.assertGreaterEqual(run_row["dropped_events"], 1)
                self.assertEqual(step_row["status"], "lost")
            finally:
                conn.close()
        finally:
            if lock_conn is not None:
                lock_conn.close()
            obs.shutdown()

    def test_store_content_false_no_prompt_text_in_any_column(self) -> None:
        canary = "CANARY_PROMPT_SECRET_99182736"
        obs = AgentObserver(ObsConfig(db_path=self.db_path, store_content=False, enabled=True))

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            if body.get("mode") == "http500":
                return httpx.Response(500, text=f"Upstream rejected prompt: {canary}")
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"role": "assistant", "content": f"reply {canary}"}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25},
                },
            )

        raw_client = httpx.Client(transport=httpx.MockTransport(handler))
        client = obs.wrap_client(raw_client)
        try:
            # 1) Normal + HTTP 500 + exception inside step + score with canary in every field.
            with obs.start_run(
                "cli-coding-agent",
                name=f"task {canary}",
                model="agent-qwen",
                base_url=f"http://localhost:11434/v1?q={canary}",
                tags={"prompt": canary, canary: "value"},
            ) as run:
                client.post(
                    "http://localhost:11434/v1/chat/completions",
                    json={"model": "agent-qwen", "messages": [{"role": "user", "content": canary}]},
                )
                client.post(
                    "http://localhost:11434/v1/chat/completions",
                    json={"model": "agent-qwen", "mode": "http500", "messages": [{"role": "user", "content": canary}]},
                )
                with self.assertRaises(RuntimeError):
                    with run.step("tool", "edit_file", input={"text": canary}, meta={"detail": canary, canary: 1}) as st:
                        st.set_output(f"partial {canary}")
                        raise RuntimeError(f"boom while reading {canary}")
                with run.step("tool", "read_file", input={"path": canary}) as st_a:
                    st_a.set_output(canary)
                with run.step("tool", "read_file", input={"path": canary}) as st_b:
                    st_b.set_output("different output")
                run.score("eval_pass", 0.0, label=canary, comment=f"failed prompt: {canary}")

            # 2) Uncaught exception ending run directly with canary inside exception message.
            with self.assertRaises(ValueError):
                with obs.start_run("cli-coding-agent", name=canary):
                    raise ValueError(f"run error carrying {canary}")
        finally:
            raw_client.close()
            obs.shutdown()

        conn = connect_sqlite(self.db_path, read_only=True)
        try:
            for table in ("runs", "steps", "scores"):
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                self.assertGreater(len(rows), 0)
                for row in rows:
                    for col in row.keys():
                        val = row[col]
                        if val is not None:
                            self.assertNotIn(
                                canary,
                                str(val),
                                msg=f"Canary leaked into {table}.{col}: {val!r}",
                            )

            steps = conn.execute("SELECT * FROM steps ORDER BY seq").fetchall()
            self.assertEqual(steps[0]["input_json"], CONTENT_OMITTED)
            self.assertEqual(steps[0]["output_json"], CONTENT_OMITTED)
            self.assertEqual(steps[1]["error"], f"HTTP 500: {CONTENT_OMITTED}")
            self.assertEqual(steps[2]["error"], f"RuntimeError: {CONTENT_OMITTED}")
            self.assertEqual(steps[3]["call_signature"], steps[4]["call_signature"])
            run0 = conn.execute("SELECT * FROM runs ORDER BY rowid LIMIT 1").fetchone()
            self.assertEqual(run0["base_url"], "http://localhost:11434")
            self.assertEqual(run0["name"], CONTENT_OMITTED)
            run_err = conn.execute("SELECT * FROM runs WHERE status = 'error'").fetchone()
            self.assertEqual(run_err["error"], f"ValueError: {CONTENT_OMITTED}")
        finally:
            conn.close()

    def test_basic_auth_and_passwords_with_spaces_redaction(self) -> None:
        sample = "\n".join(
            [
                "Authorization: Basic dXNlcjpwYXNz",
                "headers = {'authorization': 'Basic YWRtaW46c2VjcmV0'}",
                "auth_header = 'Basic dXNlcjpwYXNz'",
                "short_b64 = 'Basic YTpi'",
                "num_b64 = 'Basic secret123'",
                "curl -H 'X-API-Key: xapi-secret-999' http://localhost:11434",
                "doc_note = 'Basic usage guide and Basic Guide stay readable'",
                'password: "my secret pass"',
                "password: check your setup instructions first",
                'DB_PASSWORD="quoted space secret"',
                "DB_PASSWORD=my spaced password",
                "MYSQL_PASSWORD=two words here && pytest -q",
                "export DB_PASSWORD=cli_secret_99 python3 app.py --flag",
            ]
        )
        out = redact_string(sample)
        for leaked in (
            "dXNlcjpwYXNz",
            "YWRtaW46c2VjcmV0",
            "YTpi",
            "secret123",
            "xapi-secret-999",
            "my secret pass",
            "quoted space secret",
            "my spaced password",
            "two words here",
            "cli_secret_99",
        ):
            self.assertNotIn(leaked, out)

        self.assertIn("Basic [REDACTED]", out)
        self.assertIn("X-API-Key: [REDACTED]", out)
        self.assertIn("Basic usage guide and Basic Guide stay readable", out)
        self.assertIn("password: check your setup instructions first", out)
        self.assertIn("&& pytest -q", out)
        self.assertIn("export DB_PASSWORD=[REDACTED] python3 app.py --flag", out)
        self.assertIn('DB_PASSWORD="[REDACTED]"', out)
        self.assertIn('password: "[REDACTED]"', out)

        nested = redact_value(
            {
                "headers": {"Authorization": "Basic dXNlcjpwYXNz"},
                "password": "my spaced pass",
                "raw": "Authorization: Basic YWRtaW46c2VjcmV0\nDB_PASSWORD=one two three",
            }
        )
        self.assertEqual(nested["headers"]["Authorization"], REDACTED)
        self.assertEqual(nested["password"], REDACTED)
        self.assertNotIn("YWRtaW46c2VjcmV0", nested["raw"])
        self.assertNotIn("one two three", nested["raw"])

    def test_source_code_and_prose_byte_for_byte_unchanged(self) -> None:
        code_and_prose = "\n".join(
            [
                "from typing import Any, Callable, Optional",
                "",
                "API_KEY = DEFAULT_API_KEY",
                "DB_PASSWORD=DEFAULT_DB_PASSWORD",
                "",
                "def auth_check(",
                "    token: str,",
                "    api_key: Optional[str] = None,",
                "    password: str | None = None,",
                "    secret: Callable[[str], bytes] | None = None,",
                "    client_secret: dict[str, Any] | None = None,",
                ") -> bool:",
                "    token = tokens",
                "    password = user.password",
                "    api_key = cfg.nested.api_key",
                '    secret = secrets_map["prod"]',
                "    secret = row.secret or fallback",
                "    if password is not None and token >= 0:",
                "        key = items[secret].strip()",
                "    access_token = fetch_token(user.id, scope='read')",
                "    refresh_token = cache[0].get_token(a, b)",
                "    DB_PASSWORD = get_default_password()",
                "    if token == expected_token or api_key != cached_key:",
                "        return False",
                '    if token == "expected_test_marker" or password != "other":',
                "        return False",
                "    headers = {",
                '        "Authorization": f"Bearer {token}",',
                '        "X-API-Key": api_key,',
                '        "password": user.password,',
                '        "client_secret": get_secret(env),',
                '        "token": cache[0],',
                "    }",
                "    norm = lambda password: password.strip()",
                "    res = connect(",
                "        api_key=cfg.key,",
                "        password=user.pw,",
                "        token=tok_var,",
                "    )",
                "    return bool(norm(password) and headers and res)",
                "",
                "# Prose examples: Bearer authentication tokens and Basic usage guide.",
                "Note: the secret: never put real keys in logs; password: must be >= 8 chars.",
                "password: check the README for setup steps",
                "The token: see section 3 below for refresh steps.",
            ]
        )
        self.assertEqual(redact_string(code_and_prose), code_and_prose)
        self.assertEqual(redact_value({"code": code_and_prose})["code"], code_and_prose)

    def test_locked_db_run_exit_waits_at_most_half_second_and_recovers(self) -> None:
        init_conn = connect_sqlite(self.db_path)
        init_conn.close()
        lock_conn = sqlite3.connect(str(self.db_path), timeout=0.5, isolation_level=None)
        lock_conn.execute("BEGIN IMMEDIATE")

        obs = AgentObserver(ObsConfig(db_path=self.db_path, flush_timeout=2.0))
        try:
            with obs.start_run("cli-coding-agent", name="locked-exit-timing") as run:
                run_id = run.run_id
                with run.step("tool", "read_file", input={"path": "a.py"}) as st:
                    st.set_output("ok")
                t_before_exit = time.monotonic()
            exit_elapsed = time.monotonic() - t_before_exit

            # Run exit MUST NOT stall up to flush_timeout=2.0s on a locked DB.
            self.assertLessEqual(exit_elapsed, 0.50, msg=f"locked run exit took {exit_elapsed:.3f}s")

            lock_conn.rollback()
            lock_conn.close()
            lock_conn = None
            self.assertTrue(obs.flush(timeout=2.0))

            conn = connect_sqlite(self.db_path, read_only=True)
            try:
                row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["status"], "completed")
                self.assertGreaterEqual(row["dropped_events"], 1)
            finally:
                conn.close()
        finally:
            if lock_conn is not None:
                lock_conn.close()
            obs.shutdown()

    def test_broken_db_never_crashes_app_across_failure_modes(self) -> None:
        # 1) db_path points to an existing directory
        dir_db = self.root / "dir_as_db"
        dir_db.mkdir()
        obs1 = AgentObserver(ObsConfig(db_path=dir_db, flush_timeout=0.5))
        with obs1.start_run("app", name="dir-db") as run:
            with run.step("tool", "calc", input={"x": 1}) as st:
                st.set_output(2)
        obs1.shutdown()
        self.assertTrue(obs1.get_stats()["disabled"])

        # 2) read-only existing SQLite DB file (chmod 0444) + read-only HMAC key parent
        ro_dir = self.root / "ro_dir"
        ro_dir.mkdir()
        ro_db = ro_dir / "ro.db"
        c = connect_sqlite(ro_db)
        c.close()
        os.chmod(ro_db, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        os.chmod(ro_dir, 0o555)
        obs2 = AgentObserver(ObsConfig(db_path=ro_db, flush_timeout=0.5))
        with obs2.start_run("app", name="ro-db") as run:
            with run.step("tool", "calc", input={"x": 2}) as st:
                st.set_output(4)
        obs2.shutdown()
        os.chmod(ro_dir, 0o755)
        os.chmod(ro_db, 0o644)
        self.assertGreaterEqual(obs2.get_stats()["dropped_db_errors"], 1)

        # 3) corrupt non-SQLite file
        corrupt_db = self.root / "corrupt.db"
        corrupt_db.write_bytes(b"THIS_IS_NOT_A_VALID_SQLITE_FILE" * 8)
        obs3 = AgentObserver(ObsConfig(db_path=corrupt_db, flush_timeout=0.5))
        with obs3.start_run("app", name="corrupt-db") as run:
            with run.step("tool", "calc", input={"x": 3}) as st:
                st.set_output(9)
        obs3.shutdown()
        self.assertTrue(obs3.get_stats()["disabled"])

        # 4) simulated mid-run SQLite "database or disk is full"
        full_db = self.root / "diskfull.db"
        obs4 = AgentObserver(ObsConfig(db_path=full_db, flush_timeout=0.5))
        with patch("agent_obs.store.apply_event", side_effect=sqlite3.OperationalError("database or disk is full")):
            with obs4.start_run("app", name="disk-full") as run:
                with run.step("tool", "calc", input={"x": 4}) as st:
                    st.set_output(16)
        obs4.shutdown()
        self.assertTrue(obs4.get_stats()["disabled"])
        self.assertGreaterEqual(obs4.get_stats()["dropped_db_errors"], 1)

    def test_http_equivalence_matrix_off_on_nocontent_and_broken_db(self) -> None:
        server_requests: list[dict] = []
        url = "http://localhost:11434/v1/chat/completions"

        def exercise(obs: AgentObserver) -> list[tuple]:
            server_requests.clear()
            raw = httpx.Client(transport=_make_mock_transport(server_requests), timeout=0.06)
            client = obs.wrap_client(raw)
            outcomes: list[tuple] = []
            try:
                with obs.start_run("agent", name="equiv", model="agent-qwen", base_url="http://localhost:11434/v1"):
                    for case in ("ok_usage", "ok_no_usage", "http_500", "timeout", "malformed_json"):
                        req_payload = {
                            "model": "agent-qwen",
                            "test_case": case,
                            "messages": [{"role": "user", "content": f"SECRET_TASK_{case}"}],
                        }
                        try:
                            resp = client.post(url, json=req_payload)
                            if case in ("ok_usage", "ok_no_usage", "malformed_json"):
                                parsed = resp.json()
                                outcomes.append((case, resp.status_code, parsed["choices"][0]["message"]["content"]))
                            else:
                                outcomes.append((case, resp.status_code, resp.text))
                        except Exception as exc:
                            outcomes.append((case, type(exc).__name__))
            finally:
                raw.close()
                obs.flush(timeout=1.5)
            return outcomes

        dir_db = self.root / "broken_dir"
        dir_db.mkdir()
        modes = {
            "off": AgentObserver(ObsConfig(db_path=self.root / "off.db", enabled=False)),
            "on_content": AgentObserver(ObsConfig(db_path=self.root / "on.db", enabled=True, store_content=True)),
            "on_no_content": AgentObserver(ObsConfig(db_path=self.root / "noc.db", enabled=True, store_content=False)),
            "broken_db": AgentObserver(ObsConfig(db_path=dir_db, enabled=True, store_content=True)),
        }
        out_by_mode: dict[str, list[tuple]] = {}
        reqs_by_mode: dict[str, list[dict]] = {}
        for name, obs in modes.items():
            try:
                out_by_mode[name] = exercise(obs)
                reqs_by_mode[name] = list(server_requests)
            finally:
                obs.shutdown()

        expected = [
            ("ok_usage", 200, "hi"),
            ("ok_no_usage", 200, "ok_est"),
            ("http_500", 500, "server failure echoing prompt: SECRET_TASK_http_500"),
            ("timeout", "ReadTimeout"),
            ("malformed_json", "JSONDecodeError"),
        ]
        for name, res in out_by_mode.items():
            self.assertEqual(res, expected, msg=f"mode={name}")
            self.assertEqual(reqs_by_mode[name], reqs_by_mode["off"], msg=f"wire mismatch mode={name}")

        # Verify no canary prompt reached DB when store_content=False.
        conn = connect_sqlite(self.root / "noc.db", read_only=True)
        try:
            for table in ("runs", "steps", "scores"):
                for row in conn.execute(f"SELECT * FROM {table}").fetchall():
                    for col in row.keys():
                        if row[col] is not None:
                            self.assertNotIn("SECRET_TASK_", str(row[col]))
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
