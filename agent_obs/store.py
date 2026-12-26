"""SQLite WAL storage and fail-safe dual-queue background writer."""

import itertools
import queue
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    run_type TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    model TEXT,
    base_url TEXT,
    started_at TEXT,
    ended_at TEXT,
    duration_ms REAL,
    prompt_tokens INTEGER DEFAULT NULL,
    completion_tokens INTEGER DEFAULT NULL,
    total_tokens INTEGER DEFAULT NULL,
    token_source TEXT NOT NULL DEFAULT 'not_recorded',
    iterations INTEGER,
    dropped_events INTEGER NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '{}',
    error TEXT,
    imported_from TEXT
);

CREATE TABLE IF NOT EXISTS steps (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    parent_step_id TEXT REFERENCES steps(id) ON DELETE SET NULL,
    seq INTEGER NOT NULL,
    iteration INTEGER,
    step_type TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT,
    duration_ms REAL,
    model TEXT,
    prompt_tokens INTEGER DEFAULT NULL,
    completion_tokens INTEGER DEFAULT NULL,
    total_tokens INTEGER DEFAULT NULL,
    token_source TEXT NOT NULL DEFAULT 'not_recorded',
    cache_hit INTEGER NOT NULL DEFAULT 0,
    input_json TEXT,
    output_json TEXT,
    call_signature TEXT,
    meta_json TEXT NOT NULL DEFAULT '{}',
    error TEXT
);

CREATE TABLE IF NOT EXISTS scores (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    step_id TEXT REFERENCES steps(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value REAL,
    label TEXT,
    comment TEXT,
    source TEXT NOT NULL DEFAULT 'sdk',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_started_at ON runs(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_filters ON runs(source, model, status);
CREATE INDEX IF NOT EXISTS idx_steps_run_seq ON steps(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_steps_sig ON steps(call_signature);
CREATE INDEX IF NOT EXISTS idx_scores_run ON scores(run_id);
"""

_CRITICAL_KINDS = frozenset({"run_start", "run_end"})
_STEP_KINDS = frozenset({"step_start", "step_end", "step"})
_PRIORITY_RANK = {
    "run_start": 0,
    "step_start": 1,
    "step_end": 2,
    "step": 2,
    "score": 3,
    "run_end": 4,
}


def connect_sqlite(db_path: Path | str, *, read_only: bool = False) -> sqlite3.Connection:
    """Open a SQLite connection configured with WAL mode, 100ms busy timeout, and FKs."""
    p = Path(db_path)
    if read_only:
        conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=0.1)
    else:
        p.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(p), timeout=0.1)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 100")
    conn.execute("PRAGMA foreign_keys = ON")
    if not read_only:
        conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """Create tables and indexes if absent."""
    conn.executescript(SCHEMA_SQL)


def apply_event(conn: sqlite3.Connection, ev: dict[str, Any], *, lost_steps: int = 0) -> None:
    """Apply one structured trace event onto SQLite inside an active transaction."""
    kind = ev["kind"]
    p = ev["payload"]
    if kind == "run_start":
        conn.execute(
            """
            INSERT OR IGNORE INTO runs (
                id, source, run_type, name, status, model, base_url,
                started_at, ended_at, duration_ms,
                prompt_tokens, completion_tokens, total_tokens, token_source,
                iterations, dropped_events, tags_json, error, imported_from
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                p["id"],
                p["source"],
                p["run_type"],
                p["name"],
                p["status"],
                p.get("model"),
                p.get("base_url"),
                p.get("started_at"),
                p.get("ended_at"),
                p.get("duration_ms"),
                p.get("prompt_tokens"),
                p.get("completion_tokens"),
                p.get("total_tokens"),
                p.get("token_source", "not_recorded"),
                p.get("iterations"),
                int(p.get("dropped_events", 0)),
                p.get("tags_json", "{}"),
                p.get("error"),
                p.get("imported_from"),
            ),
        )
    elif kind == "run_end":
        total_dropped = max(int(p.get("dropped_events", 0)), lost_steps)
        conn.execute(
            """
            UPDATE runs SET
                status = ?, ended_at = ?, duration_ms = ?,
                prompt_tokens = ?, completion_tokens = ?, total_tokens = ?, token_source = ?,
                iterations = ?, dropped_events = ?, error = ?
            WHERE id = ?
            """,
            (
                p["status"],
                p.get("ended_at"),
                p.get("duration_ms"),
                p.get("prompt_tokens"),
                p.get("completion_tokens"),
                p.get("total_tokens"),
                p.get("token_source", "not_recorded"),
                p.get("iterations"),
                total_dropped,
                p.get("error"),
                p["id"],
            ),
        )
        # Any step of this run still 'running' (step_end lost or never arrived) becomes 'lost'.
        conn.execute(
            "UPDATE steps SET status = 'lost' WHERE run_id = ? AND status = 'running'",
            (p["id"],),
        )
    elif kind == "step_start":
        conn.execute(
            """
            INSERT INTO steps (
                id, run_id, parent_step_id, seq, iteration, step_type, name, status, started_at, model
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO NOTHING
            """,
            (
                p["id"],
                p["run_id"],
                p.get("parent_step_id"),
                p["seq"],
                p.get("iteration"),
                p["step_type"],
                p["name"],
                p.get("status", "running"),
                p.get("started_at"),
                p.get("model"),
            ),
        )
    elif kind == "step_end":
        conn.execute(
            """
            UPDATE steps SET
                status = ?, ended_at = ?, duration_ms = ?,
                prompt_tokens = ?, completion_tokens = ?, total_tokens = ?,
                token_source = ?, cache_hit = ?,
                input_json = ?, output_json = ?, call_signature = ?, meta_json = ?, error = ?
            WHERE id = ?
            """,
            (
                p["status"],
                p.get("ended_at"),
                p.get("duration_ms"),
                p.get("prompt_tokens"),
                p.get("completion_tokens"),
                p.get("total_tokens"),
                p.get("token_source", "not_recorded"),
                int(p.get("cache_hit", 0)),
                p.get("input_json"),
                p.get("output_json"),
                p.get("call_signature"),
                p.get("meta_json", "{}"),
                p.get("error"),
                p["id"],
            ),
        )
    elif kind == "step":
        conn.execute(
            """
            INSERT INTO steps (
                id, run_id, parent_step_id, seq, iteration, step_type, name, status,
                started_at, ended_at, duration_ms, model,
                prompt_tokens, completion_tokens, total_tokens, token_source, cache_hit,
                input_json, output_json, call_signature, meta_json, error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                status = excluded.status,
                ended_at = excluded.ended_at,
                duration_ms = excluded.duration_ms,
                prompt_tokens = excluded.prompt_tokens,
                completion_tokens = excluded.completion_tokens,
                total_tokens = excluded.total_tokens,
                token_source = excluded.token_source,
                cache_hit = excluded.cache_hit,
                input_json = excluded.input_json,
                output_json = excluded.output_json,
                call_signature = excluded.call_signature,
                meta_json = excluded.meta_json,
                error = excluded.error
            """,
            (
                p["id"],
                p["run_id"],
                p.get("parent_step_id"),
                p["seq"],
                p.get("iteration"),
                p["step_type"],
                p["name"],
                p["status"],
                p.get("started_at"),
                p.get("ended_at"),
                p.get("duration_ms"),
                p.get("model"),
                p.get("prompt_tokens"),
                p.get("completion_tokens"),
                p.get("total_tokens"),
                p.get("token_source", "not_recorded"),
                int(p.get("cache_hit", 0)),
                p.get("input_json"),
                p.get("output_json"),
                p.get("call_signature"),
                p.get("meta_json", "{}"),
                p.get("error"),
            ),
        )
    elif kind == "score":
        conn.execute(
            """
            INSERT INTO scores (
                id, run_id, step_id, name, value, label, comment, source, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                value = excluded.value, label = excluded.label, comment = excluded.comment
            """,
            (
                p["id"],
                p["run_id"],
                p.get("step_id"),
                p["name"],
                p.get("value"),
                p.get("label"),
                p.get("comment"),
                p.get("source", "sdk"),
                p["created_at"],
            ),
        )
    else:
        raise ValueError(f"unknown event kind: {kind!r}")


def _is_lock_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return isinstance(exc, sqlite3.OperationalError) and ("locked" in msg or "busy" in msg)


def _is_fatal_storage_error(exc: BaseException) -> bool:
    if isinstance(exc, OSError):
        return True
    msg = str(exc).lower()
    return isinstance(exc, sqlite3.DatabaseError) and (
        "disk is full" in msg
        or "no space" in msg
        or "readonly" in msg
        or "unable to open" in msg
        or "not a database" in msg
    )


class BackgroundWriter:
    """Thread-safe non-blocking trace writer backed by a single SQLite WAL thread."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        queue_size: int = 1000,
        batch_size: int = 50,
        flush_interval: float = 0.2,
    ) -> None:
        self.db_path = Path(db_path)
        self.batch_size = max(1, batch_size)
        self.flush_interval = max(0.02, flush_interval)
        self._control_queue: queue.SimpleQueue[dict[str, Any]] = queue.SimpleQueue()
        self._step_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max(1, queue_size))
        self._pending_critical: list[dict[str, Any]] = []
        self._pending_flushes: list[dict[str, Any]] = []
        self._wake = threading.Event()
        self._order_gen = itertools.count(1)
        self._lock = threading.Lock()
        self._stats: dict[str, int] = {
            "written_events": 0,
            "dropped_queue_full": 0,
            "dropped_db_errors": 0,
            "dropped_bad_events": 0,
            "sdk_errors": 0,
        }
        self._lost_steps_by_run: dict[str, set[str]] = {}
        self._disabled = False
        self._stopped = False
        self._is_locked = False
        self._warned_messages: set[str] = set()
        self._pause_gate = threading.Event()
        self._pause_gate.set()
        self._thread = threading.Thread(
            target=self._run_loop, name="agent_obs_writer", daemon=True
        )
        self._thread.start()

    def _inc(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self._stats[key] = self._stats.get(key, 0) + amount

    def _record_lost_step(self, ev_or_payload: dict[str, Any]) -> None:
        run_id = ev_or_payload.get("run_id")
        step_id = ev_or_payload.get("id")
        if isinstance(run_id, str) and run_id and isinstance(step_id, str) and step_id:
            with self._lock:
                self._lost_steps_by_run.setdefault(run_id, set()).add(step_id)

    def _lost_count(self, run_id: str) -> int:
        with self._lock:
            return len(self._lost_steps_by_run.get(run_id, ()))

    def _warn_once(self, tag: str, detail: Any = "") -> None:
        with self._lock:
            if tag in self._warned_messages:
                return
            self._warned_messages.add(tag)
        msg = f"[agent_obs] {tag}: {detail}" if detail else f"[agent_obs] {tag}"
        print(msg, file=sys.stderr, flush=True)

    def _disable(self, reason: str, exc: BaseException) -> None:
        with self._lock:
            self._disabled = True
        self._warn_once(f"writer disabled ({reason})", exc)

    def is_locked(self) -> bool:
        with self._lock:
            return self._is_locked

    def _set_locked(self, val: bool) -> None:
        with self._lock:
            self._is_locked = val

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            snap: dict[str, Any] = dict(self._stats)
            snap["disabled"] = self._disabled
            snap["stopped"] = self._stopped
            snap["locked"] = self._is_locked
        return snap

    def enqueue(self, kind: str, payload: dict[str, Any]) -> bool:
        """Queue one trace event. run_start and run_end bypass step-queue drops."""
        with self._lock:
            disabled = self._disabled
            inactive = self._stopped or disabled
        if inactive:
            if disabled:
                self._inc("dropped_db_errors", 1)
            if kind in _STEP_KINDS:
                self._record_lost_step(payload)
            return False
        ev = {"kind": kind, "payload": payload, "order_id": next(self._order_gen)}
        if kind in _CRITICAL_KINDS:
            self._control_queue.put_nowait(ev)
            self._wake.set()
            return True
        try:
            self._step_queue.put_nowait(ev)
            self._wake.set()
            return True
        except queue.Full:
            self._inc("dropped_queue_full", 1)
            if kind in _STEP_KINDS:
                self._record_lost_step(payload)
            self._warn_once("step queue full; dropping step/score event(s)")
            return False

    def flush(self, timeout: float = 2.0, *, max_lock_wait: float | None = None) -> bool:
        """Wait for queued events; if max_lock_wait is set, return promptly when SQLite is locked."""
        with self._lock:
            if self._stopped:
                return True
            disabled = self._disabled
        if disabled:
            return False
        done = threading.Event()
        result: dict[str, bool] = {"committed": True}
        self._control_queue.put_nowait(
            {
                "kind": "__flush__",
                "flush": {"done": done, "result": result, "release_on_lock": max_lock_wait is not None},
                "order_id": next(self._order_gen),
            }
        )
        self._wake.set()
        if max_lock_wait is None:
            return bool(done.wait(timeout=max(0.0, timeout)) and result["committed"])

        now = time.monotonic()
        deadline = now + max(0.0, timeout)
        lock_deadline = now + max(0.0, max_lock_wait)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False
            if self.is_locked():
                rem = min(rem, max(0.0, lock_deadline - time.monotonic()))
                if rem <= 0:
                    return False
            if done.wait(timeout=min(rem, 0.05)):
                return result["committed"]

    def close(self, timeout: float = 2.0) -> None:
        """Flush pending events and shut down the background worker thread."""
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        self._pause_gate.set()
        self._control_queue.put_nowait({"kind": "__stop__", "order_id": next(self._order_gen)})
        self._wake.set()
        if self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=max(0.1, timeout))

    def _run_loop(self) -> None:
        conn: sqlite3.Connection | None = None
        try:
            while True:
                wait_s = 0.05 if self._pending_critical else self.flush_interval
                self._wake.wait(timeout=wait_s)
                self._wake.clear()
                self._pause_gate.wait()
                events, flushes, stop_seen = self._drain_events()
                if flushes:
                    self._pending_flushes.extend(flushes)

                all_events = self._pending_critical + events
                self._pending_critical = []
                all_events.sort(
                    key=lambda e: (_PRIORITY_RANK.get(str(e.get("kind")), 1), e.get("order_id", 0))
                )

                if all_events:
                    locked = False
                    if conn is None and not self._disabled:
                        conn, locked = self._open_conn()
                    if conn is not None:
                        self._write_batch(conn, all_events)
                    elif locked:
                        self._set_locked(True)
                        self._hold_on_lock(all_events)
                    else:
                        self._drop_events(all_events, "dropped_db_errors")
                elif self.is_locked():
                    self._set_locked(False)

                if not self._pending_critical or self._disabled or stop_seen:
                    committed = not self._pending_critical and not self._disabled
                    for item in self._pending_flushes:
                        item["result"]["committed"] = committed
                        item["done"].set()
                    self._pending_flushes.clear()
                elif self.is_locked():
                    kept: list[dict[str, Any]] = []
                    for item in self._pending_flushes:
                        if item["release_on_lock"]:
                            item["result"]["committed"] = False
                            item["done"].set()
                        else:
                            kept.append(item)
                    self._pending_flushes = kept
                if stop_seen:
                    break
        finally:
            committed = not self._pending_critical and not self._disabled
            for item in self._pending_flushes:
                item["result"]["committed"] = committed
                item["done"].set()
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def _open_conn(self) -> tuple[sqlite3.Connection | None, bool]:
        try:
            conn = connect_sqlite(self.db_path)
            init_schema(conn)
            self._set_locked(False)
            return conn, False
        except Exception as exc:
            if _is_lock_error(exc):
                self._set_locked(True)
                self._warn_once("database locked while opening; will retry", exc)
                return None, True
            self._disable("cannot open/init sqlite db", exc)
            return None, False

    def _hold_on_lock(self, events: list[dict[str, Any]]) -> None:
        """Retain run_start/run_end across DB locks while counting dropped steps."""
        self._set_locked(True)
        for ev in events:
            if ev.get("kind") in _CRITICAL_KINDS:
                self._pending_critical.append(ev)
            else:
                self._inc("dropped_db_errors", 1)
                if ev.get("kind") in _STEP_KINDS and isinstance(ev.get("payload"), dict):
                    self._record_lost_step(ev["payload"])
        if any(e.get("kind") not in _CRITICAL_KINDS for e in events):
            self._warn_once("database locked; holding run lifecycle events and dropping step batch")

    def _drop_events(self, events: list[dict[str, Any]], stat_key: str) -> None:
        self._inc(stat_key, len(events))
        for ev in events:
            if ev.get("kind") in _STEP_KINDS and isinstance(ev.get("payload"), dict):
                self._record_lost_step(ev["payload"])

    def _drain_events(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
        events: list[dict[str, Any]] = []
        flushes: list[dict[str, Any]] = []
        stop_seen = False

        def _drain_control() -> None:
            nonlocal stop_seen
            while True:
                try:
                    ev = self._control_queue.get_nowait()
                except queue.Empty:
                    break
                kind = ev["kind"]
                if kind == "__flush__":
                    flushes.append(ev["flush"])
                elif kind == "__stop__":
                    stop_seen = True
                else:
                    events.append(ev)

        _drain_control()
        has_run_end = any(e.get("kind") == "run_end" for e in events)
        drain_all_steps = bool(flushes or stop_seen or has_run_end)
        count = 0
        while drain_all_steps or count < self.batch_size:
            try:
                events.append(self._step_queue.get_nowait())
                count += 1
            except queue.Empty:
                break
        _drain_control()
        if any(e.get("kind") == "run_end" for e in events) or flushes or stop_seen:
            while True:
                try:
                    events.append(self._step_queue.get_nowait())
                except queue.Empty:
                    break
        events.sort(key=lambda e: (_PRIORITY_RANK.get(str(e.get("kind")), 1), e.get("order_id", 0)))
        return events, flushes, stop_seen

    def _apply_with_counts(self, conn: sqlite3.Connection, ev: dict[str, Any]) -> None:
        lost = 0
        if isinstance(ev, dict) and ev.get("kind") == "run_end":
            p = ev.get("payload")
            if isinstance(p, dict) and isinstance(p.get("id"), str):
                lost = self._lost_count(p["id"])
        apply_event(conn, ev, lost_steps=lost)

    def _write_batch(self, conn: sqlite3.Connection, events: list[dict[str, Any]]) -> None:
        """Write batch in one transaction; hold critical events on lock, isolate bad events."""
        if not events:
            return
        with self._lock:
            disabled = self._disabled
        if disabled:
            self._drop_events(events, "dropped_db_errors")
            return

        try:
            with conn:
                for ev in events:
                    self._apply_with_counts(conn, ev)
            self._set_locked(False)
            self._inc("written_events", len(events))
            return
        except Exception as exc:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            if _is_fatal_storage_error(exc):
                self._drop_events(events, "dropped_db_errors")
                self._disable("storage error", exc)
                return
            if _is_lock_error(exc):
                self._hold_on_lock(events)
                return

        # Isolate individual events so one corrupt/bad-FK event never drops healthy siblings.
        self._set_locked(False)
        for idx, ev in enumerate(events):
            try:
                with conn:
                    self._apply_with_counts(conn, ev)
                self._inc("written_events", 1)
            except Exception as item_exc:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                if _is_fatal_storage_error(item_exc):
                    self._drop_events(events[idx:], "dropped_db_errors")
                    self._disable("storage error", item_exc)
                    return
                if _is_lock_error(item_exc):
                    self._hold_on_lock(events[idx:])
                    return
                self._inc("dropped_bad_events", 1)
                if isinstance(ev, dict) and ev.get("kind") in _STEP_KINDS and isinstance(ev.get("payload"), dict):
                    self._record_lost_step(ev["payload"])
                ev_kind = ev.get("kind", "?") if isinstance(ev, dict) else type(ev).__name__
                self._warn_once(f"dropped bad trace event ({ev_kind})", item_exc)
