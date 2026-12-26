"""Run/step query helpers and failure detectors (latency, stuck loops, slow/failed steps)."""

from __future__ import annotations

import sqlite3
from typing import Any


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * pct / 100.0
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def _summarize_ms(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {
            "count": 0,
            "min_ms": None,
            "avg_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "max_ms": None,
        }
    s = sorted(float(v) for v in vals)
    return {
        "count": len(s),
        "min_ms": round(s[0], 3),
        "avg_ms": round(sum(s) / len(s), 3),
        "p50_ms": round(_percentile(s, 50.0), 3),
        "p95_ms": round(_percentile(s, 95.0), 3),
        "max_ms": round(s[-1], 3),
    }


def compute_latency_stats(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    step_type: str | None = None,
    include_cache_hits: bool = False,
) -> dict[str, Any]:
    """Compute step latency summary while excluding iteration containers, NULLs, and LLM cache hits."""
    clauses = ["step_type != 'iteration'", "duration_ms IS NOT NULL"]
    params: list[Any] = []
    if not include_cache_hits:
        clauses.append("NOT (step_type = 'llm' AND cache_hit = 1)")
    if run_id is not None:
        clauses.append("run_id = ?")
        params.append(run_id)
    if step_type is not None:
        clauses.append("step_type = ?")
        params.append(step_type)

    sql = f"SELECT step_type, duration_ms FROM steps WHERE {' AND '.join(clauses)}"
    rows = conn.execute(sql, params).fetchall()
    all_ms: list[float] = []
    grouped: dict[str, list[float]] = {}
    for row in rows:
        st = row["step_type"] if isinstance(row, sqlite3.Row) else row[0]
        ms = float(row["duration_ms"] if isinstance(row, sqlite3.Row) else row[1])
        all_ms.append(ms)
        grouped.setdefault(st, []).append(ms)

    summary = _summarize_ms(all_ms)
    summary["by_step_type"] = {st: _summarize_ms(vals) for st, vals in sorted(grouped.items())}
    return summary


def detect_stuck_loops(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    min_repeats: int = 3,
) -> list[dict[str, Any]]:
    """Detect consecutive identical call_signatures within each (run_id, step_type), excluding iteration rows."""
    if min_repeats < 2:
        min_repeats = 2
    clauses = [
        "step_type != 'iteration'",
        "call_signature IS NOT NULL",
        "status != 'lost'",
    ]
    params: list[Any] = []
    if run_id is not None:
        clauses.append("run_id = ?")
        params.append(run_id)

    sql = (
        "SELECT run_id, id, seq, iteration, step_type, name, call_signature "
        f"FROM steps WHERE {' AND '.join(clauses)} "
        "ORDER BY run_id ASC, step_type ASC, seq ASC"
    )
    findings: list[dict[str, Any]] = []
    cur_key: tuple[str, str, str] | None = None
    streak: list[dict[str, Any]] = []

    def _flush_streak() -> None:
        if len(streak) >= min_repeats:
            findings.append(
                {
                    "run_id": streak[0]["run_id"],
                    "step_type": streak[0]["step_type"],
                    "name": streak[0]["name"],
                    "call_signature": streak[0]["call_signature"],
                    "count": len(streak),
                    "first_seq": streak[0]["seq"],
                    "last_seq": streak[-1]["seq"],
                    "step_ids": [item["id"] for item in streak],
                }
            )

    for row in conn.execute(sql, params):
        item = {
            "run_id": row["run_id"] if isinstance(row, sqlite3.Row) else row[0],
            "id": row["id"] if isinstance(row, sqlite3.Row) else row[1],
            "seq": row["seq"] if isinstance(row, sqlite3.Row) else row[2],
            "iteration": row["iteration"] if isinstance(row, sqlite3.Row) else row[3],
            "step_type": row["step_type"] if isinstance(row, sqlite3.Row) else row[4],
            "name": row["name"] if isinstance(row, sqlite3.Row) else row[5],
            "call_signature": row["call_signature"] if isinstance(row, sqlite3.Row) else row[6],
        }
        key = (item["run_id"], item["step_type"], item["call_signature"])
        if key == cur_key:
            streak.append(item)
        else:
            _flush_streak()
            cur_key = key
            streak = [item]
    _flush_streak()
    return findings


def detect_slow_steps(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    threshold_ms: float = 10_000.0,
) -> list[dict[str, Any]]:
    """Return non-iteration steps (excluding cache hits) whose duration_ms >= threshold_ms."""
    clauses = [
        "step_type != 'iteration'",
        "duration_ms IS NOT NULL",
        "duration_ms >= ?",
        "NOT (step_type = 'llm' AND cache_hit = 1)",
    ]
    params: list[Any] = [float(threshold_ms)]
    if run_id is not None:
        clauses.append("run_id = ?")
        params.append(run_id)
    sql = (
        "SELECT id, run_id, seq, iteration, step_type, name, status, duration_ms "
        f"FROM steps WHERE {' AND '.join(clauses)} ORDER BY duration_ms DESC"
    )
    out: list[dict[str, Any]] = []
    for row in conn.execute(sql, params):
        if isinstance(row, sqlite3.Row):
            out.append(dict(row))
        else:
            out.append(
                {
                    "id": row[0],
                    "run_id": row[1],
                    "seq": row[2],
                    "iteration": row[3],
                    "step_type": row[4],
                    "name": row[5],
                    "status": row[6],
                    "duration_ms": row[7],
                }
            )
    return out


def detect_failed_steps(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Return steps that ended in error, timeout, denied, or lost status."""
    clauses = ["status IN ('error', 'timeout', 'denied', 'lost')"]
    params: list[Any] = []
    if run_id is not None:
        clauses.append("run_id = ?")
        params.append(run_id)
    sql = (
        "SELECT id, run_id, seq, iteration, step_type, name, status, error "
        f"FROM steps WHERE {' AND '.join(clauses)} ORDER BY run_id ASC, seq ASC"
    )
    out: list[dict[str, Any]] = []
    for row in conn.execute(sql, params):
        if isinstance(row, sqlite3.Row):
            out.append(dict(row))
        else:
            out.append(
                {
                    "id": row[0],
                    "run_id": row[1],
                    "seq": row[2],
                    "iteration": row[3],
                    "step_type": row[4],
                    "name": row[5],
                    "status": row[6],
                    "error": row[7],
                }
            )
    return out
