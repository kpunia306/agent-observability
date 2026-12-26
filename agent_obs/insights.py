"""Run/step query helpers and failure detectors (latency, stuck loops, slow/failed steps)."""

from __future__ import annotations

import sqlite3
from typing import Any


_NON_DUMMY_RUN_SQL = (
    "NOT ("
    "LOWER(COALESCE(r.model, '')) = 'dummy' "
    "OR LOWER(COALESCE(r.model, '')) LIKE 'dummy-%' "
    "OR LOWER(COALESCE(json_extract(r.tags_json, '$.mode'), '')) = 'dummy' "
    "OR LOWER(COALESCE(json_extract(r.tags_json, '$.condition'), '')) = 'dummy'"
    ")"
)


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
    exclude_dummy: bool = True,
) -> dict[str, Any]:
    """Compute step latency summary while excluding iteration containers, NULLs, dummy runs, and LLM cache hits."""
    clauses = ["s.step_type != 'iteration'", "s.duration_ms IS NOT NULL"]
    params: list[Any] = []
    if exclude_dummy:
        clauses.append(_NON_DUMMY_RUN_SQL)
    if not include_cache_hits:
        clauses.append("NOT (s.step_type = 'llm' AND s.cache_hit = 1)")
    if run_id is not None:
        clauses.append("s.run_id = ?")
        params.append(run_id)
    if step_type is not None:
        clauses.append("s.step_type = ?")
        params.append(step_type)

    sql = (
        "SELECT s.step_type, s.duration_ms "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)}"
    )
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
    exclude_dummy: bool = True,
) -> list[dict[str, Any]]:
    """Detect consecutive identical call_signatures within each (run_id, step_type), excluding iteration and dummy rows."""
    if min_repeats < 2:
        min_repeats = 2
    clauses = [
        "s.step_type != 'iteration'",
        "s.call_signature IS NOT NULL",
        "s.status != 'lost'",
    ]
    params: list[Any] = []
    if exclude_dummy:
        clauses.append(_NON_DUMMY_RUN_SQL)
    if run_id is not None:
        clauses.append("s.run_id = ?")
        params.append(run_id)

    sql = (
        "SELECT s.run_id, s.id, s.seq, s.iteration, s.step_type, s.name, s.call_signature "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} "
        "ORDER BY s.run_id ASC, s.step_type ASC, s.seq ASC"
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
    exclude_dummy: bool = True,
) -> list[dict[str, Any]]:
    """Return non-iteration steps (excluding cache hits and dummy runs) whose duration_ms >= threshold_ms."""
    clauses = [
        "s.step_type != 'iteration'",
        "s.duration_ms IS NOT NULL",
        "s.duration_ms >= ?",
        "NOT (s.step_type = 'llm' AND s.cache_hit = 1)",
    ]
    params: list[Any] = [float(threshold_ms)]
    if exclude_dummy:
        clauses.append(_NON_DUMMY_RUN_SQL)
    if run_id is not None:
        clauses.append("s.run_id = ?")
        params.append(run_id)
    sql = (
        "SELECT s.id, s.run_id, s.seq, s.iteration, s.step_type, s.name, s.status, s.duration_ms "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} ORDER BY s.duration_ms DESC"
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
    exclude_dummy: bool = True,
) -> list[dict[str, Any]]:
    """Return steps that ended in error, timeout, denied, or lost status."""
    clauses = ["s.status IN ('error', 'timeout', 'denied', 'lost')"]
    params: list[Any] = []
    if exclude_dummy:
        clauses.append(_NON_DUMMY_RUN_SQL)
    if run_id is not None:
        clauses.append("s.run_id = ?")
        params.append(run_id)
    sql = (
        "SELECT s.id, s.run_id, s.seq, s.iteration, s.step_type, s.name, s.status, s.error "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} ORDER BY s.run_id ASC, s.seq ASC"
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


def compute_model_stats(
    conn: sqlite3.Connection,
    *,
    exclude_dummy: bool = True,
    exclude_error_labels: tuple[str, ...] = ("api_error", "approval_denied"),
) -> dict[str, Any]:
    """Aggregate run counts, pass rates (from eval_pass scores), and recorded tokens excluding dummy runs."""
    clauses = ["1=1"]
    if exclude_dummy:
        clauses.append(_NON_DUMMY_RUN_SQL)

    sql = f"""
        SELECT
            r.id,
            r.source,
            COALESCE(NULLIF(r.model, ''), '<unknown>') AS model_name,
            COALESCE(
                NULLIF(json_extract(r.tags_json, '$.condition'), ''),
                NULLIF(json_extract(r.tags_json, '$.mode'), ''),
                r.run_type
            ) AS condition_name,
            r.prompt_tokens,
            r.completion_tokens,
            r.total_tokens,
            sc.value AS eval_val,
            sc.label AS eval_label
        FROM runs r
        LEFT JOIN scores sc
            ON sc.run_id = r.id AND sc.name = 'eval_pass' AND sc.step_id IS NULL
        WHERE {' AND '.join(clauses)}
    """

    def _new_bucket() -> dict[str, Any]:
        return {
            "total_runs": 0,
            "scored_runs": 0,
            "passed_runs": 0,
            "excluded_runs": 0,
            "pass_rate": None,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
        }

    def _finalize(bucket: dict[str, Any]) -> dict[str, Any]:
        if bucket["scored_runs"] > 0:
            bucket["pass_rate"] = round(bucket["passed_runs"] / bucket["scored_runs"], 4)
        return bucket

    overall = _new_bucket()
    by_source: dict[str, dict[str, Any]] = {}
    by_model: dict[str, dict[str, Any]] = {}
    by_condition: dict[str, dict[str, Any]] = {}
    excl_set = set(exclude_error_labels)

    for row in conn.execute(sql):
        source = row[1]
        model_name = row[2]
        cond_name = str(row[3] or "<unknown>")
        pt, ct, tt = row[4], row[5], row[6]
        eval_val, eval_label = row[7], row[8]

        buckets = (
            overall,
            by_source.setdefault(source, _new_bucket()),
            by_model.setdefault(model_name, _new_bucket()),
            by_condition.setdefault(cond_name, _new_bucket()),
        )
        for b in buckets:
            b["total_runs"] += 1
            if pt is not None:
                b["prompt_tokens"] += int(pt)
            if ct is not None:
                b["completion_tokens"] += int(ct)
            if tt is not None:
                b["total_tokens"] += int(tt)
            if eval_val is not None:
                if eval_label in excl_set:
                    b["excluded_runs"] += 1
                else:
                    b["scored_runs"] += 1
                    if float(eval_val) >= 0.5:
                        b["passed_runs"] += 1

    return {
        "overall": _finalize(overall),
        "by_source": {k: _finalize(v) for k, v in sorted(by_source.items())},
        "by_model": {k: _finalize(v) for k, v in sorted(by_model.items())},
        "by_condition": {k: _finalize(v) for k, v in sorted(by_condition.items())},
    }

