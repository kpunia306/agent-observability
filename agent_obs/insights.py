"""Analytics, failure detectors, and dashboard queries with strict test/cache/wait exclusions."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from .prices import DEFAULT_PRICES, estimate_cost

_NON_DUMMY_RUN_SQL = (
    "NOT ("
    "LOWER(COALESCE(r.model, '')) = 'dummy' "
    "OR LOWER(COALESCE(r.model, '')) LIKE 'dummy-%' "
    "OR LOWER(COALESCE(json_extract(r.tags_json, '$.mode'), '')) = 'dummy' "
    "OR LOWER(COALESCE(json_extract(r.tags_json, '$.condition'), '')) = 'dummy'"
    ")"
)

_NON_TEST_SMOKE_SQL = (
    "NOT ("
    "LOWER(COALESCE(r.model, '')) IN ('fake', 'mock', 'test') "
    "OR LOWER(COALESCE(r.model, '')) LIKE 'fake-%' "
    "OR LOWER(COALESCE(r.model, '')) LIKE 'fake\\_%' ESCAPE '\\' "
    "OR LOWER(COALESCE(r.model, '')) LIKE 'test-%' "
    "OR LOWER(COALESCE(r.imported_from, '')) LIKE '%smoke%' "
    "OR LOWER(COALESCE(r.imported_from, '')) LIKE '%dev%' "
    "OR LOWER(COALESCE(r.imported_from, '')) LIKE 'runs.jsonl#%' "
    "OR LOWER(COALESCE(r.imported_from, '')) LIKE 'python\\_baseline.jsonl#%' ESCAPE '\\' "
    "OR LOWER(COALESCE(r.imported_from, '')) LIKE 'python\\_v2.jsonl#%' ESCAPE '\\' "
    "OR COALESCE(json_extract(r.tags_json, '$.smoke'), 0) = 1"
    ")"
)

_NON_APPROVAL_WAIT_SQL = (
    "COALESCE(json_extract(s.meta_json, '$.includes_approval_wait'), 0) != 1 "
    "AND NOT (s.step_type = 'eval' AND LOWER(COALESCE(json_extract(s.meta_json, '$.mode'), '')) = 'python')"
)


def _run_filter_clauses(*, exclude_dummy: bool, exclude_dev: bool) -> list[str]:
    clauses: list[str] = []
    if exclude_dummy:
        clauses.append(_NON_DUMMY_RUN_SQL)
    if exclude_dev:
        clauses.append(_NON_TEST_SMOKE_SQL)
    return clauses


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * pct / 100.0
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return float(sorted_vals[lo] * (1.0 - (pos - lo)) + sorted_vals[hi] * (pos - lo))


def _summarize_ms(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"count": 0, "min_ms": None, "avg_ms": None, "p50_ms": None, "p95_ms": None, "max_ms": None}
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
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
    exclude_approval_wait: bool = True,
) -> dict[str, Any]:
    """Compute step latency stats excluding iterations, cache hits, dummy/dev runs, and approval wait."""
    eff_dummy = (run_id is None) if exclude_dummy is None else exclude_dummy
    eff_dev = (run_id is None) if exclude_dev is None else exclude_dev
    clauses = ["s.step_type != 'iteration'", "s.duration_ms IS NOT NULL"]
    clauses.extend(_run_filter_clauses(exclude_dummy=eff_dummy, exclude_dev=eff_dev))
    params: list[Any] = []
    if not include_cache_hits:
        clauses.append("NOT (s.step_type = 'llm' AND s.cache_hit = 1)")
    if exclude_approval_wait:
        clauses.append(_NON_APPROVAL_WAIT_SQL)
    if run_id is not None:
        clauses.append("s.run_id = ?")
        params.append(run_id)
    if step_type is not None:
        clauses.append("s.step_type = ?")
        params.append(step_type)

    sql = f"SELECT s.step_type, s.duration_ms FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)}"
    all_ms: list[float] = []
    grouped: dict[str, list[float]] = {}
    for row in conn.execute(sql, params):
        st, ms = row[0], float(row[1])
        all_ms.append(ms)
        grouped.setdefault(st, []).append(ms)
    out = _summarize_ms(all_ms)
    out["by_step_type"] = {st: _summarize_ms(vals) for st, vals in sorted(grouped.items())}
    return out


def detect_stuck_loops(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    min_repeats: int = 3,
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
) -> list[dict[str, Any]]:
    """Detect >=min_repeats consecutive identical call_signatures per (run_id, step_type)."""
    min_repeats = max(2, min_repeats)
    eff_dummy = (run_id is None) if exclude_dummy is None else exclude_dummy
    eff_dev = (run_id is None) if exclude_dev is None else exclude_dev
    clauses = ["s.step_type != 'iteration'", "s.call_signature IS NOT NULL", "s.status != 'lost'"]
    clauses.extend(_run_filter_clauses(exclude_dummy=eff_dummy, exclude_dev=eff_dev))
    params: list[Any] = []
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

    def _flush() -> None:
        if len(streak) >= min_repeats:
            findings.append({
                "run_id": streak[0]["run_id"],
                "step_type": streak[0]["step_type"],
                "name": streak[0]["name"],
                "call_signature": streak[0]["call_signature"],
                "count": len(streak),
                "first_seq": streak[0]["seq"],
                "last_seq": streak[-1]["seq"],
                "step_ids": [x["id"] for x in streak],
            })

    for row in conn.execute(sql, params):
        item = {"run_id": row[0], "id": row[1], "seq": row[2], "iteration": row[3], "step_type": row[4], "name": row[5], "call_signature": row[6]}
        key = (item["run_id"], item["step_type"], item["call_signature"])
        if key == cur_key:
            streak.append(item)
        else:
            _flush()
            cur_key, streak = key, [item]
    _flush()
    return findings


def detect_slow_steps(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    threshold_ms: float = 10_000.0,
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
    exclude_approval_wait: bool = True,
) -> list[dict[str, Any]]:
    """Return slow non-iteration steps excluding cache hits, approval wait, and dummy/dev runs."""
    eff_dummy = (run_id is None) if exclude_dummy is None else exclude_dummy
    eff_dev = (run_id is None) if exclude_dev is None else exclude_dev
    clauses = ["s.step_type != 'iteration'", "s.duration_ms IS NOT NULL", "s.duration_ms >= ?", "NOT (s.step_type = 'llm' AND s.cache_hit = 1)"]
    clauses.extend(_run_filter_clauses(exclude_dummy=eff_dummy, exclude_dev=eff_dev))
    params: list[Any] = [float(threshold_ms)]
    if exclude_approval_wait:
        clauses.append(_NON_APPROVAL_WAIT_SQL)
    if run_id is not None:
        clauses.append("s.run_id = ?")
        params.append(run_id)
    sql = (
        "SELECT s.id, s.run_id, s.seq, s.iteration, s.step_type, s.name, s.status, s.duration_ms, r.name "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} ORDER BY s.duration_ms DESC"
    )
    return [
        {"id": r[0], "run_id": r[1], "seq": r[2], "iteration": r[3], "step_type": r[4], "name": r[5], "status": r[6], "duration_ms": r[7], "run_name": r[8]}
        for r in conn.execute(sql, params)
    ]


def detect_failed_steps(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
) -> list[dict[str, Any]]:
    """Return steps in error, timeout, denied, or lost status."""
    eff_dummy = (run_id is None) if exclude_dummy is None else exclude_dummy
    eff_dev = (run_id is None) if exclude_dev is None else exclude_dev
    clauses = ["s.status IN ('error', 'timeout', 'denied', 'lost')"]
    clauses.extend(_run_filter_clauses(exclude_dummy=eff_dummy, exclude_dev=eff_dev))
    params: list[Any] = []
    if run_id is not None:
        clauses.append("s.run_id = ?")
        params.append(run_id)
    sql = (
        "SELECT s.id, s.run_id, s.seq, s.iteration, s.step_type, s.name, s.status, s.error, r.name "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} ORDER BY r.started_at DESC, s.seq ASC"
    )
    return [
        {"id": r[0], "run_id": r[1], "seq": r[2], "iteration": r[3], "step_type": r[4], "name": r[5], "status": r[6], "error": r[7], "run_name": r[8]}
        for r in conn.execute(sql, params)
    ]


def _query_runs_with_billed_tokens(
    conn: sqlite3.Connection,
    *,
    where_sql: str = "1=1",
    params: list[Any] | tuple[Any, ...] = (),
    order_limit_sql: str = "ORDER BY r.started_at DESC",
) -> list[dict[str, Any]]:
    """Fetch runs with non-cached LLM token totals (cached calls never count toward tokens/cost)."""
    sql = f"""
        WITH llm_agg AS (
            SELECT
                run_id,
                COUNT(*) AS llm_total,
                SUM(CASE WHEN cache_hit = 0 THEN 1 ELSE 0 END) AS live_llm_calls,
                SUM(CASE WHEN cache_hit = 1 THEN 1 ELSE 0 END) AS cached_llm_calls,
                SUM(CASE WHEN cache_hit = 0 THEN prompt_tokens END) AS live_pt,
                SUM(CASE WHEN cache_hit = 0 THEN completion_tokens END) AS live_ct,
                SUM(CASE WHEN cache_hit = 0 THEN total_tokens END) AS live_tt
            FROM steps
            WHERE step_type = 'llm'
            GROUP BY run_id
        )
        SELECT
            r.id, r.source, r.run_type, r.name, r.status, r.model, r.base_url,
            r.started_at, r.ended_at, r.duration_ms,
            r.prompt_tokens, r.completion_tokens, r.total_tokens, r.token_source,
            r.iterations, r.dropped_events, r.tags_json, r.error, r.imported_from,
            COALESCE(la.llm_total, 0), COALESCE(la.live_llm_calls, 0), COALESCE(la.cached_llm_calls, 0),
            la.live_pt, la.live_ct, la.live_tt,
            sc.value, sc.label
        FROM runs r
        LEFT JOIN llm_agg la ON la.run_id = r.id
        LEFT JOIN scores sc ON sc.run_id = r.id AND sc.name = 'eval_pass' AND sc.step_id IS NULL
        WHERE {where_sql}
        {order_limit_sql}
    """
    out: list[dict[str, Any]] = []
    for row in conn.execute(sql, params):
        llm_total, live_calls, cached_calls = int(row[19]), int(row[20]), int(row[21])
        cached_only = llm_total > 0 and live_calls == 0 and cached_calls > 0
        if cached_only:
            pt = ct = tt = None
        elif llm_total > 0:
            pt, ct, tt = row[22], row[23], row[24]
            if tt is None and pt is not None and ct is not None:
                tt = pt + ct
        else:
            pt, ct, tt = row[10], row[11], row[12]

        tags: dict[str, Any] = {}
        try:
            parsed = json.loads(row[16] or "{}")
            if isinstance(parsed, dict):
                tags = parsed
        except json.JSONDecodeError:
            pass
        condition = str(tags.get("condition") or tags.get("mode") or row[2] or "<unknown>")
        out.append({
            "id": row[0], "source": row[1], "run_type": row[2], "name": row[3], "status": row[4],
            "model": row[5], "base_url": row[6], "started_at": row[7], "ended_at": row[8], "duration_ms": row[9],
            "prompt_tokens": pt, "completion_tokens": ct, "total_tokens": tt,
            "token_source": "cached" if cached_only else row[13],
            "iterations": row[14], "dropped_events": row[15], "tags": tags, "condition": condition,
            "error": row[17], "imported_from": row[18],
            "live_llm_calls": live_calls if llm_total > 0 else (1 if pt is not None or ct is not None else 0),
            "cached_calls": cached_calls, "cached_only": cached_only,
            "eval_pass": row[25], "eval_label": row[26],
        })
    return out


def compute_model_stats(
    conn: sqlite3.Connection,
    *,
    exclude_dummy: bool = True,
    exclude_dev: bool = True,
    exclude_error_labels: tuple[str, ...] = ("api_error", "approval_denied"),
    price_table: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate run counts, pass rates, non-cached tokens, and estimated USD cost."""
    clauses = _run_filter_clauses(exclude_dummy=exclude_dummy, exclude_dev=exclude_dev) or ["1=1"]
    runs = _query_runs_with_billed_tokens(conn, where_sql=" AND ".join(clauses), order_limit_sql="")
    ptable = price_table or DEFAULT_PRICES
    excl_set = set(exclude_error_labels)

    def _bucket() -> dict[str, Any]:
        return {
            "total_runs": 0, "scored_runs": 0, "passed_runs": 0, "excluded_runs": 0, "pass_rate": None,
            "token_runs_n": 0, "cached_only_runs": 0, "cached_calls": 0, "unrecorded_token_runs": 0,
            "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
            "priced_runs_n": 0, "unpriced_runs": 0, "estimated_cost_usd": 0.0,
        }

    def _finish(b: dict[str, Any]) -> dict[str, Any]:
        if b["scored_runs"] > 0:
            b["pass_rate"] = round(b["passed_runs"] / b["scored_runs"], 4)
        b["estimated_cost_usd"] = round(b["estimated_cost_usd"], 6)
        return b

    overall, by_src, by_model, by_cond = _bucket(), {}, {}, {}
    for r in runs:
        cost = estimate_cost(
            r["prompt_tokens"], r["completion_tokens"],
            model=r["model"], base_url=r["base_url"], price_table=ptable, cached_only=r["cached_only"],
        )
        m_key = r["model"] or "<unknown>"
        targets = (overall, by_src.setdefault(r["source"], _bucket()), by_model.setdefault(m_key, _bucket()), by_cond.setdefault(r["condition"], _bucket()))
        for b in targets:
            b["total_runs"] += 1
            b["cached_calls"] += r["cached_calls"]
            if r["cached_only"]:
                b["cached_only_runs"] += 1
            elif r["prompt_tokens"] is not None or r["completion_tokens"] is not None or r["total_tokens"] is not None:
                b["token_runs_n"] += 1
                b["prompt_tokens"] += int(r["prompt_tokens"] or 0)
                b["completion_tokens"] += int(r["completion_tokens"] or 0)
                b["total_tokens"] += int(r["total_tokens"] or 0)
            else:
                b["unrecorded_token_runs"] += 1
            if cost["status"] == "estimated" and cost["cost_usd"] is not None:
                b["priced_runs_n"] += 1
                b["estimated_cost_usd"] += float(cost["cost_usd"])
            elif cost["status"] == "unpriced":
                b["unpriced_runs"] += 1
            if r["eval_pass"] is not None:
                if r["eval_label"] in excl_set:
                    b["excluded_runs"] += 1
                else:
                    b["scored_runs"] += 1
                    if float(r["eval_pass"]) >= 0.5:
                        b["passed_runs"] += 1

    return {
        "overall": _finish(overall),
        "by_source": {k: _finish(v) for k, v in sorted(by_src.items())},
        "by_model": {k: _finish(v) for k, v in sorted(by_model.items())},
        "by_condition": {k: _finish(v) for k, v in sorted(by_cond.items())},
    }


def list_runs(
    conn: sqlite3.Connection,
    *,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    include_dev: bool = False,
    price_table: dict[str, Any] | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    clauses = _run_filter_clauses(exclude_dummy=not include_dev, exclude_dev=not include_dev)
    params: list[Any] = []
    if source:
        clauses.append("r.source = ?")
        params.append(source)
    if status:
        clauses.append("r.status = ?")
        params.append(status)
    if model:
        clauses.append("r.model = ?")
        params.append(model)
    where_sql = " AND ".join(clauses) if clauses else "1=1"
    runs = _query_runs_with_billed_tokens(
        conn, where_sql=where_sql, params=params, order_limit_sql=f"ORDER BY r.started_at DESC LIMIT {int(max(1, min(limit, 1000)))}"
    )
    ptable = price_table or DEFAULT_PRICES
    for r in runs:
        r["cost"] = estimate_cost(
            r["prompt_tokens"], r["completion_tokens"],
            model=r["model"], base_url=r["base_url"], price_table=ptable, cached_only=r["cached_only"],
        )
    return runs


def get_run_detail(conn: sqlite3.Connection, run_id: str, *, price_table: dict[str, Any] | None = None) -> dict[str, Any] | None:
    runs = _query_runs_with_billed_tokens(conn, where_sql="r.id = ?", params=[run_id], order_limit_sql="")
    if not runs:
        return None
    run = runs[0]
    ptable = price_table or DEFAULT_PRICES
    run["cost"] = estimate_cost(
        run["prompt_tokens"], run["completion_tokens"],
        model=run["model"], base_url=run["base_url"], price_table=ptable, cached_only=run["cached_only"],
    )
    steps = []
    for s in conn.execute(
        "SELECT id, parent_step_id, seq, iteration, step_type, name, status, started_at, ended_at, duration_ms, "
        "model, prompt_tokens, completion_tokens, total_tokens, token_source, cache_hit, input_json, output_json, "
        "call_signature, meta_json, error FROM steps WHERE run_id = ? ORDER BY seq ASC",
        (run_id,),
    ):
        meta = {}
        try:
            meta = json.loads(s[19] or "{}")
        except json.JSONDecodeError:
            pass
        steps.append({
            "id": s[0], "parent_step_id": s[1], "seq": s[2], "iteration": s[3], "step_type": s[4], "name": s[5],
            "status": s[6], "started_at": s[7], "ended_at": s[8], "duration_ms": s[9], "model": s[10],
            "prompt_tokens": s[11], "completion_tokens": s[12], "total_tokens": s[13], "token_source": s[14],
            "cache_hit": bool(s[15]), "input_json": s[16], "output_json": s[17], "call_signature": s[18],
            "meta": meta, "error": s[20],
        })
    scores = [
        {"id": sc[0], "step_id": sc[1], "name": sc[2], "value": sc[3], "label": sc[4], "comment": sc[5], "source": sc[6], "created_at": sc[7]}
        for sc in conn.execute("SELECT id, step_id, name, value, label, comment, source, created_at FROM scores WHERE run_id = ?", (run_id,))
    ]
    stuck = detect_stuck_loops(conn, run_id=run_id, exclude_dummy=False, exclude_dev=False)
    return {"run": run, "steps": steps, "scores": scores, "stuck_loops": stuck}


def build_dashboard_overview(
    conn: sqlite3.Connection, *, price_table: dict[str, Any], include_dev: bool = False
) -> dict[str, Any]:
    """Return aggregate stats, failure detectors, and 4 chart datasets with sample sizes (n)."""
    excl = not include_dev
    model_stats = compute_model_stats(conn, exclude_dummy=excl, exclude_dev=excl, price_table=price_table)
    latency = compute_latency_stats(conn, exclude_dummy=excl, exclude_dev=excl, exclude_approval_wait=True)
    stuck = detect_stuck_loops(conn, exclude_dummy=excl, exclude_dev=excl)
    slow = detect_slow_steps(conn, exclude_dummy=excl, exclude_dev=excl, exclude_approval_wait=True)
    failed = detect_failed_steps(conn, exclude_dummy=excl, exclude_dev=excl)

    clauses = _run_filter_clauses(exclude_dummy=excl, exclude_dev=excl) or ["1=1"]
    status_rows = conn.execute(f"SELECT status, COUNT(*) FROM runs r WHERE {' AND '.join(clauses)} GROUP BY status ORDER BY COUNT(*) DESC").fetchall()
    outcomes = {r[0]: int(r[1]) for r in status_rows}
    return {
        "include_dev": include_dev,
        "stats": model_stats,
        "latency": latency,
        "outcomes": outcomes,
        "detectors": {
            "stuck_loops": stuck[:50],
            "slow_steps": slow[:50],
            "failed_steps": failed[:50],
        },
        "charts": {
            "latency_n": latency["count"],
            "tokens_n": model_stats["overall"]["token_runs_n"],
            "cached_excluded_calls": model_stats["overall"]["cached_calls"],
            "outcomes_n": model_stats["overall"]["total_runs"],
            "cost_n": model_stats["overall"]["priced_runs_n"],
            "unpriced_n": model_stats["overall"]["unpriced_runs"],
            "unrecorded_n": model_stats["overall"]["unrecorded_token_runs"],
        },
    }
