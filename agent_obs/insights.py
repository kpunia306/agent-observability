"""Analytics, failure detectors, overlap checks, and dashboard queries with strict exclusions."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any

from .prices import DEFAULT_PRICES, _is_local_endpoint, estimate_cost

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

_CONDITION_SQL = (
    "COALESCE("
    "NULLIF(json_extract(r.tags_json, '$.condition'), ''), "
    "NULLIF(json_extract(r.tags_json, '$.mode'), ''), "
    "r.run_type, "
    "'<unknown>'"
    ")"
)

_FAILED_STEP_STATUSES = "('error', 'timeout', 'denied', 'lost')"


def _parse_iso_dt(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    txt = ts.strip()
    if not txt:
        return None
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(txt)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _run_filter_clauses(*, exclude_dummy: bool, exclude_dev: bool) -> list[str]:
    clauses: list[str] = []
    if exclude_dummy:
        clauses.append(_NON_DUMMY_RUN_SQL)
    if exclude_dev:
        clauses.append(_NON_TEST_SMOKE_SQL)
    return clauses


def _build_run_filter_where(
    *,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
    exclude_dummy: bool = True,
    exclude_dev: bool = True,
) -> tuple[str, list[Any]]:
    clauses = _run_filter_clauses(exclude_dummy=exclude_dummy, exclude_dev=exclude_dev)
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
    if date_from:
        df = date_from.strip()
        if len(df) == 10:
            df = f"{df}T00:00:00+00:00"
        clauses.append("r.started_at IS NOT NULL AND julianday(r.started_at) >= julianday(?)")
        params.append(df)
    if date_to:
        dt_str = date_to.strip()
        if len(dt_str) == 10:
            dt_str = f"{dt_str}T23:59:59.999999+00:00"
        clauses.append("r.started_at IS NOT NULL AND julianday(r.started_at) <= julianday(?)")
        params.append(dt_str)
    if condition:
        clauses.append(f"{_CONDITION_SQL} = ?")
        params.append(condition)
    if task_id:
        clauses.append("json_extract(r.tags_json, '$.task_id') = ?")
        params.append(task_id)
    if seed is not None:
        clauses.append(
            "json_extract(r.tags_json, '$.seed') IS NOT NULL "
            "AND CAST(json_extract(r.tags_json, '$.seed') AS INTEGER) = ?"
        )
        params.append(int(seed))
    return (" AND ".join(clauses) if clauses else "1=1"), params


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 3)


def _summarize_ms(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"count": 0, "p50_ms": None, "p95_ms": None, "max_ms": None}
    s = sorted(vals)
    return {
        "count": len(s),
        "p50_ms": _percentile(s, 50.0),
        "p95_ms": _percentile(s, 95.0),
        "max_ms": round(s[-1], 3),
    }


def _local_endpoint_key(base_url: str | None) -> str | None:
    if not _is_local_endpoint(base_url):
        return None
    raw = (base_url or "").strip().lower()
    if "://" in raw:
        from urllib.parse import urlparse

        parsed = urlparse(raw)
        port = parsed.port or (443 if parsed.scheme == "https" else 11434)
        return f"local:{port}"
    return "local:default"


def detect_ollama_overlaps(
    conn: sqlite3.Connection,
    *,
    exclude_dummy: bool = True,
    exclude_dev: bool = True,
) -> tuple[set[str], set[str]]:
    """Detect concurrent local Ollama runs/steps via sweep-line over active non-cached intervals."""
    clauses = _run_filter_clauses(exclude_dummy=exclude_dummy, exclude_dev=exclude_dev)
    where_sql = " AND ".join(clauses) if clauses else "1=1"

    wait_by_run: dict[str, float] = {}
    for rid, w_ms in conn.execute(
        f"SELECT s.run_id, SUM(COALESCE(s.duration_ms, 0.0)) FROM steps s "
        f"WHERE s.step_type != 'iteration' AND NOT ({_NON_APPROVAL_WAIT_SQL}) GROUP BY s.run_id"
    ):
        if w_ms:
            wait_by_run[str(rid)] = float(w_ms)

    llm_steps_by_run: dict[str, list[tuple[str, str | None, float]]] = {}
    cached_only_runs: set[str] = set()
    llm_counts: dict[str, list[int]] = {}  # run_id -> [live_count, cached_count]

    for sid, rid, started_at, dur_ms, cache_hit in conn.execute(
        "SELECT s.id, s.run_id, s.started_at, s.duration_ms, s.cache_hit "
        "FROM steps s JOIN runs r ON r.id = s.run_id "
        f"WHERE s.step_type = 'llm' AND {where_sql}"
    ):
        cnt = llm_counts.setdefault(rid, [0, 0])
        if cache_hit:
            cnt[1] += 1
        else:
            cnt[0] += 1
            if dur_ms is not None and float(dur_ms) > 0:
                llm_steps_by_run.setdefault(rid, []).append((str(sid), started_at, float(dur_ms)))

    for rid, (live_n, cached_n) in llm_counts.items():
        if live_n == 0 and cached_n > 0:
            cached_only_runs.add(rid)

    buckets: dict[str, list[tuple[float, float, str, str | None]]] = {}
    for rid, base_url, r_started_at, r_dur_ms in conn.execute(
        f"SELECT r.id, r.base_url, r.started_at, r.duration_ms FROM runs r WHERE {where_sql}"
    ):
        ep_key = _local_endpoint_key(base_url)
        if not ep_key or rid in cached_only_runs:
            continue
        steps = llm_steps_by_run.get(rid)
        if steps:
            for sid, s_started, s_dur_ms in steps:
                dt = _parse_iso_dt(s_started or r_started_at)
                if dt is None or s_dur_ms <= 0:
                    continue
                start_s = dt.timestamp()
                buckets.setdefault(ep_key, []).append((start_s, start_s + (s_dur_ms / 1000.0), rid, sid))
        elif r_dur_ms is not None and float(r_dur_ms) > 0:
            dt = _parse_iso_dt(r_started_at)
            if dt is None:
                continue
            eff_ms = max(0.0, float(r_dur_ms) - wait_by_run.get(rid, 0.0))
            if eff_ms > 0:
                start_s = dt.timestamp()
                buckets.setdefault(ep_key, []).append((start_s, start_s + (eff_ms / 1000.0), rid, None))

    overlapped_runs: set[str] = set()
    overlapped_steps: set[str] = set()
    for intervals in buckets.values():
        intervals.sort(key=lambda x: (x[0], x[1]))
        active: list[tuple[float, str, str | None]] = []
        for s_start, s_end, rid, sid in intervals:
            active = [a for a in active if a[0] > s_start]
            for _, other_rid, other_sid in active:
                if other_rid != rid:
                    overlapped_runs.add(rid)
                    overlapped_runs.add(other_rid)
                    if sid:
                        overlapped_steps.add(sid)
                    if other_sid:
                        overlapped_steps.add(other_sid)
            active.append((s_end, rid, sid))
    return overlapped_runs, overlapped_steps


def _step_filter_sql_and_params(
    *,
    run_id: str | None = None,
    step_type: str | None = None,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
) -> tuple[list[str], list[Any]]:
    eff_dummy = (run_id is None) if exclude_dummy is None else exclude_dummy
    eff_dev = (run_id is None) if exclude_dev is None else exclude_dev
    where_sql, params = _build_run_filter_where(
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=eff_dummy,
        exclude_dev=eff_dev,
    )
    clauses = [] if where_sql == "1=1" else [where_sql]
    if run_id is not None:
        clauses.append("s.run_id = ?")
        params.append(run_id)
    if step_type is not None:
        clauses.append("s.step_type = ?")
        params.append(step_type)
    return clauses, params


def compute_latency_stats(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    step_type: str | None = None,
    include_cache_hits: bool = False,
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
    exclude_approval_wait: bool = True,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
    overlapped_run_ids: set[str] | None = None,
    overlapped_step_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Compute step latency stats excluding iterations, cache hits, dummy/dev runs, and approval wait."""
    eff_dummy = (run_id is None) if exclude_dummy is None else exclude_dummy
    eff_dev = (run_id is None) if exclude_dev is None else exclude_dev
    if overlapped_run_ids is None or overlapped_step_ids is None:
        overlapped_run_ids, overlapped_step_ids = detect_ollama_overlaps(
            conn, exclude_dummy=eff_dummy, exclude_dev=eff_dev
        )

    clauses, params = _step_filter_sql_and_params(
        run_id=run_id,
        step_type=step_type,
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=eff_dummy,
        exclude_dev=eff_dev,
    )
    clauses.extend(["s.step_type != 'iteration'", "s.duration_ms IS NOT NULL"])
    if not include_cache_hits:
        clauses.append("NOT (s.step_type = 'llm' AND s.cache_hit = 1)")
    if exclude_approval_wait:
        clauses.append(_NON_APPROVAL_WAIT_SQL)

    sql = (
        "SELECT s.id, s.run_id, s.step_type, s.duration_ms, s.cache_hit "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)}"
    )
    all_ms: list[float] = []
    unreliable_count = 0
    reliable_count = 0
    grouped: dict[str, list[float]] = {}
    grouped_unrel_n: dict[str, int] = {}
    for sid, rid, st, dur, cache_hit in conn.execute(sql, params):
        ms = float(dur)
        is_unrel = (sid in overlapped_step_ids) or (st == "llm" and not cache_hit and rid in overlapped_run_ids)
        all_ms.append(ms)
        if is_unrel:
            unreliable_count += 1
            grouped_unrel_n[st] = grouped_unrel_n.get(st, 0) + 1
        else:
            reliable_count += 1
        grouped.setdefault(st, []).append(ms)

    out = _summarize_ms(all_ms)
    by_st: dict[str, Any] = {}
    for st, vals in sorted(grouped.items()):
        entry = _summarize_ms(vals)
        unrel_n = grouped_unrel_n.get(st, 0)
        entry["unreliable_count"] = unrel_n
        entry["reliable_count"] = len(vals) - unrel_n
        by_st[st] = entry
    out["by_step_type"] = by_st
    out["unreliable_count"] = unreliable_count
    out["reliable_count"] = reliable_count
    out["latency_unreliable"] = unreliable_count > 0
    return out


def compute_latency_over_time(
    conn: sqlite3.Connection,
    *,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
    exclude_dummy: bool = True,
    exclude_dev: bool = True,
    exclude_approval_wait: bool = True,
    overlapped_run_ids: set[str] | None = None,
    overlapped_step_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Bucket non-cached, non-wait step latencies chronologically for time-series charting."""
    if overlapped_run_ids is None or overlapped_step_ids is None:
        overlapped_run_ids, overlapped_step_ids = detect_ollama_overlaps(
            conn, exclude_dummy=exclude_dummy, exclude_dev=exclude_dev
        )
    clauses, params = _step_filter_sql_and_params(
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=exclude_dummy,
        exclude_dev=exclude_dev,
    )
    clauses.extend(
        ["s.step_type != 'iteration'", "s.duration_ms IS NOT NULL", "NOT (s.step_type = 'llm' AND s.cache_hit = 1)"]
    )
    if exclude_approval_wait:
        clauses.append(_NON_APPROVAL_WAIT_SQL)

    sql = (
        "SELECT s.id, s.run_id, s.step_type, s.cache_hit, COALESCE(s.started_at, r.started_at), s.duration_ms "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)}"
    )
    samples: list[tuple[float, float, bool]] = []
    for sid, rid, st, cache_hit, ts_str, dur in conn.execute(sql, params):
        dt = _parse_iso_dt(ts_str)
        if dt is None:
            continue
        is_unrel = (sid in overlapped_step_ids) or (st == "llm" and not cache_hit and rid in overlapped_run_ids)
        samples.append((dt.timestamp(), float(dur), is_unrel))

    if not samples:
        return {"total_n": 0, "bucket_sec": 300, "unreliable_n": 0, "points": []}

    samples.sort(key=lambda x: x[0])
    span_s = max(1.0, samples[-1][0] - samples[0][0])
    bucket_sec = 86400
    for cand in (60, 300, 900, 1800, 3600, 14400, 86400):
        if span_s / cand <= 32:
            bucket_sec = cand
            break

    buckets: dict[int, list[tuple[float, bool]]] = {}
    unreliable_n = 0
    for ts_s, ms, is_unrel in samples:
        if is_unrel:
            unreliable_n += 1
        b_start = int(ts_s // bucket_sec) * bucket_sec
        buckets.setdefault(b_start, []).append((ms, is_unrel))

    points: list[dict[str, Any]] = []
    for b_start in sorted(buckets):
        items = buckets[b_start]
        vals = sorted(x[0] for x in items)
        dt_b = datetime.fromtimestamp(b_start, tz=timezone.utc)
        lbl = dt_b.strftime("%Y-%m-%d") if bucket_sec >= 86400 else dt_b.strftime("%m-%d %H:%M")
        points.append(
            {
                "bucket_iso": dt_b.isoformat().replace("+00:00", "Z"),
                "label": lbl,
                "n": len(vals),
                "p50_ms": _percentile(vals, 50.0),
                "p95_ms": _percentile(vals, 95.0),
                "unreliable_n": sum(1 for _, u in items if u),
            }
        )
    return {
        "total_n": len(samples),
        "bucket_sec": bucket_sec,
        "unreliable_n": unreliable_n,
        "points": points,
    }


def compute_tool_error_rates(
    conn: sqlite3.Connection,
    *,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
    exclude_dummy: bool = True,
    exclude_dev: bool = True,
) -> dict[str, Any]:
    """Compute tool call counts and failure rates grouped by tool name."""
    clauses, params = _step_filter_sql_and_params(
        step_type="tool",
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=exclude_dummy,
        exclude_dev=exclude_dev,
    )
    sql = (
        "SELECT COALESCE(NULLIF(s.name, ''), '<unknown>') AS tool_name, "
        "COUNT(*) AS total_calls, "
        f"SUM(CASE WHEN s.status IN {_FAILED_STEP_STATUSES} THEN 1 ELSE 0 END) AS error_calls "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} "
        "GROUP BY tool_name "
        "ORDER BY (error_calls * 1.0 / total_calls) DESC, error_calls DESC, total_calls DESC, tool_name ASC"
    )
    tools: list[dict[str, Any]] = []
    total_n = 0
    total_errors = 0
    for name, tot, errs in conn.execute(sql, params):
        t_i, e_i = int(tot), int(errs or 0)
        total_n += t_i
        total_errors += e_i
        tools.append(
            {
                "tool": name,
                "total_calls": t_i,
                "error_calls": e_i,
                "error_rate_pct": round((e_i / t_i) * 100.0, 2) if t_i else 0.0,
            }
        )
    return {"total_n": total_n, "total_errors": total_errors, "tools": tools}


def detect_stuck_loops(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    min_repeats: int = 3,
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
) -> list[dict[str, Any]]:
    """Detect >=min_repeats consecutive identical calls OR >=min_repeats failing calls with the same signature per run."""
    min_repeats = max(2, min_repeats)
    clauses, params = _step_filter_sql_and_params(
        run_id=run_id,
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=exclude_dummy,
        exclude_dev=exclude_dev,
    )
    clauses.extend(["s.step_type != 'iteration'", "s.call_signature IS NOT NULL", "s.status != 'lost'"])
    sql = (
        "SELECT s.run_id, s.id, s.seq, s.iteration, s.step_type, s.name, s.call_signature, s.status "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} "
        "ORDER BY s.run_id ASC, s.seq ASC"
    )
    fail_statuses = {"error", "timeout", "denied", "lost"}
    reset_tools = {"edit_file", "write_file"}
    findings: list[dict[str, Any]] = []
    consec_step_sets: dict[tuple[str, str, str], set[str]] = {}
    raw_repeat_failures: list[tuple[tuple[str, str, str], list[dict[str, Any]]]] = []
    cur_run: str | None = None
    streak_by_st: dict[str, list[dict[str, Any]]] = {}
    failing_by_key: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    def _flush_streak(st_items: list[dict[str, Any]]) -> None:
        if len(st_items) >= min_repeats:
            key = (st_items[0]["run_id"], st_items[0]["step_type"], st_items[0]["call_signature"])
            ids = [x["id"] for x in st_items]
            consec_step_sets.setdefault(key, set()).update(ids)
            findings.append(
                {
                    "run_id": st_items[0]["run_id"],
                    "step_type": st_items[0]["step_type"],
                    "name": st_items[0]["name"],
                    "call_signature": st_items[0]["call_signature"],
                    "count": len(st_items),
                    "first_seq": st_items[0]["seq"],
                    "last_seq": st_items[-1]["seq"],
                    "step_ids": ids,
                    "reason": "consecutive",
                }
            )

    def _flush_failures() -> None:
        for key, fail_items in failing_by_key.items():
            if len(fail_items) >= min_repeats:
                raw_repeat_failures.append((key, list(fail_items)))
        failing_by_key.clear()

    def _flush_run() -> None:
        for st_items in streak_by_st.values():
            _flush_streak(st_items)
        streak_by_st.clear()
        _flush_failures()

    for row in conn.execute(sql, params):
        item = {
            "run_id": row[0],
            "id": row[1],
            "seq": row[2],
            "iteration": row[3],
            "step_type": row[4],
            "name": row[5],
            "call_signature": row[6],
            "status": row[7],
        }
        if item["run_id"] != cur_run:
            _flush_run()
            cur_run = item["run_id"]

        st = item["step_type"]
        cur_streak = streak_by_st.get(st, [])
        if cur_streak and cur_streak[-1]["call_signature"] == item["call_signature"]:
            cur_streak.append(item)
        else:
            if cur_streak:
                _flush_streak(cur_streak)
            streak_by_st[st] = [item]

        key = (item["run_id"], st, item["call_signature"])
        if item["status"] in fail_statuses:
            failing_by_key.setdefault(key, []).append(item)
        elif item["status"] == "ok" and st == "tool" and item["name"] in reset_tools:
            _flush_failures()
    _flush_run()

    for key, fail_items in raw_repeat_failures:
        f_ids = [x["id"] for x in fail_items]
        if all(sid in consec_step_sets.get(key, set()) for sid in f_ids):
            continue
        findings.append(
            {
                "run_id": fail_items[0]["run_id"],
                "step_type": fail_items[0]["step_type"],
                "name": fail_items[0]["name"],
                "call_signature": fail_items[0]["call_signature"],
                "count": len(fail_items),
                "first_seq": fail_items[0]["seq"],
                "last_seq": fail_items[-1]["seq"],
                "step_ids": f_ids,
                "reason": "repeated_failure",
            }
        )

    findings.sort(key=lambda x: (x["run_id"], x["first_seq"], x["step_type"]))
    return findings


def detect_slow_steps(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    threshold_ms: float = 10_000.0,
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
    exclude_approval_wait: bool = True,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
    overlapped_run_ids: set[str] | None = None,
    overlapped_step_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Return slow non-iteration steps excluding cache hits, approval wait, and dummy/dev runs."""
    eff_dummy = (run_id is None) if exclude_dummy is None else exclude_dummy
    eff_dev = (run_id is None) if exclude_dev is None else exclude_dev
    if overlapped_run_ids is None or overlapped_step_ids is None:
        overlapped_run_ids, overlapped_step_ids = detect_ollama_overlaps(
            conn, exclude_dummy=eff_dummy, exclude_dev=eff_dev
        )
    clauses, params = _step_filter_sql_and_params(
        run_id=run_id,
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=eff_dummy,
        exclude_dev=eff_dev,
    )
    clauses.extend(
        [
            "s.step_type != 'iteration'",
            "s.duration_ms IS NOT NULL",
            "s.duration_ms >= ?",
            "NOT (s.step_type = 'llm' AND s.cache_hit = 1)",
        ]
    )
    params.append(float(threshold_ms))
    if exclude_approval_wait:
        clauses.append(_NON_APPROVAL_WAIT_SQL)
    sql = (
        "SELECT s.id, s.run_id, s.seq, s.iteration, s.step_type, s.name, s.status, s.duration_ms, r.name, s.cache_hit "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} ORDER BY s.duration_ms DESC"
    )
    return [
        {
            "id": r[0],
            "run_id": r[1],
            "seq": r[2],
            "iteration": r[3],
            "step_type": r[4],
            "name": r[5],
            "status": r[6],
            "duration_ms": r[7],
            "run_name": r[8],
            "latency_unreliable": (r[0] in overlapped_step_ids)
            or (r[4] == "llm" and not r[9] and r[1] in overlapped_run_ids),
        }
        for r in conn.execute(sql, params)
    ]


def detect_failed_steps(
    conn: sqlite3.Connection,
    *,
    run_id: str | None = None,
    exclude_dummy: bool | None = None,
    exclude_dev: bool | None = None,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
) -> list[dict[str, Any]]:
    """Return steps in error, timeout, denied, or lost status."""
    clauses, params = _step_filter_sql_and_params(
        run_id=run_id,
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=exclude_dummy,
        exclude_dev=exclude_dev,
    )
    clauses.append(f"s.status IN {_FAILED_STEP_STATUSES}")
    sql = (
        "SELECT s.id, s.run_id, s.seq, s.iteration, s.step_type, s.name, s.status, s.error, r.name "
        f"FROM steps s JOIN runs r ON r.id = s.run_id WHERE {' AND '.join(clauses)} ORDER BY r.started_at DESC, s.seq ASC"
    )
    return [
        {
            "id": r[0],
            "run_id": r[1],
            "seq": r[2],
            "iteration": r[3],
            "step_type": r[4],
            "name": r[5],
            "status": r[6],
            "error": r[7],
            "run_name": r[8],
        }
        for r in conn.execute(sql, params)
    ]


def detect_max_iterations(
    conn: sqlite3.Connection,
    *,
    exclude_dummy: bool = True,
    exclude_dev: bool = True,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
) -> list[dict[str, Any]]:
    """Return runs that terminated by hitting their iteration limit."""
    where_sql, params = _build_run_filter_where(
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=exclude_dummy,
        exclude_dev=exclude_dev,
    )
    sql = (
        "SELECT r.id, r.name, r.source, r.model, r.status, r.iterations, r.started_at, r.error "
        f"FROM runs r WHERE ({where_sql}) AND r.status = 'max_iterations' ORDER BY r.started_at DESC"
    )
    return [
        {
            "run_id": r[0],
            "name": r[1],
            "source": r[2],
            "model": r[3],
            "status": r[4],
            "iterations": r[5],
            "started_at": r[6],
            "error": r[7],
        }
        for r in conn.execute(sql, params)
    ]


def _query_runs_with_billed_tokens(
    conn: sqlite3.Connection,
    *,
    where_sql: str = "1=1",
    params: list[Any] | tuple[Any, ...] = (),
    order_limit_sql: str = "ORDER BY r.started_at DESC",
) -> list[dict[str, Any]]:
    """Fetch runs with non-cached LLM token totals and approval-wait duration offset."""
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
        ),
        wait_agg AS (
            SELECT
                s.run_id,
                SUM(COALESCE(s.duration_ms, 0.0)) AS wait_ms
            FROM steps s
            WHERE s.step_type != 'iteration' AND NOT ({_NON_APPROVAL_WAIT_SQL})
            GROUP BY s.run_id
        )
        SELECT
            r.id, r.source, r.run_type, r.name, r.status, r.model, r.base_url,
            r.started_at, r.ended_at, r.duration_ms,
            r.prompt_tokens, r.completion_tokens, r.total_tokens, r.token_source,
            r.iterations, r.dropped_events, r.tags_json, r.error, r.imported_from,
            COALESCE(la.llm_total, 0), COALESCE(la.live_llm_calls, 0), COALESCE(la.cached_llm_calls, 0),
            la.live_pt, la.live_ct, la.live_tt,
            sc.value, sc.label,
            COALESCE(wa.wait_ms, 0.0)
        FROM runs r
        LEFT JOIN llm_agg la ON la.run_id = r.id
        LEFT JOIN wait_agg wa ON wa.run_id = r.id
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
        raw_dur = row[9]
        wait_ms = float(row[27] or 0.0)
        eff_dur = None
        if raw_dur is not None:
            eff_dur = round(max(0.0, float(raw_dur) - wait_ms), 3) if wait_ms > 0 else float(raw_dur)

        out.append(
            {
                "id": row[0],
                "source": row[1],
                "run_type": row[2],
                "name": row[3],
                "status": row[4],
                "model": row[5],
                "base_url": row[6],
                "started_at": row[7],
                "ended_at": row[8],
                "duration_ms": raw_dur,
                "effective_duration_ms": eff_dur,
                "excluded_wait_ms": round(wait_ms, 3),
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": tt,
                "token_source": "cached" if cached_only else row[13],
                "iterations": row[14],
                "dropped_events": row[15],
                "tags": tags,
                "condition": condition,
                "error": row[17],
                "imported_from": row[18],
                "live_llm_calls": live_calls if llm_total > 0 else (1 if pt is not None or ct is not None else 0),
                "cached_calls": cached_calls,
                "cached_only": cached_only,
                "eval_pass": row[25],
                "eval_label": row[26],
            }
        )
    return out


def compute_model_stats(
    conn: sqlite3.Connection,
    *,
    exclude_dummy: bool = True,
    exclude_dev: bool = True,
    exclude_error_labels: tuple[str, ...] = ("api_error", "approval_denied"),
    price_table: dict[str, Any] | None = None,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
) -> dict[str, Any]:
    """Aggregate run counts, per-condition pass rates (never pooled), non-cached tokens, and estimated cost."""
    where_sql, params = _build_run_filter_where(
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=exclude_dummy,
        exclude_dev=exclude_dev,
    )
    runs = _query_runs_with_billed_tokens(conn, where_sql=where_sql, params=params, order_limit_sql="")
    ptable = price_table or DEFAULT_PRICES
    excl_set = set(exclude_error_labels)

    def _bucket() -> dict[str, Any]:
        return {
            "total_runs": 0,
            "scored_runs": 0,
            "passed_runs": 0,
            "excluded_runs": 0,
            "pass_rate": None,
            "token_runs_n": 0,
            "cached_only_runs": 0,
            "cached_calls": 0,
            "unrecorded_token_runs": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "priced_runs_n": 0,
            "unpriced_runs": 0,
            "estimated_cost_usd": 0.0,
        }

    def _finish(b: dict[str, Any], *, include_pass_rate: bool) -> dict[str, Any]:
        b["pass_rate"] = round(b["passed_runs"] / b["scored_runs"], 4) if (include_pass_rate and b["scored_runs"] > 0) else None
        b["estimated_cost_usd"] = round(b["estimated_cost_usd"], 6)
        return b

    overall, by_src, by_model, by_cond = _bucket(), {}, {}, {}
    for r in runs:
        cost = estimate_cost(
            r["prompt_tokens"],
            r["completion_tokens"],
            model=r["model"],
            base_url=r["base_url"],
            price_table=ptable,
            cached_only=r["cached_only"],
        )
        m_key = r["model"] or "<unknown>"
        targets = (
            overall,
            by_src.setdefault(r["source"], _bucket()),
            by_model.setdefault(m_key, _bucket()),
            by_cond.setdefault(r["condition"], _bucket()),
        )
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
        "overall": _finish(overall, include_pass_rate=False),
        "by_source": {k: _finish(v, include_pass_rate=False) for k, v in sorted(by_src.items())},
        "by_model": {k: _finish(v, include_pass_rate=False) for k, v in sorted(by_model.items())},
        "by_condition": {k: _finish(v, include_pass_rate=True) for k, v in sorted(by_cond.items())},
    }


def list_runs(
    conn: sqlite3.Connection,
    *,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
    include_dev: bool = False,
    price_table: dict[str, Any] | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    excl = not include_dev
    overlapped_runs, _ = detect_ollama_overlaps(conn, exclude_dummy=excl, exclude_dev=excl)
    where_sql, params = _build_run_filter_where(
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
        exclude_dummy=excl,
        exclude_dev=excl,
    )
    runs = _query_runs_with_billed_tokens(
        conn,
        where_sql=where_sql,
        params=params,
        order_limit_sql=f"ORDER BY r.started_at DESC LIMIT {int(max(1, min(limit, 1000)))}",
    )
    ptable = price_table or DEFAULT_PRICES
    for r in runs:
        r["cost"] = estimate_cost(
            r["prompt_tokens"],
            r["completion_tokens"],
            model=r["model"],
            base_url=r["base_url"],
            price_table=ptable,
            cached_only=r["cached_only"],
        )
        r["latency_unreliable"] = r["id"] in overlapped_runs
    return runs


def get_run_detail(conn: sqlite3.Connection, run_id: str, *, price_table: dict[str, Any] | None = None) -> dict[str, Any] | None:
    runs = _query_runs_with_billed_tokens(conn, where_sql="r.id = ?", params=[run_id], order_limit_sql="")
    if not runs:
        return None
    run = runs[0]
    ptable = price_table or DEFAULT_PRICES
    run["cost"] = estimate_cost(
        run["prompt_tokens"],
        run["completion_tokens"],
        model=run["model"],
        base_url=run["base_url"],
        price_table=ptable,
        cached_only=run["cached_only"],
    )
    overlapped_runs, overlapped_steps = detect_ollama_overlaps(conn, exclude_dummy=True, exclude_dev=True)
    run["latency_unreliable"] = run["id"] in overlapped_runs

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
        cache_hit = bool(s[15])
        steps.append(
            {
                "id": s[0],
                "parent_step_id": s[1],
                "seq": s[2],
                "iteration": s[3],
                "step_type": s[4],
                "name": s[5],
                "status": s[6],
                "started_at": s[7],
                "ended_at": s[8],
                "duration_ms": s[9],
                "model": s[10],
                "prompt_tokens": s[11],
                "completion_tokens": s[12],
                "total_tokens": s[13],
                "token_source": s[14],
                "cache_hit": cache_hit,
                "input_json": s[16],
                "output_json": s[17],
                "call_signature": s[18],
                "meta": meta,
                "error": s[20],
                "latency_unreliable": (s[0] in overlapped_steps)
                or (s[4] == "llm" and not cache_hit and run["latency_unreliable"]),
            }
        )
    scores = [
        {"id": sc[0], "step_id": sc[1], "name": sc[2], "value": sc[3], "label": sc[4], "comment": sc[5], "source": sc[6], "created_at": sc[7]}
        for sc in conn.execute("SELECT id, step_id, name, value, label, comment, source, created_at FROM scores WHERE run_id = ?", (run_id,))
    ]
    stuck = detect_stuck_loops(conn, run_id=run_id, exclude_dummy=False, exclude_dev=False)
    return {"run": run, "steps": steps, "scores": scores, "stuck_loops": stuck}


def _collect_available_filters(conn: sqlite3.Connection, *, exclude_dummy: bool, exclude_dev: bool) -> dict[str, Any]:
    clauses = _run_filter_clauses(exclude_dummy=exclude_dummy, exclude_dev=exclude_dev)
    where_sql = " AND ".join(clauses) if clauses else "1=1"
    models = [r[0] for r in conn.execute(f"SELECT DISTINCT r.model FROM runs r WHERE ({where_sql}) AND r.model IS NOT NULL AND r.model != '' ORDER BY r.model")]
    sources = [r[0] for r in conn.execute(f"SELECT DISTINCT r.source FROM runs r WHERE ({where_sql}) AND r.source IS NOT NULL ORDER BY r.source")]
    statuses = [r[0] for r in conn.execute(f"SELECT DISTINCT r.status FROM runs r WHERE ({where_sql}) AND r.status IS NOT NULL ORDER BY r.status")]
    conditions = [r[0] for r in conn.execute(f"SELECT DISTINCT {_CONDITION_SQL} AS cond FROM runs r WHERE ({where_sql}) ORDER BY cond")]
    task_ids = [
        r[0]
        for r in conn.execute(
            f"SELECT DISTINCT json_extract(r.tags_json, '$.task_id') AS tid FROM runs r "
            f"WHERE ({where_sql}) AND json_extract(r.tags_json, '$.task_id') IS NOT NULL "
            f"AND json_extract(r.tags_json, '$.task_id') != '' ORDER BY tid"
        )
    ]
    seeds = sorted(
        {
            int(r[0])
            for r in conn.execute(
                f"SELECT DISTINCT CAST(json_extract(r.tags_json, '$.seed') AS INTEGER) "
                f"FROM runs r WHERE ({where_sql}) AND json_extract(r.tags_json, '$.seed') IS NOT NULL"
            )
            if r[0] is not None
        }
    )
    return {
        "sources": sources,
        "statuses": statuses,
        "models": models,
        "conditions": conditions,
        "task_ids": task_ids,
        "seeds": seeds,
    }


def build_dashboard_overview(
    conn: sqlite3.Connection,
    *,
    price_table: dict[str, Any],
    include_dev: bool = False,
    source: str | None = None,
    status: str | None = None,
    model: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    condition: str | None = None,
    task_id: str | None = None,
    seed: int | None = None,
) -> dict[str, Any]:
    """Return aggregate stats, failure detectors, overlap flags, and Phase 5/6 charts with sample sizes (n)."""
    excl = not include_dev
    overlapped_runs, overlapped_steps = detect_ollama_overlaps(conn, exclude_dummy=excl, exclude_dev=excl)
    flt = dict(
        source=source,
        status=status,
        model=model,
        date_from=date_from,
        date_to=date_to,
        condition=condition,
        task_id=task_id,
        seed=seed,
    )

    model_stats = compute_model_stats(conn, exclude_dummy=excl, exclude_dev=excl, price_table=price_table, **flt)
    latency = compute_latency_stats(
        conn,
        exclude_dummy=excl,
        exclude_dev=excl,
        exclude_approval_wait=True,
        overlapped_run_ids=overlapped_runs,
        overlapped_step_ids=overlapped_steps,
        **flt,
    )
    latency_over_time = compute_latency_over_time(
        conn,
        exclude_dummy=excl,
        exclude_dev=excl,
        exclude_approval_wait=True,
        overlapped_run_ids=overlapped_runs,
        overlapped_step_ids=overlapped_steps,
        **flt,
    )
    tool_errors = compute_tool_error_rates(conn, exclude_dummy=excl, exclude_dev=excl, **flt)
    stuck = detect_stuck_loops(conn, exclude_dummy=excl, exclude_dev=excl, **flt)
    slow = detect_slow_steps(
        conn,
        exclude_dummy=excl,
        exclude_dev=excl,
        exclude_approval_wait=True,
        overlapped_run_ids=overlapped_runs,
        overlapped_step_ids=overlapped_steps,
        **flt,
    )
    failed = detect_failed_steps(conn, exclude_dummy=excl, exclude_dev=excl, **flt)
    max_iters = detect_max_iterations(conn, exclude_dummy=excl, exclude_dev=excl, **flt)

    where_sql, params = _build_run_filter_where(exclude_dummy=excl, exclude_dev=excl, **flt)
    status_rows = conn.execute(
        f"SELECT r.status, COUNT(*) FROM runs r WHERE {where_sql} GROUP BY r.status ORDER BY COUNT(*) DESC", params
    ).fetchall()
    outcomes = {r[0]: int(r[1]) for r in status_rows}

    all_filtered_runs = _query_runs_with_billed_tokens(
        conn, where_sql=where_sql, params=params, order_limit_sql="ORDER BY r.started_at ASC"
    )
    billed_points: list[dict[str, Any]] = []
    slowest_candidates: list[dict[str, Any]] = []
    expensive_candidates: list[dict[str, Any]] = []
    unreliable_runs_in_scope = 0

    for r in all_filtered_runs:
        is_unrel = r["id"] in overlapped_runs
        if is_unrel:
            unreliable_runs_in_scope += 1
        cost = estimate_cost(
            r["prompt_tokens"],
            r["completion_tokens"],
            model=r["model"],
            base_url=r["base_url"],
            price_table=price_table,
            cached_only=r["cached_only"],
        )
        if not r["cached_only"] and (
            r["prompt_tokens"] is not None or r["completion_tokens"] is not None or r["total_tokens"] is not None
        ):
            billed_points.append(
                {
                    "run_id": r["id"],
                    "label": (r["name"] or r["id"])[:24],
                    "started_at": r["started_at"],
                    "condition": r["condition"],
                    "prompt_tokens": int(r["prompt_tokens"] or 0),
                    "completion_tokens": int(r["completion_tokens"] or 0),
                    "total_tokens": int(r["total_tokens"] or 0),
                }
            )
        if r["effective_duration_ms"] is not None:
            slowest_candidates.append(
                {
                    "run_id": r["id"],
                    "name": r["name"],
                    "source": r["source"],
                    "condition": r["condition"],
                    "model": r["model"],
                    "status": r["status"],
                    "started_at": r["started_at"],
                    "duration_ms": r["effective_duration_ms"],
                    "raw_duration_ms": r["duration_ms"],
                    "excluded_wait_ms": r["excluded_wait_ms"],
                    "latency_unreliable": is_unrel,
                }
            )
        if cost["status"] == "estimated" and cost["cost_usd"] is not None:
            expensive_candidates.append(
                {
                    "run_id": r["id"],
                    "name": r["name"],
                    "source": r["source"],
                    "condition": r["condition"],
                    "model": r["model"],
                    "status": r["status"],
                    "started_at": r["started_at"],
                    "cost_usd": float(cost["cost_usd"]),
                    "cost_label": cost["label"],
                    "total_tokens": r["total_tokens"],
                }
            )

    slowest_runs = sorted(slowest_candidates, key=lambda x: (-x["duration_ms"], x["run_id"]))[:15]
    most_expensive_runs = sorted(
        expensive_candidates,
        key=lambda x: (-x["cost_usd"], -(x["total_tokens"] or 0), x["run_id"]),
    )[:15]
    tokens_shown = billed_points[-120:]

    overall = model_stats["overall"]
    all_zero_cost = overall["priced_runs_n"] > 0 and overall["estimated_cost_usd"] == 0.0
    cost_models = [
        {
            "model": m,
            "priced_runs_n": b["priced_runs_n"],
            "unpriced_runs": b["unpriced_runs"],
            "estimated_cost_usd": b["estimated_cost_usd"],
            "prompt_tokens": b["prompt_tokens"],
            "completion_tokens": b["completion_tokens"],
        }
        for m, b in model_stats["by_model"].items()
    ]

    return {
        "include_dev": include_dev,
        "filters": flt,
        "available_filters": _collect_available_filters(conn, exclude_dummy=excl, exclude_dev=excl),
        "stats": model_stats,
        "latency": latency,
        "outcomes": outcomes,
        "overlap": {
            "latency_unreliable": unreliable_runs_in_scope > 0 or latency["unreliable_count"] > 0,
            "unreliable_runs_n": unreliable_runs_in_scope,
            "unreliable_steps_n": latency["unreliable_count"],
        },
        "detectors": {
            "stuck_loops": stuck[:50],
            "slow_steps": slow[:50],
            "failed_steps": failed[:50],
            "max_iterations": max_iters[:50],
            "max_iterations_n": len(max_iters),
        },
        "tables": {
            "slowest_runs": slowest_runs,
            "most_expensive_runs": most_expensive_runs,
            "all_zero_cost": all_zero_cost,
        },
        "charts": {
            "latency_n": latency["count"],
            "latency_over_time": latency_over_time,
            "tokens_n": overall["token_runs_n"],
            "tokens_per_run": {
                "total_n": len(billed_points),
                "shown_n": len(tokens_shown),
                "cached_excluded_runs": overall["cached_only_runs"],
                "points": tokens_shown,
            },
            "cached_excluded_calls": overall["cached_calls"],
            "outcomes_n": overall["total_runs"],
            "error_rate_by_tool": tool_errors,
            "cost_n": overall["priced_runs_n"],
            "cost_by_model": {
                "n": overall["priced_runs_n"],
                "unpriced_n": overall["unpriced_runs"],
                "total_cost_usd": overall["estimated_cost_usd"],
                "all_zero": all_zero_cost,
                "models": cost_models,
            },
            "unpriced_n": overall["unpriced_runs"],
            "unrecorded_n": overall["unrecorded_token_runs"],
        },
    }
