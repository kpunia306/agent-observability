"""Idempotent JSONL log importer for Project 1 (cli-coding-agent) and Project 2 (invented-lang-bench)."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

from .sanitize import (
    compute_call_signature,
    load_or_create_hmac_key,
    redact_value,
    sanitize_for_storage,
    sanitize_text,
    sanitize_url,
)
from .store import apply_event, connect_sqlite, init_schema

_EXIT_CODE_RE = re.compile(r"^\[exit_code:\s*(-?\d+)\]")


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    try:
        raw = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _iso_or_none(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def _int_or_none(val: Any) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    return val


def _ms_from_sec(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    num = float(val)
    return round(num * 1000.0, 3) if num >= 0 else None


def _stable_id(prefix: str, parts: Any) -> str:
    blob = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(blob.encode("utf-8", errors="replace")).hexdigest()[:28]
    return f"{prefix}_{digest}"


def _json_dump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _clean_dict_for_storage(
    obj: dict[str, Any], *, store_content: bool, max_field_chars: int, content_keys: set[str] | frozenset[str] = frozenset()
) -> str:
    cleaned: dict[str, Any] = {}
    for k, v in obj.items():
        if not store_content and k in content_keys:
            cleaned[k] = "[CONTENT_OMITTED]"
        elif isinstance(v, str):
            cleaned[k] = sanitize_text(v, store_content=store_content or (k not in content_keys), max_field_chars=min(max_field_chars, 500))
        else:
            cleaned[k] = redact_value(v)
    return _json_dump(cleaned)


def _classify_p1_tool_result(name: str, result_txt: str) -> tuple[str, str | None, dict[str, Any]]:
    meta: dict[str, Any] = {}
    if result_txt.startswith("Tool call denied") or (
        result_txt.startswith("Error:") and "denied by user" in result_txt
    ):
        return "denied", result_txt[:300], meta
    if result_txt.startswith(("Error:", "Error running command:")):
        return "error", result_txt[:300], meta
    if name == "run_command":
        if m_rc := _EXIT_CODE_RE.match(result_txt):
            code = int(m_rc.group(1))
            meta["exit_code"] = code
            if code != 0:
                return "error", f"exit_code {code}", meta
    return "ok", None, meta


def _detect_row_kind(row: dict[str, Any]) -> str:
    if "task_id" in row and "passed" in row and "mode" in row:
        return "project2"
    if "task" in row and isinstance(row.get("tool_calls"), list) and "status" in row:
        return "project1"
    raise ValueError("unrecognized JSONL log row shape")


def _load_live_p1_index(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, name, model, status, started_at, iterations, tags_json "
        "FROM runs WHERE imported_from IS NULL AND source = 'cli-coding-agent'"
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        tags: dict[str, Any] = {}
        try:
            parsed = json.loads(r["tags_json"] or "{}")
            if isinstance(parsed, dict):
                tags = parsed
        except json.JSONDecodeError:
            pass
        out.append(
            {
                "id": r["id"],
                "name": r["name"],
                "model": r["model"],
                "status": r["status"],
                "ts": _parse_iso(r["started_at"]),
                "iterations": r["iterations"],
                "workspace": tags.get("workspace"),
            }
        )
    return out


def _matches_live_p1(row: dict[str, Any], existing_ids: set[str], live_runs: list[dict[str, Any]]) -> bool:
    obs_id = row.get("obs_run_id")
    if isinstance(obs_id, str) and obs_id and obs_id in existing_ids:
        return True
    row_ts = _parse_iso(row.get("timestamp"))
    if row_ts is None:
        return False
    row_model = row.get("model")
    row_status = str(row.get("status") or "")
    row_iters = _int_or_none(row.get("iterations"))
    row_ws = sanitize_text(str(row.get("workspace") or ""), store_content=True, max_field_chars=500)
    row_name = sanitize_text(str(row.get("task") or "")[:120], store_content=True, max_field_chars=500) or ""

    for live in live_runs:
        if live["model"] != row_model or live["ts"] is None:
            continue
        if abs((live["ts"] - row_ts).total_seconds()) > 5.0:
            continue
        if live["status"] not in (row_status, "running"):
            continue
        if live["iterations"] is not None and row_iters is not None and live["iterations"] != row_iters:
            continue
        live_ws = live.get("workspace")
        if live_ws == "[CONTENT_OMITTED]" or live["name"] == "[CONTENT_OMITTED]":
            return True
        if row_ws and live_ws and live_ws == row_ws:
            return True
        if row_name and live["name"] == row_name:
            return True
    return False


def _build_p1_events(
    row: dict[str, Any],
    *,
    run_id: str,
    imported_from: str,
    store_content: bool,
    max_field_chars: int,
    hmac_key: bytes,
) -> list[dict[str, Any]]:
    started_dt = _parse_iso(row.get("timestamp"))
    if started_dt is None:
        raise ValueError("Project 1 row missing valid ISO timestamp")
    dur_ms = _ms_from_sec(row.get("elapsed_sec"))
    ended_dt = (started_dt + timedelta(milliseconds=dur_ms)) if dur_ms is not None else None

    tok = row.get("tokens") if isinstance(row.get("tokens"), dict) else {}
    calls = _int_or_none(tok.get("calls"))
    if calls is not None and calls > 0:
        pt = _int_or_none(tok.get("api_prompt_total"))
        ct = _int_or_none(tok.get("api_completion_total"))
        tt = (pt + ct) if (pt is not None and ct is not None) else None
        tok_source = "api" if (pt is not None or ct is not None) else "not_recorded"
    else:
        pt = ct = tt = None
        tok_source = "not_recorded"

    status = str(row.get("status") or "error")
    errors_list = row.get("errors") if isinstance(row.get("errors"), list) else []
    top_err = (
        sanitize_text(str(errors_list[-1]), store_content=store_content, max_field_chars=max_field_chars)
        if errors_list
        else None
    )
    task_str = str(row.get("task") or "")
    run_name = sanitize_text(task_str[:500], store_content=store_content, max_field_chars=500) or ""
    tags = {"workspace": row.get("workspace", ""), "exit_code": row.get("exit_code")}
    tags_json = _clean_dict_for_storage(
        tags, store_content=store_content, max_field_chars=max_field_chars, content_keys={"workspace"}
    )

    events: list[dict[str, Any]] = [
        {
            "kind": "run_start",
            "payload": {
                "id": run_id,
                "source": "cli-coding-agent",
                "run_type": "agent",
                "name": run_name,
                "status": status,
                "model": row.get("model"),
                "base_url": sanitize_url(row.get("base_url"), store_content=store_content),
                "started_at": _iso_or_none(started_dt),
                "ended_at": _iso_or_none(ended_dt),
                "duration_ms": dur_ms,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": tt,
                "token_source": tok_source,
                "iterations": _int_or_none(row.get("iterations")),
                "dropped_events": 0,
                "tags_json": tags_json,
                "error": top_err,
                "imported_from": imported_from,
            },
        }
    ]

    for seq, tc in enumerate(row.get("tool_calls", []), start=1):
        if not isinstance(tc, dict):
            raise ValueError(f"tool_calls[{seq - 1}] must be an object")
        t_name = str(tc.get("name") or "<unknown>")
        raw_args = tc.get("arguments", "")
        raw_res = str(tc.get("result") or "")
        st_status, st_err, extra_meta = _classify_p1_tool_result(t_name, raw_res)
        redacted_in, storable_in = sanitize_for_storage(
            raw_args, store_content=store_content, max_field_chars=max_field_chars, compute_redacted=True
        )
        _, storable_out = sanitize_for_storage(
            raw_res, store_content=store_content, max_field_chars=max_field_chars, compute_redacted=False
        )
        clean_err = (
            sanitize_text(st_err, store_content=store_content, max_field_chars=max_field_chars)
            if st_err
            else None
        )
        step_meta = {"from_text": bool(tc.get("from_text", False)), **extra_meta}
        events.append(
            {
                "kind": "step",
                "payload": {
                    "id": f"{run_id}:step:{seq}",
                    "run_id": run_id,
                    "parent_step_id": None,
                    "seq": seq,
                    "iteration": _int_or_none(tc.get("step")),
                    "step_type": "tool",
                    "name": t_name,
                    "status": st_status,
                    "started_at": None,
                    "ended_at": None,
                    "duration_ms": None,
                    "model": None,
                    "prompt_tokens": None,
                    "completion_tokens": None,
                    "total_tokens": None,
                    "token_source": "not_recorded",
                    "cache_hit": 0,
                    "input_json": _json_dump(storable_in),
                    "output_json": _json_dump(storable_out),
                    "call_signature": compute_call_signature(t_name, redacted_in, hmac_key),
                    "meta_json": _json_dump(step_meta),
                    "error": clean_err,
                },
            }
        )

    exit_code = _int_or_none(row.get("exit_code"))
    events.append(
        {
            "kind": "score",
            "payload": {
                "id": f"{run_id}:score:exit_code",
                "run_id": run_id,
                "step_id": None,
                "name": "exit_code",
                "value": float(exit_code) if exit_code is not None else 1.0,
                "label": status,
                "comment": "Agent exit status only (NOT a task pass/fail judge).",
                "source": "importer",
                "created_at": _iso_or_none(ended_dt or started_dt),
            },
        }
    )
    return events


def _build_p2_events(
    row: dict[str, Any],
    *,
    run_id: str,
    imported_from: str,
    store_content: bool,
    max_field_chars: int,
    hmac_key: bytes,
) -> list[dict[str, Any]]:
    passed = row.get("passed")
    if not isinstance(passed, bool):
        raise ValueError("Project 2 row 'passed' must be boolean")

    ts_dt = _parse_iso(row.get("timestamp"))
    if ts_dt is None:
        raise ValueError("Project 2 row missing valid ISO timestamp")

    llm_ms = _ms_from_sec(row.get("llm_elapsed_sec"))
    eval_ms = _ms_from_sec(row.get("eval_elapsed_sec"))
    if llm_ms is not None and eval_ms is not None:
        total_ms = round(llm_ms + eval_ms, 3)
    else:
        total_ms = llm_ms if llm_ms is not None else eval_ms
    # grader.py records timestamp before trial start; phase5.run_dummy_trial records timestamp after eval ends.
    if str(row.get("mode") or "").lower() == "dummy" and total_ms is not None:
        ended_dt = ts_dt
        started_dt = ts_dt - timedelta(milliseconds=total_ms)
    else:
        started_dt = ts_dt
        ended_dt = (started_dt + timedelta(milliseconds=total_ms)) if total_ms is not None else None

    usage = row.get("usage") if isinstance(row.get("usage"), dict) else {}
    pt = _int_or_none(usage.get("prompt_tokens"))
    ct = _int_or_none(usage.get("completion_tokens"))
    tt = _int_or_none(usage.get("total_tokens"))
    if tt is None and pt is not None and ct is not None:
        tt = pt + ct
    tok_source = "api" if (pt is not None or ct is not None or tt is not None) else "not_recorded"

    error_type = str(row.get("error_type") or "").strip()
    finish_reason = str(row.get("finish_reason") or "").strip()
    cache_hit = 1 if row.get("cache_hit") else 0

    if passed:
        run_status = "completed"
    elif error_type == "timeout":
        run_status = "timeout"
    elif error_type == "api_error":
        run_status = "error"
    else:
        run_status = "failed"

    detail_raw = str(row.get("detail") or "")
    if passed:
        run_err = None
    elif not store_content:
        run_err = error_type or "failed"
    else:
        err_src = f"{error_type}: {detail_raw}".strip(": ") if (error_type or detail_raw) else "failed"
        run_err = sanitize_text(err_src, store_content=True, max_field_chars=max_field_chars)

    task_id = str(row.get("task_id") or "")
    tags = {
        "bench_run_id": row.get("run_id"),
        "condition": row.get("condition"),
        "mode": row.get("mode"),
        "task_id": task_id,
        "task_type": row.get("task_type"),
        "task_difficulty": row.get("task_difficulty"),
        "variant_difficulty": row.get("variant_difficulty"),
        "seed": row.get("seed"),
        "trial": row.get("trial"),
        "include_spec": row.get("include_spec"),
    }

    events: list[dict[str, Any]] = [
        {
            "kind": "run_start",
            "payload": {
                "id": run_id,
                "source": "invented-lang-bench",
                "run_type": "benchmark_trial",
                "name": task_id,
                "status": run_status,
                "model": row.get("model"),
                "base_url": sanitize_url(row.get("base_url"), store_content=store_content),
                "started_at": _iso_or_none(started_dt),
                "ended_at": _iso_or_none(ended_dt),
                "duration_ms": total_ms,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": tt,
                "token_source": tok_source,
                "iterations": None,
                "dropped_events": 0,
                "tags_json": _clean_dict_for_storage(tags, store_content=store_content, max_field_chars=max_field_chars),
                "error": run_err,
                "imported_from": imported_from,
            },
        }
    ]

    llm_prompt = row.get("prompt_messages") if row.get("prompt_messages") is not None else row.get("prompt", "")
    llm_in_redacted, llm_in_storable = sanitize_for_storage(
        llm_prompt, store_content=store_content, max_field_chars=max_field_chars, compute_redacted=True
    )
    _, llm_out_storable = sanitize_for_storage(
        row.get("raw_reply") or "", store_content=store_content, max_field_chars=max_field_chars, compute_redacted=False
    )
    if cache_hit:
        llm_status = "cache_hit"
    elif error_type == "api_error" or finish_reason == "error":
        llm_status = "error"
    else:
        llm_status = "ok"

    llm_ended = (started_dt + timedelta(milliseconds=llm_ms)) if llm_ms is not None else None
    llm_meta = {
        "finish_reason": finish_reason or None,
        "temperature": row.get("temperature"),
        "max_tokens": _int_or_none(row.get("max_tokens")),
        "cache_hit": bool(cache_hit),
    }
    events.append(
        {
            "kind": "step",
            "payload": {
                "id": f"{run_id}:step:1",
                "run_id": run_id,
                "parent_step_id": None,
                "seq": 1,
                "iteration": None,
                "step_type": "llm",
                "name": "chat.completions",
                "status": llm_status,
                "started_at": _iso_or_none(started_dt),
                "ended_at": _iso_or_none(llm_ended),
                "duration_ms": llm_ms,
                "model": row.get("model"),
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": tt,
                "token_source": tok_source,
                "cache_hit": cache_hit,
                "input_json": _json_dump(llm_in_storable),
                "output_json": _json_dump(llm_out_storable),
                "call_signature": compute_call_signature("chat.completions", llm_in_redacted, hmac_key),
                "meta_json": _json_dump(llm_meta),
                "error": run_err if llm_status == "error" else None,
            },
        }
    )

    eval_code = row.get("extracted_code") or ""
    eval_in_redacted, eval_in_storable = sanitize_for_storage(
        eval_code, store_content=store_content, max_field_chars=max_field_chars, compute_redacted=True
    )
    eval_out_payload = {
        "passed": passed,
        "passed_cases": _int_or_none(row.get("passed_cases")),
        "total_cases": _int_or_none(row.get("total_cases")),
        "error_type": error_type or None,
        "detail": detail_raw or None,
    }
    _, eval_out_storable = sanitize_for_storage(
        eval_out_payload, store_content=store_content, max_field_chars=max_field_chars, compute_redacted=False
    )
    if passed:
        eval_status = "ok"
    elif error_type == "timeout":
        eval_status = "timeout"
    elif error_type == "approval_denied":
        eval_status = "denied"
    else:
        eval_status = "error"
    eval_started = llm_ended or started_dt
    eval_ended = (eval_started + timedelta(milliseconds=eval_ms)) if eval_ms is not None else None
    eval_meta = {
        "mode": row.get("mode"),
        "max_steps": _int_or_none(row.get("max_steps")),
        "total_steps": _int_or_none(row.get("total_steps")),
        "includes_approval_wait": row.get("mode") == "python",
    }
    events.append(
        {
            "kind": "step",
            "payload": {
                "id": f"{run_id}:step:2",
                "run_id": run_id,
                "parent_step_id": None,
                "seq": 2,
                "iteration": None,
                "step_type": "eval",
                "name": "evaluate_solution",
                "status": eval_status,
                "started_at": _iso_or_none(eval_started),
                "ended_at": _iso_or_none(eval_ended),
                "duration_ms": eval_ms,
                "model": None,
                "prompt_tokens": None,
                "completion_tokens": None,
                "total_tokens": None,
                "token_source": "not_recorded",
                "cache_hit": 0,
                "input_json": _json_dump(eval_in_storable),
                "output_json": _json_dump(eval_out_storable),
                "call_signature": compute_call_signature("evaluate_solution", eval_in_redacted, hmac_key),
                "meta_json": _json_dump(eval_meta),
                "error": None if passed else run_err,
            },
        }
    )

    score_comment = (
        sanitize_text(detail_raw, store_content=store_content, max_field_chars=500)
        if (detail_raw and store_content)
        else None
    )
    score_ts = _iso_or_none(ended_dt or started_dt)
    events.append(
        {
            "kind": "score",
            "payload": {
                "id": f"{run_id}:score:eval_pass",
                "run_id": run_id,
                "step_id": None,
                "name": "eval_pass",
                "value": 1.0 if passed else 0.0,
                "label": error_type or ("passed" if passed else "failed"),
                "comment": score_comment,
                "source": "importer",
                "created_at": score_ts,
            },
        }
    )
    total_cases = _int_or_none(row.get("total_cases"))
    passed_cases = _int_or_none(row.get("passed_cases"))
    if total_cases is not None and total_cases > 0 and passed_cases is not None:
        events.append(
            {
                "kind": "score",
                "payload": {
                    "id": f"{run_id}:score:cases_ratio",
                    "run_id": run_id,
                    "step_id": None,
                    "name": "cases_ratio",
                    "value": round(passed_cases / total_cases, 6),
                    "label": f"{passed_cases}/{total_cases}",
                    "comment": None,
                    "source": "importer",
                    "created_at": score_ts,
                },
            }
        )
    return events


def _fingerprint_row(kind: str, row: dict[str, Any]) -> str:
    if kind == "project1":
        parts = [
            "cli-coding-agent",
            row.get("timestamp"),
            row.get("model"),
            row.get("workspace"),
            row.get("task"),
            row.get("iterations"),
            row.get("status"),
            row.get("elapsed_sec"),
        ]
    else:
        parts = [
            "invented-lang-bench",
            row.get("run_id"),
            row.get("condition"),
            row.get("task_id"),
            row.get("trial"),
            row.get("seed"),
            row.get("variant_difficulty"),
            row.get("timestamp"),
        ]
    return _stable_id("imp", parts)


def import_jsonl(
    db_path: Path | str,
    jsonl_path: Path | str,
    *,
    store_content: bool = True,
    max_field_chars: int = 16_000,
    hmac_key_path: Path | str | None = None,
) -> dict[str, Any]:
    """Import one Project 1 or Project 2 JSONL log file into SQLite idempotently."""
    dbp = Path(db_path)
    srcp = Path(jsonl_path)
    keyp = Path(hmac_key_path) if hmac_key_path is not None else (dbp.parent / ".agent_obs_hmac.key")
    hmac_key = load_or_create_hmac_key(keyp)

    conn = connect_sqlite(dbp)
    imported = 0
    skipped = 0
    failed = 0
    errors: list[str] = []
    try:
        init_schema(conn)
        existing_ids = {r[0] for r in conn.execute("SELECT id FROM runs")}
        live_p1_runs = _load_live_p1_index(conn)

        conn.execute("BEGIN")
        with srcp.open("r", encoding="utf-8", errors="replace") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                if not raw_line.strip():
                    continue
                try:
                    row = json.loads(raw_line)
                    if not isinstance(row, dict):
                        raise ValueError("JSONL row must be a JSON object")
                    kind = _detect_row_kind(row)
                    imp_id = _fingerprint_row(kind, row)
                except Exception as exc:
                    failed += 1
                    if len(errors) < 50:
                        errors.append(f"{srcp.name}:{lineno}: {exc}")
                    continue

                obs_id = row.get("obs_run_id")
                if imp_id in existing_ids or (isinstance(obs_id, str) and obs_id and obs_id in existing_ids):
                    skipped += 1
                    continue
                if kind == "project1" and _matches_live_p1(row, existing_ids, live_p1_runs):
                    skipped += 1
                    continue

                imported_from = f"{srcp.name}#{lineno}"
                conn.execute("SAVEPOINT imp_row")
                try:
                    if kind == "project1":
                        events = _build_p1_events(
                            row,
                            run_id=imp_id,
                            imported_from=imported_from,
                            store_content=store_content,
                            max_field_chars=max_field_chars,
                            hmac_key=hmac_key,
                        )
                    else:
                        events = _build_p2_events(
                            row,
                            run_id=imp_id,
                            imported_from=imported_from,
                            store_content=store_content,
                            max_field_chars=max_field_chars,
                            hmac_key=hmac_key,
                        )
                    for ev in events:
                        apply_event(conn, ev)
                    conn.execute("RELEASE SAVEPOINT imp_row")
                    existing_ids.add(imp_id)
                    imported += 1
                except Exception as exc:
                    conn.execute("ROLLBACK TO SAVEPOINT imp_row")
                    conn.execute("RELEASE SAVEPOINT imp_row")
                    failed += 1
                    if len(errors) < 50:
                        errors.append(f"{srcp.name}:{lineno}: {exc}")
        conn.commit()
    except BaseException:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        conn.close()

    return {
        "path": str(srcp),
        "imported": imported,
        "skipped": skipped,
        "failed": failed,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Import Project 1 or Project 2 JSONL logs into agent_obs SQLite.")
    parser.add_argument("files", nargs="+", help="One or more JSONL log files to import.")
    parser.add_argument("--db", required=True, help="Target SQLite database path.")
    parser.add_argument("--no-content", action="store_true", help="Omit prompt/reply/code text payloads on import.")
    args = parser.parse_args(argv)

    total = {"imported": 0, "skipped": 0, "failed": 0}
    for f in args.files:
        res = import_jsonl(args.db, f, store_content=not args.no_content)
        total["imported"] += res["imported"]
        total["skipped"] += res["skipped"]
        total["failed"] += res["failed"]
        print(f"{f}: imported={res['imported']} skipped={res['skipped']} failed={res['failed']}")
        for err in res["errors"][:5]:
            print(f"  error: {err}")
    print(f"TOTAL: imported={total['imported']} skipped={total['skipped']} failed={total['failed']}")
    return 0 if total["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
