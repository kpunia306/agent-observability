"""Fail-safe observability SDK: runs, nested steps, httpx client wrapper, and scores."""

import atexit
import contextvars
from dataclasses import dataclass
from datetime import datetime, timezone
import functools
import json
import math
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Callable
import uuid

from .sanitize import (
    CONTENT_OMITTED,
    DEFAULT_MAX_FIELD_CHARS,
    compute_call_signature,
    load_or_create_hmac_key,
    redact_string,
    sanitize_for_storage,
    sanitize_text,
    sanitize_url,
)
from .store import BackgroundWriter


@dataclass
class ObsConfig:
    """Configuration for the local agent observability SDK."""

    db_path: Path = Path("agent_obs.db")
    enabled: bool = True
    store_content: bool = True
    max_field_chars: int = DEFAULT_MAX_FIELD_CHARS
    queue_size: int = 1000
    flush_timeout: float = 2.0
    hmac_key_path: Path | None = None

    def resolved_hmac_key_path(self) -> Path:
        if self.hmac_key_path is not None:
            return Path(self.hmac_key_path)
        return Path(self.db_path).parent / ".agent_obs_hmac.key"


_CURRENT_RUN: contextvars.ContextVar["RunHandle | None"] = contextvars.ContextVar(
    "agent_obs_current_run", default=None
)
_CURRENT_STEP_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agent_obs_current_step_id", default=None
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _valid_int(val: Any) -> int | None:
    return val if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else None


def _encode_field(val: Any) -> str | None:
    if val is None or isinstance(val, str):
        return val
    return json.dumps(val, ensure_ascii=False, default=str)


_HTTP_STATUS_ERR_RE = re.compile(r"^(HTTP \d{3})\b")
_SAFE_META_NUM_KEYS = frozenset({"temperature", "max_tokens", "seed", "http_status", "parent_dropped"})
_SAFE_ENUM_STRINGS = frozenset(
    {"stop", "length", "tool_calls", "function_call", "content_filter", "char_div_4", "ok", "error"}
)
_SAFE_SCORE_LABELS = frozenset(
    {"pass", "fail", "ok", "error", "timeout", "lost", "unverified", "api_error", "skipped"}
)


def _approx_json_chars(obj: Any) -> int:
    """Fast length estimate for token char/4 fallback without copying huge strings."""
    if obj is None:
        return 4
    if isinstance(obj, str):
        return len(obj) + 2
    if isinstance(obj, bool):
        return 4 if obj else 5
    if isinstance(obj, (int, float)):
        return len(str(obj))
    if isinstance(obj, dict):
        return 2 + sum(len(str(k)) + 4 + _approx_json_chars(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return 2 + sum(2 + _approx_json_chars(x) for x in obj)
    return len(str(obj)) + 2


def _sanitize_error_for_storage(
    err_msg: str | None,
    *,
    exc_type: Any,
    explicit_err: str | None,
    store_content: bool,
    max_field_chars: int,
) -> str | None:
    if err_msg is None:
        return None
    if store_content:
        return sanitize_text(err_msg, store_content=True, max_field_chars=max_field_chars)
    if exc_type is not None and explicit_err is None:
        return f"{exc_type.__name__}: {CONTENT_OMITTED}"
    http_m = _HTTP_STATUS_ERR_RE.match(err_msg)
    if http_m is not None:
        return f"{http_m.group(1)}: {CONTENT_OMITTED}"
    return CONTENT_OMITTED


def _sanitize_meta_for_storage(
    meta: dict[str, Any], *, store_content: bool, max_field_chars: int
) -> Any:
    if store_content:
        _, storable = sanitize_for_storage(meta, store_content=True, max_field_chars=max_field_chars)
        return storable
    if not meta:
        return {}
    safe: dict[str, Any] = {}
    has_omitted = False
    for k, v in meta.items():
        if k in _SAFE_META_NUM_KEYS and (v is None or isinstance(v, (int, float, bool))):
            safe[k] = v
        elif k in {"finish_reason", "token_estimate_method"} and (
            v is None or (isinstance(v, str) and v in _SAFE_ENUM_STRINGS)
        ):
            safe[k] = v
        else:
            has_omitted = True
    if has_omitted:
        safe["_omitted"] = CONTENT_OMITTED
    return safe


def _sanitize_tags_for_storage(
    tags: dict[str, Any], *, store_content: bool, max_field_chars: int
) -> str:
    if store_content:
        _, safe_tags = sanitize_for_storage(tags, store_content=True, max_field_chars=max_field_chars)
        return _encode_field(safe_tags) or "{}"
    if not tags:
        return "{}"
    return json.dumps({"_omitted": CONTENT_OMITTED})


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    return default if raw is None else raw.strip().lower() not in {"0", "false", "no", "off", ""}


def _parse_num_env(name: str, default: Any, caster: Callable[[str], Any], minimum: float) -> Any:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = caster(raw.strip())
        if math.isfinite(val) and val >= minimum:
            return val
    except (ValueError, TypeError, OverflowError):
        pass
    print(f"[agent_obs] ignoring invalid env {name}={raw!r}; using {default}", file=sys.stderr, flush=True)
    return default


class StepHandle:
    """Context manager recording timing, status, token usage, nesting, and content."""

    def __init__(
        self,
        run: "RunHandle",
        step_type: str,
        name: str,
        *,
        input: Any = None,
        model: str | None = None,
        iteration: int | None = None,
        meta: dict[str, Any] | None = None,
        enabled: bool = True,
    ) -> None:
        self._run = run
        self._enabled = enabled
        self.step_id = uuid.uuid4().hex if enabled else ""
        parent_id = _CURRENT_STEP_ID.get() if enabled else None
        if enabled and parent_id and run._is_step_dropped(parent_id):
            self.parent_step_id = None
            self._meta: dict[str, Any] = {**(meta or {}), "parent_dropped": True}
        else:
            self.parent_step_id = parent_id
            self._meta = dict(meta) if meta else {}
        self.seq = run._next_seq() if enabled else 0
        self.step_type = step_type
        self.name = name
        self.iteration = iteration
        self.model = model
        self._input = input
        self._output: Any = None
        self._status = "ok"
        self._explicit_status = False
        self._error: str | None = None
        self._prompt_tokens: int | None = None
        self._completion_tokens: int | None = None
        self._total_tokens: int | None = None
        self._token_source = "not_recorded"
        self._cache_hit = 0
        self._start_enqueued = False
        self._started_at = _utc_now_iso() if enabled else ""
        self._t0 = time.monotonic() if enabled else 0.0
        self._ctx_token: contextvars.Token[str | None] | None = None

    def set_input(self, data: Any) -> None:
        self._input = data

    def set_output(self, data: Any) -> None:
        self._output = data

    def set_tokens(
        self,
        *,
        prompt: int | None = None,
        completion: int | None = None,
        total: int | None = None,
        source: str = "api",
    ) -> None:
        p, c, t = _valid_int(prompt), _valid_int(completion), _valid_int(total)
        if t is None and p is not None and c is not None:
            t = p + c
        self._prompt_tokens, self._completion_tokens, self._total_tokens = p, c, t
        if p is not None or c is not None or t is not None:
            self._token_source = source if source in {"api", "estimated"} else "estimated"
        else:
            self._token_source = "not_recorded"

    def set_status(self, status: str, error: str | None = None) -> None:
        self._status = status
        self._explicit_status = True
        if error is not None:
            self._error = str(error)

    def set_cache_hit(self, hit: bool = True) -> None:
        self._cache_hit = 1 if hit else 0
        if hit and not self._explicit_status:
            self._status = "cache_hit"

    def set_meta(self, meta: dict[str, Any]) -> None:
        self._meta.update(meta)

    def __enter__(self) -> "StepHandle":
        if not self._enabled:
            return self
        self._ctx_token = _CURRENT_STEP_ID.set(self.step_id)
        try:
            start_payload = {
                "id": self.step_id,
                "run_id": self._run.run_id,
                "parent_step_id": self.parent_step_id,
                "seq": self.seq,
                "iteration": self.iteration,
                "step_type": self.step_type,
                "name": self.name,
                "status": "running",
                "started_at": self._started_at,
                "model": self.model,
            }
            self._start_enqueued = self._run._enqueue_step("step_start", start_payload)
            if not self._start_enqueued:
                self._run._mark_step_dropped(self.step_id)
        except Exception as exc:
            self._run._observer._record_sdk_error("step.__enter__", exc)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        if self._ctx_token is not None:
            _CURRENT_STEP_ID.reset(self._ctx_token)
            self._ctx_token = None
        if not self._enabled:
            return False
        try:
            self._run._record_step_tokens(
                self._prompt_tokens, self._completion_tokens, self._total_tokens, self._token_source
            )
            if not self._start_enqueued:
                return False

            ended_at = _utc_now_iso()
            duration_ms = round((time.monotonic() - self._t0) * 1000.0, 3)
            status = self._status if (exc_type is None or self._explicit_status) else "error"
            err_msg = self._error if (self._error is not None or exc_type is None) else f"{exc_type.__name__}: {exc_val}"

            cfg = self._run._observer.config
            hmac_key = self._run._observer._get_hmac_key()
            redacted_in, storable_in = sanitize_for_storage(
                self._input, store_content=cfg.store_content, max_field_chars=cfg.max_field_chars
            )
            if cfg.store_content:
                _, storable_out = sanitize_for_storage(
                    self._output, store_content=True, max_field_chars=cfg.max_field_chars
                )
            else:
                storable_out = CONTENT_OMITTED
            storable_meta = _sanitize_meta_for_storage(
                self._meta, store_content=cfg.store_content, max_field_chars=cfg.max_field_chars
            )
            call_sig = (
                None
                if self.step_type == "iteration"
                else compute_call_signature(self.name, redacted_in, hmac_key)
            )
            clean_err = _sanitize_error_for_storage(
                err_msg,
                exc_type=exc_type,
                explicit_err=self._error,
                store_content=cfg.store_content,
                max_field_chars=cfg.max_field_chars,
            )

            ok = self._run._enqueue_step(
                "step_end",
                {
                    "id": self.step_id,
                    "run_id": self._run.run_id,
                    "status": status,
                    "ended_at": ended_at,
                    "duration_ms": duration_ms,
                    "prompt_tokens": self._prompt_tokens,
                    "completion_tokens": self._completion_tokens,
                    "total_tokens": self._total_tokens,
                    "token_source": self._token_source,
                    "cache_hit": self._cache_hit,
                    "input_json": _encode_field(storable_in),
                    "output_json": _encode_field(storable_out),
                    "call_signature": call_sig,
                    "meta_json": _encode_field(storable_meta) or "{}",
                    "error": clean_err,
                },
            )
            if not ok:
                self._run._mark_step_dropped(self.step_id)
        except Exception as exc:
            self._run._observer._record_sdk_error("step.__exit__", exc)
        return False


class RunHandle:
    """Context manager representing one top-level agent or benchmark execution."""

    def __init__(
        self,
        observer: "AgentObserver",
        source: str,
        *,
        run_type: str = "agent",
        name: str = "",
        model: str | None = None,
        base_url: str | None = None,
        tags: dict[str, Any] | None = None,
        run_id: str | None = None,
        enabled: bool = True,
    ) -> None:
        self._observer = observer
        self._enabled = enabled
        self.run_id = (run_id or uuid.uuid4().hex) if enabled else ""
        self.source = source
        self.run_type = run_type
        self.name = name
        self.model = model
        self.base_url = redact_string(str(base_url)) if (enabled and base_url is not None) else None
        self._tags = tags or {}
        self._lock = threading.Lock()
        self._seq = 0
        self._iterations: int | None = None
        self._explicit_status: str | None = None
        self._explicit_error: str | None = None
        self._prompt_sum = self._completion_sum = self._total_sum = 0
        self._has_prompt = self._has_completion = self._has_total = False
        self._seen_api = self._seen_est = False
        self._dropped_step_ids: set[str] = set()
        self._started_at = _utc_now_iso() if enabled else ""
        self._t0 = time.monotonic() if enabled else 0.0
        self._ctx_token: contextvars.Token[RunHandle | None] | None = None

    def _next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def _mark_step_dropped(self, step_id: str) -> None:
        if step_id:
            with self._lock:
                self._dropped_step_ids.add(step_id)

    def _is_step_dropped(self, step_id: str) -> bool:
        with self._lock:
            return step_id in self._dropped_step_ids

    def _record_step_tokens(
        self, prompt: int | None, completion: int | None, total: int | None, source: str
    ) -> None:
        if prompt is None and completion is None and total is None:
            return
        with self._lock:
            if prompt is not None:
                self._prompt_sum += prompt
                self._has_prompt = True
            if completion is not None:
                self._completion_sum += completion
                self._has_completion = True
            if total is not None:
                self._total_sum += total
                self._has_total = True
            if source == "api":
                self._seen_api = True
            elif source == "estimated":
                self._seen_est = True

    def _enqueue_step(self, kind: str, payload: dict[str, Any]) -> bool:
        return self._observer._enqueue(kind, payload)

    def set_status(self, status: str, error: str | None = None) -> None:
        self._explicit_status = status
        if error is not None:
            self._explicit_error = str(error)

    def set_iterations(self, count: int) -> None:
        self._iterations = count

    def step(
        self,
        step_type: str,
        name: str,
        *,
        input: Any = None,
        model: str | None = None,
        iteration: int | None = None,
        meta: dict[str, Any] | None = None,
    ) -> StepHandle:
        return StepHandle(
            self,
            step_type,
            name,
            input=input,
            model=model,
            iteration=iteration,
            meta=meta,
            enabled=self._enabled,
        )

    def wrap_client(self, client: Any) -> Any:
        return self._observer.wrap_client(client)

    def score(
        self,
        name: str,
        value: float | None = None,
        *,
        label: str | None = None,
        comment: str | None = None,
        step_id: str | None = None,
        source: str = "sdk",
    ) -> None:
        if not self._enabled:
            return
        try:
            cfg = self._observer.config
            clean_comment = sanitize_text(
                comment, store_content=cfg.store_content, max_field_chars=cfg.max_field_chars
            )
            safe_label = (
                label
                if cfg.store_content or label is None or label in _SAFE_SCORE_LABELS
                else CONTENT_OMITTED
            )
            self._enqueue_step(
                "score",
                {
                    "id": uuid.uuid4().hex,
                    "run_id": self.run_id,
                    "step_id": step_id,
                    "name": name,
                    "value": value,
                    "label": safe_label,
                    "comment": clean_comment,
                    "source": source,
                    "created_at": _utc_now_iso(),
                },
            )
        except Exception as exc:
            self._observer._record_sdk_error("score", exc)

    def flush(self, timeout: float | None = None, *, max_lock_wait: float | None = None) -> bool:
        return self._observer.flush(timeout=timeout, max_lock_wait=max_lock_wait) if self._enabled else True

    def __enter__(self) -> "RunHandle":
        self._ctx_token = _CURRENT_RUN.set(self)
        if not self._enabled:
            return self
        try:
            cfg = self._observer.config
            tags_json = _sanitize_tags_for_storage(
                self._tags, store_content=cfg.store_content, max_field_chars=cfg.max_field_chars
            )
            clean_name = (
                sanitize_text(self.name, store_content=cfg.store_content, max_field_chars=500)
                if self.name
                else ""
            )
            clean_base_url = sanitize_url(self.base_url, store_content=cfg.store_content)
            self._observer._enqueue(
                "run_start",
                {
                    "id": self.run_id,
                    "source": self.source,
                    "run_type": self.run_type,
                    "name": clean_name or "",
                    "status": "running",
                    "model": self.model,
                    "base_url": clean_base_url,
                    "started_at": self._started_at,
                    "ended_at": None,
                    "duration_ms": None,
                    "prompt_tokens": None,
                    "completion_tokens": None,
                    "total_tokens": None,
                    "token_source": "not_recorded",
                    "iterations": self._iterations,
                    "dropped_events": 0,
                    "tags_json": tags_json,
                    "error": None,
                    "imported_from": None,
                },
            )
        except Exception as exc:
            self._observer._record_sdk_error("start_run.__enter__", exc)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        if self._ctx_token is not None:
            _CURRENT_RUN.reset(self._ctx_token)
            self._ctx_token = None
        if not self._enabled:
            return False
        try:
            ended_at = _utc_now_iso()
            duration_ms = round((time.monotonic() - self._t0) * 1000.0, 3)
            if self._explicit_status is not None:
                status = self._explicit_status
            elif exc_type is KeyboardInterrupt:
                status = "interrupted"
            else:
                status = "error" if exc_type is not None else "completed"

            cfg = self._observer.config
            err_text = self._explicit_error if (self._explicit_error is not None or exc_type is None) else f"{exc_type.__name__}: {exc_val}"
            clean_err = _sanitize_error_for_storage(
                err_text,
                exc_type=exc_type,
                explicit_err=self._explicit_error,
                store_content=cfg.store_content,
                max_field_chars=cfg.max_field_chars,
            )

            with self._lock:
                p_tok = self._prompt_sum if self._has_prompt else None
                c_tok = self._completion_sum if self._has_completion else None
                t_tok = self._total_sum if self._has_total else (
                    (p_tok + c_tok) if (p_tok is not None and c_tok is not None) else None
                )
                if self._seen_api and self._seen_est:
                    tok_src = "mixed"
                elif self._seen_api:
                    tok_src = "api"
                elif self._seen_est:
                    tok_src = "estimated"
                else:
                    tok_src = "not_recorded"
                dropped = len(self._dropped_step_ids)

            self._observer._enqueue(
                "run_end",
                {
                    "id": self.run_id,
                    "status": status,
                    "ended_at": ended_at,
                    "duration_ms": duration_ms,
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": t_tok,
                    "token_source": tok_src,
                    "iterations": self._iterations,
                    "dropped_events": dropped,
                    "error": clean_err,
                },
            )
            self._observer.flush(
                timeout=cfg.flush_timeout, max_lock_wait=min(cfg.flush_timeout, 0.45)
            )
        except Exception as exc:
            self._observer._record_sdk_error("start_run.__exit__", exc)
        return False


class TracedHTTPClient:
    """Duck-typed wrapper around httpx.Client that records OpenAI chat completion steps."""

    def __init__(self, client: Any, observer: "AgentObserver") -> None:
        self._client = client
        self._observer = observer

    def __enter__(self) -> "TracedHTTPClient":
        if hasattr(self._client, "__enter__"):
            self._client.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        return self._client.__exit__(exc_type, exc_val, exc_tb) if hasattr(self._client, "__exit__") else False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    def post(self, url: Any, *args: Any, **kwargs: Any) -> Any:
        run = _CURRENT_RUN.get()
        if run is None or not run._enabled or not self._observer.config.enabled:
            return self._client.post(url, *args, **kwargs)
        url_str, payload = str(url), kwargs.get("json")
        if "/chat/completions" not in url_str and not (isinstance(payload, dict) and "messages" in payload):
            return self._client.post(url, *args, **kwargs)

        model = payload.get("model") if isinstance(payload, dict) else None
        req_in: dict[str, Any] = {
            "url": sanitize_url(url_str, store_content=self._observer.config.store_content)
        }
        meta: dict[str, Any] = {}
        if isinstance(payload, dict):
            if "messages" in payload:
                req_in["messages"] = payload["messages"]
            if "tools" in payload:
                req_in["tools_count"] = len(payload["tools"]) if isinstance(payload["tools"], list) else 1
            for k in ("temperature", "max_tokens", "seed"):
                if k in payload:
                    meta[k] = payload[k]

        with run.step("llm", "chat.completions", input=req_in, model=model, meta=meta) as st:
            resp = self._client.post(url, *args, **kwargs)
            self._extract_response(st, payload, resp)
            return resp

    def _extract_response(self, st: StepHandle, req_payload: Any, resp: Any) -> None:
        try:
            code = getattr(resp, "status_code", None)
            if isinstance(code, int):
                st.set_meta({"http_status": code})
                if code >= 400:
                    if self._observer.config.store_content:
                        err = str(getattr(resp, "text", "") or "").strip()[:500]
                        st.set_status("error", error=f"HTTP {code}: {err}" if err else f"HTTP {code}")
                    else:
                        st.set_status("error", error=f"HTTP {code}: {CONTENT_OMITTED}")
                    return

            data = resp.json() if hasattr(resp, "json") else None
            if not isinstance(data, dict):
                return
            choices = data.get("choices")
            first = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
            msg = first.get("message") if isinstance(first, dict) else None
            if isinstance(first, dict) and "finish_reason" in first:
                st.set_meta({"finish_reason": first.get("finish_reason")})
            st.set_output(msg if isinstance(msg, dict) else data)

            usage = data.get("usage")
            if isinstance(usage, dict):
                p, c, t = _valid_int(usage.get("prompt_tokens")), _valid_int(usage.get("completion_tokens")), _valid_int(usage.get("total_tokens"))
                if p is not None or c is not None or t is not None:
                    st.set_tokens(prompt=p, completion=c, total=t, source="api")
                    return

            req_len = _approx_json_chars(req_payload or {})
            out_len = _approx_json_chars(msg if msg is not None else data)
            est_p = max(1, req_len // 4) if req_len else None
            est_c = max(0, out_len // 4)
            st.set_tokens(
                prompt=est_p,
                completion=est_c,
                total=(est_p + est_c) if est_p is not None else est_c,
                source="estimated",
            )
            st.set_meta({"token_estimate_method": "char_div_4"})
        except Exception as exc:
            self._observer._record_sdk_error("wrap_client._extract_response", exc)


class AgentObserver:
    """Coordinator holding configuration, HMAC key, and lazy BackgroundWriter."""

    def __init__(self, config: ObsConfig | None = None) -> None:
        self.config = config or ObsConfig()
        self._lock = threading.Lock()
        self._writer: BackgroundWriter | None = None
        self._hmac_key: bytes | None = None
        self._last_stats: dict[str, Any] | None = None
        self._sdk_errors = 0

    def configure(
        self,
        *,
        db_path: Path | str | None = None,
        enabled: bool | None = None,
        store_content: bool | None = None,
        max_field_chars: int | None = None,
        queue_size: int | None = None,
        flush_timeout: float | None = None,
        hmac_key_path: Path | str | None = None,
    ) -> ObsConfig:
        with self._lock:
            old_writer, self._writer, self._hmac_key, self._last_stats = (
                self._writer,
                None,
                None,
                None,
            )
            if db_path is not None:
                self.config.db_path = Path(db_path)
            if enabled is not None:
                self.config.enabled = bool(enabled)
            if store_content is not None:
                self.config.store_content = bool(store_content)
            if max_field_chars is not None:
                self.config.max_field_chars = max(40, int(max_field_chars))
            if queue_size is not None:
                self.config.queue_size = max(1, int(queue_size))
            if flush_timeout is not None:
                self.config.flush_timeout = max(0.05, float(flush_timeout))
            if hmac_key_path is not None:
                self.config.hmac_key_path = Path(hmac_key_path)
        if old_writer is not None:
            old_writer.close(timeout=self.config.flush_timeout)
        return self.config

    def configure_from_env(self) -> ObsConfig:
        """Configure observer from OBS_* env vars; never raises on bad values."""
        try:
            return self.configure(
                db_path=os.getenv("OBS_DB_PATH") or "agent_obs.db",
                enabled=_parse_bool_env("OBS_ENABLED", True),
                store_content=_parse_bool_env("OBS_STORE_CONTENT", True),
                max_field_chars=_parse_num_env("OBS_MAX_FIELD_CHARS", DEFAULT_MAX_FIELD_CHARS, int, 40),
                queue_size=_parse_num_env("OBS_QUEUE_SIZE", 1000, int, 1),
                flush_timeout=_parse_num_env("OBS_FLUSH_TIMEOUT", 2.0, float, 0.05),
                hmac_key_path=os.getenv("OBS_HMAC_KEY_PATH") or None,
            )
        except Exception as exc:
            self._record_sdk_error("configure_from_env", exc)
            return self.config

    def _get_hmac_key(self) -> bytes:
        with self._lock:
            if self._hmac_key is None:
                path = self.config.resolved_hmac_key_path() if self.config.enabled else None
                self._hmac_key = load_or_create_hmac_key(path)
            return self._hmac_key

    def _get_writer(self) -> BackgroundWriter | None:
        if not self.config.enabled:
            return None
        with self._lock:
            if self._writer is None:
                self._writer = BackgroundWriter(self.config.db_path, queue_size=self.config.queue_size)
            return self._writer

    def _enqueue(self, kind: str, payload: dict[str, Any]) -> bool:
        writer = self._get_writer()
        return False if writer is None else writer.enqueue(kind, payload)

    def _record_sdk_error(self, where: str, exc: BaseException) -> None:
        with self._lock:
            self._sdk_errors += 1
            count = self._sdk_errors
        if count <= 3:
            print(f"[agent_obs] non-fatal sdk error in {where}: {exc}", file=sys.stderr, flush=True)

    def start_run(
        self,
        source: str,
        *,
        run_type: str = "agent",
        name: str = "",
        model: str | None = None,
        base_url: str | None = None,
        tags: dict[str, Any] | None = None,
        run_id: str | None = None,
    ) -> RunHandle:
        return RunHandle(
            self,
            source,
            run_type=run_type,
            name=name,
            model=model,
            base_url=base_url,
            tags=tags,
            run_id=run_id,
            enabled=self.config.enabled,
        )

    def step(
        self,
        step_type: str,
        name: str,
        *,
        input: Any = None,
        model: str | None = None,
        iteration: int | None = None,
        meta: dict[str, Any] | None = None,
    ) -> StepHandle:
        run = _CURRENT_RUN.get()
        if run is None or not run._enabled or not self.config.enabled:
            dummy = RunHandle(self, "", enabled=False)
            return StepHandle(dummy, step_type, name, enabled=False)
        return run.step(step_type, name, input=input, model=model, iteration=iteration, meta=meta)

    def wrap_client(self, client: Any) -> Any:
        if not self.config.enabled or isinstance(client, TracedHTTPClient):
            return client
        return TracedHTTPClient(client, self)

    def flush(self, timeout: float | None = None, *, max_lock_wait: float | None = None) -> bool:
        with self._lock:
            writer = self._writer
        if writer is None:
            return True
        return writer.flush(
            timeout=self.config.flush_timeout if timeout is None else timeout,
            max_lock_wait=max_lock_wait,
        )

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            writer, sdk_errors, last_stats = self._writer, self._sdk_errors, self._last_stats
        if writer is not None:
            base = writer.get_stats()
        elif last_stats is not None:
            base = dict(last_stats)
        else:
            base = {
                "written_events": 0,
                "dropped_queue_full": 0,
                "dropped_db_errors": 0,
                "dropped_bad_events": 0,
                "sdk_errors": 0,
                "disabled": not self.config.enabled,
                "stopped": False,
                "locked": False,
            }
        base["sdk_errors"] = base.get("sdk_errors", 0) + sdk_errors
        return base

    def shutdown(self, timeout: float | None = None) -> None:
        with self._lock:
            writer, self._writer = self._writer, None
        if writer is not None:
            writer.close(timeout=self.config.flush_timeout if timeout is None else timeout)
            snap = writer.get_stats()
            with self._lock:
                if self._writer is None:
                    self._last_stats = snap


_DEFAULT = AgentObserver()
configure = _DEFAULT.configure
configure_from_env = _DEFAULT.configure_from_env
start_run = _DEFAULT.start_run
step = _DEFAULT.step
wrap_client = _DEFAULT.wrap_client
flush = _DEFAULT.flush
get_stats = _DEFAULT.get_stats
shutdown = _DEFAULT.shutdown


def get_config() -> ObsConfig:
    return _DEFAULT.config


def score(
    name: str,
    value: float | None = None,
    *,
    label: str | None = None,
    comment: str | None = None,
    step_id: str | None = None,
    source: str = "sdk",
) -> None:
    run = _CURRENT_RUN.get()
    if run is not None and run._enabled:
        run.score(name, value, label=label, comment=comment, step_id=step_id, source=source)


def trace_step(
    step_type: str = "tool", name: str | None = None
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator recording a function call as a nested trace step when a run is active."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        step_name = name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            call_in = {"args": list(args), "kwargs": kwargs} if (args or kwargs) else None
            with step(step_type, step_name, input=call_in) as st:
                res = fn(*args, **kwargs)
                st.set_output(res)
                return res

        return wrapper

    return decorator


atexit.register(shutdown)
