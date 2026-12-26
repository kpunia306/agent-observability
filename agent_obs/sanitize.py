"""Secret redaction, per-message head+tail truncation, and keyed call signatures."""

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REDACTED = "[REDACTED]"
REDACTED_KEY_BLOCK = "[REDACTED_PRIVATE_KEY]"
CONTENT_OMITTED = "[CONTENT_OMITTED]"
DEFAULT_MAX_FIELD_CHARS = 16_000

_SENSITIVE_KEYS_EXACT = frozenset(
    {
        "api_key",
        "api_keys",
        "apikey",
        "x_api_key",
        "secret",
        "secrets",
        "client_secret",
        "secret_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "id_token",
        "bearer_token",
        "session_token",
        "password",
        "passwords",
        "passwd",
        "private_key",
        "aws_secret_access_key",
        "aws_session_token",
        "authorization",
        "cookie",
        "set_cookie",
        "credentials",
        "token",
    }
)

_SENSITIVE_KEY_SUFFIXES = (
    "_api_key",
    "_apikey",
    "_secret",
    "_secret_key",
    "_access_key",
    "_password",
    "_passwd",
    "_private_key",
    "_token",
)

# Value-based token and credential patterns.
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_SK_KEY_RE = re.compile(r"\bsk-(?:proj-|ant-[A-Za-z0-9-]+-)?[A-Za-z0-9_-]{20,}\b")
_GH_TOKEN_RE = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")
_AWS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b")
_HF_TOKEN_RE = re.compile(r"\bhf_[A-Za-z0-9]{16,}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer[ \t]+)[A-Za-z0-9._\-+/=]{8,}")
_BASIC_RE = re.compile(
    r"\b(Basic[ \t]+)"
    r"(?=[A-Za-z0-9._\-+/=:]{4,})"
    r"(?:[A-Za-z0-9+/=]*:[A-Za-z0-9._\-+/=]+"
    r"|(?=[A-Za-z0-9._\-+/=]*(?:[0-9+/=]|(?:[a-z][A-Z]|[A-Z]{2,}[a-z]|[A-Z][a-z]+[A-Z])))"
    r"[A-Za-z0-9._\-+/=]+)"
)
_AUTH_SCHEME_HEADER_RE = re.compile(
    r"(?i)(\bauthorization[\"']?[ \t]*[:=][ \t]*[\"']?(?:Basic|Bearer|Token)[ \t]+)[^\s\"',;\]}]+"
)
_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")

# Matches key: value (YAML / JSON-like) or KEY=value (.env / shell) on a single line.
_SENSITIVE_FIELD_NAMES = (
    r"(?:[A-Za-z0-9_]+_(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY)"
    r"|api_key|apikey|x-api-key|x_api_key|authorization|client_secret|secret_key|aws_secret_access_key|"
    r"aws_session_token|access_token|refresh_token|auth_token|id_token|bearer_token|"
    r"session_token|password|passwd|private_key|secret|token)"
)
_SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "authorization",
    "access_key",
    "private_key",
)
_KV_LINE_RE = re.compile(
    rf"(?im)(^|[ \t,{{(])((?<![A-Za-z0-9_-])[\"']?{_SENSITIVE_FIELD_NAMES}[\"']?[ \t]*([:=])[ \t]*)((?:\"(?:[^\"\\\r\n]|\\.)*\"|'(?:[^'\\\r\n]|\\.)*'|(?![\[\{{])(?:[^\r\n,}}\[\]]|\[[^\r\n\]]*\])+))"
)

# Captures quoted strings or unquoted single-line assignments for post-filtering.
_ENV_ASSIGN_RE = re.compile(
    rf"(?im)(^|[ \t,;({{])((?<![A-Za-z0-9_-])({_SENSITIVE_FIELD_NAMES})([ \t]*=[ \t]*))(\"(?:[^\"\\\r\n]|\\.)*\"|'(?:[^'\\\r\n]|\\.)*'|[^\r\n,;}}\])]+)"
)
_ENV_CMD_PREFIX_RE = re.compile(r"(?:^|[;&|][ \t]*)(?:export|env)[ \t]+$", re.IGNORECASE)
_SHELL_SPLIT_RE = re.compile(
    r"[ \t]+(?:&&|\|\||#|[A-Za-z_][A-Za-z0-9_]*=)|[ \t]+(?=python\d*|pytest|node|bash|sh|zsh|git|curl|pip|uv\b)"
)
_PY_EXPR_RHS_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*\(|==|!=|\b(?:if|else)\b|[ \t]\+[ \t]")
_NORM_KEY_RE = re.compile(r"[^a-z0-9_]")
_PY_LOWER_IDENT_RE = re.compile(r"[a-z_][a-z0-9_.]*")

# Source-code annotations and benign placeholders that must never be redacted as secrets.
_PY_TYPE_HINT_RE = re.compile(
    r"^(?:None|str|int|bool|float|bytes|bytearray|object|dict|list|set|tuple|"
    r"Any|Optional|Union|Sequence|Mapping|Callable|Literal)"
    r"(?:\[[^\r\n\]]*\])?"
    r"(?:\s*\|\s*(?:None|str|int|bool|float|bytes|Any))?"
    r"(?:\s*=\s*(?:None|True|False|\"\"|''|b\"\"|b''|0|\[\]|\{\}))?"
    r"\s*(?:\).*|[:,]?)$"
)
_BENIGN_EQ_RE = re.compile(
    r"^(?:None|True|False|\"\"|''|\[REDACTED\]|[A-Za-z_][A-Za-z0-9_.]*\([^)]*\)|[A-Za-z_][A-Za-z0-9_.]*\[[^\]]*\])$"
)


def is_sensitive_key(key: str) -> bool:
    """Return True when a mapping key names a secret or credential."""
    norm = _NORM_KEY_RE.sub("_", key.strip().lower())
    return norm in _SENSITIVE_KEYS_EXACT or norm.endswith(_SENSITIVE_KEY_SUFFIXES)


def _strip_yaml_comment(raw: str) -> tuple[str, str]:
    """Split an unquoted scalar from any trailing ' # comment' suffix."""
    if raw.startswith(('"', "'")):
        return raw, ""
    idx = raw.find(" #")
    if idx != -1:
        return raw[:idx].rstrip(), raw[idx:]
    return raw.rstrip(), ""


def _replace_kv_match(m: re.Match[str]) -> str:
    prefix, lhs, sep, raw_rhs = m.group(1), m.group(2), m.group(3), m.group(4)
    if sep == "=":
        return m.group(0)
    val_part, comment_part = _strip_yaml_comment(raw_rhs)
    val = val_part.strip()
    if not val or val in {"~", "null", "NULL", "None", "true", "false", REDACTED}:
        return m.group(0)
    if val.lower() in {"basic [redacted]", "bearer [redacted]", "token [redacted]"}:
        return m.group(0)

    if val[0] in ('"', "'") and len(val) >= 2 and val[-1] == val[0]:
        inner = val[1:-1]
        if not inner or REDACTED in inner:
            return m.group(0)
        q = val[0]
        return f"{prefix}{lhs}{q}{REDACTED}{q}{comment_part}"

    # Preserve Python type annotations such as `token: str` or `secret: bytes`.
    candidate = val.rstrip(")") if ")" in val and "(" not in val else val
    if _PY_TYPE_HINT_RE.match(candidate) or val.endswith(":"):
        return m.group(0)
    return f"{prefix}{lhs}{REDACTED}{comment_part}"


def _should_preserve_ident_eq(key_name: str, eq_part: str, prefix: str, token: str) -> bool:
    if _BENIGN_EQ_RE.match(token):
        return True
    is_python_ident = bool(_PY_LOWER_IDENT_RE.fullmatch(token))
    has_eq_spaces = eq_part.startswith((" ", "\t")) or eq_part.endswith((" ", "\t"))
    return is_python_ident and (
        has_eq_spaces or prefix in {"(", "{"} or token == f"{key_name.lower()}s"
    )


def _replace_env_assign(m: re.Match[str]) -> str:
    prefix, lhs, key_name, eq_part, raw_val = (
        m.group(1),
        m.group(2),
        m.group(3),
        m.group(4),
        m.group(5),
    )
    if not raw_val:
        return m.group(0)
    if raw_val[0] in ('"', "'") and len(raw_val) >= 2 and raw_val[-1] == raw_val[0]:
        inner = raw_val[1:-1]
        if not inner or REDACTED in inner:
            return m.group(0)
        q = raw_val[0]
        return f"{prefix}{lhs}{q}{REDACTED}{q}"

    # Keep trailing command in `export KEY=val cmd` or args in `fn(key=val, ...)`.
    line_start = m.string.rfind("\n", 0, m.start()) + 1
    before_lhs = m.string[line_start : m.start() + len(prefix)]
    if _ENV_CMD_PREFIX_RE.search(before_lhs) or prefix in {"(", "{"}:
        parts = re.split(r"([ \t]+)", raw_val, maxsplit=1)
        first_tok = parts[0]
        rest = "".join(parts[1:])
        if not first_tok or _should_preserve_ident_eq(key_name, eq_part, prefix, first_tok):
            return m.group(0)
        return f"{prefix}{lhs}{REDACTED}{rest}"

    split_m = _SHELL_SPLIT_RE.search(raw_val)
    if split_m is not None:
        val = raw_val[: split_m.start()]
        tail = raw_val[split_m.start() :]
    else:
        val = raw_val.rstrip()
        tail = raw_val[len(val) :]

    if not val or val in {REDACTED, "None", "True", "False", "null"}:
        return m.group(0)
    if val.lower() in {"basic [redacted]", "bearer [redacted]", "token [redacted]"}:
        return m.group(0)
    if " " not in val and "\t" not in val:
        if _should_preserve_ident_eq(key_name, eq_part, prefix, val):
            return m.group(0)
        return f"{prefix}{lhs}{REDACTED}{tail}"

    has_eq_spaces = eq_part.startswith((" ", "\t")) or eq_part.endswith((" ", "\t"))
    if has_eq_spaces and _PY_EXPR_RHS_RE.search(val):
        return m.group(0)
    return f"{prefix}{lhs}{REDACTED}{tail}"


def _redact_kv_lines(text: str, low_text: str) -> str:
    if "\n" not in text:
        out = _ENV_ASSIGN_RE.sub(_replace_env_assign, text) if "=" in text else text
        if ":" in out:
            out = _KV_LINE_RE.sub(_replace_kv_match, out)
        return out
    lines = text.splitlines(keepends=True)
    low_lines = low_text.splitlines(keepends=True)
    changed = False
    for idx, (line, low_line) in enumerate(zip(lines, low_lines)):
        if ("=" in line or ":" in line) and any(k in low_line for k in _SENSITIVE_KEY_SUBSTRINGS):
            new_line = _ENV_ASSIGN_RE.sub(_replace_env_assign, line) if "=" in line else line
            if ":" in new_line:
                new_line = _KV_LINE_RE.sub(_replace_kv_match, new_line)
            if new_line != line:
                lines[idx] = new_line
                changed = True
    return "".join(lines) if changed else text


def redact_string(text: str) -> str:
    """Redact credential patterns and sensitive YAML/env values from a string."""
    if not text:
        return text
    out = text
    if "PRIVATE KEY" in out:
        out = _PEM_BLOCK_RE.sub(REDACTED_KEY_BLOCK, out)
    if "://" in out and "@" in out:
        out = _URL_CREDS_RE.sub(rf"\1{REDACTED}@", out)
    if "authorization" in out or "Authorization" in out or "AUTHORIZATION" in out:
        out = _AUTH_SCHEME_HEADER_RE.sub(rf"\1{REDACTED}", out)
    if "bearer" in out or "Bearer" in out or "BEARER" in out:
        out = _BEARER_RE.sub(rf"\1{REDACTED}", out)
    if "Basic" in out:
        out = _BASIC_RE.sub(rf"\1{REDACTED}", out)
    if "sk-" in out:
        out = _SK_KEY_RE.sub(REDACTED, out)
    if (
        "ghp_" in out
        or "gho_" in out
        or "ghu_" in out
        or "ghs_" in out
        or "ghr_" in out
        or "github_pat_" in out
    ):
        out = _GH_TOKEN_RE.sub(REDACTED, out)
    if "AIza" in out:
        out = _GOOGLE_KEY_RE.sub(REDACTED, out)
    if "AKIA" in out or "ASIA" in out or "AROA" in out or "AIDA" in out:
        out = _AWS_KEY_ID_RE.sub(REDACTED, out)
    if "hf_" in out:
        out = _HF_TOKEN_RE.sub(REDACTED, out)
    if "=" in out or ":" in out:
        low = out.lower()
        if any(k in low for k in _SENSITIVE_KEY_SUBSTRINGS):
            out = _redact_kv_lines(out, low)
    return out


def _redact_and_cap(
    value: Any,
    max_field_chars: int,
    *,
    _sensitive: bool = False,
    cap: bool = True,
) -> tuple[Any, Any]:
    """Single-pass recursive redaction and optional leaf capping (shares unmodified subtrees)."""
    if isinstance(value, dict):
        red_out: dict[Any, Any] = {}
        cap_diffs: dict[Any, Any] = {}
        for k, v in value.items():
            child_sens = _sensitive or is_sensitive_key(str(k))
            rk, ck = _redact_and_cap(v, max_field_chars, _sensitive=child_sens, cap=cap)
            red_out[k] = rk
            if rk is not ck:
                cap_diffs[k] = ck
        if not cap_diffs:
            return red_out, red_out
        cap_out = dict(red_out)
        cap_out.update(cap_diffs)
        return red_out, cap_out

    if isinstance(value, (list, tuple)):
        red_list: list[Any] = []
        cap_diffs_list: dict[int, Any] = {}
        for idx, item in enumerate(value):
            ri, ci = _redact_and_cap(item, max_field_chars, _sensitive=_sensitive, cap=cap)
            red_list.append(ri)
            if ri is not ci:
                cap_diffs_list[idx] = ci
        if not cap_diffs_list:
            return red_list, red_list
        cap_list = list(red_list)
        for idx, ci in cap_diffs_list.items():
            cap_list[idx] = ci
        return red_list, cap_list

    if isinstance(value, str):
        if _sensitive:
            res = REDACTED if value else value
            return res, res
        stripped = value.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except (ValueError, TypeError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                r_inner, c_inner = _redact_and_cap(
                    parsed, max_field_chars, _sensitive=False, cap=cap
                )
                r_json = json.dumps(r_inner, ensure_ascii=False)
                if not cap or max_field_chars <= 0 or len(r_json) <= max_field_chars:
                    return r_json, r_json
                c_json = (
                    r_json if c_inner is r_inner else json.dumps(c_inner, ensure_ascii=False)
                )
                if len(c_json) > max_field_chars:
                    c_json = truncate_text(c_json, max_field_chars)
                return r_json, c_json
        cleaned = redact_string(value)
        if cap and max_field_chars > 0 and len(cleaned) > max_field_chars:
            return cleaned, truncate_text(cleaned, max_field_chars)
        return cleaned, cleaned

    if _sensitive and value is not None:
        return REDACTED, REDACTED
    return value, value


def redact_value(value: Any, *, _sensitive: bool = False) -> Any:
    """Recursively redact everything under sensitive keys (dicts, lists, and JSON strings)."""
    redacted, _ = _redact_and_cap(value, 0, _sensitive=_sensitive, cap=False)
    return redacted


def truncate_text(text: str, max_chars: int = DEFAULT_MAX_FIELD_CHARS) -> str:
    """Cap text at max_chars while keeping both head and tail context."""
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    if max_chars < 40:
        return text[:max_chars]
    # Reserve space for the marker, then adjust cut length cleanly so len(out) <= max_chars.
    sample_marker = f"\n[TRUNCATED {len(text)} chars]\n"
    budget = max(0, max_chars - len(sample_marker))
    head_n = budget // 2
    tail_n = budget - head_n
    cut = len(text) - head_n - tail_n
    marker = f"\n[TRUNCATED {cut} chars]\n"
    tail = text[-tail_n:] if tail_n > 0 else ""
    return f"{text[:head_n]}{marker}{tail}"


def cap_payload(value: Any, max_field_chars: int = DEFAULT_MAX_FIELD_CHARS) -> Any:
    """Truncate each string leaf (including each chat message's content) separately."""
    if isinstance(value, dict):
        return {k: cap_payload(v, max_field_chars) for k, v in value.items()}
    if isinstance(value, list):
        return [cap_payload(item, max_field_chars) for item in value]
    if isinstance(value, str):
        stripped = value.lstrip()
        if len(value) > max_field_chars and stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except (ValueError, TypeError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                capped_inner = cap_payload(parsed, max_field_chars)
                dumped = json.dumps(capped_inner, ensure_ascii=False)
                if len(dumped) <= max_field_chars:
                    return dumped
                return truncate_text(dumped, max_field_chars)
        return truncate_text(value, max_field_chars)
    return value


def sanitize_for_storage(
    value: Any,
    *,
    store_content: bool = True,
    max_field_chars: int = DEFAULT_MAX_FIELD_CHARS,
    compute_redacted: bool = True,
) -> tuple[Any, Any]:
    """Single-pass redact+cap; skips redaction when omitted unless caller needs redacted copy."""
    if not store_content:
        redacted = redact_value(value) if compute_redacted else None
        return redacted, CONTENT_OMITTED
    return _redact_and_cap(value, max_field_chars, _sensitive=False, cap=True)


def sanitize_text(
    text: str | None,
    *,
    store_content: bool = True,
    max_field_chars: int = DEFAULT_MAX_FIELD_CHARS,
) -> str | None:
    """Redact and cap an optional string field (never scans text when store_content is False)."""
    if text is None:
        return None
    if not store_content:
        return CONTENT_OMITTED
    cleaned = redact_string(text)
    return truncate_text(cleaned, max_field_chars)


def sanitize_url(url: str | None, *, store_content: bool = True) -> str | None:
    """Redact URL credentials; when content storage is off, keep only scheme and host[:port]."""
    if url is None:
        return None
    if store_content:
        return redact_string(url)
    try:
        parts = urlsplit(url)
        if parts.scheme and parts.hostname:
            host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
            port = f":{parts.port}" if parts.port else ""
            return f"{parts.scheme}://{host}{port}"
    except ValueError:
        pass
    return CONTENT_OMITTED


def load_or_create_hmac_key(key_path: Path | str | None) -> bytes:
    """Load or create a 32-byte local HMAC key with 0600 permissions, or fallback in memory."""
    if key_path is not None:
        p = Path(key_path)
        try:
            if p.exists():
                raw = p.read_bytes()
                if len(raw) >= 16:
                    return raw
            p.parent.mkdir(parents=True, exist_ok=True)
            new_key = secrets.token_bytes(32)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            try:
                fd = os.open(str(p), flags, 0o600)
                try:
                    os.write(fd, new_key)
                finally:
                    os.close(fd)
                return new_key
            except FileExistsError:
                raw = p.read_bytes()
                if len(raw) >= 16:
                    return raw
        except OSError:
            pass
    return secrets.token_bytes(32)


def _canonicalize_args(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return value
    return value


def compute_call_signature(name: str, redacted_input: Any, hmac_key: bytes) -> str:
    """Compute keyed HMAC-SHA256 over (name, canonical_redacted_args)."""
    canonical = json.dumps(
        {"name": name, "input": _canonicalize_args(redacted_input)},
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()
