"""Secret redaction, per-message head+tail truncation, and keyed call signatures."""

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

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
_BEARER_RE = re.compile(r"(?i)(Bearer[ \t]+)[A-Za-z0-9._\-+/=]{8,}")
_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")

# Matches key: value (YAML / JSON-like) or KEY=value (.env / shell) on a single line.
_SENSITIVE_FIELD_NAMES = (
    r"(?:[A-Za-z0-9_]+_(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY)"
    r"|api_key|apikey|x-api-key|x_api_key|authorization|client_secret|secret_key|aws_secret_access_key|"
    r"aws_session_token|access_token|refresh_token|auth_token|id_token|bearer_token|"
    r"session_token|password|passwd|private_key|secret|token)"
)
_KV_LINE_RE = re.compile(
    rf"(?im)(^|[ \t,{{(])((?<![A-Za-z0-9_-])[\"']?{_SENSITIVE_FIELD_NAMES}[\"']?[ \t]*([:=])[ \t]*)((?:\"(?:[^\"\\\r\n]|\\.)*\"|'(?:[^'\\\r\n]|\\.)*'|(?![\[\{{])(?:[^\r\n,}}\[\]]|\[[^\r\n\]]*\])+))"
)

# Shell/env assignments stop unquoted values at whitespace or ';' (e.g. `export KEY=val cmd`).
_ENV_ASSIGN_RE = re.compile(
    rf"(?im)(^|[ \t,;({{])((?<![A-Za-z0-9_-])({_SENSITIVE_FIELD_NAMES})([ \t]*=[ \t]*))(\"(?:[^\"\\\r\n]|\\.)*\"|'(?:[^'\\\r\n]|\\.)*'|[^\s,;\r\n}}\])]+)"
)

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
    norm = re.sub(r"[^a-z0-9_]", "_", key.strip().lower())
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
    if " " in val:
        return m.group(0)
    return f"{prefix}{lhs}{REDACTED}{comment_part}"


def _replace_env_assign(m: re.Match[str]) -> str:
    prefix, lhs, key_name, eq_part, val = (
        m.group(1),
        m.group(2),
        m.group(3),
        m.group(4),
        m.group(5),
    )
    if not val or val in {REDACTED, "None", "True", "False", "null"}:
        return m.group(0)
    if val[0] in ('"', "'") and len(val) >= 2 and val[-1] == val[0]:
        inner = val[1:-1]
        if not inner or REDACTED in inner:
            return m.group(0)
        q = val[0]
        return f"{prefix}{lhs}{q}{REDACTED}{q}"

    if _BENIGN_EQ_RE.match(val):
        return m.group(0)
    # Preserve Python identifier assignments such as `token = tokens` or `fn(token=tokens)`.
    is_python_ident = bool(re.fullmatch(r"[a-z_][a-z0-9_.]*", val))
    has_eq_spaces = eq_part.startswith((" ", "\t")) or eq_part.endswith((" ", "\t"))
    if is_python_ident and (
        has_eq_spaces or prefix in {"(", "{"} or val == f"{key_name.lower()}s"
    ):
        return m.group(0)
    return f"{prefix}{lhs}{REDACTED}"


def redact_string(text: str) -> str:
    """Redact credential patterns and sensitive YAML/env values from a string."""
    if not text:
        return text
    out = _PEM_BLOCK_RE.sub(REDACTED_KEY_BLOCK, text)
    out = _URL_CREDS_RE.sub(rf"\1{REDACTED}@", out)
    out = _BEARER_RE.sub(rf"\1{REDACTED}", out)
    out = _SK_KEY_RE.sub(REDACTED, out)
    out = _GH_TOKEN_RE.sub(REDACTED, out)
    out = _GOOGLE_KEY_RE.sub(REDACTED, out)
    out = _AWS_KEY_ID_RE.sub(REDACTED, out)
    out = _HF_TOKEN_RE.sub(REDACTED, out)
    out = _ENV_ASSIGN_RE.sub(_replace_env_assign, out)
    out = _KV_LINE_RE.sub(_replace_kv_match, out)
    return out


def redact_value(value: Any, *, _sensitive: bool = False) -> Any:
    """Recursively redact everything under sensitive keys (dicts, lists, and JSON strings)."""
    if isinstance(value, dict):
        return {
            k: redact_value(v, _sensitive=_sensitive or is_sensitive_key(str(k)))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_value(item, _sensitive=_sensitive) for item in value]
    if isinstance(value, str):
        if _sensitive:
            return REDACTED if value else value
        stripped = value.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except (ValueError, TypeError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                cleaned = redact_value(parsed, _sensitive=False)
                return json.dumps(cleaned, ensure_ascii=False)
        return redact_string(value)
    if _sensitive and value is not None:
        return REDACTED
    return value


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
) -> tuple[Any, Any]:
    """Redact first, then return (redacted_for_hmac, capped_for_db_or_omitted)."""
    redacted = redact_value(value)
    if not store_content:
        return redacted, CONTENT_OMITTED
    return redacted, cap_payload(redacted, max_field_chars)


def sanitize_text(
    text: str | None,
    *,
    store_content: bool = True,
    max_field_chars: int = DEFAULT_MAX_FIELD_CHARS,
) -> str | None:
    """Redact and cap an optional string field."""
    if text is None:
        return None
    cleaned = redact_string(text)
    if not store_content:
        return CONTENT_OMITTED
    return truncate_text(cleaned, max_field_chars)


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
