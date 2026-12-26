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
_BEARER_RE = re.compile(
    r"\b((?i:bearer)[ \t]+)(?=[A-Za-z0-9._\-+/=]{8,}\b)"
    r"(?=[A-Za-z0-9._\-+/=]*(?:[0-9._\-+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z]))"
    r"[A-Za-z0-9._\-+/=]+"
)
_BASIC_RE = re.compile(
    r"\b(Basic[ \t]+)"
    r"(?=[A-Za-z0-9._\-+/=:]{4,})"
    r"(?:[A-Za-z0-9+/=]*:[A-Za-z0-9._\-+/=]+"
    r"|(?=[A-Za-z0-9._\-+/=]*(?:[0-9+/=]|(?:[a-z][A-Z]|[A-Z]{2,}[a-z]|[A-Z][a-z]+[A-Z])))"
    r"[A-Za-z0-9._\-+/=]+)"
)
_AUTH_SCHEME_HEADER_RE = re.compile(
    r"(?i)(\bauthorization[\"']?[ \t]*[:=][ \t]*[\"']?(?:Basic|Bearer|Token)[ \t]+)(?![{<$])[^\s\"',;\]}{>]+"
)
_X_API_KEY_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(x-api-key[ \t]*:[ \t]+)(?![{<$])[^\s\"',;\]}{>]+"
)
_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")

# Matches key: value (YAML / JSON-like) or KEY=value (.env / shell) on a single line.
_SENSITIVE_FIELD_NAMES = (
    r"(?:[A-Za-z0-9_]+_(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY)"
    r"|api_key|apikey|x-api-key|x_api_key|authorization|client_secret|secret_key|aws_secret_access_key|"
    r"aws_session_token|access_token|refresh_token|auth_token|id_token|bearer_token|"
    r"session_token|password|passwd|private_key|secret|token)"
)
_ENV_UPPER_KEY_NAMES = (
    r"(?:[A-Z0-9_]+_(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY)"
    r"|API_KEY|APIKEY|CLIENT_SECRET|SECRET_KEY|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|"
    r"ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|ID_TOKEN|BEARER_TOKEN|SESSION_TOKEN|"
    r"PASSWORD|PASSWD|PRIVATE_KEY|SECRET|TOKEN|AUTHORIZATION)"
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

# Rule A: quoted literals assigned to a sensitive key (never matches == comparisons or f-strings).
_QUOTED_SECRET_RE = re.compile(
    rf"(?im)(^|[ \t,;({{\[])((?<![A-Za-z0-9_-])[\"']?{_SENSITIVE_FIELD_NAMES}[\"']?[ \t]*(?::|(?<![=!<>])=(?![=]))[ \t]*)(\"(?:[^\"\\\r\n]|\\.)*\"|'(?:[^'\\\r\n]|\\.)*')"
)
# Rule B: explicit shell export / env prefixes (`export KEY=val cmd`).
_EXPORT_SECRET_RE = re.compile(
    rf"(?im)(^|[;&|][ \t]*)((?:export|env)[ \t]+{_SENSITIVE_FIELD_NAMES}=)(?![\"'])([^\s,;\r\n]+)"
)
# Rule C: unquoted UPPERCASE .env lines (`KEY=VALUE` at start of line, no spaces around `=`).
_DOTENV_SECRET_RE = re.compile(
    rf"(?m)^([ \t]*)({_ENV_UPPER_KEY_NAMES}=)(?![\"'])([^\r\n]+)$"
)
# Rule D: real unquoted YAML config lines at start of line (single non-code token).
_YAML_LINE_SECRET_RE = re.compile(
    rf"(?im)^([ \t]*(?:-[ \t]+)?)({_SENSITIVE_FIELD_NAMES}:[ \t]+)(?![\"'])([^\r\n]+)$"
)
# Rule E: clipped quoted literals in truncated tool snippets (`read_file` [line anchors] / `search`).
_CLIPPED_QUOTED_SECRET_RE = re.compile(
    rf"(?im)(^|[ \t,;({{\[])((?<![A-Za-z0-9_-])[\"']?{_SENSITIVE_FIELD_NAMES}[\"']?[ \t]*(?::|(?<![=!<>])=(?![=]))[ \t]*)(?!\"\"|'')(?P<quote>[\"'])(?:[^\"'\\\r\n]|\\.)+$"
)
_SEARCH_LINE_PREFIX_RE = re.compile(r"^((?:[^\s:\r\n]+|[^:\r\n]*[/\\][^:\r\n]*):\d+:[ \t]+)(.+)$")
_LINE_ANCHORS_PREFIX_RE = re.compile(r"^(\[line anchors\][ \t]+)(.+)$")
_LINE_ANCHOR_SEG_RE = re.compile(r"^(L\d+:[ \t]+)(.*)$")


def _replace_clipped_quoted_secret(match: re.Match[str]) -> str:
    quote = match.group("quote")
    return f"{match.group(1)}{match.group(2)}{quote}{REDACTED}{quote}"

_SHELL_SPLIT_RE = re.compile(
    r"[ \t]+(?:&&|\|\||#|[A-Za-z_][A-Za-z0-9_]*=)|[ \t]+(?=python\d*|pytest|node|bash|sh|zsh|git|curl|pip|uv\b)"
)
_PY_CALL_OR_INDEX_RE = re.compile(r"[()\[\]{}]|==|!=|<=|>=")
_DOTTED_ATTR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
_NORM_KEY_RE = re.compile(r"[^a-z0-9_]")
_UPPER_IDENT_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_SINGLE_WORD_CLASS_RE = re.compile(r"^[A-Z][A-Za-z]*$")

_PY_BUILTIN_TYPES = frozenset(
    {
        "none",
        "str",
        "int",
        "bool",
        "float",
        "bytes",
        "bytearray",
        "object",
        "dict",
        "list",
        "set",
        "tuple",
        "any",
        "optional",
        "union",
        "sequence",
        "mapping",
        "callable",
        "literal",
        "type",
        "final",
        "classvar",
    }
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


def _replace_quoted_secret(m: re.Match[str]) -> str:
    prefix, lhs, qval = m.group(1), m.group(2), m.group(3)
    q = qval[0]
    inner = qval[1:-1]
    if not inner or REDACTED in inner:
        return m.group(0)
    if inner.startswith(("{", "${", "<")) and inner.endswith(("}", ">")):
        return m.group(0)
    return f"{prefix}{lhs}{q}{REDACTED}{q}"


def _replace_export_secret(m: re.Match[str]) -> str:
    prefix, lhs, val = m.group(1), m.group(2), m.group(3)
    if not val or val in {REDACTED, "None", "True", "False", "null"}:
        return m.group(0)
    if val.startswith(("${", "$")):
        return m.group(0)
    return f"{prefix}{lhs}{REDACTED}"


def _replace_dotenv_secret(m: re.Match[str]) -> str:
    indent, lhs, raw_rhs = m.group(1), m.group(2), m.group(3)
    split_m = _SHELL_SPLIT_RE.search(raw_rhs)
    if split_m is not None:
        val = raw_rhs[: split_m.start()]
        tail = raw_rhs[split_m.start() :]
    else:
        val = raw_rhs.rstrip()
        tail = raw_rhs[len(val) :]
    if not val or val in {REDACTED, "None", "True", "False", "null"}:
        return m.group(0)
    if val.lower() in {"basic [redacted]", "bearer [redacted]", "token [redacted]"}:
        return m.group(0)
    if val.endswith((",", ")")) or _PY_CALL_OR_INDEX_RE.search(val) or _DOTTED_ATTR_RE.match(val):
        return m.group(0)
    if _UPPER_IDENT_RE.match(val):
        return m.group(0)
    return f"{indent}{lhs}{REDACTED}{tail}"


def _replace_yaml_line_secret(m: re.Match[str]) -> str:
    prefix, lhs, raw_rhs = m.group(1), m.group(2), m.group(3)
    val_part, comment_part = _strip_yaml_comment(raw_rhs)
    val = val_part.strip()
    if not val or val in {"~", "null", "NULL", "None", "true", "false", REDACTED}:
        return m.group(0)
    if val.lower() in {"basic [redacted]", "bearer [redacted]", "token [redacted]"}:
        return m.group(0)
    # Never alter multi-word prose, code syntax, type annotations, or trailing commas.
    if " " in val or "\t" in val:
        return m.group(0)
    if val.startswith(("[", "{", "(", "<")) or val.endswith((",", ":", ")")):
        return m.group(0)
    if _PY_CALL_OR_INDEX_RE.search(val) or _DOTTED_ATTR_RE.match(val):
        return m.group(0)
    if val.lower() in _PY_BUILTIN_TYPES or _SINGLE_WORD_CLASS_RE.match(val):
        return m.group(0)
    return f"{prefix}{lhs}{REDACTED}{comment_part}"


def _redact_plain_kv_line(core: str, *, allow_clipped_quote: bool = False) -> str:
    out = _EXPORT_SECRET_RE.sub(_replace_export_secret, core) if "=" in core else core
    if "=" in out:
        out = _DOTENV_SECRET_RE.sub(_replace_dotenv_secret, out)
    if ":" in out or "=" in out:
        out = _QUOTED_SECRET_RE.sub(_replace_quoted_secret, out)
    if allow_clipped_quote and (":" in out or "=" in out):
        out = _CLIPPED_QUOTED_SECRET_RE.sub(_replace_clipped_quoted_secret, out)
    if ":" in out:
        out = _YAML_LINE_SECRET_RE.sub(_replace_yaml_line_secret, out)
    return out


def _redact_single_kv_line(line: str) -> str:
    eol = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
    core = line[: len(line) - len(eol)] if eol else line
    if m_anch := _LINE_ANCHORS_PREFIX_RE.match(core):
        head, rest = m_anch.group(1), m_anch.group(2)
        parts = re.split(r"( \| )(?=L\d+:[ \t])", rest)
        changed = False
        for i in range(0, len(parts), 2):
            if m_seg := _LINE_ANCHOR_SEG_RE.match(parts[i]):
                seg_pfx, seg_body = m_seg.group(1), m_seg.group(2)
                if ("=" in seg_body or ":" in seg_body) and any(
                    k in seg_body.lower() for k in _SENSITIVE_KEY_SUBSTRINGS
                ):
                    new_seg_body = _redact_plain_kv_line(seg_body, allow_clipped_quote=True)
                    if new_seg_body != seg_body:
                        parts[i] = seg_pfx + new_seg_body
                        changed = True
        return (head + "".join(parts) + eol) if changed else line
    if m_srch := _SEARCH_LINE_PREFIX_RE.match(core):
        pfx, body = m_srch.group(1), m_srch.group(2)
        if ("=" in body or ":" in body) and any(k in body.lower() for k in _SENSITIVE_KEY_SUBSTRINGS):
            new_body = _redact_plain_kv_line(body, allow_clipped_quote=True)
            if new_body != body:
                return pfx + new_body + eol
        return line
    new_core = _redact_plain_kv_line(core, allow_clipped_quote=False)
    return (new_core + eol) if new_core != core else line


def _redact_kv_lines(text: str, low_text: str) -> str:
    if "\n" not in text:
        return _redact_single_kv_line(text)
    lines = text.splitlines(keepends=True)
    low_lines = low_text.splitlines(keepends=True)
    changed = False
    for idx, (line, low_line) in enumerate(zip(lines, low_lines)):
        if ("=" in line or ":" in line) and any(k in low_line for k in _SENSITIVE_KEY_SUBSTRINGS):
            new_line = _redact_single_kv_line(line)
            if new_line != line:
                lines[idx] = new_line
                changed = True
    return "".join(lines) if changed else text


def redact_string(text: str) -> str:
    """Redact credentials, auth headers, quoted secret literals, and real config lines; leave code and prose intact."""
    if not text:
        return text
    out = text
    if "PRIVATE KEY" in out:
        out = _PEM_BLOCK_RE.sub(REDACTED_KEY_BLOCK, out)
    if "://" in out and "@" in out:
        out = _URL_CREDS_RE.sub(rf"\1{REDACTED}@", out)
    if "authorization" in out or "Authorization" in out or "AUTHORIZATION" in out:
        out = _AUTH_SCHEME_HEADER_RE.sub(rf"\1{REDACTED}", out)
    if "x-api-key" in out or "X-API-Key" in out or "X-Api-Key" in out or "X-API-KEY" in out:
        out = _X_API_KEY_HEADER_RE.sub(rf"\1{REDACTED}", out)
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
