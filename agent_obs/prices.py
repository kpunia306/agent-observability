"""Editable local price table and dynamic estimated-cost calculator (estimates only)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_PRICES: dict[str, Any] = {
    "currency": "USD",
    "note": "Estimated costs only (USD per 1M tokens). Local models default to $0.00; unconfigured remote models are 'unpriced'.",
    "local_default": {"input_per_1m": 0.0, "output_per_1m": 0.0},
    "models": {
        "agent-qwen": {"input_per_1m": 0.0, "output_per_1m": 0.0},
        "qwen3:4b-instruct": {"input_per_1m": 0.0, "output_per_1m": 0.0},
    },
}

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def default_prices_path(db_path: Path | str) -> Path:
    return Path(db_path).resolve().parent / "prices.json"


def _normalize_rates(entry: Any) -> dict[str, float] | None:
    if not isinstance(entry, dict):
        return None
    in_r = entry.get("input_per_1m")
    out_r = entry.get("output_per_1m")
    if isinstance(in_r, bool) or isinstance(out_r, bool):
        return None
    if not isinstance(in_r, (int, float)) or not isinstance(out_r, (int, float)):
        return None
    if float(in_r) < 0 or float(out_r) < 0:
        return None
    return {"input_per_1m": float(in_r), "output_per_1m": float(out_r)}


def load_prices(path: Path | str, *, create_if_missing: bool = False) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        data = json.loads(json.dumps(DEFAULT_PRICES))
        if create_if_missing:
            save_prices(p, data)
        return data
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("prices.json must be a JSON object")
    models_raw = raw.get("models") if isinstance(raw.get("models"), dict) else {}
    models: dict[str, dict[str, float]] = {}
    for name, entry in models_raw.items():
        if rates := _normalize_rates(entry):
            models[str(name)] = rates
    local_default = _normalize_rates(raw.get("local_default")) or {"input_per_1m": 0.0, "output_per_1m": 0.0}
    return {
        "currency": "USD",
        "note": str(raw.get("note") or DEFAULT_PRICES["note"]),
        "local_default": local_default,
        "models": models,
    }


def save_prices(path: Path | str, payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict) or not isinstance(payload.get("models"), dict):
        raise ValueError("payload must include a 'models' mapping")
    cleaned_models: dict[str, dict[str, float]] = {}
    for name, entry in payload["models"].items():
        key = str(name).strip()
        if not key:
            raise ValueError("model name must be non-empty")
        rates = _normalize_rates(entry)
        if rates is None:
            raise ValueError(f"invalid non-negative rates for model {key!r}")
        cleaned_models[key] = rates
    local_def = _normalize_rates(payload.get("local_default")) or {"input_per_1m": 0.0, "output_per_1m": 0.0}
    out = {
        "currency": "USD",
        "note": DEFAULT_PRICES["note"],
        "local_default": local_def,
        "models": cleaned_models,
    }
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(p)
    return out


def _is_local_endpoint(base_url: str | None) -> bool:
    if not base_url:
        return False
    host = (urlparse(base_url).hostname or "").lower()
    return host in _LOCAL_HOSTS


def estimate_cost(
    prompt_tokens: int | None,
    completion_tokens: int | None,
    *,
    model: str | None,
    base_url: str | None,
    price_table: dict[str, Any],
    cached_only: bool = False,
) -> dict[str, Any]:
    """Return estimated cost metadata without counting cached tokens or unpriced remote runs."""
    if cached_only:
        return {"status": "cached", "cost_usd": 0.0, "label": "$0.00 (cached)"}
    if prompt_tokens is None and completion_tokens is None:
        return {"status": "not_recorded", "cost_usd": None, "label": "not recorded"}

    models = price_table.get("models") or {}
    rates = None
    if model:
        low_m = model.strip().lower()
        for k, v in models.items():
            if k.strip().lower() == low_m:
                rates = v
                break
    if rates is None and _is_local_endpoint(base_url):
        rates = price_table.get("local_default") or {"input_per_1m": 0.0, "output_per_1m": 0.0}
    if rates is None:
        return {"status": "unpriced", "cost_usd": None, "label": "unpriced"}

    pt = max(0, int(prompt_tokens or 0))
    ct = max(0, int(completion_tokens or 0))
    usd = (pt * float(rates["input_per_1m"]) + ct * float(rates["output_per_1m"])) / 1_000_000.0
    return {"status": "estimated", "cost_usd": round(usd, 6), "label": f"${usd:.4f} (est)"}
