"""Minimal fail-safe LLM and agent observability SDK."""

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .importer import import_jsonl
    from .server import create_server

from .insights import (
    build_dashboard_overview,
    compute_latency_over_time,
    compute_latency_stats,
    compute_model_stats,
    compute_tool_error_rates,
    detect_failed_steps,
    detect_max_iterations,
    detect_ollama_overlaps,
    detect_slow_steps,
    detect_stuck_loops,
    get_run_detail,
    list_runs,
)
from .prices import DEFAULT_PRICES, estimate_cost, load_prices, save_prices
from .sdk import (
    AgentObserver,
    ObsConfig,
    RunHandle,
    StepHandle,
    TracedHTTPClient,
    configure,
    configure_from_env,
    flush,
    get_config,
    get_stats,
    score,
    shutdown,
    start_run,
    step,
    trace_step,
    wrap_client,
)

_LAZY_ATTRS: dict[str, tuple[str, str]] = {
    "import_jsonl": (".importer", "import_jsonl"),
    "create_server": (".server", "create_server"),
}


def __getattr__(name: str) -> Any:
    """Lazy-load CLI submodules so `python -m agent_obs.server|importer` avoids runpy warnings."""
    target = _LAZY_ATTRS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = importlib.import_module(mod_name, __name__)
    val = getattr(mod, attr_name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "AgentObserver",
    "DEFAULT_PRICES",
    "ObsConfig",
    "RunHandle",
    "StepHandle",
    "TracedHTTPClient",
    "build_dashboard_overview",
    "compute_latency_over_time",
    "compute_latency_stats",
    "compute_model_stats",
    "compute_tool_error_rates",
    "configure",
    "configure_from_env",
    "create_server",
    "detect_failed_steps",
    "detect_max_iterations",
    "detect_ollama_overlaps",
    "detect_slow_steps",
    "detect_stuck_loops",
    "estimate_cost",
    "flush",
    "get_config",
    "get_run_detail",
    "get_stats",
    "import_jsonl",
    "list_runs",
    "load_prices",
    "save_prices",
    "score",
    "shutdown",
    "start_run",
    "step",
    "trace_step",
    "wrap_client",
]
