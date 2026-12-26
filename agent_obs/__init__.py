"""Minimal fail-safe LLM and agent observability SDK."""

from .importer import import_jsonl
from .insights import (
    compute_latency_stats,
    compute_model_stats,
    detect_failed_steps,
    detect_slow_steps,
    detect_stuck_loops,
)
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

__all__ = [
    "AgentObserver",
    "ObsConfig",
    "RunHandle",
    "StepHandle",
    "TracedHTTPClient",
    "compute_latency_stats",
    "compute_model_stats",
    "configure",
    "configure_from_env",
    "detect_failed_steps",
    "detect_slow_steps",
    "detect_stuck_loops",
    "flush",
    "get_config",
    "get_stats",
    "import_jsonl",
    "score",
    "shutdown",
    "start_run",
    "step",
    "trace_step",
    "wrap_client",
]
