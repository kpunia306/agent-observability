# Agent Observability (Project 3)

A $0, localhost-only tracing SDK, fail-safe SQLite (`WAL`) event store, JSONL log importer, failure detectors, and Chart.js web dashboard built to observe **Project 1** (`cli-coding-agent`) and **Project 2** (`invented-lang-bench`).

## Measured Improvement

- Inspecting `invented-lang-bench` `v1` traces (`easy_spec`) showed that `42/42` `no_code_found` replies lacked triple-backtick code fences (` ``` `), motivating Project 2's explicit formatting instructions (`v2 prompt`, `bench-freeze-v2`).
- In a serial 25-trial before/after comparison across `5` affected `easy_spec` tasks (`t02_count_in_range`, `t04_collatz_steps`, `t05_is_palindrome`, `t06_find_seq`, `t08_row_pos_sums`; `5` trials each, saved in `invented-lang-bench` at `runs/phase7_before/easy_spec.jsonl` and `runs/phase7_after/easy_spec.jsonl`):
  - `no_code_found`: **`23/25` -> `0/25`**
  - Passes: **`0/25` -> `10/25`**
  - **All `10` new passes came from `2` of the `5` tasks** (`t04_collatz_steps` `5/5` and `t05_is_palindrome` `5/5`; the other `3` tasks remained `0/5`).

## Quick One-Line Setup per Project

Requires **Python 3.10+** (tested on `3.13.9`; macOS Apple CLT `/usr/bin/python3` 3.9 is not supported). Project 3's storage, importer, detectors, and dashboard server use the Python standard library only (`httpx` is used only for the SDK HTTP wrapper and tests). Clone all three repos side by side, and complete the `.venv` and `.env` setup from Project 1 and Project 2's own READMEs:

```bash
git clone https://github.com/kpunia306/cli-coding-agent.git
git clone https://github.com/kpunia306/invented-lang-bench.git
git clone https://github.com/kpunia306/agent-observability.git
cd agent-observability
```

- **Project 3 (`agent-observability` dashboard & importer, Python 3.10+ stdlib only):**
  ```bash
  python3 -m agent_obs.server --db obs.db --port 8765
  ```
  Import committed Project 2 JSONL logs into SQLite (`v1` into `obs.db`, `v2` into `obs_v2.db`; Project 1 `logs/` are gitignored until generated locally):
  ```bash
  python3 -m agent_obs.importer --db obs.db ../invented-lang-bench/runs/phase5/*.jsonl && python3 -m agent_obs.importer --db obs_v2.db ../invented-lang-bench/runs/phase5_v2/*.jsonl
  ```
- **Project 1 (`cli-coding-agent`, `main` branch; with Ollama running):**
  ```bash
  mkdir -p /tmp/try_obs && (cd ../cli-coding-agent && PYTHONPATH=../agent-observability OBS_DB_PATH=../agent-observability/obs.db .venv/bin/python -u agent.py "List the files in this directory." --workspace /tmp/try_obs)
  ```
- **Project 2 (`invented-lang-bench`, `main` branch; with Ollama running):**
  ```bash
  (cd ../invented-lang-bench && PYTHONPATH=../agent-observability OBS_DB_PATH=../agent-observability/obs.db .venv/bin/python -u run_phase5.py --conditions easy_spec --seeds 0 --tasks w01_first_squares --no-cache --output-dir runs/live_trace --cache-dir .cache/live_trace_unused)
  ```

*(Add `OBS_STORE_CONTENT=0` to omit prompts, replies, errors, and tool text payloads from SQLite while keeping keyed HMAC `call_signature` values for stuck-loop detection.)*

## Dashboard Screenshots (Real Data from `obs.db`)

Across `n = 931` non-smoke, non-dummy runs (`26` `cli-coding-agent` + `905` `invented-lang-bench` `v1`/Python runs; excluding dummy/fake/smoke test runs by default), costs are computed dynamically as **estimates** from editable `prices.json` (`USD per 1M tokens`).

> **Note on reproducibility:** The `26` `cli-coding-agent` runs shown in the agent screenshots (`docs/dashboard_overview.png`, `docs/dashboard_cli_agent.png`, `docs/dashboard_timeline_cli_stuck.png`) come from local Project 1 logs (`logs/*.jsonl`) that are gitignored and not published, so readers cannot reproduce those views or numbers from the public repositories (only Project 2's `runs/phase5/`, `runs/phase5_v2/`, `runs/phase7_before/`, and `runs/phase7_after/` logs are published).

### Overview: KPIs, Overlap Banner, Charts & Unpooled Pass Rates
![Overview dashboard showing 931 runs, overlap warning, charts with n, and unpooled pass rates](docs/dashboard_overview.png)

### Project 1 (`cli-coding-agent`, `n = 26`): Missing Per-Step Timings (`not recorded`), Tool Breakdown & Detectors
![Project 1 filtered view showing n=26 runs, not-recorded step latency, and tool error breakdown](docs/dashboard_cli_agent.png)

### Run Timelines (`cli-coding-agent` Stuck Loop & `invented-lang-bench` Unfenced Reply)
![Project 1 run imp_9a9ee2601a174f203de067f43ef1 showing max_iterations and repeated edit_file failures](docs/dashboard_timeline_cli_stuck.png)
![Project 2 run imp_a4bfc4cb2875040af70e34a7dbf4 showing unreliable overlap duration bar and no_code_found](docs/dashboard_timeline_p2.png)

## Three Findings From Real Traces (with `n` and `run_id`s)

Findings 1–2 below (like the `cli-coding-agent` dashboard screenshots) come from local Project 1 logs that are not published, so readers cannot reproduce them without generating new local traces. No latency conclusions are drawn from the **`816`** concurrent `invented-lang-bench` `v1` Phase 5 runs flagged by [`detect_ollama_overlaps`](agent_obs/insights.py).

1. **`edit_file` mismatch failures (`14/48`, `29.17%`) and repeated-failure stuck loops (`n = 2`) in `cli-coding-agent` (`n = 26` runs, `0` overlapped):**
   - Across `199` tool calls in `26` `cli-coding-agent` runs, `14/48` `edit_file` calls failed across **`8` runs**: `imp_71e220000537c909ddf5cb62ef40`, `imp_f7f23a2ad5df045f693089fd3e10`, `imp_9a9ee2601a174f203de067f43ef1`, `imp_e21ae9db477e388cbdaa8647f593`, `imp_197a8fff7d00bf41005b915cab8c`, `imp_434d608e4ae48b99d42c7d026cf4`, `imp_d376ee5a3ea7eeb943fe58f53b3e`, and `imp_bb2f19a4964807e6c6b3e0aaeca0`.
   - [`detect_stuck_loops`](agent_obs/insights.py) flagged **`n = 2` runs** for repeating the exact same failing `edit_file` call three times (`seq = 5, 7, 9`) with only `read_file` in between: `imp_9a9ee2601a174f203de067f43ef1` and `imp_f7f23a2ad5df045f693089fd3e10`. *(Note: `16/27` `run_command` steps also exited non-zero; those reflect expected failing `unittest` runs rather than agent tool errors.)*

2. **`max_iterations` exhaustion in `cli-coding-agent` (`n = 9/26` runs):**
   - [`detect_max_iterations`](agent_obs/insights.py) flagged **`n = 9` runs** terminating at the 10-iteration limit (`10` iters each): `imp_197a8fff7d00bf41005b915cab8c`, `imp_2f1e70cfb30ebf85ebbe3f783b9f`, `imp_e21ae9db477e388cbdaa8647f593`, `imp_9e223459a12f053eedb2d1dddf14`, `imp_de240ceab91b71cff6e233436a74`, `imp_9a9ee2601a174f203de067f43ef1`, `imp_55526c2034742a7fc84b77487e91`, `imp_f1280ebac469a214405e1f8251a0`, and `imp_f7f23a2ad5df045f693089fd3e10`.

3. **Unfenced `no_code_found` rejections in `invented-lang-bench` `v1` (`easy_spec` `n = 42/200`, `hard_spec` `n = 73/208`):**
   - In `easy_spec` (`n = 200`), all **`42/42`** `no_code_found` LLM replies lacked triple backticks (` ``` `), including `t02_count_in_range` (`n = 6`: `imp_a4bfc4cb2875040af70e34a7dbf4`, `imp_77851b6369665aadf0f2cef572f7`, `imp_f2cb8edd9bcde1844c14f7d6f1b5`, `imp_c8ec153cc23e3f15eaec253de896`, `imp_6a638c06892fe1e06e0b0f55b539`, `imp_0ca1a66ae52294cc1db74bb6545d`), `t05_is_palindrome` (`n = 6`: `imp_bb3faaf4cfcebff9ecae2c43e560`..`imp_4a890ac6e2108665f659e6f264bd`), `t06_find_seq` (`n = 6`), `t08_row_pos_sums` (`n = 6`), `t03_tag_numbers` (`n = 5`), `t04_collatz_steps` (`n = 5`), `t07_fib_seq` (`n = 4`), `t01_bounded_evens` (`n = 3`), and `w07_rle_compress` (`n = 1`).
   - In `hard_spec` (`n = 208`), **`72/73`** lacked backticks (`imp_16410cfe27dd92417fe652ee9b7e` had ` ``` `). Adding explicit ` ``` ` line rules in Project 2's `v2 prompt` (`bench-freeze-v2`) dropped `no_code_found` to `0/416 (0.0%)`.

## Cost Estimates (`USD` via Editable `prices.json`)

- **All cost numbers are estimates only** (`prompt_tokens * input_per_1m / 1e6 + completion_tokens * output_per_1m / 1e6`).
- Across all `n = 928` non-cached runs with recorded usage in `obs.db` (`915,819` prompt + `103,682` completion = **`1,019,501` billed tokens**; `3` cache-hit-only runs excluded), estimated cost is **`$0.00 (estimated)`** because all runs used local `agent-qwen` (`http://localhost:11434/v1`). Unconfigured remote models stay marked `"unpriced"` rather than `$0.00`.

## Limitations & Known Trade-Offs

- **Imported Project 1 step granularity:** Historical `cli-coding-agent` JSONL logs record whole-run duration only; imported tool steps have `started_at = NULL` / `duration_ms = NULL` (`"Duration: not recorded"`). Live SDK runs record per-step timing.
- **`run_command` non-zero exits in imported logs:** Non-zero shell exit codes (often failing unit tests during tasks) are logged as `status='error'` and included in `"Error Rate by Tool"` (`16/27`), so `run_command` errors conflate expected test failures with blocked/errored commands.
- **Concurrent Ollama overlap:** `816` imported Project 2 `v1` runs overlapped on local Ollama (`detect_ollama_overlaps`); their step latencies are marked unreliable in the UI.
- **Size over the original ~800-line soft target:** Runtime code is **`4,700` Python lines + `599` HTML/JS lines** (excluding `chart.umd.min.js` and `2,736` test lines) to preserve safety, redaction, and analytics readability without compression.
- **Overhead & protocol limits:** Synchronous redaction + keyed HMAC signing adds `p50 = +1.848 ms` (`p95 = +1.926 ms`) at ~`30.6 KB` and `+14.392 ms` (`p95 = +14.905 ms`) at ~`260.5 KB` (`bench_overhead.py` via `MockTransport`, `<1%` of multi-second Ollama calls). Unquoted passphrases in free prose are intentionally left unredacted to keep source code unchanged; SSE `stream=True` is unsupported; and `server.py` is single-user localhost (`127.0.0.1` + `Host` check, no auth).

## Next Steps

1. Distinguish `run_command` unit-test commands (`meta_json.is_test_cmd`) from failed/blocked shell commands so "Error Rate by Tool" separates failing tests from agent tool errors.
2. Add an explicit `prompt_version` filter tag so Project 2's `v1` runs and serial `v2 prompt` runs (`runs/phase5_v2/`, currently imported separately into `obs_v2.db` with `0` Ollama overlaps) can live in one SQLite database without mixing prompt versions.
3. Add SSE `stream=True` response capture, CSV/JSON export, and `step_latency` histogram / alert thresholds.

## Tests & Overhead Verification

```bash
../cli-coding-agent/.venv/bin/python -m unittest discover -s tests -t . -v
../cli-coding-agent/.venv/bin/python bench_overhead.py
```
