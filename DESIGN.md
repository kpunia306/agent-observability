# Project 3: Agent Observability — Phase 0 Design

A $0, localhost-only tracing SDK, SQLite store, JSONL importer, and local web dashboard for Python LLM apps (`httpx`-based OpenAI-compatible clients), built to observe **Project 1** (`cli-coding-agent`) and **Project 2** (`invented-lang-bench`).

Target runtime codebase across all phases: **soft target of ~800 lines** of simple, readable Python + plain HTML/JS (excluding vendored `chart.umd.min.js`, tests, and docs). Never compress or obfuscate code just to force a lower line count. **No Phase 2–8 implementation code is written yet; Phase 1 covers storage + SDK core.**

---

## 1. Grounding in Both Projects (Verified From Real Code & Logs)

### Project 1: `cli-coding-agent`
- **Where model calls happen:**
  1. Main agent loop in `cli-coding-agent/agent.py` (lines 111–122): `run_agent` opens `with httpx.Client(timeout=cfg["timeout"]) as client:` and sends `client.post(f"{cfg['base_url']}/chat/completions", headers=headers, json={"model": cfg["model"], "messages": messages, "tools": TOOL_SCHEMAS, "max_tokens": cfg["max_tokens"], "temperature": 0})`.
  2. Context compaction in `cli-coding-agent/context_mgr.py` (lines 102–125): `_summarize_with_model(client, cfg, old_groups, ctx_win)` reuses the same `client` (`client.post(f"{cfg['base_url']}/chat/completions", ...)`) when history crosses 60%.
- **Where tool calls happen:**
  1. Main tool loop in `cli-coding-agent/agent.py` (line 174): calls `execute_tool(workspace, tc, i, gate, from_text=from_text)`, dispatched in `tools.py` (lines 176–214) to `list_dir`, `read_file`, `write_file`, `edit_file`, `search`, and `run_command`.
  2. Notes write in `cli-coding-agent/context_mgr.py` (line 134): `save_notes(...)` calls `write_file(workspace, ".agent/NOTES.md", ...)` directly without passing through `execute_tool`.
- **Real JSONL log line (`cli-coding-agent/logs/eval_after_nudge.jsonl`, line 1; checked — no secrets or API keys present, ephemeral temp `workspace` path):**
```json
{"timestamp": "2026-12-23T14:35:22.928657+00:00", "model": "agent-qwen", "base_url": "http://localhost:11434/v1", "workspace": "/private/var/folders/sg/j0ftygbx1d55sfp4m2s49j8c0000gn/T/eval_01_off_by_one_13fr8t5c/ws", "task": "Fix sum_inclusive in nums.py so python3 -m unittest test_task.py passes.", "exit_code": 0, "status": "completed", "iterations": 5, "elapsed_sec": 40.139, "tokens": {"est_prompt_total": 4502, "api_prompt_total": 4406, "api_completion_total": 236, "calls": 5}, "tool_calls": [{"step": 1, "name": "list_dir", "arguments": "{\"path\":\".\"}", "from_text": false, "result": "nums.py (130 bytes)\ntest_task.py (323 bytes)"}, {"step": 2, "name": "read_file", "arguments": "{\"path\":\"nums.py\"}", "from_text": false, "result": "[file: nums.py | lines 1-5 of 5]\n[line anchors] L1: def sum_inclusive(start: int,  | L5:     return total\n--- file text ---\ndef sum_inclusive(start: int, end: int) -> int:\n    total = 0\n    for n in range(start, end):\n        total += n\n    return total\n--- end file text ---"}, {"step": 3, "name": "read_file", "arguments": "{\"path\":\"test_task.py\"}", "from_text": false, "result": "[file: test_task.py | lines 1-13 of 13]\n[line anchors] L1: import unittest | L6:     def test_sum_inclusive(sel | L11:  | L13:     unittest.main()\n--- file text ---\nimport unittest\nfrom nums import sum_inclusive\n\n\nclass TestTask(unittest.TestCase):\n    def test_sum_inclusive(self) -> None:\n        self.assertEqual(sum_inclusive(1, 5), 15)\n        self.assertEqual(sum_inclusive(3, 3), 3)\n        self.assertEqual(sum_inclusive(5, 2), 0)\n\n\nif __name__ == \"__main__\":\n    unittest.main()\n--- end file text ---"}, {"step": 4, "name": "search", "arguments": "{\"pattern\":\"sum_inclusive\"}", "from_text": false, "result": "nums.py:1: def sum_inclusive(start: int, end: int) -> int:\ntest_task.py:2: from nums import sum_inclusive\ntest_task.py:6:     def test_sum_inclusive(self) -> None:\ntest_task.py:7:         self.assertEqual(sum_inclusive(1, 5), 15)\ntest_task.py:8:         self.assertEqual(sum_inclusive(3, 3), 3)\ntest_task.py:9:         self.assertEqual(sum_inclusive(5, 2), 0)"}], "final_output": "The current `sum_inclusive` function in `nums.py` uses `range(start, end)` which excludes `end`, but the test cases expect inclusive summation. For example, `sum_inclusive(1, 5)` should sum 1+2+3+4+5=15, not 1+2+3+4=10.\n\nI'll modify the function to include the end value by adjusting the range to `range(start, end + 1)`.\n\n--- file text ---\ndef sum_inclusive(start: int, end: int) -> int:\n    total = 0\n    for n in range(start, end + 1):\n        total += n\n    return total\n--- end file text ---", "errors": []}
```
- **Observed data gaps in Project 1 historical logs:** No per-step timestamps, no per-step `duration_ms`, no per-LLM-call prompt/reply messages, and no per-step token counts. Also, when `tokens.calls == 0` (e.g., an HTTP 400 failure in `logs/runs.jsonl`), `api_prompt_total` and `api_completion_total` are `0` even though no API usage was returned. **The importer MUST store missing run/step timings and unknown token counts as `NULL` (`token_source = 'not_recorded'`), and the UI MUST show `"not recorded"` — never `0` and never invented values.**

### Project 2: `invented-lang-bench`
- **Where model calls happen:**
  - `invented-lang-bench/invented_lang/llm_client.py` (lines 114–162): `chat_completion(...)` checks disk cache first; on miss, it posts via `httpx.Client` (`http.post(f"{cfg.base_url}/chat/completions", headers=headers, json=payload)`).
  - Invoked by `run_trial` in `invented_lang/grader.py` (line 134), called by `run_benchmark` (`grader.py` line 246) and `run_phase5_condition` (`phase5.py`). `run_dummy_trial` (`phase5.py` lines 324–373) makes 0 model calls.
- **Where tool calls happen:**
  - **None.** No `tools` are sent to the model. After `extract_code_block`, `grader.py` (lines 170–187) evaluates extracted code via `evaluate_solution` (custom interpreter) or `evaluate_python_solution` (`python3 -I` subprocess after approval).
- **Real JSONL log line (`invented-lang-bench/runs/phase5/python.jsonl`, line 1; checked — no secrets or API keys present; `easy_spec.jsonl` shares the exact same 34 keys):**
```json
{"timestamp": "2026-12-26T11:12:31.510771+00:00", "run_id": "c70efabcdb48", "mode": "python", "task_id": "w01_first_squares", "task_type": "write", "task_difficulty": "easy", "trial": 0, "model": "agent-qwen", "base_url": "http://localhost:11434/v1", "temperature": 0.6, "max_tokens": 1024, "seed": null, "variant_difficulty": null, "llm_seed": null, "include_spec": false, "variant": null, "prompt": "Write a complete Python 3 program that reads one integer `n` using `int(input())`.\nFor each integer `i` from `1` to `n` inclusive, print `i * i` on its own line.\nIf `n <= 0`, print `0` once.\n\nReturn only a single `python` code block.", "prompt_messages": [{"role": "system", "content": "You are a precise coding assistant. Reply with a single ```python fenced code block containing only valid Python 3 code matching the instructions."}, {"role": "user", "content": "Write a complete Python 3 program that reads one integer `n` using `int(input())`.\nFor each integer `i` from `1` to `n` inclusive, print `i * i` on its own line.\nIf `n <= 0`, print `0` once.\n\nReturn only a single `python` code block."}], "raw_reply": "```python\nn = int(input())\nif n <= 0:\n    print(0)\nelse:\n    for i in range(1, n + 1):\n        print(i * i)\n```", "finish_reason": "stop", "extracted_code": "n = int(input())\nif n <= 0:\n    print(0)\nelse:\n    for i in range(1, n + 1):\n        print(i * i)", "passed": true, "passed_cases": 5, "total_cases": 5, "error_type": "passed", "detail": "ok", "extra_stdout": "", "max_steps": 0, "total_steps": 0, "usage": {"prompt_tokens": 110, "completion_tokens": 42, "total_tokens": 152}, "cache_hit": false, "llm_elapsed_sec": 17.4914, "eval_elapsed_sec": 8.4346, "condition": "python"}
```
- **Observed timing subtlety in Project 2:** In `invented_lang/grader.py` (lines 164–187), `t_eval = time.monotonic()` starts **before** `evaluate_python_solution` calls `approver(source, task)` (`invented_lang/python_baseline.py`, line 793). Verified in `runs/phase5/python.jsonl` (line 1: `eval_elapsed_sec: 8.4346` for 5 trivial integer-squares test cases): `eval_elapsed_sec` in `mode="python"` **includes interactive human approval wait time**, whereas `mode="invented"` `eval_elapsed_sec` measures pure interpreter runtime (~`0.03s`). The importer/dashboard must separate or flag `mode="python"` eval durations so human prompt-reading wait time is never misread as CPU eval latency.
- **Importer rules (for Phase 4):**
  1. **No double counting live runs:** Assign deterministic `id`s and check matching `(source, imported_from)` as well as live run IDs (`tags_json` / `run_id`) before inserting so re-imports or importing JSONL logs from runs already traced live do not duplicate runs.
  2. **Do not treat Project 1 `"completed"` as a pass:** In `cli-coding-agent`, `status="completed"` means the loop terminated with plain text, not that tests passed (`eval_runs.jsonl` and `unseen_bug.jsonl` show `"completed"` on failing tasks too). Keep `status="completed"` and leave pass/fail `scores` as ungraded unless an external judge result is explicitly recorded.
  3. **Apply the same sanitizer on import:** Imported JSONL logs pass through the exact same redaction and per-message capping pipeline as live traces.

---

## 2. Verified Stack Choices & Security Design

| Component | Decision | Verified Version / Details | Why & Trade-offs |
|---|---|---|---|
| **Storage** | Python stdlib `sqlite3` (`WAL` mode, `busy_timeout = 300`, `FOREIGN KEYS = ON`) | Verified `SQLite 3.51.0` in `Python 3.13.9` | Zero external DB server. Single local writer thread avoids lock contention; unsuitable for multi-host writes. |
| **SDK** | Pure stdlib `agent_obs` package wrapping `httpx.Client` (`.post`) + `ContextVar` | Zero packages added to Project 1/2 `.venv` | Avoids global monkey-patching and `openai` SDK assumptions. Intercepts JSON `/chat/completions`; SSE `stream=True` is not supported in v1. |
| **Web Server** | Stdlib `http.server.ThreadingHTTPServer` bound strictly to `127.0.0.1` | Verified `has_ThreadingHTTPServer: True` in `Python 3.13.9` | Avoids installing **Flask `3.1.3`** or **FastAPI `0.168.5`** (both verified on PyPI) to keep dependencies at zero and stay under ~800 lines. Validates `Host` header against `{"127.0.0.1", "localhost", "[::1]"}` (HTTP `403` otherwise) to block DNS rebinding. Localhost only. |
| **Dashboard UI & Charts** | Plain HTML + JS using `textContent` only + local **Chart.js `4.6.3`** (`chart.umd.min.js`) | Verified jsDelivr UMD URL for `4.6.3` & `new Chart(ctx, {type, data, options})` API | Vendored locally under `agent_obs/static/chart.umd.min.js` (no external CDN calls, works offline, excludes external asset bytes from the ~800-line target). All model/tool/error text is rendered strictly via DOM `.textContent` — **never `innerHTML`** — preventing stored XSS from prompts or `read_file` payloads. *(Raw Chart.js bundle not browser-tested yet in Phase 0.)* |

---

## 3. SQLite Data Model (`NULL` for Unrecorded Metrics)

**Strict missing-data rule:** All token and timing columns default to **`NULL`** (`DEFAULT NULL`), never `DEFAULT 0`.
- `NULL` means *"not recorded / unknown"* (rendered in the UI as **`"not recorded"`**, excluded from token/latency averages).
- `0` is recorded *only* when an API explicitly returns `usage = 0` or a `dummy` run explicitly makes 0 model calls.
- On Project 1 JSONL imports: if `tokens.calls > 0`, `runs` stores `api_prompt_total`, `api_completion_total`, their sum, and `token_source = 'api'`; if `tokens.calls == 0`, `runs` stores `NULL` for all three (`token_source = 'not_recorded'`). Every imported Project 1 `tool_calls` step stores `NULL` for `started_at`, `ended_at`, `duration_ms`, `prompt_tokens`, `completion_tokens`, `total_tokens`, with `token_source = 'not_recorded'`.

### Table: `runs`
| Field | Type | Default / Semantics |
|---|---|---|
| `id` | `TEXT PRIMARY KEY` | UUID4 hex, or deterministic SHA-256 of `(source_file, lineno, row)` for idempotent imports |
| `source` | `TEXT NOT NULL` | `"cli-coding-agent"`, `"invented-lang-bench"`, etc. |
| `run_type` | `TEXT NOT NULL` | `"agent"` \| `"benchmark_trial"` \| `"llm_call"` |
| `name` | `TEXT NOT NULL` | Task prompt summary or `task_id` |
| `status` | `TEXT NOT NULL` | `"running"`, `"completed"`, `"stuck_loop"`, `"unverified"`, `"max_iterations"`, `"error"`, `"timeout"`, `"failed"` |
| `model` | `TEXT` | Model name (nullable) |
| `base_url` | `TEXT` | Redacted endpoint base URL (nullable) |
| `started_at` | `TEXT` | ISO-8601 UTC start timestamp (nullable) |
| `ended_at` | `TEXT` | ISO-8601 UTC end timestamp (`NULL` while running or if unrecorded) |
| `duration_ms` | `REAL` | Total wall-clock ms (`NULL` if unrecorded) |
| `prompt_tokens` | `INTEGER` | **Default `NULL`** (not `0`); unknown = `NULL` |
| `completion_tokens` | `INTEGER` | **Default `NULL`**; unknown = `NULL` |
| `total_tokens` | `INTEGER` | **Default `NULL`**; unknown = `NULL` |
| `token_source` | `TEXT NOT NULL DEFAULT 'not_recorded'` | `"api"` \| `"estimated"` \| `"mixed"` \| `"not_recorded"` |
| `iterations` | `INTEGER` | Loop iterations (`NULL` if not an agent loop) |
| `dropped_events` | `INTEGER NOT NULL DEFAULT 0` | Count of trace events dropped during this run due to queue saturation or DB errors |
| `tags_json` | `TEXT NOT NULL DEFAULT '{}'` | Redacted JSON dict (`task_id`, `seed`, `condition`, `variant_difficulty`, `workspace`) |
| `error` | `TEXT` | Redacted top-level error summary (`NULL` if none) |
| `imported_from` | `TEXT` | `NULL` for live runs; `"path#lineno"` for JSONL imports |

**Estimated cost (`prices.json`):** Cost is **not** stored in SQLite; the API/dashboard computes `estimated_cost_usd` dynamically at query time using an editable local `prices.json` map (`model` / `base_url` → per-1M input/output USD). Local endpoints (`localhost` / `agent-qwen`) default to `$0.00 (estimated)`; unconfigured remote models display `"unpriced"` and are excluded from USD sums rather than misreported as `$0.00`. Runs with `prompt_tokens IS NULL` display cost as `"not recorded"`.

### Table: `steps`
| Field | Type | Default / Semantics |
|---|---|---|
| `id` | `TEXT PRIMARY KEY` | UUID4 hex or deterministic import ID |
| `run_id` | `TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE` | Parent run |
| `parent_step_id` | `TEXT REFERENCES steps(id) ON DELETE SET NULL` | Optional parent (`iteration` → `llm`/`tool`, `compaction` → `llm`) |
| `seq` | `INTEGER NOT NULL` | Monotonic per-run order (`1, 2, 3...`), preserves sequence even when `started_at IS NULL` |
| `iteration` | `INTEGER` | Agent loop index (`1..max_iterations`, matches Project 1 `tool_calls[].step`, nullable) |
| `step_type` | `TEXT NOT NULL` | `"llm"` \| `"tool"` \| `"eval"` \| `"iteration"` \| `"compaction"` \| `"other"` |
| `name` | `TEXT NOT NULL` | `"chat.completions"`, `"edit_file"`, `"run_command"`, `"evaluate_solution"`, etc. |
| `status` | `TEXT NOT NULL` | `"running"` \| `"ok"` \| `"error"` \| `"denied"` \| `"timeout"` \| `"cache_hit"` \| `"recorded"` |
| `started_at` | `TEXT` | **Nullable** (`NULL` on imported Project 1 tool logs) |
| `ended_at` | `TEXT` | **Nullable** |
| `duration_ms` | `REAL` | **Nullable** (`NULL` → timeline displays `"not recorded"` badge, excluded from latency charts) |
| `model` | `TEXT` | Model name on `llm` steps (`NULL` otherwise) |
| `prompt_tokens` | `INTEGER` | **Default `NULL`**; unknown/N/A = `NULL` |
| `completion_tokens` | `INTEGER` | **Default `NULL`** |
| `total_tokens` | `INTEGER` | **Default `NULL`** |
| `token_source` | `TEXT NOT NULL DEFAULT 'not_recorded'` | `"api"` \| `"estimated"` \| `"not_recorded"` |
| `cache_hit` | `INTEGER NOT NULL DEFAULT 0` | `1` when served from cache (excluded from model latency charts) |
| `input_json` | `TEXT` | Redacted & capped JSON (`"[CONTENT_OMITTED]"` when `store_content=False`) |
| `output_json` | `TEXT` | Redacted & capped JSON (`"[CONTENT_OMITTED]"` when `store_content=False`) |
| `call_signature` | `TEXT` | **Keyed HMAC-SHA256** of `(name, redacted_canonical_args)` computed with a local random key; retained even when `store_content=False` |
| `meta_json` | `TEXT NOT NULL DEFAULT '{}'` | JSON extras (`finish_reason`, `http_status`, `from_text`, `max_steps`, `total_steps`) |
| `error` | `TEXT` | Redacted error text (`NULL` when none) |

### Table: `scores`
| Field | Type | Purpose |
|---|---|---|
| `id` | `TEXT PRIMARY KEY` | UUID4 hex or deterministic import ID |
| `run_id` | `TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE` | Target run |
| `step_id` | `TEXT REFERENCES steps(id) ON DELETE CASCADE` | Optional step target (`NULL` = whole run) |
| `name` | `TEXT NOT NULL` | `"eval_pass"`, `"cases_ratio"`, `"exit_code"`, `"human_rating"` |
| `value` | `REAL` | Nullable numeric value (`1.0`, `0.0`, fraction, `1..5`) |
| `label` | `TEXT` | Outcome label (`"passed"`, `"syntax_error"`, `"unverified"`, `"completed"`) |
| `comment` | `TEXT` | Redacted note |
| `source` | `TEXT NOT NULL DEFAULT 'sdk'` | `"sdk"` \| `"importer"` \| `"human"` |
| `created_at` | `TEXT NOT NULL` | ISO-8601 UTC timestamp |

**Indexes:** `idx_runs_started_at(started_at DESC)`, `idx_runs_filters(source, model, status)`, `idx_steps_run_seq(run_id, seq)`, `idx_steps_sig(call_signature)`, `idx_scores_run(run_id)`.

---

## 4. Event Flow, Shared Redaction & Keyed `call_signature`

```text
Live App (agent.py / phase5.py)              JSONL Files (Projects 1 & 2)
  │                                            │
  ▼                                            ▼
agent_obs SDK Hooks                          agent_obs.importer
  ├─ start_run() -> RUN_START                  ├─ parses JSONL rows
  ├─ wrap_client(httpx) -> STEP ('llm')        ├─ missing step timing/tokens = NULL
  ├─ step('tool'/'eval') -> STEP               └─ outcomes -> scores
  └─ run.score() -> SCORE                      │
  │                                            │
  └───────────────────┬────────────────────────┘
                      ▼
       Shared Sanitizer (runs on BOTH live traces AND imported JSONL logs)
         1. Redact secrets first (preserving code like `token: str`)
         2. Compute call_signature = HMAC-SHA256(local_hmac_key, name + redacted_canonical_args)
         3. If store_content=False -> replace prompt/output/arg/result payloads with "[CONTENT_OMITTED]"
            (keeps call_signature intact so stuck-loop detection works without storing text)
         4. Truncate huge strings (> 16,000 chars -> "[TRUNCATED N chars]")
                      │
          ┌───────────┴───────────┐
          ▼                       ▼
   queue.Queue(maxsize=1000) -> BackgroundWriter Thread -> SQLite WAL (1 writer)
```

### Redaction & Per-Message Capping Rules (Shared by SDK & Importer)
1. **Structural dict/list redaction BEFORE serializing (including JSON strings inside values):**
   - Walk nested `dict` and `list` structures first (before `json.dumps`). Any dict entry whose key matches sensitive exact names (`api_key`, `apikey`, `x_api_key`, `secret`, `client_secret`, `secret_key`, `access_token`, `refresh_token`, `auth_token`, `id_token`, `bearer_token`, `password`, `passwd`, `private_key`, `aws_secret_access_key`, `aws_session_token`, `authorization`, `cookie`, `set_cookie`) or sensitive suffixes (`_api_key`, `_secret`, `_secret_key`, `_access_key`, `_password`, `_passwd`, `_private_key`, `_token`) has its scalar value replaced with `"[REDACTED]"` (keeping `None` as `None`; non-secret counters like `prompt_tokens`, `max_tokens`, `token_source` stay intact).
   - If a string field looks like embedded JSON (`{...}` or `[...]`, e.g., OpenAI `tool_calls[].function.arguments`), attempt `json.loads(...)`: recursively redact the parsed dict/list by key name AND regex, then serialize back cleanly before applying string truncation.
2. **Provider key & private key string patterns:**
   - OpenAI/Anthropic-style `sk-` keys: `\bsk-(?:proj-|ant-[A-Za-z0-9-]+-)?[A-Za-z0-9_-]{20,}\b`
   - GitHub tokens: `\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b` and `\bgithub_pat_[A-Za-z0-9_]{20,}\b`
   - Google API keys: `\bAIza[0-9A-Za-z_-]{35}\b`
   - AWS Access Key IDs: `\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b`
   - Hugging Face tokens: `\bhf_[A-Za-z0-9]{20,}\b`
   - Private key PEM blocks: `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----` → `[REDACTED_PRIVATE_KEY]`
   - Bearer / Authorization credentials: `(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}`
   - URL credentials: `([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@` → `\1[REDACTED]@`
3. **Named secret fields, quoted configs, `*_PASSWORD=`, and unquoted YAML WITHOUT mangling code like `token: str`:**
   - Match JSON/dict quoted string values for sensitive keys and `.env` / shell assignment lines (`*_PASSWORD=...`, `*_SECRET=...`, `*_TOKEN=...`, `*_API_KEY=...`, `client_secret=...`, `aws_secret_access_key=...`), preserving keys and replacing values with `[REDACTED]`.
   - Match unquoted YAML/config mappings (`key: value`, including indented keys and list items like `- client_secret: val`), replacing the RHS value with `[REDACTED]`.
   - Protect Python type annotations & source code (`token: str`, `secret: bytes`, `password: str | None = None`, `Optional[str]`): unquoted RHS values after `:` that match Python type syntax (`str`, `int`, `bool`, `float`, `bytes`, `object`, `Any`, `None`, `Optional[...]`, `Union[...]`, etc.) or `= None` / `""` are **never** mangled.
4. **Cap each message separately (head + tail):**
   - For chat `messages` / `prompt_messages` arrays, sanitize and truncate **each message's `content`** (and embedded `tool_calls[].function.arguments`) independently to `max_field_chars` using a head+tail slice (`<head>\n[TRUNCATED N chars]\n<tail>`). One giant initial spec or file read never pushes later assistant messages or tool calls off the end.

### HMAC `call_signature` Key Management
- On initialization, `agent_obs` reads (or creates with `0o600` file permissions) a 32-byte random key stored in `<db_dir>/.agent_obs_hmac.key` (gitignored, never stored inside SQLite). If the filesystem is read-only/unwritable, it falls back cleanly in memory to an ephemeral `secrets.token_bytes(32)` per process so it still never crashes.
- Computing `HMAC-SHA256(key, canonical(name, redacted_args))` prevents offline dictionary/rainbow attacks against the SQLite DB when `store_content=False`, while keeping repeated identical tool calls matchable within the machine/process for stuck-loop detection.

---

## 5. Planned SDK Public Interface (Phase 1+ Target; No Code Yet)

```python
import agent_obs

agent_obs.configure(db_path="agent_obs.db", store_content=True, max_field_chars=16_000, enabled=True)

with agent_obs.start_run(source="cli-coding-agent", run_type="agent", name=task[:120], model=cfg["model"], base_url=cfg["base_url"], tags={"workspace": ws}) as run:
    client = agent_obs.wrap_client(httpx_client)
    with agent_obs.step("tool", name="edit_file", input={"path": path}) as st:
        result = execute_tool(...)
        st.set_output(result)
    run.score("exit_code", 0.0, label="completed")
```

---

## 6. Failure Modes, `busy_timeout` vs `flush`, Drop Counting & Stale Runs

1. **`busy_timeout = 300 ms` aligned with `flush(timeout=2.0s)`:**
   - Setting `PRAGMA busy_timeout = 300` caps any single SQLite lock wait in C at `300 ms` (well inside `flush(timeout=2.0s)`). On lock timeout, `BackgroundWriter` moves `run_start`/`run_end` to `_pending_critical` (never dropped, never disables tracing) and counts any lost steps in `runs.dropped_events`.
2. **Never dropping `run_start` / `run_end` & per-event batch isolation:**
   - Control events (`run_start`, `run_end`) enter an unbounded `SimpleQueue` separate from the bounded `step`/`score` queue (`maxsize = 1000`), and stay retained in `_pending_critical` if SQLite is locked so `run_start` and `run_end` are **never dropped** cleanly across queue bursts or transient locks. `StepHandle` also emits `step_start` on `__enter__` and `step_end` on `__exit__` (using strict `INSERT`/`UPDATE`, not `INSERT OR REPLACE`) so parent steps always exist in SQLite before child steps.
   - If a batch fails inside SQLite (e.g., one malformed/corrupt event or constraint violation), the worker rolls back the batch and replays each event individually in its own transaction—skipping and counting **only** the bad event (`dropped_bad_events`) so the remaining healthy events in that batch still save.
   - For genuine DB lock (`SQLITE_BUSY` after retry) or disk full (`ENOSPC` / `database or disk is full`), `BackgroundWriter` drops the batch (or on disk-full drains pending step events and enters disabled safe-noop mode with a throttled warning) so the app itself never stalls or crashes.
3. **Write queue fills up (`queue.Full` at `maxsize = 1000`):**
   - Producers use `queue.put_nowait()` on the step/score queue — never blocking `put()`. Excess incoming step/score events are dropped, `dropped_queue_full` is incremented in an atomic thread-safe stats counter (`agent_obs.get_stats()`), a single throttled warning is written to `stderr`, and the run tracks its non-zero `dropped_events` count. Since `run_end` goes through the control queue, it still lands on disk carrying `runs.dropped_events = N` and triggers a warning badge on the run in the dashboard.
4. **App killed mid-run & stale `"running"` runs:**
   - Clean exception / `KeyboardInterrupt`: `__exit__` emits `RUN_END` (`"error"` / `"interrupted"`) and calls `flush(timeout=2.0)` (zero loss unless SQLite blocks > 2s).
   - **`SIGKILL` (`kill -9`) / `os._exit()` / OOM kill:** `__exit__` and `atexit` cannot run. **Data lost:** all in-memory queued events plus `RUN_END`; prior committed steps survive, leaving SQLite with `status = 'running'` and `ended_at = NULL`.
   - **How stuck-at-`"running"` runs are shown in UI:** Runs with `status = 'running'` and `ended_at IS NULL` older than a configurable staleness threshold (e.g., `30 minutes` with no recent step) are badged in the dashboard as **`"running (stale / incomplete)"`**, separated from healthy completed runs, and excluded from mean duration metrics (`duration_ms` shown as `"not recorded"`).

---

## 7. Measuring Overhead & Proving On/Off Equivalence

1. **Overhead measurement with realistic large payloads (30 KB and 256 KB):**
   - Mock benchmark using `httpx.MockTransport` over 200 sequential model+tool calls using **30 KB** (typical Project 1/2 context + spec) and **256 KB** (multi-turn context + large `read_file` outputs) payloads, comparing:
     - (A) `enabled = False` (no-op baseline)
     - (B) `enabled = True` (`store_content = True`, writing to local SQLite)
     - (C) `enabled = True` with `store_content = False` and with broken/unwritable DB (`chmod 0444` / directory-as-db-path)
   - Report per-step `p50` and `p95` overhead (measuring redaction + per-message head/tail truncation + HMAC + enqueue time) and exit `flush()` latency.
2. **Tracing ON vs OFF equivalence proof:**
   - Fake HTTP server test matrix covering (1) valid completion JSON, (2) HTTP `400`/`500` error, (3) `httpx.TimeoutException`, and (4) malformed JSON / missing `usage`. Assert identical HTTP request payloads sent, identical return objects/dicts, identical `stdout` + exit codes, and identical raised exceptions across tracing OFF, ON, and broken-DB.
   - Run Project 1 and Project 2 unit test suites with `OBS_ENABLED=0` and `OBS_ENABLED=1` after Phases 3–4 to confirm zero behavioral change.

---

## 8. Minimal Version Scope, Soft Line Target & Cuts (~800 Runtime Lines Soft Target)

| File | Scope | Est. Lines |
|---|---|---|
| `agent_obs/sanitize.py` | Recursive dict/JSON-in-string redaction, unquoted YAML/env secret patterns (code-safe), per-message head+tail capping, `store_content=False`, HMAC `call_signature` | ~140 |
| `agent_obs/store.py` | SQLite WAL schema (`busy_timeout=300`, `NULL` defaults), dual control+step queues, lock retention + batch-failure event isolation, fail-safe counters | ~480 |
| `agent_obs/sdk.py` | `configure`, `start_run`, `step`, `wrap_client`, `score`, `flush`, `get_stats` | ~150 |
| `agent_obs/importer.py` | Project 1 & 2 JSONL importer (dedup vs live runs, `NULL` unrecorded metrics, `"completed"` != pass, shared sanitizer) | ~110 |
| `agent_obs/insights.py` | Dynamic `prices.json` cost calc + stuck-loop / slow-step / max-iter / tool-error detectors | ~100 |
| `agent_obs/server.py` | Localhost `127.0.0.1` `ThreadingHTTPServer`, `Host` validation, JSON endpoints, static routes | ~80 |
| `agent_obs/static/dashboard.html` | Runs table, filters, timeline bars (`"not recorded"` for `NULL`), `textContent`-only viewer, 4 Chart.js `4.6.3` charts | ~130 |
| **Runtime Soft Target** | *(Excludes vendored `static/chart.umd.min.js`, Project 1/2 diffs, unit tests, README; clarity beats squeezing)* | **~800–880 (soft)** |

**Explicitly cut to keep scope near ~800 lines:** No ORM, no Flask/FastAPI, no Node/React build step, no SSE streaming response parser, no WebSocket push updates, no multi-user auth/ACL, no CSV export, and no side-by-side prompt diffing or alerting in v1 (documented in Phase 8 "Next Steps").
