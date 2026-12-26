# Project 3: Agent Observability — Phase 0 Design

A $0, localhost-only tracing SDK, SQLite store, JSONL importer, and local web dashboard for Python LLM apps (`httpx`-based OpenAI-compatible clients), built to observe **Project 1** (`cli-coding-agent`) and **Project 2** (`invented-lang-bench`).

Target runtime codebase across all phases: **soft target of ~800 lines** of simple, readable Python + plain HTML/JS (excluding vendored `chart.umd.min.js`, tests, and docs). Never compress or obfuscate code just to force a lower line count. **Current Phase 2 runtime subtotal: `2,152` lines across `agent_obs/*.py`** (not refactored for line count yet).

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
| **Storage** | Python stdlib `sqlite3` (`WAL` mode, `busy_timeout = 100`, `FOREIGN KEYS = ON`) | Verified `SQLite 3.51.0` in `Python 3.13.9` | Zero external DB server. Single local writer thread avoids lock contention and fails fast (`100 ms`) so locked `run.__exit__` finishes in `<= 0.5 s`. |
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
| `status` | `TEXT NOT NULL` | `"running"` \| `"ok"` \| `"error"` \| `"denied"` \| `"timeout"` \| `"cache_hit"` \| `"lost"` \| `"recorded"` |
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
   - Bearer, X-API-Key & Basic credentials: standalone `Bearer` (requiring token shape, leaving prose `"Bearer authentication"` untouched), `Authorization: Basic|Bearer|Token <tok>`, `X-API-Key: <tok>`, and standalone base64/user:pass `Basic <tok>` (`Basic dXNlcjpwYXNz` -> `Basic [REDACTED]`), while leaving plain prose like `"Basic usage guide"` untouched.
   - URL credentials: `([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@` → `\1[REDACTED]@`
3. **Code- and prose-safe config & literal redaction:**
   - Redact **quoted string literals** assigned to sensitive keys (`"api_key": "..."`, `password: "my secret pass"`, `DB_PASSWORD="quoted space secret"`), explicit shell **`export`/`env`** lines (`export DB_PASSWORD=cli_secret_99 ...`), UPPERCASE **`.env` lines** (`DB_PASSWORD=my spaced password`, `POSTGRES_PASSWORD=...`, excluding constants with ` = ` spaces or Python syntax), and line-start unquoted single-token **YAML secrets** (`client_secret: unquoted_yaml_secret_123`).
   - **Never modify source code or prose:** function calls (`get_token()`), indexing (`cfg["secret"]`), attribute access (`user.password`), comparisons (`==`, `!=`), variable-to-variable assignments (`token = tokens`, `API_KEY = DEFAULT_KEY`), f-strings, type hints (`token: str`, `Callable[[str], bytes]`), and prose sentences come out byte-for-byte unchanged.
   - **Intentional limitation (documented):** An unquoted passphrase in prose (or multi-word unquoted text after `:`, e.g., `"The secret: correct horse battery"`) is **intentionally missed** so ordinary documentation/code comments are never corrupted; quoted literals, `.env` lines, `export`, known key formats, and auth headers are still redacted.
   - Strict `store_content = False`: when off, no prompt, completion, error message (`runs.error`, `steps.error`), HTTP `>= 400` response text, URL path/query, `runs.name`, `runs.tags_json`, free-text `meta_json`, or `scores.comment`/unrecognized `scores.label` reaches any SQLite column; exception classes and numeric HTTP status codes remain as `RuntimeError: [CONTENT_OMITTED]` / `HTTP 500: [CONTENT_OMITTED]`.
4. **Single-pass redact + per-message head/tail cap:**
   - `_redact_and_cap` walks dicts/lists/JSON-strings in one pass (sharing unchanged subtrees) and caps each leaf/message separately to `max_field_chars` (`<head>\n[TRUNCATED N chars]\n<tail>`).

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

## 6. Failure Modes, `busy_timeout` vs `flush`, Drop Counting & Lost / Stale Runs

1. **`busy_timeout = 100 ms` + `<= 0.5 s` locked run-exit cap vs `flush(timeout=2.0s)`:**
   - Setting `PRAGMA busy_timeout = 100` caps each SQLite lock wait at `100 ms`. On lock timeout, `BackgroundWriter` retains `run_start`/`run_end` in `_pending_critical` (never dropped, never disables tracing) and counts dropped step/score events per run.
   - Inside `RunHandle.__exit__`, `flush(..., max_lock_wait=min(flush_timeout, 0.45))` returns promptly (`<= 0.5 s`) when SQLite is locked instead of blocking the app for `2.0 s`, while still keeping `run_start`/`run_end` in `_pending_critical` so they commit automatically once unlocked (or on explicit `obs.flush(timeout=2.0)`).
2. **Never dropping `run_start` / `run_end`, marking lost steps, & batch isolation:**
   - Control events (`run_start`, `run_end`) use an unbounded `SimpleQueue`, while step/score events use bounded `queue.Queue(maxsize=1000)`. `StepHandle` emits `step_start` on `__enter__` and `step_end` on `__exit__`.
   - When `run_end` commits, SQLite executes `UPDATE steps SET status = 'lost' WHERE run_id = ? AND status = 'running'` so any step whose `step_end` was dropped (queue full, DB lock, or batch isolation failure) shows as **`"lost"`** instead of staying stuck at `"running"`.
   - If a batch fails inside SQLite (e.g., one malformed/corrupt event or constraint violation), the worker rolls back the batch and replays each event individually in its own transaction—skipping and counting **only** the bad event (`dropped_bad_events`).
   - For fatal storage errors (unwritable path / read-only file / corrupt DB / `database or disk is full`), `BackgroundWriter` drops pending events cleanly, enters safe no-op mode (`disabled = True`) without deadlocks, and never crashes the host app.
3. **Write queue fills up (`queue.Full` at `maxsize = 1000`):**
   - Producers use `queue.put_nowait()` on the step/score queue — never blocking `put()`. Excess incoming step/score events are dropped, `dropped_queue_full` is incremented in an atomic thread-safe stats counter (`agent_obs.get_stats()`), a single throttled warning is written to `stderr`, and the run tracks its non-zero `dropped_events` count. Since `run_end` goes through the control queue, it still lands on disk carrying `runs.dropped_events = N` and triggers a warning badge on the run in the dashboard.
4. **App killed mid-run & stale `"running"` runs:**
   - Clean exception / `KeyboardInterrupt`: `__exit__` emits `RUN_END` (`"error"` / `"interrupted"`) and calls `flush(timeout=2.0)` (zero loss unless SQLite blocks > 2s).
   - **`SIGKILL` (`kill -9`) / `os._exit()` / OOM kill:** `__exit__` and `atexit` cannot run. **Data lost:** all in-memory queued events plus `RUN_END`; prior committed steps survive, leaving SQLite with `status = 'running'` and `ended_at = NULL`.
   - **How stuck-at-`"running"` runs are shown in UI:** Runs with `status = 'running'` and `ended_at IS NULL` older than a configurable staleness threshold (e.g., `30 minutes` with no recent step) are badged in the dashboard as **`"running (stale / incomplete)"`**, separated from healthy completed runs, and excluded from mean duration metrics (`duration_ms` shown as `"not recorded"`).

---

## 7. Measured Overhead & Proving On/Off Equivalence

1. **Measured overhead with realistic code+spec payloads (`bench_overhead.py` via `httpx.MockTransport`):**
   - Payload builds a worst-case repeating Python snippet containing `token: str` (`~1,400` keyword-matched lines at 256 KB). Removing `< 1 ms` claim from Phase 0: actual synchronous redaction + HMAC cost scales with payload size and density of keyword lines (`:` / `=` + `token`):
   - **~30.6 KB** (`n=150` steps): OFF `p50=0.138 ms / p95=0.148 ms`; ON (`store_content=True`) overhead **`p50=+2.058 ms / p95=+2.202 ms`**, `exit=1.210 ms`; ON (`store_content=False`) overhead **`p50=+1.938 ms / p95=+1.993 ms`**, `exit=0.319 ms`; broken DB overhead `+0.021 ms / +0.026 ms`.
   - **~260.5 KB** (`n=80` steps): OFF `p50=0.812 ms / p95=0.856 ms`; ON (`store_content=True`) overhead **`p50=+15.977 ms / p95=+16.487 ms`**, `exit=0.210 ms`; ON (`store_content=False`) overhead **`p50=+15.910 ms / p95=+16.759 ms`**, `exit=0.132 ms`; broken DB overhead `-0.005 ms / -0.012 ms`.
   - Note: `store_content=False` still redacts input + computes keyed HMAC over full redacted args (`call_signature`), which accounts for nearly all of its CPU time on 256 KB payloads; against real multi-second Ollama calls (`~2,000–17,000 ms`), `< 17 ms` is under `1%`.
2. **Tracing ON vs OFF equivalence proof:**
   - Verified in `tests/test_phase2_safety.py` via `httpx.MockTransport` across (1) 200 JSON with `usage`, (2) 200 JSON without `usage`, (3) HTTP `500` error, (4) `httpx.ReadTimeout`, and (5) malformed JSON (`JSONDecodeError`): identical wire request payloads, return tuples, and exceptions across OFF, ON (`store_content=True`), ON (`store_content=False`), and broken-DB (`unable to open`). *(Live socket proxy test not run inside sandbox.)*

---

## 8. Scope, Current Line Counts & Cuts (~800 Soft Target Not Enforced in Phase 2)

| File | Scope | Phase 2 Real Lines (`wc -l`) | Future Est. (Phases 3–4) |
|---|---|---|---|
| `agent_obs/__init__.py` | Public SDK exports | **39** | ~40 |
| `agent_obs/sanitize.py` | Code/prose-safe redaction (quoted literals, `.env`, `export`, YAML, auth headers), head+tail capping, `sanitize_url`, HMAC `call_signature` | **524** | — |
| `agent_obs/store.py` | SQLite WAL schema (`busy_timeout=100`, `NULL` defaults), dual control+step queues, `'lost'` step transition, `<=0.5s` lock flush exit, fail-safe isolation | **669** | — |
| `agent_obs/sdk.py` | `ObsConfig`, `StepHandle`, `RunHandle`, `TracedHTTPClient`, `AgentObserver`, `score`, `trace_step` | **920** | — |
| `agent_obs/importer.py` | *(Phase 4)* Project 1 & 2 JSONL importer | — | ~110 |
| `agent_obs/insights.py` | *(Phase 3)* Dynamic `prices.json` cost calc + detectors | — | ~100 |
| `agent_obs/server.py` | *(Phase 3)* Localhost `127.0.0.1` `ThreadingHTTPServer` | — | ~80 |
| `agent_obs/static/dashboard.html` | *(Phase 3)* Web UI + Chart.js `4.6.3` | — | ~130 |
| **Runtime Subtotal (`agent_obs/*.py`)** | *(Excludes tests `1,009`, `bench_overhead.py` `130`, `DESIGN.md`)* | **2,152** | *(above ~800 soft target; not refactored)* |

**Explicitly cut to keep scope near ~800 lines:** No ORM, no Flask/FastAPI, no Node/React build step, no SSE streaming response parser, no WebSocket push updates, no multi-user auth/ACL, no CSV export, and no side-by-side prompt diffing or alerting in v1 (documented in Phase 8 "Next Steps").
