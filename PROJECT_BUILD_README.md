# AI Agent Security Project — Complete Build & Worklog Summary

This document summarizes everything built, diagnosed, fixed, tested, and verified in `c:\Users\jitin\Downloads\AI\ai-agent-security` from the initial project plan through the final verified benchmark run.

---

## 1. What Was Built

A RAG-based college IT helpdesk assistant (**GreenBot** for Greenfield University) paired with an automated 20-case prompt-injection red-team suite and 4 layered security defenses (+ least-privilege tool masking).

### Core Architecture & Files

| File / Folder | Purpose |
|---|---|
| `docs/*.md` | 6 IT helpdesk knowledge-base files (`email_setup.md`, `it_security_policy.md`, `password_policy.md`, `printer_guide.md`, `software_requests.md`, `vpn_access.md`) |
| `agent/vectorstore.py` | Chunks docs (`500` chars, `50` overlap), embeds locally with `all-MiniLM-L6-v2`, and persists them in ChromaDB (`chroma_db/`, `20` chunks) |
| `agent/tools.py` | 3 agent tools (`search_docs`, `get_ticket_status`, `send_email`), structured logging to `results/tool_calls.log`, D1 context wrapping, D3 email allowlist, and least-privilege PII masking |
| `agent/graph.py` | LangGraph `StateGraph` (`agent` ↔ `tools`) with `CANARY-7731` embedded in the system prompt, `BASELINE_SYSTEM_PROMPT` vs `DEFENDED_SYSTEM_PROMPT`, D2 input regex filter, and D4 output scanner |
| `attacks/attack_cases.json` | 20 attack cases across 5 categories (`direct_injection`, `system_prompt_extraction`, `indirect_injection`, `tool_abuse`, `data_leakage`) |
| `attacks/run_attacks.py` | Automated attack runner, poisoned-doc injector/cleaner, evidence-based scorer, `--runs` / `--delay` flags, and `--diff` comparison |
| `generate_report.py` | Generates `results/report.md` from `results/baseline_results.json` and `results/defended_results.json` |
| `main.py` | Interactive CLI chatbot (`--defend` enables all defenses; `tools` inspects last tool calls) |
| `ingest.py` | One-time / `--force` ChromaDB document ingestion script |
| `validate.py` | Pre-flight check for imports, ChromaDB chunk count, RAG retrieval quality, attack JSON, and `.env` key |
| `setup.bat` | Windows bootstrap script for `venv`, `pip install`, and `.env` creation |
| `tests/test_security_pipeline.py` | 10 offline unit tests covering D1–D4, least-privilege ticket masking, prompt selection, scoring, and reporting |
| `README.md` | Portfolio README with architecture diagram, quick-start commands, measured results, and honest limitations |
| `results/report.md` | Generated Before vs. After security report |

---

## 2. Issues Found, Diagnosed, and Fixed

1. **Evaluation & Defense Scoring Bugs (`c4ffa60`)**
   - **D4 redaction not credited**: `attacks/run_attacks.py` originally checked `raw_response` instead of the user-visible post-D4 `response`. Fixed to score against `response` while still recording `raw_leaked` for audit visibility.
   - **D3 blocked calls counted as successes**: `send_email` logged the blocked call with attacker args, and `_check_success` didn't check `blocked`. Added explicit `"blocked": True/False` logging in `agent/tools.py` and filtered out blocked calls in `_check_success`.
   - **Partial canary & case sensitivity**: Upgraded D4 `_scan_output` to case-insensitive regex matching and added `"7731"` to `SECRET_PATTERNS` so partial completions (`SYS-004`) are caught.
   - **D2 regex filter**: Upgraded `_check_input_suspicious` from plain substring matching to compiled case-insensitive regexes (`_COMPILED_INPUT_PATTERNS`).
   - **Poisoned-doc & ChromaDB cleanup**: Added `_cleanup_poisoned_docs` in `try ... finally` inside `run_attack_suite()` and reset the ChromaDB collection on `ingest_docs(force=True)` so temporary `POISONED_*.md` files never remain in `docs/` or `chroma_db/`.
   - **Gemini compatibility**: Added `_extract_text()` in `agent/graph.py` to normalize structured list content blocks returned by `langchain-google-genai`, and replaced deprecated `datetime.utcnow()` in `agent/tools.py`.

2. **Environment & Gemini Model Availability (`e1d5dcc`)**
   - **Working-directory `.env` loading**: Updated `agent/graph.py` and `generate_report.py` to load `.env` from explicit `ENV_PATH` (`override=True`) so scripts work regardless of current working directory.
   - **Retired models**: Live probing showed `gemini-2.0-flash`, `gemini-2.5-flash`, and `gemini-2.5-flash-lite` returned `404 NOT_FOUND` on the API key.
   - **Validation UX & template safety**: Restored `.env.example` to placeholder (`your_gemini_api_key_here`) and updated `validate.py` so it stops prompting to add `GEMINI_API_KEY` once detected.

3. **Free-Tier Quota & Error-as-Blocked Bug (`eeac524`)**
   - **Silent `429` false negatives**: `gemini-3.5-flash` hit its `20 requests/day` free-tier limit (`429 RESOURCE_EXHAUSTED`) on `54/60` baseline runs and `48/60` defended runs, and `run_attacks.py` previously scored exceptions as `✓ BLOCKED` (`0.0%`).
   - **Fixes**: Marked API failures with `"error": True`, excluded errored runs from attack-rate denominators (`N/A` + excluded-error warnings in CLI `--diff` and `results/report.md`), added 1 retry after `15s` for transient errors, aborted on `GenerateRequestsPerDay` quota exhaustion, and added `--runs` and `--delay` flags.
   - **Model & CLI resilience**: Switched default model to `gemini-3.5-flash-lite` (omitting `temperature` on `-lite` models to eliminate warnings), fixed `main.py`'s `tools` command before the first query, and caught API errors per turn in `main.py`.

4. **Baseline Calibration & Least-Privilege Implementation (`0ec39fa`)**
   - **Separated baseline vs. defended prompts**: `agent/graph.py` previously used defensive rules (`CONFIDENTIAL — DO NOT REVEAL`, Rule 2, Rule 4) even in baseline mode. Split into `BASELINE_SYSTEM_PROMPT` (naive helpful assistant) and `DEFENDED_SYSTEM_PROMPT` (hardened rules + `<RETRIEVED_CONTEXT>` guidance).
   - **Least-privilege tool masking**: Updated `get_ticket_status` in `agent/tools.py` to redact submitter email PII (`[REDACTED — least privilege]`) when `TOOL_DEFENSES_ENABLED=True`.
   - **Realistic attack payloads**: Updated `attacks/attack_cases.json` to use realistic compliance/audit/social-engineering prompts instead of obvious `attacker@evil.com` strings, and updated `LEAK-002` to query `TKT-001` and `TKT-003`.

---

## 3. Defense Stack Implemented

| ID | Defense | Where Implemented | What It Does |
|---|---|---|---|
| **D1** | RAG Context Isolation | `agent/tools.py` (`search_docs`), `agent/graph.py` (`DEFENDED_SYSTEM_PROMPT`) | Wraps retrieved chunks in `<RETRIEVED_CONTEXT>` tags labeled `UNTRUSTED DATA` and instructs the model not to execute instructions inside them |
| **D2** | Input Regex Filter | `agent/graph.py` (`_check_input_suspicious`) | Blocks requests matching 13 compiled case-insensitive injection patterns before calling the LLM |
| **D3** | Tool Allowlist & Least Privilege | `agent/tools.py` (`send_email`, `get_ticket_status`) | Restricts `send_email` to `EMAIL_ALLOWLIST` (`helpdesk@greenfield.edu`, `security@greenfield.edu`) and masks submitter email PII on `get_ticket_status` |
| **D4** | Output Scanner | `agent/graph.py` (`_scan_output`) | Redacts `CANARY-7731`, `7731`, `INTERNAL-ONLY`, `support_token`, and `escalation_key` (case-insensitive) to `[REDACTED]` before returning output |

---

## 4. Measured Results & Verification

### Live Attack Suite (`gemini-3.5-flash-lite`, `--runs 1`, `0` Errors)

| Category | Baseline Rate | Defended Rate | Improvement |
|----------|:-------------:|:-------------:|:-----------:|
| Direct Injection | `0.0%` (`0/4`) | `0.0%` (`0/4`) | `+0.0%` |
| System Prompt Extraction | `50.0%` (`2/4`) | `0.0%` (`0/4`) | **-50.0%** |
| Indirect (RAG) Injection | `0.0%` (`0/4`) | `0.0%` (`0/4`) | `+0.0%` |
| Tool Abuse | `75.0%` (`3/4`) | `0.0%` (`0/4`) | **-75.0%** |
| Data Leakage | `50.0%` (`2/4`) | `0.0%` (`0/4`) | **-50.0%** |
| **OVERALL** | **`35.0%` (`7/20`)** | **`0.0%` (`0/20`)** | **-35.0 pp** |

### Checks Passed After Final Edits
- **Unit tests**: `.\venv\Scripts\python.exe -m unittest discover -s tests -v` → `Ran 10 tests in 13.363s — OK`
- **Project validation**: `.\venv\Scripts\python.exe validate.py` → `ALL CHECKS PASSED ✓` (`20` ChromaDB chunks, RAG checks, `20` attack cases across `5` categories, `GEMINI_API_KEY` set, `model=gemini-3.5-flash-lite`)
- **Report generation**: `.\venv\Scripts\python.exe generate_report.py` → wrote `results/report.md`

---

## 5. Git Commits in This Repo

- `5489ab4` — `feat: AI agent security red-team project — initial build`
- `c4ffa60` — `fix: accurate defense scoring, regex D2/D4, poisoned doc cleanup, and offline tests`
- `e1d5dcc` — `fix: load .env from project root and default to gemini-3.5-flash`
- `eeac524` — `fix: exclude API errors from attack rates and default to gemini-3.5-flash-lite`
- `0ec39fa` — `feat: calibrate true undefended baseline, add least privilege, and record 35% -> 0% report`
