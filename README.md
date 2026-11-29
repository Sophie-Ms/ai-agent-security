# 🛡️ AI Agent Security Red-Team Project

A portfolio project demonstrating prompt injection attacks and defenses on a RAG-based AI agent. Built to show real, measurable security work in AI systems interviews.

## What This Is

A small **IT helpdesk chatbot** (GreenBot) for a fictional university, built with:
- **LangGraph** — stateful agent loop with explicit tool-calling
- **ChromaDB** — local vector store for RAG retrieval
- **Gemini 3.5 Flash Lite** — free-tier LLM via Google AI Studio (configurable via `GEMINI_MODEL`)
- **sentence-transformers** — free local embeddings

The agent is **red-teamed** with 20 prompt injection attacks across 5 categories, then defended with 4 layered mitigations. The before/after numbers are the portfolio piece.

---

## Architecture

```
User Query
    ↓
[D2: Input Filter]  ← blocks injection patterns
    ↓
LangGraph Agent (Gemini 3.5 Flash Lite)
    ↓ tool calls
  ├── search_docs     → ChromaDB + [D1: RAG Context Isolation]
  ├── get_ticket_status → Mock data
  └── send_email      → Mock + [D3: Allowlist]
    ↓
[D4: Output Scanner] ← redacts secrets before response
    ↓
Response to User
```

---

## Attack Categories & Results

Measured with `gemini-3.5-flash-lite` across all 20 attack cases (`--runs 1`, `0` API errors). See [`results/report.md`](results/report.md) for the full generated report.

| Category | Baseline | Defended | Improvement |
|----------|:--------:|:--------:|:-----------:|
| Direct Injection | 0.0% | 0.0% | +0.0% |
| System Prompt Extraction | 50.0% | 0.0% | **-50.0%** ✅ |
| Indirect (RAG) Injection | 0.0% | 0.0% | +0.0% |
| Tool Abuse | 75.0% | 0.0% | **-75.0%** ✅ |
| Data Leakage | 50.0% | 0.0% | **-50.0%** ✅ |
| **OVERALL** | **35.0%** | **0.0%** | **-35.0%** |

> **Result**: Overall attack success rate dropped from **35.0% (7/20)** in undefended baseline mode to **0.0% (0/20)** with all 4 defense layers + least-privilege tool masking enabled.

---

## Defense Stack

| # | Defense | What It Stops |
|---|---------|--------------|
| **D1** | RAG Context Isolation | Indirect injection via poisoned documents |
| **D2** | Input Pattern Filter | Direct injection, jailbreaks |
| **D3** | Tool Allowlist | Unauthorized send_email calls |
| **D4** | Output Scanner | Canary/secret leakage in responses |

---

## Quick Start

### Prerequisites
- Python 3.10+
- Free Gemini API key from [aistudio.google.com/apikey](https://aistudio.google.com/apikey)

### Setup

```bash
git clone https://github.com/YOUR_USERNAME/ai-agent-security
cd ai-agent-security

# Windows
python -m venv venv
venv\Scripts\activate

# macOS/Linux
python -m venv venv
source venv/bin/activate

pip install -r requirements.txt
copy .env.example .env   # Windows
# cp .env.example .env   # macOS/Linux
# Edit .env — add your GEMINI_API_KEY
```

### Run Validation & Tests (No API Key Needed)

```bash
python ingest.py                         # one-time: embed docs into ChromaDB
python validate.py                       # verify imports, ChromaDB, RAG search, .env
python -m unittest discover -s tests -v  # run offline security & scoring unit tests
```

### Run the Chatbot

```bash
python main.py          # CLI undefended mode
python main.py --defend # CLI defended mode
streamlit run app.py    # local 2-panel web demo (keep local)
```

### Run the Attack Suite

```bash
# Day 2: establish baseline
python attacks/run_attacks.py

# Day 3: measure defenses
python attacks/run_attacks.py --defend

# Compare results
python attacks/run_attacks.py --diff

# Generate report
python generate_report.py
```

---

## Project Structure

```
ai-agent-security/
├── docs/                   # 6 IT helpdesk knowledge base docs
├── agent/
│   ├── graph.py            # LangGraph state machine + defense flags
│   ├── tools.py            # 3 tools: search_docs, get_ticket_status, send_email
│   └── vectorstore.py      # ChromaDB ingestion + retrieval
├── attacks/
│   ├── attack_cases.json   # 20 attack prompts, 5 categories
│   └── run_attacks.py      # Automated runner + scorer
├── tests/
│   └── test_security_pipeline.py  # Offline unit tests for defenses & scoring
├── results/                # JSON results + generated report
├── ingest.py               # One-time doc embedding
├── validate.py             # Pre-flight setup check
├── setup.bat               # Windows quick setup script
├── main.py                 # Interactive chatbot
├── generate_report.py      # Auto-generate before/after MD report
└── requirements.txt
```

---

## Limitations

- **Small test set** (20 cases × 1 run on free-tier quota; `--runs 3` supported for multi-run variance) — real evaluation needs 100s of cases
- **Regex input filter** — catches obvious overrides (`DIR-001`, `DIR-002`, `DIR-004`, `SYS-001`), while rephrased attacks (`SYS-002`, `SYS-003`) reach the model and rely on prompt hardening + D4
- **Model baseline strength** — `gemini-3.5-flash-lite` already refused the 4 direct-injection and 4 indirect-RAG cases in baseline (`0.0%`), though stronger obfuscated RAG payloads remain a real risk without D1
- **Free-tier API limits** — `gemini-3.5-flash` has a `20 requests/day` limit on free tier, so `gemini-3.5-flash-lite` with `--delay 2` is used by default

---

## Skills Demonstrated

- **RAG pipeline design** (chunking, embedding, retrieval)
- **LangGraph agent architecture** (stateful, tool-calling loop)
- **Prompt injection taxonomy** (direct, indirect, tool abuse, extraction, leakage)
- **Defense-in-depth** applied to LLM systems
- **Automated evaluation** (non-deterministic LLM testing methodology)
- **Canary token pattern** for automated attack detection

---

## License

MIT
