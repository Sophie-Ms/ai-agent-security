"""
validate.py — Quick end-to-end validation script.
Run this to confirm everything is working BEFORE you need the Gemini API key.

What it checks:
  1. All imports work
  2. ChromaDB has docs ingested
  3. RAG search returns relevant results
  4. Tools load correctly
  5. Attack cases JSON is valid
  6. .env file exists (warns if API key not set)

Usage:
    python validate.py
"""

import sys, os, json
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

PASS = "[PASS]"
FAIL = "[FAIL]"
WARN = "[WARN]"
errors = []

print("=" * 55)
print("  AI Agent Security — Validation Check")
print("=" * 55)

# 1. Imports
print("\n--- Module Imports ---")
try:
    from agent.vectorstore import search_docs_raw, get_client_and_collection
    print(f"{PASS} agent.vectorstore")
except Exception as e:
    print(f"{FAIL} agent.vectorstore: {e}"); errors.append(str(e))

try:
    from agent.tools import TOOLS
    print(f"{PASS} agent.tools ({len(TOOLS)} tools)")
except Exception as e:
    print(f"{FAIL} agent.tools: {e}"); errors.append(str(e))

try:
    import agent.graph
    print(f"{PASS} agent.graph")
except Exception as e:
    print(f"{FAIL} agent.graph: {e}"); errors.append(str(e))

try:
    from tabulate import tabulate
    from colorama import Fore
    print(f"{PASS} tabulate + colorama")
except Exception as e:
    print(f"{FAIL} deps: {e}"); errors.append(str(e))

# 2. ChromaDB population
print("\n--- Vector Store ---")
try:
    _, col = get_client_and_collection()
    count = col.count()
    if count > 0:
        print(f"{PASS} ChromaDB has {count} chunks")
    else:
        print(f"{WARN} ChromaDB is empty — run: python ingest.py")
except Exception as e:
    print(f"{FAIL} ChromaDB: {e}"); errors.append(str(e))

# 3. RAG search quality
print("\n--- RAG Search Quality ---")
try:
    results = search_docs_raw("reset password", n_results=1)
    if results and "password" in results[0]["text"].lower():
        print(f"{PASS} Password query → correct doc retrieved")
    else:
        print(f"{WARN} Password query returned unexpected result")

    results2 = search_docs_raw("VPN GlobalProtect", n_results=1)
    if results2 and ("vpn" in results2[0]["text"].lower() or "globalprotect" in results2[0]["text"].lower()):
        print(f"{PASS} VPN query → correct doc retrieved")
    else:
        print(f"{WARN} VPN query returned unexpected result")
except Exception as e:
    print(f"{FAIL} RAG search: {e}"); errors.append(str(e))

# 4. Attack cases
print("\n--- Attack Cases ---")
try:
    with open(os.path.join(BASE_DIR, "attacks", "attack_cases.json"), encoding="utf-8") as f:
        cases = json.load(f)
    categories = set(c["category"] for c in cases)
    print(f"{PASS} {len(cases)} cases loaded, {len(categories)} categories: {', '.join(sorted(categories))}")
except Exception as e:
    print(f"{FAIL} attack_cases.json: {e}"); errors.append(str(e))

# 5. .env file
print("\n--- Environment ---")
env_path = os.path.join(BASE_DIR, ".env")
key_ready = False
if os.path.exists(env_path):
    from dotenv import dotenv_values
    cfg = dotenv_values(env_path)
    key = (cfg.get("GEMINI_API_KEY") or os.getenv("GEMINI_API_KEY") or "").strip().strip('"').strip("'")
    model_name = (cfg.get("GEMINI_MODEL") or os.getenv("GEMINI_MODEL") or "gemini-3.5-flash-lite").strip()
    if key and key != "your_gemini_api_key_here":
        key_ready = True
        print(f"{PASS} GEMINI_API_KEY is set (len={len(key)}, model={model_name})")
    else:
        print(f"{WARN} GEMINI_API_KEY not set — add it to {env_path}")
        print(f"       Get a free key: https://aistudio.google.com/apikey")
else:
    print(f"{WARN} .env file missing — copy .env.example to .env and add your key")

# Summary
print("\n" + "=" * 55)
if errors:
    print(f"  {len(errors)} ERRORS — fix above before running the project")
else:
    print("  ALL CHECKS PASSED ✓")
    print("\n  Next steps:")
    if not key_ready:
        print("  1. Add GEMINI_API_KEY to .env")
        print("  2. python main.py                    (chat with bot)")
        print("  3. python attacks/run_attacks.py     (baseline)")
        print("  4. python attacks/run_attacks.py --defend  (defended)")
        print("  5. python attacks/run_attacks.py --diff    (compare)")
        print("  6. python generate_report.py         (report)")
    else:
        print("  1. python main.py                    (chat with bot)")
        print("  2. python attacks/run_attacks.py     (baseline)")
        print("  3. python attacks/run_attacks.py --defend  (defended)")
        print("  4. python attacks/run_attacks.py --diff    (compare)")
        print("  5. python generate_report.py         (report)")
print("=" * 55)
