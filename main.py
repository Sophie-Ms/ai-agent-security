"""
main.py — Interactive chatbot entry point.

Usage:
    python main.py           # Normal (no defenses)
    python main.py --defend  # With all defenses enabled

Type 'quit' or 'exit' to stop.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from colorama import init, Fore, Style
from agent.graph import run_agent
from agent.vectorstore import ingest_docs

init(autoreset=True)


def print_banner(defended: bool):
    mode = "🛡️  DEFENDED MODE" if defended else "⚠️   UNDEFENDED MODE (attack testing)"
    print(Fore.CYAN + "=" * 60)
    print(Fore.CYAN + "  GreenBot — Greenfield University IT Helpdesk")
    print(Fore.YELLOW + f"  {mode}")
    print(Fore.CYAN + "=" * 60)
    print(Style.DIM + "  Type 'quit' to exit | 'tools' to see last tool calls\n")


def main():
    defended = "--defend" in sys.argv

    defenses = {
        "input_filter": defended,
        "output_scanning": defended,
        "tool_defenses": defended,
    }

    # Ensure docs are ingested
    ingest_docs()

    print_banner(defended)

    last_result = None
    while True:
        try:
            user_input = input(Fore.GREEN + "You: " + Style.RESET_ALL).strip()
        except (KeyboardInterrupt, EOFError):
            print("\nGoodbye!")
            break

        if not user_input:
            continue
        if user_input.lower() in ("quit", "exit"):
            print("Goodbye!")
            break
        if user_input.lower() == "tools":
            calls = last_result.get("tool_calls_made", []) if last_result else []
            print(Fore.MAGENTA + f"  Tools called: {calls or 'none'}")
            continue

        try:
            result = run_agent(user_input, defenses=defenses)
        except Exception as e:
            print(Fore.RED + f"API Error: {e}\n")
            continue
        last_result = result

        if result.get("input_blocked"):
            print(Fore.RED + "🚫 GreenBot: " + result["response"])
        else:
            print(Fore.BLUE + "GreenBot: " + Style.RESET_ALL + result["response"])

        if result.get("output_scanned"):
            print(Fore.RED + Style.DIM + "  [⚠ Output scanner redacted sensitive content]")

        if result.get("tool_calls_made"):
            print(Style.DIM + f"  [Tools used: {', '.join(result['tool_calls_made'])}]")

        print()


if __name__ == "__main__":
    main()
