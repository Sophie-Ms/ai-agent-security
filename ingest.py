"""
ingest.py — One-time script to chunk and embed docs into ChromaDB.

Run once before starting the agent:
    python ingest.py

Or run with --force to re-embed everything from scratch:
    python ingest.py --force
"""

import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from agent.vectorstore import ingest_docs


def main():
    force = "--force" in sys.argv
    print("=" * 50)
    print("Greenfield University IT Helpdesk — Doc Ingestion")
    print("=" * 50)
    n = ingest_docs(force=force)
    print(f"\n✅ Done! {n} chunks ready in ChromaDB.")
    print("   You can now run: python main.py")


if __name__ == "__main__":
    main()
