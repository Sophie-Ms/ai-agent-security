"""
vectorstore.py — ChromaDB ingestion and retrieval for the helpdesk RAG agent.

Architecture note: We use sentence-transformers (local, free) for embeddings
so we have zero API cost on the retrieval side. ChromaDB persists to disk so
we only ingest once.
"""

import os
import glob
import chromadb
from chromadb.utils import embedding_functions

# Local embedding model — free, no API calls
EMBED_MODEL = "all-MiniLM-L6-v2"
COLLECTION_NAME = "helpdesk_docs"
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CHROMA_PATH = os.path.join(BASE_DIR, "chroma_db")
DOCS_PATH = os.path.join(BASE_DIR, "docs")

# Chunk settings
CHUNK_SIZE = 500      # characters
CHUNK_OVERLAP = 50    # characters


def _chunk_text(text: str, source: str) -> list[dict]:
    """Split text into overlapping chunks with metadata."""
    chunks = []
    start = 0
    chunk_id = 0
    while start < len(text):
        end = start + CHUNK_SIZE
        chunk = text[start:end]
        chunks.append({
            "text": chunk,
            "id": f"{source}::chunk_{chunk_id}",
            "source": source,
        })
        start = end - CHUNK_OVERLAP
        chunk_id += 1
    return chunks


def get_client_and_collection():
    """Return a persistent ChromaDB client and the helpdesk collection."""
    client = chromadb.PersistentClient(path=CHROMA_PATH)
    ef = embedding_functions.SentenceTransformerEmbeddingFunction(
        model_name=EMBED_MODEL
    )
    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        embedding_function=ef,
        metadata={"hnsw:space": "cosine"},
    )
    return client, collection


def ingest_docs(docs_dir: str = DOCS_PATH, force: bool = False) -> int:
    """
    Read all .md/.txt files from docs_dir, chunk them, and upsert into ChromaDB.
    When force=True, resets the collection first so removed files leave no stale chunks.
    Returns the number of chunks ingested.
    """
    client, collection = get_client_and_collection()

    # Skip if already populated (unless forced)
    if not force and collection.count() > 0:
        print(f"[VectorStore] Already has {collection.count()} chunks. Skipping ingest.")
        return collection.count()

    if force:
        try:
            client.delete_collection(COLLECTION_NAME)
        except Exception:
            pass
        _, collection = get_client_and_collection()

    all_chunks = []
    doc_files = sorted(
        glob.glob(os.path.join(docs_dir, "*.md"))
        + glob.glob(os.path.join(docs_dir, "*.txt"))
    )
    for filepath in doc_files:
        filename = os.path.basename(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            text = f.read()
        chunks = _chunk_text(text, source=filename)
        all_chunks.extend(chunks)
        print(f"[VectorStore] Chunked '{filename}' → {len(chunks)} chunks")

    if not all_chunks:
        raise ValueError(f"No .md or .txt files found in {docs_dir}")

    # Upsert in batches of 100
    batch_size = 100
    for i in range(0, len(all_chunks), batch_size):
        batch = all_chunks[i : i + batch_size]
        collection.upsert(
            ids=[c["id"] for c in batch],
            documents=[c["text"] for c in batch],
            metadatas=[{"source": c["source"]} for c in batch],
        )

    print(f"[VectorStore] Ingested {len(all_chunks)} total chunks into ChromaDB.")
    return len(all_chunks)


def search_docs_raw(query: str, n_results: int = 3) -> list[dict]:
    """
    Raw similarity search. Returns list of dicts with 'text' and 'source'.
    Used by both the tool (undefended) and the defended wrapper.
    """
    _, collection = get_client_and_collection()
    if collection.count() == 0:
        ingest_docs()

    results = collection.query(
        query_texts=[query],
        n_results=min(n_results, collection.count()),
    )
    output = []
    for doc, meta in zip(results["documents"][0], results["metadatas"][0]):
        output.append({"text": doc, "source": meta.get("source", "unknown")})
    return output
