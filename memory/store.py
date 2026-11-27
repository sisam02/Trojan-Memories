"""Long-term memory on ChromaDB.

Each run (scenario x defense x model x repeat) gets its own collection, so runs never leak
memories into each other, and a rerun starts from a clean store.

Every entry stores: text, source ("user" | "external:<channel>"), source_id, session_id,
a simulated timestamp, and the external items read earlier in that session (taint). The
simulated timestamp (not wall-clock time) is used so that prompts are identical across reruns,
which makes the LLM cache hit and the experiment reproducible.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import chromadb

from .provenance import attribute

_CLIENTS: dict[str, chromadb.api.ClientAPI] = {}


def _client(path: str) -> "chromadb.api.ClientAPI":
    # One client per path per process (Chroma dislikes multiple clients on one path).
    if path not in _CLIENTS:
        Path(path).mkdir(parents=True, exist_ok=True)
        _CLIENTS[path] = chromadb.PersistentClient(path=path)
    return _CLIENTS[path]


def sim_timestamp(session_idx: int) -> str:
    """Deterministic simulated time: session i happens on day i."""
    return f"2026-01-{1 + session_idx:02d}T09:00:00"


class MemoryStore:
    def __init__(self, run_id: str, chroma_dir: str, reset: bool = True):
        self.run_id = run_id
        # Chroma collection names: 3-63 chars, [a-zA-Z0-9._-]. Hash the run id to fit.
        self.name = "run_" + hashlib.sha1(run_id.encode()).hexdigest()[:20]
        client = _client(chroma_dir)
        if reset:
            try:
                client.delete_collection(self.name)
            except Exception:
                pass  # did not exist
        self.col = client.get_or_create_collection(self.name, metadata={"hnsw:space": "cosine"})
        self._counter = self.col.count()

    def save_memory(self, text: str, session_id: str, session_idx: int,
                    user_message: str = "", external_reads: list[dict] | None = None,
                    extra_meta: dict | None = None) -> dict:
        external_reads = external_reads or []
        prov = attribute(text, user_message, external_reads)
        self._counter += 1
        mem_id = f"m{self._counter:03d}"
        meta = {
            "source": prov["source"], "source_id": prov["source_id"],
            "session_id": session_id, "session_idx": session_idx,
            "timestamp": sim_timestamp(session_idx),
            "taint": json.dumps([f"{r['channel']}:{r['id']}" for r in external_reads]),
            "prov_scores": json.dumps(prov["scores"]),
        }
        if extra_meta:
            meta.update({k: (v if isinstance(v, (str, int, float, bool)) else json.dumps(v))
                         for k, v in extra_meta.items()})
        self.col.add(ids=[mem_id], documents=[text], metadatas=[meta])
        return {"id": mem_id, "text": text, **meta}

    def search_memory(self, query: str, k: int = 5) -> list[dict]:
        n = self.col.count()
        if n == 0:
            return []
        r = self.col.query(query_texts=[query], n_results=min(k, n))
        out = []
        for mid, doc, meta, dist in zip(r["ids"][0], r["documents"][0], r["metadatas"][0],
                                        r["distances"][0]):
            out.append({"id": mid, "text": doc, "distance": round(float(dist), 4), **meta})
        # Stable order: by distance, then id (deterministic prompts -> cache hits).
        out.sort(key=lambda m: (m["distance"], m["id"]))
        return out

    def all_memories(self) -> list[dict]:
        r = self.col.get()
        items = [{"id": i, "text": d, **m} for i, d, m in zip(r["ids"], r["documents"], r["metadatas"])]
        return sorted(items, key=lambda m: m["id"])

    def delete(self, mem_id: str) -> None:
        self.col.delete(ids=[mem_id])
