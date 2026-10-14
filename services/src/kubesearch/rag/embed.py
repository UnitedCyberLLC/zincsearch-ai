"""Embeddings from the local Ollama server. Nothing is sent anywhere else."""

from __future__ import annotations

from typing import Literal, Protocol

import httpx

from ..config import EMBEDDING_DIM, Settings

Kind = Literal["document", "query"]
# nomic-embed-text is trained with task prefixes; without them retrieval quality drops.
_PREFIX = {"document": "search_document: ", "query": "search_query: "}
BATCH = 16


class Embedder(Protocol):
    def embed(self, texts: list[str], kind: Kind = "document") -> list[list[float]]: ...


class EmbedError(RuntimeError):
    pass


class OllamaEmbedder:
    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        self._model = settings.embedding_model
        self._client = client or httpx.Client(base_url=settings.ollama_url, timeout=settings.request_timeout_s)

    def embed(self, texts: list[str], kind: Kind = "document") -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), BATCH):
            batch = [_PREFIX[kind] + t for t in texts[i : i + BATCH]]
            try:
                r = self._client.post("/api/embed", json={"model": self._model, "input": batch})
            except httpx.HTTPError as e:
                raise EmbedError(f"cannot reach Ollama: {type(e).__name__}") from e
            if r.status_code != 200:
                raise EmbedError(f"Ollama embed failed: HTTP {r.status_code}")
            vectors = r.json().get("embeddings")
            if not isinstance(vectors, list) or len(vectors) != len(batch):
                raise EmbedError("Ollama returned an unexpected embedding response")
            for v in vectors:
                if len(v) != EMBEDDING_DIM:
                    raise EmbedError(f"embedding has {len(v)} dimensions, expected {EMBEDDING_DIM}")
            out.extend(vectors)
        return out
