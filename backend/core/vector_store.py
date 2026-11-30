"""Optional Qdrant Cloud knowledge retrieval using local FastEmbed vectors."""

import hashlib
import uuid
from pathlib import Path
from typing import Any

from core.config import settings


class QdrantNotConfigured(RuntimeError):
    pass


def _client_and_models():
    try:
        from qdrant_client import QdrantClient, models
    except ImportError as exc:
        raise QdrantNotConfigured(
            "Install qdrant-client[fastembed] to enable semantic retrieval"
        ) from exc

    # Cloud cluster mode if URL & API key are configured
    if settings.QDRANT_URL and settings.QDRANT_URL.startswith(("http://", "https://")) and settings.QDRANT_API_KEY:
        client = QdrantClient(url=settings.QDRANT_URL, api_key=settings.QDRANT_API_KEY, timeout=10)
    else:
        # High-performance local embedded mode (zero setup required)
        storage_path = Path(__file__).resolve().parents[1] / "qdrant_storage"
        storage_path.mkdir(parents=True, exist_ok=True)
        client = QdrantClient(path=str(storage_path))

    return client, models


def _ensure_collection(client, models) -> None:
    collection = settings.QDRANT_COLLECTION
    if client.collection_exists(collection_name=collection):
        return
    vector_size = client.get_embedding_size(settings.QDRANT_EMBEDDING_MODEL)
    client.create_collection(
        collection_name=collection,
        vectors_config=models.VectorParams(size=vector_size, distance=models.Distance.COSINE),
    )


def upsert_documents(documents: list[dict[str, Any]]) -> int:
    """Index approved text chunks. Each item requires `text` and `source` fields."""
    if not documents:
        return 0
    client, models = _client_and_models()
    try:
        _ensure_collection(client, models)
        ids = []
        payloads = []
        vectors = []
        for item in documents:
            text = str(item["text"]).strip()
            source = str(item["source"]).strip()
            if not text or not source:
                continue
            point_hash = hashlib.sha256(f"{source}\0{text}".encode("utf-8")).hexdigest()[:32]
            ids.append(str(uuid.UUID(hex=point_hash)))
            payloads.append({"text": text, "source": source, "kind": item.get("kind", "runbook")})
            vectors.append(models.Document(text=text, model=settings.QDRANT_EMBEDDING_MODEL))
        if not ids:
            return 0
        client.upload_collection(
            collection_name=settings.QDRANT_COLLECTION,
            vectors=vectors,
            payload=payloads,
            ids=ids,
            batch_size=64,
            wait=True,
        )
        return len(ids)
    finally:
        client.close()


def search_knowledge(query: str, limit: int = 4) -> list[dict[str, Any]]:
    """Search approved knowledge text; never indexes arbitrary raw event payloads."""
    if not query.strip():
        return []
    client, models = _client_and_models()
    try:
        if not client.collection_exists(collection_name=settings.QDRANT_COLLECTION):
            return []
        result = client.query_points(
            collection_name=settings.QDRANT_COLLECTION,
            query=models.Document(text=query[:2000], model=settings.QDRANT_EMBEDDING_MODEL),
            limit=max(1, min(limit, 8)),
            with_payload=True,
        )
        matches = []
        for point in result.points:
            payload = point.payload or {}
            matches.append({
                "text": str(payload.get("text", ""))[:4000],
                "source": str(payload.get("source", "unknown")),
                "score": float(point.score),
            })
        return matches
    finally:
        client.close()
