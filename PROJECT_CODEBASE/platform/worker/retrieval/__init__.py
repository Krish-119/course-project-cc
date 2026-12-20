"""Layer 7 Hybrid RAG: Markdown+YAML chunker, 384-d ONNX/fallback embedder, RRF retriever."""

from .chunker import KnowledgeChunk, KnowledgeDocument, chunk_markdown_document, load_knowledge_directory
from .embedder import EMBEDDING_DIM, TextEmbedder
from .reindex import reindex_knowledge_to_db
from .retriever import (
    DOC_TYPE_PRECEDENCE,
    RRF_K,
    RRF_MIN_SCORE,
    HybridRetriever,
    LocalHybridRetriever,
    RetrievalResult,
    RetrievedChunk,
    index_verified_incident_summary,
)

__all__ = [
    "DOC_TYPE_PRECEDENCE",
    "EMBEDDING_DIM",
    "HybridRetriever",
    "KnowledgeChunk",
    "KnowledgeDocument",
    "LocalHybridRetriever",
    "RRF_K",
    "RRF_MIN_SCORE",
    "RetrievalResult",
    "RetrievedChunk",
    "TextEmbedder",
    "chunk_markdown_document",
    "index_verified_incident_summary",
    "load_knowledge_directory",
    "reindex_knowledge_to_db",
]
