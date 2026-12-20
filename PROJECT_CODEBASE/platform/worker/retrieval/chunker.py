"""Markdown + YAML frontmatter parser and heading-aware structural chunker (docs/07 §7.3)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

VALID_DOC_TYPES = frozenset(
    {"MECHANISM_CATALOGUE", "APPROVED_RUNBOOK", "INFRA_POLICY_DOC", "VERIFIED_INCIDENT_SUMMARY"}
)
VALID_STATUSES = frozenset({"draft", "approved", "deprecated"})
VALID_TRUST_LEVELS = frozenset({"authoritative", "operational_memory"})

_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n(.*)$", re.DOTALL)
_HEADING_RE = re.compile(r"^(#{2,3})\s+(.+)$", re.MULTILINE)


@dataclass(frozen=True)
class KnowledgeDocument:
    doc_id: str
    doc_type: str
    title: str
    version: str
    status: str
    trust_level: str
    applicable_mechanisms: list[str]
    applicable_components: list[str]
    content_sha256: str
    effective_utc: str
    body: str
    source_path: str | None = None
    tenant_scope: str = "global"


@dataclass(frozen=True)
class KnowledgeChunk:
    chunk_id: str
    doc_id: str
    doc_type: str
    title: str
    version: str
    status: str
    trust_level: str
    applicable_mechanisms: list[str]
    applicable_components: list[str]
    chunk_index: int
    heading: str
    content: str
    tenant_scope: str = "global"


def parse_markdown_document(raw_text: str, source_path: str | None = None) -> KnowledgeDocument:
    """Parse YAML frontmatter + Markdown body and validate ops_db CHECK constraints."""
    normalized = raw_text.replace("\r\n", "\n").strip()
    match = _FRONTMATTER_RE.match(normalized)
    if not match:
        raise ValueError(f"Missing YAML frontmatter in {source_path or '<memory>'}")

    meta_raw, body = match.group(1), match.group(2).strip()
    meta: dict[str, Any] = yaml.safe_load(meta_raw) or {}

    required = ("doc_id", "doc_type", "title", "version", "status", "trust_level")
    for key in required:
        if not meta.get(key):
            raise ValueError(f"Missing required YAML field '{key}' in {source_path or '<memory>'}")

    doc_type = str(meta["doc_type"])
    status = str(meta["status"])
    trust_level = str(meta["trust_level"])
    if doc_type not in VALID_DOC_TYPES:
        raise ValueError(f"Invalid doc_type '{doc_type}'")
    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid status '{status}'")
    if trust_level not in VALID_TRUST_LEVELS:
        raise ValueError(f"Invalid trust_level '{trust_level}'")

    sha = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return KnowledgeDocument(
        doc_id=str(meta["doc_id"]),
        doc_type=doc_type,
        title=str(meta["title"]),
        version=str(meta["version"]),
        status=status,
        trust_level=trust_level,
        applicable_mechanisms=[str(m) for m in (meta.get("applicable_mechanisms") or [])],
        applicable_components=[str(c) for c in (meta.get("applicable_components") or [])],
        content_sha256=sha,
        effective_utc=str(meta.get("effective_utc", "2026-12-10T00:00:00Z")),
        body=body,
        source_path=source_path,
        tenant_scope=str(meta.get("tenant_scope", "global")),
    )


def _split_heading_sections(body: str, default_heading: str) -> list[tuple[str, str]]:
    """Split Markdown on `##` and `###` boundaries, preserving each section heading."""
    matches = list(_HEADING_RE.finditer(body))
    if not matches:
        return [(default_heading, body.strip())]

    sections: list[tuple[str, str]] = []
    preamble = body[: matches[0].start()].strip()
    if preamble:
        sections.append((default_heading, preamble))

    for i, m in enumerate(matches):
        heading = m.group(2).strip()
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
        text = body[start:end].strip()
        if text:
            sections.append((heading, text))
    return sections


def chunk_markdown_document(
    doc: KnowledgeDocument,
    target_tokens: int = 320,
    max_tokens: int = 400,
    overlap_tokens: int = 40,
) -> list[KnowledgeChunk]:
    """
    Heading-aware chunker targeting 250–400 tokens/chunk with 40-token overlap.
    Preserves parent YAML metadata on every chunk (`chunk_id = "{doc_id}:v{ver}:c{idx}"`).
    """
    sections = _split_heading_sections(doc.body, doc.title)
    raw_chunks: list[tuple[str, str]] = []

    buf_heading = sections[0][0] if sections else doc.title
    buf_words: list[str] = []

    def _flush() -> None:
        nonlocal buf_words
        if buf_words:
            raw_chunks.append((buf_heading, " ".join(buf_words).strip()))
            buf_words = []

    flush_per_section = doc.doc_type == "APPROVED_RUNBOOK"
    for heading, text in sections:
        sec_words = text.split()
        if flush_per_section and buf_words:
            _flush()
            buf_heading = heading
        # If adding this section would exceed max_tokens, flush current buffer first
        elif buf_words and len(buf_words) + len(sec_words) > max_tokens:
            tail = buf_words[-overlap_tokens:] if overlap_tokens > 0 else []
            _flush()
            buf_heading = heading
            buf_words = list(tail)
        elif not buf_words:
            buf_heading = heading

        if len(sec_words) <= max_tokens:
            buf_words.extend(sec_words)
            if flush_per_section or len(buf_words) >= target_tokens:
                _flush()
        else:
            # Slice oversized section with overlap
            idx = 0
            step = max(1, target_tokens - overlap_tokens)
            while idx < len(sec_words):
                part = sec_words[idx : idx + max_tokens]
                raw_chunks.append((heading, " ".join(part)))
                if idx + max_tokens >= len(sec_words):
                    break
                idx += step
            buf_words = []

    _flush()

    chunks: list[KnowledgeChunk] = []
    for idx, (heading, content) in enumerate(raw_chunks):
        chunks.append(
            KnowledgeChunk(
                chunk_id=f"{doc.doc_id}:v{doc.version}:c{idx}",
                doc_id=doc.doc_id,
                doc_type=doc.doc_type,
                title=doc.title,
                version=doc.version,
                status=doc.status,
                trust_level=doc.trust_level,
                applicable_mechanisms=list(doc.applicable_mechanisms),
                applicable_components=list(doc.applicable_components),
                chunk_index=idx,
                heading=heading[:200],
                content=content,
                tenant_scope=doc.tenant_scope,
            )
        )
    return chunks


def load_knowledge_directory(knowledge_dir: str | Path) -> tuple[list[KnowledgeDocument], list[KnowledgeChunk]]:
    """Load and chunk all curated `.md` documents recursively in deterministic order."""
    root = Path(knowledge_dir)
    docs: list[KnowledgeDocument] = []
    all_chunks: list[KnowledgeChunk] = []
    if not root.exists():
        return docs, all_chunks
    for md_path in sorted(root.rglob("*.md")):
        doc = parse_markdown_document(md_path.read_text(encoding="utf-8"), source_path=str(md_path))
        docs.append(doc)
        all_chunks.extend(chunk_markdown_document(doc))
    return docs, all_chunks
