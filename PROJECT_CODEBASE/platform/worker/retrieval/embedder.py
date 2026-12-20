"""384-d CPU Text Embedder (local ONNX `all-MiniLM-L6-v2` / `fastembed` with deterministic offline fallback)."""

from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import re
from typing import Any, Sequence

import numpy as np

EMBEDDING_DIM = 384
DEFAULT_FASTEMBED_MODEL = "BAAI/bge-small-en-v1.5"
_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def _locate_local_onnx_assets() -> tuple[Path, Path] | None:
    """Locate cached local `all-MiniLM-L6-v2` ONNX + tokenizer assets without network access."""
    candidates: list[Path] = []
    env_dir = os.getenv("AIOPS_EMBEDDER_MODEL_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(Path(__file__).resolve().parent / "models" / "all-MiniLM-L6-v2")
    hub_snaps = Path.home() / ".cache" / "huggingface" / "hub" / "models--sentence-transformers--all-MiniLM-L6-v2" / "snapshots"
    if hub_snaps.exists():
        candidates.extend(sorted([p for p in hub_snaps.iterdir() if p.is_dir()], reverse=True))
    onnx_rel_paths = (
        Path("onnx/model_quint8_avx2.onnx"),
        Path("onnx/model_qint8_avx512.onnx"),
        Path("onnx/model.onnx"),
        Path("model_quint8_avx2.onnx"),
        Path("model.onnx"),
    )
    for base in candidates:
        tok = base / "tokenizer.json"
        if not tok.exists():
            continue
        for rel in onnx_rel_paths:
            model_path = base / rel
            if model_path.exists():
                return model_path.resolve(), tok.resolve()
    return None


class TextEmbedder:
    """
    Produces L2-normalized 384-d float32 vectors matching `ops_db.knowledge_chunks.embedding VECTOR(384)`.
    Resolution order (Task 3):
    1. Local cached ONNX MiniLM-L6-v2 + `tokenizers` (`onnx-all-MiniLM-L6-v2`, zero network traffic).
    2. `fastembed` (`BAAI/bge-small-en-v1.5`) when installed and downloads allowed.
    3. Deterministic 384-d signed feature-hashing (`deterministic_hash_384`).
    """

    def __init__(self, model_name: str = DEFAULT_FASTEMBED_MODEL, allow_download: bool | None = None) -> None:
        self.model_name = model_name
        self.dim = EMBEDDING_DIM
        self._fastembed_model = None
        self._onnx_session: Any = None
        self._onnx_tokenizer: Any = None
        self._onnx_input_names: set[str] = set()
        self.backend = "deterministic_hash_384"

        force_hash = os.getenv("AIOPS_EMBEDDER_FORCE_HASH", "0") == "1"
        if force_hash:
            return

        # 1. Prefer verified local ONNX MiniLM-L6-v2 model + tokenizer (no network I/O)
        assets = _locate_local_onnx_assets()
        if assets is not None:
            try:
                import onnxruntime as ort  # type: ignore
                from tokenizers import Tokenizer  # type: ignore

                model_path, tok_path = assets
                tok = Tokenizer.from_file(str(tok_path))
                tok.enable_padding(pad_id=0, pad_token="[PAD]")
                tok.enable_truncation(max_length=256)
                sess_opts = ort.SessionOptions()
                sess_opts.intra_op_num_threads = 1
                sess_opts.inter_op_num_threads = 1
                sess_opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
                sess_opts.enable_cpu_mem_arena = False
                sess_opts.enable_mem_pattern = False
                sess = ort.InferenceSession(str(model_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
                self._onnx_tokenizer = tok
                self._onnx_session = sess
                self._onnx_input_names = {inp.name for inp in sess.get_inputs()}
                self.backend = "onnx-all-MiniLM-L6-v2"
                return
            except Exception:
                self._onnx_session = None
                self._onnx_tokenizer = None

        offline_flag = os.getenv("AIOPS_EMBEDDER_OFFLINE", "0") == "1"
        use_fastembed = (not offline_flag) if allow_download is None else allow_download
        if use_fastembed:
            try:
                from fastembed import TextEmbedding  # type: ignore

                self._fastembed_model = TextEmbedding(model_name=model_name)
                self.backend = "bge-small-en-v1.5" if "bge-small-en-v1.5" in model_name else model_name
            except Exception:
                # shortcut: fastembed unavailable or offline; fall back to deterministic 384-d hashing until model cache is present
                self._fastembed_model = None
                self.backend = "deterministic_hash_384"

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        if self._onnx_session is not None and self._onnx_tokenizer is not None:
            return self._onnx_embed(list(texts))
        if self._fastembed_model is not None:
            vecs = list(self._fastembed_model.embed(list(texts)))
            return [self._normalize(np.asarray(v, dtype=np.float32)) for v in vecs]
        return [self._hash_embed(t) for t in texts]

    def _onnx_embed(self, texts: list[str], batch_size: int = 8) -> list[list[float]]:
        out: list[list[float]] = []
        for start in range(0, len(texts), batch_size):
            batch = texts[start : start + batch_size]
            encodings = self._onnx_tokenizer.encode_batch(batch)
            input_ids = np.asarray([enc.ids for enc in encodings], dtype=np.int64)
            attention_mask = np.asarray([enc.attention_mask for enc in encodings], dtype=np.int64)
            feed: dict[str, np.ndarray] = {}
            if "input_ids" in self._onnx_input_names:
                feed["input_ids"] = input_ids
            if "attention_mask" in self._onnx_input_names:
                feed["attention_mask"] = attention_mask
            if "token_type_ids" in self._onnx_input_names:
                feed["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)
            outputs = self._onnx_session.run(None, feed)
            token_embeddings = np.asarray(outputs[0], dtype=np.float32)
            mask_expanded = np.expand_dims(attention_mask.astype(np.float32), axis=-1)
            summed = np.sum(token_embeddings * mask_expanded, axis=1)
            counts = np.clip(np.sum(mask_expanded, axis=1), 1e-9, None)
            pooled = summed / counts
            out.extend(self._normalize(row) for row in pooled)
        return out

    def embed_query(self, text: str) -> list[float]:
        return self.embed_texts([text])[0]

    @staticmethod
    def _normalize(vec: np.ndarray) -> list[float]:
        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec = vec / norm
        return [round(float(x), 6) for x in vec.tolist()]

    def _hash_embed(self, text: str) -> list[float]:
        """Deterministic 384-d signed feature-hashing over word unigrams + bigrams + char 4-grams."""
        vec = np.zeros(self.dim, dtype=np.float32)
        tokens = _TOKEN_RE.findall(text.lower())
        if not tokens:
            vec[0] = 1.0
            return vec.tolist()

        features: list[tuple[str, float]] = []
        for tok in tokens:
            features.append((f"w:{tok}", 1.5))
            if len(tok) >= 4:
                for i in range(len(tok) - 3):
                    features.append((f"c:{tok[i:i+4]}", 0.4))
        for i in range(len(tokens) - 1):
            features.append((f"b:{tokens[i]}_{tokens[i+1]}", 1.0))

        for feat, weight in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % self.dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign * weight

        norm = float(math.sqrt(float(np.dot(vec, vec))))
        if norm > 0.0:
            vec /= norm
        else:
            vec[0] = 1.0
        return [round(float(x), 6) for x in vec.tolist()]
