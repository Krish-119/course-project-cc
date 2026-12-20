"""Immutable gzipped Context Bundle snapshot store (local filesystem + optional MinIO/S3)."""

from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
from typing import Any

from .canonical import canonical_json_bytes, verify_context_digest
from .models import ContextBundle


class BundleStore:
    """Persists and loads immutable gzipped Context Bundles with SHA-256 verification."""

    def __init__(
        self,
        local_dir: str | Path | None = None,
        s3_endpoint: str | None = None,
        s3_bucket: str | None = None,
        s3_access_key: str | None = None,
        s3_secret_key: str | None = None,
    ) -> None:
        self.local_dir = Path(local_dir or os.getenv("AIOPS_BUNDLE_DIR", "reports/bundles"))
        self.s3_endpoint = s3_endpoint or os.getenv("MINIO_ENDPOINT")
        self.s3_bucket = s3_bucket or os.getenv("MINIO_BUCKET", "aiops-evidence")
        self.s3_access_key = s3_access_key or os.getenv("MINIO_ACCESS_KEY")
        self.s3_secret_key = s3_secret_key or os.getenv("MINIO_SECRET_KEY")

    def save_with_durability(self, bundle: ContextBundle) -> tuple[str, str, str]:
        """Save gzipped bundle and return `(uri, export_state, durability_mode)`.

        Local fallback explicitly reports `DEGRADED_LOCAL_ONLY` instead of silent durability claims.
        """
        payload = bundle.to_dict()
        if not verify_context_digest(payload):
            raise ValueError("Refusing to store ContextBundle with mismatched context_digest")

        raw_bytes = canonical_json_bytes(payload, exclude_digest=False)
        gz_bytes = gzip.compress(raw_bytes, compresslevel=6, mtime=0)
        safe_digest = bundle.context_digest.replace(":", "_")
        rel_key = f"bundles/{bundle.incident_id}/{safe_digest}.json.gz"

        # Always keep a local verified copy for deterministic replay
        dest = self.local_dir / rel_key
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(gz_bytes)

        # Try MinIO/S3 if configured and boto3 is installed
        if self.s3_endpoint and self.s3_access_key and self.s3_secret_key:
            try:
                import boto3  # type: ignore

                client = boto3.client(
                    "s3",
                    endpoint_url=self.s3_endpoint,
                    aws_access_key_id=self.s3_access_key,
                    aws_secret_access_key=self.s3_secret_key,
                )
                client.put_object(
                    Bucket=self.s3_bucket,
                    Key=rel_key,
                    Body=gz_bytes,
                    ContentType="application/json",
                    ContentEncoding="gzip",
                )
                return f"s3://{self.s3_bucket}/{rel_key}", "EXPORTED", "MINIO_DURABLE"
            except Exception:
                return str(dest.resolve()), "EXPORTED", "DEGRADED_LOCAL_ONLY"

        return str(dest.resolve()), "EXPORTED", "DEGRADED_LOCAL_ONLY"

    def save(self, bundle: ContextBundle) -> tuple[str, str]:
        """Backward-compatible wrapper returning `(uri, export_state)`."""
        uri, state, _ = self.save_with_durability(bundle)
        return uri, state

    def load(self, uri: str) -> ContextBundle:
        """Load and SHA-256-verify a gzipped (or raw JSON) ContextBundle from local path or S3."""
        raw_bytes: bytes
        if uri.startswith("s3://"):
            rest = uri[5:]
            bucket, _, key = rest.partition("/")
            try:
                import boto3  # type: ignore

                client = boto3.client(
                    "s3",
                    endpoint_url=self.s3_endpoint,
                    aws_access_key_id=self.s3_access_key,
                    aws_secret_access_key=self.s3_secret_key,
                )
                raw_bytes = client.get_object(Bucket=bucket, Key=key)["Body"].read()
            except Exception as exc:
                # Also check local mirror if present
                local_mirror = self.local_dir / key
                if local_mirror.exists():
                    raw_bytes = local_mirror.read_bytes()
                else:
                    raise RuntimeError(f"Failed to load {uri}: {exc}") from exc
        else:
            path = Path(uri.removeprefix("file://"))
            raw_bytes = path.read_bytes()

        if raw_bytes[:2] == b"\x1f\x8b":
            raw_bytes = gzip.decompress(raw_bytes)
        payload: dict[str, Any] = json.loads(raw_bytes.decode("utf-8"))
        if not verify_context_digest(payload):
            raise ValueError(f"ContextBundle digest verification FAILED for {uri}")
        return ContextBundle.model_validate(payload)
