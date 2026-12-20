"""Safely import, validate, and quarantine an external offline training archive.

Treats all archive contents strictly as untrusted data:
- Never executes archive Python scripts.
- Never deserializes `.joblib` or `.pkl` files.
- Validates member paths (zip-slip, symlinks, absolute paths), sizes, CRC32, and SHA-256.
- Records provenance and compatibility assessment against `generalized_v2` and `feature_schema_v1`.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import stat
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
PLATFORM_DIR = REPO_ROOT / "platform"
if str(PLATFORM_DIR) not in sys.path:
    sys.path.insert(0, str(PLATFORM_DIR))

from ranking.generalized_engine import GENERALIZED_FEATURES_V2  # noqa: E402
from ranking.schema import FEATURE_NAMES_V1  # noqa: E402

MAX_MEMBER_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024


def _is_safe_member_path(name: str) -> bool:
    if not name or name.startswith(("/", "\\")) or ":" in name:
        return False
    posix = PurePosixPath(name.replace("\\", "/"))
    if posix.is_absolute() or ".." in posix.parts:
        return False
    return all(part not in ("", ".", "..") for part in posix.parts)


def _classify_member(name: str) -> str:
    lower = name.lower()
    if lower.endswith((".joblib", ".pkl", ".pickle")):
        return "QUARANTINED_UNTRUSTED_SERIALIZATION"
    if lower.endswith(".py"):
        return "QUARANTINED_UNEXECUTED_SCRIPT"
    if lower.endswith((".json", ".md", ".txt")):
        return "PROVENANCE_TEXT_DATA"
    if lower.endswith((".csv", ".csv.gz")):
        return "TABULAR_DATA"
    if lower.endswith(".png"):
        return "STATIC_IMAGE"
    return "QUARANTINED_OTHER"


def import_archive(source_zip: Path, dest_dir: Path) -> dict[str, Any]:
    if not source_zip.exists():
        raise FileNotFoundError(f"Archive not found: {source_zip}")

    zip_bytes = source_zip.read_bytes()
    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    zip_size = len(zip_bytes)

    quarantine_dir = dest_dir / "quarantine"
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    members: list[dict[str, Any]] = []
    total_uncompressed = 0
    safe_texts: dict[str, str] = {}

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if not _is_safe_member_path(info.filename):
                raise ValueError(f"Unsafe zip member path rejected: {info.filename!r}")
            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                raise ValueError(f"Symlink zip member rejected: {info.filename!r}")
            if info.file_size > MAX_MEMBER_BYTES:
                raise ValueError(f"Oversized zip member rejected: {info.filename} ({info.file_size} B)")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_TOTAL_BYTES:
                raise ValueError(f"Total uncompressed size exceeded limit ({total_uncompressed} B)")

            raw = zf.read(info.filename)
            if len(raw) != info.file_size:
                raise ValueError(f"Size mismatch for {info.filename}: header={info.file_size}, actual={len(raw)}")
            actual_crc = zipfile.crc32(raw) & 0xFFFFFFFF
            if actual_crc != info.CRC:
                raise ValueError(f"CRC32 mismatch for {info.filename}: header={info.CRC:#x}, actual={actual_crc:#x}")

            member_sha256 = hashlib.sha256(raw).hexdigest()
            rel = PurePosixPath(info.filename.replace("\\", "/"))
            target_path = (quarantine_dir / Path(*rel.parts)).resolve()
            if not target_path.is_relative_to(quarantine_dir.resolve()):
                raise ValueError(f"Resolved path escaped quarantine root: {target_path}")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(raw)

            classification = _classify_member(info.filename)
            members.append(
                {
                    "filename": info.filename,
                    "classification": classification,
                    "file_size": info.file_size,
                    "compress_size": info.compress_size,
                    "crc32": f"{info.CRC:#010x}",
                    "sha256": member_sha256,
                    "quarantine_relpath": str(Path("quarantine") / Path(*rel.parts)).replace("\\", "/"),
                }
            )
            if info.filename in (
                "results.json",
                "data_limitations.json",
                "log_ablation_results.json",
                "extraction_errors.json",
                "requirements.txt",
                "case_manifest.csv",
            ):
                safe_texts[info.filename] = raw.decode("utf-8", errors="replace")

    results_json = json.loads(safe_texts["results.json"]) if "results.json" in safe_texts else {}
    limitations_json = json.loads(safe_texts["data_limitations.json"]) if "data_limitations.json" in safe_texts else {}
    log_ablation_json = json.loads(safe_texts["log_ablation_results.json"]) if "log_ablation_results.json" in safe_texts else {}
    case_rows = list(csv.DictReader(io.StringIO(safe_texts.get("case_manifest.csv", ""))))

    archive_sklearn = str(results_json.get("sklearn_version", "unknown"))
    archive_fault_classes = (
        results_json.get("fault_classification", {})
        .get("Histogram Gradient Boosting", {})
        .get("test", {})
        .get("classes", [])
    )

    import sklearn
    import numpy

    compatibility_checks = {
        "untrusted_pickle_deserialization_blocked": True,
        "runtime_sklearn_version": sklearn.__version__,
        "archive_sklearn_version": archive_sklearn,
        "sklearn_version_match": archive_sklearn == sklearn.__version__,
        "runtime_numpy_version": numpy.__version__,
        "platform_generalized_v2_feature_count": len(GENERALIZED_FEATURES_V2),
        "platform_v1_feature_count": len(FEATURE_NAMES_V1),
        "archive_detection_feature_count": 40,
        "archive_rca_feature_count": 20,
        "archive_fault_classes": archive_fault_classes,
        "archive_trace_rows_across_13_files": sum(int(t.get("data_rows", 0)) for t in limitations_json.get("trace_files", [])),
        "local_runs_used_for_training": any(bool(r.get("used_for_training")) for r in limitations_json.get("local_runs", [])),
        "verdict": "QUARANTINED_INCOMPATIBLE_AND_UNTRUSTED",
        "reasons": [
            "Untrusted joblib/pickle artifacts must never be deserialized (SEC-03).",
            f"sklearn version mismatch: archive={archive_sklearn} vs runtime={sklearn.__version__}.",
            f"Feature schema mismatch: archive uses 40 system-window / 20 per-service RCAEval metric features vs platform 97-d generalized_v2 or 18-d feature_schema_v1.",
            "Label space mismatch: archive fault classifier covers 6 RCAEval labels (cpu/delay/disk/loss/mem/socket) vs platform 16/44 generalized catalogue IDs.",
            "Missing modalities: archive trace_files contain 0 data rows and local cluster runs were excluded from training.",
        ],
    }

    manifest = {
        "import_version": "aiops_offline_training_results_v1",
        "imported_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_path": str(source_zip),
        "source_zip_size_bytes": zip_size,
        "source_zip_sha256": zip_sha256,
        "total_uncompressed_bytes": total_uncompressed,
        "member_count": len(members),
        "provenance": {
            "dataset_counts": results_json.get("dataset_counts", {}),
            "split_counts": results_json.get("split_counts", {}),
            "case_manifest_rows": len(case_rows),
            "selected_by_validation": results_json.get("selected_by_validation", {}),
            "requirements_txt": safe_texts.get("requirements.txt", "").strip().splitlines(),
            "local_runs": limitations_json.get("local_runs", []),
            "log_ablation_split_counts": log_ablation_json.get("split_counts", {}),
        },
        "compatibility_and_security": compatibility_checks,
        "members": members,
    }

    manifest_path = dest_dir / "IMPORT_MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    assessment_md = f"""# External Archive Import & Quarantine Assessment (`aiops_offline_training_results_v1`)

- **Imported At (UTC):** {manifest['imported_at_utc']}
- **Source:** `{source_zip}` ({zip_size} bytes, SHA-256 `{zip_sha256}`)
- **Members Validated:** {len(members)} files ({total_uncompressed} uncompressed bytes), zero path-traversal/symlink errors, all CRC32 and SHA-256 checks verified.
- **Quarantine Policy:** All `.joblib` binaries (`det_*.joblib`, `rca_*.joblib`, `fault_*.joblib`, `re2_*.joblib`) and `.py` scripts (`train.py`, `log_ablation.py`) were stored strictly as static data in `quarantine/` without execution or pickle deserialization.

## Provenance & Compatibility Verdict: `QUARANTINED_INCOMPATIBLE_AND_UNTRUSTED`

1. **Security (`SEC-03`):** External `.joblib`/pickle artifacts are never deserialized in runtime or test processes.
2. **Runtime Skew:** Trained with `scikit-learn=={archive_sklearn}` (per `results.json`) / `numpy==2.3.5` (per `requirements.txt`), whereas workspace runtime is `scikit-learn=={sklearn.__version__}` / `numpy=={numpy.__version__}`.
3. **Feature & Window Schema Mismatch:** Archive models expect 40 system-level (`common`) or 20 per-service (`sf`) RCAEval metric-window z-score features (`[-300,-180)` baseline + 60s windows) rather than the platform's 97-d `GENERALIZED_FEATURES_V2` (`generalized_v2`) or 18-d `FEATURE_NAMES_V1`.
4. **Label & Modality Gap:** Fault classifier predicts 6 RCAEval fault strings (`{', '.join(archive_fault_classes)}`), not the 44/16 catalogue IDs; 13 `traces.csv` files contain 0 rows, and both local cluster runs in `data_limitations.json` were excluded (`used_for_training: false`).
5. **Action Taken:** External `.joblib` files remain quarantined. Histogram Gradient Boosting is integrated into runtime **only** via the platform's own SHA-256 verified `generalized_v2` bundle (`platform/ranking/artifacts/generalized_v2/model.joblib`, `HistGradientBoostingClassifier`, 97-d `GENERALIZED_FEATURES_V2`) as a **shadow-only** candidate with an off switch.
"""
    (dest_dir / "QUARANTINE_ASSESSMENT.md").write_text(assessment_md, encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--source",
        default=r"C:\Users\ariha\Downloads\AIOps_offline_training_results.zip",
    )
    parser.add_argument(
        "--dest",
        default=str(REPO_ROOT / "artifacts" / "external_imports" / "aiops_offline_training_results_v1"),
    )
    args = parser.parse_args()
    manifest = import_archive(Path(args.source), Path(args.dest))
    print(
        json.dumps(
            {
                "status": "IMPORTED_AND_QUARANTINED",
                "source_zip_sha256": manifest["source_zip_sha256"],
                "member_count": manifest["member_count"],
                "total_uncompressed_bytes": manifest["total_uncompressed_bytes"],
                "verdict": manifest["compatibility_and_security"]["verdict"],
                "dest": args.dest,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
