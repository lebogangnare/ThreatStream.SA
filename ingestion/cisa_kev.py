"""CISA Known Exploited Vulnerabilities (KEV) raw JSON ingestion pipeline.

Responsibilities (Stage 2A):
- Fetch the official CISA KEV catalog over HTTPS using hardened network rules.
- Explicitly validate UTF-8 encoding, JSON syntax, and expected CISA KEV
  structure before writing any file to disk.
- Persist the exact original response bytes unmodified under
  ``data/raw/cisa_kev/`` without overwriting historical snapshots.
- Compute SHA-256 on the saved snapshot and append an entry to
  ``data/raw/ingestion_manifest.jsonl`` using transactional rollback semantics:
  - If manifest writing fails, the manifest is restored to its original size
    (truncated + flushed + fsynced).
  - Only after manifest rollback succeeds is the newly published snapshot
    deleted. Earlier historical snapshots and manifest entries remain untouched.
  - If manifest rollback or snapshot deletion fails, a CRITICAL error naming
    all affected paths is logged and an exception is raised.

Known Stage 2A Limitations:
- Abrupt process termination (``SIGKILL`` / power loss) between snapshot
  publication and manifest ``fsync()`` cannot invoke Python rollback handlers.
- Concurrent execution of multiple ingestion processes is not locked in Stage 2A.
"""

import json
import logging
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Collection, Optional

from ingestion.config import (
    CISA_KEV_ALLOWED_HOSTS,
    CISA_KEV_SOURCE_NAME,
    CISA_KEV_URL,
    DATA_RAW_DIR,
    HTTP_TIMEOUT,
    MANIFEST_PATH,
    MAX_RESPONSE_BYTES,
    PROJECT_ROOT,
)
from ingestion.exceptions import (
    IngestionError,
    ManifestWriteError,
    StorageError,
    ValidationError,
)
from ingestion.http_client import fetch_https_bytes
from ingestion.integrity import append_manifest_entry, compute_sha256_file
from ingestion.storage import fsync_directory, save_raw_snapshot

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class IngestionResult:
    """Operational metadata returned after a successful raw ingestion run."""

    source: str
    collected_at_utc: str
    snapshot_path: Path
    file_size_bytes: int
    sha256: str
    record_count: int
    catalog_version: str
    date_released: str


def validate_cisa_kev_payload(raw_bytes: bytes) -> dict[str, Any]:
    """Validate raw bytes as UTF-8 JSON matching the expected CISA KEV schema.

    Documented CISA KEV validation rules:
    1. Payload must decode strictly as UTF-8.
    2. Payload must parse strictly with ``json.loads()`` (never executed/evaluated).
    3. Top-level JSON value must be an object (``dict``).
    4. ``catalogVersion`` and ``dateReleased`` must be non-empty strings.
    5. ``vulnerabilities`` must exist and be a ``list``.
    6. ``count`` must exist, be a non-boolean integer, and equal
       ``len(vulnerabilities)`` (detecting truncated/incomplete payloads).
    7. Every item in ``vulnerabilities`` must be a ``dict`` containing a
       non-empty string ``cveID``.

    The original ``raw_bytes`` are never modified by this function.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) == 0:
        raise ValidationError("CISA KEV response payload is empty.")

    try:
        decoded_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"CISA KEV payload is not valid UTF-8: {exc}") from exc

    try:
        payload = json.loads(decoded_text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"CISA KEV payload is not valid JSON: {exc.msg}") from exc

    if not isinstance(payload, dict):
        raise ValidationError("CISA KEV payload top-level JSON value must be an object.")

    for meta_field in ("catalogVersion", "dateReleased"):
        meta_val = payload.get(meta_field)
        if not isinstance(meta_val, str) or not meta_val.strip():
            raise ValidationError(
                f"CISA KEV payload missing or invalid non-empty string field '{meta_field}'."
            )

    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValidationError("CISA KEV payload must contain a 'vulnerabilities' list.")

    declared_count = payload.get("count")
    if (
        not isinstance(declared_count, int)
        or isinstance(declared_count, bool)
        or declared_count < 0
    ):
        raise ValidationError("CISA KEV payload must contain a valid non-negative integer 'count'.")

    if declared_count != len(vulnerabilities):
        raise ValidationError(
            f"CISA KEV payload count mismatch: declared count={declared_count}, "
            f"actual vulnerabilities length={len(vulnerabilities)}."
        )

    for index, item in enumerate(vulnerabilities):
        if not isinstance(item, dict):
            raise ValidationError(
                f"CISA KEV vulnerability entry at index {index} must be a JSON object."
            )
        cve_id = item.get("cveID")
        if not isinstance(cve_id, str) or not cve_id.strip():
            raise ValidationError(
                f"CISA KEV vulnerability entry at index {index} is missing a valid 'cveID'."
            )

    return payload


def _delete_unpublished_snapshot(snapshot_path: Path, *, manifest_path: Path, reason: str) -> None:
    """Delete a newly published snapshot after confirming manifest consistency."""
    try:
        os.unlink(snapshot_path)
        try:
            fsync_directory(snapshot_path.parent)
        except OSError as sync_exc:
            logger.warning(
                "Directory fsync after snapshot rollback failed for '%s': %s",
                snapshot_path.parent,
                sync_exc,
            )
    except OSError as unlink_exc:
        logger.critical(
            "CRITICAL: Inconsistent state requires manual recovery. %s "
            "Manifest path: '%s' (restored/unchanged). Snapshot deletion FAILED for '%s': %s. "
            "Please manually remove the orphaned snapshot file.",
            reason,
            manifest_path,
            snapshot_path,
            unlink_exc,
        )
        raise StorageError(
            f"{reason} Additionally, failed to delete newly published snapshot "
            f"'{snapshot_path}': {unlink_exc}. Manual recovery required "
            f"(manifest='{manifest_path}', snapshot='{snapshot_path}')."
        ) from unlink_exc


def ingest_cisa_kev(
    *,
    url: str = CISA_KEV_URL,
    allowed_hosts: Collection[str] = CISA_KEV_ALLOWED_HOSTS,
    raw_dir: Path = DATA_RAW_DIR,
    manifest_path: Path = MANIFEST_PATH,
    project_root: Path = PROJECT_ROOT,
    timeout: tuple[float, float] = HTTP_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    collected_at: Optional[datetime] = None,
) -> IngestionResult:
    """Execute one complete CISA KEV raw ingestion cycle."""
    collected_ts = (collected_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    collected_iso = collected_ts.strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Fetch exact raw bytes over HTTPS with strict network safeguards.
    raw_bytes = fetch_https_bytes(
        url,
        allowed_hosts=allowed_hosts,
        timeout=timeout,
        max_bytes=max_bytes,
    )

    # 2. Validate UTF-8, JSON syntax, and CISA KEV structure BEFORE saving.
    parsed_payload = validate_cisa_kev_payload(raw_bytes)
    record_count = len(parsed_payload["vulnerabilities"])
    catalog_version = parsed_payload["catalogVersion"]
    date_released = parsed_payload["dateReleased"]

    # 3. Publish exact original raw bytes atomically without overwriting prior snapshots.
    snapshot_path = save_raw_snapshot(
        raw_bytes,
        source_name=CISA_KEV_SOURCE_NAME,
        raw_dir=raw_dir,
        collected_at=collected_ts,
    )

    # 4. Compute SHA-256 on the persisted snapshot before touching the manifest.
    try:
        sha256 = compute_sha256_file(snapshot_path)
        file_size_bytes = os.lstat(snapshot_path).st_size
    except Exception as exc:
        reason = f"Checksum calculation failed after publishing snapshot ({exc})."
        _delete_unpublished_snapshot(snapshot_path, manifest_path=manifest_path, reason=reason)
        logger.error(
            "Checksum calculation failed; newly published snapshot '%s' was rolled back.",
            snapshot_path,
        )
        raise StorageError(
            f"{reason} Newly published snapshot '{snapshot_path}' was rolled back."
        ) from exc

    # 5. Append manifest entry with transactional rollback gating snapshot deletion.
    try:
        append_manifest_entry(
            manifest_path=manifest_path,
            raw_dir=raw_dir,
            project_root=project_root,
            source=CISA_KEV_SOURCE_NAME,
            collected_at_utc=collected_iso,
            snapshot_path=snapshot_path,
            file_size_bytes=file_size_bytes,
            sha256=sha256,
            record_count=record_count,
            source_url=url,
        )
    except ManifestWriteError as exc:
        if exc.rolled_back:
            reason = f"Manifest recording failed ({exc})."
            _delete_unpublished_snapshot(snapshot_path, manifest_path=manifest_path, reason=reason)
            logger.error(
                "Manifest write failed and was rolled back; newly published snapshot '%s' "
                "was deleted to preserve consistency.",
                snapshot_path,
            )
            raise StorageError(
                f"Manifest write failed and was rolled back; snapshot '{snapshot_path}' deleted."
            ) from exc

        # Manifest rollback failed: intentionally retain snapshot to avoid
        # compounding inconsistency and alert operator for manual recovery.
        logger.critical(
            "CRITICAL: Inconsistent state requires manual recovery. Manifest write AND "
            "rollback failed for '%s'. Newly published snapshot '%s' was intentionally "
            "retained (not deleted) because the manifest may contain a partial or "
            "unreverted entry. Inspect both files manually.",
            manifest_path,
            snapshot_path,
        )
        raise StorageError(
            f"Manifest write and rollback failed; inconsistent state requires manual "
            f"recovery (manifest='{manifest_path}', snapshot='{snapshot_path}')."
        ) from exc
    except Exception as exc:
        # Unexpected non-ManifestWriteError exception: rollback state is unknown,
        # so do NOT delete snapshot blindly; report inconsistent state clearly.
        logger.critical(
            "CRITICAL: Unexpected error during manifest recording (%s). Rollback state is "
            "unknown; manual recovery required for manifest '%s' and snapshot '%s'.",
            exc,
            manifest_path,
            snapshot_path,
        )
        raise StorageError(
            f"Unexpected error during manifest recording; manual recovery required "
            f"(manifest='{manifest_path}', snapshot='{snapshot_path}'): {exc}"
        ) from exc

    try:
        display_path = snapshot_path.resolve().relative_to(project_root.resolve()).as_posix()
    except ValueError:
        display_path = str(snapshot_path)

    logger.info(
        "CISA KEV ingestion succeeded: catalogVersion=%s, records=%d, size=%d bytes, "
        "path='%s', sha256=%s",
        catalog_version,
        record_count,
        file_size_bytes,
        display_path,
        sha256,
    )

    return IngestionResult(
        source=CISA_KEV_SOURCE_NAME,
        collected_at_utc=collected_iso,
        snapshot_path=snapshot_path,
        file_size_bytes=file_size_bytes,
        sha256=sha256,
        record_count=record_count,
        catalog_version=catalog_version,
        date_released=date_released,
    )


def main() -> int:
    """CLI entry point for running CISA KEV raw ingestion."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        ingest_cisa_kev()
    except IngestionError as exc:
        logger.error("CISA KEV ingestion failed: %s", exc)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
