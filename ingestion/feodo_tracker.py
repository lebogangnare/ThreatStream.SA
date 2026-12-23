"""abuse.ch Feodo Tracker raw JSON ingestion pipeline.

Responsibilities (Stage 2B):
- Fetch the official Feodo Tracker recommended C2 IP blocklist JSON feed over
  HTTPS using the shared hardened HTTP client.
- Explicitly validate UTF-8 encoding, strict RFC 8259 JSON syntax (rejecting
  non-standard constants such as NaN and Infinity), top-level array structure,
  IP addresses, ports, timestamps, and optional nullable fields before writing
  any file to disk.
- Accept an empty JSON array (``[]``) as a valid feed response (e.g., following
  botnet takedowns) and preserve it as historical raw evidence.
- Preserve exact original response bytes unmodified under
  ``data/raw/feodo_tracker/`` without overwriting historical snapshots.
- Compute SHA-256 on the saved snapshot and append an entry to
  ``data/raw/ingestion_manifest.jsonl`` using transactional rollback semantics
  matching Stage 2A CISA KEV ingestion:
  - If manifest writing fails, the manifest is restored to its original size
    (truncated + flushed + fsynced).
  - Only after manifest rollback succeeds is the newly published snapshot
    deleted. Earlier historical snapshots and manifest entries (including
    other sources such as CISA KEV) remain untouched.
  - If manifest rollback or snapshot deletion fails, a CRITICAL error naming
    all affected paths is logged and an exception is raised.

Observed Schema Assumptions & Intelligence-Quality Notes:
- abuse.ch does not publish a formally versioned JSON Schema contract for this
  feed; the required and optional/nullable field rules below reflect observed
  Feodo Tracker JSON feed structure and are intentionally strict so schema
  drift is detected and reviewed deliberately.
- ``status`` (``"online"`` / ``"offline"``) is preserved verbatim as a
  source-reported value and must NOT be treated as independent proof that an
  IP is currently active.
- ``first_seen`` (``YYYY-MM-DD HH:MM:SS``) and ``last_online`` (``YYYY-MM-DD``,
  optional/nullable) are validated via ``fullmatch()`` and calendar parsing
  only; older ``last_online`` dates are preserved verbatim, and freshness is
  treated as a separate downstream intelligence-quality concern.
- ``country`` (optional/nullable) uses a lightweight two-uppercase-letter
  ``fullmatch()`` format check (``[A-Z]{2}``) rather than an ISO 3166-1
  alpha-2 registry membership check during Stage 2B.
- Optional enrichment fields (``hostname``, ``as_number``, ``as_name``,
  ``country``, ``last_online``) may be omitted or ``null``. Additive unknown
  keys in record objects are permitted and preserved in the raw snapshot bytes.

Known Stage 2 Limitations:
- Abrupt process termination (``SIGKILL`` / power loss) between snapshot
  publication and manifest ``fsync()`` cannot invoke Python rollback handlers.
- Consistent with Stage 2A CISA KEV, if directory ``fsync()`` fails after a
  successful rollback ``os.unlink()``, a warning is logged; the snapshot is
  removed from the live filesystem and the manifest remains consistent, though
  an immediate OS crash could theoretically leave an untracked orphan file.
- Concurrent execution of multiple ingestion processes is not locked in Stage 2.
"""

import ipaddress
import json
import logging
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Collection, Optional

from ingestion.config import (
    DATA_RAW_DIR,
    FEODO_TRACKER_ALLOWED_HOSTS,
    FEODO_TRACKER_SOURCE_NAME,
    FEODO_TRACKER_URL,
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

_ALLOWED_STATUS_VALUES: frozenset[str] = frozenset({"online", "offline"})
_FIRST_SEEN_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
_LAST_ONLINE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")
_COUNTRY_FORMAT_PATTERN = re.compile(r"[A-Z]{2}")
_MIN_PORT: int = 1
_MAX_PORT: int = 65535
_MIN_ASN: int = 0
_MAX_ASN: int = 4294967295


@dataclass(frozen=True)
class FeodoIngestionResult:
    """Operational metadata returned after a successful Feodo Tracker ingestion run."""

    source: str
    collected_at_utc: str
    snapshot_path: Path
    file_size_bytes: int
    sha256: str
    record_count: int
    source_url: str


def _reject_json_constant(constant: str) -> Any:
    """Reject non-standard JSON numeric constants (NaN, Infinity, -Infinity)."""
    raise ValidationError(
        "Feodo Tracker payload contains a non-standard JSON constant (NaN/Infinity)."
    )


def _validate_timestamp_str(
    value: Any,
    *,
    field_name: str,
    fmt: str,
    pattern: re.Pattern[str],
    index: int,
    allow_none: bool,
) -> None:
    """Validate a source-provided timestamp/date string without judging freshness."""
    if value is None:
        if allow_none:
            return
        raise ValidationError(
            f"Feodo Tracker record at index {index} is missing required '{field_name}'."
        )

    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ValidationError(
            f"Feodo Tracker record at index {index} has invalid '{field_name}' format."
        )

    try:
        datetime.strptime(value, fmt)
    except ValueError as exc:
        raise ValidationError(
            f"Feodo Tracker record at index {index} has invalid calendar value "
            f"for '{field_name}'."
        ) from exc


def _validate_feodo_record(item: Any, index: int) -> None:
    """Validate one Feodo Tracker record against observed feed schema assumptions.

    Validation errors intentionally report only the record index, field name,
    and concise failure reason without echoing untrusted record values.
    """
    if not isinstance(item, dict):
        raise ValidationError(
            f"Feodo Tracker entry at index {index} must be a JSON object."
        )

    # Observed required field: ip_address (IPv4 or IPv6 via stdlib ipaddress)
    ip_raw = item.get("ip_address")
    if (
        not isinstance(ip_raw, str)
        or not ip_raw
        or ip_raw != ip_raw.strip()
        or any(ch.isspace() for ch in ip_raw)
    ):
        raise ValidationError(
            f"Feodo Tracker record at index {index} is missing a valid "
            "'ip_address' string."
        )
    try:
        ipaddress.ip_address(ip_raw)
    except ValueError as exc:
        raise ValidationError(
            f"Feodo Tracker record at index {index} has an invalid 'ip_address'."
        ) from exc

    # Observed required field: port (strict non-boolean int in range 1..65535)
    port = item.get("port")
    if (
        not isinstance(port, int)
        or isinstance(port, bool)
        or not (_MIN_PORT <= port <= _MAX_PORT)
    ):
        raise ValidationError(
            f"Feodo Tracker record at index {index} has an invalid 'port' "
            f"(expected integer in {_MIN_PORT}..{_MAX_PORT})."
        )

    # Observed required field: status (source-reported; not independent liveness)
    status = item.get("status")
    if not isinstance(status, str) or status not in _ALLOWED_STATUS_VALUES:
        raise ValidationError(
            f"Feodo Tracker record at index {index} has an invalid 'status' value."
        )

    # Observed required field: malware (non-empty string)
    malware = item.get("malware")
    if not isinstance(malware, str) or not malware.strip():
        raise ValidationError(
            f"Feodo Tracker record at index {index} is missing a valid "
            "'malware' string."
        )

    # Observed required field: first_seen ('YYYY-MM-DD HH:MM:SS')
    _validate_timestamp_str(
        item.get("first_seen"),
        field_name="first_seen",
        fmt="%Y-%m-%d %H:%M:%S",
        pattern=_FIRST_SEEN_PATTERN,
        index=index,
        allow_none=False,
    )

    # Observed optional/nullable field: last_online ('YYYY-MM-DD' or null)
    if "last_online" in item:
        _validate_timestamp_str(
            item.get("last_online"),
            field_name="last_online",
            fmt="%Y-%m-%d",
            pattern=_LAST_ONLINE_PATTERN,
            index=index,
            allow_none=True,
        )

    # Observed optional/nullable field: hostname (non-empty, no whitespace, or null)
    if "hostname" in item and item["hostname"] is not None:
        hostname = item["hostname"]
        if (
            not isinstance(hostname, str)
            or not hostname
            or hostname != hostname.strip()
            or any(ch.isspace() for ch in hostname)
        ):
            raise ValidationError(
                f"Feodo Tracker record at index {index} has an invalid "
                "'hostname' value."
            )

    # Observed optional/nullable field: as_number (non-boolean int, 32-bit ASN)
    if "as_number" in item and item["as_number"] is not None:
        as_number = item["as_number"]
        if (
            not isinstance(as_number, int)
            or isinstance(as_number, bool)
            or not (_MIN_ASN <= as_number <= _MAX_ASN)
        ):
            raise ValidationError(
                f"Feodo Tracker record at index {index} has an invalid "
                "'as_number' value."
            )

    # Observed optional/nullable field: as_name (non-empty string, or null)
    if "as_name" in item and item["as_name"] is not None:
        as_name = item["as_name"]
        if not isinstance(as_name, str) or not as_name.strip():
            raise ValidationError(
                f"Feodo Tracker record at index {index} has an invalid "
                "'as_name' value."
            )

    # Observed optional/nullable field: country (two-uppercase-letter format check)
    if "country" in item and item["country"] is not None:
        country = item["country"]
        if (
            not isinstance(country, str)
            or _COUNTRY_FORMAT_PATTERN.fullmatch(country) is None
        ):
            raise ValidationError(
                f"Feodo Tracker record at index {index} has an invalid 'country' "
                "format (expected two uppercase ASCII letters)."
            )


def validate_feodo_tracker_payload(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Validate raw bytes as strict UTF-8 JSON matching observed Feodo assumptions.

    Validation rules:
    1. Payload must be non-empty bytes and decode strictly as UTF-8.
    2. Payload must parse strictly with ``json.loads()``, rejecting non-standard
       JSON constants (``NaN``, ``Infinity``, ``-Infinity``).
    3. Top-level JSON value must be a JSON array (``list``).
    4. An empty array (``[]``) is accepted as a valid feed response.
    5. Every element must be a JSON object (``dict``) satisfying strict field
       type, IP address, port range, exact-format timestamp/country, and
       optional-null checks.
    6. Malformed records are never silently discarded.

    The original ``raw_bytes`` are never modified by this function.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) == 0:
        raise ValidationError("Feodo Tracker response payload is empty.")

    try:
        decoded_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValidationError(
            f"Feodo Tracker payload is not valid UTF-8 ({exc.reason})."
        ) from exc

    try:
        payload = json.loads(decoded_text, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise ValidationError(
            f"Feodo Tracker payload is not valid JSON "
            f"(line {exc.lineno}, column {exc.colno}: {exc.msg})."
        ) from exc

    if not isinstance(payload, list):
        raise ValidationError(
            "Feodo Tracker payload top-level JSON value must be an array."
        )

    for index, item in enumerate(payload):
        _validate_feodo_record(item, index)

    return payload


def _resolve_collected_utc(collected_at: Optional[datetime]) -> datetime:
    """Return a UTC-aware collection timestamp, rejecting timezone-naive inputs."""
    if collected_at is None:
        return datetime.now(timezone.utc)

    if (
        not isinstance(collected_at, datetime)
        or collected_at.tzinfo is None
        or collected_at.utcoffset() is None
    ):
        raise ValueError(
            "collected_at must be a timezone-aware datetime object."
        )

    return collected_at.astimezone(timezone.utc)


def _delete_unpublished_snapshot(
    snapshot_path: Path, *, manifest_path: Path, reason: str
) -> None:
    """Delete a newly published snapshot after confirming manifest consistency.

    Matches Stage 2A CISA KEV durability semantics: ``os.unlink()`` failure
    logs CRITICAL and raises ``StorageError``; a post-unlink directory
    ``fsync()`` failure logs a WARNING because the snapshot is already removed
    from the live filesystem and the rolled-back manifest remains consistent
    (with only a narrow OS-crash directory-metadata replay caveat).
    """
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
            "Manifest path: '%s' (restored/unchanged). Snapshot deletion FAILED "
            "for '%s': %s. Please manually remove the orphaned snapshot file.",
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


def ingest_feodo_tracker(
    *,
    url: str = FEODO_TRACKER_URL,
    allowed_hosts: Collection[str] = FEODO_TRACKER_ALLOWED_HOSTS,
    raw_dir: Path = DATA_RAW_DIR,
    manifest_path: Path = MANIFEST_PATH,
    project_root: Path = PROJECT_ROOT,
    timeout: tuple[float, float] = HTTP_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    collected_at: Optional[datetime] = None,
) -> FeodoIngestionResult:
    """Execute one complete Feodo Tracker raw ingestion cycle."""
    collected_ts = _resolve_collected_utc(collected_at)
    collected_iso = collected_ts.strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Fetch exact raw bytes over HTTPS with strict network safeguards.
    raw_bytes = fetch_https_bytes(
        url,
        allowed_hosts=allowed_hosts,
        timeout=timeout,
        max_bytes=max_bytes,
    )

    # 2. Validate UTF-8, strict JSON syntax, and Feodo structure BEFORE saving.
    records = validate_feodo_tracker_payload(raw_bytes)
    record_count = len(records)

    # 3. Publish exact original raw bytes atomically without overwriting history.
    snapshot_path = save_raw_snapshot(
        raw_bytes,
        source_name=FEODO_TRACKER_SOURCE_NAME,
        raw_dir=raw_dir,
        collected_at=collected_ts,
    )

    # 4. Compute SHA-256 on the persisted snapshot before touching the manifest.
    try:
        sha256 = compute_sha256_file(snapshot_path)
        file_size_bytes = os.lstat(snapshot_path).st_size
    except Exception as exc:
        reason = f"Checksum calculation failed after publishing snapshot ({exc})."
        _delete_unpublished_snapshot(
            snapshot_path, manifest_path=manifest_path, reason=reason
        )
        logger.error(
            "Checksum calculation failed; newly published snapshot '%s' "
            "was rolled back.",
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
            source=FEODO_TRACKER_SOURCE_NAME,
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
            _delete_unpublished_snapshot(
                snapshot_path, manifest_path=manifest_path, reason=reason
            )
            logger.error(
                "Manifest write failed and was rolled back; newly published "
                "snapshot '%s' was deleted to preserve consistency.",
                snapshot_path,
            )
            raise StorageError(
                f"Manifest write failed and was rolled back; snapshot "
                f"'{snapshot_path}' deleted."
            ) from exc

        # Manifest rollback failed: intentionally retain snapshot to avoid
        # compounding inconsistency and alert operator for manual recovery.
        logger.critical(
            "CRITICAL: Inconsistent state requires manual recovery. Manifest write "
            "AND rollback failed for '%s'. Newly published snapshot '%s' was "
            "intentionally retained (not deleted) because the manifest may "
            "contain a partial or unreverted entry. Inspect both files manually.",
            manifest_path,
            snapshot_path,
        )
        raise StorageError(
            f"Manifest write and rollback failed; inconsistent state requires "
            f"manual recovery (manifest='{manifest_path}', "
            f"snapshot='{snapshot_path}')."
        ) from exc
    except Exception as exc:
        # Unexpected non-ManifestWriteError exception: rollback state is unknown,
        # so do NOT delete snapshot blindly; report inconsistent state clearly.
        logger.critical(
            "CRITICAL: Unexpected error during manifest recording (%s). Rollback "
            "state is unknown; manual recovery required for manifest '%s' and "
            "snapshot '%s'.",
            exc,
            manifest_path,
            snapshot_path,
        )
        raise StorageError(
            f"Unexpected error during manifest recording; manual recovery "
            f"required (manifest='{manifest_path}', "
            f"snapshot='{snapshot_path}'): {exc}"
        ) from exc

    try:
        display_path = (
            snapshot_path.resolve().relative_to(project_root.resolve()).as_posix()
        )
    except ValueError:
        display_path = str(snapshot_path)

    logger.info(
        "Feodo Tracker ingestion succeeded: records=%d, size=%d bytes, "
        "path='%s', sha256=%s",
        record_count,
        file_size_bytes,
        display_path,
        sha256,
    )

    return FeodoIngestionResult(
        source=FEODO_TRACKER_SOURCE_NAME,
        collected_at_utc=collected_iso,
        snapshot_path=snapshot_path,
        file_size_bytes=file_size_bytes,
        sha256=sha256,
        record_count=record_count,
        source_url=url,
    )


def main() -> int:
    """CLI entry point for running Feodo Tracker raw ingestion."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        ingest_feodo_tracker()
    except IngestionError as exc:
        logger.error("Feodo Tracker ingestion failed: %s", exc)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
