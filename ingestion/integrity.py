"""SHA-256 snapshot integrity verification and transactional JSONL manifest handling.

Security & Integrity Model (Stage 2A):
- SHA-256 checksums verify **file integrity** against the locally recorded
  manifest (detecting accidental corruption, truncation, or unrecorded local
  modifications to snapshot files).
- **Important distinction:** Because ``data/raw/ingestion_manifest.jsonl`` is
  stored locally without cryptographic signing, it is **NOT immutable or
  tamper-proof**. A local actor with write access to both the snapshot and the
  manifest could modify both consistently.
- During verification, every line in the manifest is validated strictly;
  corrupted, blank, or incomplete entries are NEVER silently skipped.

Known Stage 2A Limitations:
- **Unexpected process termination:** An abrupt crash (``SIGKILL`` / power
  loss) mid-write or between snapshot publication and manifest ``fsync()`` can
  leave an unrecorded snapshot or a truncated manifest line because Python
  exception handlers do not run on ``SIGKILL``. Running
  ``python -m ingestion.integrity`` will immediately detect any malformed or
  truncated manifest line.
- **Concurrent ingestion:** Stage 2A assumes single-process execution. Running
  multiple ingestion processes simultaneously against the same manifest file
  without locking could interleave appends or rollback offsets.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Type

from ingestion.config import (
    DATA_RAW_DIR,
    DIR_MODE,
    FILE_MODE,
    HTTP_CHUNK_SIZE,
    MANIFEST_PATH,
    PROJECT_ROOT,
)
from ingestion.exceptions import IntegrityError, ManifestWriteError, StorageError
from ingestion.storage import (
    ensure_secure_directory,
    ensure_secure_file_permissions,
    fsync_directory,
)

logger = logging.getLogger(__name__)

_SHA256_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying one line/entry in the ingestion manifest."""

    line_number: int
    passed: bool
    status: str
    message: str
    file_path: Optional[str] = None
    source: Optional[str] = None


def _reject_symlinks_between(base_dir: Path, target_path: Path, error_cls: Type[Exception]) -> None:
    """Reject symbolic links at ``base_dir``, ``target_path``, or any path component between them."""
    try:
        rel_parts = target_path.relative_to(base_dir).parts
    except ValueError as exc:
        raise error_cls(
            f"Path '{target_path}' is not located within designated directory '{base_dir}'."
        ) from exc

    current = base_dir
    if current.is_symlink():
        raise error_cls(f"Refusing to traverse symbolic link directory: '{current}'.")

    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            raise error_cls(f"Refusing to traverse or use symbolic link: '{current}'.")


def _validate_manifest_location(
    manifest_path: Path,
    raw_dir: Path,
    *,
    create_raw_dir: bool,
    error_cls: Type[Exception],
) -> tuple[Path, Path]:
    """Validate ``data/raw/`` security and ensure ``manifest_path`` resides safely inside it."""
    ensure_secure_directory(raw_dir, mode=DIR_MODE, create=create_raw_dir, error_cls=error_cls)

    resolved_raw_dir = raw_dir.resolve()

    if manifest_path.is_symlink():
        raise error_cls(f"Refusing to use symbolic link as manifest: '{manifest_path}'.")

    # Ensure manifest_path is strictly inside raw_dir and has no symlink components.
    try:
        _reject_symlinks_between(raw_dir, manifest_path, error_cls)
    except error_cls:
        raise

    resolved_manifest = manifest_path.resolve()
    if not resolved_manifest.is_relative_to(resolved_raw_dir) or resolved_manifest == resolved_raw_dir:
        raise error_cls(
            f"Manifest path '{manifest_path}' must reside inside raw directory '{raw_dir}'."
        )

    return resolved_raw_dir, resolved_manifest


def compute_sha256_file(file_path: Path, *, chunk_size: int = HTTP_CHUNK_SIZE) -> str:
    """Compute the lowercase SHA-256 hex digest of a regular non-symlink file."""
    try:
        st = os.lstat(file_path)
    except OSError as exc:
        raise StorageError(f"Unable to inspect snapshot file '{file_path}': {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise StorageError(f"Refusing to hash symbolic link: '{file_path}'.")

    if not stat.S_ISREG(st.st_mode):
        raise StorageError(f"Expected regular file for hashing: '{file_path}'.")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    hasher = hashlib.sha256()
    fd: Optional[int] = None
    try:
        fd = os.open(file_path, open_flags)
        with os.fdopen(fd, "rb") as fh:
            fd = None
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise StorageError(f"Failed to read file '{file_path}' for SHA-256 hashing: {exc}") from exc

    return hasher.hexdigest()


def verify_file_checksum(file_path: Path, expected_sha256: str) -> bool:
    """Verify a regular file's SHA-256 digest using constant-time comparison."""
    if not isinstance(expected_sha256, str) or not _SHA256_HEX_PATTERN.match(expected_sha256):
        return False
    actual = compute_sha256_file(file_path)
    return hmac.compare_digest(actual.lower(), expected_sha256.lower())


def _restore_manifest_to_original_size(
    fh: Any,
    original_size: int,
    manifest_path: Path,
) -> None:
    """Truncate, flush, and fsync the manifest back to ``original_size``."""
    fh.seek(0)
    fh.truncate(original_size)
    fh.flush()
    os.fsync(fh.fileno())
    fsync_directory(manifest_path.parent)


def append_manifest_entry(
    *,
    manifest_path: Path = MANIFEST_PATH,
    raw_dir: Path = DATA_RAW_DIR,
    project_root: Path = PROJECT_ROOT,
    source: str,
    collected_at_utc: str,
    snapshot_path: Path,
    file_size_bytes: int,
    sha256: str,
    record_count: int,
    source_url: str,
) -> dict[str, Any]:
    """Append a single JSONL record to the manifest with transactional size rollback.

    Steps:
    1. Validate ``data/raw/`` and ``manifest_path`` (non-symlink, restrictive
       permissions, containment within ``data/raw/``).
    2. Serialize the JSONL entry completely in memory before opening the file.
    3. Record the manifest's exact ``original_size`` before writing.
    4. Write the entry, ``flush()``, ``os.fsync()`` the manifest file, and
       ``fsync_directory()`` where supported.
    5. If any write/flush/fsync step fails, restore the manifest to
       ``original_size`` via truncation + flush + fsync.
       - Raises ``ManifestWriteError(rolled_back=True)`` if restoration succeeds
         (or if failure happened before any bytes were written).
       - Raises ``ManifestWriteError(rolled_back=False)`` and logs a CRITICAL
         error if manifest restoration itself fails.
    """
    try:
        resolved_raw_dir, _ = _validate_manifest_location(
            manifest_path,
            raw_dir,
            create_raw_dir=True,
            error_cls=StorageError,
        )
    except StorageError as exc:
        raise ManifestWriteError(
            str(exc),
            rolled_back=True,
            manifest_path=str(manifest_path),
        ) from exc

    if snapshot_path.is_symlink():
        raise ManifestWriteError(
            f"Refusing to record symbolic link snapshot '{snapshot_path}' in manifest.",
            rolled_back=True,
            manifest_path=str(manifest_path),
        )

    resolved_snapshot = snapshot_path.resolve()
    if not resolved_snapshot.is_relative_to(resolved_raw_dir):
        raise ManifestWriteError(
            f"Snapshot '{snapshot_path}' resolves outside designated raw directory '{raw_dir}'.",
            rolled_back=True,
            manifest_path=str(manifest_path),
        )

    try:
        relative_file_path = resolved_snapshot.relative_to(project_root.resolve()).as_posix()
    except ValueError as exc:
        raise ManifestWriteError(
            f"Snapshot '{snapshot_path}' is outside project root '{project_root}'.",
            rolled_back=True,
            manifest_path=str(manifest_path),
        ) from exc

    entry: dict[str, Any] = {
        "source": source,
        "collected_at_utc": collected_at_utc,
        "file_path": relative_file_path,
        "file_size_bytes": file_size_bytes,
        "sha256": sha256,
        "record_count": record_count,
        "source_url": source_url,
    }
    entry_bytes = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")

    # Open manifest without following symlinks and enforce 0o600 permissions
    # before writing any bytes.
    open_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd: Optional[int] = None
    fh = None
    try:
        fd = os.open(manifest_path, open_flags, FILE_MODE)
        ensure_secure_file_permissions(manifest_path, mode=FILE_MODE, error_cls=StorageError)
        fh = os.fdopen(fd, "r+b")
        fd = None
    except Exception as exc:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        elif fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        # No bytes were written to the manifest yet, so manifest remains unchanged.
        raise ManifestWriteError(
            f"Failed to open or secure manifest '{manifest_path}': {exc}",
            rolled_back=True,
            manifest_path=str(manifest_path),
        ) from exc

    try:
        original_size = fh.seek(0, os.SEEK_END)
        try:
            fh.write(entry_bytes)
            fh.flush()
            os.fsync(fh.fileno())
            fsync_directory(manifest_path.parent)
        except Exception as write_exc:
            # Attempt transactional rollback to the exact pre-append byte size.
            try:
                _restore_manifest_to_original_size(fh, original_size, manifest_path)
            except Exception as rollback_exc:
                logger.critical(
                    "CRITICAL: Manifest rollback FAILED for '%s' after write failure (%s). "
                    "Rollback error: %s. The manifest may be partially written or inconsistent "
                    "and requires manual recovery.",
                    manifest_path,
                    write_exc,
                    rollback_exc,
                )
                raise ManifestWriteError(
                    f"Manifest write failed ({write_exc}) and manifest rollback failed "
                    f"({rollback_exc}). Manual recovery required for '{manifest_path}'.",
                    rolled_back=False,
                    manifest_path=str(manifest_path),
                ) from rollback_exc

            raise ManifestWriteError(
                f"Manifest write failed ({write_exc}); manifest '{manifest_path}' was "
                f"restored to its original size ({original_size} bytes).",
                rolled_back=True,
                manifest_path=str(manifest_path),
            ) from write_exc
    finally:
        try:
            fh.close()
        except OSError:
            pass

    return entry


def _validate_manifest_entry_schema(entry: Any) -> Optional[str]:
    """Return an error reason string if a parsed manifest entry is invalid, else None."""
    if not isinstance(entry, dict):
        return "Manifest line is not a JSON object."

    str_fields = ("source", "collected_at_utc", "file_path", "source_url")
    for field in str_fields:
        value = entry.get(field)
        if not isinstance(value, str) or not value.strip():
            return f"Missing or invalid string field '{field}'."

    int_fields = ("file_size_bytes", "record_count")
    for field in int_fields:
        value = entry.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return f"Missing or invalid non-negative integer field '{field}'."

    sha256 = entry.get("sha256")
    if not isinstance(sha256, str) or not _SHA256_HEX_PATTERN.match(sha256):
        return "Missing or invalid 64-character hexadecimal 'sha256' field."

    return None


def _resolve_and_validate_snapshot_entry_path(
    file_path_str: str,
    *,
    project_root: Path,
    raw_dir: Path,
) -> tuple[Optional[Path], Optional[tuple[str, str]]]:
    """Validate a manifest entry's relative file path against traversal and symlinks.

    Returns ``(resolved_path, None)`` on success or ``(None, (status, message))`` on failure.
    """
    if "\x00" in file_path_str:
        return None, ("path_security_error", "Manifest file_path contains null byte.")

    rel_path = Path(file_path_str)
    if rel_path.is_absolute():
        return None, (
            "path_security_error",
            f"Absolute path rejected in manifest: '{file_path_str}'.",
        )

    if ".." in rel_path.parts:
        return None, (
            "path_security_error",
            f"Path traversal segment '..' rejected in manifest: '{file_path_str}'.",
        )

    resolved_raw_dir = raw_dir.resolve()
    resolved_root = project_root.resolve()
    candidate = resolved_root / rel_path

    # Check every path component from project root down to target for symlinks.
    current = resolved_root
    for part in rel_path.parts:
        current = current / part
        if current.is_symlink():
            return None, (
                "symlink_rejected",
                f"Symbolic link rejected while resolving manifest entry: '{current}'.",
            )

    resolved_candidate = candidate.resolve()
    if not resolved_candidate.is_relative_to(resolved_raw_dir) or resolved_candidate == resolved_raw_dir:
        return None, (
            "path_security_error",
            f"Manifest path '{file_path_str}' resolves outside designated data/raw directory.",
        )

    try:
        st = os.lstat(candidate)
    except FileNotFoundError:
        return None, ("missing_file", f"Snapshot file not found: '{file_path_str}'.")
    except OSError as exc:
        return None, ("io_error", f"Unable to inspect snapshot file '{file_path_str}': {exc}")

    if stat.S_ISLNK(st.st_mode):
        return None, ("symlink_rejected", f"Snapshot file is a symbolic link: '{file_path_str}'.")

    if not stat.S_ISREG(st.st_mode):
        return None, ("path_security_error", f"Snapshot path is not a regular file: '{file_path_str}'.")

    return candidate, None


def verify_manifest(
    manifest_path: Path = MANIFEST_PATH,
    *,
    raw_dir: Path = DATA_RAW_DIR,
    project_root: Path = PROJECT_ROOT,
) -> list[VerificationResult]:
    """Verify every entry in the ingestion manifest against snapshots on disk.

    Enforces ``data/raw/`` non-symlink and restrictive directory permissions,
    validates ``manifest_path`` security and permissions, rejects path traversal
    and symbolic links, and reports every corrupted or blank line as a failure.
    """
    _validate_manifest_location(
        manifest_path,
        raw_dir,
        create_raw_dir=False,
        error_cls=IntegrityError,
    )

    if not manifest_path.exists():
        raise IntegrityError(f"Ingestion manifest does not exist: '{manifest_path}'.")

    ensure_secure_file_permissions(manifest_path, mode=FILE_MODE, error_cls=IntegrityError)

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd: Optional[int] = None
    try:
        fd = os.open(manifest_path, open_flags)
        with os.fdopen(fd, "rb") as fh:
            fd = None
            raw_manifest_bytes = fh.read()
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise IntegrityError(f"Failed to read manifest '{manifest_path}': {exc}") from exc

    try:
        manifest_text = raw_manifest_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return [
            VerificationResult(
                line_number=1,
                passed=False,
                status="corrupt_manifest_entry",
                message=f"Manifest file is not valid UTF-8: {exc}",
            )
        ]

    lines = manifest_text.splitlines()
    results: list[VerificationResult] = []

    for line_number, line in enumerate(lines, start=1):
        # Never silently skip blank or whitespace-only lines inside the manifest.
        if not line.strip():
            results.append(
                VerificationResult(
                    line_number=line_number,
                    passed=False,
                    status="corrupt_manifest_entry",
                    message="Blank or whitespace-only line detected in manifest.",
                )
            )
            continue

        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            results.append(
                VerificationResult(
                    line_number=line_number,
                    passed=False,
                    status="corrupt_manifest_entry",
                    message=f"Malformed JSON on manifest line {line_number}: {exc.msg}",
                )
            )
            continue

        schema_error = _validate_manifest_entry_schema(entry)
        if schema_error is not None:
            results.append(
                VerificationResult(
                    line_number=line_number,
                    passed=False,
                    status="corrupt_manifest_entry",
                    message=schema_error,
                    file_path=entry.get("file_path") if isinstance(entry, dict) else None,
                    source=entry.get("source") if isinstance(entry, dict) else None,
                )
            )
            continue

        source = entry["source"]
        file_path_str = entry["file_path"]
        expected_sha256 = entry["sha256"]
        expected_size = entry["file_size_bytes"]

        snapshot_path, path_error = _resolve_and_validate_snapshot_entry_path(
            file_path_str,
            project_root=project_root,
            raw_dir=raw_dir,
        )
        if path_error is not None or snapshot_path is None:
            status_code, reason = path_error if path_error is not None else ("path_security_error", "Invalid path.")
            results.append(
                VerificationResult(
                    line_number=line_number,
                    passed=False,
                    status=status_code,
                    message=reason,
                    file_path=file_path_str,
                    source=source,
                )
            )
            continue

        try:
            actual_size = os.lstat(snapshot_path).st_size
            actual_sha256 = compute_sha256_file(snapshot_path)
        except (OSError, StorageError) as exc:
            results.append(
                VerificationResult(
                    line_number=line_number,
                    passed=False,
                    status="io_error",
                    message=f"Error reading snapshot for verification: {exc}",
                    file_path=file_path_str,
                    source=source,
                )
            )
            continue

        if actual_size != expected_size or not hmac.compare_digest(
            actual_sha256.lower(), expected_sha256.lower()
        ):
            results.append(
                VerificationResult(
                    line_number=line_number,
                    passed=False,
                    status="checksum_mismatch",
                    message=(
                        f"Integrity mismatch for '{file_path_str}' "
                        f"(expected size={expected_size}, actual size={actual_size})."
                    ),
                    file_path=file_path_str,
                    source=source,
                )
            )
            continue

        results.append(
            VerificationResult(
                line_number=line_number,
                passed=True,
                status="ok",
                message="SHA-256 checksum and file size match manifest.",
                file_path=file_path_str,
                source=source,
            )
        )

    return results


def main() -> int:
    """CLI entry point to verify all snapshots listed in the ingestion manifest."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        results = verify_manifest(
            manifest_path=MANIFEST_PATH,
            raw_dir=DATA_RAW_DIR,
            project_root=PROJECT_ROOT,
        )
    except IntegrityError as exc:
        logger.error("Manifest verification failed preconditions: %s", exc)
        return 1

    passed_count = sum(1 for r in results if r.passed)
    failed_results = [r for r in results if not r.passed]

    logger.info(
        "Manifest verification complete (integrity check against local manifest; "
        "not cryptographic tamper-proof authentication): %d total, %d passed, %d failed.",
        len(results),
        passed_count,
        len(failed_results),
    )

    for failure in failed_results:
        logger.error(
            "Line %d [%s] (%s): %s",
            failure.line_number,
            failure.status,
            failure.file_path or "unknown",
            failure.message,
        )

    return 0 if not failed_results else 1


if __name__ == "__main__":
    sys.exit(main())
