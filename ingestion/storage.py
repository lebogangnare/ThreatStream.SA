"""Secure raw JSON snapshot storage with atomic no-overwrite publication.

Design & Durability Notes (Stage 2A):
- Exclusive file creation (``O_CREAT | O_EXCL``) prevents overwriting an
  existing snapshot, but writing directly to the final path can still leave
  a partially written ``.json`` file if an error occurs mid-write.
- To prevent partial snapshots from appearing at final paths, this module:
  1. Writes the exact raw bytes to a hidden temporary file in the same target
     directory with restrictive permissions (``0o600`` on POSIX).
  2. Flushes and calls ``os.fsync()`` on the temporary file descriptor.
  3. Atomically publishes the completed file to the final timestamped name
     using ``os.link()``, which fails with ``FileExistsError`` rather than
     overwriting an existing snapshot.
  4. Unlinks the temporary file and calls ``os.fsync()`` on the parent
     directory where supported by the OS/filesystem.

Known Stage 2A Limitations:
- Unexpected process termination (e.g., ``SIGKILL`` or sudden power loss)
  between temporary-file creation and cleanup may leave an unused hidden
  ``.tmp_*.part`` file in the source directory; however, no partial ``.json``
  snapshot is published before ``fsync()`` completes.
- Concurrent ingestion processes running against the same feed at the exact
  same moment are not coordinated via file locks in Stage 2A; single-process
  execution is assumed until scheduling/database locking is added in later
  stages.
"""

import errno
import logging
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Type

from ingestion.config import DATA_RAW_DIR, DIR_MODE, FILE_MODE
from ingestion.exceptions import StorageError

logger = logging.getLogger(__name__)

_SOURCE_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MAX_COLLISION_ATTEMPTS = 1000


def fsync_directory(directory: Path) -> None:
    """Fsync a directory entry on POSIX filesystems where supported.

    Gracefully skips platforms or filesystems that do not support syncing
    directory file descriptors (e.g., non-POSIX OSes or virtual filesystems
    returning ``EINVAL``/``EBADF``/``EOPNOTSUPP``).
    """
    if os.name != "posix":
        return

    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd: Optional[int] = None
    try:
        dir_fd = os.open(directory, open_flags)
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno in (errno.EINVAL, errno.EBADF, errno.EROFS, errno.EOPNOTSUPP):
            logger.debug("Directory fsync not supported for '%s': %s", directory, exc)
            return
        raise
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def validate_source_name(source_name: str) -> str:
    """Validate that a feed source name is safe for use as a directory/file prefix."""
    if not isinstance(source_name, str) or not _SOURCE_NAME_PATTERN.match(source_name):
        raise StorageError(
            "Invalid source name. Must contain only lowercase letters, digits, "
            "hyphens, or underscores (1-64 chars, starting with alphanumeric)."
        )
    return source_name


def ensure_secure_directory(
    directory: Path,
    *,
    mode: int = DIR_MODE,
    create: bool = True,
    error_cls: Type[Exception] = StorageError,
) -> Path:
    """Ensure a directory exists, is not a symbolic link, and has restrictive permissions.

    Checks existing directory permissions via ``os.lstat`` rather than assuming
    that ``mkdir(mode=...)`` applies to already-existing directories.
    """
    try:
        st = os.lstat(directory)
    except FileNotFoundError:
        if not create:
            raise error_cls(f"Required directory does not exist: '{directory}'.")
        try:
            directory.mkdir(mode=mode, parents=True, exist_ok=True)
            st = os.lstat(directory)
        except OSError as exc:
            raise error_cls(f"Failed to create directory '{directory}': {exc}") from exc
    except OSError as exc:
        raise error_cls(f"Unable to inspect directory '{directory}': {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise error_cls(f"Refusing to use symbolic link as directory: '{directory}'.")

    if not stat.S_ISDIR(st.st_mode):
        raise error_cls(f"Expected directory but found non-directory path: '{directory}'.")

    if os.name == "posix":
        actual_mode = stat.S_IMODE(st.st_mode)
        if actual_mode != mode:
            logger.warning(
                "Directory '%s' has permissions %04o; tightening to %04o.",
                directory,
                actual_mode,
                mode,
            )
            try:
                os.chmod(directory, mode)
                verified_st = os.lstat(directory)
            except OSError as exc:
                raise error_cls(
                    f"Failed to enforce permissions {mode:04o} on directory '{directory}': {exc}"
                ) from exc

            if stat.S_ISLNK(verified_st.st_mode):
                raise error_cls(f"Refusing to use symbolic link as directory: '{directory}'.")

            verified_mode = stat.S_IMODE(verified_st.st_mode)
            if verified_mode != mode:
                raise error_cls(
                    f"Directory '{directory}' permissions remained {verified_mode:04o} "
                    f"after attempting to enforce {mode:04o}."
                )

    return directory


def ensure_secure_file_permissions(
    file_path: Path,
    *,
    mode: int = FILE_MODE,
    error_cls: Type[Exception] = StorageError,
) -> None:
    """Validate that an existing file is a regular non-symlink file with restrictive permissions."""
    try:
        st = os.lstat(file_path)
    except OSError as exc:
        raise error_cls(f"Unable to inspect file '{file_path}': {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise error_cls(f"Refusing to operate on symbolic link file: '{file_path}'.")

    if not stat.S_ISREG(st.st_mode):
        raise error_cls(f"Expected regular file at '{file_path}'.")

    if os.name == "posix":
        actual_mode = stat.S_IMODE(st.st_mode)
        if actual_mode != mode:
            logger.warning(
                "File '%s' has permissions %04o; tightening to %04o.",
                file_path,
                actual_mode,
                mode,
            )
            try:
                os.chmod(file_path, mode)
                verified_st = os.lstat(file_path)
            except OSError as exc:
                raise error_cls(
                    f"Failed to enforce permissions {mode:04o} on file '{file_path}': {exc}"
                ) from exc

            if stat.S_ISLNK(verified_st.st_mode):
                raise error_cls(f"Refusing to operate on symbolic link file: '{file_path}'.")

            verified_mode = stat.S_IMODE(verified_st.st_mode)
            if verified_mode != mode:
                raise error_cls(
                    f"File '{file_path}' permissions remained {verified_mode:04o} "
                    f"after attempting to enforce {mode:04o}."
                )


def _write_temp_file(source_dir: Path, source_name: str, raw_bytes: bytes) -> Path:
    """Write raw bytes durably to a private temporary file inside ``source_dir``."""
    temp_name = f".tmp_{source_name}_{secrets.token_hex(8)}.part"
    temp_path = source_dir / temp_name

    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: Optional[int] = None
    fh = None
    try:
        fd = os.open(temp_path, open_flags, FILE_MODE)
        if os.name == "posix":
            os.fchmod(fd, FILE_MODE)
        fh = os.fdopen(fd, "wb")
        fd = None  # Ownership transferred to file object fh
        fh.write(raw_bytes)
        fh.flush()
        os.fsync(fh.fileno())
        fh.close()
        fh = None
        return temp_path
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
        try:
            if temp_path.exists() or temp_path.is_symlink():
                os.unlink(temp_path)
        except OSError:
            pass
        raise StorageError(f"Failed while writing temporary snapshot file: {exc}") from exc


def _publish_temp_file_no_overwrite(
    temp_path: Path,
    source_dir: Path,
    source_name: str,
    timestamp_str: str,
) -> Path:
    """Atomically publish ``temp_path`` to a timestamped ``.json`` path without overwriting."""
    for attempt in range(_MAX_COLLISION_ATTEMPTS):
        if attempt == 0:
            filename = f"{source_name}_{timestamp_str}.json"
        else:
            filename = f"{source_name}_{timestamp_str}_{attempt:02d}.json"
        candidate_path = source_dir / filename

        try:
            # os.link is atomic on POSIX and raises FileExistsError if candidate_path
            # already exists (even as a symlink), preventing overwrites.
            os.link(temp_path, candidate_path)
            return candidate_path
        except FileExistsError:
            continue
        except OSError as exc:
            raise StorageError(
                f"Failed to atomically publish snapshot '{candidate_path}': {exc}"
            ) from exc

    raise StorageError(
        f"Exceeded maximum filename collision attempts ({_MAX_COLLISION_ATTEMPTS}) "
        f"for source '{source_name}' at timestamp '{timestamp_str}'."
    )


def save_raw_snapshot(
    raw_bytes: bytes,
    *,
    source_name: str,
    raw_dir: Path = DATA_RAW_DIR,
    collected_at: Optional[datetime] = None,
) -> Path:
    """Persist exact raw JSON bytes into ``data/raw/<source_name>/`` without overwriting.

    Returns the published snapshot ``Path``. Raises ``StorageError`` on any
    security validation or filesystem write failure without leaving a partial
    ``.json`` snapshot behind.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) == 0:
        raise StorageError("raw_bytes must be a non-empty bytes object.")

    validated_source = validate_source_name(source_name)

    # Explicitly validate data/raw/ itself before touching any subdirectory.
    ensure_secure_directory(raw_dir, mode=DIR_MODE, create=True, error_cls=StorageError)
    resolved_raw_dir = raw_dir.resolve()

    source_dir = raw_dir / validated_source
    ensure_secure_directory(source_dir, mode=DIR_MODE, create=True, error_cls=StorageError)

    if not source_dir.resolve().is_relative_to(resolved_raw_dir):
        raise StorageError(
            f"Source directory '{source_dir}' resolves outside designated raw directory."
        )

    ts = (collected_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    timestamp_str = ts.strftime("%Y%m%dT%H%M%SZ")

    temp_path = _write_temp_file(source_dir, validated_source, bytes(raw_bytes))
    published_path: Optional[Path] = None

    try:
        published_path = _publish_temp_file_no_overwrite(
            temp_path,
            source_dir,
            validated_source,
            timestamp_str,
        )
        # Ensure restrictive permissions on the published regular file.
        ensure_secure_file_permissions(published_path, mode=FILE_MODE, error_cls=StorageError)
    except Exception:
        if published_path is not None:
            try:
                os.unlink(published_path)
            except OSError:
                pass
        raise
    finally:
        try:
            if temp_path.exists() or temp_path.is_symlink():
                os.unlink(temp_path)
        except OSError as cleanup_exc:
            logger.warning(
                "Temporary snapshot file '%s' could not be unlinked after publication: %s",
                temp_path,
                cleanup_exc,
            )

    try:
        fsync_directory(source_dir)
    except OSError as exc:
        logger.warning("Directory fsync failed for '%s': %s", source_dir, exc)

    return published_path
