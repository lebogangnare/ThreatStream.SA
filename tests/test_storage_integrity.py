"""Unit tests for ingestion.storage and ingestion.integrity security & durability."""

import io
import json
import os
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from ingestion.config import DIR_MODE, FILE_MODE
from ingestion.exceptions import IntegrityError, ManifestWriteError, StorageError
from ingestion.integrity import (
    append_manifest_entry,
    compute_sha256_file,
    verify_file_checksum,
    verify_manifest,
)
from ingestion.storage import save_raw_snapshot


class _PartialWriteFileWrapper:
    """File-like wrapper that writes partial bytes and then raises OSError."""

    def __init__(self, real_fh: io.BufferedRandom, bytes_before_fail: int) -> None:
        self._real_fh = real_fh
        self._bytes_before_fail = bytes_before_fail
        self.truncate_calls: list[int] = []
        self.flush_calls: int = 0

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._real_fh.seek(offset, whence)

    def write(self, data: bytes) -> int:
        partial = data[: self._bytes_before_fail]
        self._real_fh.write(partial)
        self._real_fh.flush()
        raise OSError("Simulated disk full mid-write")

    def flush(self) -> None:
        self.flush_calls += 1
        self._real_fh.flush()

    def truncate(self, size: int | None = None) -> int:
        if size is not None:
            self.truncate_calls.append(size)
        return self._real_fh.truncate(size)

    def fileno(self) -> int:
        return self._real_fh.fileno()

    def close(self) -> None:
        self._real_fh.close()


class _FailOnTruncateFileWrapper(_PartialWriteFileWrapper):
    """File-like wrapper where both write AND rollback truncate fail."""

    def truncate(self, size: int | None = None) -> int:
        raise OSError("Simulated I/O failure during rollback truncate")


class TestStorageAndIntegrity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.project_root = Path(self._tmpdir.name)
        self.raw_dir = self.project_root / "data" / "raw"
        self.raw_dir.mkdir(parents=True)
        os.chmod(self.raw_dir, DIR_MODE)
        self.manifest_path = self.raw_dir / "ingestion_manifest.jsonl"

    def tearDown(self) -> None:
        # Restore permissive mode inside temp dir before cleanup in case a test tightened it.
        self._tmpdir.cleanup()

    def _record_snapshot(
        self,
        raw_bytes: bytes,
        ts: datetime | None = None,
    ) -> tuple[Path, str]:
        collected = ts or datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
        snapshot = save_raw_snapshot(
            raw_bytes,
            source_name="cisa_kev",
            raw_dir=self.raw_dir,
            collected_at=collected,
        )
        sha256 = compute_sha256_file(snapshot)
        append_manifest_entry(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
            source="cisa_kev",
            collected_at_utc=collected.strftime("%Y-%m-%dT%H:%M:%SZ"),
            snapshot_path=snapshot,
            file_size_bytes=len(raw_bytes),
            sha256=sha256,
            record_count=1,
            source_url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        )
        return snapshot, sha256

    def test_snapshot_preservation_and_same_second_collisions(self) -> None:
        ts = datetime(2026, 12, 10, 10, 15, 30, tzinfo=timezone.utc)
        first_bytes = b'{"version": 1, "raw": "first"}\n'
        second_bytes = b'{"version": 2, "raw": "second"}\n'

        p1 = save_raw_snapshot(first_bytes, source_name="cisa_kev", raw_dir=self.raw_dir, collected_at=ts)
        p2 = save_raw_snapshot(second_bytes, source_name="cisa_kev", raw_dir=self.raw_dir, collected_at=ts)

        self.assertNotEqual(p1, p2)
        self.assertEqual(p1.name, "cisa_kev_20261210T101530Z.json")
        self.assertEqual(p2.name, "cisa_kev_20261210T101530Z_01.json")
        self.assertEqual(p1.read_bytes(), first_bytes)
        self.assertEqual(p2.read_bytes(), second_bytes)

        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.lstat(p1).st_mode), FILE_MODE)
            self.assertEqual(stat.S_IMODE(os.lstat(p1.parent).st_mode), DIR_MODE)

    def test_interrupted_snapshot_writes_leave_no_partial_json_file(self) -> None:
        source_dir = self.raw_dir / "cisa_kev"
        source_dir.mkdir(mode=DIR_MODE)

        with patch("ingestion.storage.os.fsync", side_effect=OSError("disk I/O failure")):
            with self.assertRaises(StorageError):
                save_raw_snapshot(b'{"a": 1}', source_name="cisa_kev", raw_dir=self.raw_dir)

        self.assertEqual(list(source_dir.iterdir()), [])

        with patch("ingestion.storage.os.link", side_effect=OSError("link failed")):
            with self.assertRaises(StorageError):
                save_raw_snapshot(b'{"a": 1}', source_name="cisa_kev", raw_dir=self.raw_dir)

        self.assertEqual(list(source_dir.iterdir()), [])

    def test_existing_broad_directory_permissions_detected_and_tightened(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX permission check")

        source_dir = self.raw_dir / "cisa_kev"
        source_dir.mkdir()
        os.chmod(self.raw_dir, 0o755)
        os.chmod(source_dir, 0o775)

        snapshot, _ = self._record_snapshot(b'{"ok": true}')
        self.assertTrue(snapshot.exists())
        self.assertEqual(stat.S_IMODE(os.lstat(self.raw_dir).st_mode), DIR_MODE)
        self.assertEqual(stat.S_IMODE(os.lstat(source_dir).st_mode), DIR_MODE)
        self.assertEqual(stat.S_IMODE(os.lstat(self.manifest_path).st_mode), FILE_MODE)

        # Broaden data/raw/ and manifest permissions before verify_manifest and confirm enforcement.
        os.chmod(self.raw_dir, 0o755)
        os.chmod(self.manifest_path, 0o644)
        results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].passed)
        self.assertEqual(stat.S_IMODE(os.lstat(self.raw_dir).st_mode), DIR_MODE)
        self.assertEqual(stat.S_IMODE(os.lstat(self.manifest_path).st_mode), FILE_MODE)

    def test_unfixable_existing_directory_permissions_raise_error(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX permission check")

        snapshot, _ = self._record_snapshot(b'{"ok": true}')
        self.assertTrue(snapshot.exists())
        os.chmod(self.raw_dir, 0o755)

        with patch("ingestion.storage.os.chmod", side_effect=PermissionError("operation not permitted")):
            with self.assertRaises(StorageError):
                save_raw_snapshot(b'{"ok": 2}', source_name="cisa_kev", raw_dir=self.raw_dir)

        with patch("ingestion.storage.os.chmod", side_effect=PermissionError("operation not permitted")):
            with self.assertRaises(IntegrityError):
                verify_manifest(
                    manifest_path=self.manifest_path,
                    raw_dir=self.raw_dir,
                    project_root=self.project_root,
                )

    def test_symlink_raw_dir_rejected_in_storage_manifest_and_verification(self) -> None:
        real_target = self.project_root / "real_target"
        real_target.mkdir(mode=DIR_MODE)
        symlink_raw = self.project_root / "symlink_raw"
        symlink_raw.symlink_to(real_target, target_is_directory=True)

        with self.assertRaises(StorageError):
            save_raw_snapshot(b'{"x": 1}', source_name="cisa_kev", raw_dir=symlink_raw)

        dummy_snapshot = real_target / "dummy.json"
        dummy_snapshot.write_bytes(b"{}")
        with self.assertRaises(ManifestWriteError):
            append_manifest_entry(
                manifest_path=symlink_raw / "ingestion_manifest.jsonl",
                raw_dir=symlink_raw,
                project_root=self.project_root,
                source="cisa_kev",
                collected_at_utc="2026-12-10T10:00:00Z",
                snapshot_path=dummy_snapshot,
                file_size_bytes=2,
                sha256="a" * 64,
                record_count=0,
                source_url="https://www.cisa.gov/feed.json",
            )

        with self.assertRaises(IntegrityError):
            verify_manifest(
                manifest_path=symlink_raw / "ingestion_manifest.jsonl",
                raw_dir=symlink_raw,
                project_root=self.project_root,
            )

    def test_symlink_snapshot_and_symlink_manifest_rejected(self) -> None:
        outside_file = self.project_root / "outside.json"
        outside_file.write_bytes(b'{"secret": true}')
        outside_sha = compute_sha256_file(outside_file)

        # 1. Symlinked manifest rejected during append and verification.
        symlink_manifest = self.raw_dir / "linked_manifest.jsonl"
        symlink_manifest.symlink_to(outside_file)
        valid_snap = save_raw_snapshot(b'{"a": 1}', source_name="cisa_kev", raw_dir=self.raw_dir)
        with self.assertRaises(ManifestWriteError) as ctx:
            append_manifest_entry(
                manifest_path=symlink_manifest,
                raw_dir=self.raw_dir,
                project_root=self.project_root,
                source="cisa_kev",
                collected_at_utc="2026-12-10T10:00:00Z",
                snapshot_path=valid_snap,
                file_size_bytes=8,
                sha256=compute_sha256_file(valid_snap),
                record_count=1,
                source_url="https://www.cisa.gov/feed.json",
            )
        self.assertTrue(ctx.exception.rolled_back)

        with self.assertRaises(IntegrityError):
            verify_manifest(
                manifest_path=symlink_manifest,
                raw_dir=self.raw_dir,
                project_root=self.project_root,
            )

        # 2. Symlinked snapshot entry inside manifest rejected during verification.
        symlink_snap = self.raw_dir / "cisa_kev" / "linked_snapshot.json"
        symlink_snap.symlink_to(outside_file)
        entry = {
            "source": "cisa_kev",
            "collected_at_utc": "2026-12-10T10:00:00Z",
            "file_path": "data/raw/cisa_kev/linked_snapshot.json",
            "file_size_bytes": len(outside_file.read_bytes()),
            "sha256": outside_sha,
            "record_count": 1,
            "source_url": "https://www.cisa.gov/feed.json",
        }
        self.manifest_path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
        os.chmod(self.manifest_path, FILE_MODE)

        results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0].passed)
        self.assertEqual(results[0].status, "symlink_rejected")

    def test_sha256_verification_passes_and_detects_tampering_and_missing_files(self) -> None:
        snapshot, sha256 = self._record_snapshot(b'{"vulnerabilities": []}')
        self.assertTrue(verify_file_checksum(snapshot, sha256))

        results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].passed)

        # Modify snapshot bytes -> verification must fail.
        snapshot.write_bytes(b'{"vulnerabilities": [1]}')
        self.assertFalse(verify_file_checksum(snapshot, sha256))
        tampered_results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertFalse(tampered_results[0].passed)
        self.assertEqual(tampered_results[0].status, "checksum_mismatch")

        # Delete snapshot -> verification must report missing_file.
        snapshot.unlink()
        missing_results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertFalse(missing_results[0].passed)
        self.assertEqual(missing_results[0].status, "missing_file")

    def test_manifest_corruption_never_silently_skipped(self) -> None:
        snapshot, _ = self._record_snapshot(b'{"valid": true}')
        valid_line = self.manifest_path.read_text(encoding="utf-8").strip()

        corrupted_content = "\n".join(
            [
                valid_line,
                "",  # Blank line must fail, not be skipped
                "{not valid json",
                json.dumps({"source": "cisa_kev"}),  # Missing required fields
                json.dumps(
                    {
                        "source": "cisa_kev",
                        "collected_at_utc": "2026-12-10T10:00:00Z",
                        "file_path": f"data/raw/cisa_kev/{snapshot.name}",
                        "file_size_bytes": 15,
                        "sha256": "not-a-valid-sha256",
                        "record_count": 1,
                        "source_url": "https://www.cisa.gov/feed.json",
                    }
                ),
            ]
        ) + "\n"
        self.manifest_path.write_text(corrupted_content, encoding="utf-8")
        os.chmod(self.manifest_path, FILE_MODE)

        results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(results), 5)
        self.assertTrue(results[0].passed)
        for idx in (1, 2, 3, 4):
            self.assertFalse(results[idx].passed)
            self.assertEqual(results[idx].status, "corrupt_manifest_entry")

    def test_manifest_path_traversal_and_absolute_paths_rejected(self) -> None:
        outside_file = self.project_root / "outside.json"
        outside_file.write_bytes(b'{"outside": true}')
        outside_sha = compute_sha256_file(outside_file)

        entries = [
            {
                "source": "cisa_kev",
                "collected_at_utc": "2026-12-10T10:00:00Z",
                "file_path": "data/raw/../../outside.json",
                "file_size_bytes": len(outside_file.read_bytes()),
                "sha256": outside_sha,
                "record_count": 1,
                "source_url": "https://www.cisa.gov/feed.json",
            },
            {
                "source": "cisa_kev",
                "collected_at_utc": "2026-12-10T10:00:00Z",
                "file_path": str(outside_file),
                "file_size_bytes": len(outside_file.read_bytes()),
                "sha256": outside_sha,
                "record_count": 1,
                "source_url": "https://www.cisa.gov/feed.json",
            },
        ]
        self.manifest_path.write_text(
            "\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8"
        )
        os.chmod(self.manifest_path, FILE_MODE)

        results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(results), 2)
        for res in results:
            self.assertFalse(res.passed)
            self.assertEqual(res.status, "path_security_error")

    def test_partial_manifest_write_rolls_back_to_original_size(self) -> None:
        # Establish one prior valid historical entry.
        self._record_snapshot(b'{"history": 1}')
        original_manifest_bytes = self.manifest_path.read_bytes()
        original_size = len(original_manifest_bytes)

        second_snap = save_raw_snapshot(
            b'{"history": 2}',
            source_name="cisa_kev",
            raw_dir=self.raw_dir,
            collected_at=datetime(2026, 12, 10, 11, 0, 0, tzinfo=timezone.utc),
        )

        real_fdopen = os.fdopen
        wrappers: list[_PartialWriteFileWrapper] = []

        def fake_fdopen(fd: int, mode: str = "r", *args, **kwargs):
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                wrapper = _PartialWriteFileWrapper(fh, bytes_before_fail=25)
                wrappers.append(wrapper)
                return wrapper
            return fh

        with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
            with self.assertRaises(ManifestWriteError) as ctx:
                append_manifest_entry(
                    manifest_path=self.manifest_path,
                    raw_dir=self.raw_dir,
                    project_root=self.project_root,
                    source="cisa_kev",
                    collected_at_utc="2026-12-10T11:00:00Z",
                    snapshot_path=second_snap,
                    file_size_bytes=14,
                    sha256=compute_sha256_file(second_snap),
                    record_count=1,
                    source_url="https://www.cisa.gov/feed.json",
                )

        self.assertTrue(ctx.exception.rolled_back)
        self.assertEqual(wrappers[0].truncate_calls, [original_size])
        self.assertGreaterEqual(wrappers[0].flush_calls, 1)
        self.assertEqual(self.manifest_path.read_bytes(), original_manifest_bytes)

    def test_post_write_fsync_failure_rolls_back_manifest_to_original_size(self) -> None:
        self._record_snapshot(b'{"history": 1}')
        original_manifest_bytes = self.manifest_path.read_bytes()

        second_snap = save_raw_snapshot(
            b'{"history": 2}',
            source_name="cisa_kev",
            raw_dir=self.raw_dir,
            collected_at=datetime(2026, 12, 10, 11, 0, 0, tzinfo=timezone.utc),
        )

        real_fsync = os.fsync
        call_count = {"n": 0}

        def fail_first_fsync(fd: int) -> None:
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise OSError("Simulated fsync failure after full write")
            real_fsync(fd)

        with patch("ingestion.integrity.os.fsync", side_effect=fail_first_fsync):
            with self.assertRaises(ManifestWriteError) as ctx:
                append_manifest_entry(
                    manifest_path=self.manifest_path,
                    raw_dir=self.raw_dir,
                    project_root=self.project_root,
                    source="cisa_kev",
                    collected_at_utc="2026-12-10T11:00:00Z",
                    snapshot_path=second_snap,
                    file_size_bytes=14,
                    sha256=compute_sha256_file(second_snap),
                    record_count=1,
                    source_url="https://www.cisa.gov/feed.json",
                )

        self.assertTrue(ctx.exception.rolled_back)
        # Call 1 failed; subsequent call(s) fsynced the restored manifest file (and parent dir on POSIX).
        self.assertGreaterEqual(call_count["n"], 2)
        self.assertEqual(self.manifest_path.read_bytes(), original_manifest_bytes)

    def test_failed_manifest_rollback_sets_rolled_back_false_and_logs_critical(self) -> None:
        self._record_snapshot(b'{"history": 1}')
        second_snap = save_raw_snapshot(
            b'{"history": 2}',
            source_name="cisa_kev",
            raw_dir=self.raw_dir,
            collected_at=datetime(2026, 12, 10, 11, 0, 0, tzinfo=timezone.utc),
        )

        real_fdopen = os.fdopen

        def fake_fdopen(fd: int, mode: str = "r", *args, **kwargs):
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                return _FailOnTruncateFileWrapper(fh, bytes_before_fail=20)
            return fh

        with self.assertLogs("ingestion.integrity", level="CRITICAL") as log_ctx:
            with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
                with self.assertRaises(ManifestWriteError) as ctx:
                    append_manifest_entry(
                        manifest_path=self.manifest_path,
                        raw_dir=self.raw_dir,
                        project_root=self.project_root,
                        source="cisa_kev",
                        collected_at_utc="2026-12-10T11:00:00Z",
                        snapshot_path=second_snap,
                        file_size_bytes=14,
                        sha256=compute_sha256_file(second_snap),
                        record_count=1,
                        source_url="https://www.cisa.gov/feed.json",
                    )

        self.assertFalse(ctx.exception.rolled_back)
        self.assertTrue(any(str(self.manifest_path) in msg for msg in log_ctx.output))


if __name__ == "__main__":
    unittest.main()
