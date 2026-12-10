"""End-to-end unit tests for CISA KEV ingestion, validation, and transactional rollback."""

import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from ingestion.cisa_kev import ingest_cisa_kev, validate_cisa_kev_payload
from ingestion.config import DIR_MODE
from ingestion.exceptions import StorageError, ValidationError
from ingestion.integrity import verify_manifest
from tests.test_storage_integrity import (
    _FailOnTruncateFileWrapper,
    _PartialWriteFileWrapper,
)


def _sample_cisa_payload_bytes(version: str = "2026.12.10", cve_id: str = "CVE-2026-0001") -> bytes:
    # Include deliberate formatting/indentation to confirm exact raw bytes are preserved.
    payload = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": version,
        "dateReleased": "2026-12-10T00:00:00.0000Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": cve_id,
                "vendorProject": "ExampleVendor",
                "product": "ExampleProduct",
                "vulnerabilityName": "Example Vulnerability",
                "dateAdded": "2026-12-01",
                "shortDescription": "Test description",
                "requiredAction": "Apply mitigations",
                "dueDate": "2026-12-22",
            }
        ],
    }
    return (json.dumps(payload, indent=4) + "\n").encode("utf-8")


class TestValidateCisaKevPayload(unittest.TestCase):
    def test_valid_payload_passes(self) -> None:
        raw = _sample_cisa_payload_bytes()
        parsed = validate_cisa_kev_payload(raw)
        self.assertEqual(parsed["count"], 1)
        self.assertEqual(parsed["vulnerabilities"][0]["cveID"], "CVE-2026-0001")

    def test_invalid_utf8_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_cisa_kev_payload(b"\xff\xfe\x00\x01")

    def test_malformed_json_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_cisa_kev_payload(b'{"catalogVersion": "1.0", broken}')

    def test_unexpected_json_structures_rejected(self) -> None:
        bad_payloads = [
            b"[]",
            json.dumps({"catalogVersion": "1.0", "dateReleased": "2026-12-10", "count": 0}).encode(),
            json.dumps(
                {
                    "catalogVersion": "1.0",
                    "dateReleased": "2026-12-10",
                    "count": 1,
                    "vulnerabilities": "not-a-list",
                }
            ).encode(),
            json.dumps(
                {
                    "catalogVersion": "1.0",
                    "dateReleased": "2026-12-10",
                    "count": True,
                    "vulnerabilities": [{"cveID": "CVE-2026-0001"}],
                }
            ).encode(),
            json.dumps(
                {
                    "catalogVersion": "1.0",
                    "dateReleased": "2026-12-10",
                    "count": 2,
                    "vulnerabilities": [{"cveID": "CVE-2026-0001"}],
                }
            ).encode(),
            json.dumps(
                {
                    "catalogVersion": "",
                    "dateReleased": "2026-12-10",
                    "count": 0,
                    "vulnerabilities": [],
                }
            ).encode(),
            json.dumps(
                {
                    "catalogVersion": "1.0",
                    "dateReleased": "2026-12-10",
                    "count": 1,
                    "vulnerabilities": [{"vendorProject": "missing-cve"}],
                }
            ).encode(),
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload[:60]):
                with self.assertRaises(ValidationError):
                    validate_cisa_kev_payload(payload)


class TestCisaKevIngestionPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.project_root = Path(self._tmpdir.name)
        self.raw_dir = self.project_root / "data" / "raw"
        self.raw_dir.mkdir(parents=True)
        os.chmod(self.raw_dir, DIR_MODE)
        self.manifest_path = self.raw_dir / "ingestion_manifest.jsonl"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _run_successful_historical_ingestion(self) -> tuple[Path, bytes, bytes]:
        first_raw = _sample_cisa_payload_bytes(version="2026.12.09", cve_id="CVE-2026-0001")
        with patch("ingestion.cisa_kev.fetch_https_bytes", return_value=first_raw):
            res = ingest_cisa_kev(
                raw_dir=self.raw_dir,
                manifest_path=self.manifest_path,
                project_root=self.project_root,
                collected_at=datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc),
            )
        return res.snapshot_path, first_raw, self.manifest_path.read_bytes()

    def test_successful_ingestion_preserves_exact_bytes_and_passes_verification(self) -> None:
        raw_bytes = _sample_cisa_payload_bytes()
        with patch("ingestion.cisa_kev.fetch_https_bytes", return_value=raw_bytes):
            result = ingest_cisa_kev(
                raw_dir=self.raw_dir,
                manifest_path=self.manifest_path,
                project_root=self.project_root,
                collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
            )

        self.assertEqual(result.record_count, 1)
        self.assertEqual(result.snapshot_path.read_bytes(), raw_bytes)

        verifications = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(verifications), 1)
        self.assertTrue(verifications[0].passed)

    def test_invalid_payload_writes_no_snapshot_or_manifest(self) -> None:
        for bad_bytes in (b"\xff\xfe", b"{not-json", b'{"vulnerabilities": "bad"}'):
            with self.subTest(bad_bytes=bad_bytes):
                with patch("ingestion.cisa_kev.fetch_https_bytes", return_value=bad_bytes):
                    with self.assertRaises(ValidationError):
                        ingest_cisa_kev(
                            raw_dir=self.raw_dir,
                            manifest_path=self.manifest_path,
                            project_root=self.project_root,
                        )
        self.assertFalse(self.manifest_path.exists())
        self.assertFalse((self.raw_dir / "cisa_kev").exists())

    def test_partial_manifest_write_rolls_back_manifest_and_deletes_new_snapshot_only(
        self,
    ) -> None:
        first_snap, first_raw, original_manifest = self._run_successful_historical_ingestion()
        second_raw = _sample_cisa_payload_bytes(version="2026.12.10", cve_id="CVE-2026-0002")

        real_fdopen = os.fdopen

        def fake_fdopen(fd: int, mode: str = "r", *args, **kwargs):
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                return _PartialWriteFileWrapper(fh, bytes_before_fail=30)
            return fh

        with patch("ingestion.cisa_kev.fetch_https_bytes", return_value=second_raw):
            with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
                with self.assertRaises(StorageError):
                    ingest_cisa_kev(
                        raw_dir=self.raw_dir,
                        manifest_path=self.manifest_path,
                        project_root=self.project_root,
                        collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
                    )

        # Manifest restored to exact pre-append state; only the historical snapshot remains.
        self.assertEqual(self.manifest_path.read_bytes(), original_manifest)
        remaining_files = list((self.raw_dir / "cisa_kev").iterdir())
        self.assertEqual(remaining_files, [first_snap])
        self.assertEqual(first_snap.read_bytes(), first_raw)

        results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].passed)

    def test_post_write_fsync_failure_rolls_back_manifest_and_deletes_new_snapshot(
        self,
    ) -> None:
        first_snap, first_raw, original_manifest = self._run_successful_historical_ingestion()
        second_raw = _sample_cisa_payload_bytes(version="2026.12.10", cve_id="CVE-2026-0002")

        real_fsync = os.fsync
        calls = {"n": 0}

        def fail_first_manifest_fsync(fd: int) -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("Simulated fsync error after entry written")
            real_fsync(fd)

        with patch("ingestion.cisa_kev.fetch_https_bytes", return_value=second_raw):
            with patch("ingestion.integrity.os.fsync", side_effect=fail_first_manifest_fsync):
                with self.assertRaises(StorageError):
                    ingest_cisa_kev(
                        raw_dir=self.raw_dir,
                        manifest_path=self.manifest_path,
                        project_root=self.project_root,
                        collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
                    )

        self.assertEqual(self.manifest_path.read_bytes(), original_manifest)
        self.assertEqual(list((self.raw_dir / "cisa_kev").iterdir()), [first_snap])
        self.assertEqual(first_snap.read_bytes(), first_raw)

    def test_failed_manifest_rollback_retains_new_snapshot_and_logs_critical(self) -> None:
        first_snap, first_raw, _ = self._run_successful_historical_ingestion()
        second_raw = _sample_cisa_payload_bytes(version="2026.12.10", cve_id="CVE-2026-0002")

        real_fdopen = os.fdopen

        def fake_fdopen(fd: int, mode: str = "r", *args, **kwargs):
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                return _FailOnTruncateFileWrapper(fh, bytes_before_fail=20)
            return fh

        with self.assertLogs("ingestion.cisa_kev", level="CRITICAL") as log_ctx:
            with patch("ingestion.cisa_kev.fetch_https_bytes", return_value=second_raw):
                with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
                    with self.assertRaises(StorageError):
                        ingest_cisa_kev(
                            raw_dir=self.raw_dir,
                            manifest_path=self.manifest_path,
                            project_root=self.project_root,
                            collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
                        )

        # Because manifest rollback failed, the new snapshot MUST NOT be deleted.
        snapshots = sorted((self.raw_dir / "cisa_kev").iterdir())
        self.assertEqual(len(snapshots), 2)
        self.assertEqual(first_snap.read_bytes(), first_raw)
        new_snap = [p for p in snapshots if p != first_snap][0]
        self.assertEqual(new_snap.read_bytes(), second_raw)

        combined_logs = "\n".join(log_ctx.output)
        self.assertIn(str(self.manifest_path), combined_logs)
        self.assertIn(str(new_snap), combined_logs)
        self.assertIn("manual recovery", combined_logs.lower())

    def test_successful_manifest_rollback_with_failed_snapshot_deletion_logs_critical(
        self,
    ) -> None:
        first_snap, first_raw, original_manifest = self._run_successful_historical_ingestion()
        second_raw = _sample_cisa_payload_bytes(version="2026.12.10", cve_id="CVE-2026-0002")

        real_fdopen = os.fdopen

        def fake_fdopen(fd: int, mode: str = "r", *args, **kwargs):
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                return _PartialWriteFileWrapper(fh, bytes_before_fail=20)
            return fh

        real_unlink = os.unlink

        def fail_only_snapshot_json_unlink(path: os.PathLike[str] | str) -> None:
            if str(path).endswith(".json"):
                raise PermissionError("cannot unlink snapshot")
            real_unlink(path)

        with self.assertLogs("ingestion.cisa_kev", level="CRITICAL") as log_ctx:
            with patch("ingestion.cisa_kev.fetch_https_bytes", return_value=second_raw):
                with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
                    with patch(
                        "ingestion.cisa_kev.os.unlink",
                        side_effect=fail_only_snapshot_json_unlink,
                    ):
                        with self.assertRaises(StorageError):
                            ingest_cisa_kev(
                                raw_dir=self.raw_dir,
                                manifest_path=self.manifest_path,
                                project_root=self.project_root,
                                collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
                            )

        # Manifest WAS rolled back cleanly; earlier snapshot untouched; CRITICAL logged with both paths.
        self.assertEqual(self.manifest_path.read_bytes(), original_manifest)
        self.assertEqual(first_snap.read_bytes(), first_raw)
        snapshots = sorted((self.raw_dir / "cisa_kev").iterdir())
        self.assertEqual(len(snapshots), 2)
        new_snap = [p for p in snapshots if p != first_snap][0]
        self.assertTrue(new_snap.name.endswith(".json"))

        combined_logs = "\n".join(log_ctx.output)
        self.assertIn(str(self.manifest_path), combined_logs)
        self.assertIn(str(new_snap), combined_logs)
        self.assertIn("manual", combined_logs.lower())


if __name__ == "__main__":
    unittest.main()
