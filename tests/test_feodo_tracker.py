"""Unit tests for Feodo Tracker validation, ingestion, security, and rollback."""

import hashlib
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from ingestion.cisa_kev import ingest_cisa_kev
from ingestion.config import DIR_MODE, FEODO_TRACKER_SOURCE_NAME
from ingestion.exceptions import (
    HTTPStatusError,
    InvalidURLSecurityError,
    NetworkError,
    NetworkTimeoutError,
    ResponseTooLargeError,
    StorageError,
    UnexpectedRedirectError,
    ValidationError,
)
from ingestion.feodo_tracker import (
    ingest_feodo_tracker,
    main as feodo_main,
    validate_feodo_tracker_payload,
)
from ingestion.integrity import compute_sha256_file, verify_manifest
from tests.test_storage_integrity import (
    _FailOnTruncateFileWrapper,
    _PartialWriteFileWrapper,
)


def _sample_record(**overrides: Any) -> dict[str, Any]:
    """Return a realistic Feodo Tracker record matching observed live fields."""
    record: dict[str, Any] = {
        "ip_address": "50.16.16.211",
        "port": 443,
        "status": "online",
        "hostname": "ec2-50-16-16-211.compute-1.amazonaws.com",
        "as_number": 14618,
        "as_name": "AMAZON-AES",
        "country": "US",
        "first_seen": "2025-12-30 13:56:31",
        "last_online": "2026-03-12",
        "malware": "QakBot",
    }
    record.update(overrides)
    return record


def _encode_payload(records: list[dict[str, Any]], *, indent: int = 4) -> bytes:
    """Serialize records with deliberate indentation to test raw-byte fidelity."""
    return (json.dumps(records, indent=indent) + "\n").encode("utf-8")


def _sample_cisa_payload_bytes() -> bytes:
    payload = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.12.10",
        "dateReleased": "2026-12-10T00:00:00.0000Z",
        "count": 1,
        "vulnerabilities": [{"cveID": "CVE-2026-0001"}],
    }
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


class TestValidateFeodoTrackerPayload(unittest.TestCase):
    def test_valid_single_and_multi_record_payloads_pass(self) -> None:
        records = [
            _sample_record(),
            _sample_record(
                ip_address="2001:db8::1",
                port=8080,
                status="offline",
                hostname=None,
                as_number=14061,
                as_name="DIGITALOCEAN-ASN",
                country="ZA",
                first_seen="2022-06-04 21:24:53",
                last_online="2026-03-07",
                malware="Emotet",
            ),
        ]
        parsed = validate_feodo_tracker_payload(_encode_payload(records))
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["ip_address"], "50.16.16.211")
        self.assertEqual(parsed[1]["status"], "offline")

    def test_empty_json_array_is_accepted(self) -> None:
        for raw in (b"[]", b"[]\n", b"[\n  \n]\n"):
            with self.subTest(raw=raw):
                self.assertEqual(validate_feodo_tracker_payload(raw), [])

    def test_nullable_and_omitted_optional_fields_pass(self) -> None:
        null_record = _sample_record(
            hostname=None,
            as_number=None,
            as_name=None,
            country=None,
            last_online=None,
        )
        omitted_record = {
            "ip_address": "162.243.103.246",
            "port": 8080,
            "status": "offline",
            "malware": "Emotet",
            "first_seen": "2022-06-04 21:24:53",
        }
        parsed = validate_feodo_tracker_payload(
            _encode_payload([null_record, omitted_record])
        )
        self.assertEqual(len(parsed), 2)
        self.assertIsNone(parsed[0]["hostname"])
        self.assertIsNone(parsed[0]["last_online"])

    def test_old_last_online_with_online_status_accepted_without_freshness_filter(
        self,
    ) -> None:
        record = _sample_record(status="online", last_online="2021-01-01")
        parsed = validate_feodo_tracker_payload(_encode_payload([record]))
        self.assertEqual(parsed[0]["status"], "online")
        self.assertEqual(parsed[0]["last_online"], "2021-01-01")

    def test_unknown_additional_fields_accepted(self) -> None:
        record = _sample_record(
            extra_source_tag="upstream-meta",
            confidence_hint=90,
        )
        parsed = validate_feodo_tracker_payload(_encode_payload([record]))
        self.assertEqual(parsed[0]["extra_source_tag"], "upstream-meta")
        self.assertEqual(parsed[0]["confidence_hint"], 90)

    def test_empty_bytes_invalid_utf8_and_malformed_json_rejected(self) -> None:
        for bad in (b"", b"\xff\xfe\x00\x01", b'[{"ip_address": "1.2.3.4", broken}]'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(bad)

    def test_non_standard_json_constants_nan_and_infinity_rejected(self) -> None:
        bad_payloads = (
            b"[NaN]",
            b"[Infinity]",
            b"[-Infinity]",
            (
                b'[{"ip_address": "50.16.16.211", "port": 443, "status": "online", '
                b'"malware": "QakBot", "first_seen": "2025-12-30 13:56:31", '
                b'"as_number": NaN}]'
            ),
            (
                b'[{"ip_address": "50.16.16.211", "port": 443, "status": "online", '
                b'"malware": "QakBot", "first_seen": "2025-12-30 13:56:31", '
                b'"extra": Infinity}]'
            ),
        )
        for bad in bad_payloads:
            with self.subTest(bad=bad[:50]):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(bad)

    def test_non_array_top_level_and_non_object_elements_rejected(self) -> None:
        for bad in (b"{}", b'"[]"', b"123", b"null", b"true", b'["1.2.3.4"]', b"[null]"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(bad)

    def test_invalid_ip_addresses_rejected(self) -> None:
        bad_ips: list[Any] = [
            None,
            "",
            "   ",
            " 50.16.16.211",
            "50.16.16.211 ",
            "50.16.16.211\n",
            "999.1.1.1",
            "50.16.16.211/32",
            "50.16.16.211:443",
            "malicious.example.com",
            12345,
        ]
        for bad_ip in bad_ips:
            with self.subTest(bad_ip=bad_ip):
                payload = _encode_payload([_sample_record(ip_address=bad_ip)])
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(payload)

        missing_ip = _sample_record()
        del missing_ip["ip_address"]
        with self.assertRaises(ValidationError):
            validate_feodo_tracker_payload(_encode_payload([missing_ip]))

    def test_invalid_ports_including_booleans_rejected(self) -> None:
        bad_ports: list[Any] = [None, True, False, 0, -1, 65536, "443", 443.0, []]
        for bad_port in bad_ports:
            with self.subTest(bad_port=bad_port):
                payload = _encode_payload([_sample_record(port=bad_port)])
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(payload)

        missing_port = _sample_record()
        del missing_port["port"]
        with self.assertRaises(ValidationError):
            validate_feodo_tracker_payload(_encode_payload([missing_port]))

    def test_invalid_status_and_malware_rejected(self) -> None:
        for bad_status in (None, "", "ONLINE", "active", "online\n", 1):
            with self.subTest(bad_status=bad_status):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(
                        _encode_payload([_sample_record(status=bad_status)])
                    )

        for bad_malware in (None, "", "   ", 42):
            with self.subTest(bad_malware=bad_malware):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(
                        _encode_payload([_sample_record(malware=bad_malware)])
                    )

    def test_exact_format_validation_for_timestamps_and_country(self) -> None:
        # Valid exact-format values pass.
        valid = _sample_record(
            first_seen="2025-12-30 13:56:31",
            last_online="2026-03-12",
            country="US",
        )
        self.assertEqual(len(validate_feodo_tracker_payload(_encode_payload([valid]))), 1)

        # Invalid first_seen (trailing newline/chars, wrong format, impossible date)
        for bad_fs in (
            None,
            "",
            "2025-12-30",
            "2025-12-30 13:56:31\n",
            "2025-12-30 13:56:31 ",
            "2025-12-30 13:56:31Z",
            "2025/12/30 13:56:31",
            "2025-02-30 13:56:31",
            1234567890,
        ):
            with self.subTest(bad_first_seen=bad_fs):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(
                        _encode_payload([_sample_record(first_seen=bad_fs)])
                    )

        # Invalid last_online (trailing newline/chars, wrong format, impossible date)
        for bad_lo in (
            "",
            "2026-03-12\n",
            "2026-03-12 ",
            "2026-03-12Z",
            "2026-03-12 00:00:00",
            "2026-02-30",
            20260312,
        ):
            with self.subTest(bad_last_online=bad_lo):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(
                        _encode_payload([_sample_record(last_online=bad_lo)])
                    )

        # Invalid country (lowercase, wrong length, digits, trailing newline/space)
        for bad_country in ("us", "USA", "U", "12", "U1", "", "US\n", "US ", "USX", 12):
            with self.subTest(bad_country=bad_country):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(
                        _encode_payload([_sample_record(country=bad_country)])
                    )

    def test_invalid_optional_enrichment_fields_rejected(self) -> None:
        bad_cases = [
            {"hostname": ""},
            {"hostname": "bad host.example"},
            {"hostname": "host.example\n"},
            {"hostname": 123},
            {"as_number": True},
            {"as_number": False},
            {"as_number": -1},
            {"as_number": 4294967296},
            {"as_number": "14618"},
            {"as_name": ""},
            {"as_name": "   "},
            {"as_name": 999},
        ]
        for override in bad_cases:
            with self.subTest(override=override):
                with self.assertRaises(ValidationError):
                    validate_feodo_tracker_payload(
                        _encode_payload([_sample_record(**override)])
                    )

    def test_mixed_valid_and_malformed_records_never_silently_discarded(self) -> None:
        payload = _encode_payload(
            [_sample_record(), _sample_record(ip_address="not-an-ip")]
        )
        with self.assertRaises(ValidationError):
            validate_feodo_tracker_payload(payload)

    def test_validation_errors_do_not_leak_untrusted_record_values(self) -> None:
        sentinel_ip = "SENTINEL_UNTRUSTED_IP_VALUE_999"
        sentinel_country = "ZZ_SENTINEL_LEAK"
        for override, sentinel in (
            ({"ip_address": sentinel_ip}, sentinel_ip),
            ({"country": sentinel_country}, sentinel_country),
        ):
            with self.subTest(override=override):
                with self.assertRaises(ValidationError) as ctx:
                    validate_feodo_tracker_payload(
                        _encode_payload([_sample_record(**override)])
                    )
                self.assertNotIn(sentinel, str(ctx.exception))


class TestFeodoTrackerIngestionPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.project_root = Path(self._tmpdir.name)
        self.raw_dir = self.project_root / "data" / "raw"
        self.raw_dir.mkdir(parents=True)
        os.chmod(self.raw_dir, DIR_MODE)
        self.manifest_path = self.raw_dir / "ingestion_manifest.jsonl"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _run_historical_feodo_ingestion(self) -> tuple[Path, bytes, bytes]:
        first_raw = _encode_payload([_sample_record(ip_address="192.0.2.10")])
        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=first_raw):
            res = ingest_feodo_tracker(
                raw_dir=self.raw_dir,
                manifest_path=self.manifest_path,
                project_root=self.project_root,
                collected_at=datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc),
            )
        return res.snapshot_path, first_raw, self.manifest_path.read_bytes()

    def test_timezone_naive_collected_at_rejected_before_network_call(self) -> None:
        naive_dt = datetime(2026, 12, 10, 10, 0, 0)
        with patch("ingestion.feodo_tracker.fetch_https_bytes") as mock_fetch:
            with self.assertRaises(ValueError):
                ingest_feodo_tracker(
                    raw_dir=self.raw_dir,
                    manifest_path=self.manifest_path,
                    project_root=self.project_root,
                    collected_at=naive_dt,
                )
            mock_fetch.assert_not_called()

        self.assertFalse(self.manifest_path.exists())
        self.assertFalse((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).exists())

    def test_timezone_aware_collected_at_converts_to_utc_in_filename_and_manifest(
        self,
    ) -> None:
        raw_bytes = _encode_payload([_sample_record()])
        # 12:30:45+02:00 -> 10:30:45Z
        sast_dt = datetime(
            2026, 12, 10, 12, 30, 45, tzinfo=timezone(timedelta(hours=2))
        )
        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=raw_bytes):
            result = ingest_feodo_tracker(
                raw_dir=self.raw_dir,
                manifest_path=self.manifest_path,
                project_root=self.project_root,
                collected_at=sast_dt,
            )

        self.assertEqual(result.collected_at_utc, "2026-12-10T10:30:45Z")
        self.assertEqual(
            result.snapshot_path.name,
            "feodo_tracker_20261210T103045Z.json",
        )
        manifest_entry = json.loads(
            self.manifest_path.read_text(encoding="utf-8").strip()
        )
        self.assertEqual(manifest_entry["collected_at_utc"], "2026-12-10T10:30:45Z")

    def test_successful_ingestion_preserves_exact_raw_bytes_unknown_fields_and_sha256(
        self,
    ) -> None:
        raw_bytes = _encode_payload(
            [
                _sample_record(
                    hostname=None,
                    last_online="2021-01-01",
                    unknown_upstream_field="keep-me-verbatim",
                )
            ],
            indent=4,
        )
        expected_sha = hashlib.sha256(raw_bytes).hexdigest()

        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=raw_bytes):
            result = ingest_feodo_tracker(
                raw_dir=self.raw_dir,
                manifest_path=self.manifest_path,
                project_root=self.project_root,
                collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
            )

        self.assertEqual(result.source, FEODO_TRACKER_SOURCE_NAME)
        self.assertEqual(result.record_count, 1)
        self.assertEqual(result.file_size_bytes, len(raw_bytes))
        self.assertEqual(result.sha256, expected_sha)
        self.assertEqual(result.snapshot_path.read_bytes(), raw_bytes)
        self.assertEqual(compute_sha256_file(result.snapshot_path), expected_sha)
        self.assertIn(b'"unknown_upstream_field": "keep-me-verbatim"', result.snapshot_path.read_bytes())

        verifications = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(verifications), 1)
        self.assertTrue(verifications[0].passed)

    def test_empty_feed_persists_snapshot_with_zero_records_and_passes_verification(
        self,
    ) -> None:
        raw_bytes = b"[]\n"
        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=raw_bytes):
            result = ingest_feodo_tracker(
                raw_dir=self.raw_dir,
                manifest_path=self.manifest_path,
                project_root=self.project_root,
                collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
            )

        self.assertEqual(result.record_count, 0)
        self.assertEqual(result.snapshot_path.read_bytes(), raw_bytes)
        verifications = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(verifications), 1)
        self.assertTrue(verifications[0].passed)

    def test_invalid_payload_writes_no_snapshot_or_manifest(self) -> None:
        for bad_bytes in (b"\xff\xfe", b"{not-json", b"[NaN]", b'[{"ip_address": "bad"}]'):
            with self.subTest(bad_bytes=bad_bytes):
                with patch(
                    "ingestion.feodo_tracker.fetch_https_bytes",
                    return_value=bad_bytes,
                ):
                    with self.assertRaises(ValidationError):
                        ingest_feodo_tracker(
                            raw_dir=self.raw_dir,
                            manifest_path=self.manifest_path,
                            project_root=self.project_root,
                        )
        self.assertFalse(self.manifest_path.exists())
        self.assertFalse((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).exists())

    def test_network_and_security_errors_propagate_without_disk_writes(self) -> None:
        errors = (
            InvalidURLSecurityError("disallowed host"),
            NetworkTimeoutError("timed out"),
            UnexpectedRedirectError(302, "blocked redirect"),
            HTTPStatusError(503, "service unavailable"),
            ResponseTooLargeError("too large"),
            NetworkError("tls error"),
        )
        for err in errors:
            with self.subTest(error=type(err).__name__):
                with patch(
                    "ingestion.feodo_tracker.fetch_https_bytes",
                    side_effect=err,
                ):
                    with self.assertRaises(type(err)):
                        ingest_feodo_tracker(
                            raw_dir=self.raw_dir,
                            manifest_path=self.manifest_path,
                            project_root=self.project_root,
                        )
        self.assertFalse(self.manifest_path.exists())
        self.assertFalse((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).exists())

    def test_storage_failure_writes_no_manifest_entry(self) -> None:
        raw_bytes = _encode_payload([_sample_record()])
        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=raw_bytes):
            with patch(
                "ingestion.feodo_tracker.save_raw_snapshot",
                side_effect=StorageError("disk full"),
            ):
                with self.assertRaises(StorageError):
                    ingest_feodo_tracker(
                        raw_dir=self.raw_dir,
                        manifest_path=self.manifest_path,
                        project_root=self.project_root,
                    )
        self.assertFalse(self.manifest_path.exists())

    def test_checksum_failure_rolls_back_only_new_snapshot(self) -> None:
        first_snap, first_raw, original_manifest = self._run_historical_feodo_ingestion()
        second_raw = _encode_payload([_sample_record(ip_address="192.0.2.20")])

        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=second_raw):
            with patch(
                "ingestion.feodo_tracker.compute_sha256_file",
                side_effect=StorageError("read error during hash"),
            ):
                with self.assertRaises(StorageError):
                    ingest_feodo_tracker(
                        raw_dir=self.raw_dir,
                        manifest_path=self.manifest_path,
                        project_root=self.project_root,
                        collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
                    )

        self.assertEqual(self.manifest_path.read_bytes(), original_manifest)
        self.assertEqual(
            list((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).iterdir()), [first_snap]
        )
        self.assertEqual(first_snap.read_bytes(), first_raw)

    def test_partial_manifest_write_rolls_back_manifest_and_deletes_new_snapshot_only(
        self,
    ) -> None:
        first_snap, first_raw, original_manifest = self._run_historical_feodo_ingestion()
        second_raw = _encode_payload([_sample_record(ip_address="192.0.2.20")])

        real_fdopen = os.fdopen

        def fake_fdopen(fd: int, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                return _PartialWriteFileWrapper(fh, bytes_before_fail=30)
            return fh

        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=second_raw):
            with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
                with self.assertRaises(StorageError):
                    ingest_feodo_tracker(
                        raw_dir=self.raw_dir,
                        manifest_path=self.manifest_path,
                        project_root=self.project_root,
                        collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
                    )

        self.assertEqual(self.manifest_path.read_bytes(), original_manifest)
        self.assertEqual(
            list((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).iterdir()), [first_snap]
        )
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
        first_snap, first_raw, original_manifest = self._run_historical_feodo_ingestion()
        second_raw = _encode_payload([_sample_record(ip_address="192.0.2.20")])

        real_fdopen = os.fdopen
        real_fsync = os.fsync
        manifest_state: dict[str, Any] = {"fd": None, "fsync_calls": 0}

        def track_manifest_fdopen(
            fd: int, mode: str = "r", *args: Any, **kwargs: Any
        ) -> Any:
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                manifest_state["fd"] = fh.fileno()
            return fh

        def fail_first_manifest_fsync(fd: int) -> None:
            if manifest_state["fd"] is not None and fd == manifest_state["fd"]:
                manifest_state["fsync_calls"] += 1
                if manifest_state["fsync_calls"] == 1:
                    raise OSError("Simulated fsync error after entry written")
            real_fsync(fd)

        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=second_raw):
            with patch("ingestion.integrity.os.fdopen", side_effect=track_manifest_fdopen):
                with patch("ingestion.integrity.os.fsync", side_effect=fail_first_manifest_fsync):
                    with self.assertRaises(StorageError):
                        ingest_feodo_tracker(
                            raw_dir=self.raw_dir,
                            manifest_path=self.manifest_path,
                            project_root=self.project_root,
                            collected_at=datetime(
                                2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc
                            ),
                        )

        # Call 1 failed after manifest write; call 2 succeeded during rollback truncate.
        self.assertGreaterEqual(manifest_state["fsync_calls"], 2)
        self.assertEqual(self.manifest_path.read_bytes(), original_manifest)
        self.assertEqual(
            list((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).iterdir()), [first_snap]
        )
        self.assertEqual(first_snap.read_bytes(), first_raw)

    def test_failed_manifest_rollback_retains_new_snapshot_and_logs_critical(
        self,
    ) -> None:
        first_snap, first_raw, _ = self._run_historical_feodo_ingestion()
        second_raw = _encode_payload([_sample_record(ip_address="192.0.2.20")])

        real_fdopen = os.fdopen

        def fake_fdopen(fd: int, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                return _FailOnTruncateFileWrapper(fh, bytes_before_fail=20)
            return fh

        with self.assertLogs("ingestion.feodo_tracker", level="CRITICAL") as log_ctx:
            with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=second_raw):
                with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
                    with self.assertRaises(StorageError):
                        ingest_feodo_tracker(
                            raw_dir=self.raw_dir,
                            manifest_path=self.manifest_path,
                            project_root=self.project_root,
                            collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
                        )

        snapshots = sorted((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).iterdir())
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
        first_snap, first_raw, original_manifest = self._run_historical_feodo_ingestion()
        second_raw = _encode_payload([_sample_record(ip_address="192.0.2.20")])

        real_fdopen = os.fdopen

        def fake_fdopen(fd: int, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                return _PartialWriteFileWrapper(fh, bytes_before_fail=20)
            return fh

        real_unlink = os.unlink

        def fail_only_snapshot_json_unlink(path: os.PathLike[str] | str) -> None:
            if str(path).endswith(".json"):
                raise PermissionError("cannot unlink snapshot")
            real_unlink(path)

        with self.assertLogs("ingestion.feodo_tracker", level="CRITICAL") as log_ctx:
            with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=second_raw):
                with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
                    with patch(
                        "ingestion.feodo_tracker.os.unlink",
                        side_effect=fail_only_snapshot_json_unlink,
                    ):
                        with self.assertRaises(StorageError):
                            ingest_feodo_tracker(
                                raw_dir=self.raw_dir,
                                manifest_path=self.manifest_path,
                                project_root=self.project_root,
                                collected_at=datetime(
                                    2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc
                                ),
                            )

        self.assertEqual(self.manifest_path.read_bytes(), original_manifest)
        self.assertEqual(first_snap.read_bytes(), first_raw)
        snapshots = sorted((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).iterdir())
        self.assertEqual(len(snapshots), 2)
        new_snap = [p for p in snapshots if p != first_snap][0]
        self.assertTrue(new_snap.name.endswith(".json"))

        combined_logs = "\n".join(log_ctx.output)
        self.assertIn(str(self.manifest_path), combined_logs)
        self.assertIn(str(new_snap), combined_logs)
        self.assertIn("manual", combined_logs.lower())

    def test_unexpected_manifest_error_retains_snapshot_and_logs_critical(
        self,
    ) -> None:
        first_snap, first_raw, _ = self._run_historical_feodo_ingestion()
        second_raw = _encode_payload([_sample_record(ip_address="192.0.2.20")])

        with self.assertLogs("ingestion.feodo_tracker", level="CRITICAL") as log_ctx:
            with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=second_raw):
                with patch(
                    "ingestion.feodo_tracker.append_manifest_entry",
                    side_effect=RuntimeError("unexpected failure during manifest recording"),
                ):
                    with self.assertRaises(StorageError):
                        ingest_feodo_tracker(
                            raw_dir=self.raw_dir,
                            manifest_path=self.manifest_path,
                            project_root=self.project_root,
                            collected_at=datetime(
                                2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc
                            ),
                        )

        # Because rollback state is unknown on a non-ManifestWriteError exception,
        # the newly published snapshot must be retained and prior snapshots left intact.
        snapshots = sorted((self.raw_dir / FEODO_TRACKER_SOURCE_NAME).iterdir())
        self.assertEqual(len(snapshots), 2)
        self.assertEqual(first_snap.read_bytes(), first_raw)
        new_snap = [p for p in snapshots if p != first_snap][0]
        self.assertEqual(new_snap.read_bytes(), second_raw)

        combined_logs = "\n".join(log_ctx.output)
        self.assertIn(str(self.manifest_path), combined_logs)
        self.assertIn(str(new_snap), combined_logs)
        self.assertIn("rollback state is unknown", combined_logs.lower())
        self.assertIn("manual recovery", combined_logs.lower())

    def test_multi_source_manifest_coexistence_with_cisa_kev(self) -> None:
        cisa_raw = _sample_cisa_payload_bytes()
        feodo_raw = _encode_payload([_sample_record()])
        second_feodo_raw = _encode_payload([_sample_record(ip_address="192.0.2.99")])

        with patch("ingestion.cisa_kev.fetch_https_bytes", return_value=cisa_raw):
            cisa_res = ingest_cisa_kev(
                raw_dir=self.raw_dir,
                manifest_path=self.manifest_path,
                project_root=self.project_root,
                collected_at=datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc),
            )

        with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=feodo_raw):
            feodo_res = ingest_feodo_tracker(
                raw_dir=self.raw_dir,
                manifest_path=self.manifest_path,
                project_root=self.project_root,
                collected_at=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
            )

        manifest_before_failure = self.manifest_path.read_bytes()

        # A subsequent failed Feodo manifest write must preserve both CISA and prior Feodo.
        real_fdopen = os.fdopen

        def fake_fdopen(fd: int, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            fh = real_fdopen(fd, mode, *args, **kwargs)
            if mode == "r+b":
                return _PartialWriteFileWrapper(fh, bytes_before_fail=25)
            return fh

        with patch(
            "ingestion.feodo_tracker.fetch_https_bytes", return_value=second_feodo_raw
        ):
            with patch("ingestion.integrity.os.fdopen", side_effect=fake_fdopen):
                with self.assertRaises(StorageError):
                    ingest_feodo_tracker(
                        raw_dir=self.raw_dir,
                        manifest_path=self.manifest_path,
                        project_root=self.project_root,
                        collected_at=datetime(2026, 12, 10, 11, 0, 0, tzinfo=timezone.utc),
                    )

        self.assertEqual(self.manifest_path.read_bytes(), manifest_before_failure)
        results = verify_manifest(
            manifest_path=self.manifest_path,
            raw_dir=self.raw_dir,
            project_root=self.project_root,
        )
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r.passed for r in results))
        self.assertEqual([r.source for r in results], ["cisa_kev", "feodo_tracker"])
        self.assertEqual(cisa_res.snapshot_path.read_bytes(), cisa_raw)
        self.assertEqual(feodo_res.snapshot_path.read_bytes(), feodo_raw)

    def test_post_unlink_directory_fsync_failure_logs_warning_matching_cisa_parity(
        self,
    ) -> None:
        raw_bytes = _encode_payload([_sample_record()])
        source_dir = self.raw_dir / FEODO_TRACKER_SOURCE_NAME
        snapshot_absent_when_fsync_called = {"checked": False}

        def fail_after_unlink(directory: Path) -> None:
            # Verify snapshot was already unlinked before this directory fsync ran.
            self.assertEqual(directory, source_dir)
            self.assertEqual(list(source_dir.iterdir()), [])
            snapshot_absent_when_fsync_called["checked"] = True
            raise OSError("simulated dir fsync failure")

        with self.assertLogs("ingestion.feodo_tracker", level="WARNING") as log_ctx:
            with patch("ingestion.feodo_tracker.fetch_https_bytes", return_value=raw_bytes):
                with patch(
                    "ingestion.feodo_tracker.compute_sha256_file",
                    side_effect=StorageError("checksum error"),
                ):
                    with patch(
                        "ingestion.feodo_tracker.fsync_directory",
                        side_effect=fail_after_unlink,
                    ) as mock_dir_fsync:
                        with self.assertRaises(StorageError):
                            ingest_feodo_tracker(
                                raw_dir=self.raw_dir,
                                manifest_path=self.manifest_path,
                                project_root=self.project_root,
                                collected_at=datetime(
                                    2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc
                                ),
                            )

        mock_dir_fsync.assert_called_once_with(source_dir)
        self.assertTrue(snapshot_absent_when_fsync_called["checked"])
        self.assertTrue(
            any("Directory fsync after snapshot rollback failed" in m for m in log_ctx.output)
        )
        self.assertEqual(list(source_dir.iterdir()), [])

    def test_cli_main_returns_zero_on_success_and_one_on_ingestion_error(self) -> None:
        with patch("ingestion.feodo_tracker.ingest_feodo_tracker"):
            self.assertEqual(feodo_main(), 0)

        with patch(
            "ingestion.feodo_tracker.ingest_feodo_tracker",
            side_effect=ValidationError("invalid payload"),
        ):
            self.assertEqual(feodo_main(), 1)


if __name__ == "__main__":
    unittest.main()
