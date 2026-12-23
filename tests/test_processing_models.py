"""Unit tests for Stage 3 Step 1 processing models, immutability, and identity helpers."""

from dataclasses import FrozenInstanceError
import json
from types import MappingProxyType
from typing import Any
import unittest

from ingestion.exceptions import IngestionError
from processing import (
    CONFLICT_COMPARED_FIELD_VALUE_FIELDS,
    CONFLICT_COMPARED_MAPPING_FIELDS,
    CONFLICT_COMPARED_SCALAR_FIELDS,
    CONFLICT_EXCLUDED_FIELDS,
    DeduplicationResult,
    FieldConflict,
    FieldPresence,
    FieldValue,
    FreshnessMetadata,
    NormalizationError,
    NormalizedRecord,
    NormalizedValidationError,
    ProcessingError,
    ProcessingResult,
    Provenance,
    SnapshotLoadError,
    SnapshotSummary,
    SourceTimestamps,
    UnsupportedSourceError,
    canonicalize_cve_id,
    canonicalize_ip_address,
    compute_indicator_id,
    compute_observation_id,
    format_network_endpoint,
    freeze_mapping,
    freeze_value,
    thaw_value,
    to_canonical_json,
)


def _sample_provenance(
    *,
    source: str = "feodo_tracker",
    collected_at_utc: str = "2026-12-10T10:00:00Z",
    snapshot_path: str = "data/raw/feodo_tracker/feodo_tracker_20261210T100000Z.json",
    snapshot_sha256: str = "a" * 64,
    raw_record_index: int = 0,
) -> Provenance:
    return Provenance(
        source=source,
        source_url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
        collected_at_utc=collected_at_utc,
        snapshot_path=snapshot_path,
        snapshot_sha256=snapshot_sha256,
        raw_record_index=raw_record_index,
    )


def _sample_timestamps() -> SourceTimestamps:
    return SourceTimestamps(
        source_first_seen=FieldValue.present("2025-12-30 13:56:31"),
        source_last_online=FieldValue.present("2026-03-12"),
        source_catalog_added_date=FieldValue.missing(),
        source_catalog_released_at=FieldValue.missing(),
        source_remediation_due_date=FieldValue.missing(),
        timezone_semantics="feodo_first_seen_timezone_unspecified; last_online_date_only",
    )


def _sample_freshness() -> FreshnessMetadata:
    return FreshnessMetadata(
        source_reported_status=FieldValue.present("online"),
        source_last_online_date=FieldValue.present("2026-03-12"),
        collected_at_utc="2026-12-10T10:00:00Z",
        days_between_last_online_and_collection=273,
    )


def _sample_record(
    *,
    attributes: dict[str, Any] | None = None,
    extra_fields: dict[str, Any] | None = None,
    envelope_extra_fields: dict[str, Any] | None = None,
    provenance_history: Any = None,
) -> NormalizedRecord:
    ind_type, canonical_ip, src_id = format_network_endpoint("50.16.16.211", 443)
    return NormalizedRecord(
        observation_id=compute_observation_id(
            "feodo_tracker", ind_type, canonical_ip, port=443
        ),
        indicator_id=compute_indicator_id(ind_type, canonical_ip),
        source="feodo_tracker",
        indicator_type=ind_type,
        indicator_value=canonical_ip,
        source_record_id=src_id,
        threat_category="botnet_c2",
        malware_family=FieldValue.present("QakBot"),
        title=FieldValue.missing(),
        description=FieldValue.missing(),
        timestamps=_sample_timestamps(),
        freshness=_sample_freshness(),
        attributes=attributes
        if attributes is not None
        else {"port": 443, "hostname": FieldValue.null()},
        extra_fields=extra_fields if extra_fields is not None else {},
        envelope_extra_fields=(
            envelope_extra_fields if envelope_extra_fields is not None else {}
        ),
        provenance_history=(
            provenance_history
            if provenance_history is not None
            else [_sample_provenance()]
        ),
    )


class TestExceptionHierarchy(unittest.TestCase):
    def test_processing_exceptions_inherit_from_processing_error_only(self) -> None:
        for exc_cls in (
            SnapshotLoadError,
            UnsupportedSourceError,
            NormalizationError,
            NormalizedValidationError,
        ):
            with self.subTest(exc_cls=exc_cls.__name__):
                self.assertTrue(issubclass(exc_cls, ProcessingError))
                self.assertFalse(issubclass(exc_cls, IngestionError))


class TestFieldValueAndPresence(unittest.TestCase):
    def test_missing_null_and_present_are_distinct(self) -> None:
        missing = FieldValue.missing()
        null = FieldValue.null()
        present = FieldValue.present("US")

        self.assertEqual(missing.presence, FieldPresence.MISSING)
        self.assertEqual(null.presence, FieldPresence.NULL)
        self.assertEqual(present.presence, FieldPresence.PRESENT)
        self.assertNotEqual(missing, null)
        self.assertNotEqual(null, present)
        self.assertNotEqual(missing, present)

    def test_from_mapping_distinguishes_absent_null_and_value(self) -> None:
        raw = {"explicit_null": None, "country": "US", "tags": ["a", {"b": 1}]}

        self.assertEqual(FieldValue.from_mapping(raw, "absent"), FieldValue.missing())
        self.assertEqual(
            FieldValue.from_mapping(raw, "explicit_null"), FieldValue.null()
        )
        self.assertEqual(
            FieldValue.from_mapping(raw, "country"), FieldValue.present("US")
        )
        tags_fv = FieldValue.from_mapping(raw, "tags")
        self.assertEqual(tags_fv.presence, FieldPresence.PRESENT)
        self.assertIsInstance(tags_fv.value, tuple)
        self.assertIsInstance(tags_fv.value[1], MappingProxyType)

    def test_constructor_rejects_contradictory_and_nested_states(self) -> None:
        with self.assertRaises(NormalizationError):
            FieldValue(FieldPresence.MISSING, "unexpected")
        with self.assertRaises(NormalizationError):
            FieldValue(FieldPresence.NULL, 0)
        with self.assertRaises(NormalizationError):
            FieldValue(FieldPresence.PRESENT, None)
        with self.assertRaises(NormalizationError):
            FieldValue("missing", None)  # type: ignore[arg-type]
        with self.assertRaises(NormalizationError):
            FieldValue.present(FieldValue.present("nested"))

    def test_from_dict_exact_round_trips_and_strict_rejections(self) -> None:
        valid_values = [
            FieldValue.missing(),
            FieldValue.null(),
            FieldValue.present("US"),
            FieldValue.present(443),
            FieldValue.present(False),
            FieldValue.present({"nested": [1, {"k": "v"}]}),
        ]
        for fv in valid_values:
            with self.subTest(fv=fv):
                serialized = fv.to_dict()
                reconstructed = FieldValue.from_dict(serialized)
                self.assertEqual(reconstructed, fv)
                self.assertEqual(reconstructed.to_dict(), serialized)

        bad_inputs: list[Any] = [
            None,
            "missing",
            ["missing", None],
            {"presence": "missing"},
            {"presence": "missing", "value": None, "extra": 1},
            {"presence": "MISSING", "value": None},
            {"presence": "NULL", "value": None},
            {"presence": None, "value": None},
            {"presence": 1, "value": None},
            {"presence": "missing", "value": ""},
            {"presence": "null", "value": 0},
            {"presence": "present", "value": None},
            {"presence": "present", "value": float("nan")},
            {"presence": "present", "value": {1: "non-str-key"}},
            {"presence": "present", "value": {"set_val": {1, 2}}},
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(NormalizationError):
                    FieldValue.from_dict(bad)


class TestStrictTimestampsPathsAndRuntimeTypes(unittest.TestCase):
    def test_ascii_only_utc_timestamps_enforced(self) -> None:
        # Valid timestamp passes
        prov = _sample_provenance(collected_at_utc="2026-12-10T23:59:59Z")
        self.assertEqual(prov.collected_at_utc, "2026-12-10T23:59:59Z")

        # Reject Unicode digits, invalid calendar/clock, offsets, trailing newline, non-str
        bad_timestamps: list[Any] = [
            None,
            12345,
            "",
            "2026-12-10T10:00:00Z\n",
            "2026-12-10T10:00:00+00:00",
            "2026-12-10 10:00:00Z",
            "2026-02-30T10:00:00Z",
            "2026-12-10T25:00:00Z",
            "\u0662\u0660\u0662\u0666-12-10T10:00:00Z",  # Arabic-Indic digits
        ]
        for bad_ts in bad_timestamps:
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(NormalizationError):
                    _sample_provenance(collected_at_utc=bad_ts)
                with self.assertRaises(NormalizationError):
                    FreshnessMetadata(
                        source_reported_status=FieldValue.missing(),
                        source_last_online_date=FieldValue.missing(),
                        collected_at_utc=bad_ts,
                        days_between_last_online_and_collection=None,
                    )

    def test_canonical_relative_posix_snapshot_path_enforced(self) -> None:
        bad_paths: list[Any] = [
            None,
            123,
            "",
            "   ",
            " data/raw/a.json",
            "data/raw/a.json ",
            "data/raw/a.json\x00",
            "data/raw/a\nb.json",
            "data/raw/a\rb.json",
            "data/raw/a\tb.json",
            "data/raw/a\x1fb.json",
            "data/raw/a\x7fb.json",
            "data\\raw\\a.json",
            "/data/raw/a.json",
            "data/raw/",
            "C:/data/raw/a.json",
            "c:data/raw/a.json",
            "data//raw/a.json",
            "./data/raw/a.json",
            "data/./raw/a.json",
            "../outside.json",
            "data/raw/../../outside.json",
        ]
        for bad_path in bad_paths:
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(NormalizationError):
                    _sample_provenance(snapshot_path=bad_path)
                with self.assertRaises(NormalizationError):
                    SnapshotSummary(
                        source="cisa_kev",
                        snapshot_path=bad_path,
                        snapshot_sha256="b" * 64,
                        collected_at_utc="2026-12-10T10:00:00Z",
                        raw_record_count=1,
                        normalized_record_count=1,
                        envelope_extra_fields={},
                    )

    def test_provenance_sha256_source_url_and_index_enforced(self) -> None:
        for bad_sha in ("", "a" * 63, "A" * 64, "g" * 64, "a" * 64 + "\n", 123):
            with self.subTest(bad_sha=bad_sha):
                with self.assertRaises(NormalizationError):
                    _sample_provenance(snapshot_sha256=bad_sha)  # type: ignore[arg-type]

        for bad_idx in (-1, True, False, "0", 1.0, None):
            with self.subTest(bad_idx=bad_idx):
                with self.assertRaises(NormalizationError):
                    _sample_provenance(raw_record_index=bad_idx)  # type: ignore[arg-type]

        for bad_src in ("", "CISA_KEV", "-bad", "bad/src", 123):
            with self.subTest(bad_src=bad_src):
                with self.assertRaises(NormalizationError):
                    _sample_provenance(source=bad_src)  # type: ignore[arg-type]

        with self.assertRaises(NormalizationError):
            Provenance(
                source="cisa_kev",
                source_url="https://www.cisa.gov/feed with space.json",
                collected_at_utc="2026-12-10T10:00:00Z",
                snapshot_path="data/raw/cisa_kev/snap.json",
                snapshot_sha256="a" * 64,
                raw_record_index=0,
            )

    def test_runtime_type_enforcement_across_all_models(self) -> None:
        # Boolean rejected where int required in FreshnessMetadata
        with self.assertRaises(NormalizationError):
            FreshnessMetadata(
                source_reported_status=FieldValue.missing(),
                source_last_online_date=FieldValue.missing(),
                collected_at_utc="2026-12-10T10:00:00Z",
                days_between_last_online_and_collection=True,
            )

        # Wrong model instance in SourceTimestamps
        with self.assertRaises(NormalizationError):
            SourceTimestamps(
                source_first_seen="2025-12-30 13:56:31",  # type: ignore[arg-type]
                source_last_online=FieldValue.missing(),
                source_catalog_added_date=FieldValue.missing(),
                source_catalog_released_at=FieldValue.missing(),
                source_remediation_due_date=FieldValue.missing(),
                timezone_semantics="test",
            )

        # Bad provenance_history collection types and invalid members
        for bad_prov in ([], "not-a-list", {"a": _sample_provenance()}, [_sample_provenance(), "bad"]):
            with self.subTest(bad_prov=bad_prov):
                with self.assertRaises(NormalizationError):
                    _sample_record(provenance_history=bad_prov)

        # Bad FieldConflict transition_index (bool / negative) & provenance type
        with self.assertRaises(NormalizationError):
            FieldConflict(
                observation_id="a" * 64,
                indicator_id="b" * 64,
                source="feodo_tracker",
                transition_index=True,
                field_path="freshness.source_reported_status",
                previous_value=FieldValue.present("online"),
                new_value=FieldValue.present("offline"),
                previous_provenance=_sample_provenance(),
                new_provenance=_sample_provenance(),
            )
        with self.assertRaises(NormalizationError):
            FieldConflict(
                observation_id="a" * 64,
                indicator_id="b" * 64,
                source="feodo_tracker",
                transition_index=0,
                field_path="freshness.source_reported_status",
                previous_value=FieldValue.present("online"),
                new_value=FieldValue.present("offline"),
                previous_provenance="not-provenance",  # type: ignore[arg-type]
                new_provenance=_sample_provenance(),
            )

        # Bad DeduplicationResult & ProcessingResult types and bool counts
        with self.assertRaises(NormalizationError):
            DeduplicationResult(
                records="not-a-tuple",  # type: ignore[arg-type]
                conflicts=(),
                input_record_count=0,
                deduplicated_record_count=0,
                duplicate_observations_merged=0,
            )
        with self.assertRaises(NormalizationError):
            DeduplicationResult(
                records=(_sample_record(),),
                conflicts=("not-a-conflict",),  # type: ignore[arg-type]
                input_record_count=1,
                deduplicated_record_count=1,
                duplicate_observations_merged=0,
            )
        with self.assertRaises(NormalizationError):
            DeduplicationResult(
                records=(),
                conflicts=(),
                input_record_count=False,
                deduplicated_record_count=0,
                duplicate_observations_merged=0,
            )
        with self.assertRaises(NormalizationError):
            ProcessingResult(
                snapshots=("not-a-summary",),  # type: ignore[arg-type]
                deduplication=DeduplicationResult((), (), 0, 0, 0),
            )
        with self.assertRaises(NormalizationError):
            ProcessingResult(
                snapshots=(),
                deduplication="not-dedup",  # type: ignore[arg-type]
            )


class TestDeepImmutabilityAndCallerIsolation(unittest.TestCase):
    def test_frozen_dataclasses_and_nested_mappings_block_direct_mutation(self) -> None:
        rec = _sample_record(
            attributes={"nested": {"items": [1, 2]}},
            extra_fields={"ext": {"k": "v"}},
            envelope_extra_fields={"env": ["x", {"y": 3}]},
        )
        with self.assertRaises(FrozenInstanceError):
            rec.source = "other"  # type: ignore[misc]
        with self.assertRaises(TypeError):
            rec.attributes["new"] = 1  # type: ignore[index]
        with self.assertRaises(TypeError):
            rec.attributes["nested"]["items"] = []  # type: ignore[index]
        with self.assertRaises(TypeError):
            rec.extra_fields["ext"]["k"] = "mutated"  # type: ignore[index]
        with self.assertRaises(TypeError):
            rec.envelope_extra_fields["env"][1]["y"] = 99  # type: ignore[index]
        self.assertIsInstance(rec.attributes["nested"]["items"], tuple)
        self.assertIsInstance(rec.envelope_extra_fields["env"], tuple)

    def test_mutating_caller_inputs_after_construction_never_leaks(self) -> None:
        # Caller owns nested dicts, lists, and even a backing dict behind MappingProxyType
        inner_list = ["a", {"deep": 1}]
        backing_dict: dict[str, Any] = {"wrapped_key": [10, 20]}
        caller_proxy = MappingProxyType(backing_dict)
        caller_attrs: dict[str, Any] = {"list_val": inner_list, "proxy_val": caller_proxy}
        caller_extra: dict[str, Any] = {"nested": {"flag": True}}
        caller_env: dict[str, Any] = {"envelope_meta": ["orig"]}
        caller_prov_list = [_sample_provenance()]

        fv = FieldValue.present(caller_attrs)
        rec = _sample_record(
            attributes=caller_attrs,
            extra_fields=caller_extra,
            envelope_extra_fields=caller_env,
            provenance_history=caller_prov_list,
        )
        conflict_prev: dict[str, Any] = {"status_detail": ["online"]}
        conflict_new: dict[str, Any] = {"status_detail": ["offline"]}
        conflict = FieldConflict(
            observation_id=rec.observation_id,
            indicator_id=rec.indicator_id,
            source=rec.source,
            transition_index=0,
            field_path="extra_fields.status_detail",
            previous_value=conflict_prev,
            new_value=conflict_new,
            previous_provenance=_sample_provenance(raw_record_index=0),
            new_provenance=_sample_provenance(
                collected_at_utc="2026-12-11T10:00:00Z", raw_record_index=0
            ),
        )
        summary = SnapshotSummary(
            source="cisa_kev",
            snapshot_path="data/raw/cisa_kev/cisa_kev_20261210T100000Z.json",
            snapshot_sha256="c" * 64,
            collected_at_utc="2026-12-10T10:00:00Z",
            raw_record_count=1,
            normalized_record_count=1,
            envelope_extra_fields=caller_env,
        )
        dedup_records_list = [rec]
        dedup_conflicts_list = [conflict]
        dedup = DeduplicationResult(
            records=dedup_records_list,  # type: ignore[arg-type]
            conflicts=dedup_conflicts_list,  # type: ignore[arg-type]
            input_record_count=2,
            deduplicated_record_count=1,
            duplicate_observations_merged=1,
        )
        summaries_list = [summary]
        proc_result = ProcessingResult(
            snapshots=summaries_list,  # type: ignore[arg-type]
            deduplication=dedup,
        )

        # Mutate every caller-owned structure aggressively after construction
        inner_list.append("TAMPERED")
        inner_list[1]["deep"] = 999
        backing_dict["wrapped_key"].append(999)
        backing_dict["injected"] = "evil"
        caller_attrs["injected"] = "evil"
        caller_extra["nested"]["flag"] = False
        caller_env["envelope_meta"].append("TAMPERED")
        caller_prov_list.append(_sample_provenance(raw_record_index=9))
        conflict_prev["status_detail"].append("TAMPERED")
        conflict_new["status_detail"].append("TAMPERED")
        dedup_records_list.clear()
        dedup_conflicts_list.clear()
        summaries_list.clear()

        # Verify zero mutations leaked into any constructed model
        self.assertEqual(fv.value["list_val"], ("a", MappingProxyType({"deep": 1})))
        self.assertEqual(fv.value["proxy_val"]["wrapped_key"], (10, 20))
        self.assertNotIn("injected", fv.value["proxy_val"])
        self.assertNotIn("injected", rec.attributes)
        self.assertTrue(rec.extra_fields["nested"]["flag"])
        self.assertEqual(rec.envelope_extra_fields["envelope_meta"], ("orig",))
        self.assertEqual(len(rec.provenance_history), 1)
        self.assertEqual(conflict.previous_value["status_detail"], ("online",))
        self.assertEqual(conflict.new_value["status_detail"], ("offline",))
        self.assertEqual(summary.envelope_extra_fields["envelope_meta"], ("orig",))
        self.assertEqual(len(dedup.records), 1)
        self.assertEqual(len(dedup.conflicts), 1)
        self.assertEqual(len(proc_result.snapshots), 1)

    def test_freeze_value_rejects_nan_infinity_and_unsupported_types(self) -> None:
        for bad in (
            float("nan"),
            float("inf"),
            float("-inf"),
            {1, 2},
            b"raw-bytes",
            bytearray(b"x"),
            {1: "non-string-key"},
            object(),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(NormalizationError):
                    freeze_value(bad)


class TestStrictIdentityValidation(unittest.TestCase):
    def test_cve_canonicalization_and_rejections(self) -> None:
        self.assertEqual(canonicalize_cve_id("CVE-2026-0001"), "CVE-2026-0001")
        self.assertEqual(canonicalize_cve_id("cve-2026-12345"), "CVE-2026-12345")

        for bad_cve in (
            "",
            None,
            123,
            "CVE-2026-123",
            "CVE-26-0001",
            "CVE-2026-0001\n",
            " CVE-2026-0001",
            "CVE-2026-0001 ",
            "CVE-\u0662\u0660\u0662\u0666-0001",
            "not-a-cve",
        ):
            with self.subTest(bad_cve=bad_cve):
                with self.assertRaises(NormalizationError):
                    canonicalize_cve_id(bad_cve)
                with self.assertRaises(NormalizationError):
                    compute_indicator_id("cve", bad_cve)  # type: ignore[arg-type]

    def test_ipv4_ipv6_and_port_formatting_and_identity_guarantees(self) -> None:
        self.assertEqual(
            format_network_endpoint("50.16.16.211", 443),
            ("ipv4", "50.16.16.211", "50.16.16.211:443"),
        )
        self.assertEqual(
            format_network_endpoint("2001:0db8:0000:0000::1", 8080),
            ("ipv6", "2001:db8::1", "[2001:db8::1]:8080"),
        )
        self.assertEqual(
            canonicalize_ip_address("2001:0DB8::0001"), ("ipv6", "2001:db8::1")
        )

        # Canonical IPv6 variants produce identical indicator and observation IDs
        ind_a = compute_indicator_id("ipv6", "2001:0db8:0000::1")
        ind_b = compute_indicator_id("ipv6", "2001:db8::1")
        self.assertEqual(ind_a, ind_b)
        self.assertEqual(len(ind_a), 64)

        obs_443 = compute_observation_id(
            "feodo_tracker", "ipv4", "50.16.16.211", port=443
        )
        obs_8080 = compute_observation_id(
            "feodo_tracker", "ipv4", "50.16.16.211", port=8080
        )
        obs_other_src = compute_observation_id(
            "other_feed", "ipv4", "50.16.16.211", port=443
        )
        self.assertNotEqual(obs_443, obs_8080)
        self.assertNotEqual(obs_443, obs_other_src)

        # Strict rejections: mismatched IP family, bad ports, CVE with port, bad type
        with self.assertRaises(NormalizationError):
            compute_indicator_id("ipv4", "2001:db8::1")
        with self.assertRaises(NormalizationError):
            compute_indicator_id("ipv6", "50.16.16.211")
        with self.assertRaises(NormalizationError):
            compute_indicator_id("domain", "example.com")
        with self.assertRaises(NormalizationError):
            compute_observation_id("cisa_kev", "cve", "CVE-2026-0001", port=443)
        for bad_port in (True, False, 0, -1, 65536, "443"):
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(NormalizationError):
                    format_network_endpoint("50.16.16.211", bad_port)
        for bad_ip in (
            "",
            "50.16.16.211/32",
            "50.16.16.211:443",
            " 50.16.16.211",
            "999.1.1.1",
            "fe80::1%eth0",
            "fe80::1%25eth0",
        ):
            with self.subTest(bad_ip=bad_ip):
                with self.assertRaises(NormalizationError):
                    canonicalize_ip_address(bad_ip)
                with self.assertRaises(NormalizationError):
                    format_network_endpoint(bad_ip, 443)
                with self.assertRaises(NormalizationError):
                    compute_indicator_id("ipv6", bad_ip)


class TestDeterministicSerializationAndConflictScope(unittest.TestCase):
    def test_canonical_json_is_identical_regardless_of_input_key_order(self) -> None:
        rec_a = _sample_record(
            attributes={"z_key": 1, "a_key": {"y": 2, "x": 3}},
            extra_fields={"b": "two", "a": "one"},
            envelope_extra_fields={"e2": 2, "e1": 1},
        )
        rec_b = _sample_record(
            attributes={"a_key": {"x": 3, "y": 2}, "z_key": 1},
            extra_fields={"a": "one", "b": "two"},
            envelope_extra_fields={"e1": 1, "e2": 2},
        )

        json_a = rec_a.to_canonical_json()
        json_b = rec_b.to_canonical_json()
        self.assertEqual(json_a, json_b)
        decoded = json.loads(json_a)
        self.assertEqual(decoded, rec_a.to_dict())
        # Confirm Feodo first_seen has NO invented 'Z'
        self.assertEqual(
            decoded["timestamps"]["source_first_seen"],
            {"presence": "present", "value": "2025-12-30 13:56:31"},
        )
        self.assertEqual(decoded["envelope_extra_fields"], {"e1": 1, "e2": 2})

    def test_processing_result_and_conflict_serialize_deterministically(self) -> None:
        rec = _sample_record()
        p0 = _sample_provenance(collected_at_utc="2026-12-10T10:00:00Z")
        p1 = _sample_provenance(
            collected_at_utc="2026-12-11T10:00:00Z",
            snapshot_path="data/raw/feodo_tracker/feodo_tracker_20261211T100000Z.json",
            snapshot_sha256="b" * 64,
        )
        conflict = FieldConflict(
            observation_id=rec.observation_id,
            indicator_id=rec.indicator_id,
            source=rec.source,
            transition_index=0,
            field_path="freshness.source_reported_status",
            previous_value=FieldValue.present("online"),
            new_value=FieldValue.present("offline"),
            previous_provenance=p0,
            new_provenance=p1,
        )
        summary = SnapshotSummary(
            source="feodo_tracker",
            snapshot_path=p0.snapshot_path,
            snapshot_sha256=p0.snapshot_sha256,
            collected_at_utc=p0.collected_at_utc,
            raw_record_count=1,
            normalized_record_count=1,
            envelope_extra_fields={},
        )
        result = ProcessingResult(
            snapshots=(summary,),
            deduplication=DeduplicationResult(
                records=(rec,),
                conflicts=(conflict,),
                input_record_count=2,
                deduplicated_record_count=1,
                duplicate_observations_merged=1,
            ),
        )
        canonical = result.to_canonical_json()
        self.assertEqual(canonical, to_canonical_json(result))
        decoded = json.loads(canonical)
        self.assertEqual(decoded, result.to_dict())
        self.assertEqual(
            decoded["deduplication"]["conflicts"][0]["previous_value"],
            {"presence": "present", "value": "online"},
        )
        self.assertEqual(
            decoded["deduplication"]["conflicts"][0]["new_value"],
            {"presence": "present", "value": "offline"},
        )

    def test_conflict_scope_constants_exclude_provenance_and_collection_derivatives(
        self,
    ) -> None:
        all_compared = (
            set(CONFLICT_COMPARED_SCALAR_FIELDS)
            | set(CONFLICT_COMPARED_FIELD_VALUE_FIELDS)
            | set(CONFLICT_COMPARED_MAPPING_FIELDS)
        )
        excluded = set(CONFLICT_EXCLUDED_FIELDS)
        self.assertTrue(all_compared.isdisjoint(excluded))
        self.assertIn("provenance_history", excluded)
        self.assertIn("freshness.collected_at_utc", excluded)
        self.assertIn("freshness.days_between_last_online_and_collection", excluded)


class TestStep1ReviewRegressions(unittest.TestCase):
    def test_thaw_value_converts_field_presence_to_plain_str(self) -> None:
        for member in (FieldPresence.MISSING, FieldPresence.NULL, FieldPresence.PRESENT):
            with self.subTest(member=member):
                thawed = thaw_value(member)
                self.assertEqual(thawed, member.value)
                self.assertIs(type(thawed), str)

        nested = thaw_value({"state": [FieldPresence.NULL, FieldPresence.MISSING]})
        self.assertEqual(nested, {"state": ["null", "missing"]})
        self.assertIs(type(nested["state"][0]), str)
        self.assertIs(type(nested["state"][1]), str)

    def test_freeze_mapping_safe_default_and_raw_additive_mappings_reject_field_value(
        self,
    ) -> None:
        # FieldValue accepted in attributes and explicit opt-in freeze_mapping
        rec = _sample_record(
            attributes={
                "hostname": FieldValue.null(),
                "nested": {"country": FieldValue.present("US")},
            }
        )
        self.assertEqual(rec.attributes["hostname"], FieldValue.null())
        opted_in = freeze_mapping(
            {"k": FieldValue.present("ok")}, allow_field_value=True
        )
        self.assertEqual(opted_in["k"], FieldValue.present("ok"))

        # Default freeze_mapping rejects FieldValue (top-level and nested)
        for bad_map in (
            {"k": FieldValue.present("x")},
            {"nested": {"k": FieldValue.null()}},
            {"nested_list": [1, FieldValue.missing()]},
        ):
            with self.subTest(bad_map=bad_map):
                with self.assertRaises(NormalizationError):
                    freeze_mapping(bad_map)
                with self.assertRaises(NormalizationError):
                    _sample_record(extra_fields=bad_map)
                with self.assertRaises(NormalizationError):
                    _sample_record(envelope_extra_fields=bad_map)
                with self.assertRaises(NormalizationError):
                    SnapshotSummary(
                        source="cisa_kev",
                        snapshot_path="data/raw/cisa_kev/snap.json",
                        snapshot_sha256="a" * 64,
                        collected_at_utc="2026-12-10T10:00:00Z",
                        raw_record_count=1,
                        normalized_record_count=1,
                        envelope_extra_fields=bad_map,
                    )

    def test_deduplication_result_enforces_consistent_counts(self) -> None:
        rec = _sample_record()
        # Consistent zero and non-zero results pass
        DeduplicationResult((), (), 0, 0, 0)
        DeduplicationResult((rec,), (), 3, 1, 2)

        # deduplicated_record_count != len(records)
        with self.assertRaises(NormalizationError):
            DeduplicationResult((), (), 1, 1, 0)
        with self.assertRaises(NormalizationError):
            DeduplicationResult((rec,), (), 2, 2, 0)

        # input_record_count != deduplicated_record_count + duplicate_observations_merged
        with self.assertRaises(NormalizationError):
            DeduplicationResult((rec,), (), 5, 1, 1)
        with self.assertRaises(NormalizationError):
            DeduplicationResult((rec,), (), 1, 1, 1)

    def test_freshness_metadata_enforces_day_difference_consistency(self) -> None:
        # Allowed when source_last_online_date is PRESENT (int, negative skew, or None)
        for days in (0, 273, -1, None):
            with self.subTest(days=days):
                fm = FreshnessMetadata(
                    source_reported_status=FieldValue.present("online"),
                    source_last_online_date=FieldValue.present("2026-03-12"),
                    collected_at_utc="2026-12-10T10:00:00Z",
                    days_between_last_online_and_collection=days,
                )
                self.assertEqual(fm.days_between_last_online_and_collection, days)

        # Rejected when source_last_online_date is MISSING or NULL and days is not None
        for absent_date in (FieldValue.missing(), FieldValue.null()):
            for bad_days in (0, 10, -1):
                with self.subTest(absent_date=absent_date, bad_days=bad_days):
                    with self.assertRaises(NormalizationError):
                        FreshnessMetadata(
                            source_reported_status=FieldValue.present("offline"),
                            source_last_online_date=absent_date,
                            collected_at_utc="2026-12-10T10:00:00Z",
                            days_between_last_online_and_collection=bad_days,
                        )

    def test_field_conflict_enforces_differing_values_sources_and_chronology(
        self,
    ) -> None:
        p0 = _sample_provenance(
            source="feodo_tracker",
            collected_at_utc="2026-12-10T10:00:00Z",
            raw_record_index=0,
        )
        p0_row1 = _sample_provenance(
            source="feodo_tracker",
            collected_at_utc="2026-12-10T10:00:00Z",
            raw_record_index=1,
        )
        p1 = _sample_provenance(
            source="feodo_tracker",
            collected_at_utc="2026-12-11T10:00:00Z",
            snapshot_path="data/raw/feodo_tracker/feodo_tracker_20261211T100000Z.json",
            snapshot_sha256="b" * 64,
            raw_record_index=0,
        )
        p_cisa = _sample_provenance(
            source="cisa_kev",
            collected_at_utc="2026-12-11T10:00:00Z",
            snapshot_path="data/raw/cisa_kev/cisa_kev_20261211T100000Z.json",
            snapshot_sha256="c" * 64,
            raw_record_index=0,
        )

        # Same-snapshot forward raw_record_index (0 -> 1) and bool-vs-int transition pass
        c_same_snap = FieldConflict(
            observation_id="a" * 64,
            indicator_id="b" * 64,
            source="feodo_tracker",
            transition_index=0,
            field_path="extra_fields.flag",
            previous_value=FieldValue.present(True),
            new_value=FieldValue.present(1),
            previous_provenance=p0,
            new_provenance=p0_row1,
        )
        c_next_snap = FieldConflict(
            observation_id="a" * 64,
            indicator_id="b" * 64,
            source="feodo_tracker",
            transition_index=1,
            field_path="freshness.source_reported_status",
            previous_value=FieldValue.present("online"),
            new_value=FieldValue.present("offline"),
            previous_provenance=p0_row1,
            new_provenance=p1,
        )
        self.assertLess(p0.sort_key(), p0_row1.sort_key())
        self.assertLess(p0_row1.sort_key(), p1.sort_key())
        self.assertLess(c_same_snap.sort_key(), c_next_snap.sort_key())

        # Equal values rejected (including equivalent dicts with different key order)
        for prev_v, new_v in (
            (FieldValue.present("online"), FieldValue.present("online")),
            ({"a": 1, "b": 2}, {"b": 2, "a": 1}),
            (FieldValue.missing(), FieldValue.missing()),
        ):
            with self.subTest(prev_v=prev_v, new_v=new_v):
                with self.assertRaises(NormalizationError):
                    FieldConflict(
                        observation_id="a" * 64,
                        indicator_id="b" * 64,
                        source="feodo_tracker",
                        transition_index=0,
                        field_path="extra_fields.x",
                        previous_value=prev_v,
                        new_value=new_v,
                        previous_provenance=p0,
                        new_provenance=p1,
                    )

        # Mismatched provenance source rejected
        with self.assertRaises(NormalizationError):
            FieldConflict(
                observation_id="a" * 64,
                indicator_id="b" * 64,
                source="feodo_tracker",
                transition_index=0,
                field_path="freshness.source_reported_status",
                previous_value=FieldValue.present("online"),
                new_value=FieldValue.present("offline"),
                previous_provenance=p0,
                new_provenance=p_cisa,
            )

        # Identical or reverse-chronological provenance rejected
        for bad_prev_p, bad_new_p in ((p0, p0), (p1, p0), (p0_row1, p0)):
            with self.subTest(bad_prev_p=bad_prev_p, bad_new_p=bad_new_p):
                with self.assertRaises(NormalizationError):
                    FieldConflict(
                        observation_id="a" * 64,
                        indicator_id="b" * 64,
                        source="feodo_tracker",
                        transition_index=0,
                        field_path="freshness.source_reported_status",
                        previous_value=FieldValue.present("online"),
                        new_value=FieldValue.present("offline"),
                        previous_provenance=bad_prev_p,
                        new_provenance=bad_new_p,
                    )

        # Unsupported value types raise NormalizationError (never TypeError)
        with self.assertRaises(NormalizationError):
            FieldConflict(
                observation_id="a" * 64,
                indicator_id="b" * 64,
                source="feodo_tracker",
                transition_index=0,
                field_path="extra_fields.bad",
                previous_value={1, 2},
                new_value="x",
                previous_provenance=p0,
                new_provenance=p1,
            )

    def test_string_typed_field_value_fields_require_exact_plain_str(self) -> None:
        class CustomStr(str):
            pass

        bad_fvs = [
            FieldValue.present(123),
            FieldValue.present(True),
            FieldValue.present({"k": "v"}),
            FieldValue.present(FieldPresence.MISSING),
            FieldValue.present(CustomStr("2026-03-12")),
        ]
        for bad_fv in bad_fvs:
            with self.subTest(bad_fv=bad_fv):
                with self.assertRaises(NormalizationError):
                    SourceTimestamps(
                        source_first_seen=bad_fv,
                        source_last_online=FieldValue.missing(),
                        source_catalog_added_date=FieldValue.missing(),
                        source_catalog_released_at=FieldValue.missing(),
                        source_remediation_due_date=FieldValue.missing(),
                        timezone_semantics="test",
                    )
                with self.assertRaises(NormalizationError):
                    FreshnessMetadata(
                        source_reported_status=bad_fv,
                        source_last_online_date=FieldValue.missing(),
                        collected_at_utc="2026-12-10T10:00:00Z",
                        days_between_last_online_and_collection=None,
                    )
                with self.assertRaises(NormalizationError):
                    ind_type, canonical_ip, src_id = format_network_endpoint(
                        "50.16.16.211", 443
                    )
                    NormalizedRecord(
                        observation_id=compute_observation_id(
                            "feodo_tracker", ind_type, canonical_ip, port=443
                        ),
                        indicator_id=compute_indicator_id(ind_type, canonical_ip),
                        source="feodo_tracker",
                        indicator_type=ind_type,
                        indicator_value=canonical_ip,
                        source_record_id=src_id,
                        threat_category="botnet_c2",
                        malware_family=bad_fv,
                        title=FieldValue.missing(),
                        description=FieldValue.missing(),
                        timestamps=_sample_timestamps(),
                        freshness=_sample_freshness(),
                        attributes={},
                        extra_fields={},
                        envelope_extra_fields={},
                        provenance_history=[_sample_provenance()],
                    )

    def test_additional_snapshot_summary_and_helper_error_coverage(self) -> None:
        # SnapshotSummary rejects bool/negative counts and non-mapping envelope_extra_fields
        for bad_count in (True, False, -1, "1"):
            with self.subTest(bad_count=bad_count):
                with self.assertRaises(NormalizationError):
                    SnapshotSummary(
                        source="cisa_kev",
                        snapshot_path="data/raw/cisa_kev/snap.json",
                        snapshot_sha256="a" * 64,
                        collected_at_utc="2026-12-10T10:00:00Z",
                        raw_record_count=bad_count,  # type: ignore[arg-type]
                        normalized_record_count=0,
                        envelope_extra_fields={},
                    )
        with self.assertRaises(NormalizationError):
            SnapshotSummary(
                source="cisa_kev",
                snapshot_path="data/raw/cisa_kev/snap.json",
                snapshot_sha256="a" * 64,
                collected_at_utc="2026-12-10T10:00:00Z",
                raw_record_count=0,
                normalized_record_count=0,
                envelope_extra_fields=["not-a-mapping"],  # type: ignore[arg-type]
            )

        # FieldValue.from_mapping and to_canonical_json reject invalid inputs
        with self.assertRaises(NormalizationError):
            FieldValue.from_mapping(["not-a-mapping"], "k")  # type: ignore[arg-type]
        with self.assertRaises(NormalizationError):
            FieldValue.from_mapping({"k": 1}, 123)  # type: ignore[arg-type]
        with self.assertRaises(NormalizationError):
            to_canonical_json({"bad": {1, 2}})


if __name__ == "__main__":
    unittest.main()
