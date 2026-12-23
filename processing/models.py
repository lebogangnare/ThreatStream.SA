"""Deeply immutable Stage 3 intelligence processing models and identity helpers.

Design Principles (Stage 3, Step 1):
- Every container and nested value stored on a model is recursively copied into
  private immutable structures (``MappingProxyType`` over freshly allocated
  private dicts, and freshly allocated ``tuple``s) so caller-held mutable
  references can never leak into or mutate constructed models.
- Every dataclass constructor validates the actual runtime types and structural
  invariants of every field rather than relying on static type annotations.
- Optional source fields distinguish absent keys (``MISSING``), explicit JSON
  ``null`` (``NULL``), and supplied values (``PRESENT``) via ``FieldValue``.
- Deterministic ``indicator_id`` and ``observation_id`` values are computed by
  SHA-256 hashing canonical JSON arrays after strict input validation; invalid
  CVE, IP, port, or source inputs raise ``NormalizationError`` rather than
  producing plausible-looking digests.
- All models support deterministic serialization (``to_dict()`` and, on
  ``NormalizedRecord`` and ``ProcessingResult``, ``to_canonical_json()``).
  Reconstruction (``from_dict()``) is implemented strictly for ``FieldValue``
  in Step 1; full record/result database row reconstruction is deferred to
  Stage 4 (SQLite).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import hashlib
import ipaddress
import json
import math
import re
from types import MappingProxyType
from typing import Any, Optional, Sequence, Type, TypeVar

from processing.exceptions import NormalizationError

_T = TypeVar("_T")

_UTC_TIMESTAMP_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
)
_SHA256_LOWER_HEX_PATTERN = re.compile(r"[0-9a-f]{64}")
_SOURCE_NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.ASCII | re.IGNORECASE)
_WINDOWS_DRIVE_PATTERN = re.compile(r"[A-Za-z]:")

_ALLOWED_INDICATOR_TYPES: frozenset[str] = frozenset({"cve", "ipv4", "ipv6"})
_MIN_PORT: int = 1
_MAX_PORT: int = 65535

# Explicit Stage 3 conflict-comparison scope (consumed by Step 4 deduplication).
CONFLICT_COMPARED_SCALAR_FIELDS: tuple[str, ...] = (
    "threat_category",
    "timestamps.timezone_semantics",
)
CONFLICT_COMPARED_FIELD_VALUE_FIELDS: tuple[str, ...] = (
    "malware_family",
    "title",
    "description",
    "timestamps.source_first_seen",
    "timestamps.source_last_online",
    "timestamps.source_catalog_added_date",
    "timestamps.source_catalog_released_at",
    "timestamps.source_remediation_due_date",
    "freshness.source_reported_status",
    "freshness.source_last_online_date",
)
CONFLICT_COMPARED_MAPPING_FIELDS: tuple[str, ...] = (
    "attributes",
    "extra_fields",
    "envelope_extra_fields",
)
CONFLICT_EXCLUDED_FIELDS: tuple[str, ...] = (
    "observation_id",
    "indicator_id",
    "source",
    "indicator_type",
    "indicator_value",
    "source_record_id",
    "provenance_history",
    "freshness.collected_at_utc",
    "freshness.days_between_last_online_and_collection",
)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise NormalizationError(f"Field '{field_name}' must be a non-empty string.")
    return value


def _require_no_whitespace_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        raise NormalizationError(
            f"Field '{field_name}' must be a non-empty string without whitespace."
        )
    return value


def _require_int(
    value: Any,
    field_name: str,
    *,
    min_value: Optional[int] = None,
    max_value: Optional[int] = None,
) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise NormalizationError(f"Field '{field_name}' must be an integer (not bool).")
    if min_value is not None and value < min_value:
        raise NormalizationError(
            f"Field '{field_name}' must be >= {min_value}."
        )
    if max_value is not None and value > max_value:
        raise NormalizationError(
            f"Field '{field_name}' must be <= {max_value}."
        )
    return value


def _require_optional_int(value: Any, field_name: str) -> Optional[int]:
    if value is None:
        return None
    return _require_int(value, field_name)


def _require_instance(value: Any, expected_cls: Type[_T], field_name: str) -> _T:
    if not isinstance(value, expected_cls):
        raise NormalizationError(
            f"Field '{field_name}' must be an instance of {expected_cls.__name__}."
        )
    return value


def _require_str_field_value(value: Any, field_name: str) -> "FieldValue":
    fv = _require_instance(value, FieldValue, field_name)
    if fv.presence is FieldPresence.PRESENT and type(fv.value) is not str:
        raise NormalizationError(
            f"Field '{field_name}' must hold a plain string value when presence is 'present'."
        )
    return fv


def _require_typed_tuple(
    value: Any,
    expected_cls: Type[_T],
    field_name: str,
    *,
    allow_empty: bool = True,
) -> tuple[_T, ...]:
    if not isinstance(value, (list, tuple)):
        raise NormalizationError(
            f"Field '{field_name}' must be a list or tuple of {expected_cls.__name__}."
        )
    copied = tuple(value)
    if not allow_empty and len(copied) == 0:
        raise NormalizationError(f"Field '{field_name}' must be non-empty.")
    for index, item in enumerate(copied):
        if not isinstance(item, expected_cls):
            raise NormalizationError(
                f"Field '{field_name}' element at index {index} must be an "
                f"instance of {expected_cls.__name__}."
            )
    return copied


def _validate_source_name(value: Any, field_name: str = "source") -> str:
    if not isinstance(value, str) or _SOURCE_NAME_PATTERN.fullmatch(value) is None:
        raise NormalizationError(
            f"Field '{field_name}' must match lowercase ASCII source-name policy."
        )
    return value


def _validate_sha256_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or _SHA256_LOWER_HEX_PATTERN.fullmatch(value) is None:
        raise NormalizationError(
            f"Field '{field_name}' must be a 64-character lowercase hexadecimal SHA-256."
        )
    return value


def _validate_utc_timestamp(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or _UTC_TIMESTAMP_PATTERN.fullmatch(value) is None:
        raise NormalizationError(
            f"Field '{field_name}' must match strict ASCII UTC format "
            "'YYYY-MM-DDTHH:MM:SSZ'."
        )
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise NormalizationError(
            f"Field '{field_name}' is not a valid calendar/clock UTC timestamp."
        ) from exc
    return value


def _validate_relative_posix_path(value: Any, field_name: str = "snapshot_path") -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise NormalizationError(
            f"Field '{field_name}' must be a non-empty relative POSIX path "
            "without leading or trailing whitespace."
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise NormalizationError(
            f"Field '{field_name}' must not contain ASCII control characters."
        )
    if "\\" in value:
        raise NormalizationError(f"Field '{field_name}' must not contain backslashes.")
    if value.startswith("/") or value.endswith("/"):
        raise NormalizationError(
            f"Field '{field_name}' must be a relative POSIX path without "
            "leading or trailing slashes."
        )
    if _WINDOWS_DRIVE_PATTERN.match(value) is not None:
        raise NormalizationError(
            f"Field '{field_name}' must not contain a Windows drive prefix."
        )
    segments = value.split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise NormalizationError(
                f"Field '{field_name}' must not contain empty, '.', or '..' path segments."
            )
    return value


class FieldPresence(str, Enum):
    """Distinguishes absent keys, explicit JSON null, and supplied values."""

    MISSING = "missing"
    NULL = "null"
    PRESENT = "present"


_PRESENCE_LOOKUP: dict[str, FieldPresence] = {
    "missing": FieldPresence.MISSING,
    "null": FieldPresence.NULL,
    "present": FieldPresence.PRESENT,
}


def freeze_value(value: Any, *, _allow_field_value: bool = True) -> Any:
    """Recursively copy and deep-freeze JSON-compatible values and FieldValues.

    Allocates brand-new private ``dict`` objects (wrapped in ``MappingProxyType``)
    and brand-new ``tuple`` objects for all nested mappings and sequences so no
    caller-owned mutable reference can survive inside any model.
    """
    if isinstance(value, FieldValue):
        if not _allow_field_value:
            raise NormalizationError(
                "FieldValue instances are not permitted in raw JSON or nested FieldValue structures."
            )
        return value

    if value is None or isinstance(value, (bool, int, str)):
        return value

    if isinstance(value, float):
        if not math.isfinite(value):
            raise NormalizationError(
                "Non-finite floating-point values (NaN/Infinity) are not permitted."
            )
        return value

    if isinstance(value, Mapping):
        copied: dict[str, Any] = {}
        for key in sorted(value.keys(), key=_validate_mapping_key_for_sort):
            copied[key] = freeze_value(
                value[key], _allow_field_value=_allow_field_value
            )
        return MappingProxyType(copied)

    if isinstance(value, (list, tuple)):
        return tuple(
            freeze_value(item, _allow_field_value=_allow_field_value)
            for item in value
        )

    raise NormalizationError(
        f"Unsupported value type '{type(value).__name__}' for immutable model storage."
    )


def _validate_mapping_key_for_sort(key: Any) -> str:
    if not isinstance(key, str):
        raise NormalizationError(
            f"Mapping keys must be strings; received '{type(key).__name__}'."
        )
    return key


def freeze_mapping(
    mapping: Any,
    *,
    field_name: str = "mapping",
    allow_field_value: bool = False,
) -> MappingProxyType[str, Any]:
    """Validate a Mapping with string keys and return a deeply copied MappingProxyType."""
    if not isinstance(mapping, Mapping):
        raise NormalizationError(f"Field '{field_name}' must be a mapping.")
    frozen = freeze_value(mapping, _allow_field_value=allow_field_value)
    if not isinstance(frozen, MappingProxyType):
        raise NormalizationError(
            f"Field '{field_name}' could not be frozen as a mapping."
        )
    return frozen


def thaw_value(value: Any) -> Any:
    """Recursively convert frozen Stage 3 models and containers into JSON-ready objects."""
    if isinstance(value, FieldPresence):
        return value.value

    if value is None or isinstance(value, (bool, int, str)):
        return value

    if isinstance(value, float):
        if not math.isfinite(value):
            raise NormalizationError(
                "Non-finite floating-point values (NaN/Infinity) cannot be serialized."
            )
        return value

    if isinstance(
        value,
        (
            FieldValue,
            Provenance,
            SourceTimestamps,
            FreshnessMetadata,
            NormalizedRecord,
            FieldConflict,
            SnapshotSummary,
            DeduplicationResult,
            ProcessingResult,
        ),
    ):
        return value.to_dict()

    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key in sorted(value.keys(), key=_validate_mapping_key_for_sort):
            result[key] = thaw_value(value[key])
        return result

    if isinstance(value, (list, tuple)):
        return [thaw_value(item) for item in value]

    raise NormalizationError(
        f"Unsupported value type '{type(value).__name__}' for deterministic serialization."
    )


def to_canonical_json(obj: Any) -> str:
    """Serialize a Stage 3 model or value into deterministic canonical ASCII JSON."""
    thawed = thaw_value(obj)
    try:
        return json.dumps(
            thawed,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
            ensure_ascii=True,
        )
    except (TypeError, ValueError) as exc:
        raise NormalizationError(
            f"Failed to serialize object to canonical JSON: {exc}"
        ) from exc


def canonicalize_cve_id(cve_id: Any) -> str:
    """Validate and canonicalize a CVE identifier to uppercase 'CVE-YYYY-NNNN...'."""
    if not isinstance(cve_id, str) or _CVE_PATTERN.fullmatch(cve_id) is None:
        raise NormalizationError(
            "Invalid CVE identifier format (expected ASCII 'CVE-YYYY-NNNN...')."
        )
    return cve_id.upper()


def canonicalize_ip_address(ip_str: Any) -> tuple[str, str]:
    """Validate an IPv4 or IPv6 string and return (indicator_type, canonical_ip)."""
    if not isinstance(ip_str, str) or not ip_str or any(ch.isspace() for ch in ip_str):
        raise NormalizationError(
            "IP address must be a non-empty string without whitespace."
        )
    if "%" in ip_str:
        raise NormalizationError("IPv6 zone identifiers are not permitted.")
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise NormalizationError("Invalid IPv4/IPv6 address.") from exc

    if isinstance(addr, ipaddress.IPv4Address):
        return "ipv4", str(addr)
    if addr.scope_id is not None:
        raise NormalizationError("IPv6 zone identifiers are not permitted.")
    return "ipv6", str(addr)


def format_network_endpoint(ip_str: Any, port: Any) -> tuple[str, str, str]:
    """Validate IP and port and return (indicator_type, canonical_ip, source_record_id).

    Formats IPv4 as ``ip:port`` and IPv6 using RFC 3986 bracketed ``[ip]:port``.
    """
    indicator_type, canonical_ip = canonicalize_ip_address(ip_str)
    validated_port = _require_int(
        port, "port", min_value=_MIN_PORT, max_value=_MAX_PORT
    )
    if indicator_type == "ipv6":
        return indicator_type, canonical_ip, f"[{canonical_ip}]:{validated_port}"
    return indicator_type, canonical_ip, f"{canonical_ip}:{validated_port}"


def _validate_typed_indicator(indicator_type: Any, indicator_value: Any) -> tuple[str, str]:
    if not isinstance(indicator_type, str) or indicator_type not in _ALLOWED_INDICATOR_TYPES:
        raise NormalizationError(
            "indicator_type must be one of 'cve', 'ipv4', or 'ipv6'."
        )
    if indicator_type == "cve":
        return "cve", canonicalize_cve_id(indicator_value)

    actual_type, canonical_ip = canonicalize_ip_address(indicator_value)
    if actual_type != indicator_type:
        raise NormalizationError(
            f"indicator_value family '{actual_type}' does not match "
            f"indicator_type '{indicator_type}'."
        )
    return indicator_type, canonical_ip


def _sha256_canonical_array(parts: Sequence[Any]) -> str:
    encoded = json.dumps(
        list(parts),
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_indicator_id(indicator_type: str, indicator_value: str) -> str:
    """Compute deterministic 64-char SHA-256 ID for an underlying indicator."""
    validated_type, canonical_value = _validate_typed_indicator(
        indicator_type, indicator_value
    )
    return _sha256_canonical_array(["indicator", validated_type, canonical_value])


def compute_observation_id(
    source: str,
    indicator_type: str,
    indicator_value: str,
    *,
    port: Optional[int] = None,
) -> str:
    """Compute deterministic 64-char SHA-256 ID for a source-specific observation."""
    validated_source = _validate_source_name(source, "source")
    validated_type, canonical_value = _validate_typed_indicator(
        indicator_type, indicator_value
    )
    if validated_type == "cve":
        if port is not None:
            raise NormalizationError(
                "Port must not be supplied for 'cve' observation identifiers."
            )
        return _sha256_canonical_array(
            ["observation", validated_source, validated_type, canonical_value]
        )

    if port is None:
        return _sha256_canonical_array(
            ["observation", validated_source, validated_type, canonical_value]
        )

    validated_port = _require_int(
        port, "port", min_value=_MIN_PORT, max_value=_MAX_PORT
    )
    return _sha256_canonical_array(
        ["observation", validated_source, validated_type, canonical_value, validated_port]
    )


@dataclass(frozen=True)
class FieldValue:
    """Lossless representation distinguishing absent, explicit null, and present fields."""

    presence: FieldPresence
    value: Any = None

    def __post_init__(self) -> None:
        _require_instance(self.presence, FieldPresence, "presence")
        if self.presence in (FieldPresence.MISSING, FieldPresence.NULL):
            if self.value is not None:
                raise NormalizationError(
                    f"FieldValue with presence '{self.presence.value}' must have value=None."
                )
        else:
            if self.value is None:
                raise NormalizationError(
                    "FieldValue with presence 'present' must have a non-None value."
                )
            frozen_val = freeze_value(self.value, _allow_field_value=False)
            object.__setattr__(self, "value", frozen_val)

    @classmethod
    def missing(cls) -> "FieldValue":
        return cls(FieldPresence.MISSING, None)

    @classmethod
    def null(cls) -> "FieldValue":
        return cls(FieldPresence.NULL, None)

    @classmethod
    def present(cls, value: Any) -> "FieldValue":
        return cls(FieldPresence.PRESENT, value)

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, Any], key: str) -> "FieldValue":
        if not isinstance(mapping, Mapping):
            raise NormalizationError("from_mapping requires a Mapping object.")
        if not isinstance(key, str):
            raise NormalizationError("from_mapping key must be a string.")
        if key not in mapping:
            return cls.missing()
        val = mapping[key]
        if val is None:
            return cls.null()
        return cls.present(val)

    @classmethod
    def from_dict(cls, data: Any) -> "FieldValue":
        """Strictly reconstruct a FieldValue from {'presence': str, 'value': Any}."""
        if not isinstance(data, Mapping):
            raise NormalizationError("FieldValue.from_dict requires a mapping.")
        if set(data.keys()) != {"presence", "value"}:
            raise NormalizationError(
                "FieldValue.from_dict requires exact keys {'presence', 'value'}."
            )
        raw_presence = data["presence"]
        if type(raw_presence) is not str or raw_presence not in _PRESENCE_LOOKUP:
            raise NormalizationError(
                "FieldValue.from_dict 'presence' must be one of "
                "'missing', 'null', or 'present'."
            )
        return cls(_PRESENCE_LOOKUP[raw_presence], data["value"])

    def to_dict(self) -> dict[str, Any]:
        return {
            "presence": self.presence.value,
            "value": thaw_value(self.value),
        }


@dataclass(frozen=True)
class Provenance:
    """Platform collection and raw-snapshot traceability for one raw record."""

    source: str
    source_url: str
    collected_at_utc: str
    snapshot_path: str
    snapshot_sha256: str
    raw_record_index: int

    def __post_init__(self) -> None:
        _validate_source_name(self.source, "source")
        _require_no_whitespace_str(self.source_url, "source_url")
        _validate_utc_timestamp(self.collected_at_utc, "collected_at_utc")
        _validate_relative_posix_path(self.snapshot_path, "snapshot_path")
        _validate_sha256_hex(self.snapshot_sha256, "snapshot_sha256")
        _require_int(self.raw_record_index, "raw_record_index", min_value=0)

    def sort_key(self) -> tuple[str, str, str, int]:
        return (
            self.collected_at_utc,
            self.snapshot_path,
            self.snapshot_sha256,
            self.raw_record_index,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "source_url": self.source_url,
            "collected_at_utc": self.collected_at_utc,
            "snapshot_path": self.snapshot_path,
            "snapshot_sha256": self.snapshot_sha256,
            "raw_record_index": self.raw_record_index,
        }


@dataclass(frozen=True)
class SourceTimestamps:
    """Source-provided timestamps preserved verbatim without inventing timezones."""

    source_first_seen: FieldValue
    source_last_online: FieldValue
    source_catalog_added_date: FieldValue
    source_catalog_released_at: FieldValue
    source_remediation_due_date: FieldValue
    timezone_semantics: str

    def __post_init__(self) -> None:
        _require_str_field_value(self.source_first_seen, "source_first_seen")
        _require_str_field_value(self.source_last_online, "source_last_online")
        _require_str_field_value(
            self.source_catalog_added_date, "source_catalog_added_date"
        )
        _require_str_field_value(
            self.source_catalog_released_at, "source_catalog_released_at"
        )
        _require_str_field_value(
            self.source_remediation_due_date, "source_remediation_due_date"
        )
        _require_non_empty_str(self.timezone_semantics, "timezone_semantics")

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_first_seen": self.source_first_seen.to_dict(),
            "source_last_online": self.source_last_online.to_dict(),
            "source_catalog_added_date": self.source_catalog_added_date.to_dict(),
            "source_catalog_released_at": self.source_catalog_released_at.to_dict(),
            "source_remediation_due_date": self.source_remediation_due_date.to_dict(),
            "timezone_semantics": self.timezone_semantics,
        }


@dataclass(frozen=True)
class FreshnessMetadata:
    """Objective freshness context kept separate from threat classification."""

    source_reported_status: FieldValue
    source_last_online_date: FieldValue
    collected_at_utc: str
    days_between_last_online_and_collection: Optional[int]

    def __post_init__(self) -> None:
        _require_str_field_value(
            self.source_reported_status, "source_reported_status"
        )
        _require_str_field_value(
            self.source_last_online_date, "source_last_online_date"
        )
        _validate_utc_timestamp(self.collected_at_utc, "collected_at_utc")
        _require_optional_int(
            self.days_between_last_online_and_collection,
            "days_between_last_online_and_collection",
        )
        if (
            self.source_last_online_date.presence != FieldPresence.PRESENT
            and self.days_between_last_online_and_collection is not None
        ):
            raise NormalizationError(
                "Field 'days_between_last_online_and_collection' must be None when "
                "'source_last_online_date' is not present."
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_reported_status": self.source_reported_status.to_dict(),
            "source_last_online_date": self.source_last_online_date.to_dict(),
            "collected_at_utc": self.collected_at_utc,
            "days_between_last_online_and_collection": (
                self.days_between_last_online_and_collection
            ),
        }


@dataclass(frozen=True)
class NormalizedRecord:
    """Deeply immutable source-specific normalized intelligence observation."""

    observation_id: str
    indicator_id: str
    source: str
    indicator_type: str
    indicator_value: str
    source_record_id: str
    threat_category: str
    malware_family: FieldValue
    title: FieldValue
    description: FieldValue
    timestamps: SourceTimestamps
    freshness: FreshnessMetadata
    attributes: Mapping[str, Any]
    extra_fields: Mapping[str, Any]
    envelope_extra_fields: Mapping[str, Any]
    provenance_history: tuple[Provenance, ...]

    def __post_init__(self) -> None:
        _validate_sha256_hex(self.observation_id, "observation_id")
        _validate_sha256_hex(self.indicator_id, "indicator_id")
        _validate_source_name(self.source, "source")
        _require_non_empty_str(self.indicator_type, "indicator_type")
        _require_non_empty_str(self.indicator_value, "indicator_value")
        _require_non_empty_str(self.source_record_id, "source_record_id")
        _require_non_empty_str(self.threat_category, "threat_category")
        _require_str_field_value(self.malware_family, "malware_family")
        _require_str_field_value(self.title, "title")
        _require_str_field_value(self.description, "description")
        _require_instance(self.timestamps, SourceTimestamps, "timestamps")
        _require_instance(self.freshness, FreshnessMetadata, "freshness")
        object.__setattr__(
            self,
            "attributes",
            freeze_mapping(
                self.attributes, field_name="attributes", allow_field_value=True
            ),
        )
        object.__setattr__(
            self,
            "extra_fields",
            freeze_mapping(
                self.extra_fields, field_name="extra_fields", allow_field_value=False
            ),
        )
        object.__setattr__(
            self,
            "envelope_extra_fields",
            freeze_mapping(
                self.envelope_extra_fields,
                field_name="envelope_extra_fields",
                allow_field_value=False,
            ),
        )
        copied_prov = _require_typed_tuple(
            self.provenance_history,
            Provenance,
            "provenance_history",
            allow_empty=False,
        )
        object.__setattr__(self, "provenance_history", copied_prov)

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "indicator_id": self.indicator_id,
            "source": self.source,
            "indicator_type": self.indicator_type,
            "indicator_value": self.indicator_value,
            "source_record_id": self.source_record_id,
            "threat_category": self.threat_category,
            "malware_family": self.malware_family.to_dict(),
            "title": self.title.to_dict(),
            "description": self.description.to_dict(),
            "timestamps": self.timestamps.to_dict(),
            "freshness": self.freshness.to_dict(),
            "attributes": thaw_value(self.attributes),
            "extra_fields": thaw_value(self.extra_fields),
            "envelope_extra_fields": thaw_value(self.envelope_extra_fields),
            "provenance_history": [p.to_dict() for p in self.provenance_history],
        }

    def to_canonical_json(self) -> str:
        return to_canonical_json(self)


@dataclass(frozen=True)
class FieldConflict:
    """Records a field transition between two successive observations."""

    observation_id: str
    indicator_id: str
    source: str
    transition_index: int
    field_path: str
    previous_value: Any
    new_value: Any
    previous_provenance: Provenance
    new_provenance: Provenance

    def __post_init__(self) -> None:
        _validate_sha256_hex(self.observation_id, "observation_id")
        _validate_sha256_hex(self.indicator_id, "indicator_id")
        _validate_source_name(self.source, "source")
        _require_int(self.transition_index, "transition_index", min_value=0)
        _require_non_empty_str(self.field_path, "field_path")
        object.__setattr__(
            self,
            "previous_value",
            freeze_value(self.previous_value, _allow_field_value=True),
        )
        object.__setattr__(
            self,
            "new_value",
            freeze_value(self.new_value, _allow_field_value=True),
        )
        _require_instance(self.previous_provenance, Provenance, "previous_provenance")
        _require_instance(self.new_provenance, Provenance, "new_provenance")
        if to_canonical_json(self.previous_value) == to_canonical_json(self.new_value):
            raise NormalizationError(
                "FieldConflict requires 'previous_value' and 'new_value' to differ."
            )
        if (
            self.previous_provenance.source != self.source
            or self.new_provenance.source != self.source
        ):
            raise NormalizationError(
                "FieldConflict provenance sources must match conflict 'source'."
            )
        if self.previous_provenance.sort_key() >= self.new_provenance.sort_key():
            raise NormalizationError(
                "FieldConflict 'new_provenance' must strictly follow "
                "'previous_provenance' chronologically."
            )

    def sort_key(self) -> tuple[str, int, str]:
        return (self.observation_id, self.transition_index, self.field_path)

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "indicator_id": self.indicator_id,
            "source": self.source,
            "transition_index": self.transition_index,
            "field_path": self.field_path,
            "previous_value": thaw_value(self.previous_value),
            "new_value": thaw_value(self.new_value),
            "previous_provenance": self.previous_provenance.to_dict(),
            "new_provenance": self.new_provenance.to_dict(),
        }


@dataclass(frozen=True)
class SnapshotSummary:
    """Read-only summary for one verified raw snapshot processed in Stage 3."""

    source: str
    snapshot_path: str
    snapshot_sha256: str
    collected_at_utc: str
    raw_record_count: int
    normalized_record_count: int
    envelope_extra_fields: Mapping[str, Any]

    def __post_init__(self) -> None:
        _validate_source_name(self.source, "source")
        _validate_relative_posix_path(self.snapshot_path, "snapshot_path")
        _validate_sha256_hex(self.snapshot_sha256, "snapshot_sha256")
        _validate_utc_timestamp(self.collected_at_utc, "collected_at_utc")
        _require_int(self.raw_record_count, "raw_record_count", min_value=0)
        _require_int(
            self.normalized_record_count, "normalized_record_count", min_value=0
        )
        object.__setattr__(
            self,
            "envelope_extra_fields",
            freeze_mapping(
                self.envelope_extra_fields,
                field_name="envelope_extra_fields",
                allow_field_value=False,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "snapshot_path": self.snapshot_path,
            "snapshot_sha256": self.snapshot_sha256,
            "collected_at_utc": self.collected_at_utc,
            "raw_record_count": self.raw_record_count,
            "normalized_record_count": self.normalized_record_count,
            "envelope_extra_fields": thaw_value(self.envelope_extra_fields),
        }


@dataclass(frozen=True)
class DeduplicationResult:
    """Deterministic output of source-scoped observation deduplication.

    Receives only validated NormalizedRecord observations; invalid records fail
    upstream rather than being silently excluded.
    """

    records: tuple[NormalizedRecord, ...]
    conflicts: tuple[FieldConflict, ...]
    input_record_count: int
    deduplicated_record_count: int
    duplicate_observations_merged: int

    def __post_init__(self) -> None:
        copied_records = _require_typed_tuple(
            self.records, NormalizedRecord, "records", allow_empty=True
        )
        copied_conflicts = _require_typed_tuple(
            self.conflicts, FieldConflict, "conflicts", allow_empty=True
        )
        _require_int(self.input_record_count, "input_record_count", min_value=0)
        _require_int(
            self.deduplicated_record_count, "deduplicated_record_count", min_value=0
        )
        _require_int(
            self.duplicate_observations_merged,
            "duplicate_observations_merged",
            min_value=0,
        )
        if self.deduplicated_record_count != len(copied_records):
            raise NormalizationError(
                "Field 'deduplicated_record_count' must equal len(records)."
            )
        if (
            self.input_record_count
            != self.deduplicated_record_count + self.duplicate_observations_merged
        ):
            raise NormalizationError(
                "Field 'input_record_count' must equal "
                "'deduplicated_record_count + duplicate_observations_merged'."
            )
        object.__setattr__(self, "records", copied_records)
        object.__setattr__(self, "conflicts", copied_conflicts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "records": [r.to_dict() for r in self.records],
            "conflicts": [c.to_dict() for c in self.conflicts],
            "input_record_count": self.input_record_count,
            "deduplicated_record_count": self.deduplicated_record_count,
            "duplicate_observations_merged": self.duplicate_observations_merged,
        }


@dataclass(frozen=True)
class ProcessingResult:
    """Top-level immutable in-memory output of Stage 3 intelligence processing."""

    snapshots: tuple[SnapshotSummary, ...]
    deduplication: DeduplicationResult

    def __post_init__(self) -> None:
        copied_snapshots = _require_typed_tuple(
            self.snapshots, SnapshotSummary, "snapshots", allow_empty=True
        )
        _require_instance(self.deduplication, DeduplicationResult, "deduplication")
        object.__setattr__(self, "snapshots", copied_snapshots)

    def to_dict(self) -> dict[str, Any]:
        return {
            "snapshots": [s.to_dict() for s in self.snapshots],
            "deduplication": self.deduplication.to_dict(),
        }

    def to_canonical_json(self) -> str:
        return to_canonical_json(self)
