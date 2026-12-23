"""Domain-specific exceptions for Stage 3 intelligence processing."""


class ProcessingError(Exception):
    """Base exception for all Stage 3 processing failures."""


class SnapshotLoadError(ProcessingError):
    """Raised when reading or integrity-verifying raw snapshots or manifests fails."""


class UnsupportedSourceError(ProcessingError):
    """Raised when processing encounters an unrecognized intelligence source."""


class NormalizationError(ProcessingError):
    """Raised when model construction, deep freezing, or normalization fails."""


class NormalizedValidationError(ProcessingError):
    """Raised when a normalized intelligence record fails domain validation."""
