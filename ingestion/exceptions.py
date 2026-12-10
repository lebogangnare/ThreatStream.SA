"""Domain-specific exceptions for the ThreatStream SA ingestion pipeline."""

from typing import Optional


class IngestionError(Exception):
    """Base exception for all ingestion failures."""


class InvalidURLSecurityError(IngestionError):
    """Raised when a feed URL violates HTTPS, host, port, or credential policy."""


class NetworkError(IngestionError):
    """Base exception for network and HTTP transport errors."""


class NetworkTimeoutError(NetworkError):
    """Raised when connecting to or reading from an upstream feed times out."""


class UnexpectedRedirectError(NetworkError):
    """Raised when an upstream endpoint responds with a blocked HTTP redirect."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


class HTTPStatusError(NetworkError):
    """Raised when an upstream endpoint returns a non-200 HTTP status code."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


class ResponseTooLargeError(NetworkError):
    """Raised when an upstream response exceeds the configured byte limit."""


class ValidationError(IngestionError):
    """Raised when a fetched payload fails UTF-8, JSON, or schema validation."""


class StorageError(IngestionError):
    """Raised when raw snapshot or manifest storage fails security or I/O checks."""


class ManifestWriteError(StorageError):
    """Raised when appending to the ingestion manifest fails.

    Attributes:
        rolled_back: True only if the manifest was successfully restored to its
            original size and fsynced. Callers must only delete a newly
            published snapshot when ``rolled_back`` is True.
        manifest_path: String path to the affected manifest file, if available.
    """

    def __init__(
        self,
        message: str,
        *,
        rolled_back: bool,
        manifest_path: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.rolled_back = rolled_back
        self.manifest_path = manifest_path


class IntegrityError(IngestionError):
    """Raised when manifest or directory security preconditions fail verification."""
