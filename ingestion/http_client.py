"""Hardened HTTPS client for fetching public CTI JSON feeds."""

import logging
from typing import Collection, Mapping, Optional
from urllib.parse import urlsplit

import requests

from ingestion.config import (
    ALLOWED_HTTPS_PORTS,
    HTTP_CHUNK_SIZE,
    HTTP_TIMEOUT,
    MAX_RESPONSE_BYTES,
    USER_AGENT,
)
from ingestion.exceptions import (
    HTTPStatusError,
    InvalidURLSecurityError,
    NetworkError,
    NetworkTimeoutError,
    ResponseTooLargeError,
    UnexpectedRedirectError,
)

logger = logging.getLogger(__name__)


def validate_https_url(url: str, allowed_hosts: Collection[str]) -> str:
    """Validate that a feed URL satisfies ThreatStream SA's network policy.

    Enforces:
    - HTTPS scheme only (no plaintext HTTP or file schemes).
    - No embedded URL credentials (username/password).
    - Exact hostname match against ``allowed_hosts``.
    - Default HTTPS port (omitted or 443) only.
    """
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        raise InvalidURLSecurityError("Feed URL must be a non-empty string without whitespace.")

    if not allowed_hosts:
        raise InvalidURLSecurityError("An explicit non-empty allowed_hosts allowlist is required.")

    parsed = urlsplit(url)

    if parsed.scheme != "https":
        raise InvalidURLSecurityError(
            f"Only HTTPS URLs are permitted; rejected scheme '{parsed.scheme or 'missing'}'."
        )

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise InvalidURLSecurityError("Embedded credentials in feed URLs are strictly prohibited.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise InvalidURLSecurityError("Feed URL contains an invalid port specification.") from exc

    if port is not None and port not in ALLOWED_HTTPS_PORTS:
        raise InvalidURLSecurityError(
            f"Unexpected port {port} in feed URL; only standard HTTPS port 443 is permitted."
        )

    # Extract exact host portion from netloc (before optional :port) to avoid
    # permissive matching (e.g., trailing dots, case/substring confusion).
    raw_host = parsed.netloc.split(":", 1)[0]
    if not raw_host or parsed.hostname is None or raw_host != parsed.hostname:
        raise InvalidURLSecurityError("Feed URL hostname is missing or malformed.")

    normalized_allowlist = set(allowed_hosts)
    if raw_host not in normalized_allowlist:
        raise InvalidURLSecurityError(
            f"Host '{raw_host}' is not in the permitted allowlist."
        )

    return url


def fetch_https_bytes(
    url: str,
    *,
    allowed_hosts: Collection[str],
    timeout: tuple[float, float] = HTTP_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    headers: Optional[Mapping[str, str]] = None,
    chunk_size: int = HTTP_CHUNK_SIZE,
) -> bytes:
    """Fetch raw bytes from an allowed HTTPS endpoint with strict security limits.

    Security controls applied:
    - Exact HTTPS URL, host, port, and credential validation before connecting.
    - TLS certificate verification explicitly enabled (``verify=True``).
    - Explicit (connect, read) timeouts.
    - Redirects disabled (``allow_redirects=False``); any 3xx raises an error.
    - Streamed download with size cap enforced on actual bytes received
      (plus early fast-fail if ``Content-Length`` exceeds ``max_bytes``).
    - Guaranteed response connection closure in a ``finally`` block on all paths.
    """
    validated_url = validate_https_url(url, allowed_hosts)

    if (
        not isinstance(timeout, tuple)
        or len(timeout) != 2
        or any(not isinstance(val, (int, float)) or isinstance(val, bool) or val <= 0 for val in timeout)
    ):
        raise ValueError("timeout must be a 2-tuple of positive (connect, read) seconds.")

    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")

    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    request_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if headers:
        request_headers.update(headers)

    host = urlsplit(validated_url).hostname or "unknown"
    logger.info("Fetching HTTPS feed from allowed host '%s'.", host)

    try:
        response = requests.get(
            validated_url,
            headers=request_headers,
            timeout=timeout,
            verify=True,
            allow_redirects=False,
            stream=True,
        )
    except requests.exceptions.Timeout as exc:
        raise NetworkTimeoutError(f"Request to '{host}' timed out.") from exc
    except requests.exceptions.SSLError as exc:
        raise NetworkError(f"TLS certificate verification failed for '{host}'.") from exc
    except requests.exceptions.RequestException as exc:
        raise NetworkError(f"Network error while connecting to '{host}'.") from exc

    try:
        status_code = response.status_code

        if 300 <= status_code < 400:
            raise UnexpectedRedirectError(
                status_code,
                f"Blocked unexpected HTTP redirect ({status_code}) from '{host}'.",
            )

        if status_code != 200:
            raise HTTPStatusError(
                status_code,
                f"Upstream host '{host}' returned unexpected HTTP status {status_code}.",
            )

        # Early fast-fail check on Content-Length header when present.
        content_length_raw = response.headers.get("Content-Length")
        if content_length_raw is not None:
            try:
                declared_length = int(content_length_raw.strip())
            except ValueError:
                declared_length = -1
            if declared_length > max_bytes:
                raise ResponseTooLargeError(
                    f"Declared Content-Length ({declared_length} bytes) exceeds "
                    f"maximum allowed size ({max_bytes} bytes)."
                )

        # Authoritative size limit enforced on actual streamed bytes.
        chunks: list[bytes] = []
        total_bytes = 0
        try:
            for chunk in response.iter_content(chunk_size=chunk_size):
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise ResponseTooLargeError(
                        f"Streamed response from '{host}' exceeded maximum allowed "
                        f"size ({max_bytes} bytes)."
                    )
                chunks.append(chunk)
        except requests.exceptions.Timeout as exc:
            raise NetworkTimeoutError(f"Timed out while reading response body from '{host}'.") from exc
        except requests.exceptions.RequestException as exc:
            raise NetworkError(f"Network error while streaming response body from '{host}'.") from exc

        payload = b"".join(chunks)
        logger.info("Successfully fetched %d bytes from '%s'.", len(payload), host)
        return payload
    finally:
        response.close()
