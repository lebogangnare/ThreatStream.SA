"""Unit tests for ingestion.http_client security and cleanup guarantees."""

import unittest
from unittest.mock import MagicMock, patch

import requests

from ingestion.exceptions import (
    HTTPStatusError,
    InvalidURLSecurityError,
    NetworkError,
    NetworkTimeoutError,
    ResponseTooLargeError,
    UnexpectedRedirectError,
)
from ingestion.http_client import fetch_https_bytes, validate_https_url


def _make_mock_response(
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    chunks: list[bytes] | None = None,
    iter_side_effect: Exception | None = None,
) -> MagicMock:
    response = MagicMock()
    response.status_code = status_code
    response.headers = headers or {}
    if iter_side_effect is not None:
        response.iter_content.side_effect = iter_side_effect
    else:
        response.iter_content.return_value = iter(chunks or [])
    return response


class TestValidateHttpsUrl(unittest.TestCase):
    ALLOWED = frozenset({"www.cisa.gov"})

    def test_accepts_official_https_url_and_explicit_443(self) -> None:
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        self.assertEqual(validate_https_url(url, self.ALLOWED), url)

        url_443 = "https://www.cisa.gov:443/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        self.assertEqual(validate_https_url(url_443, self.ALLOWED), url_443)

    def test_rejects_non_https_scheme(self) -> None:
        with self.assertRaises(InvalidURLSecurityError):
            validate_https_url("http://www.cisa.gov/feed.json", self.ALLOWED)

    def test_rejects_embedded_credentials(self) -> None:
        with self.assertRaises(InvalidURLSecurityError):
            validate_https_url("https://user:pass@www.cisa.gov/feed.json", self.ALLOWED)

    def test_rejects_unexpected_port(self) -> None:
        with self.assertRaises(InvalidURLSecurityError):
            validate_https_url("https://www.cisa.gov:8443/feed.json", self.ALLOWED)

    def test_rejects_non_exact_or_lookalike_hostname(self) -> None:
        for bad_url in (
            "https://www.cisa.gov.evil.com/feed.json",
            "https://evil-www.cisa.gov/feed.json",
            "https://www.cisa.gov./feed.json",
            "https://cisa.gov/feed.json",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(InvalidURLSecurityError):
                    validate_https_url(bad_url, self.ALLOWED)


class TestFetchHttpsBytes(unittest.TestCase):
    URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    ALLOWED = frozenset({"www.cisa.gov"})

    @patch("ingestion.http_client.requests.get")
    def test_successful_fetch_enforces_tls_timeouts_no_redirects_and_closes(
        self, mock_get: MagicMock
    ) -> None:
        mock_response = _make_mock_response(
            status_code=200,
            headers={"Content-Length": "11"},
            chunks=[b"hello ", b"world"],
        )
        mock_get.return_value = mock_response

        data = fetch_https_bytes(
            self.URL,
            allowed_hosts=self.ALLOWED,
            timeout=(5, 15),
            max_bytes=1024,
        )

        self.assertEqual(data, b"hello world")
        mock_get.assert_called_once()
        _, kwargs = mock_get.call_args
        self.assertTrue(kwargs["verify"])
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["stream"])
        self.assertEqual(kwargs["timeout"], (5, 15))
        mock_response.close.assert_called_once()

    @patch("ingestion.http_client.requests.get")
    def test_http_errors_raise_and_close_response(self, mock_get: MagicMock) -> None:
        for code in (404, 500):
            with self.subTest(status_code=code):
                mock_response = _make_mock_response(status_code=code)
                mock_get.return_value = mock_response
                with self.assertRaises(HTTPStatusError) as ctx:
                    fetch_https_bytes(self.URL, allowed_hosts=self.ALLOWED)
                self.assertEqual(ctx.exception.status_code, code)
                mock_response.close.assert_called_once()

    @patch("ingestion.http_client.requests.get")
    def test_unexpected_redirects_blocked_and_closed(self, mock_get: MagicMock) -> None:
        for code in (301, 302, 307):
            with self.subTest(status_code=code):
                mock_response = _make_mock_response(
                    status_code=code,
                    headers={"Location": "https://other.example/redirect"},
                )
                mock_get.return_value = mock_response
                with self.assertRaises(UnexpectedRedirectError) as ctx:
                    fetch_https_bytes(self.URL, allowed_hosts=self.ALLOWED)
                self.assertEqual(ctx.exception.status_code, code)
                mock_response.close.assert_called_once()

    @patch("ingestion.http_client.requests.get")
    def test_network_timeout_on_connect_raises(self, mock_get: MagicMock) -> None:
        mock_get.side_effect = requests.exceptions.ConnectTimeout("timed out")
        with self.assertRaises(NetworkTimeoutError):
            fetch_https_bytes(self.URL, allowed_hosts=self.ALLOWED)

    @patch("ingestion.http_client.requests.get")
    def test_network_timeout_during_stream_raises_and_closes_response(
        self, mock_get: MagicMock
    ) -> None:
        mock_response = _make_mock_response(
            status_code=200,
            iter_side_effect=requests.exceptions.ReadTimeout("stream timed out"),
        )
        mock_get.return_value = mock_response
        with self.assertRaises(NetworkTimeoutError):
            fetch_https_bytes(self.URL, allowed_hosts=self.ALLOWED)
        mock_response.close.assert_called_once()

    @patch("ingestion.http_client.requests.get")
    def test_oversized_content_length_rejected_and_closed(self, mock_get: MagicMock) -> None:
        mock_response = _make_mock_response(
            status_code=200,
            headers={"Content-Length": "5000"},
            chunks=[b"x" * 5000],
        )
        mock_get.return_value = mock_response
        with self.assertRaises(ResponseTooLargeError):
            fetch_https_bytes(self.URL, allowed_hosts=self.ALLOWED, max_bytes=100)
        mock_response.iter_content.assert_not_called()
        mock_response.close.assert_called_once()

    @patch("ingestion.http_client.requests.get")
    def test_oversized_stream_enforced_even_when_content_length_spoofed_or_missing(
        self, mock_get: MagicMock
    ) -> None:
        for headers in ({}, {"Content-Length": "10"}):
            with self.subTest(headers=headers):
                mock_response = _make_mock_response(
                    status_code=200,
                    headers=headers,
                    chunks=[b"a" * 60, b"b" * 60],
                )
                mock_get.return_value = mock_response
                with self.assertRaises(ResponseTooLargeError):
                    fetch_https_bytes(self.URL, allowed_hosts=self.ALLOWED, max_bytes=100)
                mock_response.close.assert_called_once()

    @patch("ingestion.http_client.requests.get")
    def test_stream_network_error_closes_response(self, mock_get: MagicMock) -> None:
        mock_response = _make_mock_response(
            status_code=200,
            iter_side_effect=requests.exceptions.ChunkedEncodingError("connection reset"),
        )
        mock_get.return_value = mock_response
        with self.assertRaises(NetworkError):
            fetch_https_bytes(self.URL, allowed_hosts=self.ALLOWED)
        mock_response.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
