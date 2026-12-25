"""Unit tests for RateLimitedSession and Retry-After parsing."""
import unittest
from unittest.mock import MagicMock, patch

import requests

from app.errors import RateLimitError, UpstreamError
from app.http_client import OLD_REDDIT, RateLimitedSession, parse_retry_after


class HttpClientTests(unittest.TestCase):
    def test_parse_retry_after(self):
        self.assertEqual(parse_retry_after("3"), 3.0)
        self.assertEqual(parse_retry_after("2.5"), 2.5)
        self.assertEqual(parse_retry_after("0"), 0.5)
        self.assertEqual(parse_retry_after("999", cap=60.0), 60.0)
        self.assertEqual(parse_retry_after("not-a-number", default=4.0), 4.0)
        self.assertEqual(parse_retry_after(None, default=5.0), 5.0)

    def test_browser_mode_scrubs_headers_without_mutating_caller_dict(self):
        client = RateLimitedSession(min_delay=0.0, browser_mode=True)
        caller_headers = {"Authorization": "Bearer secret", "X-Custom": "1"}
        mock_resp = MagicMock(status_code=200)

        with patch.object(client.session, "request", return_value=mock_resp) as req_mock:
            client.get(f"{OLD_REDDIT}/", headers=caller_headers)

        self.assertIn("Authorization", caller_headers)
        sent_headers = req_mock.call_args.kwargs["headers"]
        self.assertNotIn("Authorization", sent_headers)
        self.assertEqual(sent_headers["Referer"], f"{OLD_REDDIT}/")
        self.assertEqual(sent_headers["X-Custom"], "1")

    def test_retries_429_and_raises_rate_limit_error(self):
        client = RateLimitedSession(min_delay=0.0, max_retries=2)
        resp_429 = MagicMock(status_code=429, headers={"Retry-After": "1"})

        with patch.object(client.session, "request", return_value=resp_429), patch(
            "app.http_client.time.sleep"
        ):
            with self.assertRaises(RateLimitError):
                client.get("https://old.reddit.com/r/python/hot.json")

    def test_retries_request_exception_and_raises_upstream_error(self):
        client = RateLimitedSession(min_delay=0.0, max_retries=2)
        with patch.object(
            client.session, "request", side_effect=requests.Timeout("timed out")
        ), patch("app.http_client.time.sleep"):
            with self.assertRaises(UpstreamError):
                client.get("https://old.reddit.com/")

    def test_cookie_json_roundtrip_and_digest(self):
        client = RateLimitedSession(min_delay=0.0)
        d0 = client.cookie_digest()
        client.import_cookies([
            {
                "name": "reddit_session",
                "value": "abc123",
                "domain": ".reddit.com",
                "path": "/",
                "secure": True,
            }
        ])
        self.assertTrue(client.has_cookie("reddit_session"))
        d1 = client.cookie_digest()
        self.assertNotEqual(d0, d1)
        exported = client.export_cookies()
        self.assertEqual(len(exported), 1)
        self.assertEqual(exported[0]["value"], "abc123")


if __name__ == "__main__":
    unittest.main()
