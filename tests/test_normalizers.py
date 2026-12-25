"""Unit tests for input validators and response normalizers."""
import unittest

from app.errors import NotFoundError, UpstreamError, ValidationError
from app.normalizers import (
    LISTING_SORTS,
    is_reddit_route_block,
    is_reddit_security_block_html,
    normalize_comments_response,
    normalize_listing,
    normalize_post,
    normalize_subreddit_about,
    validate_api_path,
    validate_choice,
    validate_fullname,
    validate_http_url,
    validate_post_id,
    validate_redirect_uri,
    validate_subreddit,
    validate_user_agent,
    validate_username,
)


class ValidatorTests(unittest.TestCase):
    def test_valid_identifiers(self):
        self.assertEqual(validate_subreddit("python"), "python")
        self.assertEqual(validate_subreddit("Ask_Reddit_2"), "Ask_Reddit_2")
        self.assertEqual(validate_subreddit("all-news"), "all-news")
        self.assertEqual(validate_subreddit("c"), "c")
        self.assertEqual(validate_username("alice-bob_1"), "alice-bob_1")
        self.assertEqual(validate_post_id("t3_1a"), "1a")
        self.assertEqual(validate_post_id("abc123"), "abc123")
        self.assertEqual(validate_fullname("t3_1a"), "t3_1a")
        self.assertEqual(validate_fullname("t4_msg99"), "t4_msg99")
        self.assertEqual(validate_api_path("/api/vote"), "/api/vote")
        self.assertEqual(validate_http_url("https://example.com/post"), "https://example.com/post")
        self.assertEqual(validate_redirect_uri("https://example.com/callback"), "https://example.com/callback")
        self.assertEqual(validate_redirect_uri("myapp://oauth_callback"), "myapp://oauth_callback")
        self.assertEqual(validate_user_agent("android:com.example.app:v1.0 (by /u/tester)"), "android:com.example.app:v1.0 (by /u/tester)")
        self.assertEqual(validate_choice("hot", LISTING_SORTS, "sort"), "hot")

    def test_block_detection_and_about_normalization(self):
        self.assertTrue(is_reddit_route_block(403, {"Content-Type": "text/html; charset=utf-8"}, "blocked"))
        self.assertFalse(
            is_reddit_route_block(
                403,
                {"Content-Type": "text/html", "WWW-Authenticate": "Bearer"},
                "blocked",
            )
        )
        self.assertFalse(
            is_reddit_route_block(
                403,
                {"Content-Type": "application/json"},
                '{"error":403,"reason":"private"}',
            )
        )
        self.assertTrue(is_reddit_security_block_html("<html><head><title>Blocked</title></head></html>"))
        self.assertTrue(is_reddit_security_block_html("<html><p>Whoa there, pardner!</p></html>"))
        self.assertTrue(
            is_reddit_security_block_html("<html>You&#39;ve been blocked by network security.</html>")
        )
        self.assertFalse(is_reddit_security_block_html('{"kind":"Listing","data":{}}'))

        about = normalize_subreddit_about({"display_name": "test", "accounts_active": None})
        self.assertEqual(about["accounts_active"], 0)
        self.assertEqual(about["subscribers"], 0)

    def test_rejects_bad_oauth_settings(self):
        for bad_uri in ("", "no-scheme", "https://user@example.com/cb", "https://ok.com\r\nX: 1"):
            with self.assertRaises(ValidationError):
                validate_redirect_uri(bad_uri)
        for bad_ua in ("bad\r\nheader", "non-ascii-\u00e9"):
            with self.assertRaises(ValidationError):
                validate_user_agent(bad_ua)

    def test_rejects_traversal_and_injection(self):
        for bad_sr in ("../admin", "_bad", "python?x=1", "x" * 25, "foo/bar"):
            with self.assertRaises(ValidationError):
                validate_subreddit(bad_sr)

        for bad_user in ("ab", "../me", "bad user"):
            with self.assertRaises(ValidationError):
                validate_username(bad_user)

        for bad_pid in ("../../me", "", "bad?id=1"):
            with self.assertRaises(ValidationError):
                validate_post_id(bad_pid)

        for bad_fn in ("abc123", "t9_abc123", "t3_abc/def"):
            with self.assertRaises(ValidationError):
                validate_fullname(bad_fn)

        for bad_url in ("javascript:alert(1)", "ftp://example.com", "/relative/path"):
            with self.assertRaises(ValidationError):
                validate_http_url(bad_url)

        with self.assertRaises(ValidationError):
            validate_choice("invalid", LISTING_SORTS, "sort")

        for bad_path in (
            "/logout",
            "/api/../logout",
            "/api/vote?dir=1",
            "/api/vote#frag",
            "https://evil.com/api/vote",
            "/api",
        ):
            with self.assertRaises(ValidationError):
                validate_api_path(bad_path)


class NormalizerTests(unittest.TestCase):
    def test_normalize_post_and_listing(self):
        raw = {
            "data": {
                "after": "t3_next",
                "before": None,
                "children": [
                    {
                        "kind": "t3",
                        "data": {
                            "id": "abc",
                            "name": "t3_abc",
                            "title": "Hello",
                            "author": "alice",
                            "subreddit": "python",
                            "score": 42,
                            "over_18": True,
                            "link_flair_text": "News",
                        },
                    }
                ],
            }
        }
        res = normalize_listing(raw, source="oauth")
        self.assertEqual(res["source"], "oauth")
        self.assertEqual(res["after"], "t3_next")
        self.assertEqual(len(res["items"]), 1)
        item = res["items"][0]
        self.assertEqual(item["fullname"], "t3_abc")
        self.assertTrue(item["nsfw"])
        self.assertEqual(item["link_flair"], "News")
        self.assertEqual(normalize_post({"id": "1"})["num_comments"], 0)

    def test_normalize_listing_rejects_bad_payload(self):
        with self.assertRaises(UpstreamError):
            normalize_listing({"error": 403}, source="oauth")

    def test_normalize_comments_flattens_tree_and_handles_missing_post(self):
        payload = [
            {"data": {"children": [{"kind": "t3", "data": {"id": "p1", "name": "t3_p1"}}]}},
            {
                "data": {
                    "children": [
                        {
                            "kind": "t1",
                            "data": {
                                "id": "c1",
                                "name": "t1_c1",
                                "author": "u1",
                                "body": "top",
                                "score": 5,
                                "created_utc": 100.0,
                                "permalink": "/c1",
                                "replies": {
                                    "data": {
                                        "children": [
                                            {
                                                "kind": "t1",
                                                "data": {
                                                    "id": "c2",
                                                    "name": "t1_c2",
                                                    "author": "u2",
                                                    "body": "reply",
                                                    "score": 2,
                                                    "created_utc": 101.0,
                                                    "permalink": "/c2",
                                                    "replies": "",
                                                },
                                            }
                                        ]
                                    }
                                },
                            },
                        },
                        {"kind": "more", "data": {"children": []}},
                    ]
                }
            },
        ]
        res = normalize_comments_response(payload, source="session")
        self.assertEqual(res["post"]["id"], "p1")
        self.assertEqual(len(res["comments"]), 2)
        self.assertEqual(res["comments"][0]["depth"], 0)
        self.assertEqual(res["comments"][1]["depth"], 1)

        with self.assertRaises(NotFoundError):
            normalize_comments_response(
                [{"data": {"children": []}}, {"data": {"children": []}}],
                source="session",
            )


if __name__ == "__main__":
    unittest.main()
