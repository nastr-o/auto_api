"""Tests for the Infinity-For-Reddit OAuth flow and Patcheddit API shims."""
import base64
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.clients.oauth import (
    INFINITY_SCOPES,
    INSTALLED_CLIENT_DEVICE_ID,
    INSTALLED_CLIENT_GRANT,
    OAuthClient,
)
from app.config import Settings
from app.errors import RedditRouteBlockedError
from app.normalizers import (
    is_reddit_blocked_body,
    is_reddit_unavailable_body,
)
from app.main import create_app
from app.patcheddit_shims import client_profile


def _resp(status_code=200, json_data=None, text="", headers=None):
    r = MagicMock()
    r.status_code = status_code
    r.text = text
    r.headers = headers or {}
    if json_data is not None:
        r.json.return_value = json_data
    else:
        r.json.side_effect = ValueError("No JSON")
    return r


JSON_HEADERS = {"Content-Type": "application/json"}
HTML_BLOCK = {"Content-Type": "text/html"}


def _listing(*children):
    return {"kind": "Listing", "data": {"after": None, "before": None, "children": list(children)}}


def _post(pid="p1"):
    return {"kind": "t3", "data": {"id": pid, "name": f"t3_{pid}", "title": "T"}}


class InfiniteOAuthFlowTests(unittest.TestCase):
    def setUp(self):
        # REDDIT_OAUTH_GRANT supplied by the developer's shell must not change these defaults.
        self._env = patch.dict(os.environ, {"REDDIT_OAUTH_GRANT": ""})
        self._env.start()

    def tearDown(self):
        self._env.stop()

    def _client(self, **overrides):
        base = dict(client_id="cid", client_secret="", username="", password="", refresh_token="")
        base.update(overrides)
        return OAuthClient(Settings(**base))

    def test_infinity_request_defaults_match_app(self):
        client = self._client()
        self.assertEqual(client.base_params, {"raw_json": 1, "always_show_media": 1, "sr_detail": 1})
        self.assertEqual(INSTALLED_CLIENT_DEVICE_ID, "DO_NOT_TRACK_THIS_DEVICE")
        self.assertEqual(INSTALLED_CLIENT_GRANT, "https://oauth.reddit.com/grants/installed_client")
        self.assertIn("modlog", INFINITY_SCOPES.split())

    def test_anonymous_uses_empty_secret_basic_auth(self):
        client = self._client(client_secret="should-not-be-used")
        tok = _resp(200, {"access_token": "t", "expires_in": 3600})
        listing = _resp(200, _listing())
        with patch.object(client.http, "post", return_value=tok) as post_mock, patch.object(
            client.http, "request", return_value=listing
        ) as req_mock:
            client.list_posts("python", sort="top", time_filter="week")
        expected = "Basic " + base64.b64encode(b"cid:").decode()
        self.assertEqual(post_mock.call_args.kwargs["headers"]["Authorization"], expected)
        self.assertEqual(post_mock.call_args.kwargs["data"]["grant_type"], INSTALLED_CLIENT_GRANT)
        # Infinity's read parameters travel on every request
        params = req_mock.call_args.kwargs["params"]
        self.assertEqual(params["raw_json"], 1)
        self.assertEqual(params["sr_detail"], 1)

    def test_user_grant_used_when_refresh_token_present(self):
        client = self._client(refresh_token="ref")
        self.assertEqual(client.grant_kind, "code_refresh")
        self.assertTrue(client.has_account())
        title_chat = _resp(200, {"name": "someone"})
        tok = _resp(200, {"access_token": "t", "expires_in": 3600})
        with patch.object(client.http, "post", return_value=tok), patch.object(
            client.http, "request", return_value=title_chat
        ):
            self.assertEqual(client.me()["name"], "someone")

    def test_anonymous_only_mode_ignores_refresh_token(self):
        client = OAuthClient(Settings(client_id="cid", refresh_token="ref", oauth_grant="installed"))
        self.assertEqual(client.grant_kind, "installed_client")
        # installed_client cannot authorise account-scoped calls, so writes stay disabled.
        self.assertNotIn("code_refresh", client.allowed_grants())

    def test_rall_paths_get_json_suffix(self):
        client = self._client()
        tok = _resp(200, {"access_token": "t", "expires_in": 3600})
        listing = _resp(200, _listing())
        for subreddit, expected in (("all", "/r/all/hot/.json"), ("all-new", "/r/all-new/hot/.json")):
            with patch.object(client.http, "post", return_value=tok), patch.object(
                client.http, "request", return_value=listing
            ) as req_mock:
                client.list_posts(subreddit)
            self.assertTrue(req_mock.call_args.args[1].endswith(expected))

    def test_rall_route_block_is_not_retried(self):
        # Patcheddit RAllPatch only rewrites the path; a blocked route stays a route block.
        client = self._client()
        tok = _resp(200, {"access_token": "t", "expires_in": 3600})
        blocked = _resp(403, text="<html>blocked</html>", headers=HTML_BLOCK)
        with patch.object(client.http, "post", return_value=tok), patch.object(
            client.http, "request", return_value=blocked
        ) as req_mock:
            with self.assertRaises(RedditRouteBlockedError):
                client.list_posts("all")
        self.assertEqual(req_mock.call_count, 1)

    def test_forged_refresh_token_degrades_to_anonymous(self):
        client = self._client(refresh_token="bogus")
        bad = _resp(400, {"error": "invalid_grant"}, text='{"error":"invalid_grant"}')
        anon = _resp(200, {"access_token": "anon", "expires_in": 3600})
        listing = _resp(200, _listing())
        with patch.object(client.http, "post", side_effect=[bad, anon]) as post_mock, patch.object(
            client.http, "request", return_value=listing
        ):
            res = client.list_posts("python")
        self.assertEqual(res["source"], "oauth")
        self.assertEqual(post_mock.call_args_list[-1].kwargs["data"]["grant_type"], INSTALLED_CLIENT_GRANT)

    def test_403_refresh_retries_with_saved_refresh_token(self):
        client = self._client(refresh_token="ref", oauth_grant="user")
        tok1 = _resp(200, {"access_token": "old", "expires_in": 3600})
        tok2 = _resp(200, {"access_token": "new", "expires_in": 3600})
        forbidden = _resp(403, text='{"message":"Forbidden"}', headers=JSON_HEADERS)
        listing = _resp(200, _listing())
        with patch.object(client.http, "post", side_effect=[tok1, tok2]) as post_mock, patch.object(
            client.http, "request", side_effect=[forbidden, listing]
        ) as req_mock:
            client.list_posts("python")
        # Infinity refreshes on the first 403 and replays it with the new token.
        self.assertEqual(req_mock.call_args_list[-1].kwargs["headers"]["Authorization"], "Bearer new")


class PatchedditShimTests(unittest.TestCase):
    def _client(self):
        return OAuthClient(Settings(client_id="cid"))

    def _tok(self):
        return _resp(200, {"access_token": "t", "expires_in": 3600})

    def test_by_id_splits_into_focused_lookups(self):
        client = self._client()
        blocked = _resp(403, text="<html>blocked</html>", headers=HTML_BLOCK)
        p1 = _resp(200, [_listing(_post("p1")), _listing()], headers=JSON_HEADERS)
        p2 = _resp(200, [_listing(_post("p2")), _listing()], headers=JSON_HEADERS)
        with patch.object(client.http, "post", return_value=self._tok()), patch.object(
            client.http, "request", side_effect=[blocked, p1, p2]
        ):
            res = client.info(ids=["t3_p1", "t3_p2"])
        self.assertEqual([i["fullname"] for i in res["items"]], ["t3_p1", "t3_p2"])
        self.assertEqual(res["source"], "oauth-focused-fallback")

    def test_comment_lookup_uses_remembered_post(self):
        client = self._client()
        tok = self._tok()
        # Load a thread so the t1 -> t3 mapping is indexed.
        thread = _resp(
            200,
            [
                _listing(_post("p1")),
                _listing({"kind": "t1", "data": {"id": "c1", "name": "t1_c1", "link_id": "t3_p1", "parent_id": "t3_p1", "replies": ""}}),
            ],
            headers=JSON_HEADERS,
        )
        blocked = _resp(403, text="<html>blocked</html>", headers=HTML_BLOCK)
        focused = _resp(
            200,
            [
                _listing(_post("p1")),
                _listing({"kind": "t1", "data": {"id": "c1", "name": "t1_c1", "parent_id": "t3_p1", "body": "hi", "replies": ""}}),
            ],
            headers=JSON_HEADERS,
        )
        with patch.object(client.http, "post", return_value=tok), patch.object(
            client.http, "request", side_effect=[thread, blocked, focused]
        ) as req_mock:
            client.comments("p1")
            res = client.info(ids=["t1_c1"])
        self.assertIn("/comments/p1/comment/c1.json", req_mock.call_args.args[1])
        self.assertEqual(res["items"][0]["id"], "c1")
        self.assertEqual(res["items"][0]["replies"], "")

    def test_comment_lookup_without_context_stays_a_route_block(self):
        client = self._client()
        blocked = _resp(403, text="<html>blocked</html>", headers=HTML_BLOCK)
        with patch.object(client.http, "post", return_value=self._tok()), patch.object(
            client.http, "request", return_value=blocked
        ):
            with self.assertRaises(RedditRouteBlockedError):
                client.info(ids=["t1_neverseen"])

    def test_more_comments_returns_placeholders(self):
        client = self._client()
        more = _resp(
            200,
            {
                "json": {
                    "errors": [],
                    "data": {
                        "things": [
                            {"kind": "t1", "data": {"id": "c1", "name": "t1_c1", "parent_id": "t3_p1"}},
                            {"kind": "more", "data": {"id": "c9", "count": 3, "children": ["c9"], "parent_id": "t3_p1"}},
                        ]
                    },
                }
            },
            headers=JSON_HEADERS,
        )
        with patch.object(client.http, "post", return_value=self._tok()), patch.object(
            client.http, "request", return_value=more
        ):
            res = client.more_comments("p1", ["t1_c1"])
        self.assertEqual(res["things"][1]["kind"], "more")
        self.assertEqual(res["comments"][0]["id"], "c1")

    def test_more_comments_403_falls_back_to_focused_listing(self):
        client = self._client()
        blocked = _resp(403, text="<html>blocked</html>", headers=HTML_BLOCK)
        focused = _resp(
            200,
            [
                _listing(_post("p1")),
                _listing(
                    {
                        "kind": "t1",
                        "data": {
                            "id": "c1",
                            "name": "t1_c1",
                            "parent_id": "t3_p1",
                            "body": "hi",
                            "replies": {"kind": "Listing", "data": {"children": [
                                {"kind": "t1", "data": {"id": "c2", "name": "t1_c2", "parent_id": "t1_c1", "replies": ""}}
                            ]}},
                        },
                    }
                ),
            ],
            headers=JSON_HEADERS,
        )
        with patch.object(client.http, "post", return_value=self._tok()), patch.object(
            client.http, "request", side_effect=[blocked, focused]
        ):
            res = client.more_comments("p1", ["t1_c1"])
        self.assertEqual([c["id"] for c in res["comments"]], ["c1", "c2"])
        self.assertEqual(res["things"][0]["data"]["replies"], "")
        self.assertEqual(res["source"], "oauth-focused-fallback")

    def test_block_payload_helpers(self):
        self.assertTrue(is_reddit_blocked_body('{"reason": "banned"}'))
        self.assertTrue(is_reddit_unavailable_body('{"error": 403, "reason": "quarantined"}'))
        self.assertFalse(is_reddit_unavailable_body('{"error": 403}'))
        self.assertFalse(is_reddit_blocked_body("<html>not json</html>"))

    def test_client_profiles(self):
        self.assertEqual(client_profile("infinity")["sr_detail"], 1)
        self.assertIsNone(client_profile("redreader")["sr_detail"])
        self.assertEqual(client_profile("unknown"), client_profile("infinity"))


class InfiniteRoutesTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.app = create_app(
            Settings(
                store_path=os.path.join(self.tmpdir.name, "s.json"),
                key_path=os.path.join(self.tmpdir.name, "k.key"),
                min_delay=0.0,
                client_id="cid",
                refresh_token="ref",
            )
        )
        self.tok = _resp(200, {"access_token": "t", "expires_in": 3600})

    def tearDown(self):
        self.tmpdir.cleanup()

    def _get(self, path, response):
        with TestClient(self.app) as client, patch.object(
            self.app.state.oauth.http, "post", return_value=self.tok
        ), patch.object(self.app.state.oauth.http, "request", return_value=response):
            return client.get(path)

    def test_health_reports_grant(self):
        with TestClient(self.app) as client:
            body = client.get("/health").json()
        self.assertEqual(body["oauth_grant"], "code_refresh")
        self.assertTrue(body["oauth_writes"])
        self.assertIn("code_refresh", body["oauth_grants"])

    def test_wiki_flair_rules_and_me(self):
        wiki = _resp(200, {"kind": "wikipage", "data": {"content_md": "hi"}}, headers=JSON_HEADERS)
        self.assertEqual(self._get("/r/python/wiki/index", wiki).json()["data"]["content_md"], "hi")
        flairs = _resp(200, {"ok": True}, headers=JSON_HEADERS)
        self.assertTrue(self._get("/r/python/flairs?kind=user_v2", flairs).json()["ok"])
        rules = _resp(200, {"rules": []}, headers=JSON_HEADERS)
        self.assertEqual(self._get("/r/python/rules", rules).json()["rules"], [])
        me = _resp(200, {"name": "someone"}, headers=JSON_HEADERS)
        self.assertEqual(self._get("/api/v1/me", me).json()["name"], "someone")

    def test_user_about_comments_and_mine(self):
        about = _resp(200, {"kind": "t2", "data": {"name": "alice"}}, headers=JSON_HEADERS)
        self.assertEqual(self._get("/user/alice/about", about).json()["name"], "alice")
        comments = _resp(200, _listing(), headers=JSON_HEADERS)
        self.assertEqual(self._get("/user/alice/comments?sort=top", comments).json()["kind"], "Listing")
        mine = _resp(200, _listing(), headers=JSON_HEADERS)
        self.assertEqual(self._get("/subreddits/mine/subscriber", mine).json()["kind"], "Listing")

    def test_by_id_route_and_reddit_passthrough(self):
        listing = _resp(200, _listing(_post("p1")), headers=JSON_HEADERS)
        self.assertEqual(self._get("/by_id/t3_p1", listing).json()["items"][0]["id"], "p1")
        raw = _resp(200, {"data": {"children": []}}, headers=JSON_HEADERS)
        self.assertEqual(self._get("/reddit/api/multi/mine", raw).json()["data"]["children"], [])

    def test_comments_raw_route(self):
        thread = _resp(200, [_listing(_post("p1")), _listing()], headers=JSON_HEADERS)
        self.assertEqual(len(self._get("/comments/p1/raw", thread).json()), 2)


if __name__ == "__main__":
    unittest.main()
