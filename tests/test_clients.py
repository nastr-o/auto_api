"""Unit tests for OAuthClient, RedditSession, and ScrapeClient."""
import unittest
from unittest.mock import MagicMock, patch

from app.clients.oauth import OAuthClient
from app.clients.reddit_session import RedditSession
from app.clients.scrape import ScrapeClient
from app.config import Settings
from app.errors import (
    AuthenticationError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    RedditRouteBlockedError,
    UpstreamError,
    ValidationError,
)


def _make_resp(status_code=200, json_data=None, text="", headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.headers = headers or {}
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError("No JSON")
    return resp


class OAuthClientTests(unittest.TestCase):
    def setUp(self):
        # Installed app + saved Infinity/Patcheddit refresh token: the fresh-install session the
        # Patcheddit RedReader defaults produce, which is what nearly every deployment runs.
        self.settings = Settings(
            client_id="cid",
            username="bot",
            password="pw",
            client_secret="csecret",
            max_ratelimit_wait=2.0,
        )

    def test_installed_app_without_secret_supports_refresh_token(self):
        cfg = Settings(client_id="installed_cid", refresh_token="ref_123")
        client = OAuthClient(cfg)
        self.assertTrue(client.enabled)
        self.assertTrue(client.can_write)

        ref_resp = _make_resp(200, {"access_token": "tok_ref", "expires_in": 3600})
        fp_resp = _make_resp(200, {"data": {"after": None, "before": None, "children": []}})
        with patch.object(client.http, "post", return_value=ref_resp) as post_mock, patch.object(
            client.http, "request", return_value=fp_resp
        ):
            res = client.frontpage()
        self.assertEqual(res["source"], "oauth")
        self.assertEqual(post_mock.call_args.kwargs["data"]["grant_type"], "refresh_token")
        # Patcheddit/Infinity refresh with the empty-secret Basic header: base64("cid:").
        import base64 as _b64

        self.assertEqual(
            post_mock.call_args.kwargs["headers"]["Authorization"], "Basic " + _b64.b64encode(b"installed_cid:").decode()
        )

    def test_write_raises_on_403_instead_of_silent_ok(self):
        client = OAuthClient(self.settings)
        token_resp = _make_resp(200, {"access_token": "tok1", "expires_in": 3600})
        forbidden_resp = _make_resp(403, text="Forbidden")

        with patch.object(client.http, "post", return_value=token_resp), patch.object(
            client.http, "request", return_value=forbidden_resp
        ):
            with self.assertRaises(PermissionDeniedError):
                client.vote("t3_abc123", 1)

    def test_401_refreshes_token_once(self):
        client = OAuthClient(self.settings)
        tok1 = _make_resp(200, {"access_token": "old_tok", "expires_in": 3600})
        tok2 = _make_resp(200, {"access_token": "new_tok", "expires_in": 3600})
        resp_401 = _make_resp(401, text="Unauthorized")
        resp_ok = _make_resp(200, {"name": "bot"})

        with patch.object(client.http, "post", side_effect=[tok1, tok2]), patch.object(
            client.http, "request", side_effect=[resp_401, resp_ok]
        ) as req_mock:
            me = client.me()
        self.assertEqual(me["name"], "bot")
        self.assertEqual(req_mock.call_count, 2)

    def test_excessive_ratelimit_reset_raises_instead_of_sleeping(self):
        client = OAuthClient(self.settings)
        tok = _make_resp(200, {"access_token": "tok1", "expires_in": 3600})
        resp = _make_resp(
            200,
            {"name": "bot"},
            headers={"X-Ratelimit-Remaining": "1", "X-Ratelimit-Reset": "300"},
        )
        with patch.object(client.http, "post", return_value=tok), patch.object(
            client.http, "request", return_value=resp
        ):
            with self.assertRaises(RateLimitError):
                client.me()

    def test_submit_validation_and_success(self):
        client = OAuthClient(self.settings)
        with self.assertRaises(ValidationError):
            client.submit("python", "Title", text="body", url="https://example.com")
        with self.assertRaises(ValidationError):
            client.submit("python", "Title", url="javascript:alert(1)")

        tok = _make_resp(200, {"access_token": "tok1", "expires_in": 3600})
        ok = _make_resp(
            200,
            {"json": {"errors": [], "data": {"id": "p1", "name": "t3_p1", "url": "https://reddit.com/p1"}}},
        )
        with patch.object(client.http, "post", return_value=tok), patch.object(
            client.http, "request", return_value=ok
        ):
            created = client.submit("python", "Title", url="https://example.com")
        self.assertEqual(created["fullname"], "t3_p1")

    def test_installed_client_uses_non_tracking_device_id_and_compact_authorize_url(self):
        cfg = Settings(client_id="installed_cid")
        client = OAuthClient(cfg)
        auth = client.build_authorize_url(redirect_uri="myapp://callback")
        self.assertTrue(auth["authorize_url"].startswith("https://www.reddit.com/api/v1/authorize.compact?"))
        # Infinity's exact shared-preferences scope string is requested on consent.
        self.assertIn("scope=identity+edit+flair+history+", auth["authorize_url"])

        tok_resp = _make_resp(200, {"access_token": "anon_tok", "expires_in": 3600})
        listing_resp = _make_resp(200, {"data": {"after": None, "before": None, "children": []}})
        with patch.object(client.http, "post", return_value=tok_resp) as post_mock, patch.object(
            client.http, "request", return_value=listing_resp
        ) as req_mock:
            client.list_posts("all", sort="hot")
        self.assertEqual(post_mock.call_args.kwargs["data"]["device_id"], "DO_NOT_TRACK_THIS_DEVICE")
        self.assertTrue(req_mock.call_args.args[1].endswith("/r/all/hot/.json"))

    def test_info_and_more_comments_fallback_on_html_403_block(self):
        client = OAuthClient(self.settings)
        tok = _make_resp(200, {"access_token": "tok1", "expires_in": 3600})
        blocked_html = _make_resp(403, text="<html>blocked</html>", headers={"Content-Type": "text/html"})
        focused_post = _make_resp(
            200,
            [
                {"data": {"children": [{"kind": "t3", "data": {"id": "p1", "name": "t3_p1", "title": "Post 1"}}]}},
                {"data": {"children": []}},
            ],
            headers={"Content-Type": "application/json"},
        )
        focused_sr = _make_resp(
            200,
            {"kind": "t5", "data": {"display_name": "python", "subscribers": None, "accounts_active": None}},
            headers={"Content-Type": "application/json"},
        )
        client = OAuthClient(self.settings)

        # /api/info post fallback
        with patch.object(client.http, "post", return_value=tok), patch.object(
            client.http, "request", side_effect=[blocked_html, focused_post]
        ):
            res = client.info(ids=["t3_p1"])
        self.assertEqual(res["source"], "oauth-focused-fallback")
        self.assertEqual(res["items"][0]["fullname"], "t3_p1")
        # Patcheddit indexResponse: the focused lookup is remembered for later replacement.
        self.assertEqual(client._remembered_post_for_comment("p1"), "p1")

        # /api/info subreddit fallback normalizes null counts (focused body must be real JSON)
        with patch.object(client.http, "request", side_effect=[blocked_html, focused_sr]):
            res_sr = client.info(sr_names=["python"])
        self.assertEqual(res_sr["items"][0]["subscribers"], 0)
        self.assertEqual(res_sr["items"][0]["accounts_active"], 0)
        client = OAuthClient(self.settings)

        # A JSON 403 (no WWW-Authenticate) carrying reason=private is not an HTML route block:
        # Patcheddit's isUnavailablePost skips it and the focused lookup reports an empty result.
        private_json = _make_resp(
            403,
            json_data={"message": "Forbidden", "error": 403, "reason": "private"},
            text='{"message":"Forbidden","error":403,"reason":"private"}',
            headers={"Content-Type": "application/json"},
        )
        client = OAuthClient(self.settings)
        with patch.object(client.http, "post", return_value=tok), patch.object(
            client.http, "request", return_value=private_json
        ):
            unavailable = client.info(ids=["t3_x"])
        self.assertEqual(unavailable["items"], [])
        self.assertEqual(unavailable["source"], "oauth-focused-fallback")

        # A plain JSON 403 (no WWW-Authenticate, not a block page) keeps Reddit's own error:
        # unlike private/banned posts it is a real permission failure, not a missing resource.
        real_403 = _make_resp(
            403,
            json_data={"message": "Forbidden", "error": 403},
            text='{"message":"Forbidden","error":403}',
            headers={"Content-Type": "application/json"},
        )
        client = OAuthClient(self.settings)
        with patch.object(client.http, "post", return_value=tok), patch.object(
            client.http, "request", return_value=real_403
        ):
            with self.assertRaises(PermissionDeniedError) as ctx2:
                client.info(ids=["t3_x"])
        self.assertNotIsInstance(ctx2.exception, RedditRouteBlockedError)

        # /api/morechildren fallback fetches focused comment listing
        focused_comment = _make_resp(
            200,
            [
                {"data": {"children": [{"kind": "t3", "data": {"id": "p1", "name": "t3_p1"}}]}},
                {
                    "data": {
                        "children": [
                            {
                                "kind": "t1",
                                "data": {"id": "c1", "name": "t1_c1", "parent_id": "t3_p1", "body": "hi", "replies": ""},
                            }
                        ]
                    }
                },
            ],
            headers={"Content-Type": "application/json"},
        )
        with patch.object(client.http, "request", side_effect=[blocked_html, focused_comment]):
            more = client.more_comments("p1", ["t1_c1"])
        self.assertEqual(more["source"], "oauth-focused-fallback")
        self.assertEqual(more["comments"][0]["id"], "c1")


class RedditSessionTests(unittest.TestCase):
    def test_from_cookie_sets_username_and_modhash(self):
        me_ok = _make_resp(200, {"data": {"name": "alice", "modhash": "uh_abcdef1234"}})
        with patch("app.http_client.RateLimitedSession.get", return_value=me_ok):
            sess = RedditSession.from_cookie("cookie_value_123", min_delay=0.0)
        self.assertEqual(sess.username, "alice")
        self.assertEqual(sess.modhash, "uh_abcdef1234")
        self.assertTrue(sess.http.has_cookie("reddit_session"))

        with self.assertRaises(AuthenticationError):
            sess.relogin()

    def test_from_cookie_accepts_browser_json_array_and_cookie_header(self):
        oauth_me_ok = _make_resp(200, {"name": "alice", "total_karma": 100})
        cookie_export = [
            {"domain": ".reddit.com", "expirationDate": 1813759500.5, "name": "reddit_session", "path": "/", "secure": True, "value": "rs_val"},
            {"domain": ".reddit.com", "name": "token_v2", "path": "/", "secure": True, "value": "tv2_val"},
            {"domain": ".reddit.com", "name": "csrf_token", "path": "/", "secure": True, "value": "csrf_val"},
        ]
        with patch("app.http_client.RateLimitedSession.get", return_value=oauth_me_ok) as get_mock:
            sess = RedditSession.from_cookie(cookies=cookie_export, min_delay=0.0)
        self.assertEqual(sess.username, "alice")
        self.assertTrue(sess.has_token_v2())
        self.assertTrue(sess.http.has_cookie("reddit_session"))
        self.assertTrue(sess.http.has_cookie("token_v2"))
        self.assertTrue(sess.http.has_cookie("csrf_token"))
        self.assertEqual(get_mock.call_args.kwargs["headers"]["Authorization"], "Bearer tv2_val")

        with patch("app.http_client.RateLimitedSession.get", return_value=oauth_me_ok):
            sess2 = RedditSession.from_cookie(
                cookie_header="reddit_session=rs2; token_v2=tv2; loid=l1",
                min_delay=0.0,
            )
        self.assertTrue(sess2.http.has_cookie("reddit_session"))
        self.assertTrue(sess2.http.has_cookie("loid"))

    def test_login_5xx_raises_upstream_error(self):
        sess = RedditSession("alice", "pw", min_delay=0.0)
        resp_503 = _make_resp(503, text="Service Unavailable")
        with patch.object(sess.http, "post", return_value=resp_503):
            with self.assertRaises(UpstreamError):
                sess.login()

    def test_set_view_relogins_on_user_required_json_error(self):
        sess = RedditSession("alice", "pw", min_delay=0.0)
        sess.modhash = "uh1"
        err_resp = _make_resp(200, {"json": {"errors": [["USER_REQUIRED", "log in"]]}})
        ok_resp = _make_resp(200, {"json": {"errors": []}})

        with patch.object(sess.http, "post", side_effect=[err_resp, ok_resp]), patch.object(
            sess, "relogin"
        ) as relogin_mock:
            sess.vote("t3_abc123", 1)
        relogin_mock.assert_called_once()

    def test_relogin_if_needed_skips_when_already_refreshed(self):
        sess = RedditSession("alice", "pw", min_delay=0.0)
        sess.modhash = "fresh_uh"
        with patch.object(sess, "relogin") as relogin_mock:
            sess._relogin_if_needed("stale_uh")
        relogin_mock.assert_not_called()

    def test_one_time_otp_relogin_fails_fast(self):
        sess = RedditSession("alice", "pw", min_delay=0.0, otp="123456")
        login_ok = _make_resp(200, {"json": {"errors": []}})
        me_ok = _make_resp(200, {"data": {"name": "alice", "modhash": "uh_1234567890"}})
        with patch.object(sess.http, "post", return_value=login_ok), patch.object(
            sess.http, "has_cookie", return_value=True
        ), patch.object(sess.http, "get", return_value=me_ok):
            sess.login()

        with self.assertRaises(AuthenticationError):
            sess.relogin()

    def test_token_v2_401_falls_back_to_old_reddit_cookie(self):
        sess = RedditSession("alice", "", min_delay=0.0)
        sess.http.import_cookies([
            {"name": "reddit_session", "value": "rs_val", "domain": ".reddit.com"},
            {"name": "token_v2", "value": "expired_jwt", "domain": ".reddit.com"},
        ])
        oauth_401 = _make_resp(401, text="Unauthorized")
        old_ok = _make_resp(200, {"data": {"after": None, "before": None, "children": []}})
        with patch.object(sess.oauth_http, "get", return_value=oauth_401), patch.object(
            sess.http, "get", return_value=old_ok
        ) as old_get:
            res = sess.list_posts("python")
        self.assertEqual(res["source"], "session")
        old_get.assert_called_once()

    def test_comment_raises_upstream_error_on_malformed_response(self):
        sess = RedditSession("alice", "pw", min_delay=0.0)
        bad_resp = _make_resp(200, {"json": {"data": {}}})
        with patch.object(sess, "set_view", return_value=bad_resp):
            with self.assertRaises(UpstreamError):
                sess.comment("t3_abc123", "hello")


class ScrapeClientTests(unittest.TestCase):
    def test_list_posts_falls_back_to_html_when_200_returns_non_json(self):
        client = ScrapeClient(Settings())
        html_page = _make_resp(200, json_data=None, text="<html>login wall</html>")

        with patch.object(client.http, "get", return_value=html_page), patch.object(
            client,
            "_list_posts_html",
            return_value={"items": [], "after": None, "before": None, "source": "old-reddit-html"},
        ) as html_mock:
            res = client.list_posts("python")
        self.assertEqual(res["source"], "old-reddit-html")
        html_mock.assert_called_once()

    def test_list_posts_stops_immediately_on_security_block_html(self):
        client = ScrapeClient(Settings())
        blocked = _make_resp(
            403,
            json_data=None,
            text="<html><title>Blocked</title>Whoa there, pardner!</html>",
            headers={"Content-Type": "text/html"},
        )
        with patch.object(client.http, "get", return_value=blocked) as get_mock:
            with self.assertRaises(PermissionDeniedError):
                client.list_posts("python")
        self.assertEqual(get_mock.call_count, 1)

    def test_parse_thing_handles_timestamp_fallback(self):
        el = MagicMock()
        attrs = {
            "data-fullname": "t3_abc",
            "data-author": "alice",
            "data-subreddit": "python",
            "data-score": "15",
            "data-timestamp": "1700000000000",
            "class": ["thing", "stickied"],
        }
        el.get.side_effect = lambda k, default=None: attrs.get(k, default)

        title_a = MagicMock()
        title_a.get_text.return_value = "Post Title"
        title_a.get.return_value = "https://example.com"

        comments_a = MagicMock()
        comments_a.get_text.return_value = "7 comments"
        comments_a.get.return_value = "/r/python/comments/abc/post_title/"

        def select_one(sel):
            return {
                "a.title": title_a,
                "a.comments": comments_a,
            }.get(sel)

        el.select_one.side_effect = select_one
        parsed = ScrapeClient._parse_thing(el)
        self.assertEqual(parsed["id"], "abc")
        self.assertEqual(parsed["score"], 15)
        self.assertEqual(parsed["num_comments"], 7)
        self.assertEqual(parsed["created_utc"], 1700000000.0)
        self.assertTrue(parsed["stickied"])
        self.assertTrue(parsed["permalink"].startswith("https://old.reddit.com/"))


if __name__ == "__main__":
    unittest.main()
