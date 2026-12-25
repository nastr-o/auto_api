"""End-to-end FastAPI route tests covering auth, session broker, OAuth2, scrape fallback, and writes."""
import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.config import Settings, load_settings
from app.errors import NotFoundError, UpstreamError
from app.main import create_app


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


class ApiRoutesTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store_path = os.path.join(self.tmpdir.name, "sessions.json")
        self.key_path = os.path.join(self.tmpdir.name, "sessions.key")

    def tearDown(self):
        self.tmpdir.cleanup()

    def _settings(self, **overrides) -> Settings:
        base = dict(
            store_path=self.store_path,
            key_path=self.key_path,
            min_delay=0.0,
            allow_scrape_fallback=True,
            allow_raw_act=False,
        )
        base.update(overrides)
        return Settings(**base)

    def test_health_and_admin_sessions_requires_api_key(self):
        app = create_app(self._settings(api_key="admin-secret"))
        with TestClient(app) as client:
            res = client.get("/health")
            self.assertEqual(res.status_code, 200)
            self.assertTrue(res.json()["api_key_enabled"])
            self.assertTrue(res.json()["scrape_fallback"])

            unauth = client.get("/auth/sessions")
            self.assertEqual(unauth.status_code, 401)

            authed = client.get("/auth/sessions", headers={"X-API-Key": "admin-secret"})
            self.assertEqual(authed.status_code, 200)
            self.assertEqual(authed.json(), [])

    def test_cookie_login_logged_in_reads_writes_and_logout(self):
        app = create_app(self._settings(api_key="admin-secret"))
        me_resp = _resp(200, {"data": {"name": "alice", "modhash": "uh_abc1234567", "total_karma": 500, "is_mod": False, "has_verified_email": True}})
        frontpage_resp = _resp(200, {"data": {"after": None, "before": None, "children": [{"kind": "t3", "data": {"id": "p1", "name": "t3_p1", "title": "Front", "author": "bob", "subreddit": "python", "score": 99, "likes": True}}]}})
        vote_resp = _resp(200, {"json": {"errors": []}})
        comment_resp = _resp(200, {"json": {"errors": [], "data": {"things": [{"data": {"id": "c1", "name": "t1_c1", "permalink": "/r/python/comments/p1/_/c1"}}]}}})

        with TestClient(app) as client:
            with patch("app.http_client.RateLimitedSession.get", return_value=me_resp):
                login_res = client.post(
                    "/auth/cookie",
                    json={
                        "cookies": [
                            {"domain": ".reddit.com", "expirationDate": 1813759500.1, "name": "reddit_session", "path": "/", "secure": True, "value": "secret_cookie_val"},
                            {"domain": ".reddit.com", "name": "csrf_token", "path": "/", "secure": True, "value": "csrf"},
                        ]
                    },
                )
            self.assertEqual(login_res.status_code, 200)
            body = login_res.json()
            self.assertEqual(body["username"], "alice")
            token = body["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            with patch("app.http_client.RateLimitedSession.get", return_value=me_resp):
                me_res = client.get("/auth/me", headers=headers)
            self.assertEqual(me_res.status_code, 200)
            self.assertEqual(me_res.json()["name"], "alice")

            with patch("app.http_client.RateLimitedSession.get", return_value=frontpage_resp):
                fp_res = client.get("/frontpage?sort=hot&limit=10", headers=headers)
            self.assertEqual(fp_res.status_code, 200)
            self.assertEqual(fp_res.json()["source"], "session")
            self.assertEqual(fp_res.json()["items"][0]["likes"], True)

            with patch("app.http_client.RateLimitedSession.post", return_value=vote_resp) as post_mock:
                v_res = client.post("/vote", json={"fullname": "t3_p1", "direction": 1}, headers=headers)
            self.assertEqual(v_res.status_code, 200)
            self.assertEqual(post_mock.call_args.kwargs["headers"]["X-Modhash"], "uh_abc1234567")

            with patch("app.http_client.RateLimitedSession.post", return_value=comment_resp):
                c_res = client.post("/comment", json={"parent": "t3_p1", "text": "Nice post!"}, headers=headers)
            self.assertEqual(c_res.status_code, 200)
            self.assertEqual(c_res.json()["fullname"], "t1_c1")

            # Raw /api/* disabled by default
            raw_res = client.post("/raw/act", json={"path": "/api/hide", "data": {"id": "t3_p1"}}, headers=headers)
            self.assertEqual(raw_res.status_code, 403)

            # Logout revokes bearer token
            out_res = client.post("/auth/logout", headers=headers)
            self.assertEqual(out_res.status_code, 200)
            after_out = client.get("/frontpage", headers=headers)
            self.assertEqual(after_out.status_code, 401)

    def test_oauth_authorize_callback_and_logged_in_endpoints(self):
        app = create_app(self._settings(client_id="installed_client_id", api_key="srv-key"))
        token_exchange_resp = _resp(
            200,
            {"access_token": "acc_tok_1", "refresh_token": "ref_tok_1", "expires_in": 3600, "scope": "read vote"},
        )
        me_resp = _resp(200, {"name": "oauth_user", "total_karma": 1200, "is_mod": True, "has_verified_email": True})
        saved_resp = _resp(200, {"data": {"after": None, "before": None, "children": [{"kind": "t3", "data": {"id": "s1", "name": "t3_s1", "title": "Saved Item", "author": "a", "subreddit": "python", "score": 5}}]}})
        ok_resp = _resp(200, {"json": {"errors": []}})

        with TestClient(app) as client:
            # Server OAuth writes fail before user OAuth authorization
            pre_vote = client.post("/vote", json={"fullname": "t3_p1", "direction": 1})
            self.assertEqual(pre_vote.status_code, 401)

            auth_url = client.get("/oauth/authorize-url", headers={"X-API-Key": "srv-key"})
            self.assertEqual(auth_url.status_code, 200)
            state = auth_url.json()["state"]
            self.assertIn("installed_client_id", auth_url.json()["authorize_url"])

            # Bad state rejected
            bad_cb = client.get("/oauth/callback?code=abc&state=wrong")
            self.assertEqual(bad_cb.status_code, 401)

            with patch("app.http_client.RateLimitedSession.post", return_value=token_exchange_resp) as post_mock:
                cb = client.get(f"/oauth/callback?code=authcode123&state={state}")
            self.assertEqual(cb.status_code, 200)
            self.assertEqual(cb.json()["refresh_token"], "ref_tok_1")
            self.assertEqual(
                post_mock.call_args.kwargs["data"]["redirect_uri"],
                "http://localhost:8080/oauth/callback",
            )

            # Custom redirect_uri preserved across authorize-url -> callback, and error handled cleanly
            custom_auth = client.get(
                "/oauth/authorize-url?redirect_uri=myapp://oauth_callback",
                headers={"X-API-Key": "srv-key"},
            )
            custom_state = custom_auth.json()["state"]
            denied_cb = client.get(f"/oauth/callback?state={custom_state}&error=access_denied")
            self.assertEqual(denied_cb.status_code, 401)
            self.assertIn("access_denied", denied_cb.json()["detail"])

            # /info, /comments/{post_id}/comment/{comment_id}, /comments/{post_id}/more routes wired
            with patch.object(app.state.oauth, "info", return_value={"items": [], "after": None, "before": None, "source": "oauth"}):
                self.assertEqual(client.get("/info?id=t3_p1").status_code, 200)
            with patch.object(app.state.oauth, "comment_context", return_value={"post": {}, "comments": [], "source": "oauth"}):
                self.assertEqual(client.get("/comments/p1/comment/c1?context=2").status_code, 200)
            with patch.object(app.state.oauth, "more_comments", return_value={"post_id": "p1", "comments": [], "source": "oauth"}):
                self.assertEqual(client.get("/comments/p1/more?children=c1,c2").status_code, 200)

            # Server OAuth writes now work when API_KEY is supplied
            no_key_vote = client.post("/vote", json={"fullname": "t3_p1", "direction": 1})
            self.assertEqual(no_key_vote.status_code, 401)

            with patch("app.http_client.RateLimitedSession.request", side_effect=[me_resp, saved_resp]):
                saved_res = client.get("/saved", headers={"X-API-Key": "srv-key"})
            self.assertEqual(saved_res.status_code, 200)
            self.assertEqual(saved_res.json()["source"], "oauth")
            self.assertEqual(saved_res.json()["items"][0]["id"], "s1")

            with patch("app.http_client.RateLimitedSession.request", return_value=ok_resp):
                edit_res = client.patch("/post/t3_p1", json={"text": "Updated body"}, headers={"X-API-Key": "srv-key"})
                del_res = client.delete("/post/t3_p1", headers={"X-API-Key": "srv-key"})
            self.assertEqual(edit_res.status_code, 200)
            self.assertEqual(del_res.status_code, 200)

    def test_smart_read_fallback_and_preserves_404_and_422(self):
        app = create_app(self._settings(client_id="cid"))
        html_fixture = """
        <html><body><div id="siteTable">
          <div class="thing promoted" data-fullname="t3_ad1"><a class="title" href="https://ad.example">Ad</a></div>
          <div class="thing stickied" data-fullname="t3_real1" data-author="alice" data-subreddit="python" data-score="77">
            <a class="title" href="https://python.org">Python 3</a>
            <a class="comments" href="/r/python/comments/real1/python_3/">14 comments</a>
            <span class="linkflairlabel">Release</span>
            <time datetime="2026-01-01T00:00:00+00:00"></time>
          </div>
        </div></body></html>
        """
        with TestClient(app) as client:
            # ValidationError (422) must NOT be masked as 503
            bad_sr = client.get("/r/../evil/posts")
            self.assertIn(bad_sr.status_code, (404, 422))
            bad_sr_query = client.get("/r/bad!sub/posts")
            self.assertEqual(bad_sr_query.status_code, 422)

            # 404 NotFoundError from OAuth must NOT fall through to 503
            with patch.object(app.state.oauth, "subreddit_about", side_effect=NotFoundError("Missing sub", 404)):
                not_found = client.get("/r/nosuchsub999/about")
            self.assertEqual(not_found.status_code, 404)

            # Upstream failure on OAuth falls back to ScrapeClient HTML parser
            non_json_200 = _resp(200, json_data=None, text="<html>blocked json</html>")
            html_200 = _resp(200, json_data=None, text=html_fixture)
            with patch.object(app.state.oauth, "list_posts", side_effect=UpstreamError("OAuth down", 502)), patch(
                "app.http_client.RateLimitedSession.get", side_effect=[non_json_200, html_200]
            ):
                posts = client.get("/r/python/posts")
            self.assertEqual(posts.status_code, 200)
            data = posts.json()
            self.assertEqual(data["source"], "old-reddit-html")
            self.assertEqual(len(data["items"]), 1)
            self.assertEqual(data["items"][0]["id"], "real1")
            self.assertEqual(data["items"][0]["score"], 77)
            self.assertEqual(data["items"][0]["num_comments"], 14)
            self.assertEqual(data["items"][0]["link_flair"], "Release")
            self.assertTrue(data["items"][0]["stickied"])

    def test_protect_public_routes_and_render_env_defaults(self):
        with patch.dict(
            os.environ,
            {
                "RENDER": "true",
                "RENDER_EXTERNAL_URL": "https://my-reddit-api.onrender.com",
                "PORT": "10000",
                "PROTECT_PUBLIC_ROUTES": "true",
                "API_KEY": "render-api-key",
            },
            clear=True,
        ):
            cfg = load_settings()
        self.assertEqual(cfg.host, "0.0.0.0")
        self.assertEqual(cfg.port, 10000)
        self.assertEqual(cfg.redirect_uri, "https://my-reddit-api.onrender.com/oauth/callback")
        self.assertTrue(cfg.protect_public_routes)

        app = create_app(
            self._settings(
                api_key="render-api-key",
                protect_public_routes=True,
                client_id="cid",
            )
        )
        with TestClient(app) as client:
            # /health stays open for Render health checks
            self.assertEqual(client.get("/health").status_code, 200)
            # Public reads and login endpoints require API_KEY when PROTECT_PUBLIC_ROUTES=true
            self.assertEqual(client.get("/r/python/posts").status_code, 401)
            self.assertEqual(
                client.post("/auth/cookie", json={"reddit_session": "abc"}).status_code,
                401,
            )
            ok_listing = {"items": [], "after": None, "before": None, "source": "oauth"}
            with patch.object(app.state.oauth, "list_posts", return_value=ok_listing):
                authed = client.get(
                    "/r/python/posts",
                    headers={"X-API-Key": "render-api-key"},
                )
            self.assertEqual(authed.status_code, 200)

    def test_default_cookie_env_supports_api_key_reads_and_writes(self):
        cookies_json = json.dumps([
            {"name": "reddit_session", "value": "cookie_env_val", "domain": ".reddit.com"},
            {"name": "token_v2", "value": "tv2_env", "domain": ".reddit.com"},
        ])
        app = create_app(
            self._settings(
                api_key="render-api-key",
                protect_public_routes=True,
                reddit_cookies_json=cookies_json,
            )
        )
        me_resp = _resp(200, {"name": "env_user", "total_karma": 50})
        vote_resp = _resp(200, {"json": {"errors": []}})
        listing_resp = _resp(200, {"data": {"after": None, "before": None, "children": []}})

        with TestClient(app) as client:
            # Missing API key rejected
            self.assertEqual(
                client.post("/vote", json={"fullname": "t3_p1", "direction": 1}).status_code,
                401,
            )
            with patch("app.http_client.RateLimitedSession.get", side_effect=[me_resp, listing_resp]), patch(
                "app.http_client.RateLimitedSession.post", return_value=vote_resp
            ) as post_mock:
                read_res = client.get("/r/python/posts", headers={"X-API-Key": "render-api-key"})
                vote_res = client.post(
                    "/vote",
                    json={"fullname": "t3_p1", "direction": 1},
                    headers={"X-API-Key": "render-api-key"},
                )
            self.assertEqual(read_res.status_code, 200)
            self.assertEqual(read_res.json()["source"], "session")
            self.assertEqual(vote_res.status_code, 200)
            self.assertEqual(post_mock.call_args.kwargs["headers"]["Authorization"], "Bearer tv2_env")


if __name__ == "__main__":
    unittest.main()
