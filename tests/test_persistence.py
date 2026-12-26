"""Tests for persistent sign-in (survives restarts) and the browser consent flow."""
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.config import Settings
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


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.kwargs = dict(
            store_path=os.path.join(self.tmp.name, "s.json"),
            key_path=os.path.join(self.tmp.name, "k.key"),
            master_key="unit-test-master-key-0123456789abcdef0123456789abcdef",
            min_delay=0.0,
            client_id="",
            api_key="key",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _app(self, **overrides):
        return create_app(Settings(**{**self.kwargs, **overrides}))

    def test_signed_in_account_survives_a_restart(self):
        app = self._app()
        tok = _resp(200, {"access_token": "t", "refresh_token": "ref", "expires_in": 3600})
        me = _resp(200, {"name": "someone"})
        with TestClient(app) as client:
            with patch.object(app.state.oauth.http, "post", return_value=tok), patch.object(
                app.state.oauth.http, "request", return_value=me
            ):
                ok = client.post("/oauth/sign-in", json={"refresh_token": "ref"}, headers={"X-API-Key": "key"})
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.json()["account"], "someone")

        # Simulate a Render free-plan restart: new process, same store + master key.
        restarted = self._app()
        with TestClient(restarted) as client:
            body = client.get("/health").json()
        self.assertEqual(body["oauth_grant"], "code_refresh")
        self.assertTrue(body["oauth_writes"])
        self.assertEqual(restarted.state.oauth.refresh_token, "ref")

    def test_env_refresh_token_wins_over_stored_account(self):
        app = self._app()
        store = app.state.store if hasattr(app.state, "store") else None
        with TestClient(app) as client:
            app.state.store.save_account("stored-ref", "olduser")
        env_app = self._app(refresh_token="env-ref")
        with TestClient(env_app):
            self.assertEqual(env_app.state.oauth.refresh_token, "env-ref")

    def test_sign_out_clears_memory_and_disk(self):
        app = self._app()
        tok = _resp(200, {"access_token": "t", "refresh_token": "ref", "expires_in": 3600})
        me = _resp(200, {"name": "someone"})
        with TestClient(app) as client:
            with patch.object(app.state.oauth.http, "post", return_value=tok), patch.object(
                app.state.oauth.http, "request", return_value=me
            ):
                client.post("/oauth/sign-in", json={"refresh_token": "ref"}, headers={"X-API-Key": "key"})
            out = client.post("/oauth/sign-out", headers={"X-API-Key": "key"})
            self.assertEqual(out.status_code, 200)
            self.assertEqual(out.json()["grant"], "installed_client")
        restarted = self._app()
        with TestClient(restarted):
            self.assertEqual(restarted.state.oauth.refresh_token, "")

    def test_account_file_is_encrypted(self):
        app = self._app()
        tok = _resp(200, {"access_token": "t", "refresh_token": "super-secret-ref", "expires_in": 3600})
        me = _resp(200, {"name": "someone"})
        with TestClient(app) as client:
            with patch.object(app.state.oauth.http, "post", return_value=tok), patch.object(
                app.state.oauth.http, "request", return_value=me
            ):
                client.post("/oauth/sign-in", json={"refresh_token": "super-secret-ref"}, headers={"X-API-Key": "key"})
        with open(self.kwargs["store_path"], encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn("super-secret-ref", raw)


class BrowserFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(
            Settings(
                store_path=os.path.join(self.tmp.name, "s.json"),
                key_path=os.path.join(self.tmp.name, "k.key"),
                min_delay=0.0,
                client_id="",
                redirect_uri="https://auto-api-cfsw.onrender.com/oauth/callback",
            )
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_login_redirects_to_reddit_with_public_callback(self):
        with TestClient(self.app) as client:
            res = client.get("/oauth/login", follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        loc = res.headers["location"]
        self.assertTrue(loc.startswith("https://www.reddit.com/api/v1/authorize.compact?"))
        self.assertIn("redirect_uri=https%3A%2F%2Fauto-api-cfsw.onrender.com%2Foauth%2Fcallback", loc)
        self.assertIn("duration=permanent", loc)

    def test_callback_in_browser_returns_html_page(self):
        tok = _resp(
            200,
            {"access_token": "t", "refresh_token": "ref", "expires_in": 3600},
        )
        with TestClient(self.app) as client:
            start = client.get("/oauth/login", follow_redirects=False)
            state = start.headers["location"].split("state=")[1].split("&")[0]
            with patch.object(self.app.state.oauth.http, "post", side_effect=[tok]), patch.object(
                self.app.state.oauth.http, "request", return_value=_resp(200, {"name": "someone"})
            ):
                page = client.get(
                    f"/oauth/callback?state={state}&code=abc",
                    headers={"accept": "text/html"},
                )
        self.assertEqual(page.status_code, 200)
        self.assertIn("text/html", page.headers["content-type"])
        self.assertIn("Signed in", page.text)


if __name__ == "__main__":
    unittest.main()
