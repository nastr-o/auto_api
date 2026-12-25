"""Tests for the Patcheddit RedReader default client and account sign-in."""
import base64
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.clients.oauth import (
    INSTALLED_CLIENT_GRANT,
    OAuthClient,
    REDREADER_CLIENT_ID,
    REDREADER_USER_AGENT,
)
from app.config import Settings
from app.errors import ValidationError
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


def _tok(token="t"):
    return _resp(200, {"access_token": token, "expires_in": 3600})


class DefaultClientTests(unittest.TestCase):
    def test_empty_client_id_uses_patcheddit_redreader_client(self):
        client = OAuthClient(Settings(client_id="", oauth_grant="auto"))
        self.assertTrue(client.enabled)
        self.assertTrue(client.using_default_client)
        self.assertEqual(client.client_id, REDREADER_CLIENT_ID)
        self.assertEqual(client.redirect_uri, "redreader://rr_oauth_redir")
        self.assertEqual(client.user_agent, REDREADER_USER_AGENT)
        self.assertEqual(client.grant_kind, "installed_client")
        self.assertFalse(client.has_account())

    def test_explicit_client_id_and_ua_win(self):
        client = OAuthClient(
            Settings(
                client_id="my-id",
                user_agent="web:auto-api:v2.0 (by /u/me)",
                redirect_uri="infinity://localhost",
            )
        )
        self.assertFalse(client.using_default_client)
        self.assertEqual(client.client_id, "my-id")
        self.assertEqual(client.user_agent, "web:auto-api:v2.0 (by /u/me)")
        self.assertEqual(client.redirect_uri, "infinity://localhost")

    def test_script_app_never_borrows_the_installed_client(self):
        client = OAuthClient(Settings(client_id="", username="bot", password="pw"))
        self.assertFalse(client.enabled)
        self.assertIsNone(client.grant_kind)

    def test_anonymous_token_uses_redreader_basic_auth(self):
        client = OAuthClient(Settings(client_id=""))
        listing = _resp(200, {"data": {"after": None, "children": []}})
        with patch.object(client.http, "post", return_value=_tok()) as post_mock, patch.object(
            client.http, "request", return_value=listing
        ):
            client.list_posts("python")
        expected = "Basic " + base64.b64encode(f"{REDREADER_CLIENT_ID}:".encode()).decode()
        self.assertEqual(post_mock.call_args.kwargs["headers"]["Authorization"], expected)
        self.assertEqual(post_mock.call_args.kwargs["data"]["grant_type"], INSTALLED_CLIENT_GRANT)
        self.assertEqual(post_mock.call_args.kwargs["headers"]["User-Agent"], REDREADER_USER_AGENT)


class SignInTests(unittest.TestCase):
    def _client(self):
        return OAuthClient(Settings(client_id="", oauth_grant="auto"))

    def test_sign_in_switches_to_the_account(self):
        client = self._client()
        tokens = [_tok("account"), _tok("account")]
        me = _resp(200, {"name": "someone"})
        with patch.object(client.http, "post", side_effect=tokens), patch.object(
            client.http, "request", return_value=me
        ):
            result = client.sign_in("ref-token")
        self.assertEqual(result["account"], "someone")
        self.assertEqual(result["grant"], "code_refresh")
        self.assertTrue(client.has_account())
        self.assertTrue(client.can_write)

    def test_sign_in_rejects_empty_and_bad_tokens(self):
        client = self._client()
        with self.assertRaises(ValidationError):
            client.sign_in("   ")
        bad = _resp(400, {"error": "invalid_grant"}, text='{"error":"invalid_grant"}')
        with patch.object(client.http, "post", return_value=bad):
            from app.errors import AuthenticationError

            with self.assertRaises(AuthenticationError):
                client.sign_in("access=forged-access-token")
        # The forged handoff must not be left attached to the client.
        self.assertEqual(client.refresh_token, "")
        self.assertFalse(client.has_account())

    def test_signed_in_client_votes_and_replies_as_the_user(self):
        client = self._client()
        body = _resp(
            200,
            {
                "json": {
                    "errors": [],
                    "data": {
                        "things": [
                            {"kind": "t1", "data": {"id": "c9", "name": "t1_c9", "permalink": "/r/x/c/c9"}}
                        ]
                    },
                }
            },
        )
        with patch.object(client.http, "post", side_effect=[_tok("account"), _tok("account")]), patch.object(
            client.http, "request", return_value=body
        ):
            client.sign_in("ref-token")
        vote_ok = _resp(200, {"json": {"errors": []}})
        created = _resp(
            200,
            {"json": {"errors": [], "data": {"things": [{"kind": "t1", "data": {"id": "c9", "name": "t1_c9"}}]}}},
        )
        with patch.object(client.http, "post", return_value=vote_ok) as post_mock, patch.object(
            client.http, "request", side_effect=[vote_ok, vote_ok, vote_ok, created]
        ) as req_mock:
            client.vote("t1_c1", -1)
            client.vote("t1_c1", 1)
            client.vote("t1_c1", 0)
            reply = client.comment("t1_c1", "hi")
        self.assertEqual(reply["fullname"], "t1_c9")
        dirs = [c.kwargs["data"]["dir"] for c in req_mock.call_args_list[:3]]
        self.assertEqual(dirs, [-1, 1, 0])
        comment_call = req_mock.call_args_list[3]
        self.assertTrue(comment_call.args[1].endswith("/api/comment"))
        self.assertEqual(comment_call.kwargs["data"]["parent"], "t1_c1")
        self.assertEqual(comment_call.kwargs["data"]["text"], "hi")
        self.assertEqual(post_mock.call_count, 0)


class SignInRouteTests(unittest.TestCase):
    def setUp(self):
        import os
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(
            Settings(
                store_path=os.path.join(self.tmp.name, "s.json"),
                key_path=os.path.join(self.tmp.name, "k.key"),
                min_delay=0.0,
                client_id="",
                api_key="key",
            )
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_health_reports_default_client_grant(self):
        with TestClient(self.app) as client:
            body = client.get("/health").json()
        self.assertTrue(body["oauth_reads"])
        self.assertEqual(body["oauth_grant"], "installed_client")

    def test_sign_in_requires_api_key_and_attaches_account(self):
        me = _resp(200, {"name": "someone"})
        with TestClient(self.app) as client:
            no_key = client.post("/oauth/sign-in", json={"refresh_token": "ref"})
            self.assertEqual(no_key.status_code, 401)
            with patch.object(self.app.state.oauth.http, "post", side_effect=[_tok(), _tok()]), patch.object(
                self.app.state.oauth.http, "request", return_value=me
            ):
                ok = client.post(
                    "/oauth/sign-in",
                    json={"refresh_token": "ref"},
                    headers={"X-API-Key": "key"},
                )
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["account"], "someone")
        self.assertTrue(self.app.state.oauth.has_account())


if __name__ == "__main__":
    unittest.main()
