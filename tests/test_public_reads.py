"""Public-read tests: frontpage/user lookup work anonymously (Infinity/Patcheddit parity)."""
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.main import create_app
from app.config import Settings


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


class PublicReadTests(unittest.TestCase):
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
            )
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_frontpage_is_readable_without_an_account(self):
        tok = _resp(200, {"access_token": "t", "expires_in": 3600})
        listing = _resp(200, {"data": {"after": None, "children": []}})
        with TestClient(self.app) as client, patch.object(
            self.app.state.oauth.http, "post", return_value=tok
        ), patch.object(self.app.state.oauth.http, "request", return_value=listing):
            res = client.get("/frontpage?limit=1")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["items"], [])

    def test_user_about_is_readable_without_an_account(self):
        tok = _resp(200, {"access_token": "t", "expires_in": 3600})
        about = _resp(200, {"kind": "t2", "data": {"name": "spez"}})
        with TestClient(self.app) as client, patch.object(
            self.app.state.oauth.http, "post", return_value=tok
        ), patch.object(self.app.state.oauth.http, "request", return_value=about):
            res = client.get("/user/spez/about")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["name"], "spez")

    def test_oauth_block_attempts_scrape_fallback_for_frontpage(self):
        tok = _resp(200, {"access_token": "t", "expires_in": 3600})
        blocked = _resp(403, text="<html>blocked</html>", headers={"Content-Type": "text/html"})
        fallback = _resp(200, {"data": {"after": None, "children": []}})
        with TestClient(self.app) as client, patch.object(
            self.app.state.oauth.http, "post", return_value=tok
        ), patch.object(self.app.state.oauth.http, "request", side_effect=[blocked, fallback]), patch(
            "app.http_client.RateLimitedSession.get", return_value=fallback
        ) as scrape_get:
            res = client.get("/frontpage?limit=1")
        self.assertEqual(res.status_code, 200)
        # old.reddit.com/r/popular is what a signed-out Reddit app shows.
        self.assertIn("/r/popular/hot", scrape_get.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
