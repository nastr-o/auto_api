"""Unit tests for SessionStore encryption, key separation, permissions, and TTL."""
import json
import os
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

from app.clients.reddit_session import RedditSession
from app.session_store import SessionStore


class SessionStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store_path = os.path.join(self.tmpdir.name, "sessions.json")
        self.key_path = os.path.join(self.tmpdir.name, "sessions.key")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_key_stored_separately_and_files_have_0600_perms(self):
        store = SessionStore(path=self.store_path, key_path=self.key_path)
        self.assertTrue(os.path.exists(self.store_path))
        self.assertTrue(os.path.exists(self.key_path))

        with open(self.store_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        self.assertNotIn("key", raw)
        self.assertEqual(raw, {"tokens": {}})

        self.assertEqual(stat.S_IMODE(os.stat(self.store_path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.key_path).st_mode), 0o600)
        self.assertIsNotNone(store.fernet)

    def test_arbitrary_master_key_derives_valid_fernet_key(self):
        store = SessionStore(
            path=self.store_path,
            key_path=self.key_path,
            master_key="render-generated-alphanumeric-secret",
        )
        sess = RedditSession("alice", "pw123", min_delay=0.0)
        token = store.mint(sess, password="pw123")
        store2 = SessionStore(
            path=self.store_path,
            key_path=self.key_path,
            master_key="render-generated-alphanumeric-secret",
        )
        with patch.object(
            RedditSession,
            "me",
            return_value={"name": "alice", "modhash": "uh_1234567890"},
        ):
            resolved = store2.resolve(token)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved.username, "alice")

    def test_mint_resolve_persist_dirty_check_and_revoke(self):
        store = SessionStore(path=self.store_path, key_path=self.key_path)
        sess = RedditSession("alice", "pw123", min_delay=0.0)
        sess.http.import_cookies([{"name": "reddit_session", "value": "cookie1", "domain": ".reddit.com"}])

        token = store.mint(sess, password="pw123")
        resolved = store.resolve(token)
        self.assertIs(resolved, sess)

        # Unchanged cookies should not flush to disk
        with patch.object(store, "_flush") as flush_mock:
            store.persist(token)
            flush_mock.assert_not_called()

        # Changing cookies should flush to disk
        sess.http.import_cookies([{"name": "reddit_session", "value": "cookie2", "domain": ".reddit.com"}])
        with patch.object(store, "_flush") as flush_mock:
            store.persist(token)
            flush_mock.assert_called_once()

        listed = store.list_sessions()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["username"], "alice")

        self.assertTrue(store.revoke(token))
        self.assertIsNone(store.resolve(token))
        self.assertFalse(store.revoke(token))

    def test_ttl_expiration_and_cookie_rebuild(self):
        store = SessionStore(path=self.store_path, key_path=self.key_path, ttl_seconds=60)
        sess = RedditSession("bob", "secret", min_delay=0.0)
        sess.http.import_cookies([{"name": "reddit_session", "value": "valid", "domain": ".reddit.com"}])
        token = store.mint(sess, password="secret")

        # Simulate server restart by clearing live cache
        store2 = SessionStore(
            path=self.store_path,
            key_path=self.key_path,
            ttl_seconds=60,
            user_agent="web:custom-agent:v1.0 (by /u/tester)",
            proxy_url="http://127.0.0.1:8888",
        )
        with patch.object(
            RedditSession,
            "me",
            return_value={"name": "bob", "modhash": "uh_restored123"},
        ), patch.object(RedditSession, "login") as login_mock:
            rebuilt = store2.resolve(token)
            self.assertIsNotNone(rebuilt)
            login_mock.assert_not_called()
            self.assertEqual(rebuilt.modhash, "uh_restored123")
            self.assertEqual(rebuilt.user_agent, "web:custom-agent:v1.0 (by /u/tester)")
            self.assertEqual(rebuilt.http.session.proxies.get("https"), "http://127.0.0.1:8888")
            self.assertTrue(rebuilt.http.has_cookie("reddit_session"))

        # Force expiration of multiple tokens and ensure single flush
        sess2 = RedditSession("carol", "pw", min_delay=0.0)
        tok2 = store2.mint(sess2, password="pw")
        store2.data["tokens"][token]["expires_at"] = time.time() - 1
        store2.data["tokens"][tok2]["expires_at"] = time.time() - 1
        with patch.object(store2, "_flush") as flush_mock:
            remaining = store2.list_sessions()
            self.assertEqual(remaining, [])
            flush_mock.assert_called_once()
        self.assertIsNone(store2.resolve(token))


if __name__ == "__main__":
    unittest.main()
