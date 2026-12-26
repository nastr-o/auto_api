"""Encrypted, atomic session store mapping opaque bearer tokens to Reddit sessions."""
import base64
import hashlib
import json
import os
import secrets
import tempfile
import threading
import time
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from app.clients.reddit_session import RedditSession
from app.errors import AuthenticationError


def _coerce_fernet(raw_key: str) -> Fernet:
    """Use a valid Fernet base64 key directly, or derive one from an arbitrary secret."""
    key_bytes = raw_key.strip().encode("utf-8")
    try:
        return Fernet(key_bytes)
    except ValueError:
        derived = base64.urlsafe_b64encode(
            hashlib.sha256(b"reddit-api-session-key:" + key_bytes).digest()
        )
        return Fernet(derived)


def _atomic_write_text(path: str, content: str, mode: int = 0o600) -> None:
    """Write content atomically via temp file + fsync + os.replace with restricted perms."""
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", dir=parent)
    try:
        os.chmod(tmp_path, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


class SessionStore:
    """Stores encrypted session records separately from the Fernet key."""

    def __init__(
        self,
        path: str,
        key_path: str,
        master_key: str = "",
        ttl_seconds: int = 30 * 24 * 3600,
        user_agent: str | None = None,
        proxy_url: str | None = None,
    ):
        self.path = path
        self.key_path = key_path
        self.ttl_seconds = ttl_seconds
        self.user_agent = user_agent
        self.proxy_url = proxy_url
        self._lock = threading.RLock()
        self._live: dict[str, RedditSession] = {}
        self._saved_digests: dict[str, str] = {}

        key = self._load_or_create_key(master_key)
        self.fernet = _coerce_fernet(key)
        self.data: dict[str, Any] = self._load_store()

    def _load_or_create_key(self, master_key: str) -> str:
        if master_key:
            return master_key.strip()
        if os.path.exists(self.key_path):
            with open(self.key_path, "r", encoding="utf-8") as f:
                existing = f.read().strip()
            if existing:
                return existing
        generated = Fernet.generate_key().decode("utf-8")
        _atomic_write_text(self.key_path, generated + "\n", mode=0o600)
        return generated

    def _load_store(self) -> dict[str, Any]:
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                loaded.pop("key", None)  # Never keep master key inside store file
                loaded.setdefault("tokens", {})
                return loaded
        initial = {"tokens": {}}
        _atomic_write_text(self.path, json.dumps(initial, indent=2), mode=0o600)
        return initial

    def _flush(self) -> None:
        _atomic_write_text(self.path, json.dumps(self.data, indent=2), mode=0o600)

    def _is_expired(self, rec: dict[str, Any], now: float) -> bool:
        expires_at = rec.get("expires_at")
        return expires_at is not None and now >= float(expires_at)

    def mint(
        self,
        session: RedditSession,
        password: str = "",
        totp_secret: str | None = None,
    ) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        digest = session.http.cookie_digest()
        rec = {
            "username": session.username,
            "password": self._enc(password) if password else None,
            "totp_secret": self._enc(totp_secret) if totp_secret else None,
            "min_delay": session.http.min_delay,
            "created_at": now,
            "last_used": now,
            "expires_at": now + self.ttl_seconds if self.ttl_seconds > 0 else None,
            "cookies": self._enc(json.dumps(session.http.export_cookies())),
        }
        with self._lock:
            self._live[token] = session
            self._saved_digests[token] = digest
            self.data["tokens"][token] = rec
            self._flush()
        return token

    def resolve(self, token: str) -> RedditSession | None:
        now = time.time()
        with self._lock:
            rec = self.data["tokens"].get(token)
            if not rec:
                return None
            if self._is_expired(rec, now):
                self._evict_locked(token)
                return None
            session = self._live.get(token)
            if session is None:
                session = self._rebuild(rec)
                self._live[token] = session
                self._saved_digests[token] = session.http.cookie_digest()
            rec["last_used"] = now
            return session

    def persist(self, token: str) -> None:
        """Persist cookies only when they have actually changed."""
        with self._lock:
            session = self._live.get(token)
            rec = self.data["tokens"].get(token)
            if not session or not rec:
                return
            digest = session.http.cookie_digest()
            if self._saved_digests.get(token) == digest:
                return
            rec["cookies"] = self._enc(json.dumps(session.http.export_cookies()))
            self._saved_digests[token] = digest
            self._flush()

    # ----- persistent Reddit OAuth account (survives Render restarts) -----

    def save_account(self, refresh_token: str, username: str = "") -> None:
        """Encrypt and persist the signed-in Reddit account refresh token."""
        with self._lock:
            self.data["account"] = {
                "username": username,
                "refresh_token": self._enc(refresh_token),
                "saved_at": time.time(),
            }
            self._flush()

    def load_account(self) -> tuple[str, str]:
        """Return ``(refresh_token, username)`` for a previously saved account, if any."""
        with self._lock:
            rec = self.data.get("account")
            if not isinstance(rec, dict) or not rec.get("refresh_token"):
                return "", ""
            try:
                return self._dec(rec["refresh_token"]), rec.get("username") or ""
            except Exception:
                return "", ""

    def forget_account(self) -> None:
        with self._lock:
            if self.data.pop("account", None) is not None:
                self._flush()

    def revoke(self, token: str) -> bool:
        with self._lock:
            existed = token in self.data["tokens"] or token in self._live
            if existed:
                self._evict_locked(token)
            return existed

    def list_sessions(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            expired = [t for t, r in self.data["tokens"].items() if self._is_expired(r, now)]
            if expired:
                for token in expired:
                    self._live.pop(token, None)
                    self._saved_digests.pop(token, None)
                    self.data["tokens"].pop(token, None)
                self._flush()
            return [
                {
                    "token_prefix": t[:8] + "...",
                    "username": r["username"],
                    "created_at": r["created_at"],
                    "last_used": r["last_used"],
                    "expires_at": r.get("expires_at"),
                }
                for t, r in self.data["tokens"].items()
            ]

    def _evict_locked(self, token: str) -> None:
        self._live.pop(token, None)
        self._saved_digests.pop(token, None)
        self.data["tokens"].pop(token, None)
        self._flush()

    def _rebuild(self, rec: dict[str, Any]) -> RedditSession:
        try:
            password = self._dec(rec["password"]) if rec.get("password") else ""
            totp_secret = self._dec(rec["totp_secret"]) if rec.get("totp_secret") else None
            raw_cookies = self._dec(rec["cookies"]) if rec.get("cookies") else "[]"
        except InvalidToken as exc:
            raise AuthenticationError("Stored session could not be decrypted") from exc

        session = RedditSession(
            username=rec["username"],
            password=password,
            min_delay=float(rec.get("min_delay", 1.0)),
            totp_secret=totp_secret,
            user_agent=self.user_agent,
            proxy_url=self.proxy_url,
        )
        try:
            cookies = json.loads(raw_cookies)
            if isinstance(cookies, list):
                session.http.import_cookies(cookies)
        except Exception:
            session.http.clear_cookies()

        if not session.logged_in():
            session.login()
        elif not session.modhash and not session.has_token_v2():
            session.refresh_modhash()
        return session

    def _enc(self, value: str) -> str:
        return self.fernet.encrypt(value.encode("utf-8")).decode("utf-8")

    def _dec(self, value: str) -> str:
        return self.fernet.decrypt(value.encode("utf-8")).decode("utf-8")
