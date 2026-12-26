"""OAuth client that persists a runtime sign-in so Render restarts keep the account.

``OAuthClient`` reads ``REDDIT_REFRESH_TOKEN`` from the environment. That is great until you sign
in through the browser / ``POST /oauth/sign-in`` after deploy: the token would live only in memory
and the next free-plan restart would drop back to anonymous reads. ``PersistentOAuthClient``
encrypts a runtime sign-in in the session store (``data/sessions.json`` under ``MASTER_KEY``) and
restores it on boot, so votes/replies keep working without a redeploy.
"""
from typing import Any

from app.clients.oauth import OAuthClient
from app.config import Settings
from app.session_store import SessionStore


class PersistentOAuthClient(OAuthClient):
    def __init__(self, settings: Settings, store: SessionStore):
        super().__init__(settings)
        self._store = store
        # An explicit REDDIT_REFRESH_TOKEN always wins over a stored one.
        if not self.refresh_token and self.enabled:
            saved_token, saved_user = store.load_account()
            if saved_token:
                self.refresh_token = saved_token
                self._cached_username = saved_user or None
                self._refresh_can_write()

    def _on_account_changed(self, refresh_token: str, username: str) -> None:
        if refresh_token:
            self._store.save_account(refresh_token, username or (self._cached_username or ""))

    def sign_in(self, refresh_token: str, persist: bool = True) -> dict[str, Any]:
        return super().sign_in(refresh_token, persist=persist)

    def sign_out(self) -> dict[str, Any]:
        """Forget the account in memory and on disk; reads continue anonymously."""
        self.refresh_token = ""
        self._token = None
        self._expires_at = 0.0
        self._code_access_token = False
        self._cached_username = None
        self._refresh_can_write()
        self._store.forget_account()
        return {"ok": True, "grant": self.grant_kind}

    def exchange_code(self, code: str, redirect_uri: str | None = None) -> dict[str, Any]:
        result = super().exchange_code(code, redirect_uri=redirect_uri)
        if self.refresh_token:
            self._on_account_changed(self.refresh_token, "")
        return result
