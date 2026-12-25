"""Thread-safe Reddit OAuth2 client supporting installed_client, refresh_token, authorization_code, and password grants."""
import base64
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlencode
import uuid

import requests

from app.clients.base import (
    RedditAuthenticatedReadMixin,
    build_submit_payload,
    extract_comment_result,
    extract_submit_result,
)
from app.config import Settings
from app.errors import (
    AuthenticationError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    ServiceUnavailableError,
    UpstreamError,
)
from app.http_client import RateLimitedSession, parse_retry_after
from app.normalizers import (
    extract_json_errors,
    validate_choice,
    validate_fullname,
    validate_subreddit,
    validate_username,
)

AUTHORIZE_URL = "https://www.reddit.com/api/v1/authorize"
TOKEN_URL = "https://www.reddit.com/api/v1/access_token"
OAUTH_BASE = "https://oauth.reddit.com"
DEFAULT_SCOPES = (
    "identity,read,vote,submit,edit,save,subscribe,privatemessages,history,mysubreddits"
)


class OAuthClient(RedditAuthenticatedReadMixin):
    """Official Reddit OAuth2 client (Infinity-For-Reddit & Patcheddit OAuth2 pattern)."""

    _source_name = "oauth"

    def __init__(self, settings: Settings):
        self.enabled = settings.oauth_has_app_auth
        self.client_id = settings.client_id
        self.username = settings.username
        self.password = settings.password
        self.refresh_token = settings.refresh_token
        self.redirect_uri = settings.redirect_uri
        self.can_write = settings.oauth_has_user_auth
        self.user_agent = settings.user_agent
        self.max_ratelimit_wait = settings.max_ratelimit_wait

        creds = f"{settings.client_id}:{settings.client_secret}".encode("utf-8")
        self._basic = base64.b64encode(creds).decode("ascii")
        self._device_id = str(uuid.uuid4())
        self._token: str | None = None
        self._expires_at = 0.0
        self._cached_username: str | None = settings.username or None
        self._token_lock = threading.Lock()
        self.http = RateLimitedSession(
            min_delay=0.0,
            timeout=15.0,
            max_retries=3,
            browser_mode=False,
            user_agent=settings.user_agent,
            proxy_url=settings.outbound_proxy or None,
        )

    def build_authorize_url(
        self,
        scope: str = DEFAULT_SCOPES,
        redirect_uri: str | None = None,
        state: str | None = None,
    ) -> dict[str, str]:
        if not self.enabled:
            raise ServiceUnavailableError("Configure REDDIT_CLIENT_ID to use OAuth2 authorization")
        oauth_state = state or secrets.token_urlsafe(16)
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "state": oauth_state,
            "redirect_uri": redirect_uri or self.redirect_uri,
            "duration": "permanent",
            "scope": scope,
        }
        return {
            "authorize_url": f"{AUTHORIZE_URL}?{urlencode(params)}",
            "state": oauth_state,
            "redirect_uri": params["redirect_uri"],
        }

    def exchange_code(self, code: str, redirect_uri: str | None = None) -> dict[str, Any]:
        """Exchange an OAuth2 authorization code for an access + refresh token."""
        if not self.enabled:
            raise ServiceUnavailableError("Configure REDDIT_CLIENT_ID to exchange OAuth2 codes")
        with self._token_lock:
            payload = self._post_token_grant({
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri or self.redirect_uri,
            })
            self._token = payload["access_token"]
            self._expires_at = time.time() + float(payload.get("expires_in", 3600))
            if payload.get("refresh_token"):
                self.refresh_token = payload["refresh_token"]
            self.can_write = True
            self._cached_username = None
            return {
                "ok": True,
                "expires_in": payload.get("expires_in", 3600),
                "scope": payload.get("scope"),
                "refresh_token": self.refresh_token,
            }

    def _token_valid(self) -> bool:
        return bool(self._token) and time.time() < (self._expires_at - 60)

    def _post_token_grant(self, data: dict[str, str]) -> dict[str, Any]:
        resp = self.http.post(
            TOKEN_URL,
            headers={
                "Authorization": f"Basic {self._basic}",
                "User-Agent": self.user_agent,
            },
            data=data,
        )
        if resp.status_code == 401:
            raise AuthenticationError("Reddit OAuth credentials rejected", upstream_status=401)
        if resp.status_code != 200:
            raise UpstreamError(
                f"Reddit OAuth token fetch failed ({resp.status_code}): {resp.text[:200]}",
                upstream_status=resp.status_code,
            )
        try:
            payload = resp.json()
        except ValueError as exc:
            raise UpstreamError("Reddit OAuth token endpoint returned non-JSON") from exc
        if "error" in payload or "access_token" not in payload:
            raise AuthenticationError(
                f"Reddit OAuth error: {payload.get('error', 'missing access_token')}"
            )
        return payload

    def _fetch_token(self, force: bool = False) -> str:
        with self._token_lock:
            if not force and self._token_valid():
                return self._token  # type: ignore[return-value]

            if self.refresh_token:
                data = {"grant_type": "refresh_token", "refresh_token": self.refresh_token}
            elif self.username and self.password:
                data = {
                    "grant_type": "password",
                    "username": self.username,
                    "password": self.password,
                }
            else:
                data = {
                    "grant_type": "https://oauth.reddit.com/grants/installed_client",
                    "device_id": self._device_id,
                }

            payload = self._post_token_grant(data)
            self._token = payload["access_token"]
            self._expires_at = time.time() + float(payload.get("expires_in", 3600))
            if payload.get("refresh_token"):
                self.refresh_token = payload["refresh_token"]
            return self._token

    def _respect_rate_limit(self, resp: requests.Response) -> None:
        remaining_raw = resp.headers.get("X-Ratelimit-Remaining")
        if remaining_raw is None:
            return
        try:
            remaining = float(remaining_raw)
        except ValueError:
            return
        if remaining >= 2:
            return
        reset = parse_retry_after(resp.headers.get("X-Ratelimit-Reset"), default=1.0, cap=600.0)
        if reset > self.max_ratelimit_wait:
            raise RateLimitError(
                f"Reddit OAuth rate limit nearly exhausted; reset in {reset:.1f}s",
                upstream_status=resp.status_code,
                retry_after=reset,
            )
        time.sleep(max(reset, 0.5))

    @staticmethod
    def _raise_for_response(resp: requests.Response) -> None:
        if 200 <= resp.status_code < 300:
            return
        snippet = resp.text[:200]
        if resp.status_code == 401:
            raise AuthenticationError("Reddit OAuth token rejected", upstream_status=401)
        if resp.status_code == 403:
            raise PermissionDeniedError(f"Reddit forbidden: {snippet}", upstream_status=403)
        if resp.status_code == 404:
            raise NotFoundError(f"Reddit resource not found: {snippet}", upstream_status=404)
        if resp.status_code == 429:
            raise RateLimitError(
                "Reddit rate limit exceeded",
                upstream_status=429,
                retry_after=parse_retry_after(resp.headers.get("Retry-After")),
            )
        raise UpstreamError(
            f"Reddit OAuth returned {resp.status_code}: {snippet}",
            upstream_status=resp.status_code,
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        if not self.enabled:
            raise ServiceUnavailableError("OAuth is not configured")

        token = self._fetch_token(force=False)
        url = path if path.startswith("http") else f"{OAUTH_BASE}{path}"
        resp = self.http.request(
            method,
            url,
            headers={"Authorization": f"Bearer {token}", "User-Agent": self.user_agent},
            **kwargs,
        )
        if resp.status_code == 401:
            token = self._fetch_token(force=True)
            resp = self.http.request(
                method,
                url,
                headers={"Authorization": f"Bearer {token}", "User-Agent": self.user_agent},
                **kwargs,
            )

        self._raise_for_response(resp)
        self._respect_rate_limit(resp)
        return resp

    def _request_json(self, method: str, path: str, **kwargs: Any) -> Any:
        resp = self._request(method, path, **kwargs)
        try:
            body = resp.json()
        except ValueError as exc:
            raise UpstreamError("Reddit returned invalid JSON") from exc
        errors = extract_json_errors(body)
        if errors:
            raise UpstreamError(f"Reddit rejected request: {errors}", upstream_status=resp.status_code)
        return body

    def _get_json_endpoint(self, path: str, params: dict[str, Any] | None = None) -> Any:
        merged = {**(params or {}), "raw_json": 1}
        return self._request_json("GET", path, params=merged)

    def _current_username(self) -> str:
        if not self._cached_username:
            name = self.me().get("name")
            if not name:
                raise UpstreamError("Reddit /api/v1/me missing username")
            self._cached_username = str(name)
        return self._cached_username

    def me(self) -> dict[str, Any]:
        self._check_write()
        body = self._request_json("GET", "/api/v1/me")
        if not isinstance(body, dict):
            raise UpstreamError("Reddit returned unexpected profile payload")
        if body.get("name"):
            self._cached_username = str(body["name"])
        return body

    # ---------- writes ----------

    def _check_write(self) -> None:
        if not self.can_write:
            raise ServiceUnavailableError(
                "OAuth writes require REDDIT_CLIENT_ID with REDDIT_REFRESH_TOKEN, "
                "script-app password credentials, or /oauth/exchange"
            )

    def vote(self, fullname: str, direction: int) -> None:
        self._check_write()
        fn = validate_fullname(fullname)
        self._request("POST", "/api/vote", data={"id": fn, "dir": direction, "rank": 10})

    def save(self, fullname: str) -> None:
        self._check_write()
        fn = validate_fullname(fullname)
        self._request("POST", "/api/save", data={"id": fn})

    def unsave(self, fullname: str) -> None:
        self._check_write()
        fn = validate_fullname(fullname)
        self._request("POST", "/api/unsave", data={"id": fn})

    def comment(self, parent_fullname: str, text: str) -> dict[str, Any]:
        self._check_write()
        parent = validate_fullname(parent_fullname)
        body = self._request_json(
            "POST",
            "/api/comment",
            data={"parent": parent, "text": text, "api_type": "json"},
        )
        return extract_comment_result(body)

    def submit(
        self,
        subreddit: str,
        title: str,
        text: str | None = None,
        url: str | None = None,
        nsfw: bool = False,
        spoiler: bool = False,
    ) -> dict[str, Any]:
        self._check_write()
        data = build_submit_payload(
            subreddit, title, text=text, url=url, nsfw=nsfw, spoiler=spoiler, bool_flag="true"
        )
        return extract_submit_result(self._request_json("POST", "/api/submit", data=data))

    def edit(self, fullname: str, text: str) -> None:
        self._check_write()
        fn = validate_fullname(fullname)
        self._request_json(
            "POST",
            "/api/editusertext",
            data={"thing_id": fn, "text": text, "api_type": "json"},
        )

    def delete(self, fullname: str) -> None:
        self._check_write()
        fn = validate_fullname(fullname)
        self._request("POST", "/api/del", data={"id": fn})

    def subscribe(self, subreddit: str, action: str = "sub") -> None:
        self._check_write()
        sr = validate_subreddit(subreddit)
        valid_action = validate_choice(action, ("sub", "unsub"), "action")
        self._request("POST", "/api/subscribe", data={"action": valid_action, "sr_name": sr})

    def send_message(self, to: str, subject: str, text: str) -> None:
        self._check_write()
        recipient = validate_username(to)
        self._request_json(
            "POST",
            "/api/compose",
            data={"to": recipient, "subject": subject, "text": text, "api_type": "json"},
        )
