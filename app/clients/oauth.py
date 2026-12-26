"""Thread-safe Reddit OAuth2 client supporting the Infinity-For-Reddit and Patcheddit/RedReader patterns.

Grant matrix (first configured grant wins, mirroring how a Patcheddit-patched Infinity constructs
its session):

* ``installed_client``  - anonymous, exactly like Infinity's ``AnonymousAccessTokenInterceptor``:
  Basic auth of ``client_id:`` (empty secret) and ``device_id=DO_NOT_TRACK_THIS_DEVICE``.
* ``code_refresh``      - Infinity's persisted ``refresh_token`` grant.
* ``password``          - script-app password grant.
* ``code``              - authorization code redeemed through ``/oauth/exchange`` / ``/oauth/callback``.

Every request carries the ``raw_json=1`` parameter Infinity always sends, and every read goes
through the Patcheddit response shims (HTML-403 route blocks, ``/api/info`` focused lookups,
``/api/morechildren`` focused fallback, ``/r/all`` ``.json`` rewriting).
"""
import base64
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import quote, urlencode

import requests

from app.clients.base import (
    RedditAuthenticatedReadMixin,
    build_submit_payload,
    extract_comment_result,
    extract_submit_result,
    infinity_listing_params,
)
from app.config import Settings
from app.errors import (
    AuthenticationError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    RedditAPIError,
    RedditRouteBlockedError,
    RedditUnavailableError,
    ServiceUnavailableError,
    UpstreamError,
    ValidationError,
)
from app.http_client import RateLimitedSession, parse_retry_after
from app.normalizers import (
    COMMENT_SORTS,
    extract_json_errors,
    is_reddit_blocked_body,
    is_reddit_route_block,
    is_reddit_security_block_html,
    is_reddit_unavailable_body,
    validate_choice,
    validate_fullname,
    validate_post_id,
    validate_redirect_uri,
    validate_subreddit,
    validate_user_agent,
    validate_username,
)

# Infinity's URLs (ml.docilealligator.infinityforreddit.utils.APIUtils).
AUTHORIZE_URL = "https://www.reddit.com/api/v1/authorize.compact"
TOKEN_URL = "https://www.reddit.com/api/v1/access_token"
OAUTH_BASE = "https://oauth.reddit.com"

# The exact scope string Infinity stores in SharedPreferences (requested on consent).
INFINITY_SCOPES = (
    "identity edit flair history modconfig modflair modlog modposts modwiki mysubreddits "
    "privatemessages read report save submit subscribe vote wikiedit wikiread creddits "
    "modcontributors modmail modothers livemanage account modself"
)
# Backwards-compatible alias.
DEFAULT_SCOPES = INFINITY_SCOPES

INSTALLED_CLIENT_GRANT = "https://oauth.reddit.com/grants/installed_client"
INSTALLED_CLIENT_DEVICE_ID = "DO_NOT_TRACK_THIS_DEVICE"

# Preference order: a saved Infinity/Patcheddit session wins over anonymous reads, and only an
# explicit authorization-code exchange outranks it. This mirrors how a patched Infinity signs in
# (refresh token first) and how it falls back to installed_client when signed out.
GRANT_PREFERENCE = ("code", "code_refresh", "password", "installed_client")

# Reddit hard rate limit is 600 requests / 10 minutes per OAuth client_id.
_OAUTH_RATE_WINDOW = 600.0
_OAUTH_RATE_BUDGET = 600
_OAUTH_RATE_SAFETY = 90


class _ClientIdRateWindow:
    """Per-client-ID OAuth request budget shared by every OAuthClient instance in this process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._starts: dict[str, list[float]] = {}

    def _prune(self, key: str, now: float) -> list[float]:
        starts = self._starts.setdefault(key, [])
        cutoff = now - _OAUTH_RATE_WINDOW
        if starts and starts[0] < cutoff:
            starts[:] = [ts for ts in starts if ts >= cutoff]
        return starts

    def try_acquire(self, key: str) -> float | None:
        """Reserve a slot; returns None when allowed or the seconds to wait."""
        if not key:
            return None
        now = time.monotonic()
        with self._lock:
            starts = self._prune(key, now)
            if len(starts) < _OAUTH_RATE_BUDGET:
                starts.append(now)
                return None
            wait = (starts[0] + _OAUTH_RATE_WINDOW) - now
            if len(starts) > _OAUTH_RATE_BUDGET + _OAUTH_RATE_SAFETY:
                raise RateLimitError(
                    f"Reddit OAuth client_id budget exhausted; retry in {max(wait, 1.0):.0f}s",
                    retry_after=max(wait, 1.0),
                )
            return max(wait, 0.5)


CLIENT_ID_RATE_WINDOW = _ClientIdRateWindow()

# Patcheddit's default third-party client (SpoofClientPatch RedReader 1.27). Patched apps ship this
# as an installed app with an empty secret, so it needs no user setup and can still read Reddit and,
# once signed in, act on the account (vote/comment/save) on that account's own permission.
REDREADER_CLIENT_ID = "yH0aTnJEt6qUgGn835B4vg"
REDREADER_REDIRECT_URI = "redreader://rr_oauth_redir"
REDREADER_USER_AGENT = "org.quantumbadger.redreader/1.27"
# Reddit's documented User-Agent grammar; the RedReader UA is not in it but Reddit accepts it for
# that client, so it bypasses validate_user_agent.
_DEFAULT_USER_AGENTS = frozenset({"", "web:auto-api:v2.0 (by /u/auto-api)"})


def _client_identity(settings: Settings) -> tuple[str, str, str]:
    """``(client_id, client_secret, redirect_uri)`` for the configured Reddit client.

    An explicit ``REDDIT_CLIENT_ID`` always wins. With none configured (and no script-app
    username/password), fall back to Patcheddit's RedReader 1.27 default client so the gateway
    works like a patched third-party app out of the box, including signed-in writes.
    """
    client_id = (settings.client_id or "").strip()
    if client_id:
        return client_id, (settings.client_secret or "").strip(), settings.redirect_uri
    script_app = bool(settings.username and settings.password)
    if script_app:
        # A script app needs its own client id; RedReader's is an installed app.
        return "", "", settings.redirect_uri
    default_redirects = {
        "",
        "http://localhost:8080/oauth/callback",
        "https://localhost:8080/oauth/callback",
    }
    redirect = "" if settings.redirect_uri in default_redirects else settings.redirect_uri
    return REDREADER_CLIENT_ID, "", (redirect or REDREADER_REDIRECT_URI)


def _basic_auth(client_id: str, client_secret: str, *, installed: bool) -> str:
    """Infinity sends Basic base64("client_id:"); script apps include the secret."""
    secret = "" if installed else (client_secret or "")
    return "Basic " + base64.b64encode(f"{client_id}:{secret}".encode("utf-8")).decode("ascii")


class OAuthClient(RedditAuthenticatedReadMixin):
    """Official Reddit OAuth2 client (Infinity-For-Reddit flow + Patcheddit response shims)."""

    _source_name = "oauth"

    def __init__(self, settings: Settings):
        self.client_id, self.client_secret, self.redirect_uri = _client_identity(settings)
        self.using_default_client = self.client_id == REDREADER_CLIENT_ID and not settings.client_id
        self.enabled = bool(self.client_id)
        self.username = settings.username
        self.password = settings.password
        self.refresh_token = settings.refresh_token
        raw_ua = (settings.user_agent or "").strip()
        if self.using_default_client and raw_ua in _DEFAULT_USER_AGENTS:
            # Patcheddit pairs the RedReader client with its own User-Agent.
            raw_ua = REDREADER_USER_AGENT
        self.user_agent = validate_user_agent(raw_ua) if raw_ua else raw_ua
        self.max_ratelimit_wait = settings.max_ratelimit_wait
        self.grant_override = self._normalize_grant(settings.oauth_grant)

        # Infinity always requests these on top of the route-specific parameters.
        self.base_params: dict[str, Any] = dict(infinity_listing_params())
        if settings.oauth_always_show_media:
            self.base_params["always_show_media"] = 1
        if settings.oauth_sr_detail:
            self.base_params["sr_detail"] = 1

        # Infinity's anonymous transport authenticates with an empty secret, even when the
        # server also holds a user refresh token.
        self._device_id = settings.oauth_device_id or INSTALLED_CLIENT_DEVICE_ID
        self._token: str | None = None
        self._code_access_token = False
        self._expires_at = 0.0
        # Assign after the flags above: the writer recomputes can_write from them.
        self._installed_basic = _basic_auth(
            self.client_id, self.client_secret, installed=True
        )
        self._script_basic = _basic_auth(
            self.client_id, self.client_secret, installed=False
        )
        self.can_write = self._refresh_token_writable()
        self._cached_username: str | None = settings.username or None
        self._token_lock = threading.RLock()
        self._comment_context: dict[str, str] = {}
        self._post_ids: set[str] = set()
        self._rate_key = self.client_id.lower()
        self.http = RateLimitedSession(
            min_delay=0.0,
            timeout=15.0,
            max_retries=3,
            browser_mode=False,
            user_agent=settings.user_agent,
            proxy_url=settings.outbound_proxy or None,
        )

    # ---------- grants ----------

    @staticmethod
    def _normalize_grant(value: str | None) -> str:
        """``auto`` (Infinity default), ``user`` (refresh token only) or ``installed`` (anonymous)."""
        mode = (value or "").strip().lower()
        return mode if mode in ("auto", "user", "installed") else "auto"

    @property
    def grant_kind(self) -> str | None:
        """Which grant the server should use right now (first configured wins)."""
        installed = self.enabled and self.grant_override != "user"
        user_grant = self.enabled and self.grant_override != "installed"
        configured = {
            "installed_client": installed,
            "code_refresh": bool(user_grant and self.refresh_token),
            "password": bool(
                user_grant and self.username and self.password and self.client_secret
            ),
            "code": self._code_access_token,
        }
        for kind in GRANT_PREFERENCE:
            if configured.get(kind):
                return kind
        return None

    def allowed_grants(self) -> set[str]:
        """Grants this deployment permits (``REDDIT_OAUTH_GRANT`` = auto|user|installed)."""
        return {g for g in GRANT_PREFERENCE if g in self._configured_grants()}

    def _configured_grants(self) -> set[str]:
        if self.grant_override == "installed":
            return {"installed_client"} if self.enabled else set()
        grants: set[str] = set()
        if self.enabled:
            grants.add("installed_client")
            if self.refresh_token:
                grants.add("code_refresh")
            if self.username and self.password and self.client_secret:
                grants.add("password")
        if self._code_access_token:
            grants.add("code")
        return grants

    def _refresh_token_writable(self) -> bool:
        """True when the configured grant can act on behalf of a Reddit account."""
        return bool(
            self.refresh_token
            or (self.username and self.password and self.client_secret)
            or self._code_access_token
        )

    def _refresh_can_write(self) -> None:
        """Writes use a logged-in grant, exactly like an Infinity account session."""
        self.can_write = self._refresh_token_writable()

    def sign_in(self, refresh_token: str, persist: bool = False) -> dict[str, Any]:
        """Attach a Reddit account to this gateway, exactly like signing into a patched Infinity.

        Accepts either a refresh token, or a "code=..." / "access=..." handoff from the mobile
        app (Infinity deep-links ``infinity://localhost?code=...`` / ``?access_token=...``). The
        account then drives every read and write (vote, reply, save, ...) from this process.
        """
        if not self.enabled:
            raise ServiceUnavailableError("OAuth is not configured")
        value = (refresh_token or "").strip()
        if not value:
            raise ValidationError("A Reddit refresh token (or code=/access= value) is required")

        supplied_code: str | None = None
        supplied_access: str | None = None
        for prefix in ("code=", "access_token=", "access="):
            if value.startswith(prefix):
                supplied = value.split("=", 1)[1]
                if prefix.startswith("code"):
                    supplied_code = supplied
                else:
                    supplied_access = supplied
                value = supplied
                break

        with self._token_lock:
            if supplied_code:
                result = self.exchange_code(supplied_code)
                # The code exchange always ends with a refresh token; persist it too.
                if persist and self.refresh_token:
                    self._on_account_changed(self.refresh_token, "")
            else:
                previous = (self.refresh_token, self._token, self._expires_at, self._code_access_token)
                self.refresh_token = value
                self._token = value if supplied_access else None
                self._expires_at = 0.0  # re-check (or re-issue) on the next authenticated call
                self._code_access_token = False
                self._cached_username = None
                self._refresh_can_write()
                try:
                    # Validate immediately so a bad token is rejected here, not on first read.
                    # The refresh token itself is the proof; only touch the network for access=
                    # handoffs, where a fresh access token must be re-issued before use.
                    if supplied_access:
                        self._token = None
                    self._fetch_token(force=True)
                except RedditAPIError:
                    self.refresh_token, self._token, self._expires_at, self._code_access_token = previous
                    self._cached_username = None
                    self._refresh_can_write()
                    raise
                if persist:
                    self._on_account_changed(self.refresh_token, "")
                result = {"ok": True, "scope": None, "refresh_token": self.refresh_token}
            self._refresh_can_write()
        try:
            me = self.me()
        except RedditAPIError:
            me = None
        if persist and me and me.get("name"):
            # Record the username alongside the encrypted token.
            self._on_account_changed(self.refresh_token, str(me.get("name")))
        return {**result, "grant": self.grant_kind, "account": me and me.get("name")}

    def _on_account_changed(self, refresh_token: str, username: str) -> None:
        """Hook: inactive here; the app-level wrapper persists the token across restarts."""
        return None

    def has_account(self) -> bool:
        """True when a signed-in (refresh-token/code) session exists; anonymous otherwise."""
        if self.refresh_token or self._code_access_token:
            return True
        return bool(self.username and self.password and self.client_secret)

    def build_authorize_url(
        self,
        scope: str = DEFAULT_SCOPES,
        redirect_uri: str | None = None,
        state: str | None = None,
    ) -> dict[str, str]:
        if not self.enabled:
            raise ServiceUnavailableError("Configure REDDIT_CLIENT_ID to use OAuth2 authorization")
        oauth_state = state or secrets.token_urlsafe(16)
        target_redirect = validate_redirect_uri(redirect_uri or self.redirect_uri)
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "state": oauth_state,
            "redirect_uri": target_redirect,
            "duration": "permanent",
            "scope": scope,
        }
        return {
            "authorize_url": f"{AUTHORIZE_URL}?{urlencode(params)}",
            "state": oauth_state,
            "redirect_uri": target_redirect,
        }

    def exchange_code(self, code: str, redirect_uri: str | None = None) -> dict[str, Any]:
        """Exchange an OAuth2 authorization code for an access + refresh token."""
        if not self.enabled:
            raise ServiceUnavailableError("Configure REDDIT_CLIENT_ID to exchange OAuth2 codes")
        target_redirect = validate_redirect_uri(redirect_uri or self.redirect_uri)
        with self._token_lock:
            payload = self._post_token_grant(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": target_redirect,
                },
                basic=self._script_basic,
            )
            self._token = payload["access_token"]
            self._expires_at = time.time() + float(payload.get("expires_in", 3600))
            self._code_access_token = True
            if payload.get("refresh_token"):
                self.refresh_token = payload["refresh_token"]
            self._cached_username = None
            self._refresh_can_write()
            return {
                "ok": True,
                "expires_in": payload.get("expires_in", 3600),
                "scope": payload.get("scope"),
                "refresh_token": self.refresh_token,
            }

    def _token_valid(self) -> bool:
        return bool(self._token) and time.time() < (self._expires_at - 60)

    def _post_token_grant(self, data: dict[str, str], *, basic: str | None = None) -> dict[str, Any]:
        resp = self.http.post(
            TOKEN_URL,
            headers={
                "Authorization": basic or self._installed_basic,
                "User-Agent": self.user_agent,
            },
            data=data,
        )
        if resp.status_code == 401:
            raise AuthenticationError("Reddit OAuth credentials rejected", upstream_status=401)
        if resp.status_code == 403:
            if is_reddit_security_block_html(resp.text):
                raise PermissionDeniedError(
                    "Reddit blocked the OAuth token request (check User-Agent or outbound IP/proxy)",
                    upstream_status=403,
                )
            raise PermissionDeniedError(
                f"Reddit OAuth token request forbidden: {resp.text[:200]}",
                upstream_status=403,
            )
        if resp.status_code != 200:
            message = f"Reddit OAuth token fetch failed ({resp.status_code}): {resp.text[:200]}"
            if resp.status_code in (400, 422):
                # invalid_grant / invalid_token - the refresh token (or code) itself is rejected.
                raise AuthenticationError(message, upstream_status=resp.status_code)
            raise UpstreamError(message, upstream_status=resp.status_code)
        try:
            payload = resp.json()
        except ValueError as exc:
            raise UpstreamError("Reddit OAuth token endpoint returned non-JSON") from exc
        if "error" in payload or "access_token" not in payload:
            raise AuthenticationError(
                f"Reddit OAuth error: {payload.get('error', 'missing access_token')}"
            )
        return payload

    def _grant_request(self) -> tuple[dict[str, str], str]:
        """Return ``(form data, basic auth header)`` for the active grant."""
        kind = self.grant_kind
        if kind == "code_refresh" or (kind is None and self.refresh_token):
            # A saved Infinity/Patcheddit OAuth session refreshes with the empty-secret header.
            return (
                {"grant_type": "refresh_token", "refresh_token": self.refresh_token},
                self._installed_basic,
            )
        if kind == "installed_client":
            return (
                {
                    "grant_type": INSTALLED_CLIENT_GRANT,
                    "device_id": self._device_id,
                },
                self._installed_basic,
            )
        if kind == "password":
            return (
                {
                    "grant_type": "password",
                    "username": self.username,
                    "password": self.password,
                },
                self._script_basic,
            )
        raise ServiceUnavailableError("No usable Reddit OAuth grant is configured")

    def _fetch_token(self, force: bool = False) -> str:
        with self._token_lock:
            if not force and self._token_valid():
                return self._token  # type: ignore[return-value]

            kind = self.grant_kind
            data, basic = self._grant_request()
            try:
                payload = self._post_token_grant(data, basic=basic)
            except (AuthenticationError, UpstreamError):
                # A rejected Infinity/Patcheddit refresh token must not take the whole app down:
                # signed-out Infinity clients keep working through installed_client.
                if kind in (None, "installed_client") or not self._switch_to_anonymous():
                    raise
                payload = self._post_token_grant(
                    {"grant_type": INSTALLED_CLIENT_GRANT, "device_id": self._device_id},
                    basic=self._installed_basic,
                )
            self._token = payload["access_token"]
            self._expires_at = time.time() + float(payload.get("expires_in", 3600))
            if payload.get("refresh_token"):
                self.refresh_token = payload["refresh_token"]
            return self._token

    def _switch_to_anonymous(self) -> bool:
        """Fall back from a broken refresh token to Infinity's installed_client grant."""
        if self.grant_override == "installed" or not self.enabled:
            return False
        self.refresh_token = ""
        self.username = ""
        self.password = ""
        self._code_access_token = False
        self._token = None
        self._expires_at = 0.0
        self._refresh_can_write()
        return True

    # ---------- HTTP ----------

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
            blocked_route = is_reddit_route_block(resp.status_code, resp.headers, resp.text)
            if is_reddit_unavailable_body(resp.text):
                # Patcheddit isUnavailablePost: private/banned/quarantined -> normal 404.
                raise RedditUnavailableError(snippet)
            if blocked_route:
                raise RedditRouteBlockedError(
                    "Reddit blocked this request with an HTML 403 response "
                    "(route blocked, disallowed User-Agent, or blocked IP/proxy)"
                )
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

    def _path(self, path: str) -> str:
        return path if path.startswith("http") else f"{OAUTH_BASE}{path}"

    def _send(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        token = self._fetch_token(force=False)
        return self.http.request(
            method,
            self._path(path),
            headers={"Authorization": f"Bearer {token}", "User-Agent": self.user_agent},
            **kwargs,
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        """Send an OAuth request with Infinity's refresh-and-retry semantics.

        1. A 401/403 for a signed-in session refreshes the saved token and replays once
           (``AccessTokenAuthenticator`` / ``AnonymousAccessTokenInterceptor``).
        2. A still-failing account session falls back to Infinity's anonymous
           ``installed_client`` grant and replays once more.
        """
        if not self.enabled:
            raise ServiceUnavailableError("OAuth is not configured")

        if self._token_valid():
            budget_wait = CLIENT_ID_RATE_WINDOW.try_acquire(self._rate_key)
            if budget_wait is not None:
                time.sleep(budget_wait)

        def send() -> requests.Response:
            try:
                return self._send(method, path, **kwargs)
            except AuthenticationError:
                # The transport itself rejected a cached token before sending anything.
                self._fetch_token(force=True)
                return self._send(method, path, **kwargs)

        try:
            resp = send()
        except AuthenticationError:
            if not self.has_account():
                raise
            self._fetch_token(force=True)
            resp = send()

        if resp.status_code in (401, 403) and not is_reddit_route_block(
            resp.status_code, resp.headers, resp.text
        ):
            if self.has_account():
                with self._token_lock:
                    self._fetch_token(force=True)
                    resp = self._send(method, path, **kwargs)
            if resp.status_code in (401, 403) and self._switch_to_anonymous():
                self._fetch_token(force=True)
                resp = self._send(method, path, **kwargs)

        self._raise_for_response(resp)
        self._respect_rate_limit(resp)
        return resp

    def _decode_json(self, resp: requests.Response) -> Any:
        if is_reddit_blocked_body(resp.text):
            # Reddit answered 200 with a JSON block body (e.g. {"reason": "banned"}).
            raise RedditRouteBlockedError(
                "Reddit returned a blocked payload for this route: "
                f"{resp.text[:200]}"
            )
        try:
            body = resp.json()
        except ValueError as exc:
            raise UpstreamError("Reddit returned invalid JSON") from exc
        errors = extract_json_errors(body)
        if errors:
            raise UpstreamError(f"Reddit rejected request: {errors}", upstream_status=resp.status_code)
        return body

    def _request_json(self, method: str, path: str, **kwargs: Any) -> Any:
        return self._decode_json(self._request(method, path, **kwargs))

    def _get_json_endpoint(self, path: str, params: dict[str, Any] | None = None) -> Any:
        merged = {**self.base_params, **(params or {})}
        body = self._request_json("GET", path, params=merged)
        if "/api/info" in path or "/by_id/" in path:
            self.index_info_response(body)
        else:
            self._index_comment_context(body)
        return body

    # ---------- Patcheddit RedditCommentContext shim (t1_ -> t3_ index) ----------

    _CONTEXT_LIMIT = 10_000

    def _index_comment_context(self, body: Any, fallback_post_id: str | None = None) -> None:
        """Remember ``t1_<id> -> t3_<post>`` so ``/api/info`` t1 lookups can find their post.

        Patcheddit's ``RedditCommentContext`` indexes every comment/more listing response; without
        it a client asking for ``t1_...`` alone (Infinity does this from the inbox) cannot fall back
        to ``/comments/{post}/comment/{cid}.json`` when ``/api/info`` is blocked.
        """
        self._walk_comment_context(body, fallback_post_id)

    def _walk_comment_context(self, node: Any, post_id: str | None) -> None:
        if isinstance(node, list):
            for item in node:
                self._walk_comment_context(item, post_id)
            return
        if not isinstance(node, dict):
            return
        data = node.get("data")
        child_post = post_id
        if node.get("kind") == "t1" and isinstance(data, dict):
            link_id = str(data.get("link_id") or "")
            parent_id = str(data.get("parent_id") or "")
            if link_id.startswith("t3_"):
                child_post = link_id[3:]
            elif parent_id.startswith("t3_"):
                child_post = parent_id[3:]
            elif not child_post:
                child_post = self._post_from_permalink(str(data.get("permalink") or ""))
            name = str(data.get("name") or "")
            cid = name[3:] if name.startswith("t1_") else str(data.get("id") or "")
            if cid and child_post:
                self._remember_comment(cid, child_post)
        for value in node.values():
            if isinstance(value, (dict, list)):
                self._walk_comment_context(value, child_post)

    def _remember_comment(self, comment_id: str, post_id: str) -> None:
        if len(self._comment_context) >= self._CONTEXT_LIMIT:
            self._comment_context.pop(next(iter(self._comment_context)))
        self._comment_context[comment_id] = post_id

    def export_context(self) -> tuple[dict[str, str], set[str]]:
        """Snapshot the Patcheddit comment/post index so it can survive a process restart."""
        return dict(self._comment_context), set(self._post_ids)

    def restore_context(self, comment_map: dict[str, str] | None, post_ids: set[str] | None) -> None:
        for cid, pid in (comment_map or {}).items():
            self._remember_comment(str(cid), str(pid))
        for pid in list(post_ids or [])[:_CONTEXT_LIMIT]:
            self._remember_post(str(pid))

    @staticmethod
    def _post_from_permalink(permalink: str) -> str | None:
        match = re.search(r"/comments/([A-Za-z0-9]+)", permalink)
        return match.group(1) if match else None

    def index_info_response(self, body: Any) -> None:
        """Patcheddit ``indexResponse``: remember post/comment fullnames from lookups.

        Accepts either a raw Reddit listing or this gateway's normalized ``{"items": [...]}``.
        """
        if isinstance(body, dict) and isinstance(body.get("items"), list):
            children = [
                {"kind": "t3" if item.get("fullname") else "t1", "data": {
                    "id": item.get("id"),
                    "name": item.get("fullname"),
                    "link_id": item.get("link_id"),
                    "parent_id": item.get("parent_id"),
                }}
                for item in body["items"] if isinstance(item, dict)
            ]
        else:
            children = (((body or {}).get("data") or {}).get("children")
                        if isinstance(body, dict) else None)
        for child in children or []:
            if not isinstance(child, dict):
                continue
            data = child.get("data") or {}
            if child.get("kind") == "t3":
                name = str(data.get("name") or "")
                if name.startswith("t3_"):
                    self._remember_post(name[3:])
            elif child.get("kind") == "t1":
                self._walk_comment_context(child, None)

    def _remember_post(self, post_id: str) -> None:
        if len(self._post_ids) >= self._CONTEXT_LIMIT:
            self._post_ids.pop()
        self._post_ids.add(post_id)

    def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Public GET helper used by ``/reddit`` and ``/by_id`` passthrough routes."""
        if not path.startswith("/"):
            path = "/" + path.lstrip("/")
        return self._get_json_endpoint(path, params)

    def _current_username(self) -> str:
        if not self._cached_username:
            name = self.me().get("name")
            if not name:
                raise UpstreamError("Reddit /api/v1/me missing username")
            self._cached_username = str(name)
        return self._cached_username

    # ---------- reads specific to an authenticated session ----------

    def me(self) -> dict[str, Any]:
        if not self._refresh_token_writable():
            raise ServiceUnavailableError(
                "Reddit requires a signed-in account for /api/v1/me; configure "
                "REDDIT_REFRESH_TOKEN (Infinity/Patcheddit) or exchange an authorization code"
            )
        body = self._request_json("GET", "/api/v1/me", params=dict(self.base_params))
        if not isinstance(body, dict):
            raise UpstreamError("Reddit returned unexpected profile payload")
        if body.get("name"):
            self._cached_username = str(body["name"])
        return body

    def subreddits_mine(self, kind: str = "subscriber", limit: int = 100, after: str | None = None) -> dict[str, Any]:
        """Infinity ``/subreddits/mine/{subscriber|moderator}`` (also used for mod mail)."""
        valid_kind = validate_choice(kind, ("subscriber", "moderator", "contributor"), "kind")
        params: dict[str, Any] = {**self.base_params, "limit": limit}
        if after:
            params["after"] = validate_fullname(after)
        if valid_kind == "moderator":
            params.update({"sr_detail": 1, "show": "all"})
        return self._request_json("GET", f"/subreddits/mine/{valid_kind}", params=params)

    def user_about(self, username: str) -> dict[str, Any]:
        user = validate_username(username)
        body = self._request_json(
            "GET", f"/user/{user}/about", params=dict(self.base_params)
        )
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise UpstreamError("Reddit returned unexpected user metadata")
        return data

    def user_comments(
        self,
        username: str,
        limit: int = 100,
        after: str | None = None,
        sort: str = "new",
        time_filter: str = "all",
    ) -> dict[str, Any]:
        """Infinity ``/user/{name}/comments.json`` used by the profile screen."""
        user = validate_username(username)
        params: dict[str, Any] = {
            **self.base_params,
            "limit": limit,
            "sort": validate_choice(sort, ("hot", "new", "top", "controversial"), "sort"),
            "t": time_filter,
        }
        if after:
            params["after"] = validate_fullname(after)
        return self._request_json("GET", f"/user/{user}/comments", params=params)

    def user_saved_comments(
        self,
        username: str,
        limit: int = 100,
        after: str | None = None,
    ) -> dict[str, Any]:
        user = validate_username(username)
        params: dict[str, Any] = {**self.base_params, "type": "comments", "limit": limit}
        if after:
            params["after"] = validate_fullname(after)
        return self._request_json("GET", f"/user/{user}/saved", params=params)

    def subreddits_search(
        self,
        query: str,
        limit: int = 100,
        after: str | None = None,
        sort: str = "relevance",
        include_over_18: bool = True,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            **self.base_params,
            "q": query,
            "limit": limit,
            "sort": sort,
            "include_over_18": 1 if include_over_18 else 0,
        }
        if after:
            params["after"] = validate_fullname(after)
        return self._request_json("GET", "/subreddits/search", params=params)

    def search_users(
        self,
        query: str,
        limit: int = 100,
        after: str | None = None,
        sort: str = "relevance",
        include_over_18: bool = True,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            **self.base_params,
            "q": query,
            "type": "user",
            "limit": limit,
            "sort": sort,
            "include_over_18": 1 if include_over_18 else 0,
        }
        if after:
            params["after"] = validate_fullname(after)
        return self._request_json("GET", "/search", params=params)

    def subreddit_rules(self, subreddit: str) -> dict[str, Any]:
        sr = validate_subreddit(subreddit)
        return self._request_json(
            "GET", f"/r/{sr}/about/rules", params=dict(self.base_params)
        )

    def subreddit_flairs(self, subreddit: str, kind: str = "link") -> Any:
        """Infinity ``/r/{sub}/api/{link,user}_flair[v2]`` flair pickers."""
        sr = validate_subreddit(subreddit)
        valid_kind = validate_choice(kind, ("link", "user", "user_v2"), "kind")
        endpoint = {
            "link": "link_flair",
            "user": "user_flair_v2",
            "user_v2": "user_flair_v2",
        }[valid_kind]
        return self._request_json("GET", f"/r/{sr}/api/{endpoint}", params=dict(self.base_params))

    def wiki_page(self, subreddit: str, page: str = "index") -> dict[str, Any]:
        sr = validate_subreddit(subreddit)
        safe_page = quote(page.strip("/"), safe="")
        if not safe_page:
            raise NotFoundError("Wiki page not found")
        return self._request_json(
            "GET", f"/r/{sr}/wiki/{safe_page}", params=dict(self.base_params)
        )

    def post_and_comments(self, post_id: str, sort: str = "best") -> Any:
        """Raw ``/comments/{id}.json`` payload used by Infinity's comment screen."""
        pid = validate_post_id(post_id)
        return self._get_json_endpoint(
            f"/comments/{pid}", {"sort": validate_choice(sort, COMMENT_SORTS, "sort")}
        )

    # ---------- writes ----------

    def _check_write(self) -> None:
        if not self.has_account():
            raise ServiceUnavailableError(
                "OAuth writes require REDDIT_REFRESH_TOKEN (Infinity/Patcheddit), an "
                "authorization code exchanged via /oauth/exchange, or a script-app password grant"
            )

    def _post(self, path: str, data: dict[str, Any], *, json_api: bool = True) -> requests.Response:
        payload = dict(data)
        if json_api:
            payload.setdefault("api_type", "json")
        return self._request("POST", path, data=payload)

    def vote(self, fullname: str, direction: int) -> None:
        self._check_write()
        fn = validate_fullname(fullname)
        # Infinity's DIR_UPVOTE/DIR_UNVOTE/DIR_DOWNVOTE with rank 10.
        self._post("/api/vote", {"id": fn, "dir": direction, "rank": 10}, json_api=False)

    def save(self, fullname: str) -> None:
        self._check_write()
        self._post("/api/save", {"id": validate_fullname(fullname)}, json_api=False)

    def unsave(self, fullname: str) -> None:
        self._check_write()
        self._post("/api/unsave", {"id": validate_fullname(fullname)}, json_api=False)

    def hide(self, fullname: str, hidden: bool = True) -> None:
        """Infinity's ``hidePost``/``unhidePost`` (PlayButton visibility toggle)."""
        self._check_write()
        self._post(
            "/api/hide" if hidden else "/api/unhide",
            {"id": validate_fullname(fullname)},
            json_api=False,
        )

    def unhide(self, fullname: str) -> None:
        self.hide(fullname, False)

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
        self._post("/api/del", {"id": validate_fullname(fullname)}, json_api=False)

    def subscribe(self, subreddit: str, action: str = "sub") -> None:
        self._check_write()
        sr = validate_subreddit(subreddit)
        valid_action = validate_choice(action, ("sub", "unsub"), "action")
        self._post("/api/subscribe", {"action": valid_action, "sr_name": sr}, json_api=False)

    def send_message(self, to: str, subject: str, text: str) -> None:
        self._check_write()
        recipient = validate_username(to)
        self._request_json(
            "POST",
            "/api/compose",
            data={"to": recipient, "subject": subject, "text": text, "api_type": "json"},
        )
