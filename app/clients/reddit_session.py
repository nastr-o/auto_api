"""Cookie + modhash / token_v2 Reddit session client."""
import re
import threading
from typing import Any

from app.clients.base import (
    RedditAuthenticatedReadMixin,
    build_submit_payload,
    extract_comment_result,
    extract_submit_result,
)
from app.errors import (
    AuthenticationError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    RedditAPIError,
    RedditRouteBlockedError,
    ServiceUnavailableError,
    UpstreamError,
)
from app.http_client import OLD_REDDIT, RateLimitedSession, parse_retry_after
from app.normalizers import (
    extract_json_errors,
    is_reddit_route_block,
    validate_api_path,
    validate_choice,
    validate_fullname,
    validate_subreddit,
    validate_user_agent,
    validate_username,
)

OAUTH_BASE = "https://oauth.reddit.com"


class RedditSession(RedditAuthenticatedReadMixin):
    """Represents a logged-in Reddit account backed by browser cookies (token_v2 and/or reddit_session)."""

    _source_name = "session"

    def __init__(
        self,
        username: str,
        password: str = "",
        min_delay: float = 1.0,
        otp: str | None = None,
        totp_secret: str | None = None,
        user_agent: str | None = None,
        proxy_url: str | None = None,
    ):
        self.username = username
        self.password = password
        self.otp = otp
        self.totp_secret = totp_secret
        self._used_one_time_otp = False
        raw_ua = user_agent or "web:auto-api:v2.0 (by /u/auto-api)"
        self.user_agent = validate_user_agent(raw_ua)
        self.http = RateLimitedSession(
            min_delay=min_delay,
            browser_mode=True,
            proxy_url=proxy_url,
        )
        self.oauth_http = RateLimitedSession(
            min_delay=min_delay,
            browser_mode=False,
            user_agent=self.user_agent,
            proxy_url=proxy_url,
        )
        self.modhash: str | None = None
        self._auth_lock = threading.RLock()

    def has_token_v2(self) -> bool:
        return bool(self.http.get_cookie("token_v2"))

    def _oauth_headers(self) -> dict[str, str]:
        token_v2 = self.http.get_cookie("token_v2")
        if not token_v2:
            return {}
        return {
            "Authorization": f"Bearer {token_v2}",
            "User-Agent": self.user_agent,
            "Accept": "application/json",
        }

    @classmethod
    def from_cookie(
        cls,
        reddit_session_cookie: str | None = None,
        cookies: list[dict[str, Any]] | None = None,
        cookie_header: str | None = None,
        min_delay: float = 1.0,
        user_agent: str | None = None,
        proxy_url: str | None = None,
    ) -> "RedditSession":
        """Create and verify a session from a `reddit_session` value, cookie array, or Cookie header."""
        jar_items: list[dict[str, Any]] = []

        if cookies:
            for item in cookies:
                if not isinstance(item, dict) or not item.get("name") or item.get("value") is None:
                    continue
                raw_exp = item.get("expires") if item.get("expires") is not None else item.get("expirationDate")
                expires = int(float(raw_exp)) if raw_exp is not None else None
                jar_items.append({
                    "name": str(item["name"]),
                    "value": str(item["value"]),
                    "domain": str(item.get("domain") or ".reddit.com"),
                    "path": str(item.get("path") or "/"),
                    "expires": expires,
                    "secure": bool(item.get("secure", True)),
                })
        elif cookie_header:
            for part in cookie_header.split(";"):
                if "=" not in part:
                    continue
                name, val = part.split("=", 1)
                name, val = name.strip(), val.strip()
                if name and val:
                    jar_items.append({
                        "name": name,
                        "value": val,
                        "domain": ".reddit.com",
                        "path": "/",
                        "secure": True,
                    })
        elif reddit_session_cookie:
            cookie_val = reddit_session_cookie.strip()
            if cookie_val.lower().startswith("reddit_session="):
                cookie_val = cookie_val.split("=", 1)[1].strip()
            if cookie_val:
                jar_items.append({
                    "name": "reddit_session",
                    "value": cookie_val,
                    "domain": ".reddit.com",
                    "path": "/",
                    "secure": True,
                })

        has_auth_cookie = any(
            c["name"] in ("reddit_session", "token_v2") and c["value"]
            for c in jar_items
        )
        if not has_auth_cookie:
            raise AuthenticationError("Provide a valid reddit_session or token_v2 cookie")

        session = cls(
            username="",
            password="",
            min_delay=min_delay,
            user_agent=user_agent,
            proxy_url=proxy_url,
        )
        session.http.import_cookies(jar_items)
        profile = session.me()
        name = profile.get("name")
        if not name:
            raise AuthenticationError("Supplied Reddit cookies are invalid or expired")
        session.username = str(name)

        if not session.has_token_v2():
            session.modhash = profile.get("modhash") or None
            if not session.modhash:
                session.refresh_modhash()
            if not session.modhash:
                raise AuthenticationError("Could not obtain modhash for the supplied cookie session")
        return session

    # ---------- auth ----------

    def _compute_otp(self) -> str | None:
        if self.totp_secret:
            try:
                import pyotp
            except ImportError as exc:
                raise ServiceUnavailableError(
                    "pyotp is required for TOTP 2FA automation"
                ) from exc
            try:
                return pyotp.TOTP(self.totp_secret).now()
            except Exception as exc:
                raise AuthenticationError(f"Invalid TOTP secret: {exc}") from exc
        return self.otp

    def login(self) -> None:
        with self._auth_lock:
            if not self.password:
                raise AuthenticationError(
                    "Cookie-imported session expired; supply fresh Reddit cookies"
                )
            data = {
                "user": self.username,
                "passwd": self.password,
                "rem": "true",
                "api_type": "json",
            }
            otp_code = self._compute_otp()
            if otp_code:
                data["otp"] = otp_code
                if not self.totp_secret:
                    self._used_one_time_otp = True

            resp = self.http.post(f"{OLD_REDDIT}/api/login", data=data)
            try:
                errors = extract_json_errors(resp.json())
            except ValueError:
                errors = []

            if resp.status_code >= 500:
                raise UpstreamError(
                    f"Reddit login service error ({resp.status_code})",
                    upstream_status=resp.status_code,
                )
            if resp.status_code != 200 or errors:
                raise AuthenticationError(
                    f"Reddit login failed ({resp.status_code}): {errors or resp.text[:200]}",
                    upstream_status=resp.status_code,
                )
            if not self.http.has_cookie("reddit_session"):
                raise AuthenticationError("Login succeeded but no reddit_session cookie was issued")
            self.refresh_modhash()
            if not self.modhash:
                raise AuthenticationError("Login succeeded but no CSRF modhash was returned")

    def logged_in(self) -> bool:
        try:
            profile = self.me()
            name = profile.get("name")
            if bool(name) and name.lower() == self.username.lower():
                if profile.get("modhash"):
                    self.modhash = profile["modhash"]
                return True
            return False
        except Exception:
            return False

    def relogin(self) -> None:
        with self._auth_lock:
            if not self.password:
                raise AuthenticationError(
                    "Cookie-imported session expired; supply fresh Reddit cookies"
                )
            if self._used_one_time_otp and not self.totp_secret:
                raise AuthenticationError(
                    "Session expired and cannot auto-relogin without a TOTP secret"
                )
            self.http.clear_cookies()
            self.modhash = None
            self.login()

    def _relogin_if_needed(self, failed_modhash: str | None) -> None:
        """Avoid concurrent re-login stampedes when multiple threads fail together."""
        with self._auth_lock:
            if failed_modhash is not None and self.modhash not in (None, failed_modhash):
                return
            self.relogin()

    def refresh_modhash(self) -> None:
        with self._auth_lock:
            try:
                self.modhash = self.me().get("modhash") or None
            except RedditAPIError:
                self.modhash = None
            if not self.modhash:
                resp = self.http.get(f"{OLD_REDDIT}/")
                self._raise_for_http_status(resp)
                html_text = resp.text
                match = (
                    re.search(r'data-uh="([a-z0-9]{10,})"', html_text)
                    or re.search(r'name="uh"[^>]*value="([a-z0-9]{10,})"', html_text)
                    or re.search(r"modhash['\"]?\s*[:=]\s*['\"]([a-z0-9]{10,})", html_text)
                )
                self.modhash = match.group(1) if match else None

    # ---------- Infinity-For-Reddit read parity over the cookie session ----------

    def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        if not path.startswith("/"):
            path = "/" + path.lstrip("/")
        return self._get_json_endpoint(path, params)

    def subreddits_mine(self, kind: str = "subscriber", limit: int = 100, after: str | None = None) -> Any:
        valid_kind = validate_choice(kind, ("subscriber", "moderator", "contributor"), "kind")
        params: dict[str, Any] = {"raw_json": 1, "limit": limit}
        if after:
            params["after"] = validate_fullname(after)
        if valid_kind == "moderator":
            params.update({"sr_detail": 1, "show": "all"})
        return self._get_json_endpoint(f"/subreddits/mine/{valid_kind}", params)

    def user_about(self, username: str) -> dict[str, Any]:
        user = validate_username(username)
        body = self._get_json_endpoint(f"/user/{user}/about.json", {"raw_json": 1})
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
    ) -> Any:
        user = validate_username(username)
        params: dict[str, Any] = {
            "raw_json": 1,
            "limit": limit,
            "sort": validate_choice(sort, ("hot", "new", "top", "controversial"), "sort"),
            "t": time_filter,
        }
        if after:
            params["after"] = validate_fullname(after)
        return self._get_json_endpoint(f"/user/{user}/comments.json", params)

    def user_saved_comments(self, username: str, limit: int = 100, after: str | None = None) -> Any:
        user = validate_username(username)
        params: dict[str, Any] = {"raw_json": 1, "type": "comments", "limit": limit}
        if after:
            params["after"] = validate_fullname(after)
        return self._get_json_endpoint(f"/user/{user}/saved.json", params)

    def subreddits_search(
        self,
        query: str,
        limit: int = 100,
        after: str | None = None,
        sort: str = "relevance",
        include_over_18: bool = True,
    ) -> Any:
        params: dict[str, Any] = {
            "raw_json": 1,
            "q": query,
            "limit": limit,
            "sort": sort,
            "include_over_18": 1 if include_over_18 else 0,
        }
        if after:
            params["after"] = validate_fullname(after)
        return self._get_json_endpoint("/subreddits/search.json", params)

    def search_users(
        self,
        query: str,
        limit: int = 100,
        after: str | None = None,
        sort: str = "relevance",
        include_over_18: bool = True,
    ) -> Any:
        params: dict[str, Any] = {
            "raw_json": 1,
            "q": query,
            "type": "user",
            "limit": limit,
            "sort": sort,
            "include_over_18": 1 if include_over_18 else 0,
        }
        if after:
            params["after"] = validate_fullname(after)
        return self._get_json_endpoint("/search.json", params)

    def subreddit_rules(self, subreddit: str) -> Any:
        sr = validate_subreddit(subreddit)
        return self._get_json_endpoint(f"/r/{sr}/about/rules.json", {"raw_json": 1})

    def subreddit_flairs(self, subreddit: str, kind: str = "link") -> Any:
        sr = validate_subreddit(subreddit)
        valid_kind = validate_choice(kind, ("link", "user", "user_v2"), "kind")
        endpoint = "link_flair" if valid_kind == "link" else "user_flair_v2"
        return self._get_json_endpoint(f"/r/{sr}/api/{endpoint}.json", {"raw_json": 1})

    def wiki_page(self, subreddit: str, page: str = "index") -> Any:
        sr = validate_subreddit(subreddit)
        safe_page = page.strip("/")
        if not safe_page:
            raise NotFoundError("Wiki page not found")
        return self._get_json_endpoint(f"/r/{sr}/wiki/{safe_page}.json", {"raw_json": 1})

    def post_and_comments(self, post_id: str, sort: str = "best") -> Any:
        from app.normalizers import validate_post_id

        pid = validate_post_id(post_id)
        return self._get_json_endpoint(
            f"/comments/{pid}.json",
            {"raw_json": 1, "sort": validate_choice(sort, ("confidence", "top", "new", "controversial", "old", "qa", "best"), "sort")},
        )

    def me(self) -> dict[str, Any]:
        oauth_headers = self._oauth_headers()
        oauth_err: str | None = None
        if oauth_headers:
            resp = self.oauth_http.get(f"{OAUTH_BASE}/api/v1/me", headers=oauth_headers)
            if resp.status_code == 200:
                try:
                    body = resp.json()
                except ValueError as exc:
                    raise UpstreamError("Reddit /api/v1/me returned non-JSON") from exc
                if isinstance(body, dict) and body.get("name"):
                    return body
                oauth_err = f"oauth.reddit.com 200 unexpected payload: {resp.text[:160]}"
            else:
                oauth_err = f"oauth.reddit.com {resp.status_code}: {resp.text[:160]}"
                if resp.status_code not in (401, 403) or not self.http.has_cookie("reddit_session"):
                    self._raise_for_http_status(resp)

        resp = self.http.get(f"{OLD_REDDIT}/api/me.json")
        if not (200 <= resp.status_code < 300) and oauth_err:
            raise PermissionDeniedError(
                f"{oauth_err} | old.reddit.com {resp.status_code}: {resp.text[:160]}",
                upstream_status=resp.status_code,
            )
        self._raise_for_http_status(resp)
        try:
            body = resp.json()
        except ValueError as exc:
            raise UpstreamError("Reddit /api/me.json returned non-JSON") from exc
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise UpstreamError("Reddit /api/me.json returned unexpected structure")
        return data

    def _current_username(self) -> str:
        return self.username

    # ---------- core HTTP helpers ----------

    @staticmethod
    def _raise_for_http_status(resp: Any) -> None:
        if 200 <= resp.status_code < 300:
            return
        snippet = resp.text[:200]
        if resp.status_code == 401:
            raise AuthenticationError("Reddit session unauthorized", upstream_status=401)
        if resp.status_code == 403:
            if is_reddit_route_block(resp.status_code, resp.headers, resp.text):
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
        raise UpstreamError(f"Reddit returned {resp.status_code}: {snippet}", upstream_status=resp.status_code)

    @staticmethod
    def _needs_reauth(resp: Any, errors: list[Any]) -> bool:
        if resp.status_code in (401, 403):
            return True
        if "you must be logged in" in resp.text.lower():
            return True
        for err in errors:
            if isinstance(err, (list, tuple)) and err and str(err[0]) == "USER_REQUIRED":
                return True
        return False

    def _get_json_endpoint(self, path: str, params: dict[str, Any] | None = None) -> Any:
        merged = {**(params or {}), "raw_json": 1}
        oauth_headers = self._oauth_headers()
        if oauth_headers:
            resp = self.oauth_http.get(
                f"{OAUTH_BASE}{path}",
                params=merged,
                headers=oauth_headers,
            )
            if resp.status_code in (401, 403) and self.http.has_cookie("reddit_session"):
                if not (
                    resp.status_code == 403
                    and is_reddit_route_block(resp.status_code, resp.headers, resp.text)
                ):
                    pass
                else:
                    # Preserve route blocks so info/morechildren focused fallbacks trigger immediately
                    self._raise_for_http_status(resp)
            else:
                self._raise_for_http_status(resp)
                try:
                    return resp.json()
                except ValueError as exc:
                    raise UpstreamError(f"Reddit returned non-JSON for {path}") from exc

        resp = self.http.get(f"{OLD_REDDIT}{path}", params=merged)
        self._raise_for_http_status(resp)
        try:
            return resp.json()
        except ValueError as exc:
            raise UpstreamError(f"Reddit returned non-JSON for {path}") from exc

    def set_view(self, path: str, data: dict[str, Any] | None = None) -> Any:
        """POST a form to oauth.reddit.com (if token_v2 present) or old.reddit.com with cookie + modhash."""
        safe_path = validate_api_path(path)
        payload = dict(data or {})
        oauth_headers = self._oauth_headers()
        if oauth_headers:
            resp = self.oauth_http.post(
                f"{OAUTH_BASE}{safe_path}",
                data=payload,
                headers=oauth_headers,
            )
            if resp.status_code in (401, 403) and self.http.has_cookie("reddit_session"):
                if not self.modhash:
                    self.refresh_modhash()
            else:
                self._raise_for_http_status(resp)
                try:
                    errors = extract_json_errors(resp.json())
                except ValueError:
                    errors = []
                if errors:
                    raise UpstreamError(f"Reddit rejected request: {errors}", upstream_status=resp.status_code)
                return resp

        used_modhash = self.modhash
        headers: dict[str, str] = {}
        if used_modhash:
            payload.setdefault("uh", used_modhash)
            headers["X-Modhash"] = used_modhash

        resp = self.http.post(f"{OLD_REDDIT}{safe_path}", data=payload, headers=headers)
        try:
            body = resp.json()
        except ValueError:
            body = None
        errors = extract_json_errors(body)

        if self._needs_reauth(resp, errors):
            self._relogin_if_needed(used_modhash)
            headers = {}
            if self.modhash:
                payload["uh"] = self.modhash
                headers["X-Modhash"] = self.modhash
            resp = self.http.post(f"{OLD_REDDIT}{safe_path}", data=payload, headers=headers)
            try:
                body = resp.json()
            except ValueError:
                body = None
            errors = extract_json_errors(body)

        self._raise_for_http_status(resp)
        if errors:
            raise UpstreamError(f"Reddit rejected request: {errors}", upstream_status=resp.status_code)
        return resp

    # ---------- writes ----------

    def vote(self, fullname: str, direction: int) -> None:
        fn = validate_fullname(fullname)
        self.set_view("/api/vote", {"id": fn, "dir": direction, "rank": 10})

    def save(self, fullname: str) -> None:
        fn = validate_fullname(fullname)
        self.set_view("/api/save", {"id": fn})

    def unsave(self, fullname: str) -> None:
        fn = validate_fullname(fullname)
        self.set_view("/api/unsave", {"id": fn})

    def hide(self, fullname: str, hidden: bool = True) -> None:
        fn = validate_fullname(fullname)
        self.set_view("/api/hide" if hidden else "/api/unhide", {"id": fn})

    def unhide(self, fullname: str) -> None:
        self.hide(fullname, False)

    def comment(self, parent_fullname: str, text: str) -> dict[str, Any]:
        parent = validate_fullname(parent_fullname)
        resp = self.set_view("/api/comment", {"parent": parent, "text": text, "api_type": "json"})
        try:
            body = resp.json()
        except ValueError as exc:
            raise UpstreamError("Reddit comment response returned non-JSON") from exc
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
        bool_flag = "true" if self.has_token_v2() else "on"
        data = build_submit_payload(
            subreddit, title, text=text, url=url, nsfw=nsfw, spoiler=spoiler, bool_flag=bool_flag
        )
        resp = self.set_view("/api/submit", data)
        try:
            body = resp.json()
        except ValueError as exc:
            raise UpstreamError("Reddit submit response returned non-JSON") from exc
        return extract_submit_result(body)

    def subscribe(self, subreddit: str, action: str = "sub") -> None:
        sr = validate_subreddit(subreddit)
        valid_action = validate_choice(action, ("sub", "unsub"), "action")
        self.set_view("/api/subscribe", {"action": valid_action, "sr_name": sr})

    def edit(self, fullname: str, text: str) -> None:
        fn = validate_fullname(fullname)
        self.set_view("/api/editusertext", {"thing_id": fn, "text": text, "api_type": "json"})

    def delete(self, fullname: str) -> None:
        fn = validate_fullname(fullname)
        self.set_view("/api/del", {"id": fn})

    def send_message(self, to: str, subject: str, text: str) -> None:
        recipient = validate_username(to)
        self.set_view(
            "/api/compose",
            {"to": recipient, "subject": subject, "text": text, "api_type": "json"},
        )
