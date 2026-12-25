"""Thread-safe, rate-limited HTTP client with retries, 429 backoff, and JSON cookie persistence."""
from email.utils import parsedate_to_datetime
import hashlib
import json
import random
import threading
import time
from typing import Any
from urllib.parse import urlparse

import requests
from requests.cookies import create_cookie

from app.errors import RateLimitError, UpstreamError

OLD_REDDIT = "https://old.reddit.com"
_SCRUBBED_HEADERS = ("Authorization", "Origin", "Referer", "User-Agent")


def is_reddit_host(host: str | None) -> bool:
    if not host:
        return False
    normalized = host.lower().rstrip(".")
    return normalized == "reddit.com" or normalized.endswith(".reddit.com")


class RedditNetworkThrottle:
    """Shared concurrency + start-rate throttle across Reddit hosts (inspired by Patcheddit)."""

    def __init__(self, max_active: int = 20, starts_per_second: float = 20.0):
        self._slots = threading.BoundedSemaphore(max(1, max_active))
        self._interval = 1.0 / max(0.1, starts_per_second)
        self._rate_lock = threading.Lock()
        self._next_start = 0.0

    def acquire(self, host: str | None) -> bool:
        if not is_reddit_host(host):
            return False
        self._slots.acquire()
        try:
            with self._rate_lock:
                now = time.monotonic()
                scheduled = max(now, self._next_start)
                wait = scheduled - now
                self._next_start = scheduled + self._interval
            if wait > 0:
                time.sleep(wait)
            return True
        except BaseException:
            self._slots.release()
            raise

    def release(self, acquired: bool) -> None:
        if acquired:
            self._slots.release()


SHARED_REDDIT_THROTTLE = RedditNetworkThrottle()


def parse_retry_after(value: str | None, default: float = 5.0, cap: float = 60.0) -> float:
    """Parse numeric or HTTP-date Retry-After headers safely."""
    if not value:
        return default
    raw = value.strip()
    try:
        return max(0.5, min(float(raw), cap))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        delta = dt.timestamp() - time.time()
        return max(0.5, min(delta, cap))
    except Exception:
        return default


class RateLimitedSession:
    """Thread-safe wrapper around requests.Session with pacing and retry logic."""

    def __init__(
        self,
        min_delay: float = 1.0,
        timeout: float = 20.0,
        max_retries: int = 3,
        browser_mode: bool = False,
        user_agent: str | None = None,
        proxy_url: str | None = None,
    ):
        self.min_delay = max(0.0, min_delay)
        self.timeout = timeout
        self.max_retries = max(1, max_retries)
        self.browser_mode = browser_mode
        self._pace_lock = threading.Lock()
        self._session_lock = threading.RLock()
        self._next_allowed_ts = 0.0
        self.session = requests.Session()
        if proxy_url:
            self.session.proxies.update({"http": proxy_url, "https": proxy_url})
        self.reset_headers(user_agent=user_agent)

    def reset_headers(self, user_agent: str | None = None) -> None:
        with self._session_lock:
            self.session.headers.clear()
            if self.browser_mode:
                chrome_major = random.randint(130, 135)
                ua = user_agent or (
                    f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    f"(KHTML, like Gecko) Chrome/{chrome_major}.0.0.0 Safari/537.36"
                )
                self.session.headers.update({
                    "User-Agent": ua,
                    "Accept": (
                        "text/html,application/xhtml+xml,application/xml;q=0.9,"
                        "image/avif,image/webp,image/apng,*/*;q=0.8"
                    ),
                    "Accept-Language": "en-US,en;q=0.9",
                    "Sec-CH-UA": f'"Chromium";v="{chrome_major}", "Google Chrome";v="{chrome_major}", "Not?A_Brand";v="99"',
                    "Sec-CH-UA-Mobile": "?0",
                    "Sec-CH-UA-Platform": '"Windows"',
                    "Sec-Fetch-Dest": "document",
                    "Sec-Fetch-Mode": "navigate",
                    "Sec-Fetch-Site": "same-origin",
                    "Sec-Fetch-User": "?1",
                    "Upgrade-Insecure-Requests": "1",
                })
            else:
                self.session.headers.update({
                    "User-Agent": user_agent or "script:reddit-api:v2.0 (by /u/anonymous)",
                    "Accept-Language": "en-US,en;q=0.9",
                })

    def _wait_turn(self) -> None:
        if self.min_delay <= 0:
            return
        jitter = random.uniform(0.1, 0.5)
        with self._pace_lock:
            now = time.monotonic()
            scheduled = max(now, self._next_allowed_ts)
            wait = scheduled - now
            self._next_allowed_ts = scheduled + self.min_delay + jitter
        if wait > 0:
            time.sleep(wait)

    def _prepare_kwargs(self, method: str, url: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        prepared = dict(kwargs)
        prepared.setdefault("timeout", self.timeout)
        if self.browser_mode:
            headers = dict(prepared.get("headers") or {})
            for h in _SCRUBBED_HEADERS:
                headers.pop(h, None)
            headers["Referer"] = f"{OLD_REDDIT}/"
            is_xhr = method.upper() == "POST" or url.endswith(".json") or "/api/" in url
            if is_xhr:
                if method.upper() == "POST":
                    headers["Origin"] = OLD_REDDIT
                headers["Sec-Fetch-Mode"] = "cors"
                headers["Sec-Fetch-Dest"] = "empty"
                headers["X-Requested-With"] = "XMLHttpRequest"
                headers.setdefault("Accept", "application/json, text/javascript, */*; q=0.01")
                # Document-only headers should not be sent on XHR calls
                headers["Upgrade-Insecure-Requests"] = None
                headers["Sec-Fetch-User"] = None
            prepared["headers"] = headers
        return prepared

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        prepared = self._prepare_kwargs(method, url, kwargs)
        last_exc: requests.RequestException | None = None
        host = urlparse(url).hostname

        for attempt in range(1, self.max_retries + 1):
            self._wait_turn()
            acquired = SHARED_REDDIT_THROTTLE.acquire(host)
            try:
                try:
                    with self._session_lock:
                        resp = self.session.request(method, url, **prepared)
                except requests.RequestException as exc:
                    last_exc = exc
                    if attempt == self.max_retries:
                        raise UpstreamError(f"Upstream request failed: {exc}") from exc
                    time.sleep((2 ** (attempt - 1)) + random.random() * 0.5)
                    continue

                if resp.status_code == 429:
                    wait = parse_retry_after(resp.headers.get("Retry-After"))
                    close = getattr(resp, "close", None)
                    if callable(close):
                        close()
                    if attempt == self.max_retries:
                        raise RateLimitError(
                            "Reddit rate limit (429) exceeded",
                            upstream_status=429,
                            retry_after=wait,
                        )
                    time.sleep(wait + random.random() * 0.5)
                    continue

                return resp
            finally:
                SHARED_REDDIT_THROTTLE.release(acquired)

        raise UpstreamError(f"Upstream request failed: {last_exc}")

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("POST", url, **kwargs)

    def clear_cookies(self) -> None:
        with self._session_lock:
            self.session.cookies.clear()

    def has_cookie(self, name: str) -> bool:
        with self._session_lock:
            return any(c.name == name for c in self.session.cookies)

    def get_cookie(self, name: str) -> str | None:
        with self._session_lock:
            for c in self.session.cookies:
                if c.name == name and c.value:
                    return c.value
            return None

    def export_cookies(self) -> list[dict[str, Any]]:
        """Serialize cookies as plain JSON-safe dicts (no pickle)."""
        with self._session_lock:
            return [
                {
                    "name": c.name,
                    "value": c.value,
                    "domain": c.domain,
                    "path": c.path,
                    "expires": c.expires,
                    "secure": c.secure,
                }
                for c in self.session.cookies
            ]

    def import_cookies(self, cookies: list[dict[str, Any]]) -> None:
        with self._session_lock:
            self.session.cookies.clear()
            for item in cookies:
                cookie = create_cookie(
                    name=item["name"],
                    value=item["value"],
                    domain=item.get("domain", ""),
                    path=item.get("path", "/"),
                    expires=item.get("expires"),
                    secure=bool(item.get("secure", False)),
                )
                self.session.cookies.set_cookie(cookie)

    def cookie_digest(self) -> str:
        payload = json.dumps(self.export_cookies(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()
