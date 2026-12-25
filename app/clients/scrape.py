"""Anonymous old.reddit.com scrape fallback client (JSON first, HTML fallback)."""
from datetime import datetime
from typing import Any

try:
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover - checked dynamically at HTML parse time
    BeautifulSoup = None  # type: ignore[assignment]

from app.clients.base import RedditReadMixin
from app.config import Settings
from app.errors import NotFoundError, ServiceUnavailableError, UpstreamError
from app.http_client import OLD_REDDIT, RateLimitedSession
from app.normalizers import normalize_listing


def _parse_iso_timestamp(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _parse_epoch_ms(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value) / 1000.0
    except ValueError:
        return None


class ScrapeClient(RedditReadMixin):
    """Read-only fallback using old.reddit.com JSON and HTML endpoints."""

    _source_name = "old-reddit-json"

    def __init__(self, settings: Settings):
        self.enabled = settings.allow_scrape_fallback
        self.http = RateLimitedSession(
            min_delay=settings.min_delay,
            timeout=15.0,
            max_retries=3,
            browser_mode=False,
            user_agent=settings.user_agent,
            proxy_url=settings.outbound_proxy or None,
        )

    def _get_json_endpoint(self, path: str, params: dict[str, Any] | None = None) -> Any:
        merged = {**(params or {}), "raw_json": 1}
        resp = self.http.get(f"{OLD_REDDIT}{path}", params=merged)
        if resp.status_code == 404:
            raise NotFoundError(f"Reddit resource not found for {path}", upstream_status=404)
        if resp.status_code != 200:
            raise UpstreamError(
                f"old.reddit returned {resp.status_code} for {path}",
                upstream_status=resp.status_code,
            )
        try:
            return resp.json()
        except ValueError as exc:
            raise UpstreamError(f"old.reddit returned non-JSON for {path}") from exc

    def list_posts(
        self,
        subreddit: str,
        sort: str = "hot",
        limit: int = 25,
        time_filter: str = "day",
        after: str | None = None,
    ) -> dict[str, Any]:
        path, params = self._build_listing_request(subreddit, sort, limit, time_filter, after)
        params["raw_json"] = 1
        resp = self.http.get(f"{OLD_REDDIT}{path}", params=params)
        if resp.status_code == 200:
            try:
                return normalize_listing(resp.json(), source="old-reddit-json")
            except (ValueError, UpstreamError):
                pass
        sr = path.split("/")[2]
        valid_sort = path.split("/")[3].removesuffix(".json")
        return self._list_posts_html(sr, valid_sort, limit)

    def _list_posts_html(self, subreddit: str, sort: str, limit: int) -> dict[str, Any]:
        if BeautifulSoup is None:
            raise ServiceUnavailableError(
                "beautifulsoup4 is required for HTML scrape fallback"
            )
        resp = self.http.get(f"{OLD_REDDIT}/r/{subreddit}/{sort}/", params={"limit": limit})
        if resp.status_code == 404:
            raise NotFoundError(f"Subreddit /r/{subreddit} not found", upstream_status=404)
        if resp.status_code != 200:
            raise UpstreamError(
                f"old.reddit returned {resp.status_code} for /r/{subreddit}",
                upstream_status=resp.status_code,
            )
        soup = BeautifulSoup(resp.text, "html.parser")
        items = []
        for el in soup.select("#siteTable > .thing"):
            classes = el.get("class") or []
            if "promoted" in classes:
                continue
            items.append(self._parse_thing(el))
        return {"items": items, "after": None, "before": None, "source": "old-reddit-html"}

    @staticmethod
    def _parse_thing(el: Any) -> dict[str, Any]:
        title_a = el.select_one("a.title")
        comments_a = el.select_one("a.comments")
        score_el = el.select_one(".score.unvoted")
        score_raw = el.get("data-score") or (score_el.get_text(strip=True) if score_el else "0")
        try:
            score = int(score_raw)
        except (ValueError, TypeError):
            score = 0

        num_comments = 0
        if comments_a:
            txt = comments_a.get_text(strip=True)
            try:
                num_comments = int(txt.split()[0])
            except (ValueError, IndexError):
                num_comments = 0

        stamp = el.select_one("time")
        created_utc = _parse_iso_timestamp(stamp.get("datetime") if stamp else None)
        if created_utc is None:
            created_utc = _parse_epoch_ms(el.get("data-timestamp"))

        permalink = (comments_a.get("href") if comments_a else None) or ""
        if permalink.startswith("/"):
            permalink = OLD_REDDIT + permalink

        flair_el = el.select_one(".linkflairlabel")
        fullname = el.get("data-fullname") or ""
        classes = el.get("class") or []

        return {
            "id": fullname.removeprefix("t3_") or None,
            "fullname": fullname or None,
            "title": title_a.get_text(strip=True) if title_a else "",
            "body": None,
            "author": el.get("data-author"),
            "subreddit": el.get("data-subreddit"),
            "score": score,
            "upvote_ratio": None,
            "likes": None,
            "saved": None,
            "num_comments": num_comments,
            "created_utc": created_utc,
            "permalink": permalink,
            "url": title_a.get("href") if title_a else "",
            "selftext": "",
            "is_self": False,
            "nsfw": el.select_one(".nsfw-stamp") is not None,
            "spoiler": False,
            "link_flair": flair_el.get_text(strip=True) if flair_el else None,
            "stickied": "stickied" in classes,
            "distinguished": None,
        }
