"""Shared read/write helpers reused across OAuth, cookie-session, and scrape clients."""
from typing import Any

from app.errors import UpstreamError, ValidationError
from app.normalizers import (
    COMMENT_SORTS,
    INBOX_BOXES,
    LISTING_SORTS,
    SEARCH_SORTS,
    TIME_FILTERS,
    normalize_comments_response,
    normalize_listing,
    validate_choice,
    validate_fullname,
    validate_http_url,
    validate_post_id,
    validate_subreddit,
    validate_username,
)


def build_submit_payload(
    subreddit: str,
    title: str,
    text: str | None = None,
    url: str | None = None,
    nsfw: bool = False,
    spoiler: bool = False,
    bool_flag: str = "true",
) -> dict[str, Any]:
    """Validate and construct a Reddit /api/submit form payload."""
    sr = validate_subreddit(subreddit)
    if text is None and url is None:
        raise ValidationError("Provide either text (self post) or url (link post)")
    if text is not None and url is not None:
        raise ValidationError("Provide either text or url, not both")

    kind = "self" if text is not None else "link"
    data: dict[str, Any] = {
        "sr": sr,
        "title": title,
        "kind": kind,
        "api_type": "json",
        "resubmit": "true",
        "sendreplies": "true",
    }
    if kind == "self":
        data["text"] = text
    else:
        data["url"] = validate_http_url(url or "")
    if nsfw:
        data["nsfw"] = bool_flag
    if spoiler:
        data["spoiler"] = bool_flag
    return data


def extract_comment_result(body: Any) -> dict[str, Any]:
    try:
        thing = body["json"]["data"]["things"][0]["data"]
    except (KeyError, IndexError, TypeError) as exc:
        raise UpstreamError("Reddit comment response missing created comment data") from exc
    return {
        "ok": True,
        "id": thing.get("id"),
        "fullname": thing.get("name"),
        "permalink": thing.get("permalink"),
    }


def extract_submit_result(body: Any) -> dict[str, Any]:
    try:
        created = body["json"]["data"]
    except (KeyError, TypeError) as exc:
        raise UpstreamError("Reddit submit response missing created post data") from exc
    return {
        "ok": True,
        "id": created.get("id"),
        "fullname": created.get("name"),
        "url": created.get("url"),
    }


class RedditReadMixin:
    """Shared read endpoints backed by subclass `_get_json_endpoint(path, params)`."""

    _source_name: str = "reddit"

    def _get_json_endpoint(self, path: str, params: dict[str, Any] | None = None) -> Any:
        raise NotImplementedError

    def _build_listing_request(
        self,
        subreddit: str,
        sort: str,
        limit: int,
        time_filter: str,
        after: str | None,
    ) -> tuple[str, dict[str, Any]]:
        sr = validate_subreddit(subreddit)
        valid_sort = validate_choice(sort, LISTING_SORTS, "sort")
        params: dict[str, Any] = {"limit": limit}
        if valid_sort in ("top", "controversial"):
            params["t"] = validate_choice(time_filter, TIME_FILTERS, "time_filter")
        if after:
            params["after"] = validate_fullname(after)
        return f"/r/{sr}/{valid_sort}.json", params

    def list_posts(
        self,
        subreddit: str,
        sort: str = "hot",
        limit: int = 25,
        time_filter: str = "day",
        after: str | None = None,
    ) -> dict[str, Any]:
        path, params = self._build_listing_request(subreddit, sort, limit, time_filter, after)
        return normalize_listing(self._get_json_endpoint(path, params), source=self._source_name)

    def subreddit_about(self, subreddit: str) -> dict[str, Any]:
        sr = validate_subreddit(subreddit)
        body = self._get_json_endpoint(f"/r/{sr}/about.json")
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise UpstreamError("Reddit returned unexpected subreddit metadata")
        return data

    def comments(self, post_id: str, limit: int = 100, sort: str = "best") -> dict[str, Any]:
        pid = validate_post_id(post_id)
        valid_sort = validate_choice(sort, COMMENT_SORTS, "sort")
        body = self._get_json_endpoint(f"/comments/{pid}.json", {"limit": limit, "sort": valid_sort})
        return normalize_comments_response(body, source=self._source_name)

    def search(
        self,
        query: str,
        subreddit: str | None = None,
        limit: int = 25,
        sort: str = "relevance",
        time_filter: str = "all",
        after: str | None = None,
    ) -> dict[str, Any]:
        valid_sort = validate_choice(sort, SEARCH_SORTS, "sort")
        valid_time = validate_choice(time_filter, TIME_FILTERS, "time_filter")
        params: dict[str, Any] = {
            "q": query,
            "limit": limit,
            "sort": valid_sort,
            "t": valid_time,
        }
        if after:
            params["after"] = validate_fullname(after)
        if subreddit:
            sr = validate_subreddit(subreddit)
            path = f"/r/{sr}/search.json"
            params["restrict_sr"] = "on"
        else:
            path = "/search.json"
        return normalize_listing(self._get_json_endpoint(path, params), source=self._source_name)

    def user_posts(
        self,
        username: str,
        limit: int = 25,
        after: str | None = None,
    ) -> dict[str, Any]:
        user = validate_username(username)
        params: dict[str, Any] = {"limit": limit}
        if after:
            params["after"] = validate_fullname(after)
        return normalize_listing(
            self._get_json_endpoint(f"/user/{user}/submitted.json", params),
            source=self._source_name,
        )


class RedditAuthenticatedReadMixin(RedditReadMixin):
    """Shared authenticated read endpoints (frontpage, inbox, saved)."""

    def _current_username(self) -> str:
        raise NotImplementedError

    def frontpage(
        self,
        sort: str = "hot",
        limit: int = 25,
        after: str | None = None,
    ) -> dict[str, Any]:
        valid_sort = validate_choice(sort, LISTING_SORTS, "sort")
        params: dict[str, Any] = {"limit": limit}
        if after:
            params["after"] = validate_fullname(after)
        return normalize_listing(
            self._get_json_endpoint(f"/{valid_sort}.json", params),
            source=self._source_name,
        )

    def inbox(
        self,
        box: str = "inbox",
        limit: int = 25,
        after: str | None = None,
    ) -> dict[str, Any]:
        valid_box = validate_choice(box, INBOX_BOXES, "box")
        params: dict[str, Any] = {"limit": limit}
        if after:
            params["after"] = validate_fullname(after)
        return normalize_listing(
            self._get_json_endpoint(f"/message/{valid_box}.json", params),
            source=self._source_name,
        )

    def saved(
        self,
        limit: int = 25,
        after: str | None = None,
    ) -> dict[str, Any]:
        user = validate_username(self._current_username())
        params: dict[str, Any] = {"limit": limit}
        if after:
            params["after"] = validate_fullname(after)
        return normalize_listing(
            self._get_json_endpoint(f"/user/{user}/saved.json", params),
            source=self._source_name,
        )
