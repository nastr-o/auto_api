"""Shared read/write helpers reused across OAuth, cookie-session, and scrape clients."""
from typing import Any

from app.errors import (
    NotFoundError,
    PermissionDeniedError,
    RedditRouteBlockedError,
    UpstreamError,
    ValidationError,
)
from app.normalizers import (
    COMMENT_SORTS,
    INBOX_BOXES,
    LISTING_SORTS,
    SEARCH_SORTS,
    TIME_FILTERS,
    infinity_listing_params,
    normalize_comments_response,
    normalize_listing,
    normalize_subreddit_about,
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


def _flat_more_things(things: list[Any]) -> list[dict[str, Any]]:
    """Flatten a real /api/morechildren ``things`` array into the compact comment schema."""
    flat: list[dict[str, Any]] = []
    for thing in things:
        if not isinstance(thing, dict) or thing.get("kind") != "t1":
            continue
        d = thing.get("data") or {}
        flat.append({
            "id": d.get("id"),
            "fullname": d.get("name"),
            "parent_id": d.get("parent_id"),
            "author": d.get("author"),
            "body": d.get("body"),
            "score": d.get("score"),
            "created_utc": d.get("created_utc"),
            "permalink": d.get("permalink"),
            "likes": d.get("likes"),
        })
    return flat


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
        # Patcheddit RAllPatch workaround: /r/all and /r/all-* require /.json suffix.
        sr_lower = sr.lower()
        suffix = "/.json" if (sr_lower == "all" or sr_lower.startswith("all-")) else ".json"
        return f"/r/{sr}/{valid_sort}{suffix}", params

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
        return normalize_subreddit_about(data)

    def comments(self, post_id: str, limit: int = 100, sort: str = "best") -> dict[str, Any]:
        pid = validate_post_id(post_id)
        valid_sort = validate_choice(sort, COMMENT_SORTS, "sort")
        body = self._get_json_endpoint(f"/comments/{pid}.json", {"limit": limit, "sort": valid_sort})
        return normalize_comments_response(body, source=self._source_name)

    def comment_context(
        self,
        post_id: str,
        comment_id: str,
        context: int = 0,
        limit: int = 100,
        sort: str = "best",
    ) -> dict[str, Any]:
        pid = validate_post_id(post_id)
        cid = comment_id.removeprefix("t1_")
        validate_fullname(f"t1_{cid}")
        valid_sort = validate_choice(sort, COMMENT_SORTS, "sort")
        body = self._get_json_endpoint(
            f"/comments/{pid}/comment/{cid}.json",
            {"context": max(0, min(context, 8)), "limit": limit, "sort": valid_sort},
        )
        return normalize_comments_response(body, source=self._source_name)

    def info(
        self,
        ids: list[str] | None = None,
        sr_names: list[str] | None = None,
        link_id: str | None = None,
    ) -> dict[str, Any]:
        """Lookup posts (t3_), comments (t1_ with link_id), or subreddits via /api/info with Patcheddit 403-HTML fallback."""
        clean_ids: list[str] = []
        clean_srs: list[str] = []
        if ids:
            seen: set[str] = set()
            for raw in ids:
                fn = validate_fullname(raw.strip())
                low = fn.lower()
                if low not in seen:
                    seen.add(low)
                    clean_ids.append(low)
        elif sr_names:
            seen = set()
            for raw in sr_names:
                sr = validate_subreddit(raw.strip())
                low = sr.lower()
                if low not in seen:
                    seen.add(low)
                    clean_srs.append(low)
        else:
            raise ValidationError("Provide either ids or sr_names")

        params: dict[str, Any] = {}
        if clean_ids:
            params["id"] = ",".join(clean_ids)
        else:
            params["sr_name"] = ",".join(clean_srs)

        try:
            body = self._get_json_endpoint("/api/info.json", params)
            self.index_info_response(body)
            return normalize_listing(body, source=self._source_name)
        except (RedditRouteBlockedError, NotFoundError):
            # Patcheddit RedditInfoResponsePatch: fall back to focused endpoints on HTML 403
            # blocks, and on the JSON 404/403 "private|banned|quarantined" answers.
            result = self._info_focused_fallback(clean_ids, clean_srs, link_id=link_id)
            self.index_info_response(result)
            return result

    def _info_focused_fallback(
        self,
        ids: list[str],
        sr_names: list[str],
        link_id: str | None = None,
    ) -> dict[str, Any]:
        children: list[dict[str, Any]] = []
        post_for_comment = validate_post_id(link_id) if link_id else None

        for sr in sr_names:
            try:
                body = self._get_json_endpoint(f"/r/{sr}/about.json")
            except NotFoundError:
                continue
            if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
                # Reddit can answer 200 with a {"reason": ...} block payload.
                continue
            if body.get("kind") == "t5":
                data = normalize_subreddit_about(body["data"])
                children.append({"kind": "t5", "data": data})

        for fn in ids:
            if fn.startswith("t3_"):
                pid = fn[3:]
                try:
                    body = self._get_json_endpoint(f"/comments/{pid}.json", {"limit": 1, "depth": 1})
                except (NotFoundError, RedditRouteBlockedError):
                    continue
                if isinstance(body, list) and len(body) >= 1:
                    post_children = ((body[0] or {}).get("data") or {}).get("children") or []
                    for child in post_children:
                        if isinstance(child, dict) and child.get("kind") == "t3":
                            children.append(child)
                            break
            elif fn.startswith("t1_"):
                cid = fn[3:]
                try:
                    validate_post_id(cid)  # Patcheddit validates the lookup id before any request
                except ValidationError as exc:
                    raise NotFoundError(f"Invalid Reddit comment id: {cid}") from exc
                target_post = post_for_comment or self._remembered_post_for_comment(cid)
                if not target_post and cid in getattr(self, "_post_ids", set()):
                    # /by_id (or by_id/...) with a bare post id: look the post up directly.
                    target_post = cid
                if not target_post:
                    # Patcheddit returns the original blocked response when no post can be located;
                    # surfacing that as a route block lets the caller try another backend.
                    raise RedditRouteBlockedError(
                        "Reddit blocked /api/info for this comment lookup and its post is unknown; "
                        "supply link_id (t3_...) or load the post first"
                    )
                try:
                    body = self._get_json_endpoint(
                        f"/comments/{target_post}/comment/{cid}.json",
                        {"context": 0, "limit": 1, "depth": 1},
                    )
                except (NotFoundError, RedditRouteBlockedError):
                    # Patcheddit keeps going when a focused comment is gone or unavailable.
                    continue
                if isinstance(body, list) and len(body) >= 2:
                    comment_children = ((body[1] or {}).get("data") or {}).get("children") or []
                    if comment_children and isinstance(comment_children[0], dict):
                        thing = comment_children[0]
                        data = dict(thing.get("data") or {})
                        data["replies"] = ""
                        children.append({"kind": thing.get("kind", "t1"), "data": data})
            else:
                raise PermissionDeniedError(
                    f"Reddit blocked /api/info and no focused fallback exists for {fn}",
                    upstream_status=403,
                )

        return normalize_listing(
            {"kind": "Listing", "data": {"children": children, "after": None, "before": None}},
            source=f"{self._source_name}-focused-fallback",
        )

    def _remembered_post_for_comment(self, comment_id: str) -> str | None:
        """Patcheddit ``RedditCommentContext.postFor``: outstanding ``t1_`` -> ``t3_`` index."""
        context = getattr(self, "_comment_context", None) or {}
        found = context.get(comment_id)
        if found:
            return found
        # Bare post IDs are remembered by index_info_response for /by_id/<id> lookups.
        if comment_id in (getattr(self, "_post_ids", None) or set()):
            return comment_id
        return None

    def index_info_response(self, body: Any) -> None:
        """Patcheddit ``indexResponse``: remember post/comment fullnames from lookups."""
        return None

    def more_comments(
        self,
        post_id: str,
        children: list[str],
        sort: str = "best",
    ) -> dict[str, Any]:
        """Fetch additional comments via /api/morechildren with Patcheddit focused-comment fallback."""
        pid = validate_post_id(post_id)
        valid_sort = validate_choice(sort, COMMENT_SORTS, "sort")
        target_ids: list[str] = []
        seen: set[str] = set()
        for raw in children:
            cid = raw.strip().removeprefix("t1_")
            if not cid:
                continue
            validate_fullname(f"t1_{cid}")
            if cid not in seen:
                seen.add(cid)
                target_ids.append(cid)
        if not target_ids:
            raise ValidationError("Provide at least one comment child ID")

        try:
            body = self._get_json_endpoint(
                "/api/morechildren",
                {
                    "api_type": "json",
                    "link_id": f"t3_{pid}",
                    "children": ",".join(target_ids),
                    "sort": valid_sort,
                },
            )
            things = ((body or {}).get("json") or {}).get("data", {}).get("things", [])
            if isinstance(things, list) and things:
                return {
                    "post_id": pid,
                    "things": things,
                    "comments": _flat_more_things(things),
                    "source": self._source_name,
                }
            raise RedditRouteBlockedError("Reddit returned an empty /api/morechildren payload")
        except RedditRouteBlockedError:
            # Patcheddit MoreChildrenResponsePatch: fetch focused comment listings directly.
            return self._more_comments_focused_fallback(pid, target_ids, valid_sort)

    def _more_comments_focused_fallback(
        self,
        post_id: str,
        target_ids: list[str],
        sort: str,
    ) -> dict[str, Any]:
        things_out: list[dict[str, Any]] = []
        comments_out: list[dict[str, Any]] = []
        emitted: set[str] = set()
        for cid in target_ids:
            if cid in emitted:
                continue
            try:
                body = self._get_json_endpoint(
                    f"/comments/{post_id}/comment/{cid}.json",
                    {"context": 0, "sort": sort},
                )
            except (NotFoundError, RedditRouteBlockedError):
                continue
            if not isinstance(body, list) or len(body) < 2:
                continue
            listing = ((body[1] or {}).get("data") or {}).get("children") or []
            stack = list(reversed(listing))
            while stack:
                node = stack.pop()
                if not isinstance(node, dict) or node.get("kind") != "t1":
                    continue
                d = node.get("data") or {}
                nid = d.get("id")
                if nid and nid not in emitted:
                    emitted.add(nid)
                    d_out = {
                        "id": nid,
                        "name": d.get("name"),
                        **{k: v for k, v in d.items() if k not in ("id", "name", "replies", "children")},
                        "replies": "",
                    }
                    things_out.append({"kind": "t1", "data": d_out})
                    comments_out.append({
                        "id": nid,
                        "fullname": d.get("name"),
                        "parent_id": d.get("parent_id"),
                        "author": d.get("author"),
                        "body": d.get("body"),
                        "score": d.get("score"),
                        "created_utc": d.get("created_utc"),
                        "permalink": d.get("permalink"),
                        "likes": d.get("likes"),
                    })
                replies = d.get("replies")
                if isinstance(replies, dict):
                    nested = (replies.get("data") or {}).get("children") or []
                    stack.extend(reversed(nested))
        return {
            "post_id": post_id,
            "things": things_out,
            "comments": comments_out,
            "source": f"{self._source_name}-focused-fallback",
        }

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
