"""Input validators and canonical Reddit response normalizers."""
import posixpath
import re
from typing import Any, Iterable
from urllib.parse import urlparse

from app.errors import NotFoundError, UpstreamError, ValidationError

_SUBREDDIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]{0,23}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,20}$")
_POST_ID_RE = re.compile(r"^[A-Za-z0-9]{1,15}$")
_FULLNAME_RE = re.compile(r"^t[1-8]_[A-Za-z0-9]{1,15}$")

LISTING_SORTS = frozenset({"hot", "new", "rising", "top", "controversial"})
TIME_FILTERS = frozenset({"hour", "day", "week", "month", "year", "all"})
SEARCH_SORTS = frozenset({"relevance", "hot", "top", "new", "comments"})
COMMENT_SORTS = frozenset({"confidence", "top", "new", "controversial", "old", "qa", "best"})
INBOX_BOXES = frozenset({"inbox", "unread", "messages", "comments", "selfreply", "mentions", "sent"})


def validate_choice(value: str, allowed: Iterable[str], field: str) -> str:
    allowed_set = set(allowed)
    if value not in allowed_set:
        raise ValidationError(f"Invalid {field}: {value!r}")
    return value


def validate_subreddit(name: str) -> str:
    if not _SUBREDDIT_RE.match(name):
        raise ValidationError(f"Invalid subreddit name: {name!r}")
    return name


def validate_username(name: str) -> str:
    if not _USERNAME_RE.match(name):
        raise ValidationError(f"Invalid username: {name!r}")
    return name


def validate_post_id(post_id: str) -> str:
    cleaned = post_id.removeprefix("t3_")
    if not _POST_ID_RE.match(cleaned):
        raise ValidationError(f"Invalid post_id: {post_id!r}")
    return cleaned


def validate_fullname(fullname: str) -> str:
    if not _FULLNAME_RE.match(fullname):
        raise ValidationError(f"Invalid Reddit fullname: {fullname!r}")
    return fullname


def validate_http_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValidationError(f"Invalid HTTP(S) URL: {url!r}")
    return url


def validate_api_path(path: str) -> str:
    """Ensure raw /api/* paths cannot traverse or inject query/host components."""
    if not path or any(ch in path for ch in ("?", "#", "\\", " ")) or "://" in path:
        raise ValidationError("Invalid API path")
    normalized = posixpath.normpath(path)
    if not normalized.startswith("/api/") or normalized == "/api":
        raise ValidationError("Path must stay under /api/")
    return normalized


def normalize_post(d: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Reddit link/post (t3) dict into one consistent schema."""
    return {
        "id": d.get("id"),
        "fullname": d.get("name"),
        "title": d.get("title"),
        "body": d.get("body"),
        "author": d.get("author"),
        "subreddit": d.get("subreddit"),
        "score": d.get("score"),
        "upvote_ratio": d.get("upvote_ratio"),
        "likes": d.get("likes"),
        "saved": d.get("saved"),
        "num_comments": d.get("num_comments", 0),
        "created_utc": d.get("created_utc"),
        "permalink": d.get("permalink"),
        "url": d.get("url"),
        "selftext": d.get("selftext", ""),
        "is_self": d.get("is_self", False),
        "nsfw": d.get("over_18", False),
        "spoiler": d.get("spoiler", False),
        "link_flair": d.get("link_flair_text"),
        "stickied": d.get("stickied", False),
        "distinguished": d.get("distinguished"),
    }


def normalize_listing(body: Any, source: str) -> dict[str, Any]:
    """Normalize a Reddit Listing payload into a uniform dict."""
    if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
        raise UpstreamError("Reddit returned an unexpected listing payload")
    data = body["data"]
    items = []
    for child in data.get("children", []):
        if not isinstance(child, dict):
            continue
        item_data = child.get("data") or {}
        if child.get("kind") == "t3":
            items.append(normalize_post(item_data))
        else:
            items.append({"kind": child.get("kind"), **item_data})
    return {
        "items": items,
        "after": data.get("after"),
        "before": data.get("before"),
        "source": source,
    }


def flatten_comments(
    children: list[dict[str, Any]],
    out: list[dict[str, Any]],
    depth: int = 0,
) -> None:
    """Recursively flatten Reddit comment trees (t1 nodes) with depth."""
    for child in children:
        if not isinstance(child, dict) or child.get("kind") != "t1":
            continue
        d = child.get("data") or {}
        out.append({
            "id": d.get("id"),
            "fullname": d.get("name"),
            "author": d.get("author"),
            "body": d.get("body"),
            "score": d.get("score"),
            "created_utc": d.get("created_utc"),
            "permalink": d.get("permalink"),
            "depth": depth,
            "likes": d.get("likes"),
        })
        replies = d.get("replies")
        if isinstance(replies, dict):
            nested = (replies.get("data") or {}).get("children", [])
            flatten_comments(nested, out, depth + 1)


def normalize_comments_response(body: Any, source: str) -> dict[str, Any]:
    """Validate and normalize Reddit's 2-element post + comments array."""
    if not isinstance(body, list) or len(body) < 2:
        raise UpstreamError("Reddit returned an unexpected comments payload")
    post_children = ((body[0] or {}).get("data") or {}).get("children") or []
    if not post_children:
        raise NotFoundError("Post not found")
    post = normalize_post(post_children[0].get("data") or {})
    comment_children = ((body[1] or {}).get("data") or {}).get("children") or []
    flat: list[dict[str, Any]] = []
    flatten_comments(comment_children, flat, depth=0)
    return {"post": post, "comments": flat, "source": source}


def extract_json_errors(body: Any) -> list[Any]:
    """Extract Reddit's `json.errors` list if present."""
    if isinstance(body, dict):
        json_block = body.get("json")
        if isinstance(json_block, dict):
            errors = json_block.get("errors")
            if isinstance(errors, list):
                return errors
    return []
