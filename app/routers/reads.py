"""Read endpoints for subreddits, comments, search, users, frontpage, inbox, and saved items.

Routes mirror the Reddit reads performed by Infinity-For-Reddit's ``RedditAPI``/``RedditAPIKt``
retrofit interfaces so a Patcheddit-style client can be pointed at this gateway.
"""
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, Query, Request

from app.clients.oauth import OAuthClient
from app.clients.reddit_session import RedditSession
from app.dependencies import get_authenticated_client, require_lookup_client, smart_read

SortType = Literal["hot", "new", "rising", "top", "controversial"]
TimeFilterType = Literal["hour", "day", "week", "month", "year", "all"]
SearchSortType = Literal["relevance", "hot", "top", "new", "comments"]
CommentSortType = Literal["confidence", "top", "new", "controversial", "old", "qa", "best"]
InboxBoxType = Literal["inbox", "unread", "messages", "comments", "selfreply", "mentions", "sent"]
MineKindType = Literal["subscriber", "moderator", "contributor"]
FlairKindType = Literal["link", "user", "user_v2"]

router = APIRouter(tags=["reads"])


@router.get("/frontpage")
def frontpage(
    request: Request,
    sort: SortType = "hot",
    limit: int = Query(25, ge=1, le=100),
    after: Optional[str] = None,
) -> dict[str, Any]:
    # Anonymous frontpage = /r/popular, like a signed-out Infinity or RedReader.
    return smart_read(request, "frontpage", sort=sort, limit=limit, after=after)


@router.get("/r/{subreddit}/posts")
def read_posts(
    subreddit: str,
    request: Request,
    sort: SortType = "hot",
    limit: int = Query(25, ge=1, le=100),
    t: TimeFilterType = "day",
    after: Optional[str] = None,
) -> dict[str, Any]:
    return smart_read(
        request,
        "list_posts",
        subreddit=subreddit,
        sort=sort,
        limit=limit,
        time_filter=t,
        after=after,
    )


@router.get("/r/{subreddit}/about")
def read_subreddit(subreddit: str, request: Request) -> dict[str, Any]:
    return smart_read(request, "subreddit_about", subreddit=subreddit)


@router.get("/r/{subreddit}/rules")
def read_subreddit_rules(
    subreddit: str,
    request: Request,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
) -> Any:
    """Infinity ``/r/{sub}/about/rules.json`` used by the post composer and report dialog."""
    return client.subreddit_rules(subreddit)


@router.get("/r/{subreddit}/flairs")
def read_subreddit_flairs(
    subreddit: str,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
    kind: FlairKindType = "link",
) -> Any:
    """Infinity ``/r/{sub}/api/link_flair.json`` and ``user_flair_v2.json`` pickers."""
    return client.subreddit_flairs(subreddit, kind=kind)


@router.get("/r/{subreddit}/wiki/{page}")
def read_wiki_page(
    subreddit: str,
    page: str,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
) -> dict[str, Any]:
    """Infinity ``/r/{sub}/wiki/{page}.json`` (sidebar wiki pages)."""
    return client.wiki_page(subreddit, page=page)


@router.get("/comments/{post_id}")
def read_comments(
    post_id: str,
    request: Request,
    limit: int = Query(100, ge=1, le=500),
    sort: CommentSortType = "best",
) -> dict[str, Any]:
    return smart_read(request, "comments", post_id=post_id, limit=limit, sort=sort)


@router.get("/comments/{post_id}/raw")
def read_comments_raw(
    post_id: str,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
    sort: CommentSortType = "best",
) -> Any:
    """Infinity's ``getPostAndCommentsById`` payload (2-element post + comment listings)."""
    return client.post_and_comments(post_id, sort=sort)


@router.get("/comments/{post_id}/comment/{comment_id}")
def read_comment_context(
    post_id: str,
    comment_id: str,
    request: Request,
    context: int = Query(0, ge=0, le=8),
    limit: int = Query(100, ge=1, le=500),
    sort: CommentSortType = "best",
) -> dict[str, Any]:
    return smart_read(
        request,
        "comment_context",
        post_id=post_id,
        comment_id=comment_id,
        context=context,
        limit=limit,
        sort=sort,
    )


@router.get("/comments/{post_id}/more")
def read_more_comments(
    post_id: str,
    request: Request,
    children: str = Query(..., min_length=1, description="Comma-separated comment IDs"),
    sort: CommentSortType = "best",
) -> dict[str, Any]:
    child_ids = [c for c in children.split(",") if c.strip()]
    return smart_read(request, "more_comments", post_id=post_id, children=child_ids, sort=sort)


@router.get("/info")
def read_info(
    request: Request,
    id: Optional[str] = Query(None, description="Comma-separated fullnames (t3_..., t1_...)"),
    sr_name: Optional[str] = Query(None, description="Comma-separated subreddit names"),
    link_id: Optional[str] = Query(None, description="Optional post fullname (t3_...) for t1_ fallback"),
) -> dict[str, Any]:
    ids = [x for x in id.split(",") if x.strip()] if id else None
    srs = [x for x in sr_name.split(",") if x.strip()] if sr_name else None
    return smart_read(request, "info", ids=ids, sr_names=srs, link_id=link_id)


@router.get("/by_id/{names}")
def read_by_id(
    names: str,
    client: RedditSession | OAuthClient = Depends(require_lookup_client),
    limit: int = Query(100, ge=1, le=100),
) -> dict[str, Any]:
    """Infinity's ``getInfo``/``by_id`` fullname lookup with the Patcheddit focused fallback."""
    ids = [n for n in names.replace("/", ",").split(",") if n.strip()]
    if not ids:
        from app.errors import ValidationError

        raise ValidationError("Provide at least one fullname")
    return client.info(ids=ids)


@router.get("/user/{username}/about")
def read_user_about(
    request: Request,
    username: str,
) -> dict[str, Any]:
    """Infinity ``/user/{name}/about.json`` (profile header)."""
    return smart_read(request, "user_about", username=username)


@router.get("/user/{username}/posts")
def read_user_posts(
    username: str,
    request: Request,
    limit: int = Query(25, ge=1, le=100),
    after: Optional[str] = None,
) -> dict[str, Any]:
    return smart_read(request, "user_posts", username=username, limit=limit, after=after)


@router.get("/user/{username}/comments")
def read_user_comments(
    username: str,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
    limit: int = Query(100, ge=1, le=100),
    after: Optional[str] = None,
    sort: Literal["hot", "new", "top", "controversial"] = "new",
    t: TimeFilterType = "all",
) -> dict[str, Any]:
    """Infinity ``/user/{name}/comments.json`` (profile comment tab)."""
    return client.user_comments(username, limit=limit, after=after, sort=sort, time_filter=t)


@router.get("/user/{username}/saved-comments")
def read_user_saved_comments(
    username: str,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
    limit: int = Query(100, ge=1, le=100),
    after: Optional[str] = None,
) -> dict[str, Any]:
    """Infinity ``/user/{name}/saved.json?type=comments``."""
    return client.user_saved_comments(username, limit=limit, after=after)


@router.get("/subreddits/mine/{kind}")
def read_subreddits_mine(
    kind: MineKindType,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
    limit: int = Query(100, ge=1, le=100),
    after: Optional[str] = None,
) -> dict[str, Any]:
    """Infinity ``/subreddits/mine/{subscriber|moderator}`` (drawer + mod mail lists)."""
    return client.subreddits_mine(kind, limit=limit, after=after)


@router.get("/subreddits/search")
def read_subreddits_search(
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
    q: str = Query(..., min_length=1, max_length=512),
    limit: int = Query(100, ge=1, le=100),
    after: Optional[str] = None,
    sort: SearchSortType = "relevance",
    include_over_18: bool = True,
) -> dict[str, Any]:
    return client.subreddits_search(
        q, limit=limit, after=after, sort=sort, include_over_18=include_over_18
    )


@router.get("/users/search")
def read_users_search(
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
    q: str = Query(..., min_length=1, max_length=512),
    limit: int = Query(100, ge=1, le=100),
    after: Optional[str] = None,
    sort: SearchSortType = "relevance",
    include_over_18: bool = True,
) -> dict[str, Any]:
    """Infinity ``search.json?type=user`` (user search screen)."""
    return client.search_users(
        q, limit=limit, after=after, sort=sort, include_over_18=include_over_18
    )


@router.get("/reddit/{path:path}")
def read_passthrough(
    path: str,
    request: Request,
    client: OAuthClient = Depends(require_lookup_client),
) -> Any:
    """Authenticated OAuth passthrough for remaining Infinity reads (``/api/multi/mine`` etc.)."""
    params = {k: v for k, v in request.query_params.items()}
    return client.get_json("/" + path, params)


@router.get("/inbox")
def inbox(
    box: InboxBoxType = "inbox",
    limit: int = Query(25, ge=1, le=100),
    after: Optional[str] = None,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
) -> dict[str, Any]:
    return client.inbox(box=box, limit=limit, after=after)


@router.get("/saved")
def saved(
    limit: int = Query(25, ge=1, le=100),
    after: Optional[str] = None,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
) -> dict[str, Any]:
    return client.saved(limit=limit, after=after)


@router.get("/search")
def search(
    request: Request,
    q: str = Query(..., min_length=1, max_length=512),
    subreddit: Optional[str] = None,
    limit: int = Query(25, ge=1, le=100),
    sort: SearchSortType = "relevance",
    t: TimeFilterType = "all",
    after: Optional[str] = None,
) -> dict[str, Any]:
    return smart_read(
        request,
        "search",
        query=q,
        subreddit=subreddit,
        limit=limit,
        sort=sort,
        time_filter=t,
        after=after,
    )
