"""Read endpoints for subreddits, comments, search, users, frontpage, inbox, and saved items."""
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, Query, Request

from app.clients.oauth import OAuthClient
from app.clients.reddit_session import RedditSession
from app.dependencies import get_authenticated_client, smart_read

SortType = Literal["hot", "new", "rising", "top", "controversial"]
TimeFilterType = Literal["hour", "day", "week", "month", "year", "all"]
SearchSortType = Literal["relevance", "hot", "top", "new", "comments"]
CommentSortType = Literal["confidence", "top", "new", "controversial", "old", "qa", "best"]
InboxBoxType = Literal["inbox", "unread", "messages", "comments", "selfreply", "mentions", "sent"]

router = APIRouter(tags=["reads"])


@router.get("/frontpage")
def frontpage(
    sort: SortType = "hot",
    limit: int = Query(25, ge=1, le=100),
    after: Optional[str] = None,
    client: RedditSession | OAuthClient = Depends(get_authenticated_client),
) -> dict[str, Any]:
    return client.frontpage(sort=sort, limit=limit, after=after)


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


@router.get("/comments/{post_id}")
def read_comments(
    post_id: str,
    request: Request,
    limit: int = Query(100, ge=1, le=500),
    sort: CommentSortType = "best",
) -> dict[str, Any]:
    return smart_read(request, "comments", post_id=post_id, limit=limit, sort=sort)


@router.get("/user/{username}/posts")
def read_user_posts(
    username: str,
    request: Request,
    limit: int = Query(25, ge=1, le=100),
    after: Optional[str] = None,
) -> dict[str, Any]:
    return smart_read(request, "user_posts", username=username, limit=limit, after=after)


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
