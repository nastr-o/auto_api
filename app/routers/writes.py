"""Authenticated Reddit write endpoints (votes, comments, posts, DMs, subscriptions)."""
from typing import Any

from fastapi import APIRouter, Depends, Request

from app.clients.oauth import OAuthClient
from app.clients.reddit_session import RedditSession
from app.dependencies import get_app_state, get_write_client, require_session
from app.errors import PermissionDeniedError
from app.models import (
    CommentRequest,
    EditFullnameRequest,
    EditTextRequest,
    FullNameRequest,
    MessageRequest,
    RawActRequest,
    SubmitRequest,
    SubscribeRequest,
    VoteRequest,
)
from app.normalizers import validate_api_path, validate_fullname

router = APIRouter(tags=["writes"])


@router.post("/vote")
def vote(
    req: VoteRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    client.vote(req.fullname, req.direction)
    return {"ok": True, "fullname": req.fullname, "direction": req.direction}


@router.post("/save")
def save(
    req: FullNameRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    client.save(req.fullname)
    return {"ok": True, "saved": req.fullname}


@router.post("/unsave")
def unsave(
    req: FullNameRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    client.unsave(req.fullname)
    return {"ok": True, "unsaved": req.fullname}


@router.post("/hide")
def hide(
    req: FullNameRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    client.hide(req.fullname, True)
    return {"ok": True, "hidden": req.fullname}


@router.post("/unhide")
def unhide(
    req: FullNameRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    client.hide(req.fullname, False)
    return {"ok": True, "hidden": False, "fullname": req.fullname}


@router.post("/comment")
def comment(
    req: CommentRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    return client.comment(req.parent, req.text)


@router.post("/submit")
def submit(
    req: SubmitRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    return client.submit(
        req.subreddit,
        req.title,
        text=req.text,
        url=req.url,
        nsfw=req.nsfw,
        spoiler=req.spoiler,
    )


@router.post("/subscribe")
def subscribe(
    req: SubscribeRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    client.subscribe(req.subreddit, req.action)
    return {"ok": True, "subreddit": req.subreddit, "action": req.action}


@router.patch("/post/{fullname}")
def edit_post(
    fullname: str,
    req: EditTextRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    fn = validate_fullname(fullname)
    client.edit(fn, req.text)
    return {"ok": True, "edited": fn}


@router.post("/edit")
def edit_legacy(
    req: EditFullnameRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    client.edit(req.fullname, req.text)
    return {"ok": True, "edited": req.fullname}


@router.delete("/post/{fullname}")
def delete_post(
    fullname: str,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    fn = validate_fullname(fullname)
    client.delete(fn)
    return {"ok": True, "deleted": fn}


@router.post("/message")
def send_message(
    req: MessageRequest,
    client: RedditSession | OAuthClient = Depends(get_write_client),
) -> dict[str, Any]:
    client.send_message(req.to, req.subject, req.text)
    return {"ok": True}


@router.post("/raw/act")
def raw_act(
    req: RawActRequest,
    request: Request,
    session: RedditSession = Depends(require_session),
) -> dict[str, Any]:
    settings, _, _, _ = get_app_state(request)
    if not settings.allow_raw_act:
        raise PermissionDeniedError("Raw /api/* proxy is disabled (set ALLOW_RAW_ACT=true)")
    safe_path = validate_api_path(req.path)
    resp = session.set_view(safe_path, req.data)
    try:
        body = resp.json()
        return body if isinstance(body, dict) else {"data": body}
    except ValueError:
        return {"status": resp.status_code}
