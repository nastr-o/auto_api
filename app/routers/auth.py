"""Authentication, OAuth2 consent/callback, health, and session management routes."""
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, Query, Request

from app.clients.oauth import DEFAULT_SCOPES, OAuthClient
from app.clients.reddit_session import RedditSession
from app.dependencies import (
    extract_bearer,
    get_app_state,
    get_authenticated_client,
    mint_cookie_token,
    mint_login_token,
    require_api_key,
    require_api_key_if_configured,
    require_public_route_guard,
)
from app.errors import AuthenticationError, RedditAPIError
from app.models import CookieLoginRequest, LoginRequest, OAuthExchangeRequest

router = APIRouter(tags=["auth"])


def _remember_oauth_state(request: Request, state: str) -> None:
    states = getattr(request.app.state, "oauth_states", None)
    if states is None:
        states = set()
        request.app.state.oauth_states = states
    if len(states) > 256:
        states.clear()
    states.add(state)


def _consume_oauth_state(request: Request, state: str) -> bool:
    states = getattr(request.app.state, "oauth_states", None)
    if not isinstance(states, set) or state not in states:
        return False
    states.remove(state)
    return True


@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    settings, _, oauth, scrape = get_app_state(request)
    return {
        "status": "ok",
        "oauth_reads": oauth.enabled,
        "oauth_writes": oauth.can_write,
        "scrape_fallback": scrape.enabled,
        "api_key_enabled": bool(settings.api_key),
        "raw_act_enabled": settings.allow_raw_act,
    }


@router.post("/auth/login", dependencies=[Depends(require_public_route_guard)])
def auth_login(body: LoginRequest, request: Request) -> dict[str, Any]:
    return mint_login_token(
        request,
        username=body.username,
        password=body.password,
        otp=body.otp,
        totp_secret=body.totp_secret,
    )


@router.post("/auth/cookie", dependencies=[Depends(require_public_route_guard)])
def auth_cookie(body: CookieLoginRequest, request: Request) -> dict[str, Any]:
    return mint_cookie_token(
        request,
        reddit_session_cookie=body.reddit_session,
        cookies=body.cookies,
        cookie_header=body.cookie_header,
    )


@router.post("/api/v1/access_token", dependencies=[Depends(require_public_route_guard)])
def access_token(
    request: Request,
    grant_type: str = Form("password"),
    username: str = Form(...),
    password: str = Form(...),
    otp: Optional[str] = Form(None),
    totp_secret: Optional[str] = Form(None),
) -> dict[str, Any]:
    if grant_type != "password":
        raise RedditAPIError(400, "Only grant_type=password is supported")
    return mint_login_token(
        request,
        username=username,
        password=password,
        otp=otp,
        totp_secret=totp_secret,
    )


@router.get("/oauth/authorize-url", dependencies=[Depends(require_api_key_if_configured)])
def oauth_authorize_url(
    request: Request,
    scope: str = Query(DEFAULT_SCOPES),
    redirect_uri: Optional[str] = None,
) -> dict[str, str]:
    _, _, oauth, _ = get_app_state(request)
    result = oauth.build_authorize_url(scope=scope, redirect_uri=redirect_uri)
    _remember_oauth_state(request, result["state"])
    return result


@router.post("/oauth/exchange", dependencies=[Depends(require_api_key_if_configured)])
def oauth_exchange(body: OAuthExchangeRequest, request: Request) -> dict[str, Any]:
    _, _, oauth, _ = get_app_state(request)
    return oauth.exchange_code(body.code, redirect_uri=body.redirect_uri)


@router.get("/oauth/callback")
def oauth_callback(
    request: Request,
    code: str = Query(..., min_length=1),
    state: str = Query(..., min_length=1),
) -> dict[str, Any]:
    if not _consume_oauth_state(request, state):
        raise AuthenticationError("Invalid or expired OAuth state")
    _, _, oauth, _ = get_app_state(request)
    return oauth.exchange_code(code)


@router.get("/auth/me")
@router.get("/me")
def whoami(client: RedditSession | OAuthClient = Depends(get_authenticated_client)) -> dict[str, Any]:
    me = client.me()
    return {
        "name": me.get("name"),
        "karma": me.get("total_karma"),
        "is_mod": me.get("is_mod"),
        "has_verified_email": me.get("has_verified_email"),
    }


@router.get("/auth/sessions", dependencies=[Depends(require_api_key)])
def list_sessions(request: Request) -> list[dict[str, Any]]:
    _, store, _, _ = get_app_state(request)
    return store.list_sessions()


@router.post("/auth/logout")
def logout(request: Request) -> dict[str, Any]:
    _, store, _, _ = get_app_state(request)
    token = extract_bearer(request)
    if not token:
        raise AuthenticationError("Missing bearer token")
    if not store.revoke(token):
        raise AuthenticationError("Invalid or already revoked token")
    return {"ok": True}
