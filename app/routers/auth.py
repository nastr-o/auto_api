"""Authentication, OAuth2 consent/callback, health, and session management routes."""
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, Query, Request

from app.clients.oauth import DEFAULT_SCOPES, OAuthClient
from app.clients.reddit_session import RedditSession
from app.dependencies import (
    _is_admin_bearer,
    extract_bearer,
    get_app_state,
    get_authenticated_client,
    mint_cookie_token,
    mint_login_token,
    require_api_key,
    require_api_key_if_configured,
    require_public_route_guard,
)
from app.errors import AuthenticationError, PermissionDeniedError, RedditAPIError
from app.models import (
    CookieLoginRequest,
    LoginRequest,
    OAuthExchangeRequest,
    OAuthSignInRequest,
)

router = APIRouter(tags=["auth"])


def _remember_oauth_state(request: Request, state: str, redirect_uri: str) -> None:
    states = getattr(request.app.state, "oauth_states", None)
    if not isinstance(states, dict):
        states = {}
        request.app.state.oauth_states = states
    if len(states) > 256:
        states.clear()
    states[state] = redirect_uri


def _consume_oauth_state(request: Request, state: str) -> str | None:
    states = getattr(request.app.state, "oauth_states", None)
    if not isinstance(states, dict) or state not in states:
        return None
    return states.pop(state)


@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    settings, _, oauth, scrape = get_app_state(request)
    return {
        "status": "ok",
        "oauth_reads": oauth.enabled,
        "oauth_writes": oauth.can_write,
        "oauth_grant": oauth.grant_kind,
        "oauth_grants": sorted(oauth.allowed_grants()),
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
    _remember_oauth_state(request, result["state"], result["redirect_uri"])
    return result


@router.post("/oauth/exchange", dependencies=[Depends(require_api_key_if_configured)])
def oauth_exchange(body: OAuthExchangeRequest, request: Request) -> dict[str, Any]:
    _, _, oauth, _ = get_app_state(request)
    return oauth.exchange_code(body.code, redirect_uri=body.redirect_uri)


@router.post("/oauth/sign-in", dependencies=[Depends(require_api_key_if_configured)])
def oauth_sign_in(body: OAuthSignInRequest, request: Request) -> dict[str, Any]:
    """Attach a Reddit account (refresh token or Infinity deep-link handoff) for this process.

    After this call the anonymous ``installed_client`` session is replaced by the account, so
    votes, replies, saves and submissions act as that user, exactly like a signed-in Infinity.
    """
    _, _, oauth, _ = get_app_state(request)
    return oauth.sign_in(body.refresh_token)


@router.get("/oauth/callback")
def oauth_callback(
    request: Request,
    code: Optional[str] = Query(None, min_length=1),
    state: str = Query(..., min_length=1),
    error: Optional[str] = Query(None),
) -> dict[str, Any]:
    redirect_uri = _consume_oauth_state(request, state)
    if redirect_uri is None:
        raise AuthenticationError("Invalid or expired OAuth state")
    if error:
        raise AuthenticationError(f"Reddit OAuth authorization denied: {error}")
    if not code:
        raise RedditAPIError(400, "Missing OAuth authorization code")
    _, _, oauth, _ = get_app_state(request)
    return oauth.exchange_code(code, redirect_uri=redirect_uri)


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


@router.get("/api/v1/me")
def oauth_me(request: Request) -> dict[str, Any]:
    """Infinity ``/api/v1/me?raw_json=1`` shape (raw Reddit payload)."""
    settings, store, oauth, _ = get_app_state(request)
    token = extract_bearer(request)
    if token and not _is_admin_bearer(token, settings):
        session = store.resolve(token)
        if session is None:
            raise AuthenticationError("Invalid, expired, or revoked bearer token")
        return session.me()
    if oauth.grant_kind is None:
        raise PermissionDeniedError("Configure REDDIT_CLIENT_ID (and a signed-in grant) to use /api/v1/me")
    return oauth.me()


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
