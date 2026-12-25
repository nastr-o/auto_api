"""FastAPI dependency helpers for authentication, API keys, and backend dispatch."""
import json
import secrets
import threading
from typing import Any, Iterator

from fastapi import Request

from app.clients.oauth import OAuthClient
from app.clients.reddit_session import RedditSession
from app.clients.scrape import ScrapeClient
from app.config import Settings
from app.errors import (
    AuthenticationError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    RedditAPIError,
    ServiceUnavailableError,
    UpstreamError,
    ValidationError,
)
from app.session_store import SessionStore

_FALLBACK_ERRORS = (
    AuthenticationError,
    PermissionDeniedError,
    RateLimitError,
    UpstreamError,
    ServiceUnavailableError,
)


def extract_bearer(request: Request) -> str | None:
    """Extract bearer token from Authorization header if present."""
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        token = header[7:].strip()
        return token or None
    return None


def has_valid_api_key(request: Request, settings: Settings) -> bool:
    """Constant-time check for X-API-Key or Bearer <API_KEY>."""
    if not settings.api_key:
        return False
    candidate = request.headers.get("x-api-key") or extract_bearer(request) or ""
    return bool(candidate) and secrets.compare_digest(candidate, settings.api_key)


def _is_admin_bearer(token: str | None, settings: Settings) -> bool:
    return bool(token and settings.api_key and secrets.compare_digest(token, settings.api_key))


def get_app_state(request: Request) -> tuple[Settings, SessionStore, OAuthClient, ScrapeClient]:
    st = request.app.state
    return st.settings, st.store, st.oauth, st.scrape


def _resolve_session(store: SessionStore, token: str) -> RedditSession:
    session = store.resolve(token)
    if session is None:
        raise AuthenticationError("Invalid, expired, or revoked bearer token")
    return session


def require_api_key(request: Request) -> Settings:
    """Require a configured and matching API key (used by admin endpoints)."""
    settings, _, _, _ = get_app_state(request)
    if not settings.api_key:
        raise PermissionDeniedError(
            "Configure API_KEY to enable administrative session listing"
        )
    if not has_valid_api_key(request, settings):
        raise AuthenticationError("Missing or invalid API key")
    return settings


def require_api_key_if_configured(request: Request) -> Settings:
    """Enforce API_KEY when configured on server-level OAuth management endpoints."""
    settings, _, _, _ = get_app_state(request)
    if settings.api_key and not has_valid_api_key(request, settings):
        raise AuthenticationError("Missing or invalid API key")
    return settings


def require_public_route_guard(request: Request) -> Settings:
    """Enforce API_KEY on login/public routes when PROTECT_PUBLIC_ROUTES=true."""
    settings, _, _, _ = get_app_state(request)
    if settings.protect_public_routes and settings.api_key:
        if not has_valid_api_key(request, settings):
            raise AuthenticationError("Missing or invalid API key")
    return settings


def require_session(request: Request) -> Iterator[RedditSession]:
    """Require a logged-in RedditSession bearer token and persist cookie updates."""
    _, store, _, _ = get_app_state(request)
    token = extract_bearer(request)
    if not token:
        raise AuthenticationError("Missing bearer token - login first")
    session = _resolve_session(store, token)
    try:
        yield session
    finally:
        store.persist(token)


def _get_default_cookie_session(request: Request) -> RedditSession | None:
    """Lazily construct and cache a RedditSession from REDDIT_COOKIES_JSON env var."""
    settings, _, _, _ = get_app_state(request)
    raw = settings.reddit_cookies_json.strip()
    if not raw:
        return None

    lock = getattr(request.app.state, "default_cookie_lock", None)
    if lock is None:
        lock = threading.Lock()
        request.app.state.default_cookie_lock = lock

    with lock:
        cached = getattr(request.app.state, "default_cookie_session", None)
        if cached is not None:
            return cached
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise AuthenticationError("Invalid REDDIT_COOKIES_JSON format") from exc
        if isinstance(parsed, list):
            sess = RedditSession.from_cookie(
                cookies=parsed,
                min_delay=settings.min_delay,
                user_agent=settings.user_agent,
                proxy_url=settings.outbound_proxy or None,
            )
        elif isinstance(parsed, str):
            sess = RedditSession.from_cookie(
                reddit_session_cookie=parsed,
                min_delay=settings.min_delay,
                user_agent=settings.user_agent,
                proxy_url=settings.outbound_proxy or None,
            )
        else:
            raise AuthenticationError("REDDIT_COOKIES_JSON must be a JSON cookie array or string")
        request.app.state.default_cookie_session = sess
        return sess


def require_lookup_client(
    request: Request,
) -> Iterator[OAuthClient | RedditSession]:
    """Resolve a client able to perform authenticated/writable Reddit lookups (``/by_id``)."""
    settings, store, oauth, _ = get_app_state(request)
    if oauth.grant_kind is not None:
        return oauth
    token = extract_bearer(request)
    if token and not _is_admin_bearer(token, settings):
        return _resolve_session(store, token)
    if settings.protect_public_routes and settings.api_key:
        if not has_valid_api_key(request, settings):
            raise AuthenticationError("Missing or invalid API key")
    raise PermissionDeniedError(
        "This lookup needs Reddit OAuth (REDDIT_CLIENT_ID) or a bearer session token"
    )


def get_write_client(request: Request) -> Iterator[RedditSession | OAuthClient]:
    """Resolve either the caller's RedditSession or the server's logged-in OAuth/cookie client."""
    settings, store, oauth, _ = get_app_state(request)
    token = extract_bearer(request)
    if token and not _is_admin_bearer(token, settings):
        session = _resolve_session(store, token)
        try:
            yield session
        finally:
            store.persist(token)
        return

    if oauth.has_account():
        if settings.api_key and not has_valid_api_key(request, settings):
            raise AuthenticationError("Missing or invalid API key")
        yield oauth
        return

    if settings.reddit_cookies_json:
        if settings.api_key and not has_valid_api_key(request, settings):
            raise AuthenticationError("Missing or invalid API key")
        default_sess = _get_default_cookie_session(request)
        if default_sess is not None:
            yield default_sess
            return

    raise AuthenticationError(
        "Provide a bearer token from /auth/login or /auth/cookie, "
        "or configure server OAuth user credentials"
    )


get_authenticated_client = get_write_client


def smart_read(request: Request, kind: str, **kwargs: Any) -> dict[str, Any]:
    """Dispatch reads: bearer session -> server OAuth -> server cookie session -> scrape fallback."""
    settings, store, oauth, scrape = get_app_state(request)
    token = extract_bearer(request)
    if token and not _is_admin_bearer(token, settings):
        session = _resolve_session(store, token)
        try:
            return getattr(session, kind)(**kwargs)
        finally:
            store.persist(token)

    if settings.protect_public_routes and settings.api_key:
        if not has_valid_api_key(request, settings):
            raise AuthenticationError("Missing or invalid API key")

    last_err: tuple[str, RedditAPIError] | None = None
    if oauth.enabled:
        try:
            return getattr(oauth, kind)(**kwargs)
        except (ValidationError, NotFoundError):
            raise
        except _FALLBACK_ERRORS as exc:
            if not scrape.enabled:
                # The anonymous installed_client grant is the only path; surface its real error.
                raise
            last_err = ("OAuth", exc)

    if settings.reddit_cookies_json:
        try:
            default_sess = _get_default_cookie_session(request)
            if default_sess is not None:
                return getattr(default_sess, kind)(**kwargs)
        except (ValidationError, NotFoundError):
            raise
        except _FALLBACK_ERRORS as exc:
            last_err = ("Cookie session", exc)

    if scrape.enabled:
        method = getattr(scrape, kind, None)
        if method is None:
            if last_err is not None:
                # No scrape equivalent: report the real upstream error, not "missing method".
                raise last_err[1]
            raise ServiceUnavailableError(
                "This endpoint needs a Reddit OAuth or session backend; "
                "the anonymous scrape fallback cannot serve it"
            )
        try:
            return method(**kwargs)
        except (ValidationError, NotFoundError):
            raise
        except RedditAPIError as exc:
            if last_err is None:
                raise
            label, prev_exc = last_err
            raise ServiceUnavailableError(
                f"{label} path failed ({prev_exc.message}) and scrape fallback failed ({exc.message})"
            ) from exc

    if last_err is not None:
        raise last_err[1]
    raise ServiceUnavailableError("No read backend is enabled (configure OAuth or scrape fallback)")


def _build_token_response(token: str, settings: Settings, username: str) -> dict[str, Any]:
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": settings.session_ttl_seconds,
        "scope": "*",
        "refresh_token": token,
        "username": username,
    }


def mint_login_token(
    request: Request,
    username: str,
    password: str,
    otp: str | None = None,
    totp_secret: str | None = None,
) -> dict[str, Any]:
    """Log into old.reddit.com and store an encrypted session returning an opaque bearer token."""
    settings, store, _, _ = get_app_state(request)
    session = RedditSession(
        username=username,
        password=password,
        min_delay=settings.min_delay,
        otp=otp,
        totp_secret=totp_secret,
        user_agent=settings.user_agent,
        proxy_url=settings.outbound_proxy or None,
    )
    session.login()
    token = store.mint(session, password=password, totp_secret=totp_secret)
    return _build_token_response(token, settings, session.username)


def mint_cookie_token(
    request: Request,
    reddit_session_cookie: str | None = None,
    cookies: list[dict[str, Any]] | None = None,
    cookie_header: str | None = None,
) -> dict[str, Any]:
    """Verify a browser `reddit_session` cookie (or full cookie list) and store behind a token."""
    settings, store, _, _ = get_app_state(request)
    session = RedditSession.from_cookie(
        reddit_session_cookie=reddit_session_cookie,
        cookies=cookies,
        cookie_header=cookie_header,
        min_delay=settings.min_delay,
        user_agent=settings.user_agent,
        proxy_url=settings.outbound_proxy or None,
    )
    token = store.mint(session, password="")
    return _build_token_response(token, settings, session.username)
