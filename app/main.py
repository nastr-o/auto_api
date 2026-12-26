"""FastAPI application factory wiring lifespan, error handling, and modular routers."""
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.clients.oauth import OAuthClient  # noqa: F401 - re-exported for existing imports
from app.clients.scrape import ScrapeClient
from app.config import Settings, load_settings
from app.errors import RedditAPIError
from app.persistent_oauth import PersistentOAuthClient
from app.routers import auth, reads, writes
from app.session_store import SessionStore


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Unified Reddit FastAPI application."""
    cfg = settings or load_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        application.state.settings = cfg
        application.state.store = store = SessionStore(
            path=cfg.store_path,
            key_path=cfg.key_path,
            master_key=cfg.master_key,
            ttl_seconds=cfg.session_ttl_seconds,
            user_agent=cfg.user_agent,
            proxy_url=cfg.outbound_proxy or None,
        )
        application.state.oauth = PersistentOAuthClient(cfg, store)
        application.state.scrape = ScrapeClient(cfg)
        yield

    application = FastAPI(
        title="Unified Reddit API",
        description=(
            "FastAPI Reddit gateway supporting multi-user cookie sessions, "
            "official OAuth2 credentials, and old.reddit.com scrape fallback."
        ),
        version="2.0.0",
        lifespan=lifespan,
    )

    @application.exception_handler(RedditAPIError)
    async def handle_reddit_error(_request: Request, exc: RedditAPIError) -> JSONResponse:
        headers: dict[str, str] = {}
        if exc.retry_after is not None:
            headers["Retry-After"] = str(int(max(1, round(exc.retry_after))))
        payload: dict[str, Any] = {"detail": exc.message}
        if exc.upstream_status is not None:
            payload["upstream_status"] = exc.upstream_status
        return JSONResponse(status_code=exc.status_code, content=payload, headers=headers)

    application.include_router(auth.router)
    application.include_router(reads.router)
    application.include_router(writes.router)
    return application


app = create_app()
