"""Application configuration loaded from environment variables."""
from dataclasses import dataclass
import os

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional in minimal test environments
    def load_dotenv(*_args, **_kwargs):
        return False


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8080
    store_path: str = "data/sessions.json"
    key_path: str = "data/sessions.key"
    master_key: str = ""
    min_delay: float = 1.0
    max_ratelimit_wait: float = 10.0
    session_ttl_seconds: int = 30 * 24 * 3600
    allow_scrape_fallback: bool = True
    allow_raw_act: bool = False
    api_key: str = ""
    protect_public_routes: bool = False

    client_id: str = ""
    client_secret: str = ""
    username: str = ""
    password: str = ""
    refresh_token: str = ""
    redirect_uri: str = "http://localhost:8080/oauth/callback"
    user_agent: str = "web:auto-api:v2.0 (by /u/auto-api)"
    # Infinity-For-Reddit / Patcheddit OAuth knobs.
    oauth_grant: str = "auto"  # auto | user | installed
    oauth_always_show_media: bool = True
    oauth_sr_detail: bool = True
    oauth_device_id: str = ""
    reddit_cookies_json: str = ""
    outbound_proxy: str = ""

    @property
    def oauth_has_app_auth(self) -> bool:
        """True when an OAuth client ID is configured (installed or script/web app)."""
        return bool(self.client_id)

    @property
    def oauth_has_user_auth(self) -> bool:
        """True when user-scoped OAuth auth (refresh token or password grant) is configured."""
        return bool(
            self.client_id
            and (self.refresh_token or (self.username and self.password))
        )

    @property
    def oauth_installed_only(self) -> bool:
        """True when only Reddit's anonymous ``installed_client`` grant may be used."""
        return (self.oauth_grant or "").strip().lower() == "installed"


def load_settings(env_file: str | None = None) -> Settings:
    """Load settings from `.env` (if present) and process environment."""
    load_dotenv(dotenv_path=env_file)
    is_render = _parse_bool(os.getenv("RENDER"), False)
    default_host = "0.0.0.0" if is_render else "127.0.0.1"
    render_url = os.getenv("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
    default_redirect = (
        f"{render_url}/oauth/callback" if render_url else "http://localhost:8080/oauth/callback"
    )
    return Settings(
        host=os.getenv("HOST") or default_host,
        port=int(os.getenv("PORT", "8080")),
        store_path=os.getenv("STORE_PATH", "data/sessions.json"),
        key_path=os.getenv("STORE_KEY_PATH", "data/sessions.key"),
        master_key=os.getenv("MASTER_KEY", ""),
        min_delay=float(os.getenv("MIN_DELAY", "1.0")),
        max_ratelimit_wait=float(os.getenv("MAX_RATELIMIT_WAIT", "10.0")),
        session_ttl_seconds=int(os.getenv("SESSION_TTL_SECONDS", str(30 * 24 * 3600))),
        allow_scrape_fallback=_parse_bool(os.getenv("ALLOW_SCRAPE_FALLBACK"), True),
        allow_raw_act=_parse_bool(os.getenv("ALLOW_RAW_ACT"), False),
        api_key=os.getenv("API_KEY", ""),
        protect_public_routes=_parse_bool(os.getenv("PROTECT_PUBLIC_ROUTES"), False),
        client_id=os.getenv("REDDIT_CLIENT_ID", ""),
        client_secret=os.getenv("REDDIT_CLIENT_SECRET", ""),
        username=os.getenv("REDDIT_USERNAME", ""),
        password=os.getenv("REDDIT_PASSWORD", ""),
        refresh_token=os.getenv("REDDIT_REFRESH_TOKEN", ""),
        redirect_uri=os.getenv("REDDIT_REDIRECT_URI") or default_redirect,
        user_agent=os.getenv(
            "REDDIT_USER_AGENT",
            "web:auto-api:v2.0 (by /u/auto-api)",
        ),
        oauth_grant=(os.getenv("REDDIT_OAUTH_GRANT") or "auto").strip().lower(),
        oauth_always_show_media=_parse_bool(os.getenv("REDDIT_ALWAYS_SHOW_MEDIA"), True),
        oauth_sr_detail=_parse_bool(os.getenv("REDDIT_SR_DETAIL"), True),
        oauth_device_id=os.getenv("REDDIT_DEVICE_ID", "").strip(),
        reddit_cookies_json=os.getenv("REDDIT_COOKIES_JSON", ""),
        outbound_proxy=os.getenv("OUTBOUND_PROXY", ""),
    )
