# Unified Reddit API

A modular FastAPI gateway inspired by **Infinity-For-Reddit** (official OAuth2 flows for anonymous `installed_client` reads and logged-in `refresh_token`/`authorization_code`/`password` reads & writes) and **Patcheddit / old.reddit** (resilient JSON/HTML fallbacks, `/comments/{id}.json` tree parsing, and cookie + modhash sessions).

## Architecture

```text
api.py                      # Uvicorn launcher
render.yaml                 # Render Web Service Blueprint
app/
├── config.py               # Environment settings & Render auto-detection
├── errors.py               # Typed HTTP/upstream exception hierarchy
├── models.py               # Pydantic request schemas
├── normalizers.py          # Input validators & canonical post/comment schemas
├── http_client.py          # Thread-safe RateLimitedSession, retries, 429 backoff, JSON cookies
├── session_store.py        # Fernet-encrypted atomic store (key stored separately) + TTL
├── dependencies.py         # Bearer/API-key auth & backend dispatch (session -> OAuth -> scrape)
├── clients/
│   ├── base.py             # Shared RedditReadMixin / RedditAuthenticatedReadMixin & payload builders
│   ├── oauth.py            # OAuth2 client (installed_client, authorization_code, refresh_token, password)
│   ├── reddit_session.py   # old.reddit.com cookie + modhash client (login or cookie import)
│   └── scrape.py           # Anonymous old.reddit.com JSON + BeautifulSoup HTML fallback
└── routers/
    ├── auth.py             # /health, /auth/login, /auth/cookie, /oauth/*, /auth/me, /auth/sessions, /auth/logout
    ├── reads.py            # /frontpage, /r/*/posts, /r/*/about, /comments/*, /user/*/posts, /inbox, /saved, /search
    └── writes.py           # /vote, /save, /unsave, /comment, /submit, /subscribe, /post/*, /edit, /message, /raw/act
```

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

## Deploying on Render

Hosting on Render hides your residential IP from both API callers and Reddit:

1. Push this repo to GitHub/GitLab and create a **Blueprint** (using [render.yaml](file:///home/ghost/Projects/auto_api/render.yaml)) or a **Python Web Service** with:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `uvicorn app.main:app --host 0.0.0.0 --port $PORT --workers 1`
   - **Health Check Path**: `/health`
2. Set Environment Variables in Render:
   - `API_KEY` and `MASTER_KEY` (auto-generated in `render.yaml`)
   - `PROTECT_PUBLIC_ROUTES=true` (blocks unauthenticated callers from using your Render instance as an open proxy)
   - **Recommended on cloud/Render IPs**: configure OAuth2 (`REDDIT_CLIENT_ID`, optional `REDDIT_CLIENT_SECRET`, and `REDDIT_REFRESH_TOKEN`), since Reddit often `403`/`429`-blocks unauthenticated scraping from datacenter IPs while serving official OAuth2 reliably.
   - Set your Reddit app's redirect URI in `reddit.com/prefs/apps` to `https://<your-service>.onrender.com/oauth/callback` if using `/oauth/authorize-url`.
3. **Persistence note**: Render's default filesystem resets on deploy/restart. Either use stateless OAuth2 (`REDDIT_REFRESH_TOKEN` in Render env vars) or attach a Render Persistent Disk and set `STORE_PATH=/var/data/sessions.json` and `STORE_KEY_PATH=/var/data/sessions.key`.

## Logged-In Read & Write Modes

1. **OAuth2 User Mode (Recommended on Render)**
   - Set `REDDIT_CLIENT_ID` (leave `REDDIT_CLIENT_SECRET` blank for installed apps) plus `REDDIT_REFRESH_TOKEN`, or run `GET /oauth/authorize-url` -> Reddit consent -> `/oauth/callback` to obtain a refresh token.
2. **Per-user Session Broker (`Authorization: Bearer <token>`)**
   - `POST /auth/login` (credentials + optional `otp`/`totp_secret`) or `POST /auth/cookie` (`reddit_session` cookie).
   - Send `Authorization: Bearer <access_token>` on reads (`/frontpage`, `/inbox`, `/saved`, `/r/{subreddit}/posts`) and writes (`/vote`, `/comment`, `/submit`, `/save`, `/unsave`, `/subscribe`, `/post/{fullname}`, `/message`).
3. **Anonymous Reads (`installed_client` OAuth -> Scrape Fallback)**
   - Public endpoints try `OAuthClient` first and fall back to `ScrapeClient` (`old.reddit.com` JSON -> HTML).
