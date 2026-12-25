# Unified Reddit API

A modular FastAPI gateway that implements **the Infinity-For-Reddit OAuth method exactly as Patcheddit patches it into
third-party Reddit apps**.

- Credential model, request parameters, retry/refresh behaviour and route fallbacks come from
  [Patcheddit](https://github.com/wchill/patcheddit) (`spoofClientPatch`, `OAuthSettings`, `RedditInfoResponsePatch`,
  `MoreChildrenResponsePatch`, `RAllPatch`, `RedditCommentContext`) using the RedReader 1.27 default client.
- The network surface mirrors [Infinity-For-Reddit](https://github.com/Docile-Alligator/Infinity-For-Reddit)'s
  `RedditAPI` / `RedditAPIKt` retrofit interfaces (`raw_json=1`, `always_show_media=1`, `sr_detail=1`,
  `authorize.compact`, `device_id=DO_NOT_TRACK_THIS_DEVICE`, empty-secret Basic auth).
- A cookie-session broker and an `old.reddit.com` scrape fallback are kept as resilience layers for hosts where Reddit
  refuses OAuth traffic.

```text
api.py                          # Uvicorn launcher
render.yaml                     # Render Web Service Blueprint
app/
├── config.py                   # Env settings, Render auto-detection, OAuth grant mode
├── errors.py                   # HTTP/upstream error hierarchy (incl. RedditUnavailableError)
├── normalizers.py              # Validators, canonical schemas, Patcheddit block detectors
├── patcheddit_shims.py         # Documented client profiles (Infinity / RedReader)
├── http_client.py              # Thread-safe RateLimitedSession, retries, 429 backoff, Reddit throttle
├── session_store.py            # Fernet-encrypted atomic store (key stored separately) + TTL
├── dependencies.py             # Bearer/API-key auth & backend dispatch (session -> OAuth -> scrape)
├── clients/
│   ├── base.py                 # Shared reads + Patcheddit /api/info & /api/morechildren shims
│   ├── oauth.py                # Infinity/Patcheddit OAuth2 client (installed_client / refresh_token / code / password)
│   ├── reddit_session.py       # old.reddit.com cookie + modhash client (login or cookie import)
│   └── scrape.py               # Anonymous old.reddit.com JSON + BeautifulSoup HTML fallback
└── routers/
    ├── auth.py                 # /health, /api/v1/me, /auth/*, /oauth/*
    ├── reads.py                # Infinity read surface + /frontpage, /comments/*, /inbox, /saved, /search
    └── writes.py               # /vote, /save, /hide, /comment, /submit, /subscribe, /post/*, /message
```

## The Infinity / Patcheddit OAuth method

| Piece | What Patcheddit / Infinity does | What this service does |
| --- | --- | --- |
| Anonymous grant | `POST /api/v1/access_token` with `grant_type=https://oauth.reddit.com/grants/installed_client`, `device_id=DO_NOT_TRACK_THIS_DEVICE`, `Basic base64(client_id:)` | identical (`REDDIT_DEVICE_ID` overrides the device id) |
| Signed-in grant | `grant_type=refresh_token`, same empty-secret Basic header | identical, and it wins over the anonymous grant when `REDDIT_REFRESH_TOKEN` is set |
| Consent URL | `https://www.reddit.com/api/v1/authorize.compact`, `duration=permanent`, Infinity's full scope string | identical (`/oauth/authorize-url`) |
| Read URL | `https://oauth.reddit.com` + `raw_json=1` (`always_show_media=1`, `sr_detail=1`) | identical on every read |
| Token errors | 401/403 → refresh once, replay; if still failing the app falls back to anonymous | identical, per OAuth client ID (600 req / 10 min budget) |
| `/api/info`, `/by_id` | HTML 403 → focused `/r/{sr}/about.json` and `/comments/{id}.json` lookups | identical (`t1_` lookups use the comment→post index, like `RedditCommentContext`) |
| `/api/morechildren` | HTML 403 → focused comment listings | identical (`things` placeholders + flattened comments) |
| `/r/all`, `/r/all-*` | rewrite the path to `…/.json` | identical |
| Hidden posts | 403 JSON `reason=private|banned|quarantined` counts as missing | identical |

Patcheddit's RedReader 1.27 default client (`yH0aTnJEt6qUgGn835B4vg`, redirect `redreader://rr_oauth_redir`,
UA `org.quantumbadger.redreader/1.27`) is used automatically when `REDDIT_CLIENT_ID` is empty, so the gateway reads
Reddit out of the box. Set `REDDIT_CLIENT_ID` (redirect `infinity://localhost`) only if you want a private client and
its own 600 req / 10 min budget.

## Adding an account (votes, replies, saves)

The gateway behaves like an Infinity install: anonymous `installed_client` reads until you sign in, then every
call acts as your account. Two ways:

- **Persistent:** set `REDDIT_REFRESH_TOKEN` (and let it restart).
- **Runtime, as Infinity does:** `POST /oauth/sign-in` with the refresh token, or the deep-link handoff
  (`code=…` / `access_token=…`). It is kept in memory for this process, so re-send after a redeploy.

```bash
curl -X POST "$URL/oauth/sign-in" -H "X-API-Key: $API_KEY" \
     -H "Content-Type: application/json" -d '{"refresh_token": "..."}'
# -> {"ok": true, "grant": "code_refresh", "account": "yourname"}
```

After that `/vote` (`direction: 1` up, `-1` down, `0` clear), `/comment` (reply to a `t1_` comment or `t3_` post),
`/save`, `/submit`, `/subscribe`, `/hide`, `/edit`, `/delete` all run as the account. `GET /health` reports
`oauth_writes: true`.

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

## Deploying on Render

1. Push this repo to GitHub and create a **Blueprint** from [render.yaml](render.yaml) (or a **Python Web Service**:
   build `pip install -r requirements.txt`, start `uvicorn app.main:app --host 0.0.0.0 --port $PORT --workers 1`,
   health check `/health`).
2. Render generates `API_KEY` and `MASTER_KEY`. Send `X-API-Key: <API_KEY>` (or `Authorization: Bearer <API_KEY>`) on
   protected calls.
3. OAuth variables:
   - **Default:** leave `REDDIT_CLIENT_ID` empty and Patcheddit's RedReader client is used (reads work immediately).
   - **Signed-in:** set `REDDIT_REFRESH_TOKEN`, or call `POST /oauth/sign-in` after deploy.
   - **Own client:** set `REDDIT_CLIENT_ID` to an installed app from <https://www.reddit.com/prefs/apps/>
     (redirect `infinity://localhost`), with `REDDIT_USER_AGENT` in Infinity's form (empty = RedReader's UA).
   - `REDDIT_OAUTH_GRANT=auto|user|installed` - `auto` mirrors a patched app (saved session first, anonymous
     otherwise), `user` requires the refresh token, `installed` serves anonymous reads only.
4. **Reddit blocks most datacenter IP ranges**, including Render's, on both `oauth.reddit.com` and the token endpoint.
   If `/health` is up but reads return 403 blocks, set `OUTBOUND_PROXY` to a residential/ISP HTTP(S)/SOCKS proxy. All
   Reddit traffic (OAuth and scrape) honours it.
5. `/auth/sessions` stays admin-only (`X-API-Key`). Render's disk is ephemeral: attach a Persistent Disk and set
   `STORE_PATH=/var/data/sessions.json` + `STORE_KEY_PATH=/var/data/sessions.key` if you use `/auth/login` brokers.

`GET /health` reports the active grant:

```json
{"status": "ok", "oauth_reads": true, "oauth_writes": true, "oauth_grant": "code_refresh",
 "oauth_grants": ["code_refresh", "installed_client"], "scrape_fallback": true, ...}
```

## Endpoint Map

Infinity-shaped routes (need `REDDIT_CLIENT_ID` or a bearer session):

| Route | Infinity call it replaces |
| --- | --- |
| `GET /api/v1/me` | `getMyInfo` |
| `GET /r/{sub}/posts?sort=&t=&after=` | `getSubredditBestPosts*` |
| `GET /r/{sub}/about`, `/r/{sub}/rules`, `/r/{sub}/flairs?kind=link|user_v2`, `/r/{sub}/wiki/{page}` | `getSubredditData*`, `getRules*`, `getFlairs`, `getUserFlairs`, `getWikiPage` |
| `GET /comments/{id}`, `/comments/{id}/raw`, `/comments/{id}/comment/{cid}`, `/comments/{id}/more?children=` | `getPostAndCommentsById*`, `getPostAndCommentsSingleThreadById*`, `moreChildren*` |
| `GET /by_id/{fullnames}`, `/info?id=&sr_name=&link_id=` | `getInfo*` |
| `GET /user/{u}/about`, `/user/{u}/posts`, `/user/{u}/comments`, `/user/{u}/saved-comments` | `getUserData*`, `getUserPosts*`, `getUserComments*`, `getUserSavedCommentsOauth` |
| `GET /subreddits/mine/{subscriber|moderator}`, `/subreddits/search?q=`, `/users/search?q=` | `getSubscribedThing`, `getModeratedSubreddits`, `searchSubreddits`, `searchUsers` |
| `GET /reddit/{path}` | authenticated passthrough for the remaining `oauth.reddit.com` reads |

Writes (`/vote`, `/save`, `/unsave`, `/hide`, `/unhide`, `/comment`, `/submit`, `/post/{fullname}`, `/delete/{fullname}`,
`/subscribe`, `/message`) need a signed-in grant (`REDDIT_REFRESH_TOKEN`, an exchanged code, or `/auth/login`).

Public reads (`/frontpage`, `/r/{sub}/posts`, `/inbox`, `/saved`, `/search`) dispatch as
**bearer session → OAuth → cookie session → scrape fallback**, so they keep working even when Reddit blocks OAuth.

## Logged-In Read & Write Modes

1. **OAuth2 User Mode (recommended on Render)** - `REDDIT_CLIENT_ID` (+ `REDDIT_REFRESH_TOKEN`), or
   `GET /oauth/authorize-url` → Reddit consent → `/oauth/callback` (or `POST /oauth/exchange`).
2. **Per-user Session Broker** - `POST /auth/login` (credentials + optional `otp`) or `POST /auth/cookie`
   (`reddit_session` cookie), then `Authorization: Bearer <token>`.
3. **Anonymous Reads** - `installed_client` OAuth first, `old.reddit.com` JSON/HTML scrape second.

## Tests

```bash
pip install -r requirements.txt pytest httpx
python -m pytest -q
```

The suite is fully mocked (no network, no Reddit account required).
