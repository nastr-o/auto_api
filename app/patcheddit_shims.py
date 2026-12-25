"""Shared Patcheddit API shims for third-party Reddit clients.

Patcheddit (https://github.com/wchill/patcheddit) ships two ResponseShims that every supported
client reuses:

* ``RedditInfoResponsePatch`` - ``/api/info``, ``/by_id/*`` and other lookups answered with an HTML
  403 (no ``WWW-Authenticate``) are replayed as focused requests (``/r/{sr}/about.json``,
  ``/comments/{id}.json``, ``/comments/{id}/comment/{cid}.json``).
* ``MoreChildrenResponsePatch`` - ``/api/morechildren`` HTML 403s are replayed as focused comment
  listings instead of failing the "load more comments" action.
* ``RAllPatch`` - ``/r/all`` and ``/r/all-hot``-style paths are rewritten to a ``/.json`` listing.

Infinity-For-Reddit (https://github.com/Docile-Alligator/Infinity-For-Reddit) is the primary
target client, so its ``raw_json=1`` convention is applied to every request. The RedReader
1.27 credentials Patcheddit ships as defaults are the fallback for anonymous access.

The implementations live in ``app.clients.base`` (``info`` / ``_info_focused_fallback`` /
``more_comments`` / ``_more_comments_focused_fallback``) so that OAuth, cookie-session and scrape
clients all share them.
"""
from typing import Any

# Per-client request conventions, mirroring each app's networking layer.
CLIENT_PROFILES: dict[str, dict[str, Any]] = {
    # ml.docilealligator.infinityforreddit: raw_json=1 everywhere, empty-secret refresh grant
    # and the same installed_client device id.
    "infinity": {
        "raw_json": 1,
        "always_show_media": 1,
        "sr_detail": 1,
        "comment_sort_default": "best",
    },
    # org.quantumbadger.redreader: installed_client grant only, no sr_detail/always_show_media.
    "redreader": {
        "raw_json": 1,
        "always_show_media": None,
        "sr_detail": None,
        "comment_sort_default": "top",
    },
}

DEFAULT_CLIENT = "infinity"


def client_profile(name: str | None) -> dict[str, Any]:
    """Return a copy of the named client profile (falls back to Infinity)."""
    key = (name or DEFAULT_CLIENT).strip().lower()
    return dict(CLIENT_PROFILES.get(key, CLIENT_PROFILES[DEFAULT_CLIENT]))
