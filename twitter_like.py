"""Like X tweet для Hub drip_x_tweet квестов (HAR: x.comlikepost.har)."""
from __future__ import annotations

import re
from typing import Callable

from curl_cffi import requests as curl_requests

from http_session import create_antidetect_session, proxied_post
from twitter_connect import _bootstrap_twitter_ct0, _twitter_api_headers

LogFn = Callable[[str, str], None]

# x.comlikepost.har — FavoriteTweet
FAVORITE_TWEET_QUERY_ID = "lI07N6Otwv1PhnEgXILM7A"
FAVORITE_TWEET_URL = (
    f"https://x.com/i/api/graphql/{FAVORITE_TWEET_QUERY_ID}/FavoriteTweet"
)

# xethracoomentlikeclaim.har — Like Tweet (Collab)
DEFAULT_LIKE_ETHRA_TWEET_ID = "2067615830737596572"
DEFAULT_LIKE_ETHRA_TWEET_URL = (
    f"https://x.com/EthraShip/status/{DEFAULT_LIKE_ETHRA_TWEET_ID}"
)


class TwitterLikeError(Exception):
    pass


def tweet_id_from_url(url: str) -> str:
    raw = (url or "").strip()
    m = re.search(r"/status/(\d+)", raw)
    if m:
        return m.group(1)
    if raw.isdigit():
        return raw
    raise TwitterLikeError(f"не удалось извлечь tweet_id из {url[:80]!r}")


def like_tweet_for_hub(
    *,
    proxy_url: str,
    fingerprint: dict[str, str],
    auth_token: str,
    tweet_id: str | None = None,
    tweet_url: str | None = None,
    ct0_hint: str | None = None,
    log: LogFn | None = None,
) -> bool:
    """POST graphql/FavoriteTweet перед Hub /complete drip_x_tweet."""
    _log = log or (lambda _m, _l: None)
    auth_token = (auth_token or "").strip()
    if not auth_token:
        raise TwitterLikeError("нет twitter_token")

    tid = (tweet_id or "").strip()
    if not tid and tweet_url:
        tid = tweet_id_from_url(tweet_url)
    if not tid:
        tid = DEFAULT_LIKE_ETHRA_TWEET_ID

    tw_session, _ = create_antidetect_session(proxy_url, fingerprint)
    ct0 = _bootstrap_twitter_ct0(
        tw_session, auth_token, ct0_hint=ct0_hint, log=log
    )
    ua = tw_session.headers.get("User-Agent") or ""
    referer = tweet_url or f"https://x.com/i/status/{tid}"
    hdrs = _twitter_api_headers(
        ct0,
        ua,
        auth_token=auth_token,
        referer=referer,
    )
    hdrs["content-type"] = "application/json"
    payload = {
        "variables": {"tweet_id": tid},
        "queryId": FAVORITE_TWEET_QUERY_ID,
    }
    _log(f"X: like tweet {tid}…", "warn")
    resp = proxied_post(
        tw_session,
        FAVORITE_TWEET_URL,
        headers=hdrs,
        json=payload,
        timeout=35,
    )
    if resp.status_code in (200, 201):
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            data = {}
        fav = (
            (data.get("data") or {}).get("favorite_tweet")
            if isinstance(data, dict)
            else None
        )
        if isinstance(fav, str) and fav.lower() == "done":
            _log(f"like tweet {tid} OK", "ok")
            return True
        if "errors" not in str(data):
            _log(f"like tweet {tid} HTTP 200", "ok")
            return True
    body = (resp.text or "")[:250]
    if resp.status_code == 403 and "already" in body.lower():
        _log(f"tweet {tid} уже лайкнут", "ok")
        return True
    _log(f"like tweet {tid} HTTP {resp.status_code}: {body}", "warn")
    return False
