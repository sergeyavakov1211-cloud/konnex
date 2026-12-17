"""Follow X accounts для Hub drip_x_follow квестов (HAR: Follow Arc + Follow X)."""
from __future__ import annotations

from typing import Callable
from urllib.parse import quote

from curl_cffi import requests as curl_requests

from http_session import create_antidetect_session, proxied_get, proxied_post
from twitter_connect import _bootstrap_twitter_ct0, _twitter_api_headers

LogFn = Callable[[str, str], None]

# hub.konnex.worldclaim_and_arcclaim.har
DEFAULT_FOLLOW_ARC_RULE_ID = "a5441e96-76aa-4fae-850c-04666ed8ec1f"
DEFAULT_FOLLOW_KONNEX_X_RULE_ID = "c4c38ed7-3bc3-4ea0-b792-aa31e1f2924c"
DEFAULT_FOLLOW_X_HANDLES: dict[str, str] = {
    DEFAULT_FOLLOW_ARC_RULE_ID: "TheARCTERMINAL",
    DEFAULT_FOLLOW_KONNEX_X_RULE_ID: "konnex_world",
}


class TwitterFollowError(Exception):
    pass


def _normalize_screen_name(handle: str) -> str:
    h = (handle or "").strip().lstrip("@")
    if not h:
        raise TwitterFollowError("пустой screen_name")
    return h


def follow_x_screen_name(
    tw_session: curl_requests.Session,
    auth_token: str,
    ct0: str,
    screen_name: str,
    *,
    log: LogFn | None = None,
) -> bool:
    """POST friendships/create.json для @screen_name."""
    _log = log or (lambda _m, _l: None)
    handle = _normalize_screen_name(screen_name)
    ua = tw_session.headers.get("User-Agent") or ""
    hdrs = _twitter_api_headers(
        ct0,
        ua,
        auth_token=auth_token,
        referer=f"https://x.com/{handle}",
    )
    qs = quote(handle, safe="")
    for base in ("https://api.x.com", "https://api.twitter.com"):
        url = f"{base}/1.1/friendships/create.json?screen_name={qs}"
        try:
            resp = proxied_post(tw_session, url, headers=hdrs, timeout=30)
        except Exception as exc:  # noqa: BLE001
            _log(f"follow @{handle} {base}: {exc}", "warn")
            continue
        if resp.status_code in (200, 201, 204):
            _log(f"follow @{handle} OK", "ok")
            return True
        body = (resp.text or "")[:200]
        if resp.status_code == 403 and "already" in body.lower():
            _log(f"уже подписан на @{handle}", "ok")
            return True
        _log(f"follow @{handle} HTTP {resp.status_code}: {body}", "warn")
    return False


def is_following_screen_name(
    tw_session: curl_requests.Session,
    auth_token: str,
    ct0: str,
    screen_name: str,
) -> bool:
    handle = _normalize_screen_name(screen_name)
    ua = tw_session.headers.get("User-Agent") or ""
    hdrs = _twitter_api_headers(ct0, ua, auth_token=auth_token)
    qs = quote(handle, safe="")
    for base in ("https://api.x.com", "https://api.twitter.com"):
        url = f"{base}/1.1/friendships/show.json?screen_name={qs}"
        try:
            resp = proxied_get(tw_session, url, headers=hdrs, timeout=25)
        except Exception:  # noqa: BLE001
            continue
        if resp.status_code != 200:
            continue
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            continue
        if data.get("relationship", {}).get("following"):
            return True
    return False


def follow_x_accounts_for_hub(
    *,
    proxy_url: str,
    fingerprint: dict[str, str],
    auth_token: str,
    ct0_hint: str | None = None,
    screen_names: list[str] | None = None,
    log: LogFn | None = None,
) -> dict[str, bool]:
    """Подписка на список @handle перед Hub /complete drip_x_follow."""
    _log = log or (lambda _m, _l: None)
    auth_token = (auth_token or "").strip()
    if not auth_token:
        raise TwitterFollowError("нет twitter_token")
    tw_session, _ = create_antidetect_session(proxy_url, fingerprint)
    ct0 = _bootstrap_twitter_ct0(
        tw_session, auth_token, ct0_hint=ct0_hint, log=log
    )
    handles = screen_names or list(DEFAULT_FOLLOW_X_HANDLES.values())
    # unique preserve order
    seen: set[str] = set()
    unique: list[str] = []
    for h in handles:
        key = h.lower().lstrip("@")
        if key in seen:
            continue
        seen.add(key)
        unique.append(h)

    out: dict[str, bool] = {}
    for handle in unique:
        if is_following_screen_name(tw_session, auth_token, ct0, handle):
            _log(f"@{handle} уже в following", "ok")
            out[handle] = True
            continue
        out[handle] = follow_x_screen_name(
            tw_session, auth_token, ct0, handle, log=log
        )
    return out
