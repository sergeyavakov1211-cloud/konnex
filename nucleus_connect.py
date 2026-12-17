"""Nucleus.codes — вход через X (Twitter) OAuth2 PKCE (из connectnucleus HAR)."""
from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from curl_cffi import requests as curl_requests

from http_session import create_antidetect_session, proxied_get
from twitter_connect import TwitterConnectError, approve_twitter_oauth

LogFn = Callable[[str, str], None]

API_BASE = "https://api.nucleus.codes"
LOGIN_X_URL = f"{API_BASE}/v1/auth/login/x"
SITE_ORIGIN = "https://nucleus.codes"
NUCLEUS_ME_URL = f"{API_BASE}/v1/users/me"
NUCLEUS_LINKED_URL = f"{API_BASE}/v1/users/me/linked_accounts"

# Из connectnucleus.codes.har (OAuth2 PKCE S256, отдельный client_id от Hub Snag)
NUCLEUS_X_OAUTH = {
    "client_id": "eHFnbzhTckkxYU1MV0FYRzVhSng6MTpjaQ",
    "redirect_uri": "https://api.nucleus.codes/v1/auth/x/callback",
    "scope": "tweet.read users.read offline.access",
    "code_challenge_method": "S256",
    "response_type": "code",
    "prompt": "consent",
}


def _nucleus_headers(*, document: bool = False) -> dict[str, str]:
    hdrs = {
        "Accept": "application/json, text/plain, */*",
        "Origin": SITE_ORIGIN,
        "Referer": f"{SITE_ORIGIN}/",
    }
    if document:
        hdrs["Accept"] = (
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        )
        hdrs["Sec-Fetch-Dest"] = "document"
        hdrs["Sec-Fetch-Mode"] = "navigate"
        hdrs["Sec-Fetch-Site"] = "same-site"
        hdrs["Upgrade-Insecure-Requests"] = "1"
    return hdrs


def is_nucleus_oauth_url(url: str) -> bool:
    lower = url.lower()
    return "oauth2/authorize" in lower and (
        "api.nucleus.codes" in lower
        or "redirect_uri=https%3a%2f%2fapi.nucleus.codes" in lower
    )


def is_nucleus_callback_url(url: str) -> bool:
    return "api.nucleus.codes/v1/auth/x/callback" in url.lower() and "code=" in url


def parse_nucleus_redirect_tokens(url: str) -> dict[str, str]:
    """Токены из redirect nucleus.codes/?access_token=...&user_id=..."""
    parsed = urlparse(url)
    if "nucleus.codes" not in (parsed.netloc or ""):
        return {}
    qs = parse_qs(parsed.query)
    out: dict[str, str] = {}
    for key in ("access_token", "user_id", "role", "expiry"):
        if key in qs and qs[key]:
            out[key] = qs[key][0]
    return out


def start_nucleus_x_login(
    nucleus_session: curl_requests.Session,
    *,
    log: LogFn | None = None,
) -> str:
    """
    GET /v1/auth/login/x → Location на X OAuth (state + code_challenge на сервере Nucleus).
    Важно: тот же nucleus_session нужен для callback.
    """
    _log = log or (lambda _m, _l: None)
    resp = proxied_get(
        nucleus_session,
        LOGIN_X_URL,
        headers=_nucleus_headers(document=True),
        allow_redirects=False,
        timeout=30,
    )
    location = resp.headers.get("Location") or resp.headers.get("location")
    if not location and resp.status_code in (301, 302, 307, 308):
        raise TwitterConnectError(
            f"Nucleus login/x HTTP {resp.status_code} без Location"
        )
    if not location:
        raise TwitterConnectError(f"Nucleus login/x HTTP {resp.status_code}: нет OAuth redirect")
    if not is_nucleus_oauth_url(location) and "x.com/i/oauth2/authorize" not in location:
        raise TwitterConnectError(f"Неожиданный redirect Nucleus: {location[:120]}")
    _log(f"Nucleus OAuth: {location[:100]}…", "ok")
    return location


def complete_nucleus_x_callback(
    nucleus_session: curl_requests.Session,
    callback_url: str,
    *,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    GET api.nucleus.codes/v1/auth/x/callback?code=... (тот же session, что login/x).
    → redirect на nucleus.codes/?access_token=JWT
    """
    _log = log or (lambda _m, _l: None)
    if not is_nucleus_callback_url(callback_url):
        raise TwitterConnectError(
            f"Callback не Nucleus X: {callback_url[:100]}"
        )
    resp = proxied_get(
        nucleus_session,
        callback_url,
        headers=_nucleus_headers(document=True),
        allow_redirects=True,
        timeout=60,
    )
    final_url = str(resp.url)
    tokens = parse_nucleus_redirect_tokens(final_url)
    if not tokens.get("access_token"):
        # иногда цепочка 307 — проверить history
        loc = resp.headers.get("Location") or ""
        if loc:
            tokens = parse_nucleus_redirect_tokens(
                loc if loc.startswith("http") else f"{SITE_ORIGIN}{loc}"
            )
    if not tokens.get("access_token"):
        raise TwitterConnectError(
            f"Nucleus callback без access_token (final URL: {final_url[:120]})"
        )
    _log(
        f"✅ Nucleus X login user_id={tokens.get('user_id', '?')[:12]}…",
        "ok",
    )
    return {
        "access_token": tokens["access_token"],
        "user_id": tokens.get("user_id"),
        "role": tokens.get("role"),
        "callback_url": callback_url,
        "final_url": final_url,
    }


def warm_nucleus_after_login(
    *,
    proxy_url: str,
    fingerprint: dict[str, str],
    access_token: str,
    log: LogFn | None = None,
) -> None:
    """После X login — как в браузере: /users/me и загрузка nucleus.codes с токеном."""
    _log = log or (lambda _m, _l: None)
    session, _ = create_antidetect_session(proxy_url, fingerprint)
    api_hdrs = {
        **_nucleus_headers(),
        "Authorization": f"Bearer {access_token}",
    }
    for url in (NUCLEUS_ME_URL, NUCLEUS_LINKED_URL):
        try:
            r = proxied_get(session, url, headers=api_hdrs, timeout=30)
            if r.status_code == 200:
                _log(f"Nucleus API OK: {url.split('/')[-1]}", "ok")
        except Exception as exc:  # noqa: BLE001
            _log(f"Nucleus API {url}: {exc}", "warn")
    try:
        proxied_get(
            session,
            f"{SITE_ORIGIN}/",
            headers=_nucleus_headers(document=True),
            allow_redirects=True,
            timeout=30,
        )
        proxied_get(
            session,
            f"{SITE_ORIGIN}/?access_token={access_token}",
            headers=_nucleus_headers(document=True),
            allow_redirects=True,
            timeout=30,
        )
    except Exception as exc:  # noqa: BLE001
        _log(f"Nucleus site warm: {exc}", "warn")


def connect_nucleus_via_twitter(
    *,
    proxy_url: str,
    fingerprint: dict[str, str],
    auth_token: str,
    ct0_hint: str | None = None,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    Полный цикл: login/x → X OAuth (auth_token) → callback → access_token.
    """
    _log = log or (lambda _m, _l: None)
    nucleus_session, _ = create_antidetect_session(proxy_url, fingerprint)
    oauth_url = start_nucleus_x_login(nucleus_session, log=log)

    tw_session, _ = create_antidetect_session(proxy_url, fingerprint)
    callback_url = approve_twitter_oauth(
        tw_session,
        auth_token,
        oauth_url,
        oauth_defaults=NUCLEUS_X_OAUTH,
        ct0_hint=ct0_hint,
        log=log,
        allow_nucleus_callback=True,
    )
    if not is_nucleus_callback_url(callback_url):
        raise TwitterConnectError(
            f"После X OAuth ожидался Nucleus callback, получено: {callback_url[:120]}"
        )

    result = complete_nucleus_x_callback(
        nucleus_session, callback_url, log=log
    )
    result["oauth_authorize_url"] = oauth_url
    return result
