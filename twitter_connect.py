"""Привязка X (Twitter) к Konnex Hub через OAuth2 PKCE (данные из x.comconnect.har)."""
from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse

from curl_cffi import requests as curl_requests

from http_session import create_antidetect_session, proxied_get, proxied_post

# Публичный bearer веб-клиента X (как в браузере)
TWITTER_BEARER = (
    "AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs%3D1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA"
)
X_OAUTH_AUTHORIZE_API = "https://x.com/i/api/2/oauth2/authorize"

DEFAULT_OAUTH = {
    "client_id": "TVBRYlFuNzg5RVo4QU11b3EzVV86MTpjaQ",
    "redirect_uri": "https://snag-render.com/api/twitter/auth/callback",
    "scope": "users.read tweet.read offline.access",
    "code_challenge_method": "plain",
}

HUB_TWITTER_AUTH = (
    "https://hub.konnex.world/api/twitter/auth"
    "?redirect=https%3A%2F%2Fhub.konnex.world%2Fpoints"
)
CONNECT_X_RULE_ID = "7f46c427-1943-483d-bfdd-88215ee3f48e"

LogFn = Callable[[str, str], None]


class TwitterConnectError(Exception):
    pass


def _is_x_login_or_challenge_page(page_url: str, page_text: str) -> bool:
    """Не путать PKCE / OAuth consent с реальным login/challenge на X."""
    lower_url = page_url.lower()
    lower_text = page_text.lower()
    if "oauth2/authorize" not in lower_url and "twitter.com" not in lower_url and "x.com" not in lower_url:
        return False
    if any(x in lower_url for x in ("/login", "/account/login", "flow/login")):
        return True
    # Страница согласия OAuth (уже залогинен) — не считать login
    if "oauth2/authorize" in lower_url:
        consent_markers = (
            "wants to access your account",
            "wants to access your x account",
            "authorize app",
            "auth_code",
            '"auth_code"',
            "allow this app",
        )
        if any(m in lower_text for m in consent_markers):
            return False
    markers = (
        "sign in to x",
        "log in to x",
        "enter your phone",
        "unusual login activity",
        "verify your identity",
        "account/access",
        "suspended",
        "temporarily locked",
    )
    return any(m in lower_text for m in markers)


def _parse_oauth_query(url: str) -> dict[str, str]:
    parsed = urlparse(url)
    return {k: v[0] for k, v in parse_qs(parsed.query).items()}


def _oauth_authorize_query(oauth_authorize_url: str) -> str:
    """Сырой query из Hub→X redirect (без перекодирования redirect_uri/scope)."""
    query = urlparse(oauth_authorize_url).query
    if not query:
        raise TwitterConnectError("OAuth URL без query — Hub не вернул полный redirect")
    return query


def _oauth_params_from_authorize_url(oauth_authorize_url: str) -> dict[str, str]:
    """Только параметры из URL Hub (не подмешивать DEFAULT_OAUTH / hub DB)."""
    return _parse_oauth_query(oauth_authorize_url)


def _parse_set_cookie_pair(header_value: str) -> tuple[str, str] | None:
    if not header_value:
        return None
    first = header_value.split(";")[0].strip()
    if "=" not in first:
        return None
    name, value = first.split("=", 1)
    return name.strip(), value.strip()


def harvest_response_cookies(resp: Any, hub_cookies: dict[str, str]) -> None:
    """Jar + Set-Cookie headers (важно для __Secure-next-auth.session-token)."""
    try:
        for c in resp.cookies.jar:
            hub_cookies[c.name] = c.value
    except Exception:
        pass
    try:
        for name, value in resp.cookies.items():
            hub_cookies[name] = value
    except Exception:
        pass
    headers = getattr(resp, "headers", None) or {}
    set_cookies: list[str] = []
    if hasattr(headers, "get_list"):
        try:
            set_cookies = list(headers.get_list("set-cookie") or [])
        except Exception:
            pass
    if not set_cookies:
        raw = headers.get("set-cookie") or headers.get("Set-Cookie")
        if raw:
            set_cookies = [raw]
    for raw in set_cookies:
        pair = _parse_set_cookie_pair(raw)
        if pair:
            hub_cookies[pair[0]] = pair[1]


def merge_hub_cookies_from_session(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
) -> None:
    """Добираем cookies из jar сессии (после SIWE redirect их может быть больше)."""
    try:
        jar = hub_session.cookies.jar
    except AttributeError:
        jar = []
    for c in jar:
        domain = (getattr(c, "domain", None) or "").lower()
        if "konnex.world" in domain or not domain:
            hub_cookies[c.name] = c.value


def _hub_api_headers() -> dict[str, str]:
    return {
        "Accept": "*/*",
        "Origin": "https://hub.konnex.world",
        "Referer": "https://hub.konnex.world/points",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
    }


def hub_session_has_user(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    proxy: str | None = None,
    proxy_auth: tuple[str, str] | None = None,
) -> dict[str, Any] | None:
    """GET /api/auth/session → user dict или None."""
    merge_hub_cookies_from_session(hub_session, hub_cookies)
    apply_hub_cookies_to_session(hub_session, hub_cookies)
    headers = _hub_api_headers()
    cookie_hdr = _hub_cookie_header(hub_cookies)
    if cookie_hdr:
        headers["Cookie"] = cookie_hdr
    extra: dict[str, Any] = {}
    if proxy:
        extra["proxy"] = proxy
        if proxy_auth:
            extra["proxy_auth"] = proxy_auth
    resp = proxied_get(
        hub_session,
        "https://hub.konnex.world/api/auth/session",
        cookies=hub_cookies,
        headers=headers,
        timeout=30,
        **extra,
    )
    harvest_response_cookies(resp, hub_cookies)
    try:
        data = resp.json()
    except json.JSONDecodeError:
        return None
    user = data.get("user")
    return user if isinstance(user, dict) else None


def apply_hub_cookies_to_session(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
) -> None:
    for name, value in hub_cookies.items():
        if not value:
            continue
        hub_session.cookies.set(name, value, domain=".hub.konnex.world")
        hub_session.cookies.set(name, value, domain="hub.konnex.world")


def _hub_cookie_header(hub_cookies: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in hub_cookies.items() if v)


def _hub_headers(*, document: bool = True, nextjs_data: bool = False) -> dict[str, str]:
    if nextjs_data:
        return {
            "Accept": "*/*",
            "Referer": "https://hub.konnex.world/points",
            "x-nextjs-data": "1",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
        }
    hdrs = {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Referer": "https://hub.konnex.world/points",
    }
    if document:
        hdrs.update(
            {
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "same-origin",
                "Upgrade-Insecure-Requests": "1",
            }
        )
    return hdrs


def ensure_hub_logged_in(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    log: LogFn | None = None,
) -> None:
    _log = log or (lambda _m, _l: None)
    user = hub_session_has_user(hub_session, hub_cookies)
    if not user:
        names = ", ".join(sorted(hub_cookies.keys())[:12])
        raise TwitterConnectError(
            f"Hub SIWE не подтверждён (session без user). Cookies: {names or 'пусто'}"
        )
    _log("Hub session: user OK", "ok")


def _normalize_hub_location(location: str) -> str:
    if location.startswith("/"):
        return "https://hub.konnex.world" + location
    return location


def _is_snag_loyalty_oauth_url(url: str) -> bool:
    """Connect X (loyalty +10 KP) — только Snag callback, не NextAuth."""
    lower = url.lower()
    if "oauth2/authorize" not in lower:
        return False
    return (
        "snag-render.com" in lower
        or "redirect_uri=https%3a%2f%2fsnag-render" in lower
        or "redirect_uri=https://snag-render" in lower
    )


def _is_nucleus_x_oauth_url(url: str) -> bool:
    """Nucleus.codes — X OAuth callback на api.nucleus.codes."""
    lower = url.lower()
    if "oauth2/authorize" not in lower:
        return False
    return (
        "api.nucleus.codes" in lower
        or "redirect_uri=https%3a%2f%2fapi.nucleus.codes" in lower
        or "redirect_uri=https://api.nucleus.codes" in lower
    )


def _is_nextauth_twitter_oauth_url(url: str) -> bool:
    lower = url.lower()
    return "oauth2/authorize" in lower and (
        "hub.konnex.world/api/auth/callback/twitter" in lower
        or "callback%2ftwitter" in lower
        or "callback/twitter" in lower
    )


def _oauth_redirect_uri_label(url: str) -> str:
    qs = _parse_oauth_query(url)
    return qs.get("redirect_uri", "?")[:90]


def _follow_hub_to_snag_oauth(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    start_url: str,
    log: LogFn | None = None,
    *,
    nextjs_data: bool = False,
) -> str | None:
    """Следует 302 цепочке Hub до x.com/oauth2 с redirect_uri=snag-render."""
    _log = log or (lambda _m, _l: None)
    url = start_url
    visited: set[str] = set()
    cookie_hdr = _hub_cookie_header(hub_cookies)
    headers = _hub_headers(document=not nextjs_data, nextjs_data=nextjs_data)
    if cookie_hdr:
        headers["Cookie"] = cookie_hdr
    for hop in range(10):
        if url in visited:
            break
        visited.add(url)
        try:
            resp = proxied_get(
                hub_session,
                url,
                cookies=hub_cookies,
                headers=headers,
                allow_redirects=False,
                timeout=30,
            )
        except Exception as exc:  # noqa: BLE001
            _log(f"Hub redirect hop {hop + 1}: {exc}", "warn")
            return None
        for c in resp.cookies.jar:
            hub_cookies[c.name] = c.value
        if resp.status_code not in (301, 302, 303, 307, 308):
            snippet = re.sub(r"\s+", " ", (resp.text or "")[:160])
            _log(
                f"Hub {url[:70]}… → HTTP {resp.status_code} (не redirect) {snippet}",
                "warn",
            )
            return None
        location = resp.headers.get("Location") or resp.headers.get("location")
        if not location:
            return None
        location = _normalize_hub_location(location)
        if "oauth2/authorize" in location:
            if _is_snag_loyalty_oauth_url(location):
                _log(
                    f"Snag OAuth URL OK (redirect_uri={_oauth_redirect_uri_label(location)})",
                    "ok",
                )
                return location
            if _is_nextauth_twitter_oauth_url(location):
                _log(
                    "Hub вернул NextAuth OAuth (не Snag) — пропуск",
                    "warn",
                )
                return None
            _log(
                f"Неизвестный OAuth redirect_uri: {_oauth_redirect_uri_label(location)}",
                "warn",
            )
            return None
        url = location
    return None


def warm_hub_snag_context(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str | None = None,
    organization_id: str | None = None,
    user_id: str | None = None,
    log: LogFn | None = None,
) -> str | None:
    """Прогрев как в браузере: /points → loyalty (Snag) → buildId для _next/data."""
    _log = log or (lambda _m, _l: None)
    merge_hub_cookies_from_session(hub_session, hub_cookies)
    apply_hub_cookies_to_session(hub_session, hub_cookies)
    cookie_hdr = _hub_cookie_header(hub_cookies)
    base_hdrs = _hub_headers(document=True)
    if cookie_hdr:
        base_hdrs["Cookie"] = cookie_hdr

    points = proxied_get(
        hub_session,
        "https://hub.konnex.world/points",
        cookies=hub_cookies,
        headers=base_hdrs,
        allow_redirects=True,
        timeout=30,
    )
    merge_hub_cookies_from_session(hub_session, hub_cookies)

    if website_id and organization_id and user_id:
        qs = urlencode(
            {
                "websiteId": website_id,
                "organizationId": organization_id,
                "userId": user_id,
            }
        )
        proxied_get(
            hub_session,
            f"https://hub.konnex.world/api/loyalty/accounts?{qs}",
            cookies=hub_cookies,
            headers={
                "Accept": "application/json",
                "Referer": "https://hub.konnex.world/points",
                **({"Cookie": cookie_hdr} if cookie_hdr else {}),
            },
            timeout=30,
        )

    m = re.search(r"/_next/data/([a-zA-Z0-9_-]+)/", points.text or "")
    if m:
        _log(f"Hub buildId: {m.group(1)[:16]}…", "warn")
        return m.group(1)
    return None


def start_hub_twitter_oauth(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    auth_url: str | None = None,
    log: LogFn | None = None,
    *,
    website_id: str | None = None,
    organization_id: str | None = None,
    user_id: str | None = None,
) -> str:
    """
    OAuth URL для Connect X (loyalty): только /api/twitter/auth → snag-render callback.
    NextAuth signin/twitter даёт другой redirect_uri и ломает X API approve.
    """
    _log = log or (lambda _m, _l: None)
    ensure_hub_logged_in(hub_session, hub_cookies, log=_log)
    build_id = warm_hub_snag_context(
        hub_session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        log=_log,
    )

    redirect_param = "https%3A%2F%2Fhub.konnex.world%2Fpoints"
    candidates: list[tuple[str, bool]] = []
    if build_id:
        candidates.append(
            (
                "https://hub.konnex.world/_next/data/"
                f"{build_id}/api/twitter/auth.json?redirect={redirect_param}",
                True,
            )
        )
    candidates.append(
        (
            auth_url
            or "https://hub.konnex.world/api/twitter/auth?redirect=https://hub.konnex.world/points",
            False,
        )
    )

    tried: list[str] = []
    for url, is_nextjs in candidates:
        if url in tried:
            continue
        tried.append(url)
        oauth = _follow_hub_to_snag_oauth(
            hub_session,
            hub_cookies,
            url,
            log=_log,
            nextjs_data=is_nextjs,
        )
        if oauth:
            return oauth

    raise TwitterConnectError(
        "Hub /api/twitter/auth → 403 или нет redirect. "
        "Нужна живая Hub-сессия после SIWE (cookies) и прокси без блока Cloudflare. "
        f"Попыток: {len(tried)}."
    )


def _bootstrap_twitter_ct0(
    tw_session: curl_requests.Session,
    auth_token: str,
    ct0_hint: str | None = None,
    log: LogFn | None = None,
) -> str:
    _log = log or (lambda _m, _l: None)
    if not auth_token or len(auth_token.strip()) < 20:
        raise TwitterConnectError("twitter.txt: пустой или слишком короткий auth_token")

    for domain in (".x.com", ".twitter.com"):
        tw_session.cookies.set("auth_token", auth_token.strip(), domain=domain)

    if ct0_hint:
        for domain in (".x.com", ".twitter.com"):
            tw_session.cookies.set("ct0", ct0_hint.strip(), domain=domain)
        ct0 = tw_session.cookies.get("ct0") or tw_session.cookies.get("ct0", domain=".x.com")
        if ct0:
            return ct0

    # Только auth_token: пробуем вытащить ct0 с X (как в рабочем референсе)
    bootstrap_urls = (
        "https://x.com/home",
        "https://x.com/i/api/1.1/account/settings.json",
        "https://api.x.com/1.1/account/settings.json",
        "https://x.com/i/api/1.1/dm/user_updates.json",
        "https://api.x.com/1.1/dm/user_updates.json",
    )
    for url in bootstrap_urls:
        try:
            proxied_get(tw_session, url, allow_redirects=True, timeout=20)
            ct0 = tw_session.cookies.get("ct0") or tw_session.cookies.get("ct0", domain=".x.com")
            if ct0:
                _log("ct0 получен через bootstrap X", "ok")
                return ct0
        except Exception:
            continue

    raise TwitterConnectError(
        "Не удалось получить ct0 только по auth_token. "
        "Нужен свежий auth_token (лучше auth_token:ct0 после логина в браузере)."
    )


def _twitter_api_headers(
    ct0: str,
    user_agent: str,
    *,
    auth_token: str | None = None,
    referer: str | None = None,
) -> dict[str, str]:
    """Cookie-сессия auth_token+ct0: без x-twitter-auth-type OAuth2Session."""
    hdrs = {
        "authorization": f"Bearer {TWITTER_BEARER}",
        "x-csrf-token": ct0,
        "x-twitter-active-user": "yes",
        "x-twitter-client-language": "en",
        "user-agent": user_agent,
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9",
        "origin": "https://x.com",
        "referer": referer or "https://x.com/",
    }
    if auth_token:
        hdrs["Cookie"] = f"auth_token={auth_token.strip()}; ct0={ct0.strip()}"
    return hdrs


def _oauth_authorize_via_tweepy(
    auth_token: str,
    ct0: str,
    oauth_authorize_url: str,
    user_agent: str,
    log: LogFn | None = None,
) -> str | None:
    """OAuth approve: requests.Session + auth_token (без OAuth2UserHandler — он ломает redirect_uri)."""
    import requests as req

    _log = log or (lambda _m, _l: None)
    _log("X OAuth через tweepy/requests (auth_token)…", "warn")

    query_suffix = _oauth_authorize_query(oauth_authorize_url)
    session = req.Session()
    for domain in (".x.com", ".twitter.com"):
        session.cookies.set("auth_token", auth_token.strip(), domain=domain)
        session.cookies.set("ct0", ct0.strip(), domain=domain)

    hdrs = _twitter_api_headers(
        ct0, user_agent, auth_token=auth_token, referer=oauth_authorize_url
    )
    session.get(
        oauth_authorize_url,
        headers={"user-agent": user_agent, "accept": "text/html,application/xhtml+xml"},
        timeout=25,
    )

    for base in ("https://x.com", "https://twitter.com"):
        api_base = f"{base}/i/api/2/oauth2/authorize"
        get_url = f"{api_base}?{query_suffix}"
        try:
            r_get = session.get(get_url, headers=hdrs, timeout=25)
        except Exception as exc:  # noqa: BLE001
            _log(f"tweepy GET {base}: {exc}", "warn")
            continue
        if r_get.status_code != 200:
            _log(
                f"tweepy GET {base} → HTTP {r_get.status_code}: {r_get.text[:180]}",
                "warn",
            )
            continue
        try:
            body_get = r_get.json()
        except json.JSONDecodeError:
            body_get = {}
        auth_code = (
            body_get.get("auth_code")
            or body_get.get("code")
            or body_get.get("subtask_id")
        )
        if not auth_code:
            _log(f"tweepy GET без auth_code: {str(body_get)[:180]}", "warn")
            continue

        post_headers = {
            **hdrs,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            r_post = session.post(
                api_base,
                data={"approval": "true", "code": auth_code},
                headers=post_headers,
                timeout=25,
            )
        except Exception as exc:  # noqa: BLE001
            _log(f"tweepy POST {base}: {exc}", "warn")
            continue
        if r_post.status_code != 200:
            _log(
                f"tweepy POST {base} → HTTP {r_post.status_code}: {r_post.text[:180]}",
                "warn",
            )
            continue
        try:
            body_post = r_post.json()
        except json.JSONDecodeError:
            body_post = {}
        redirect = body_post.get("redirect_uri") or body_post.get("redirect_url")
        if redirect and "code=" in redirect:
            _log("tweepy OAuth approve OK", "ok")
            return redirect
        _log(f"tweepy POST без redirect_uri: {str(body_post)[:180]}", "warn")

    return None


def _verify_twitter_logged_in(
    tw_session: curl_requests.Session,
    headers: dict[str, str],
    log: LogFn | None = None,
) -> None:
    """Проверка, что auth_token+ct0 — живая сессия, а не гостевой bootstrap."""
    _log = log or (lambda _m, _l: None)
    for url in (
        "https://x.com/i/api/1.1/account/settings.json",
        "https://api.x.com/1.1/account/settings.json",
    ):
        try:
            resp = proxied_get(tw_session, url, headers=headers, timeout=20)
        except Exception as exc:  # noqa: BLE001
            _log(f"проверка X session: {exc}", "warn")
            continue
        if resp.status_code == 200:
            _log("X session OK (account/settings)", "ok")
            return
        if resp.status_code in (401, 403):
            _log(
                f"X session HTTP {resp.status_code} — пробуем OAuth approve (tweepy)…",
                "warn",
            )
            return
    _log("не удалось проверить X session — продолжаем OAuth", "warn")


def _oauth_authorize_via_api(
    tw_session: curl_requests.Session,
    oauth_authorize_url: str,
    headers: dict[str, str],
    log: LogFn | None = None,
) -> str | None:
    """GET/POST i/api/2/oauth2/authorize → redirect_uri с code=."""
    _log = log or (lambda _m, _l: None)
    query_suffix = _oauth_authorize_query(oauth_authorize_url)
    hdrs = {**headers, "referer": oauth_authorize_url}
    api_bases = ("https://x.com", "https://twitter.com")

    for base in api_bases:
        api_base = f"{base}/i/api/2/oauth2/authorize"
        get_url = f"{api_base}?{query_suffix}"
        r_get = proxied_get(tw_session, get_url, headers=hdrs)
        if r_get.status_code != 200:
            _log(
                f"X authorize GET {base} → HTTP {r_get.status_code}: {r_get.text[:180]}",
                "warn",
            )
            continue
        try:
            body_get = r_get.json()
        except json.JSONDecodeError:
            body_get = {}
        auth_code = (
            body_get.get("auth_code")
            or body_get.get("code")
            or body_get.get("subtask_id")
        )
        if not auth_code:
            _log(f"X authorize GET без auth_code: {str(body_get)[:180]}", "warn")
            continue

        post_headers = {
            **hdrs,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        r_post = proxied_post(
            tw_session,
            api_base,
            data={"approval": "true", "code": auth_code},
            headers=post_headers,
        )
        if r_post.status_code != 200:
            _log(
                f"X authorize POST {base} → HTTP {r_post.status_code}: {r_post.text[:180]}",
                "warn",
            )
            continue
        try:
            body_post = r_post.json()
        except json.JSONDecodeError:
            body_post = {}
        redirect = body_post.get("redirect_uri") or body_post.get("redirect_url")
        if redirect and "code=" in redirect:
            return redirect
        _log(f"X authorize POST без redirect_uri: {str(body_post)[:180]}", "warn")
    return None


def approve_twitter_oauth(
    tw_session: curl_requests.Session,
    auth_token: str,
    oauth_authorize_url: str,
    oauth_defaults: dict[str, str] | None = None,
    ct0_hint: str | None = None,
    log: LogFn | None = None,
    *,
    allow_nucleus_callback: bool = False,
) -> str:
    """
    Подтверждает OAuth2 на X и возвращает redirect URL (callback с code=).
    Hub: snag-render; Nucleus: api.nucleus.codes/v1/auth/x/callback.
    """
    if _is_nextauth_twitter_oauth_url(oauth_authorize_url):
        raise TwitterConnectError(
            "Получен NextAuth OAuth (hub callback/twitter), а нужен Snag "
            "(snag-render.com/api/twitter/auth/callback). "
            "Перезапустите после Hub SIWE; не используйте signin/twitter."
        )
    nucleus_oauth = _is_nucleus_x_oauth_url(oauth_authorize_url)
    snag_oauth = _is_snag_loyalty_oauth_url(oauth_authorize_url)
    if not snag_oauth and not (allow_nucleus_callback and nucleus_oauth):
        raise TwitterConnectError(
            f"Неизвестный OAuth URL (redirect_uri={_oauth_redirect_uri_label(oauth_authorize_url)})"
        )

    params = _oauth_params_from_authorize_url(oauth_authorize_url)
    for key in ("client_id", "code_challenge", "state", "redirect_uri", "scope"):
        if not params.get(key):
            fallback = (oauth_defaults or DEFAULT_OAUTH).get(key)
            if fallback and key != "redirect_uri":
                params[key] = fallback
            else:
                raise TwitterConnectError(
                    f"OAuth URL без {key} — обновите hub twitter HAR"
                )
    _log = log or (lambda _m, _l: None)
    _log(
        f"OAuth params: redirect_uri={params.get('redirect_uri', '')[:80]} "
        f"scope={params.get('scope', '')[:60]}",
        "warn",
    )

    ct0 = _bootstrap_twitter_ct0(
        tw_session, auth_token, ct0_hint=ct0_hint, log=log
    )
    ua = tw_session.headers.get("User-Agent") or tw_session.headers.get("user-agent", "")
    headers = _twitter_api_headers(
        ct0, ua, auth_token=auth_token, referer=oauth_authorize_url
    )
    _verify_twitter_logged_in(tw_session, headers, log=log)

    proxied_get(
        tw_session,
        oauth_authorize_url,
        headers={"user-agent": ua, "accept": "text/html,application/xhtml+xml"},
        allow_redirects=True,
    )

    # 1) requests + auth_token (tweepy-стиль, без OAuth2UserHandler)
    redirect = _oauth_authorize_via_tweepy(
        auth_token, ct0, oauth_authorize_url, ua, log=log
    )

    # 2) curl_cffi session (fallback)
    if not redirect:
        redirect = _oauth_authorize_via_api(
            tw_session, oauth_authorize_url, headers, log=log
        )
    if redirect:
        return redirect

    # Fallback: HTML authorize + парсинг auth_code
    page = proxied_get(
        tw_session,
        oauth_authorize_url,
        headers={"user-agent": ua, "accept": "text/html,application/xhtml+xml"},
        allow_redirects=True,
    )
    if page.status_code >= 400:
        raise TwitterConnectError(f"страница authorize X: HTTP {page.status_code}")

    final_url = str(page.url)
    if "snag-render.com/api/twitter/auth/callback" in final_url and "code=" in final_url:
        return final_url
    if (
        allow_nucleus_callback
        and "api.nucleus.codes/v1/auth/x/callback" in final_url.lower()
        and "code=" in final_url
    ):
        return final_url

    auth_code = None
    for pattern in (
        r'name="auth_code"\s+value="([^"]+)"',
        r'name="code"\s+value="([^"]+)"',
        r'"auth_code"\s*:\s*"([^"]+)"',
        r'"code"\s*:\s*"([a-zA-Z0-9:_-]+)"',
        r"auth_code=([a-zA-Z0-9_-]+)",
        r"[?&]code=([a-zA-Z0-9:_-]+)",
    ):
        m = re.search(pattern, page.text)
        if m:
            auth_code = m.group(1)
            break

    # Иногда callback URL с code лежит внутри inline JS/JSON.
    callback_patterns = (
        r"https://snag-render\.com/api/twitter/auth/callback[^\"'\s<]+",
        r"https%3A%2F%2Fsnag-render\.com%2Fapi%2Ftwitter%2Fauth%2Fcallback[^\"'\s<]+",
    )
    if allow_nucleus_callback:
        callback_patterns = callback_patterns + (
            r"https://api\.nucleus\.codes/v1/auth/x/callback[^\"'\s<]+",
            r"https%3A%2F%2Fapi\.nucleus\.codes%2Fv1%2Fauth%2Fx%2Fcallback[^\"'\s<]+",
        )
    for pat in callback_patterns:
        m = re.search(pat, page.text)
        if m:
            raw = m.group(0)
            if raw.startswith("https%3A"):
                from urllib.parse import unquote

                raw = unquote(raw)
            if "code=" in raw:
                return raw
    if not auth_code:
        if _is_x_login_or_challenge_page(page.url, page.text):
            raise TwitterConnectError(
                f"X login/challenge (url={page.url[:160]}). "
                "Нужен свежий auth_token:ct0 из браузера (F12 → Application → Cookies → x.com). "
                "auth_token без ct0 часто не проходит OAuth approve."
            )
        if "login" in page.url.lower() and "oauth2/authorize" not in page.url:
            raise TwitterConnectError(
                f"X редирект на login (url={page.url[:160]}). Токен невалиден/просрочен."
            )
        snippet = re.sub(r"\s+", " ", page.text[:500])
        raise TwitterConnectError(
            f"auth_code не найден (status={page.status_code}, url={page.url[:160]}). "
            f"snippet={snippet[:180]}"
        )

    post_headers = {
        **headers,
        "Content-Type": "application/x-www-form-urlencoded",
        "referer": oauth_authorize_url,
    }
    approve_resp = proxied_post(
        tw_session,
        "https://x.com/i/api/2/oauth2/authorize",
        data={"approval": "true", "code": auth_code},
        headers=post_headers,
    )
    if approve_resp.status_code != 200:
        approve_resp = proxied_post(
            tw_session,
            "https://twitter.com/i/api/2/oauth2/authorize",
            data={"approval": "true", "code": auth_code},
            headers=post_headers,
        )
    if approve_resp.status_code != 200:
        raise TwitterConnectError(
            f"approve OAuth: HTTP {approve_resp.status_code} {approve_resp.text[:300]}"
        )
    try:
        body = approve_resp.json()
    except json.JSONDecodeError as exc:
        raise TwitterConnectError(f"approve OAuth: не JSON — {approve_resp.text[:200]}") from exc
    redirect = body.get("redirect_uri") or body.get("redirect_url")
    if not redirect:
        raise TwitterConnectError(f"approve OAuth: нет redirect_uri в {body}")
    return redirect


def complete_snag_callback(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    callback_url: str,
    tw_session: curl_requests.Session | None = None,
) -> str:
    """Проходит callback snag-render → hub (сессия Hub должна сохраниться)."""
    sess = tw_session or hub_session
    resp = proxied_get(
        sess,
        callback_url,
        cookies=hub_cookies,
        headers=_hub_headers(),
        allow_redirects=True,
    )
    final = str(resp.url)
    if resp.status_code >= 400 and "hub.konnex.world" not in final:
        raise TwitterConnectError(
            f"callback snag: HTTP {resp.status_code}, url={final[:120]}"
        )
    for c in resp.cookies.jar:
        hub_cookies[c.name] = c.value
    return final


def connect_x_for_hub(
    *,
    proxy_url: str,
    fingerprint: dict[str, str],
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    auth_token: str,
    ct0_hint: str | None = None,
    hub_twitter_auth_url: str | None = None,
    oauth_defaults: dict[str, str] | None = None,
    log: LogFn | None = None,
    website_id: str | None = None,
    organization_id: str | None = None,
    user_id: str | None = None,
) -> dict[str, Any]:
    """Полный цикл Connect X для одного аккаунта Hub."""
    _log = log or (lambda _m, _l: None)
    merge_hub_cookies_from_session(hub_session, hub_cookies)

    _log("Запрос OAuth URL у Hub (Snag /api/twitter/auth)…", "warn")
    oauth_url = start_hub_twitter_oauth(
        hub_session,
        hub_cookies,
        hub_twitter_auth_url,
        log=log,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
    )

    tw_session, _tw_ep = create_antidetect_session(proxy_url, fingerprint)
    _log("Подтверждение OAuth на X (auth_token)…", "warn")
    callback_url = approve_twitter_oauth(
        tw_session,
        auth_token,
        oauth_url,
        oauth_defaults,
        ct0_hint=ct0_hint,
        log=log,
    )
    ct0_out = (
        tw_session.cookies.get("ct0")
        or tw_session.cookies.get("ct0", domain=".x.com")
        or ct0_hint
    )

    _log("Callback Snag → Hub…", "warn")
    final_url = complete_snag_callback(hub_session, hub_cookies, callback_url, tw_session)

    return {
        "oauth_authorize_url": oauth_url,
        "callback_url": callback_url,
        "final_url": final_url,
        "hub_cookies": hub_cookies,
        "ct0": ct0_out,
    }


def check_twitter_rule_status(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    rule_id: str = CONNECT_X_RULE_ID,
) -> str | None:
    """Возвращает status для правила Connect X (completed / failed / …)."""
    qs = urlencode(
        {
            "websiteId": website_id,
            "organizationId": organization_id,
            "userId": user_id,
        }
    )
    url = f"https://hub.konnex.world/api/loyalty/rules/status?{qs}"
    resp = proxied_get(hub_session, url, cookies=hub_cookies, headers=_hub_api_headers())
    if resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except json.JSONDecodeError:
        return None
    for row in data.get("data", []):
        if row.get("loyaltyRuleId") == rule_id:
            return row.get("status")
    return None


def twitter_token_valid(
    auth_token: str,
    *,
    ct0_hint: str | None = None,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    log: LogFn | None = None,
    timeout_sec: float = 15,
    fast: bool = False,
) -> bool:
    """Проверка auth_token (+ ct0): bootstrap → account/settings HTTP 200."""
    _log = log or (lambda _m, _l: None)
    token = (auth_token or "").strip()
    if len(token) < 20:
        if not fast:
            _log("twitter_token пустой или слишком короткий", "warn")
        return False
    http_timeout = min(timeout_sec, 10.0) if fast else timeout_sec
    try:
        from http_session import build_fingerprint, create_antidetect_session, create_direct_session

        fp = fingerprint or build_fingerprint(0, 0)
        sessions: list[curl_requests.Session] = []
        if proxy_url and not fast:
            try:
                proxied, _ = create_antidetect_session(
                    proxy_url, fp, timeout=int(http_timeout) + 5
                )
                sessions.append(proxied)
            except Exception as exc:  # noqa: BLE001
                if not fast:
                    _log(f"twitter_token: proxy сессия: {exc}", "warn")
        sessions.append(create_direct_session(fp, timeout=int(http_timeout) + 5))

        bootstrap_urls = (
            ("https://x.com/home",)
            if fast
            else (
                "https://x.com/home",
                "https://x.com/i/api/1.1/account/settings.json",
            )
        )
        api_urls = (
            ("https://x.com/i/api/1.1/account/settings.json",)
            if fast
            else (
                "https://x.com/i/api/1.1/account/settings.json",
                "https://api.x.com/1.1/account/settings.json",
            )
        )

        for tw_session in sessions:
            ct0: str | None = ct0_hint.strip() if ct0_hint else None
            if ct0:
                for domain in (".x.com", ".twitter.com"):
                    tw_session.cookies.set("auth_token", token, domain=domain)
                    tw_session.cookies.set("ct0", ct0, domain=domain)
            else:
                for domain in (".x.com", ".twitter.com"):
                    tw_session.cookies.set("auth_token", token, domain=domain)
                for url in bootstrap_urls:
                    try:
                        proxied_get(
                            tw_session, url, allow_redirects=True, timeout=http_timeout
                        )
                        ct0 = tw_session.cookies.get("ct0") or tw_session.cookies.get(
                            "ct0", domain=".x.com"
                        )
                        if ct0:
                            break
                    except Exception:
                        continue
            if not ct0:
                continue
            ua = tw_session.headers.get("User-Agent") or ""
            hdrs = _twitter_api_headers(ct0, ua, auth_token=token)
            for url in api_urls:
                try:
                    resp = proxied_get(
                        tw_session, url, headers=hdrs, timeout=http_timeout
                    )
                except Exception as exc:  # noqa: BLE001
                    if not fast:
                        _log(f"twitter_token check: {exc}", "warn")
                    continue
                if resp.status_code == 200:
                    return True
                if resp.status_code in (401, 403):
                    if not fast:
                        _log(
                            f"twitter_token отклонён X (HTTP {resp.status_code}). "
                            "Обновите auth_token:ct0 в data/twitter.txt",
                            "warn",
                        )
                    return False
        if not fast:
            _log("twitter_token: не удалось проверить сессию X", "warn")
        return False
    except TwitterConnectError as exc:
        _log(f"twitter_token: {exc}", "warn")
        return False
    except Exception as exc:  # noqa: BLE001
        _log(f"twitter_token check: {exc}", "warn")
        return False
