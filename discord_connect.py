"""Привязка Discord к Konnex Hub (Snag OAuth) — hub discord aut HAR."""
from __future__ import annotations

import json
import re
import time
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse

from curl_cffi import requests as curl_requests

from discord_config import discord_api_delay_sec
from http_session import (
    create_antidetect_session,
    create_direct_session,
    proxied_get,
    proxied_post,
)
from twitter_connect import (
    _hub_api_headers,
    _hub_cookie_header,
    _hub_headers,
    _normalize_hub_location,
    apply_hub_cookies_to_session,
    complete_snag_callback,
    ensure_hub_logged_in,
    harvest_response_cookies,
    merge_hub_cookies_from_session,
    warm_hub_snag_context,
)

HUB_DISCORD_AUTH = (
    "https://hub.konnex.world/api/discord/auth"
    "?redirect=https%3A%2F%2Fhub.konnex.world%2Fpoints"
)

DEFAULT_DISCORD_OAUTH = {
    "client_id": "1082817417195040808",
    "redirect_uri": "https://snag-render.com/api/discord/auth/callback",
    "scope": "identify",
    "response_type": "code",
}

DISCORD_API = "https://discord.com/api/v9"

LogFn = Callable[[str, str], None]


class DiscordConnectError(Exception):
    pass


def normalize_discord_token(raw: str) -> str:
    """Снять Bearer, Authorization:, кавычки — как в DevTools Network."""
    t = (raw or "").strip().strip("\ufeff").strip('"').strip("'")
    if not t:
        return ""
    if t.lower().startswith("authorization:"):
        t = t.split(":", 1)[1].strip()
    low = t.lower()
    if low.startswith("bearer "):
        t = t[7:].strip()
    if low.startswith("bot "):
        t = t[4:].strip()
    return t


def open_discord_api_session(
    proxy_url: str | None,
    fingerprint: dict[str, str] | None,
    discord_token: str,
    *,
    allow_direct_fallback: bool = True,
    log: LogFn | None = None,
) -> tuple[curl_requests.Session, bool]:
    """
    Сессия для discord.com/api. Сначала proxy аккаунта; при 401 — без proxy.
    Возвращает (session, used_proxy).
    """
    _log = log or (lambda _m, _l: None)
    token = normalize_discord_token(discord_token)
    if not token or token.count(".") < 2:
        raise DiscordConnectError(
            "discord_token пустой или не user token (нужен формат xxx.yyy.zzz)"
        )

    delay = discord_api_delay_sec()
    if delay > 0:
        time.sleep(delay)

    proxy_failed = False
    if proxy_url and fingerprint:
        try:
            sess, _ = create_antidetect_session(proxy_url, fingerprint, timeout=25)
            ua = sess.headers.get("User-Agent") or ""
            _verify_discord_token(sess, token, ua, via="proxy")
            return sess, True
        except DiscordConnectError as exc:
            proxy_failed = True
            if not allow_direct_fallback:
                raise
            _log(f"Discord API через proxy: {exc} — пробуем без proxy…", "warn")

    sess = create_direct_session(fingerprint, timeout=25)
    ua = sess.headers.get("User-Agent") or ""
    try:
        _verify_discord_token(sess, token, ua, via="direct")
    except DiscordConnectError as exc:
        hint = (
            "Discord отклонил token (HTTP 401 на /users/@me). "
            "Скопируйте заново: DevTools -> Network -> любой discord.com/api -> "
            "Request Headers -> authorization (только значение, без Bearer). "
            "Затем: py -3 main.py --import-data"
        )
        if proxy_failed:
            hint += " (ни proxy, ни direct не приняли token)"
        raise DiscordConnectError(hint) from exc
    if proxy_failed:
        _log(
            "Discord API OK без proxy — OAuth/join пойдут direct (proxy режет Discord)",
            "warn",
        )
    return sess, False


def _parse_oauth_query(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}


def _is_snag_discord_oauth_url(url: str) -> bool:
    lower = url.lower()
    if "oauth2/authorize" not in lower:
        return False
    return (
        "discord.com" in lower
        and (
            "snag-render.com/api/discord/auth/callback" in lower
            or "redirect_uri=https%3a%2f%2fsnag-render.com%2fapi%2fdiscord" in lower
        )
    )


def _follow_hub_to_discord_oauth(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    start_url: str,
    log: LogFn | None = None,
    *,
    nextjs_data: bool = False,
) -> str | None:
    """Hub redirect chain → discord.com/oauth2/authorize (Snag callback)."""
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
            _log(f"Hub discord redirect hop {hop + 1}: {exc}", "warn")
            return None
        harvest_response_cookies(resp, hub_cookies)
        if resp.status_code not in (301, 302, 303, 307, 308):
            _log(
                f"Hub {url[:70]}… → HTTP {resp.status_code} (не redirect)",
                "warn",
            )
            return None
        location = resp.headers.get("Location") or resp.headers.get("location")
        if not location:
            return None
        location = _normalize_hub_location(location)
        if _is_snag_discord_oauth_url(location):
            _log("Discord Snag OAuth URL OK", "ok")
            return location
        url = location
    return None


def start_hub_discord_oauth(
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    auth_url: str | None = None,
    log: LogFn | None = None,
    *,
    website_id: str | None = None,
    organization_id: str | None = None,
    user_id: str | None = None,
) -> str:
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
                f"{build_id}/api/discord/auth.json?redirect={redirect_param}",
                True,
            )
        )
    candidates.append((auth_url or HUB_DISCORD_AUTH, False))

    tried: list[str] = []
    for url, is_nextjs in candidates:
        if url in tried:
            continue
        tried.append(url)
        oauth = _follow_hub_to_discord_oauth(
            hub_session,
            hub_cookies,
            url,
            log=_log,
            nextjs_data=is_nextjs,
        )
        if oauth:
            return oauth
    raise DiscordConnectError(
        "Hub /api/discord/auth → нет redirect на Discord OAuth. "
        f"Попыток: {len(tried)}."
    )


def _discord_headers(token: str, *, referer: str, ua: str) -> dict[str, str]:
    return {
        "Authorization": normalize_discord_token(token),
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/json",
        "Origin": "https://discord.com",
        "Referer": referer,
        "User-Agent": ua,
        "X-Discord-Locale": "en-US",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
    }


def discord_token_valid(
    discord_token: str,
    *,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    log: LogFn | None = None,
) -> bool:
    """Проверка user token: proxy → при 401 fallback без proxy."""
    _log = log or (lambda _m, _l: None)
    if not normalize_discord_token(discord_token):
        return False
    try:
        open_discord_api_session(
            proxy_url,
            fingerprint,
            discord_token,
            log=_log,
        )
        return True
    except DiscordConnectError as exc:
        _log(str(exc), "warn")
        return False
    except Exception as exc:  # noqa: BLE001
        _log(f"discord_token check: {exc}", "warn")
        return False


def _verify_discord_token(
    dc_session: curl_requests.Session,
    token: str,
    ua: str,
    *,
    via: str = "api",
) -> None:
    hdrs = _discord_headers(token, referer="https://discord.com/channels/@me", ua=ua)
    resp = proxied_get(dc_session, f"{DISCORD_API}/users/@me", headers=hdrs, timeout=25)
    if resp.status_code == 200:
        return
    raise DiscordConnectError(
        f"/users/@me HTTP {resp.status_code} ({via})"
    )


def approve_discord_oauth(
    dc_session: curl_requests.Session,
    discord_token: str,
    oauth_authorize_url: str,
    oauth_defaults: dict[str, str] | None = None,
    log: LogFn | None = None,
) -> str:
    """GET+POST /api/v9/oauth2/authorize → callback URL с code=."""
    _log = log or (lambda _m, _l: None)
    if not _is_snag_discord_oauth_url(oauth_authorize_url):
        raise DiscordConnectError(f"Не Snag Discord OAuth: {oauth_authorize_url[:120]}")

    params = _parse_oauth_query(oauth_authorize_url)
    defaults = oauth_defaults or DEFAULT_DISCORD_OAUTH
    for key in ("client_id", "redirect_uri", "scope", "response_type", "state"):
        if not params.get(key) and defaults.get(key):
            params[key] = defaults[key]
    if not params.get("state"):
        raise DiscordConnectError("OAuth URL без state — перезапустите Hub discord auth")

    params.setdefault("integration_type", "0")
    api_qs = urlencode(params)
    api_url = f"{DISCORD_API}/oauth2/authorize?{api_qs}"
    ua = dc_session.headers.get("User-Agent") or dc_session.headers.get("user-agent", "")
    referer = oauth_authorize_url
    hdrs = _discord_headers(discord_token, referer=referer, ua=ua)

    proxied_get(
        dc_session,
        oauth_authorize_url,
        headers={"User-Agent": ua, "Accept": "text/html"},
        allow_redirects=True,
        timeout=30,
    )

    r_get = proxied_get(dc_session, api_url, headers=hdrs, timeout=30)
    if r_get.status_code >= 400:
        raise DiscordConnectError(
            f"Discord oauth GET HTTP {r_get.status_code}: {(r_get.text or '')[:200]}"
        )
    try:
        preview = r_get.json()
    except json.JSONDecodeError:
        preview = {}
    if preview.get("authorized"):
        _log("Discord OAuth: уже authorized", "ok")

    body = {
        "authorize": True,
        "permissions": "0",
        "integration_type": int(params.get("integration_type", "0") or 0),
    }
    r_post = proxied_post(
        dc_session,
        api_url,
        json=body,
        headers=hdrs,
        timeout=30,
    )
    if r_post.status_code >= 400:
        raise DiscordConnectError(
            f"Discord oauth POST HTTP {r_post.status_code}: {(r_post.text or '')[:300]}"
        )
    try:
        data = r_post.json()
    except json.JSONDecodeError:
        data = {}
    location = data.get("location") or r_post.headers.get("Location") or ""
    if location and "code=" in location:
        _log("Discord OAuth approve OK", "ok")
        return location

    # Иногда code в теле redirect как строка
    m = re.search(
        r"https://snag-render\.com/api/discord/auth/callback[^\"'\s]+",
        r_post.text or "",
    )
    if m and "code=" in m.group(0):
        return m.group(0)

    raise DiscordConnectError(
        f"Discord oauth POST без location/code: {str(data)[:300]}"
    )


def _parse_discord_captcha(data: dict[str, Any]) -> dict[str, str] | None:
    sitekey = data.get("captcha_sitekey")
    if not sitekey or not isinstance(sitekey, str):
        return None
    out: dict[str, str] = {"sitekey": sitekey}
    for key in ("captcha_rqdata", "captcha_rqtoken", "captcha_session_id"):
        val = data.get(key)
        if isinstance(val, str) and val:
            out[key.replace("captcha_", "")] = val
    return out


def join_discord_invite(
    dc_session: curl_requests.Session | None,
    discord_token: str,
    invite_code: str,
    *,
    captcha_api_key: str | None = None,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    log: LogFn | None = None,
) -> bool:
    """
    POST /invites/{code}. При hCaptcha — 2captcha → повтор с X-Captcha-* headers.
    """
    _log = log or (lambda _m, _l: None)
    code = invite_code.strip().strip("/").split("/")[-1]
    if not code:
        return False
    token = normalize_discord_token(discord_token)
    if not dc_session:
        dc_session, via_proxy = open_discord_api_session(
            proxy_url,
            fingerprint,
            token,
            log=_log,
        )
        if not via_proxy:
            proxy_url = None
    ua = dc_session.headers.get("User-Agent") or ""
    referer = f"https://discord.com/invite/{code}"
    url = f"{DISCORD_API}/invites/{code}?with_counts=true&with_expiration=true"

    def _post_join(extra_hdrs: dict[str, str] | None = None) -> Any:
        hdrs = _discord_headers(token, referer=referer, ua=ua)
        if extra_hdrs:
            hdrs.update(extra_hdrs)
        return proxied_post(dc_session, url, headers=hdrs, json={}, timeout=45)

    resp = _post_join()
    if resp.status_code in (200, 201, 204):
        _log(f"Discord join invite/{code} OK", "ok")
        return True
    if resp.status_code == 403 and "already" in (resp.text or "").lower():
        _log(f"Discord уже в guild ({code})", "ok")
        return True

    try:
        err_body = resp.json()
    except json.JSONDecodeError:
        err_body = {}

    captcha = _parse_discord_captcha(err_body) if isinstance(err_body, dict) else None
    if not captcha:
        _log(
            f"Discord join invite/{code} HTTP {resp.status_code}: "
            f"{(resp.text or '')[:200]}",
            "warn",
        )
        return False

    if not captcha_api_key:
        _log(
            f"Discord join/{code}: нужна hCaptcha — добавьте ключ в data/2captcha.txt",
            "warn",
        )
        return False

    from captcha_2captcha import solve_hcaptcha_2captcha

    def _solve_and_post(captcha_info: dict[str, str]) -> Any:
        _log(f"Discord join/{code}: hCaptcha → 2captcha…", "warn")
        solution = solve_hcaptcha_2captcha(
            captcha_api_key,
            sitekey=captcha_info["sitekey"],
            pageurl=referer,
            rqdata=captcha_info.get("rqdata"),
            proxy_url=proxy_url,
            log=log,
        )
        cap_hdrs: dict[str, str] = {"X-Captcha-Key": solution}
        if captcha_info.get("rqtoken"):
            cap_hdrs["X-Captcha-Rqtoken"] = captcha_info["rqtoken"]
        if captcha_info.get("session_id"):
            cap_hdrs["X-Captcha-Session-Id"] = captcha_info["session_id"]
        return _post_join(cap_hdrs)

    try:
        resp2 = _solve_and_post(captcha)
    except Exception as exc:  # noqa: BLE001
        _log(f"2captcha: {exc}", "warn")
        return False

    if resp2.status_code in (200, 201, 204):
        _log(f"Discord join invite/{code} OK (captcha)", "ok")
        return True
    if resp2.status_code == 403 and "already" in (resp2.text or "").lower():
        _log(f"Discord уже в guild ({code})", "ok")
        return True

    if resp2.status_code in (401, 403):
        try:
            err2 = resp2.json()
        except json.JSONDecodeError:
            err2 = {}
        captcha2 = _parse_discord_captcha(err2) if isinstance(err2, dict) else None
        if captcha2:
            _log(f"Discord join/{code}: новый captcha challenge — повтор…", "warn")
            try:
                resp3 = _solve_and_post(captcha2)
                if resp3.status_code in (200, 201, 204):
                    _log(f"Discord join invite/{code} OK (captcha retry)", "ok")
                    return True
                if resp3.status_code == 403 and "already" in (resp3.text or "").lower():
                    _log(f"Discord уже в guild ({code})", "ok")
                    return True
                resp2 = resp3
            except Exception as exc:  # noqa: BLE001
                _log(f"2captcha retry: {exc}", "warn")

    _log(
        f"Discord join/{code} после captcha HTTP {resp2.status_code}: "
        f"{(resp2.text or '')[:200]}",
        "warn",
    )
    if resp2.status_code == 401:
        _log(
            "Discord join 401: обновите user token в data/discord.txt "
            "(OAuth может пройти, join — нет)",
            "warn",
        )
    return False


def send_discord_channel_message(
    dc_session: curl_requests.Session | None,
    discord_token: str,
    channel_id: str,
    content: str,
    *,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    log: LogFn | None = None,
) -> bool:
    """
    POST /channels/{id}/messages — GM в Ethra (HAR: discordgm.com).
    """
    _log = log or (lambda _m, _l: None)
    token = normalize_discord_token(discord_token)
    ch = (channel_id or "").strip()
    text = (content or "").strip()
    if not ch or not text:
        return False
    if not dc_session:
        dc_session, via_proxy = open_discord_api_session(
            proxy_url,
            fingerprint,
            token,
            log=_log,
        )
        if not via_proxy:
            proxy_url = None
    ua = dc_session.headers.get("User-Agent") or ""
    referer = f"https://discord.com/channels/@me/{ch}"
    hdrs = _discord_headers(token, referer=referer, ua=ua)
    msg_url = f"{DISCORD_API}/channels/{ch}/messages"
    try:
        proxied_post(
            dc_session,
            f"{DISCORD_API}/channels/{ch}/typing",
            headers=hdrs,
            json={},
            timeout=20,
        )
    except Exception:  # noqa: BLE001
        pass
    payload = {
        "content": text,
        "tts": False,
        "flags": 0,
    }
    resp = proxied_post(
        dc_session, msg_url, headers=hdrs, json=payload, timeout=35
    )
    if resp.status_code in (200, 201):
        _log(f"Discord GM «{text}» → channel {ch} OK", "ok")
        return True
    _log(
        f"Discord message HTTP {resp.status_code}: {(resp.text or '')[:200]}",
        "warn",
    )
    return False


def connect_discord_for_hub(
    *,
    proxy_url: str,
    fingerprint: dict[str, str],
    hub_session: curl_requests.Session,
    hub_cookies: dict[str, str],
    discord_token: str,
    hub_discord_auth_url: str | None = None,
    oauth_defaults: dict[str, str] | None = None,
    log: LogFn | None = None,
    website_id: str | None = None,
    organization_id: str | None = None,
    user_id: str | None = None,
) -> dict[str, Any]:
    _log = log or (lambda _m, _l: None)
    merge_hub_cookies_from_session(hub_session, hub_cookies)
    apply_hub_cookies_to_session(hub_session, hub_cookies)

    _log("Hub /api/discord/auth → Discord OAuth…", "warn")
    oauth_url = start_hub_discord_oauth(
        hub_session,
        hub_cookies,
        hub_discord_auth_url,
        log=log,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
    )

    dc_session, via_proxy = open_discord_api_session(
        proxy_url,
        fingerprint,
        discord_token,
        log=_log,
    )
    if not via_proxy:
        _log("Discord OAuth: сессия без proxy (proxy не принимает token)", "warn")
    _log("Discord OAuth approve (user token)…", "warn")
    callback_url = approve_discord_oauth(
        dc_session,
        normalize_discord_token(discord_token),
        oauth_url,
        oauth_defaults,
        log=log,
    )

    _log("Snag Discord callback → Hub…", "warn")
    final_url = complete_snag_callback(
        hub_session, hub_cookies, callback_url, dc_session
    )
    return {
        "oauth_authorize_url": oauth_url,
        "callback_url": callback_url,
        "final_url": final_url,
        "hub_cookies": hub_cookies,
    }
