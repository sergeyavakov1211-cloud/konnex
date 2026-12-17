"""Изолированные curl_cffi-сессии: уникальный TLS-отпечаток на пару аккаунт+прокси."""
from __future__ import annotations

import hashlib
from typing import Any

from curl_cffi import requests as curl_requests

from proxy_utils import ProxyEndpoint, split_proxy_endpoint

# Профили curl_cffi impersonate (разные JA3 / HTTP2 — меньше кластеризации)
IMPERSONATE_POOL = (
    "chrome124",
    "chrome120",
    "chrome119",
    "chrome116",
    "safari15_5",
    "safari17_0",
    "safari18_0",
    "edge101",
)

BROWSER_HEADER_PROFILES: dict[str, dict[str, str]] = {
    "chrome124": {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        ),
        "sec-ch-ua": '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
    },
    "chrome120": {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        ),
        "sec-ch-ua": '"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
    },
    "chrome119": {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
        ),
        "sec-ch-ua": '"Google Chrome";v="119", "Chromium";v="119", "Not?A_Brand";v="24"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
    },
    "chrome116": {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36"
        ),
        "sec-ch-ua": '"Chromium";v="116", "Not)A;Brand";v="24", "Google Chrome";v="116"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
    },
    "safari15_5": {
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/15.5 Safari/605.1.15"
        ),
        "sec-ch-ua": "",
        "sec-ch-ua-mobile": "",
        "sec-ch-ua-platform": "",
    },
    "safari17_0": {
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/17.0 Safari/605.1.15"
        ),
        "sec-ch-ua": "",
        "sec-ch-ua-mobile": "",
        "sec-ch-ua-platform": "",
    },
    "safari18_0": {
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/18.0 Safari/605.1.15"
        ),
        "sec-ch-ua": "",
        "sec-ch-ua-mobile": "",
        "sec-ch-ua-platform": "",
    },
    "edge101": {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/101.0.4951.64 Safari/537.36 Edg/101.0.1210.47"
        ),
        "sec-ch-ua": '" Not A;Brand";v="99", "Chromium";v="101", "Microsoft Edge";v="101"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
    },
}

ACCEPT_LANGUAGES = (
    "en-US,en;q=0.9",
    "ru,en;q=0.9",
    "en-GB,en;q=0.9",
    "de-DE,de;q=0.9,en;q=0.8",
    "fr-FR,fr;q=0.9,en;q=0.8",
)


def fingerprint_seed(account_id: int, proxy_id: int) -> int:
    raw = f"{account_id}:{proxy_id}".encode()
    return int(hashlib.sha256(raw).hexdigest()[:8], 16)


def build_fingerprint(account_id: int, proxy_id: int) -> dict[str, str]:
    """Стабильный уникальный отпечаток на пару аккаунт+прокси (антикластер)."""
    seed = fingerprint_seed(account_id, proxy_id)
    impersonate = IMPERSONATE_POOL[seed % len(IMPERSONATE_POOL)]
    profile = BROWSER_HEADER_PROFILES[impersonate]
    return {
        "impersonate": impersonate,
        "user_agent": profile["user_agent"],
        "sec-ch-ua": profile.get("sec-ch-ua", ""),
        "sec-ch-ua-mobile": profile.get("sec-ch-ua-mobile", ""),
        "sec-ch-ua-platform": profile.get("sec-ch-ua-platform", ""),
        "accept_language": ACCEPT_LANGUAGES[(seed >> 8) % len(ACCEPT_LANGUAGES)],
    }


def next_impersonate(current: str) -> str:
    try:
        idx = IMPERSONATE_POOL.index(current)
        return IMPERSONATE_POOL[(idx + 1) % len(IMPERSONATE_POOL)]
    except ValueError:
        return IMPERSONATE_POOL[0]


def apply_fingerprint_to_session(session: curl_requests.Session, fp: dict[str, str]) -> None:
    """Client hints согласованы с impersonate — иначе Cloudflare видит кластер."""
    session.headers.update(
        {
            "User-Agent": fp["user_agent"],
            "Accept-Language": fp["accept_language"],
            "Accept": "application/json, text/plain, */*",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        }
    )
    if fp.get("sec-ch-ua"):
        session.headers["sec-ch-ua"] = fp["sec-ch-ua"]
        session.headers["sec-ch-ua-mobile"] = fp.get("sec-ch-ua-mobile", "?0")
        session.headers["sec-ch-ua-platform"] = fp.get("sec-ch-ua-platform", '"Windows"')
    else:
        session.headers.pop("sec-ch-ua", None)
        session.headers.pop("sec-ch-ua-mobile", None)
        session.headers.pop("sec-ch-ua-platform", None)


def create_direct_session(
    fingerprint: dict[str, str] | None = None,
    *,
    timeout: int = 30,
) -> curl_requests.Session:
    """curl_cffi без proxy — для Discord API, если residential proxy даёт 401."""
    impersonate = (fingerprint or {}).get("impersonate") or "chrome124"
    session = curl_requests.Session(impersonate=impersonate, timeout=timeout, verify=True)
    if fingerprint:
        apply_fingerprint_to_session(session, fingerprint)
    return session


def create_antidetect_session(
    proxy_url: str,
    fingerprint: dict[str, str],
    *,
    timeout: int = 30,
) -> tuple[curl_requests.Session, ProxyEndpoint]:
    """
    Сессия с proxy + proxy_auth (curl_cffi).
    Возвращает (session, endpoint) — endpoint нужен для каждого request().
    """
    impersonate = fingerprint.get("impersonate") or "chrome124"
    endpoint = split_proxy_endpoint(proxy_url)
    session = curl_requests.Session(impersonate=impersonate, timeout=timeout, verify=True)
    session.proxies = {"http": endpoint.url, "https": endpoint.url}
    bind_proxy_endpoint(session, endpoint)
    apply_fingerprint_to_session(session, fingerprint)
    return session, endpoint


def bind_proxy_endpoint(session: curl_requests.Session, endpoint: ProxyEndpoint) -> None:
    """Сохраняет endpoint на сессии — для proxied_get/post (curl_cffi требует proxy_auth)."""
    session._konnex_proxy_endpoint = endpoint  # noqa: SLF001


def proxy_request_kwargs(session: curl_requests.Session) -> dict[str, Any]:
    ep = getattr(session, "_konnex_proxy_endpoint", None)
    if ep is None:
        return {}
    return {"proxy": ep.url, "proxy_auth": ep.auth}


def proxied_get(session: curl_requests.Session, url: str, **kwargs: Any):
    return session.get(url, **proxy_request_kwargs(session), **kwargs)


def proxied_post(session: curl_requests.Session, url: str, **kwargs: Any):
    return session.post(url, **proxy_request_kwargs(session), **kwargs)


def recreate_session_after_block(
    proxy_url: str,
    fingerprint: dict[str, str],
) -> tuple[curl_requests.Session, dict[str, str], ProxyEndpoint]:
    """Ротация impersonate при 429/403 — обновляет fingerprint dict."""
    new_imp = next_impersonate(fingerprint.get("impersonate", "chrome124"))
    fp = dict(fingerprint)
    fp["impersonate"] = new_imp
    profile = BROWSER_HEADER_PROFILES.get(new_imp, BROWSER_HEADER_PROFILES["chrome124"])
    fp["user_agent"] = profile["user_agent"]
    fp["sec-ch-ua"] = profile.get("sec-ch-ua", "")
    fp["sec-ch-ua-mobile"] = profile.get("sec-ch-ua-mobile", "")
    fp["sec-ch-ua-platform"] = profile.get("sec-ch-ua-platform", "")
    session, endpoint = create_antidetect_session(proxy_url, fp)
    return session, fp, endpoint


def fingerprint_from_bundle(bundle: dict[str, Any]) -> dict[str, str]:
    return {
        "impersonate": bundle.get("impersonate") or "chrome124",
        "user_agent": bundle.get("effective_user_agent") or bundle.get("user_agent") or "",
        "sec-ch-ua": bundle.get("sec_ch_ua") or "",
        "sec-ch-ua-mobile": bundle.get("sec_ch_ua_mobile") or "?0",
        "sec-ch-ua-platform": bundle.get("sec_ch_ua_platform") or '"Windows"',
        "accept_language": bundle.get("accept_language") or "en-US,en;q=0.9",
    }
