"""Hub loyalty — квесты Nucleus (visit + confirm) из hub.konnex.worldclaim.har."""
from __future__ import annotations

import re
import time
from typing import Any, Callable

from curl_cffi import requests as curl_requests

from http_session import proxied_get, proxied_post
from twitter_connect import CONNECT_X_RULE_ID, _hub_api_headers, _hub_cookie_header

LogFn = Callable[[str, str], None]

HUB_ORIGIN = "https://hub.konnex.world"
HUB_POINTS = f"{HUB_ORIGIN}/points"

# hub.konnex.worldclaim.har
DEFAULT_NUCLEUS_VISIT_RULE_ID = "177a9b52-5188-419e-8a24-35a510c8e296"
DEFAULT_NUCLEUS_CONFIRM_RULE_ID = "52187c02-faec-4672-89f1-7eadb9e698cd"

# hub.konnex.world Join Nucleus Discord.har / Limited-Time Tasks
DEFAULT_JOIN_NUCLEUS_DISCORD_RULE_ID = "ff6260df-c234-404f-9979-d6b18d30ec7f"
DEFAULT_JOIN_KONNEX_DISCORD_RULE_ID = "ac45f9b7-057f-42fb-8b8e-5816a636b7d1"

# hub.konnex.worldclaim_and_arcclaim.har — drip_x_follow
DEFAULT_FOLLOW_ARC_RULE_ID = "a5441e96-76aa-4fae-850c-04666ed8ec1f"
DEFAULT_FOLLOW_KONNEX_X_RULE_ID = "c4c38ed7-3bc3-4ea0-b792-aa31e1f2924c"
DEFAULT_FOLLOW_ARC_HANDLE = "TheARCTERMINAL"
DEFAULT_FOLLOW_KONNEX_X_HANDLE = "konnex_world"
FOLLOW_X_SNAG_SYNC_SEC = 12.0

NUCLEUS_DISCORD_INVITE = "nucleuscodes"
KONNEX_DISCORD_INVITE = "konnex"

# discord invite_claim.har — Join Arc Discord (Collab)
DEFAULT_JOIN_ARC_DISCORD_RULE_ID = "6780888e-f396-49d5-9ed5-cddce194314e"
ARC_DISCORD_INVITE = "sATZE99u68"

# tg_invite_claim.har — Join Telegram (link_click)
DEFAULT_JOIN_TELEGRAM_RULE_ID = "e2fbb98e-9c48-464c-a3ad-fc6392ce4b14"
TELEGRAM_CHANNEL_URL = "https://t.me/konnex_news"
LINK_CLICK_WARM_SEC = 8.0

# hub.konnex.worldcheckin.har — Daily / Weekly Check-in (+10 KP)
DEFAULT_DAILY_CHECKIN_RULE_ID = "0b0dacb4-9b51-4b3d-b42e-700959c47bf9"

# xethracoomentlikeclaim.har + discordethrajoinclaim.har — Ethra Collab
DEFAULT_JOIN_ETHRA_DISCORD_RULE_ID = "30d9dfaf-87ee-4293-935d-ccae52825449"
ETHRA_DISCORD_INVITE = "ethraship"
ETHRA_DISCORD_GUILD_ID = "1474479197148942619"
ETHRA_DISCORD_GM_CHANNEL_ID = "1516323429937184908"
ETHRA_DISCORD_GM_TEXT = "gm"

DEFAULT_FOLLOW_ETHRA_RULE_ID = "1e6edd4a-f222-4859-9c22-d382403d62da"
DEFAULT_FOLLOW_ETHRA_HANDLE = "EthraShip"

DEFAULT_LIKE_ETHRA_TWEET_RULE_ID = "445e7cdf-70e7-43bb-8bb7-59d57afac00b"
DEFAULT_LIKE_ETHRA_TWEET_ID = "2067615830737596572"
ETHRA_SNAG_SYNC_SEC = 12.0

# Snag rate limit между POST /complete (HAR: 429)
RULE_COMPLETE_MIN_INTERVAL_SEC = 65.0
# Пауза после Nucleus X login, пока Snag увидит связку Hub↔Nucleus
NUCLEUS_SNAG_SYNC_SEC = 28.0
# Медленный прокси на hub.konnex.world — иначе curl (28) timeout 30s
HUB_HTTP_TIMEOUT_SEC = 75


def _rule_complete_url(rule_id: str) -> str:
    return f"{HUB_ORIGIN}/api/loyalty/rules/{rule_id}/complete"


def _rules_status_url(
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
) -> str:
    return (
        f"{HUB_ORIGIN}/api/loyalty/rules/status"
        f"?websiteId={website_id}&organizationId={organization_id}&userId={user_id}"
    )


def _is_quest_not_ready_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return (
        "quest not completed" in text
        or "quest not achieved" in text
        or ("400" in text and "quest" in text)
    )


def _is_already_rewarded_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return "already been rewarded" in text or '"rewarded": true' in text


def _body_already_rewarded(body: Any) -> bool:
    if isinstance(body, dict):
        if body.get("rewarded") is True:
            return True
        return "already been rewarded" in str(body.get("message", "")).lower()
    return False


def _discord_join_precheck_ok(
    token: str | None,
    *,
    proxy_url: str | None,
    fingerprint: dict[str, str] | None,
    log: LogFn | None = None,
) -> bool:
    """Перед invite join: token должен проходить /users/@me."""
    _log = log or (lambda _m, _l: None)
    if not (token or "").strip():
        return False
    if not proxy_url or not fingerprint:
        return False
    try:
        from discord_connect import discord_token_valid

        if discord_token_valid(
            token, proxy_url=proxy_url, fingerprint=fingerprint, log=log
        ):
            return True
    except Exception:  # noqa: BLE001
        pass
    _log(
        "discord_token 401/невалиден — join в серверы пропущен. "
        "Обновите data/discord.txt (DevTools → authorization) и --import-data",
        "warn",
    )
    return False


def _is_expired_rule_error(exc: BaseException) -> bool:
    return "has expired" in str(exc).lower()


def _is_checkin_cooldown_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return (
        "already been rewarded" in text
        or "already completed" in text
        or ("already" in text and "week" in text)
        or ("check" in text and "again" in text)
    )


def _is_prerequisite_locked_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return (
        "complete other required rules" in text
        or "unlock this quest" in text
        or "required rules" in text
    )


def _is_rate_limited_error(exc: BaseException) -> bool:
    return "429" in str(exc)


def _hub_429_wait_seconds(exc: BaseException) -> float:
    text = str(exc)
    m = re.search(r"try again in (\d+)\s*minute", text, re.I)
    if m:
        return max(RULE_COMPLETE_MIN_INTERVAL_SEC, int(m.group(1)) * 60)
    m = re.search(r"retry.*?(\d+)\s*sec", text, re.I)
    if m:
        return max(65.0, float(m.group(1)))
    return 70.0


def _is_transport_error(exc: BaseException) -> bool:
    text = str(exc).lower()
    return (
        "curl: (28)" in text
        or "timed out" in text
        or "timeout" in text
        or "connection" in text
    )


_LAST_RULE_COMPLETE_TS = 0.0


def _wait_rule_complete_rate_limit(log: LogFn | None = None) -> None:
    """Пауза между Hub loyalty /complete (Snag 429)."""
    global _LAST_RULE_COMPLETE_TS
    _log = log or (lambda _m, _l: None)
    elapsed = time.time() - _LAST_RULE_COMPLETE_TS
    if elapsed < RULE_COMPLETE_MIN_INTERVAL_SEC:
        wait = RULE_COMPLETE_MIN_INTERVAL_SEC - elapsed
        _log(f"Hub rate limit: пауза {wait:.0f}s перед /complete", "warn")
        time.sleep(wait)


def _mark_rule_complete_sent() -> None:
    global _LAST_RULE_COMPLETE_TS
    _LAST_RULE_COMPLETE_TS = time.time()


def fetch_rule_status(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    rule_id: str,
    timeout: int = HUB_HTTP_TIMEOUT_SEC,
) -> str | None:
    """pending | completed | None если правило не в ответе."""
    url = _rules_status_url(
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
    )
    hdrs = _hub_api_headers()
    if hub_cookies:
        hdrs["Cookie"] = _hub_cookie_header(hub_cookies)
    resp = proxied_get(
        session, url, headers=hdrs, cookies=hub_cookies, timeout=timeout
    )
    if resp.status_code >= 400:
        return None
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        return None
    for item in data.get("data") or []:
        if item.get("loyaltyRuleId") == rule_id:
            return item.get("status")
    return None


def _hub_fetch_user_row(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    wallet_address: str,
) -> dict[str, Any] | None:
    wallet = wallet_address.strip()
    if not wallet.startswith("0x"):
        wallet = f"0x{wallet}"
    url = (
        f"{HUB_ORIGIN}/api/users"
        f"?includeDelegation=false&walletAddress={wallet}"
        f"&websiteId={website_id}&organizationId={organization_id}"
    )
    hdrs = _hub_api_headers()
    if hub_cookies:
        hdrs["Cookie"] = _hub_cookie_header(hub_cookies)
    try:
        resp = proxied_get(
            session, url, headers=hdrs, cookies=hub_cookies, timeout=25
        )
        if resp.status_code != 200:
            return None
        data = resp.json().get("data") or []
        if not data:
            return None
        row = data[0]
        return row if isinstance(row, dict) else None
    except Exception:  # noqa: BLE001
        return None


def hub_user_has_discord(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    wallet_address: str,
) -> bool:
    """Discord привязан к Hub (поля user из /api/users)."""
    row = _hub_fetch_user_row(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        wallet_address=wallet_address,
    )
    if not row:
        return False
    for key in (
        "discordUserId",
        "discordId",
        "discordUsername",
        "discordUser",
        "discord_user_id",
        "discordHandle",
    ):
        val = row.get(key)
        if val is not None and str(val).strip():
            return True
    for meta in row.get("userMetadata") or []:
        if not isinstance(meta, dict):
            continue
        if meta.get("discordUser") or meta.get("discordVerifiedAt"):
            return True
        if meta.get("discordUserId") or meta.get("discordUsername"):
            return True
    for block in (row.get("socialAccounts"), row.get("connectedAccounts"), row.get("identities")):
        if not isinstance(block, list):
            continue
        for item in block:
            if not isinstance(item, dict):
                continue
            t = str(item.get("type") or item.get("provider") or "").lower()
            if "discord" in t and (item.get("id") or item.get("userId")):
                return True
    return False


def hub_user_has_twitter(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    wallet_address: str,
) -> bool:
    """X/Twitter привязан к Hub (ручной Connect X — /api/users, не только rules/status)."""
    row = _hub_fetch_user_row(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        wallet_address=wallet_address,
    )
    if not row:
        return False
    for key in (
        "twitterUserId",
        "twitterId",
        "twitterUsername",
        "twitterUser",
        "xUsername",
        "twitter_user_id",
        "twitterHandle",
        "xUserId",
    ):
        val = row.get(key)
        if val is not None and str(val).strip():
            return True
    for meta in row.get("userMetadata") or []:
        if not isinstance(meta, dict):
            continue
        if meta.get("twitterUser") or meta.get("twitterVerifiedAt"):
            return True
        if meta.get("twitterUserId") or meta.get("twitterUsername"):
            return True
    for block in (row.get("socialAccounts"), row.get("connectedAccounts"), row.get("identities")):
        if not isinstance(block, list):
            continue
        for item in block:
            if not isinstance(item, dict):
                continue
            t = str(item.get("type") or item.get("provider") or "").lower()
            if ("twitter" in t or t in ("x", "x.com")) and (
                item.get("id")
                or item.get("userId")
                or item.get("username")
                or item.get("handle")
            ):
                return True
    return False


def hub_discord_already_linked(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    wallet_address: str | None = None,
) -> bool:
    """Connect Discord на Hub уже completed/processing."""
    if wallet_address and hub_user_has_discord(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        wallet_address=wallet_address,
    ):
        return True
    url = _rules_status_url(
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
    )
    hdrs = _hub_api_headers()
    if hub_cookies:
        hdrs["Cookie"] = _hub_cookie_header(hub_cookies)
    try:
        resp = proxied_get(
            session,
            url,
            headers=hdrs,
            cookies=hub_cookies,
            timeout=20,
        )
        if resp.status_code >= 400:
            return False
        data = resp.json()
    except Exception:  # noqa: BLE001
        return False
    for item in data.get("data") or []:
        rule = item.get("loyaltyRule") or {}
        rule_type = (
            item.get("type")
            or item.get("loyaltyRuleType")
            or rule.get("type")
            or ""
        ).lower()
        name = (
            item.get("name")
            or item.get("loyaltyRuleName")
            or rule.get("name")
            or ""
        ).lower()
        st = item.get("status")
        if rule_type == "connected_discord":
            return st in ("completed", "processing")
        if (
            "discord" in name
            and "connect" in name
            and "join" not in name
            and st in ("completed", "processing")
        ):
            return True
        if rule_type == "discord_join" and st in ("completed", "processing"):
            return True
    return False


def fetch_rule_status_entry(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    rule_id: str,
) -> dict[str, Any] | None:
    url = _rules_status_url(
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
    )
    hdrs = _hub_api_headers()
    if hub_cookies:
        hdrs["Cookie"] = _hub_cookie_header(hub_cookies)
    try:
        resp = proxied_get(
            session,
            url,
            headers=hdrs,
            cookies=hub_cookies,
            timeout=HUB_HTTP_TIMEOUT_SEC,
        )
        if resp.status_code >= 400:
            return None
        data = resp.json()
    except Exception:  # noqa: BLE001
        return None
    for item in data.get("data") or []:
        if item.get("loyaltyRuleId") == rule_id:
            return item
    return None


def simulate_hub_open_nucleus(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    log: LogFn | None = None,
) -> None:
    """Как клик «Nucleus» на Hub → открытие nucleus.codes (Referer hub)."""
    _log = log or (lambda _m, _l: None)
    hdrs = {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Referer": HUB_POINTS,
        "Origin": HUB_ORIGIN,
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "cross-site",
    }
    if hub_cookies:
        hdrs["Cookie"] = _hub_cookie_header(hub_cookies)
    try:
        proxied_get(
            session,
            "https://nucleus.codes/",
            headers=hdrs,
            cookies=hub_cookies,
            allow_redirects=True,
            timeout=30,
        )
        _log("Открыт nucleus.codes (referer Hub)", "ok")
    except Exception as exc:  # noqa: BLE001
        _log(f"nucleus.codes: {exc}", "warn")


def post_rule_complete(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    rule_id: str,
    *,
    log: LogFn | None = None,
) -> dict[str, Any]:
    _log = log or (lambda _m, _l: None)
    url = _rule_complete_url(rule_id)
    hdrs = {
        **_hub_api_headers(),
        "Content-Type": "application/json",
        "Origin": HUB_ORIGIN,
        "Referer": HUB_POINTS,
    }
    if hub_cookies:
        hdrs["Cookie"] = _hub_cookie_header(hub_cookies)
    _wait_rule_complete_rate_limit(log=_log)
    try:
        resp = proxied_post(
            session,
            url,
            json={},
            headers=hdrs,
            cookies=hub_cookies,
            timeout=HUB_HTTP_TIMEOUT_SEC,
        )
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"Hub rule complete network: {exc}") from exc
    try:
        body = resp.json()
    except Exception:  # noqa: BLE001
        body = {"raw": (resp.text or "")[:300]}
    if resp.status_code >= 400:
        err = RuntimeError(
            f"Hub rule complete HTTP {resp.status_code}: {body}"
        )
        if _is_prerequisite_locked_error(err):
            return {
                "message": body.get("message", str(body)),
                "locked": True,
                "status_code": resp.status_code,
            }
        if isinstance(body, dict) and _body_already_rewarded(body):
            _log(f"Hub rule {rule_id[:8]}… уже награждены", "ok")
            return {
                "message": body.get("message", ""),
                "rewarded": True,
                "status": "completed",
            }
        if isinstance(body, dict) and "has expired" in str(body.get("message", "")).lower():
            _log(f"Hub rule {rule_id[:8]}… истёк на Hub", "warn")
            return {
                "message": body.get("message", ""),
                "expired": True,
                "status": "expired",
            }
        raise err
    _mark_rule_complete_sent()
    _log(f"Hub rule {rule_id[:8]}… complete → {body}", "ok")
    return body if isinstance(body, dict) else {"data": body}


def post_rule_complete_retry(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    rule_id: str,
    *,
    website_id: str | None = None,
    organization_id: str | None = None,
    user_id: str | None = None,
    max_attempts: int = 25,
    delay_sec: float = 12.0,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """POST /complete с повторами; при 429 — пауза и проверка status."""
    _log = log or (lambda _m, _l: None)
    last_err: RuntimeError | None = None
    can_poll = website_id and organization_id and user_id

    for attempt in range(max_attempts):
        if can_poll:
            st = fetch_rule_status(
                session,
                hub_cookies,
                website_id=website_id,
                organization_id=organization_id,
                user_id=user_id,
                rule_id=rule_id,
            )
            if st == "completed":
                _log(f"Rule {rule_id[:8]}… уже completed", "ok")
                return {"message": "Quest Completed", "status": "completed"}

        try:
            return post_rule_complete(
                session, hub_cookies, rule_id, log=log
            )
        except Exception as exc:  # noqa: BLE001
            if not isinstance(exc, RuntimeError):
                exc = RuntimeError(str(exc))
            last_err = exc
            if _is_transport_error(exc) and attempt < max_attempts - 1:
                _log(
                    f"Rule {rule_id[:8]}…: timeout прокси, повтор через 15s "
                    f"({attempt + 1}/{max_attempts})",
                    "warn",
                )
                time.sleep(15)
                continue
            if _is_rate_limited_error(exc):
                wait_sec = _hub_429_wait_seconds(exc)
                if can_poll:
                    st = fetch_rule_status(
                        session,
                        hub_cookies,
                        website_id=website_id,
                        organization_id=organization_id,
                        user_id=user_id,
                        rule_id=rule_id,
                    )
                    if st == "completed":
                        return {"message": "Quest Completed", "status": "completed"}
                if attempt < max_attempts - 1:
                    _log(
                        f"Rule {rule_id[:8]}…: 429, пауза {wait_sec:.0f}s "
                        f"({attempt + 1}/{max_attempts})",
                        "warn",
                    )
                    time.sleep(wait_sec)
                    continue
                _log(
                    f"Rule {rule_id[:8]}…: 429 на последней попытке — "
                    f"ждём {wait_sec:.0f}s и status poll",
                    "warn",
                )
                time.sleep(wait_sec)
                if can_poll:
                    st = fetch_rule_status(
                        session,
                        hub_cookies,
                        website_id=website_id,
                        organization_id=organization_id,
                        user_id=user_id,
                        rule_id=rule_id,
                    )
                    if st == "completed":
                        return {"message": "Quest Completed", "status": "completed"}
                return {"message": "rate_limited", "rate_limited": True}
            if not _is_quest_not_ready_error(exc):
                raise
            if attempt < max_attempts - 1:
                _log(
                    f"Rule {rule_id[:8]}…: Snag ещё не готов "
                    f"({attempt + 1}/{max_attempts}), пауза {delay_sec:.0f}s",
                    "warn",
                )
                time.sleep(delay_sec)
    assert last_err is not None
    raise last_err


def wait_rule_status(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    rule_id: str,
    want: str = "completed",
    attempts: int = 30,
    delay_sec: float = 2.0,
    rule_label: str = "",
    log: LogFn | None = None,
    poll_timeout_sec: int = 20,
    stop_on_failed_polls: int | None = None,
) -> str | None:
    _log = log or (lambda _m, _l: None)
    label = rule_label or f"Rule {rule_id[:8]}…"
    last: str | None = None
    prev: str | None = "__init__"
    failed_streak = 0
    for i in range(attempts):
        last = fetch_rule_status(
            session,
            hub_cookies,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            rule_id=rule_id,
            timeout=poll_timeout_sec,
        )
        if last == want:
            _log(f"{label} → {want}", "ok")
            return last
        if last == "failed":
            failed_streak += 1
            if stop_on_failed_polls and failed_streak >= stop_on_failed_polls:
                _log(
                    f"{label}: status failed ({failed_streak}x) — не ждём дальше",
                    "warn",
                )
                return last
        else:
            failed_streak = 0
        if log is not None and (last != prev or i == 0 or (i + 1) % 3 == 0):
            _log(f"{label}: status={last!r} ({i + 1}/{attempts})", "warn")
        prev = last
        if i < attempts - 1:
            time.sleep(delay_sec)
    _log(f"{label}: остался {last!r} (ожидали {want})", "warn")
    return last


def poll_click_hub_rule(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    rule_id: str,
    rule_label: str = "",
    attempts: int = 50,
    delay_sec: float = 5.0,
    max_recomplete: int = 2,
    after_queue: bool = False,
    log: LogFn | None = None,
) -> str | None:
    """
    Limited-Time (HAR): POST → queue → Snag обрабатывает (failed/processing) → completed.
    После queue не спамим /complete — только ждём; повторный клик не раньше 90s.
    """
    _log = log or (lambda _m, _l: None)
    label = rule_label or rule_id[:8]
    last: str | None = None
    recomplete_left = max_recomplete
    failed_streak = 0
    min_polls_before_recomplete = 18 if after_queue else 4
    poll_delay = 6.0 if after_queue else delay_sec

    if after_queue:
        _log(
            f"{label}: в очереди Snag — ждём ~45s без повторного /complete",
            "warn",
        )
        time.sleep(45)

    for i in range(attempts):
        entry = fetch_rule_status_entry(
            session,
            hub_cookies,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            rule_id=rule_id,
        )
        last = entry.get("status") if entry else None
        msg = (entry.get("message") or "") if entry else ""

        if last == "completed":
            _log(f"{label} → completed", "ok")
            return last
        if last == "processing":
            failed_streak = 0
            _log(f"{label}: processing ({i + 1}/{attempts})", "warn")
        elif last == "failed":
            failed_streak += 1
            if after_queue and i < min_polls_before_recomplete:
                if failed_streak == 1 or failed_streak % 5 == 0:
                    _log(
                        f"{label}: queue → пока failed ({msg[:50] or '…'}), "
                        f"ждём Snag ({i + 1}/{attempts})",
                        "warn",
                    )
            elif (
                recomplete_left > 0
                and i >= min_polls_before_recomplete
                and failed_streak >= 8
            ):
                recomplete_left -= 1
                failed_streak = 0
                _log(
                    f"{label}: долго failed — один повтор /complete "
                    f"({max_recomplete - recomplete_left}/{max_recomplete})",
                    "warn",
                )
                try:
                    post_rule_complete(session, hub_cookies, rule_id, log=log)
                except Exception as exc:  # noqa: BLE001
                    if _is_rate_limited_error(exc):
                        _log(f"{label}: 429, пауза 70s", "warn")
                        time.sleep(70)
                    elif "already completed" in str(exc).lower() or _is_already_rewarded_error(
                        exc
                    ):
                        return "completed"
        else:
            failed_streak = 0

        if i < attempts - 1:
            time.sleep(poll_delay)

    _log(f"{label}: остался {last!r} (ожидали completed)", "warn")
    return last


def claim_nucleus_hub_rules(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    visit_rule_id: str = DEFAULT_NUCLEUS_VISIT_RULE_ID,
    confirm_rule_id: str = DEFAULT_NUCLEUS_CONFIRM_RULE_ID,
    nucleus_access_token: str | None = None,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    connect_x_rule_id: str = CONNECT_X_RULE_ID,
    skip_if_completed: bool = True,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    HAR: visit (клик Nucleus) → вход Nucleus X → пауза Snag → confirm (Sign In).
    """
    _log = log or (lambda _m, _l: None)
    result: dict[str, Any] = {
        "visit": None,
        "visit_status": None,
        "confirm": None,
        "confirm_status": None,
    }

    if not nucleus_access_token:
        raise RuntimeError(
            "Nucleus access_token нужен — сначала connect Nucleus X"
        )

    if skip_if_completed:
        confirm_st = fetch_rule_status(
            session,
            hub_cookies,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            rule_id=confirm_rule_id,
        )
        if confirm_st == "completed":
            _log("Nucleus Hub квест уже completed", "ok")
            result["confirm_status"] = "completed"
            return result

    x_st = fetch_rule_status(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=connect_x_rule_id,
    )
    if x_st != "completed":
        _log(
            f"Connect X status={x_st!r} — Sign In to Nucleus может не пройти "
            "(сначала Connect X)",
            "warn",
        )

    simulate_hub_open_nucleus(session, hub_cookies, log=log)

    visit_st = fetch_rule_status(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=visit_rule_id,
    )
    if visit_st != "completed":
        _log("Nucleus: visit rule (клик Hub → nucleus.codes)…", "warn")
        try:
            result["visit"] = post_rule_complete_retry(
                session,
                hub_cookies,
                visit_rule_id,
                website_id=website_id,
                organization_id=organization_id,
                user_id=user_id,
                max_attempts=12,
                delay_sec=10.0,
                log=log,
            )
        except Exception as exc:  # noqa: BLE001
            if _is_rate_limited_error(exc):
                wait_sec = _hub_429_wait_seconds(exc)
                _log(
                    f"visit rule: 429 — пауза {wait_sec:.0f}s, затем poll status",
                    "warn",
                )
                time.sleep(wait_sec)
            elif _is_quest_not_ready_error(exc) or _is_transport_error(exc):
                _log(f"visit rule: {exc} — продолжаем к confirm", "warn")
            elif isinstance(exc, RuntimeError):
                raise
            else:
                _log(f"visit rule: {exc} — продолжаем к confirm", "warn")
        result["visit_status"] = wait_rule_status(
            session,
            hub_cookies,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            rule_id=visit_rule_id,
            want="completed",
            attempts=12,
            delay_sec=4.0,
            log=log,
        )
    else:
        result["visit_status"] = "completed"

    if proxy_url and fingerprint:
        from nucleus_connect import warm_nucleus_after_login

        warm_nucleus_after_login(
            proxy_url=proxy_url,
            fingerprint=fingerprint,
            access_token=nucleus_access_token,
            log=log,
        )

    _log(
        f"Nucleus: пауза {NUCLEUS_SNAG_SYNC_SEC:.0f}s (Snag sync после X login)…",
        "warn",
    )
    time.sleep(NUCLEUS_SNAG_SYNC_SEC)
    _wait_rule_complete_rate_limit(log=_log)

    _log("Nucleus: Sign In to Nucleus (confirm rule)…", "warn")
    try:
        result["confirm"] = post_rule_complete_retry(
            session,
            hub_cookies,
            confirm_rule_id,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            max_attempts=18,
            delay_sec=12.0,
            log=log,
        )
    except RuntimeError as exc:
        if _is_rate_limited_error(exc):
            _log("confirm: 429 — ждём completed через status poll", "warn")
        else:
            raise

    result["confirm_status"] = wait_rule_status(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=confirm_rule_id,
        want="completed",
        attempts=40,
        delay_sec=5.0,
        log=log,
    )
    if result["confirm_status"] != "completed":
        _log(
            "confirm не completed — повторный POST через 70s (rate limit)",
            "warn",
        )
        time.sleep(70)
        try:
            post_rule_complete(session, hub_cookies, confirm_rule_id, log=log)
        except RuntimeError as exc:
            if not _is_rate_limited_error(exc) and not _is_quest_not_ready_error(exc):
                raise
        result["confirm_status"] = wait_rule_status(
            session,
            hub_cookies,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            rule_id=confirm_rule_id,
            want="completed",
            attempts=20,
            delay_sec=5.0,
            log=log,
        )
    return result


def claim_hub_loyalty_rule(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    rule_id: str,
    rule_label: str = "",
    skip_if_completed: bool = True,
    click_only: bool = False,
    join_invite: str | None = None,
    discord_token: str | None = None,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    captcha_api_key: str | None = None,
    poll_attempts: int = 30,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    Клик-квест Hub (discord_join / Limited-Time): POST {} → queue/processing → completed.
    click_only=True — без join; иначе join + 2captcha при captcha.
    """
    _log = log or (lambda _m, _l: None)
    label = rule_label or rule_id[:8]
    out: dict[str, Any] = {"rule_id": rule_id, "status": None, "complete": None, "joined": None}

    if click_only:
        _log(f"{label}: клик-квест — POST /complete (без join)", "warn")
    elif join_invite and discord_token and proxy_url and fingerprint:
        try:
            from discord_connect import join_discord_invite

            out["joined"] = join_discord_invite(
                None,
                discord_token,
                join_invite,
                captcha_api_key=captcha_api_key,
                proxy_url=proxy_url,
                fingerprint=fingerprint,
                log=log,
            )
        except Exception as exc:  # noqa: BLE001
            _log(f"{label}: discord join: {exc}", "warn")
        if out.get("joined") is not True and join_invite:
            code = join_invite.strip().strip("/").split("/")[-1]
            _log(
                f"{label}: Snag не засчитает join без участия в сервере — "
                f"вручную: https://discord.gg/{code} (или свежий discord.txt)",
                "warn",
            )

    if skip_if_completed:
        st = fetch_rule_status(
            session,
            hub_cookies,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            rule_id=rule_id,
        )
        if st == "completed":
            _log(f"{label}: уже completed", "ok")
            out["status"] = "completed"
            return out

    for attempt in range(4):
        try:
            out["complete"] = post_rule_complete(
                session, hub_cookies, rule_id, log=log
            )
            if isinstance(out["complete"], dict) and out["complete"].get("locked"):
                _log(
                    f"{label}: Hub блокирует квест — сначала Connect X / Discord / Nucleus",
                    "warn",
                )
                out["status"] = "locked"
                return out
            break
        except RuntimeError as exc:
            if _is_rate_limited_error(exc) and attempt < 3:
                _log(f"{label}: 429, повтор через 70s", "warn")
                time.sleep(70)
                continue
            if (
                "already completed" in str(exc).lower()
                or _is_already_rewarded_error(exc)
                or _is_checkin_cooldown_error(exc)
            ):
                _log(f"{label}: уже получены поинты (rewarded)", "ok")
                out["status"] = "completed"
                return out
            if _is_expired_rule_error(exc):
                _log(f"{label}: квест истёк на Hub — пропуск", "warn")
                out["status"] = "expired"
                return out
            if _is_prerequisite_locked_error(exc):
                _log(
                    f"{label}: Hub блокирует квест — сначала Connect X / Discord / Nucleus",
                    "warn",
                )
                out["status"] = "locked"
                out["complete"] = {"error": str(exc)[:300]}
                return out
            if attempt < 3 and (
                "not achieved" in str(exc).lower()
                or _is_quest_not_ready_error(exc)
            ):
                time.sleep(5)
                continue
            raise

    complete_body = out.get("complete") or {}
    if isinstance(complete_body, dict) and complete_body.get("expired"):
        out["status"] = "expired"
        return out
    if isinstance(complete_body, dict) and (
        complete_body.get("rewarded")
        or complete_body.get("status") == "completed"
    ):
        out["status"] = "completed"
        return out
    after_queue = False
    if isinstance(complete_body, dict):
        msg = str(complete_body.get("message", "")).lower()
        after_queue = "queue" in msg
        if after_queue:
            _log(f"{label}: Snag queue — poll без спама /complete", "warn")

    poll_n = poll_attempts
    if after_queue and join_invite and out.get("joined") is not True:
        poll_n = min(poll_attempts, 14)
        _log(
            f"{label}: без join в Discord — короткий poll Snag ({poll_n} попыток)",
            "warn",
        )
    elif after_queue:
        poll_n = max(poll_attempts, 55)

    out["status"] = poll_click_hub_rule(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=rule_id,
        rule_label=label,
        attempts=poll_n,
        after_queue=after_queue,
        max_recomplete=1 if after_queue else 2,
        log=log,
    )
    return out


def claim_hub_discord_quests(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    join_nucleus_rule_id: str = DEFAULT_JOIN_NUCLEUS_DISCORD_RULE_ID,
    join_konnex_rule_id: str = DEFAULT_JOIN_KONNEX_DISCORD_RULE_ID,
    discord_token: str | None = None,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    captcha_api_key: str | None = None,
    discord_safe: bool = True,
    use_join: bool = False,
    connect_x_status: str | None = None,
    discord_linked: bool | None = None,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    Limited-Time: Join Nucleus Discord — join (2captcha) + клик-клейм.
    use_join=True — POST /invites + 2captcha, затем Hub /complete.
    """
    _log = log or (lambda _m, _l: None)
    result: dict[str, Any] = {}
    skipped: dict[str, Any] = {"status": "skipped"}
    if connect_x_status is not None and connect_x_status != "completed":
        _log(
            f"Hub Discord квесты: Connect X={connect_x_status!r} — "
            "клейм отложен (нужен completed или X на Hub)",
            "warn",
        )
        return {
            "join_nucleus_discord": dict(skipped),
            "join_konnex_discord": dict(skipped),
        }
    if discord_linked is False:
        _log("Hub Discord квесты: Discord не на Hub — клейм отложен", "warn")
        return {
            "join_nucleus_discord": dict(skipped),
            "join_konnex_discord": dict(skipped),
        }
    token = (discord_token or "").strip() or None
    do_join = bool(use_join)
    discord_api_ok = _discord_join_precheck_ok(
        token,
        proxy_url=proxy_url,
        fingerprint=fingerprint,
        log=log,
    )
    if do_join:
        if not token:
            _log("Discord join: нет discord_token — только Hub /complete", "warn")
            do_join = False
        elif not discord_api_ok:
            do_join = False
        elif not captcha_api_key:
            _log(
                "Discord join: нет 2captcha.txt — invite с captcha не пройдёт, "
                "только Hub /complete",
                "warn",
            )
            do_join = False
        elif not proxy_url or not fingerprint:
            _log("Discord join: нет proxy/fingerprint", "warn")
            do_join = False
    elif token and discord_safe:
        _log(
            "Hub Discord квесты: клик /complete (join выкл — KONNEX_DISCORD_JOIN=1 или --discord-join)",
            "warn",
        )

    if do_join:
        _log(
            "Hub: Limited-Time — Join Nucleus Discord (join + 2captcha + claim)…",
            "warn",
        )
    else:
        _log("Hub: Limited-Time — Join Nucleus Discord (клик-клейм, HAR)…", "warn")

    result["join_nucleus_discord"] = claim_hub_loyalty_rule(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=join_nucleus_rule_id,
        rule_label="Join Nucleus Discord",
        click_only=not do_join,
        join_invite=NUCLEUS_DISCORD_INVITE if do_join else None,
        discord_token=token,
        proxy_url=proxy_url,
        fingerprint=fingerprint,
        captcha_api_key=captcha_api_key,
        poll_attempts=45,
        log=log,
    )

    _wait_rule_complete_rate_limit(log=_log)
    _log("Hub: Join Discord (Konnex)…", "warn")
    result["join_konnex_discord"] = claim_hub_loyalty_rule(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=join_konnex_rule_id,
        rule_label="Join Discord",
        click_only=not do_join,
        join_invite=KONNEX_DISCORD_INVITE if do_join else None,
        discord_token=token,
        proxy_url=proxy_url,
        fingerprint=fingerprint,
        captcha_api_key=captcha_api_key,
        poll_attempts=35,
        log=log,
    )
    return result


def _warm_hub_link_click(
    session: curl_requests.Session,
    url: str,
    *,
    log: LogFn | None = None,
) -> None:
    """link_click квесты: открыть t.me/… перед Hub /complete (HAR tg_invite_claim)."""
    _log = log or (lambda _m, _l: None)
    if not url:
        return
    _log(f"открываем {url} (link_click)…", "warn")
    try:
        proxied_get(
            session,
            url,
            allow_redirects=True,
            timeout=30,
            headers={
                "user-agent": session.headers.get("User-Agent")
                or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "accept": "text/html,application/xhtml+xml",
            },
        )
    except Exception as exc:  # noqa: BLE001
        _log(f"link warm: {exc}", "warn")
    time.sleep(LINK_CLICK_WARM_SEC)


def claim_hub_arc_discord_and_telegram(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    join_arc_rule_id: str = DEFAULT_JOIN_ARC_DISCORD_RULE_ID,
    join_telegram_rule_id: str = DEFAULT_JOIN_TELEGRAM_RULE_ID,
    arc_invite: str = ARC_DISCORD_INVITE,
    telegram_url: str = TELEGRAM_CHANNEL_URL,
    discord_token: str | None = None,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    captcha_api_key: str | None = None,
    use_discord_join: bool = False,
    connect_x_status: str | None = None,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    Join Arc Discord (discord.gg/sATZE99u68) + Join Telegram (t.me/konnex_news).
    HAR: Arc — discord_join + join; TG — link_click + verify poll.
    """
    _log = log or (lambda _m, _l: None)
    result: dict[str, Any] = {}
    skipped: dict[str, Any] = {"status": "skipped"}

    if connect_x_status is not None and connect_x_status != "completed":
        _log(f"Hub Arc/TG: Connect X={connect_x_status!r} — клейм отложен", "warn")
        return {"join_arc_discord": dict(skipped), "join_telegram": dict(skipped)}

    token = (discord_token or "").strip() or None
    discord_api_ok = _discord_join_precheck_ok(
        token,
        proxy_url=proxy_url,
        fingerprint=fingerprint,
        log=log,
    )
    do_join = bool(
        use_discord_join
        and token
        and discord_api_ok
        and captcha_api_key
        and proxy_url
        and fingerprint
    )

    if do_join:
        _log(f"Hub: Join Arc Discord — join discord.gg/{arc_invite}…", "warn")
    else:
        _log("Hub: Join Arc Discord (клик-клейм)…", "warn")

    result["join_arc_discord"] = claim_hub_loyalty_rule(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=join_arc_rule_id,
        rule_label="Join Arc Discord (Collab)",
        click_only=not do_join,
        join_invite=arc_invite if do_join else None,
        discord_token=token,
        proxy_url=proxy_url,
        fingerprint=fingerprint,
        captcha_api_key=captcha_api_key,
        poll_attempts=50,
        log=log,
    )

    _wait_rule_complete_rate_limit(log=_log)
    _warm_hub_link_click(session, telegram_url, log=log)
    _log("Hub: Join Telegram (link_click)…", "warn")
    result["join_telegram"] = claim_hub_loyalty_rule(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=join_telegram_rule_id,
        rule_label="Join Telegram",
        click_only=True,
        poll_attempts=60,
        log=log,
    )
    return result


def claim_hub_ethra_collab_quests(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    join_ethra_rule_id: str = DEFAULT_JOIN_ETHRA_DISCORD_RULE_ID,
    ethra_invite: str = ETHRA_DISCORD_INVITE,
    follow_ethra_rule_id: str = DEFAULT_FOLLOW_ETHRA_RULE_ID,
    follow_ethra_handle: str = DEFAULT_FOLLOW_ETHRA_HANDLE,
    like_tweet_rule_id: str = DEFAULT_LIKE_ETHRA_TWEET_RULE_ID,
    like_tweet_id: str = DEFAULT_LIKE_ETHRA_TWEET_ID,
    gm_channel_id: str = ETHRA_DISCORD_GM_CHANNEL_ID,
    gm_text: str = ETHRA_DISCORD_GM_TEXT,
    discord_token: str | None = None,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    captcha_api_key: str | None = None,
    use_discord_join: bool = False,
    send_gm: bool = True,
    auth_token: str | None = None,
    ct0_hint: str | None = None,
    connect_x_status: str | None = None,
    twitter_linked_on_hub: bool = False,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    Ethra Collab (HAR):
      discordethrajoinclaim — Join Ethra Discord + claim
      discordverify+captcha — join ethraship + hCaptcha
      discordgm — gm в #gm-gn
      x.comlikepost — FavoriteTweet
      xethracoomentlikeclaim — Follow Ethra + Like Tweet + Hub /complete
    """
    _log = log or (lambda _m, _l: None)
    result: dict[str, Any] = {}
    skipped: dict[str, Any] = {"status": "skipped"}

    x_ready = connect_x_status == "completed" or twitter_linked_on_hub
    if connect_x_status is not None and not x_ready:
        _log(
            f"Hub Ethra: Connect X={connect_x_status!r} — квесты отложены",
            "warn",
        )
        return {
            "join_ethra_discord": dict(skipped),
            "follow_ethra": dict(skipped),
            "like_ethra_tweet": dict(skipped),
        }

    token = (discord_token or "").strip() or None
    discord_api_ok = _discord_join_precheck_ok(
        token,
        proxy_url=proxy_url,
        fingerprint=fingerprint,
        log=log,
    )
    do_join = bool(
        use_discord_join
        and token
        and discord_api_ok
        and captcha_api_key
        and proxy_url
        and fingerprint
    )
    if do_join:
        _log(f"Hub Ethra: join discord.gg/{ethra_invite} (2captcha)…", "warn")
    else:
        _log("Hub Ethra: Join Discord — клик /complete (join выкл или нет token)", "warn")

    result["join_ethra_discord"] = claim_hub_loyalty_rule(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=join_ethra_rule_id,
        rule_label="Join Ethra Discord",
        click_only=not do_join,
        join_invite=ethra_invite if do_join else None,
        discord_token=token,
        proxy_url=proxy_url,
        fingerprint=fingerprint,
        captcha_api_key=captcha_api_key,
        poll_attempts=50,
        log=log,
    )

    if send_gm and token and discord_api_ok and proxy_url and fingerprint:
        try:
            from discord_connect import send_discord_channel_message

            _log(f"Discord Ethra: «{gm_text}» в #{gm_channel_id[-6:]}…", "warn")
            result["discord_gm"] = send_discord_channel_message(
                None,
                token,
                gm_channel_id,
                gm_text,
                proxy_url=proxy_url,
                fingerprint=fingerprint,
                log=log,
            )
        except Exception as exc:  # noqa: BLE001
            _log(f"Discord GM: {exc}", "warn")
            result["discord_gm"] = False
    elif send_gm:
        _log("Discord GM: пропуск (нет валидного discord_token)", "warn")

    tw_token = (auth_token or "").strip()
    if tw_token and proxy_url and fingerprint:
        try:
            from twitter_follow import follow_x_accounts_for_hub

            _log(f"X: follow @{follow_ethra_handle.lstrip('@')}…", "warn")
            result["twitter_follow_ethra"] = follow_x_accounts_for_hub(
                proxy_url=proxy_url,
                fingerprint=fingerprint,
                auth_token=tw_token,
                ct0_hint=ct0_hint,
                screen_names=[follow_ethra_handle],
                log=log,
            )
            _log(f"пауза {ETHRA_SNAG_SYNC_SEC:.0f}s — Snag проверяет follow…", "warn")
            time.sleep(ETHRA_SNAG_SYNC_SEC)
        except Exception as exc:  # noqa: BLE001
            _log(f"X follow Ethra: {exc}", "warn")

    _wait_rule_complete_rate_limit(log=_log)
    _log("Hub: Follow Ethra (Collab)…", "warn")
    try:
        result["follow_ethra"] = claim_hub_loyalty_rule(
            session,
            hub_cookies,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            rule_id=follow_ethra_rule_id,
            rule_label="Follow Ethra",
            click_only=True,
            poll_attempts=50,
            log=log,
        )
    except RuntimeError as exc:
        if _is_already_rewarded_error(exc):
            result["follow_ethra"] = {"status": "completed", "rewarded": True}
        else:
            _log(f"Follow Ethra: {exc}", "warn")
            result["follow_ethra"] = {"status": "error", "error": str(exc)[:300]}

    if tw_token and proxy_url and fingerprint:
        try:
            from twitter_like import like_tweet_for_hub

            result["twitter_like"] = like_tweet_for_hub(
                proxy_url=proxy_url,
                fingerprint=fingerprint,
                auth_token=tw_token,
                tweet_id=like_tweet_id,
                ct0_hint=ct0_hint,
                log=log,
            )
            _log(f"пауза {ETHRA_SNAG_SYNC_SEC:.0f}s — Snag проверяет like…", "warn")
            time.sleep(ETHRA_SNAG_SYNC_SEC)
        except Exception as exc:  # noqa: BLE001
            _log(f"X like: {exc}", "warn")

    _wait_rule_complete_rate_limit(log=_log)
    _log("Hub: Like Tweet Ethra (Collab)…", "warn")
    try:
        result["like_ethra_tweet"] = claim_hub_loyalty_rule(
            session,
            hub_cookies,
            website_id=website_id,
            organization_id=organization_id,
            user_id=user_id,
            rule_id=like_tweet_rule_id,
            rule_label="Like Tweet Ethra",
            click_only=True,
            poll_attempts=50,
            log=log,
        )
    except RuntimeError as exc:
        if _is_already_rewarded_error(exc):
            result["like_ethra_tweet"] = {"status": "completed", "rewarded": True}
        else:
            _log(f"Like Tweet Ethra: {exc}", "warn")
            result["like_ethra_tweet"] = {"status": "error", "error": str(exc)[:300]}

    return result


def claim_hub_daily_checkin(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    checkin_rule_id: str = DEFAULT_DAILY_CHECKIN_RULE_ID,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    Daily/Weekly Check-in на Hub (HAR: POST /complete → processing → completed, +10 KP).
    Не требует Connect X / Discord.
    """
    _log = log or (lambda _m, _l: None)
    _log("Hub: Daily Check-in…", "warn")
    return claim_hub_loyalty_rule(
        session,
        hub_cookies,
        website_id=website_id,
        organization_id=organization_id,
        user_id=user_id,
        rule_id=checkin_rule_id,
        rule_label="Daily Check-in",
        click_only=True,
        poll_attempts=40,
        log=log,
    )


def claim_hub_follow_x_quests(
    session: curl_requests.Session,
    hub_cookies: dict[str, str],
    *,
    website_id: str,
    organization_id: str,
    user_id: str,
    follow_arc_rule_id: str = DEFAULT_FOLLOW_ARC_RULE_ID,
    follow_konnex_rule_id: str = DEFAULT_FOLLOW_KONNEX_X_RULE_ID,
    follow_arc_handle: str = DEFAULT_FOLLOW_ARC_HANDLE,
    follow_konnex_handle: str = DEFAULT_FOLLOW_KONNEX_X_HANDLE,
    auth_token: str | None = None,
    ct0_hint: str | None = None,
    proxy_url: str | None = None,
    fingerprint: dict[str, str] | None = None,
    connect_x_status: str | None = None,
    twitter_linked_on_hub: bool = False,
    include_arc_follow: bool = False,
    log: LogFn | None = None,
) -> dict[str, Any]:
    """
    Follow Arc + Follow X: подписка через X API → Hub POST /complete → poll.
    HAR: Snag «haven't followed yet» если /complete до follow.
    """
    _log = log or (lambda _m, _l: None)
    result: dict[str, Any] = {}
    skipped: dict[str, Any] = {"status": "skipped"}

    x_ready = connect_x_status == "completed" or twitter_linked_on_hub
    if connect_x_status is not None and not x_ready:
        _log(
            f"Hub Follow X: Connect X={connect_x_status!r} и X не на Hub — клейм отложен",
            "warn",
        )
        return {
            "follow_arc": dict(skipped),
            "follow_konnex_x": dict(skipped),
        }
    if connect_x_status not in (None, "completed") and twitter_linked_on_hub:
        _log(
            f"Hub Follow X: квест Connect X={connect_x_status!r}, "
            "но X уже привязан к этому кошельку — клейм Follow Arc / Follow X",
            "warn",
        )

    quests: list[tuple[str, str, str, str]] = []
    if include_arc_follow:
        quests.append(
            ("follow_arc", "Follow Arc (Collab)", follow_arc_rule_id, follow_arc_handle)
        )
    quests.append(
        ("follow_konnex_x", "Follow X", follow_konnex_rule_id, follow_konnex_handle)
    )

    token = (auth_token or "").strip()
    if token and proxy_url and fingerprint:
        try:
            from twitter_follow import follow_x_accounts_for_hub

            handles = [h for _, _, _, h in quests]
            _log(
                f"X: подписка на {', '.join('@' + h.lstrip('@') for h in handles)}…",
                "warn",
            )
            follows = follow_x_accounts_for_hub(
                proxy_url=proxy_url,
                fingerprint=fingerprint,
                auth_token=token,
                ct0_hint=ct0_hint,
                screen_names=handles,
                log=log,
            )
            result["twitter_follows"] = follows
            if not all(follows.values()):
                _log("X follow: не все аккаунты — Snag может отклонить клейм", "warn")
            _log(
                f"пауза {FOLLOW_X_SNAG_SYNC_SEC:.0f}s — Snag проверяет following…",
                "warn",
            )
            time.sleep(FOLLOW_X_SNAG_SYNC_SEC)
        except Exception as exc:  # noqa: BLE001
            _log(f"X follow: {exc}", "warn")
            result["twitter_follows_error"] = str(exc)[:300]
    elif not token:
        _log("Hub Follow X: нет twitter_token — только клейм (если уже подписаны)", "warn")

    for key, label, rule_id, _handle in quests:
        if key != "follow_arc":
            _wait_rule_complete_rate_limit(log=_log)
        _log(f"Hub: {label}…", "warn")
        try:
            result[key] = claim_hub_loyalty_rule(
                session,
                hub_cookies,
                website_id=website_id,
                organization_id=organization_id,
                user_id=user_id,
                rule_id=rule_id,
                rule_label=label,
                click_only=True,
                poll_attempts=50,
                log=log,
            )
        except RuntimeError as exc:
            if _is_already_rewarded_error(exc):
                _log(f"{label}: уже получены поинты (rewarded)", "ok")
                result[key] = {"status": "completed", "rewarded": True}
            else:
                _log(f"{label}: {exc}", "warn")
                result[key] = {"status": "error", "error": str(exc)[:300]}

    return result
