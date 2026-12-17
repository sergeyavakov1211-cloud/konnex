"""Konnex farming worker — HTTP (HAR-driven) + optional Substrate."""
from __future__ import annotations

import json
import random
import re
import time
from copy import deepcopy
from email.utils import parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import urlparse

from curl_cffi import requests as curl_requests

from db import AccountNeedsProxyError, Database
from http_session import (
    bind_proxy_endpoint,
    create_antidetect_session,
    fingerprint_from_bundle,
    recreate_session_after_block,
)
from captcha_2captcha import load_2captcha_api_key
from discord_config import (
    discord_auto_connect_enabled,
    discord_join_enabled,
    discord_safe_mode_enabled,
    discord_steps_disabled,
)
from discord_connect import (
    DiscordConnectError,
    connect_discord_for_hub,
    normalize_discord_token,
)
from hub_claim import (
    DEFAULT_FOLLOW_ARC_HANDLE,
    DEFAULT_FOLLOW_ARC_RULE_ID,
    DEFAULT_FOLLOW_KONNEX_X_HANDLE,
    DEFAULT_FOLLOW_KONNEX_X_RULE_ID,
    DEFAULT_JOIN_ARC_DISCORD_RULE_ID,
    DEFAULT_JOIN_ETHRA_DISCORD_RULE_ID,
    DEFAULT_FOLLOW_ETHRA_RULE_ID,
    DEFAULT_LIKE_ETHRA_TWEET_RULE_ID,
    ETHRA_DISCORD_INVITE,
    ETHRA_DISCORD_GM_CHANNEL_ID,
    ETHRA_DISCORD_GM_TEXT,
    DEFAULT_LIKE_ETHRA_TWEET_ID,
    DEFAULT_FOLLOW_ETHRA_HANDLE,
    DEFAULT_JOIN_KONNEX_DISCORD_RULE_ID,
    DEFAULT_JOIN_NUCLEUS_DISCORD_RULE_ID,
    DEFAULT_JOIN_TELEGRAM_RULE_ID,
    ARC_DISCORD_INVITE,
    TELEGRAM_CHANNEL_URL,
    claim_hub_arc_discord_and_telegram,
    claim_hub_ethra_collab_quests,
    DEFAULT_DAILY_CHECKIN_RULE_ID,
    DEFAULT_NUCLEUS_CONFIRM_RULE_ID,
    DEFAULT_NUCLEUS_VISIT_RULE_ID,
    claim_hub_daily_checkin,
    claim_hub_discord_quests,
    claim_hub_follow_x_quests,
    claim_nucleus_hub_rules,
    fetch_rule_status,
    fetch_rule_status_entry,
    hub_discord_already_linked,
    hub_user_has_discord,
    hub_user_has_twitter,
    wait_rule_status,
)
from nucleus_connect import connect_nucleus_via_twitter, warm_nucleus_after_login
from twitter_connect import (
    CONNECT_X_RULE_ID,
    DEFAULT_OAUTH,
    TwitterConnectError,
    _hub_api_headers,
    _hub_cookie_header,
    _hub_headers,
    check_twitter_rule_status,
    connect_x_for_hub,
    harvest_response_cookies,
    hub_session_has_user,
    merge_hub_cookies_from_session,
)
from proxy_utils import (
    check_proxy_dns,
    fix_proxyshard_host,
    format_proxy_auth_hint,
    format_proxy_resolve_hint,
    probe_proxy_endpoint,
)
from config import FarmConfig, TASK_GROUP_TESTNET, load_config
from quests import QuestWalletUnlinkedError, run_alpha_quest, run_drone_quest
from wallets import (
    build_hub_siwe_message,
    build_konnex_verify_message,
    sign_evm_text_message,
    sign_hub_siwe,
    substrate_address_from_seed,
    substrate_free_balance,
)

LogCallback = Callable[[str, str], None]  # message, level ok|warn|error


class ProxyResolveError(Exception):
    """Прокси-хост не резолвится — повторы бессмысленны."""


class ProxyAuthError(Exception):
    """HTTP 407 — неверные учётные данные прокси."""


class RetryableHTTPError(Exception):
    def __init__(self, status: int, body: str) -> None:
        self.status = status
        self.body = body
        super().__init__(f"HTTP {status}: {body[:300]}")

    def is_expired_nonce(self) -> bool:
        body = (self.body or "").lower()
        return self.status == 400 and ("expired_nonce" in body or "nonce has expired" in body)

    def is_rate_limited(self) -> bool:
        return self.status == 429

    def is_faucet_wallet_rate_limit(self) -> bool:
        body = (self.body or "").lower()
        return self.status == 429 and (
            "faucet_rate_limited" in body or "wallet rate limit" in body
        )

    def faucet_retry_after_sec(self) -> int | None:
        m = re.search(r'"retry_after_sec"\s*:\s*(\d+)', self.body or "")
        return int(m.group(1)) if m else None


class KonnexWorker:
    def __init__(
        self,
        account: Any,
        api_spec: dict[str, Any],
        db: Database,
        log: LogCallback | None = None,
        pause_check: Callable[[], bool] | None = None,
        *,
        discord_safe: bool | None = None,
        discord_connect_only: bool = False,
        discord_join: bool | None = None,
        no_discord: bool = False,
    ) -> None:
        # sqlite3.Row не поддерживает .get(), поэтому нормализуем в dict
        self.account = dict(account)
        self.api_spec = api_spec
        self.db = db
        self.log = log or (lambda m, l: None)
        self.pause_check = pause_check or (lambda: False)
        self.no_discord = no_discord
        self.discord_connect_only = discord_connect_only
        if discord_join is None:
            self.discord_join = discord_join_enabled(
                None  # hub not loaded yet; env default
            )
        else:
            self.discord_join = discord_join
        if not account["proxy_id"] or not account["proxy_url"]:
            raise AccountNeedsProxyError(
                f"Аккаунт #{account['id']}: нет прокси. Привяжите 1:1 во вкладке Прокси."
            )
        self.proxy_id = int(account["proxy_id"])
        proxy_url = fix_proxyshard_host(account["proxy_url"])
        if proxy_url != account["proxy_url"]:
            self.db.update_account(self.account["id"], proxy_url=proxy_url)
            self.account["proxy_url"] = proxy_url
        ok_dns, dns_msg = check_proxy_dns(proxy_url)
        if not ok_dns:
            raise ProxyResolveError(format_proxy_resolve_hint(proxy_url) + f" ({dns_msg})")

        self.fingerprint = fingerprint_from_bundle(dict(account))
        self.impersonate = self.fingerprint["impersonate"]
        probed, probe_detail = probe_proxy_endpoint(
            proxy_url, impersonate=self.impersonate
        )
        if not probed:
            raise ProxyAuthError(
                f"Прокси не прошёл проверку: {probe_detail}. "
                "Обновите строку в data/proxies.txt из панели прокси "
                "(ProxyWing / ProxyShard) и выполните --import-data."
            )
        self.proxy_endpoint = probed
        self.session, _ = create_antidetect_session(proxy_url, self.fingerprint)
        bind_proxy_endpoint(self.session, self.proxy_endpoint)
        self.session.proxies = {
            "http": self.proxy_endpoint.url,
            "https": self.proxy_endpoint.url,
        }
        if probe_detail and "whitelist" in probe_detail.lower():
            self.log(f"Прокси OK ({probe_detail[:100]})", "ok")
        else:
            self.log(f"Прокси OK ({probe_detail[:80]})", "ok")
        self.hub_cookies: dict[str, str] = {}
        self.nucleus: dict[str, Any] = {}
        self._discord_connect_succeeded = False
        self._active_farm_cfg: FarmConfig | None = None
        self._load_hub_cookies_from_db()
        self.meta = api_spec.get("_meta", {})
        self.chain = api_spec.get("_chain", {})
        self.hub = api_spec.get("_hub", {}) or {}
        if discord_connect_only:
            self.discord_safe = True
            self.discord_oauth_connect = True
        elif discord_safe is None:
            self.discord_safe = discord_safe_mode_enabled(
                self.hub if isinstance(self.hub, dict) else None
            )
            self.discord_oauth_connect = not self.discord_safe
        else:
            self.discord_safe = discord_safe
            self.discord_oauth_connect = not discord_safe
        self._maybe_enable_discord_auto_connect(
            explicit_connect_only=discord_connect_only,
            explicit_full=discord_safe is False,
        )
        if isinstance(self.hub, dict) and self.hub.get("discord_join") is True:
            self.discord_join = True
        if self.discord_join and not self.no_discord:
            self.discord_safe = False
            self.discord_oauth_connect = True
        self._nonce_offset_sec: int | None = None

    def _maybe_enable_discord_auto_connect(
        self,
        *,
        explicit_connect_only: bool,
        explicit_full: bool,
    ) -> None:
        if self.no_discord or explicit_connect_only or explicit_full:
            return
        if not discord_auto_connect_enabled(
            self.hub if isinstance(self.hub, dict) else None
        ):
            return
        token = normalize_discord_token(self.account.get("discord_token") or "")
        if not token:
            return
        self.discord_connect_only = not self.discord_join
        self.discord_oauth_connect = True
        if not self.discord_join:
            self.discord_safe = True

    def _load_hub_cookies_from_db(self) -> None:
        raw = self.account.get("hub_session_json")
        if not raw:
            return
        try:
            data = json.loads(raw)
            self.hub_cookies = dict(data.get("cookies") or {})
            self.nucleus = dict(data.get("nucleus") or {})
        except (json.JSONDecodeError, TypeError):
            pass

    def _save_hub_session_blob(self) -> None:
        self.db.update_account(
            self.account["id"],
            hub_session_json=json.dumps(
                {"cookies": self.hub_cookies, "nucleus": self.nucleus}
            ),
        )

    def _hub_user_id(self) -> str | None:
        return self.account.get("hub_user_id") or self.hub.get("hub_user_id")

    def _merge_hub_cookies_from_session(self) -> None:
        merge_hub_cookies_from_session(self.session, self.hub_cookies)

    def _api_base(self) -> str:
        return self.chain.get("api_base") or "https://testnet-rpc2.konnex.world:30443"

    def _proxy_kwargs(self) -> dict[str, Any]:
        return {
            "proxy": self.proxy_endpoint.url,
            "proxy_auth": self.proxy_endpoint.auth,
        }

    def _session_get(self, url: str, **kwargs: Any):
        return self.session.get(url, **self._proxy_kwargs(), **kwargs)

    def _session_post(self, url: str, **kwargs: Any):
        return self.session.post(url, **self._proxy_kwargs(), **kwargs)

    def _sync_nonce_offset(self) -> None:
        """
        Сервер проверяет "свежесть" nonce. Синхронизируемся по Date header.
        """
        try:
            probe_url = f"{self._api_base()}/api/v1/quest/subnets"
            resp = self._session_get(
                probe_url, headers=self._origin_headers(), cookies=self.hub_cookies
            )
            date_h = resp.headers.get("Date") or resp.headers.get("date")
            if not date_h:
                self._nonce_offset_sec = 0
                return
            server_dt = parsedate_to_datetime(date_h)
            server_ts = int(server_dt.timestamp())
            local_ts = int(time.time())
            self._nonce_offset_sec = server_ts - local_ts
            if self._nonce_offset_sec:
                self.log(
                    f"Синхронизация nonce: server-local={self._nonce_offset_sec}s",
                    "warn",
                )
        except Exception:  # noqa: BLE001
            self._nonce_offset_sec = 0

    def _quest_nonce(self) -> str:
        if self._nonce_offset_sec is None:
            self._sync_nonce_offset()
        return str(int(time.time()) + int(self._nonce_offset_sec or 0))

    def _origin_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
            "Origin": self.meta.get("origin") or "https://subnets.testnet.konnex.world",
            "Referer": self.meta.get("referer") or "https://subnets.testnet.konnex.world/",
        }

    @staticmethod
    def _short_url(url: str) -> str:
        p = urlparse(url)
        path = p.path or "/"
        return f"{p.netloc}{path}"

    def _pause_between_quest_steps(
        self, label: str, cfg: FarmConfig | None = None, *, testnet: bool = False
    ) -> None:
        if cfg:
            lo, hi = cfg.delay_testnet_steps if testnet else cfg.delay_between_tasks
        else:
            lo, hi = (2.5, 5.5)
        delay = random.uniform(lo, hi)
        self.log(f"Пауза {delay:.1f}s перед {label} (снижение 429)", "warn")
        time.sleep(delay)

    def _rotate_fingerprint(self, reason: str) -> None:
        self.log(f"{reason} — смена TLS fingerprint", "warn")
        self.session, self.fingerprint, self.proxy_endpoint = recreate_session_after_block(
            self.account["proxy_url"], self.fingerprint
        )
        bind_proxy_endpoint(self.session, self.proxy_endpoint)
        self.impersonate = self.fingerprint["impersonate"]
        self.db.update_proxy_fingerprint(
            self.proxy_id, self.account["id"], self.fingerprint
        )

    def _request(
        self,
        method: str,
        url: str,
        *,
        json_body: dict | None = None,
        data: str | None = None,
        headers: dict | None = None,
        cookies: dict | None = None,
        max_retries: int = 3,
        max_429_retries: int = 6,
    ) -> Any:
        hdrs = {**self._origin_headers(), **(headers or {})}
        last_err: Exception | None = None
        short = self._short_url(url)
        for attempt in range(max_retries):
            if self.pause_check():
                while self.pause_check():
                    time.sleep(0.5)
            try:
                resp = self.session.request(
                    method,
                    url,
                    json=json_body,
                    data=data,
                    headers=hdrs,
                    cookies=cookies or self.hub_cookies,
                    proxy=self.proxy_endpoint.url,
                    proxy_auth=self.proxy_endpoint.auth,
                )
                rate_429 = 0
                while resp.status_code == 429:
                    err = RetryableHTTPError(429, resp.text or "")
                    if err.is_faucet_wallet_rate_limit():
                        raise err
                    rate_429 += 1
                    if rate_429 > max_429_retries:
                        raise RetryableHTTPError(
                            429,
                            resp.text or f"rate limit on {method} {short}",
                        )
                    delay = min(90, 12 * (2 ** (rate_429 - 1)))
                    self.log(
                        f"429 {method} {short} — пауза {delay}s "
                        f"({rate_429}/{max_429_retries})",
                        "warn",
                    )
                    self._rotate_fingerprint("429")
                    time.sleep(delay)
                    resp = self.session.request(
                        method,
                        url,
                        json=json_body,
                        data=data,
                        headers=hdrs,
                        cookies=cookies or self.hub_cookies,
                        proxy=self.proxy_endpoint.url,
                        proxy_auth=self.proxy_endpoint.auth,
                    )
                if resp.status_code >= 500:
                    delay = 2**attempt
                    self.log(f"5xx {short} — повтор через {delay}s", "warn")
                    time.sleep(delay)
                    continue
                if resp.status_code in (403, 401):
                    self._rotate_fingerprint(f"{resp.status_code} {short}")
                if resp.status_code >= 400:
                    raise RetryableHTTPError(resp.status_code, resp.text)
                try:
                    return resp.json()
                except Exception:
                    return resp.text
            except RetryableHTTPError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                err_text = str(exc).lower()
                if "could not resolve proxy" in err_text or "resolve proxy" in err_text:
                    raise ProxyResolveError(
                        format_proxy_resolve_hint(self.account.get("proxy_url", ""))
                    ) from exc
                if "response 407" in err_text or "407" in err_text:
                    raise ProxyAuthError(
                        format_proxy_auth_hint(self.account.get("proxy_url", ""))
                    ) from exc
                self.log(f"сеть {short}: {exc}", "warn")
                time.sleep(2**attempt)
        raise last_err or RuntimeError(f"request failed: {method} {short}")

    def _fill_body(self, template: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        def replace_obj(obj: Any) -> Any:
            if isinstance(obj, str) and obj.startswith("{") and obj.endswith("}"):
                key = obj[1:-1]
                if key in ctx:
                    return ctx[key]
                return obj
            if isinstance(obj, dict):
                return {k: replace_obj(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [replace_obj(v) for v in obj]
            return obj

        return replace_obj(deepcopy(template))

    def _force_set(self, body: dict[str, Any], key: str, value: Any) -> None:
        """
        Гарантированно проставить динамические поля, даже если в HAR-template
        лежат старые literal значения (например, старый nonce).
        """
        body[key] = value

    def _evm_sign_quest(self, template_key: str) -> tuple[str, str, str]:
        if not self.account["evm_private_key"]:
            raise ValueError("Нужен evm_private_key для подписи")
        spec = self.api_spec[template_key]
        nonce = self._quest_nonce()
        message = build_konnex_verify_message(
            nonce, spec.get("message_template")
        )
        sig = sign_evm_text_message(self.account["evm_private_key"], message)
        return message, sig, nonce

    def _farm_substrate_ready(self, ctx: dict[str, Any]) -> bool:
        if "substrate_ready" in ctx:
            return bool(ctx["substrate_ready"])
        knx = ctx.get("knx")
        ready = bool(
            knx
            and self.account.get("substrate_seed")
            and self._ensure_substrate_balance(knx)
        )
        ctx["substrate_ready"] = ready
        return ready

    def _maybe_discord_preamble(self) -> None:
        if not self.account.get("discord_token") or self.no_discord:
            return
        if self.discord_join and not self.discord_safe:
            self.log(
                "Discord: Connect Hub + join nucleuscodes/konnex (2captcha) → Hub клейм",
                "warn",
            )
        elif self.discord_connect_only:
            self.log(
                "Discord: Connect Hub (OAuth), join выкл (--discord-join для invite)",
                "warn",
            )
        elif self.discord_safe:
            self.log(
                "Discord: safe mode — Hub-клейм без join (KONNEX_DISCORD_JOIN=1)",
                "warn",
            )

    def _warn_discord_token_missing(self) -> None:
        if self.no_discord:
            return
        dc_tok = normalize_discord_token(self.account.get("discord_token") or "")
        if not dc_tok:
            self.log(
                "Discord: нет token в БД — data/discord.txt и py -3 main.py --import-data",
                "warn",
            )
        elif not self.discord_oauth_connect:
            self.log(
                "Discord Connect выкл — включите Connect в GUI или "
                "KONNEX_DISCORD_AUTO_CONNECT=1",
                "warn",
            )

    def _retry_discord_after_nucleus(self, stats: dict[str, Any]) -> None:
        if (
            self.no_discord
            or not normalize_discord_token(self.account.get("discord_token") or "")
            or not self.discord_oauth_connect
            or self._hub_discord_linked()
            or not self.hub_cookies
        ):
            return
        self.log("Discord: повтор Connect Hub после Nucleus…", "warn")
        try:
            stats["steps"].append(self._step_connect_discord())
        except Exception as exc:  # noqa: BLE001
            self.log(f"⚠ Connect Discord (повтор): {exc}", "warn")

    def _execute_farm_task(
        self,
        name: str,
        stats: dict[str, Any],
        ctx: dict[str, Any],
        *,
        connect_x: bool,
        cfg: FarmConfig,
    ) -> None:
        knx = ctx.get("knx")

        if name == "verify_wallet":
            if "quest_verify_wallet" in self.api_spec:
                stats["steps"].append(self._step_verify_wallet())
            return

        if name == "quest_faucet":
            if "quest_faucet" in self.api_spec and knx:
                try:
                    stats["steps"].append(self._step_quest_faucet(knx))
                except RetryableHTTPError as exc:
                    if exc.is_faucet_wallet_rate_limit():
                        wait = exc.faucet_retry_after_sec() or 0
                        mins = max(1, wait // 60) if wait else 60
                        self.db.add_log(
                            self.account["id"],
                            "quest_faucet",
                            "skipped",
                            error=str(exc)[:400],
                        )
                        self.log(
                            f"⚠ quest faucet пропущен: лимит API 3 запроса/час на knx_wallet "
                            f"(повтор ~{mins} мин). Не спамьте ретраями — лимит только усугубляется.",
                            "warn",
                        )
                    else:
                        raise
            elif "quest_faucet" in self.api_spec:
                self.log("Нет knx_wallet (substrate address) — пропуск quest faucet", "warn")
            return

        if name == "faucet_simple":
            if "faucet_simple" in self.api_spec and knx:
                stats["steps"].append(self._step_simple_faucet(knx))
            return

        if name == "drone":
            substrate_ready = self._farm_substrate_ready(ctx)
            if (
                self.account["substrate_seed"]
                and "quest_drone_request" in self.api_spec
                and substrate_ready
            ):
                try:
                    run_drone_quest(
                        account_id=self.account["id"],
                        knx_wallet=knx or "",
                        substrate_seed=self.account["substrate_seed"],
                        chain={**self.chain, "proxy_url": self.account.get("proxy_url")},
                        api_spec=self.api_spec,
                        api_base=self._api_base(),
                        request=self._request,
                        log=self.log,
                        add_log=self.db.add_log,
                    )
                    stats["steps"].append("drone_quest")
                except QuestWalletUnlinkedError as exc:
                    self.db.add_log(
                        self.account["id"],
                        "quest_drone_request",
                        "skipped",
                        error=str(exc),
                    )
                    self.log(
                        f"⚠ drone: сначала verify-wallet (knx не привязан): {exc}",
                        "warn",
                    )
                except Exception as exc:  # noqa: BLE001
                    self.db.add_log(
                        self.account["id"],
                        "quest_drone_request",
                        "error",
                        error=str(exc),
                    )
                    self.log(f"⚠ drone пропущен: {exc}", "warn")
            elif "quest_drone_request" in self.api_spec:
                if not self.account.get("substrate_seed"):
                    self.log("Нет substrate_seed — пропуск drone (нужна on-chain подпись)", "warn")
                elif not substrate_ready:
                    self.log(
                        "⚠ drone пропущен: мало tKNX на Substrate — дождитесь faucet или пополните knx_wallet",
                        "warn",
                    )
            return

        if name == "alpha_bought":
            substrate_ready = self._farm_substrate_ready(ctx)
            if (
                self.account["substrate_seed"]
                and "quest_alpha_bought" in self.api_spec
                and substrate_ready
            ):
                try:
                    stats["steps"].append(
                        run_alpha_quest(
                            account_id=self.account["id"],
                            knx_wallet=knx or "",
                            substrate_seed=self.account["substrate_seed"],
                            chain=self.chain,
                            api_spec=self.api_spec,
                            api_base=self._api_base(),
                            request=self._request,
                            log=self.log,
                            add_log=self.db.add_log,
                        )
                    )
                except QuestWalletUnlinkedError as exc:
                    self.db.add_log(
                        self.account["id"],
                        "quest_alpha_bought",
                        "skipped",
                        error=str(exc),
                    )
                    self.log(
                        f"⚠ alpha-bought: сначала verify-wallet (knx не привязан): {exc}",
                        "warn",
                    )
                except Exception as exc:  # noqa: BLE001
                    self.db.add_log(
                        self.account["id"],
                        "quest_alpha_bought",
                        "error",
                        error=str(exc),
                    )
                    self.log(f"⚠ alpha-bought пропущен: {exc}", "warn")
            elif "quest_alpha_bought" in self.api_spec:
                if not self.account.get("substrate_seed"):
                    self.log("Нет substrate_seed — пропуск Buy Alpha", "warn")
                elif not substrate_ready:
                    self.log("⚠ Buy Alpha пропущен: недостаточно tKNX на Substrate", "warn")
            return

        if name == "hub_auth":
            if "hub_auth_callback" not in self.api_spec:
                self.log("Нет hub_auth в API — загрузите HAR Hub", "warn")
                return
            try:
                stats["steps"].append(self._step_hub_auth())
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(self.account["id"], "hub_auth", "error", error=str(exc))
                self.log(f"⚠ Hub auth пропущен: {exc}", "warn")
            return

        if name == "hub_checkin":
            if not self._should_hub_checkin():
                return
            try:
                stats["steps"].append(self._step_hub_checkin())
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(
                    self.account["id"],
                    "hub_checkin",
                    "error",
                    error=str(exc),
                )
                self.log(f"⚠ Hub Check-in пропущен: {exc}", "warn")
            return

        if name == "connect_discord":
            self._warn_discord_token_missing()
            if not self._should_connect_discord():
                return
            try:
                stats["steps"].append(self._step_connect_discord())
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(
                    self.account["id"],
                    "connect_discord",
                    "error",
                    error=str(exc),
                )
                self.log(f"⚠ Connect Discord пропущен: {exc}", "warn")
            return

        if name == "connect_x":
            if not connect_x:
                self.log("Connect X выкл (config / --no-connect-x)", "warn")
                return
            skip = self._connect_x_skip_reason()
            if skip:
                self.log(f"Connect X пропущен: {skip}", "warn")
                return
            try:
                stats["steps"].append(self._step_connect_x())
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(
                    self.account["id"],
                    "connect_x",
                    "error",
                    error=str(exc),
                )
                self.log(f"⚠ Connect X пропущен: {exc}", "warn")
            return

        if name == "hub_follow_x":
            allow_no_tok = cfg.hub_follow_x_only
            if not self._should_hub_follow_x(allow_without_token=allow_no_tok):
                if cfg.hub_follow_x_only and not self.hub_cookies:
                    self.log("Hub Follow X: нет hub session после SIWE", "warn")
                return
            try:
                stats["steps"].append(
                    self._step_hub_follow_x(force_claim=cfg.hub_follow_x_only)
                )
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(
                    self.account["id"],
                    "hub_follow_x",
                    "error",
                    error=str(exc),
                )
                self.log(f"⚠ Hub Follow X пропущен: {exc}", "warn")
            return

        if name == "nucleus_hub":
            if not self._should_nucleus_hub():
                return
            try:
                stats["steps"].append(self._step_nucleus_hub())
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(
                    self.account["id"],
                    "nucleus_hub",
                    "error",
                    error=str(exc),
                )
                self.log(f"⚠ Nucleus/Hub claim пропущен: {exc}", "warn")
            self._retry_discord_after_nucleus(stats)
            return

        if name == "hub_discord_quests":
            if not self._should_hub_discord_quests():
                return
            try:
                stats["steps"].append(self._step_hub_discord_quests())
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(
                    self.account["id"],
                    "hub_discord_quests",
                    "error",
                    error=str(exc),
                )
                self.log(f"⚠ Hub Discord квесты пропущены: {exc}", "warn")
            return

        if name == "hub_ethra_collab":
            if not self._should_hub_ethra_collab():
                return
            try:
                stats["steps"].append(self._step_hub_ethra_collab())
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(
                    self.account["id"],
                    "hub_ethra_collab",
                    "error",
                    error=str(exc),
                )
                self.log(f"⚠ Hub Ethra Collab пропущен: {exc}", "warn")
            return

        if name == "hub_arc_telegram":
            if not self._should_hub_arc_telegram_quests():
                return
            try:
                stats["steps"].append(self._step_hub_arc_telegram())
            except Exception as exc:  # noqa: BLE001
                self.db.add_log(
                    self.account["id"],
                    "hub_arc_telegram",
                    "error",
                    error=str(exc),
                )
                self.log(f"⚠ Hub Arc Discord / Telegram пропущены: {exc}", "warn")
            return

        if name == "hub_points":
            if "hub_loyalty_accounts" not in self.api_spec:
                return
            if cfg.hub_follow_x_only and not self.hub_cookies:
                return
            pts = self._step_hub_points()
            stats["points_delta"] = pts
            self.db.update_account(
                self.account["id"],
                points_balance=pts,
                last_points_claim=time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            )

    def _testnet_quests_allowed(self, cfg: FarmConfig) -> bool:
        """subnets.testnet/quest — только после Hub SIWE и (если включено) Connect X."""
        if "hub_auth_callback" not in self.api_spec:
            return True
        if not self.hub_cookies:
            return False
        if cfg.connect_x and cfg.task_enabled("connect_x"):
            return self._hub_twitter_linked()
        return True

    def perform_weekly_quests(
        self,
        *,
        connect_x: bool | None = None,
        farm_config: FarmConfig | None = None,
    ) -> dict[str, Any]:
        cfg = farm_config or load_config()
        if connect_x is not None:
            cfg.connect_x = connect_x
        use_connect_x = cfg.connect_x

        stats: dict[str, Any] = {"points_delta": 0, "steps": []}
        self._maybe_discord_preamble()
        if discord_steps_disabled(no_discord=self.no_discord, hub=self.hub):
            self.no_discord = True

        knx = self.account["substrate_address"]
        if not knx and self.account["substrate_seed"]:
            knx = substrate_address_from_seed(self.account["substrate_seed"])
            self.db.update_account(self.account["id"], substrate_address=knx)
        ctx: dict[str, Any] = {"knx": knx}
        self._active_farm_cfg = cfg

        sequence = cfg.build_task_sequence()
        if sequence:
            self.log(f"Таски ({len(sequence)}): {' → '.join(sequence)}", "ok")

        testnet_names = set(TASK_GROUP_TESTNET)
        testnet_skip_warned = False
        for i, task_name in enumerate(sequence):
            if task_name in testnet_names and not self._testnet_quests_allowed(cfg):
                if not testnet_skip_warned:
                    self.log(
                        "Пропуск subnets.testnet/quest: нужны Hub SIWE"
                        + (" и Connect X" if cfg.connect_x else ""),
                        "warn",
                    )
                    testnet_skip_warned = True
                continue
            if i > 0:
                self._pause_between_quest_steps(
                    task_name,
                    cfg,
                    testnet=task_name in testnet_names,
                )
            self._execute_farm_task(
                task_name,
                stats,
                ctx,
                connect_x=use_connect_x,
                cfg=cfg,
            )

        return stats

    def perform_hub_follow_x_only(
        self, farm_config: FarmConfig | None = None
    ) -> dict[str, Any]:
        """Только Hub SIWE + Follow Arc / Follow X (без testnet-квестов)."""
        cfg = farm_config or load_config()
        cfg.hub_follow_x_only = True
        return self.perform_weekly_quests(farm_config=cfg)

    def _step_verify_wallet(self) -> str:
        spec = self.api_spec["quest_verify_wallet"]
        url = spec.get("url") or f"{self._api_base()}/api/v1/quest/snag/verify-wallet"
        data = None
        for attempt in range(3):
            message, sig, nonce = self._evm_sign_quest("quest_verify_wallet")
            body = self._fill_body(
                spec["body_template"],
                {
                    "evm_wallet": self.account["evm_address"],
                    "wallet": self.account["evm_address"],
                    "evm_signature": sig,
                    "signature": sig,
                    "message": message,
                    "nonce": nonce,
                },
            )
            # Важный фикс: перезаписываем literal-значения из HAR свежими данными.
            self._force_set(body, "wallet", self.account["evm_address"])
            self._force_set(body, "signature", sig)
            self._force_set(body, "message", message)
            self._force_set(body, "nonce", nonce)
            try:
                data = self._request("POST", url, json_body=body)
                break
            except RetryableHTTPError as exc:
                if exc.is_expired_nonce() and attempt < 2:
                    self.log("nonce expired на verify-wallet — повтор с новым nonce", "warn")
                    continue
                raise
        if data is None:
            raise RuntimeError("verify-wallet failed: empty response")
        self.db.add_log(self.account["id"], "quest_verify_wallet", "ok", response_preview=str(data))
        self.log("✅ verify-wallet", "ok")
        return "verify_wallet"

    def _step_quest_faucet(self, knx: str | None) -> str:
        if not knx:
            raise ValueError("quest_faucet требует knx_wallet (substrate address)")
        spec = self.api_spec["quest_faucet"]
        url = spec.get("url") or f"{self._api_base()}/api/v1/quest/faucet"
        data = None
        for attempt in range(3):
            message, sig, nonce = self._evm_sign_quest("quest_faucet")
            body = self._fill_body(
                spec["body_template"],
                {
                    "evm_wallet": self.account["evm_address"],
                    "evm_signature": sig,
                    "knx_wallet": knx or "",
                    "message": message,
                    "nonce": nonce,
                },
            )
            # Важный фикс: перезаписываем literal-значения из HAR свежими данными.
            self._force_set(body, "evm_wallet", self.account["evm_address"])
            self._force_set(body, "evm_signature", sig)
            self._force_set(body, "message", message)
            self._force_set(body, "nonce", nonce)
            self._force_set(body, "knx_wallet", knx or "")
            try:
                data = self._request("POST", url, json_body=body)
                break
            except RetryableHTTPError as exc:
                if exc.is_expired_nonce() and attempt < 2:
                    self.log("nonce expired на quest faucet — повтор с новым nonce", "warn")
                    continue
                if exc.is_faucet_wallet_rate_limit():
                    raise
                raise
        if data is None:
            raise RuntimeError("quest faucet failed: empty response")
        self.db.add_log(self.account["id"], "quest_faucet", "ok", response_preview=str(data))
        self.log("✅ quest faucet", "ok")
        return "quest_faucet"

    def _ensure_substrate_balance(self, knx: str) -> bool:
        """Проверка tKNX после faucet; при нехватке — повтор simple faucet."""
        ws = self.chain.get("substrate_ws_url", "wss://testnet-rpc1.konnex.world:39944/")
        min_remark_rao = int(self.chain.get("min_balance_remark_rao", 100_000_000))
        min_alpha_rao = int(
            self.chain.get("alpha_amount_rao", 10_000_000_000)
        ) + int(self.chain.get("min_balance_fee_buffer_rao", 500_000_000))
        need = min_remark_rao
        if "quest_alpha_bought" in self.api_spec:
            need = max(need, min_alpha_rao)

        for attempt in range(3):
            try:
                bal = substrate_free_balance(knx, ws)
            except Exception as exc:  # noqa: BLE001
                self.log(f"⚠ не удалось прочитать баланс Substrate: {exc}", "warn")
                return False
            tkn = bal / 1_000_000_000
            self.log(f"Баланс knx: {tkn:.4f} tKNX (нужно ≥ {need / 1e9:.4f})", "warn")
            if bal >= need:
                return True
            if attempt < 2 and "faucet_simple" in self.api_spec:
                self.log("Мало tKNX — повтор simple faucet…", "warn")
                try:
                    self._step_simple_faucet(knx)
                except Exception as exc:  # noqa: BLE001
                    self.log(f"⚠ simple faucet повтор: {exc}", "warn")
                time.sleep(6)
        return False

    def _step_simple_faucet(self, knx: str) -> str:
        spec = self.api_spec["faucet_simple"]
        body = self._fill_body(spec["body_template"], {"knx_wallet": knx})
        url = spec.get("url") or f"{self._api_base()}/api/v1/faucet"
        data = self._request("POST", url, json_body=body)
        self.db.add_log(self.account["id"], "faucet_simple", "ok", response_preview=str(data))
        self.log("✅ simple faucet", "ok")
        return "faucet_simple"

    def _step_hub_auth(self) -> str:
        from urllib.parse import urlencode

        from eth_account import Account

        points = self._session_get(
            "https://hub.konnex.world/points",
            headers=_hub_headers(document=True),
            allow_redirects=True,
            timeout=30,
        )
        harvest_response_cookies(points, self.hub_cookies)

        csrf_spec = self.api_spec["hub_auth_csrf"]
        csrf_url = csrf_spec.get("url") or "https://hub.konnex.world/api/auth/csrf"
        csrf_hdrs = _hub_api_headers()
        if self.hub_cookies:
            csrf_hdrs["Cookie"] = _hub_cookie_header(self.hub_cookies)
        csrf_resp = self._session_get(
            csrf_url,
            headers=csrf_hdrs,
            cookies=self.hub_cookies,
            timeout=30,
        )
        harvest_response_cookies(csrf_resp, self.hub_cookies)
        csrf_json = csrf_resp.json()
        csrf = csrf_json.get("csrfToken") or csrf_json.get("csrf")
        if not csrf:
            raise RuntimeError(f"Hub CSRF пустой: HTTP {csrf_resp.status_code} {csrf_json}")

        key = self.account["evm_private_key"]
        if not key.startswith("0x"):
            key = "0x" + key
        evm = Account.from_key(key).address

        msg_obj = build_hub_siwe_message(evm, csrf)
        message_json, signature = sign_hub_siwe(key, msg_obj)

        form = urlencode(
            {
                "message": message_json,
                "accessToken": signature,
                "signature": signature,
                "walletConnectorName": "Rabby Wallet",
                "walletAddress": evm,
                "redirect": "false",
                "callbackUrl": "/protected",
                "chainType": "evm",
                "walletProvider": "undefined",
                "csrfToken": csrf,
                "json": "true",
            }
        )
        cb_spec = self.api_spec["hub_auth_callback"]
        cb_url = cb_spec.get("url") or "https://hub.konnex.world/api/auth/callback/credentials"
        cb_hdrs = {
            **_hub_api_headers(),
            "Content-Type": "application/x-www-form-urlencoded",
        }
        if self.hub_cookies:
            cb_hdrs["Cookie"] = _hub_cookie_header(self.hub_cookies)
        resp = self._session_post(
            cb_url,
            data=form,
            headers=cb_hdrs,
            cookies=self.hub_cookies,
            timeout=30,
        )
        harvest_response_cookies(resp, self.hub_cookies)
        self._merge_hub_cookies_from_session()

        cb_body: dict = {}
        try:
            cb_body = resp.json()
        except Exception:  # noqa: BLE001
            cb_body = {"raw": resp.text[:300]}
        if resp.status_code != 200:
            raise RuntimeError(
                f"Hub SIWE callback HTTP {resp.status_code}: {cb_body or resp.text[:200]}"
            )
        if cb_body.get("error"):
            raise RuntimeError(f"Hub SIWE callback error: {cb_body}")

        user = None
        for _ in range(4):
            time.sleep(0.4)
            self._session_get(
                "https://hub.konnex.world/points",
                cookies=self.hub_cookies,
                headers=_hub_headers(document=True),
                allow_redirects=True,
                timeout=30,
            )
            user = hub_session_has_user(self.session, self.hub_cookies)
            if user:
                break

        if not user:
            names = ", ".join(sorted(self.hub_cookies.keys())[:12])
            raise RuntimeError(
                f"Hub SIWE: нет session-token после callback. Cookies: {names}. "
                f"Ответ callback: {cb_body}"
            )

        self._save_hub_session_blob()
        self.log("✅ Hub auth (SIWE)", "ok")
        self._fetch_hub_user_id()
        return "hub_auth"

    def _connect_x_skip_reason(self) -> str | None:
        if "hub_twitter_auth" not in self.api_spec:
            return "нет hub_twitter_auth в API (загрузите HAR Hub)"
        if not (self.account.get("twitter_token") or "").strip():
            return "нет twitter_token в БД (data/twitter.txt + import)"
        if not self.hub_cookies:
            return "нет Hub session — сначала hub_auth (SIWE)"
        if self._hub_twitter_linked():
            return "X уже привязан к этому кошельку на Hub"
        if self._twitter_used_on_other_hub_account():
            return (
                "этот Twitter уже на другом кошельке Hub — "
                "другой auth_token в twitter.txt или другой EVM"
            )
        return None

    def _should_connect_x(self) -> bool:
        return self._connect_x_skip_reason() is None

    def _connect_x_rule_message(self) -> str:
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            return ""
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        rule_id = self.hub.get("twitter_connect_rule_id", CONNECT_X_RULE_ID)
        entry = fetch_rule_status_entry(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            rule_id=rule_id,
        )
        if not entry:
            return ""
        msg = (entry.get("message") or "").strip()
        return f" — {msg}" if msg else ""

    def _connect_x_snag_message_raw(self) -> str:
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            return ""
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        rule_id = self.hub.get("twitter_connect_rule_id", CONNECT_X_RULE_ID)
        entry = fetch_rule_status_entry(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            rule_id=rule_id,
        )
        if not entry:
            return ""
        return (entry.get("message") or "").strip()

    def _hub_twitter_linked(self) -> bool:
        """X на Hub у этого EVM (ручной Connect X), даже если квест Connect X = failed."""
        wallet = (self.account.get("evm_address") or "").strip()
        if not self.hub_cookies or not wallet:
            return False
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        if hub_user_has_twitter(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            wallet_address=wallet,
        ):
            return True
        return self._connect_x_hub_status() == "completed"

    def _twitter_used_on_other_hub_account(self) -> bool:
        if self._hub_twitter_linked():
            return False
        low = self._connect_x_snag_message_raw().lower()
        return "another account" in low or "already used" in low

    def _connect_x_failed_hint(self) -> str:
        if self._hub_twitter_linked():
            return (
                "квест Connect X в Snag failed, но X уже на Hub у этого кошелька — "
                "Follow X / Nucleus можно продолжать"
            )
        if self._twitter_used_on_other_hub_account():
            return (
                "этот Twitter уже привязан к другому кошельку Hub — "
                "нужен другой X в twitter.txt или другой EVM в wallets_eth.txt"
            )
        return "обновите twitter.txt (auth_token:ct0 из браузера X)"

    def _has_twitter_token(self) -> bool:
        return bool((self.account.get("twitter_token") or "").strip())

    def _connect_x_hub_status(self) -> str | None:
        user_id = self._hub_user_id()
        if not user_id or not self.hub_cookies:
            return None
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        rule_id = self.hub.get("twitter_connect_rule_id", CONNECT_X_RULE_ID)
        return fetch_rule_status(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            rule_id=rule_id,
        )

    def _wait_connect_x_rule_completed(
        self,
        *,
        attempts: int = 24,
        delay_sec: float = 4.0,
    ) -> bool:
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            return False
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        rule_id = self.hub.get("twitter_connect_rule_id", CONNECT_X_RULE_ID)
        st = wait_rule_status(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            rule_id=rule_id,
            want="completed",
            attempts=attempts,
            delay_sec=delay_sec,
            rule_label="Connect X",
            log=self.log,
            poll_timeout_sec=20,
            stop_on_failed_polls=5,
        )
        if st == "completed":
            self.db.update_account(
                self.account["id"],
                x_connected_at=time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            return True
        return False

    def _ensure_connect_x_for_nucleus(self) -> bool:
        """Connect X обязателен для Sign In to Nucleus; Snag часто остаётся в processing."""
        if not self._has_twitter_token():
            self.log("Nucleus: нет twitter_token", "warn")
            return False
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            return False
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        rule_id = self.hub.get("twitter_connect_rule_id", CONNECT_X_RULE_ID)
        st = fetch_rule_status(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            rule_id=rule_id,
        )
        if st == "completed":
            self.log("Connect X completed — можно Nucleus Hub", "ok")
            return True
        if st == "failed":
            self.log(
                "Connect X failed у Snag"
                f"{self._connect_x_rule_message()} — {self._connect_x_failed_hint()}",
                "warn",
            )
            return False
        if st == "processing":
            self.log("Connect X processing — ждём completed (без повторного OAuth)…", "warn")
        elif self._should_connect_x():
            self.log("Connect X не completed — привязка X…", "warn")
            try:
                self._step_connect_x()
            except Exception as exc:  # noqa: BLE001
                self.log(f"Connect X ошибка: {exc}", "warn")
                return False
        else:
            self.log(f"Connect X status={st!r} — ждём Snag…", "warn")
        if self._wait_connect_x_rule_completed():
            self.log("Connect X completed — можно Nucleus Hub", "ok")
            return True
        st = fetch_rule_status(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            rule_id=rule_id,
        )
        self.log(
            f"Connect X status={st!r} — Sign In to Nucleus не пройдёт",
            "warn",
        )
        return False

    def _fetch_hub_user_id(self) -> str | None:
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        wallet = self.account["evm_address"]
        if not wallet.startswith("0x"):
            wallet = "0x" + wallet
        url = (
            f"https://hub.konnex.world/api/users"
            f"?includeDelegation=false&walletAddress={wallet}"
            f"&websiteId={website_id}&organizationId={org_id}"
        )
        try:
            data = self._request("GET", url, cookies=self.hub_cookies)
            uid = (data.get("data") or [{}])[0].get("id")
            if uid:
                self.db.update_account(self.account["id"], hub_user_id=uid)
                self.account["hub_user_id"] = uid
                self.hub["hub_user_id"] = uid
            return uid
        except Exception:  # noqa: BLE001
            return self._hub_user_id()

    def _step_connect_x(self) -> str:
        auth_token = (self.account.get("twitter_token") or "").strip()
        if not auth_token:
            self.log("Нет twitter_token — пропуск Connect X", "warn")
            return "connect_x_skip"
        ct0_hint = (self.account.get("twitter_password") or "").strip() or None

        if not self.hub_cookies:
            self.log("Сначала нужен Hub SIWE (hub_auth)", "warn")
            return "connect_x_skip"

        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        rule_id = self.hub.get("twitter_connect_rule_id", CONNECT_X_RULE_ID)

        if user_id:
            status = check_twitter_rule_status(
                self.session,
                self.hub_cookies,
                website_id=website_id,
                organization_id=org_id,
                user_id=user_id,
                rule_id=rule_id,
            )
            if status == "completed":
                self.log("X уже подключён (rules/status)", "ok")
                self.db.update_account(
                    self.account["id"],
                    x_connected_at=time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                )
                return "connect_x_done"
            if status == "failed":
                if self._hub_twitter_linked():
                    self.log(
                        "Connect X: Snag failed, но X уже на Hub"
                        f"{self._connect_x_rule_message()}",
                        "ok",
                    )
                    return "connect_x_done"
                if self._twitter_used_on_other_hub_account():
                    self.log(
                        "Connect X failed"
                        f"{self._connect_x_rule_message()} — {self._connect_x_failed_hint()}",
                        "warn",
                    )
                    return "connect_x_failed"
                self.log(
                    "Connect X: статус failed — повтор OAuth"
                    f"{self._connect_x_rule_message()}",
                    "warn",
                )
            elif status == "processing":
                self.log("Connect X processing — ждём completed…", "warn")
                if self._wait_connect_x_rule_completed(attempts=24, delay_sec=4.0):
                    self.log("Connect X → completed", "ok")
                    return "connect_x_done"
                return "connect_x_processing"

        oauth_defaults = {
            "client_id": self.hub.get("twitter_oauth_client_id", DEFAULT_OAUTH["client_id"]),
            "redirect_uri": self.hub.get(
                "twitter_oauth_redirect_uri", DEFAULT_OAUTH["redirect_uri"]
            ),
            "scope": self.hub.get("twitter_oauth_scope", DEFAULT_OAUTH["scope"]),
            "code_challenge_method": self.hub.get(
                "twitter_code_challenge_method", DEFAULT_OAUTH["code_challenge_method"]
            ),
        }
        auth_spec = self.api_spec.get("hub_twitter_auth", {})
        auth_url = auth_spec.get("url") or (
            "https://hub.konnex.world/api/twitter/auth"
            "?redirect=https%3A%2F%2Fhub.konnex.world%2Fpoints"
        )

        self._merge_hub_cookies_from_session()
        try:
            result = connect_x_for_hub(
                proxy_url=self.account["proxy_url"],
                fingerprint=self.fingerprint,
                hub_session=self.session,
                hub_cookies=self.hub_cookies,
                auth_token=auth_token,
                ct0_hint=ct0_hint,
                hub_twitter_auth_url=auth_url,
                oauth_defaults=oauth_defaults,
                log=self.log,
                website_id=website_id,
                organization_id=org_id,
                user_id=user_id,
            )
        except TwitterConnectError as exc:
            self.db.add_log(
                self.account["id"], "connect_x", "error", error=str(exc)
            )
            raise

        self.hub_cookies = result["hub_cookies"]
        ct0_saved = (result.get("ct0") or "").strip()
        if ct0_saved:
            self.db.update_account(self.account["id"], twitter_password=ct0_saved)
            self.account["twitter_password"] = ct0_saved
        self._save_hub_session_blob()
        self.db.add_log(
            self.account["id"],
            "connect_x",
            "ok",
            response_preview=result.get("final_url", "")[:200],
        )
        self.log("✅ Connect X (Twitter)", "ok")
        if user_id:
            self.log("Connect X: ждём rules/status → completed…", "warn")
            if self._wait_connect_x_rule_completed(attempts=24, delay_sec=4.0):
                self.log("Connect X → completed", "ok")
            else:
                self.log(
                    "Connect X OAuth OK, Snag rules/status ещё не completed — Nucleus позже",
                    "warn",
                )
        return "connect_x"

    def _should_nucleus_hub(self) -> bool:
        if not self.account.get("twitter_token"):
            return False
        if not self.hub_cookies:
            return False
        if not (
            self.hub.get("nucleus_confirm_rule_id")
            or self.hub.get("nucleus_visit_rule_id")
        ):
            return False
        user_id = self._hub_user_id()
        if user_id:
            confirm_id = self.hub.get(
                "nucleus_confirm_rule_id", DEFAULT_NUCLEUS_CONFIRM_RULE_ID
            )
            st = fetch_rule_status(
                self.session,
                self.hub_cookies,
                website_id=self.hub.get(
                    "websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce"
                ),
                organization_id=self.hub.get(
                    "organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b"
                ),
                user_id=user_id,
                rule_id=confirm_id,
            )
            if st == "completed":
                return False
        return True

    def _step_nucleus_hub(self) -> str:
        auth_token = (self.account.get("twitter_token") or "").strip()
        ct0_hint = (self.account.get("twitter_password") or "").strip() or None
        if not auth_token:
            return "nucleus_skip"

        if not self.hub_cookies:
            self.log("Nucleus: нужен Hub SIWE (cookies)", "warn")
            return "nucleus_skip"

        if not self._ensure_connect_x_for_nucleus():
            return "nucleus_skip"

        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            self.log("Nucleus Hub: нет hub_user_id", "warn")
            return "nucleus_skip"

        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        visit_id = self.hub.get("nucleus_visit_rule_id", DEFAULT_NUCLEUS_VISIT_RULE_ID)
        confirm_id = self.hub.get(
            "nucleus_confirm_rule_id", DEFAULT_NUCLEUS_CONFIRM_RULE_ID
        )

        proxy_url = self.account.get("proxy_url") or ""
        access_token = self.nucleus.get("access_token")

        if not access_token:
            self.log("Nucleus: вход через X (login/x → callback)…", "warn")
            result = connect_nucleus_via_twitter(
                proxy_url=proxy_url,
                fingerprint=self.fingerprint,
                auth_token=auth_token,
                ct0_hint=ct0_hint,
                log=self.log,
            )
            access_token = result["access_token"]
            self.nucleus = {
                "access_token": access_token,
                "user_id": result.get("user_id"),
                "connected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            self._save_hub_session_blob()
            self.db.add_log(
                self.account["id"],
                "nucleus_x",
                "ok",
                response_preview=str(result.get("user_id", ""))[:80],
            )

        try:
            claim = claim_nucleus_hub_rules(
                self.session,
                self.hub_cookies,
                website_id=website_id,
                organization_id=org_id,
                user_id=user_id,
                visit_rule_id=visit_id,
                confirm_rule_id=confirm_id,
                nucleus_access_token=access_token,
                proxy_url=proxy_url,
                fingerprint=self.fingerprint,
                log=self.log,
            )
        except RuntimeError as exc:
            if "429" in str(exc):
                self.log(
                    f"Nucleus Hub: 429 Snag — подождите 1–2 мин и перезапустите: {exc}",
                    "warn",
                )
                return "nucleus_hub_rate_limited"
            raise
        self._merge_hub_cookies_from_session()
        self._save_hub_session_blob()
        status = claim.get("confirm_status")
        visit_st = claim.get("visit_status")
        self.db.add_log(
            self.account["id"],
            "nucleus_hub_claim",
            "ok" if status == "completed" else "pending",
            response_preview=str(claim)[:400],
        )
        if status == "completed":
            self.log("✅ Nucleus Hub квесты (visit + confirm)", "ok")
        else:
            self.log(
                f"⚠ Nucleus Hub: visit={visit_st!r} confirm={status!r} "
                "(при 429 — перезапуск через 2 мин)",
                "warn",
            )
        return "nucleus_hub"

    def _should_connect_discord(self) -> bool:
        if self.no_discord or not self.discord_oauth_connect:
            return False
        if not normalize_discord_token(self.account.get("discord_token") or ""):
            return False
        if not self.hub_cookies:
            return False
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if user_id:
            website_id = self.hub.get(
                "websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce"
            )
            org_id = self.hub.get(
                "organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b"
            )
            wallet = self.account.get("evm_address") or ""
            if hub_discord_already_linked(
                self.session,
                self.hub_cookies,
                website_id=website_id,
                organization_id=org_id,
                user_id=user_id,
                wallet_address=wallet,
            ):
                self.log("Discord уже привязан к Hub — Connect пропущен", "ok")
                return False
        return bool(
            self.api_spec.get("hub_discord_auth")
            or self.hub.get("discord_oauth_client_id")
        )

    def _step_connect_discord(self) -> str:
        token = normalize_discord_token(self.account.get("discord_token") or "")
        if not token:
            return "connect_discord_skip"
        if not self.hub_cookies:
            self.log("Connect Discord: нужен Hub SIWE", "warn")
            return "connect_discord_skip"

        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        auth_url = (
            self.api_spec.get("hub_discord_auth", {}).get("url")
            or "https://hub.konnex.world/api/discord/auth"
            "?redirect=https%3A%2F%2Fhub.konnex.world%2Fpoints"
        )
        oauth_defaults = {
            "client_id": self.hub.get(
                "discord_oauth_client_id", "1082817417195040808"
            ),
            "redirect_uri": self.hub.get(
                "discord_oauth_redirect_uri",
                "https://snag-render.com/api/discord/auth/callback",
            ),
            "scope": self.hub.get("discord_oauth_scope", "identify"),
            "response_type": "code",
        }

        self._merge_hub_cookies_from_session()
        try:
            result = connect_discord_for_hub(
                proxy_url=self.account["proxy_url"],
                fingerprint=self.fingerprint,
                hub_session=self.session,
                hub_cookies=self.hub_cookies,
                discord_token=token,
                hub_discord_auth_url=auth_url,
                oauth_defaults=oauth_defaults,
                log=self.log,
                website_id=website_id,
                organization_id=org_id,
                user_id=user_id,
            )
        except DiscordConnectError as exc:
            self.db.add_log(
                self.account["id"], "connect_discord", "error", error=str(exc)
            )
            raise

        self.hub_cookies = result["hub_cookies"]
        self._save_hub_session_blob()
        self.db.add_log(
            self.account["id"],
            "connect_discord",
            "ok",
            response_preview=result.get("final_url", "")[:200],
        )
        self.log("✅ Connect Discord (Hub)", "ok")
        self._discord_connect_succeeded = True
        time.sleep(3.0)
        return "connect_discord"

    def _should_hub_follow_x(self, *, allow_without_token: bool = False) -> bool:
        if not self.hub_cookies:
            return False
        if not self._hub_user_id() and not self.account.get("evm_address"):
            return False
        if not allow_without_token and not self.account.get("twitter_token"):
            if not self._hub_twitter_linked():
                return False
        return bool(self.hub.get("follow_konnex_x_rule_id"))

    def _step_hub_follow_x(self, *, force_claim: bool = False) -> str:
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            self.log("Hub Follow X: нет hub_user_id", "warn")
            return "hub_follow_x_skip"

        x_st = self._connect_x_hub_status()
        linked = self._hub_twitter_linked()
        if force_claim:
            self.log(
                "Hub Follow X: принудительный клейм (ручной Connect X / --hub-follow-x)…",
                "warn",
            )
            linked = True
        elif x_st != "completed" and not linked:
            self.log(
                f"Hub Follow X: Connect X status={x_st!r}, X не на Hub — "
                f"нужен completed или ручная привязка ({self._connect_x_failed_hint()})",
                "warn",
            )
            return "hub_follow_x_skip"
        elif x_st != "completed" and linked:
            self.log(
                f"Hub Follow X: квест Connect X={x_st!r}, X на Hub привязан — "
                "клейм Follow Arc + Follow X",
                "warn",
            )
        connect_for_claim = "completed" if (linked or force_claim or x_st == "completed") else x_st

        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        arc_id = self.hub.get("follow_arc_rule_id", DEFAULT_FOLLOW_ARC_RULE_ID)
        konnex_id = self.hub.get("follow_konnex_x_rule_id", DEFAULT_FOLLOW_KONNEX_X_RULE_ID)
        arc_handle = self.hub.get("follow_arc_handle", DEFAULT_FOLLOW_ARC_HANDLE)
        konnex_handle = self.hub.get("follow_konnex_x_handle", DEFAULT_FOLLOW_KONNEX_X_HANDLE)

        auth_token = (self.account.get("twitter_token") or "").strip()
        ct0_hint = (self.account.get("twitter_password") or "").strip() or None

        try:
            claim = claim_hub_follow_x_quests(
                self.session,
                self.hub_cookies,
                website_id=website_id,
                organization_id=org_id,
                user_id=user_id,
                follow_arc_rule_id=arc_id,
                follow_konnex_rule_id=konnex_id,
                follow_arc_handle=arc_handle,
                follow_konnex_handle=konnex_handle,
                auth_token=auth_token,
                ct0_hint=ct0_hint,
                proxy_url=self.account.get("proxy_url"),
                fingerprint=self.fingerprint,
                connect_x_status=connect_for_claim,
                twitter_linked_on_hub=linked,
                include_arc_follow=bool(
                    (self._active_farm_cfg.follow_arc_enabled if self._active_farm_cfg else False)
                    or self.hub.get("follow_arc_enabled")
                ),
                log=self.log,
            )
        except Exception as exc:  # noqa: BLE001
            self.db.add_log(
                self.account["id"],
                "hub_follow_x",
                "error",
                error=str(exc),
            )
            raise

        for key, label in (
            ("follow_arc", "Follow Arc"),
            ("follow_konnex_x", "Follow X"),
        ):
            entry = claim.get(key) or {}
            st = entry.get("status")
            if st in ("completed",) or entry.get("rewarded"):
                self.log(f"✅ {label}", "ok")
            elif st == "expired":
                self.log(f"{label}: квест истёк на Hub — пропуск", "warn")
            elif st == "locked":
                self.log(
                    f"{label}: Hub locked — на этом EVM ({self.account.get('evm_address', '')[:10]}…) "
                    "нужен Connect X completed на hub.konnex.world/points (тот же кошелёк)",
                    "warn",
                )
            elif st:
                self.log(f"{label}: status={st!r}", "warn")

        self.db.add_log(
            self.account["id"],
            "hub_follow_x",
            "ok",
            response_preview=json.dumps(
                {k: (claim.get(k) or {}).get("status") for k in ("follow_arc", "follow_konnex_x")},
                ensure_ascii=False,
            )[:400],
        )
        return "hub_follow_x"

    def _should_hub_discord_quests(self) -> bool:
        if self.no_discord:
            return False
        if not self.hub_cookies:
            return False
        if not self._hub_user_id() and not self.account.get("evm_address"):
            return False
        return bool(
            self.hub.get("join_nucleus_discord_rule_id")
            or self.hub.get("join_konnex_discord_rule_id")
        )

    def _hub_discord_linked(self) -> bool:
        if self._discord_connect_succeeded:
            return True
        user_id = self._hub_user_id()
        if not self.hub_cookies:
            return False
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        wallet = self.account.get("evm_address") or ""

        def _check() -> bool:
            if wallet and hub_user_has_discord(
                self.session,
                self.hub_cookies,
                website_id=website_id,
                organization_id=org_id,
                wallet_address=wallet,
            ):
                return True
            if not user_id:
                return False
            return hub_discord_already_linked(
                self.session,
                self.hub_cookies,
                website_id=website_id,
                organization_id=org_id,
                user_id=user_id,
                wallet_address=wallet,
            )

        if _check():
            return True
        if self._discord_connect_succeeded:
            time.sleep(2.0)
            return _check()
        return False

    def _step_hub_discord_quests(self) -> str:
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            self.log("Hub Discord квесты: нет hub_user_id", "warn")
            return "hub_discord_quests_skip"

        x_st = self._connect_x_hub_status()
        discord_linked = self._hub_discord_linked()
        if not discord_linked:
            self.log(
                "Hub Discord квесты: Discord не привязан к Hub — "
                "нужен шаг Connect Discord (discord.txt + import-data)",
                "warn",
            )
            return "hub_discord_quests_skip"

        twitter_on_hub = self._hub_twitter_linked()
        skip_x_for_discord = (
            x_st != "completed"
            and self._twitter_used_on_other_hub_account()
            and not twitter_on_hub
        )
        if x_st != "completed" and not twitter_on_hub and not skip_x_for_discord:
            self.log(
                f"Hub Discord квесты: Connect X status={x_st!r} — нужен completed "
                f"или X на Hub ({self._connect_x_failed_hint()})",
                "warn",
            )
            return "hub_discord_quests_skip"
        if x_st != "completed" and twitter_on_hub:
            self.log(
                f"Hub Discord квесты: Connect X={x_st!r}, X на Hub — "
                "Join Discord + клейм",
                "warn",
            )
        elif skip_x_for_discord:
            self.log(
                "Connect X: Twitter на другом Hub-кошельке — "
                "продолжаем Join Discord (Discord уже на Hub)",
                "warn",
            )

        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        nucleus_id = self.hub.get(
            "join_nucleus_discord_rule_id", DEFAULT_JOIN_NUCLEUS_DISCORD_RULE_ID
        )
        konnex_id = self.hub.get(
            "join_konnex_discord_rule_id", DEFAULT_JOIN_KONNEX_DISCORD_RULE_ID
        )

        captcha_key = load_2captcha_api_key()
        discord_token = normalize_discord_token(
            self.account.get("discord_token") or ""
        ) or None
        try_discord_join = bool(
            self.discord_join
            and discord_token
            and (discord_linked or self._discord_connect_succeeded)
            and captcha_key
            and self.account.get("proxy_url")
        )
        if try_discord_join and discord_token:
            from hub_claim import _discord_join_precheck_ok

            if not _discord_join_precheck_ok(
                discord_token,
                proxy_url=self.account.get("proxy_url"),
                fingerprint=self.fingerprint,
                log=self.log,
            ):
                try_discord_join = False
        if try_discord_join:
            self.log(
                "Discord join: nucleuscodes + konnex (invite + 2captcha) → Hub клейм…",
                "warn",
            )
        elif self.discord_join and discord_token and not captcha_key:
            self.log(
                "Discord join: добавьте data/2captcha.txt для invite с captcha",
                "warn",
            )
        elif self.discord_join and discord_token and discord_linked:
            self.log(
                "Discord join: нет прокси — только Hub /complete",
                "warn",
            )

        try:
            claim = claim_hub_discord_quests(
                self.session,
                self.hub_cookies,
                website_id=website_id,
                organization_id=org_id,
                user_id=user_id,
                join_nucleus_rule_id=nucleus_id,
                join_konnex_rule_id=konnex_id,
                discord_token=discord_token,
                proxy_url=self.account.get("proxy_url"),
                fingerprint=self.fingerprint,
                captcha_api_key=captcha_key,
                use_join=try_discord_join,
                discord_safe=not try_discord_join,
                connect_x_status=(
                    None
                    if skip_x_for_discord
                    else ("completed" if (x_st == "completed" or twitter_on_hub) else x_st)
                ),
                discord_linked=True,
                log=self.log,
            )
        except RuntimeError as exc:
            if "complete other required rules" in str(exc).lower():
                self.log(
                    "Hub Discord квесты: Hub требует другие правила (Connect X / Discord)",
                    "warn",
                )
                return "hub_discord_quests_skip"
            raise
        self._merge_hub_cookies_from_session()
        self._save_hub_session_blob()
        n_st = (claim.get("join_nucleus_discord") or {}).get("status")
        k_st = (claim.get("join_konnex_discord") or {}).get("status")
        self.db.add_log(
            self.account["id"],
            "hub_discord_quests",
            "ok" if n_st == "completed" and k_st == "completed" else "pending",
            response_preview=str(claim)[:400],
        )
        if n_st == "completed":
            self.log("✅ Join Nucleus Discord (+200 KP)", "ok")
        elif n_st == "expired":
            self.log("Join Nucleus Discord: квест истёк на Hub — пропуск", "warn")
        else:
            self.log(f"⚠ Join Nucleus Discord: {n_st}", "warn")
        if k_st == "completed":
            self.log("✅ Join Discord Konnex", "ok")
        else:
            self.log(f"⚠ Join Discord: {k_st}", "warn")
        return "hub_discord_quests"

    def _should_hub_arc_telegram_quests(self) -> bool:
        if not self.hub_cookies:
            return False
        if not self._hub_user_id() and not self.account.get("evm_address"):
            return False
        return bool(
            (self.hub.get("join_arc_discord_rule_id") and self.hub.get("join_arc_enabled"))
            or self.hub.get("join_telegram_rule_id")
        )

    def _step_hub_arc_telegram(self) -> str:
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            self.log("Hub Arc/TG: нет hub_user_id", "warn")
            return "hub_arc_telegram_skip"

        x_st = self._connect_x_hub_status()
        twitter_on_hub = self._hub_twitter_linked()
        if x_st != "completed" and not twitter_on_hub:
            self.log(
                f"Hub Arc/TG: Connect X={x_st!r} — нужен completed или X на Hub",
                "warn",
            )
            return "hub_arc_telegram_skip"

        connect_for_claim = (
            "completed" if (x_st == "completed" or twitter_on_hub) else x_st
        )
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        arc_id = self.hub.get("join_arc_discord_rule_id", DEFAULT_JOIN_ARC_DISCORD_RULE_ID)
        tg_id = self.hub.get("join_telegram_rule_id", DEFAULT_JOIN_TELEGRAM_RULE_ID)
        arc_invite = self.hub.get("arc_discord_invite", ARC_DISCORD_INVITE)
        tg_url = self.hub.get("telegram_channel_url", TELEGRAM_CHANNEL_URL)

        captcha_key = load_2captcha_api_key()
        discord_token = normalize_discord_token(
            self.account.get("discord_token") or ""
        ) or None
        try_discord_join = bool(
            self.discord_join
            and discord_token
            and captcha_key
            and self.account.get("proxy_url")
        )
        if try_discord_join and discord_token:
            from hub_claim import _discord_join_precheck_ok

            if not _discord_join_precheck_ok(
                discord_token,
                proxy_url=self.account.get("proxy_url"),
                fingerprint=self.fingerprint,
                log=self.log,
            ):
                try_discord_join = False

        claim = claim_hub_arc_discord_and_telegram(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            join_arc_rule_id=arc_id,
            join_telegram_rule_id=tg_id,
            arc_invite=arc_invite,
            telegram_url=tg_url,
            discord_token=discord_token,
            proxy_url=self.account.get("proxy_url"),
            fingerprint=self.fingerprint,
            captcha_api_key=captcha_key,
            use_discord_join=try_discord_join,
            connect_x_status=connect_for_claim,
            log=self.log,
        )
        self._merge_hub_cookies_from_session()
        self._save_hub_session_blob()

        arc_entry = claim.get("join_arc_discord") or {}
        arc_st = arc_entry.get("status")
        tg_st = (claim.get("join_telegram") or {}).get("status")
        if arc_st == "completed":
            self.log("✅ Join Arc Discord (Collab)", "ok")
        elif arc_st == "failed":
            self.log(
                "Join Arc Discord: failed — вступите вручную в "
                f"https://discord.gg/{arc_invite}, обновите discord.txt, перезапуск",
                "warn",
            )
        elif arc_st:
            self.log(f"Join Arc Discord: status={arc_st!r}", "warn")
        if tg_st == "completed":
            self.log("✅ Join Telegram", "ok")
        elif tg_st:
            self.log(f"Join Telegram: status={tg_st!r}", "warn")

        self.db.add_log(
            self.account["id"],
            "hub_arc_telegram",
            "ok" if arc_st == "completed" and tg_st == "completed" else "pending",
            response_preview=str(
                {"arc": arc_st, "telegram": tg_st}
            )[:400],
        )
        return "hub_arc_telegram"

    def _should_hub_ethra_collab(self) -> bool:
        if not self.hub_cookies:
            return False
        if not self._hub_user_id() and not self.account.get("evm_address"):
            return False
        return bool(
            self.hub.get("join_ethra_discord_rule_id")
            or self.hub.get("follow_ethra_rule_id")
            or self.hub.get("like_ethra_tweet_rule_id")
        )

    def _step_hub_ethra_collab(self) -> str:
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            self.log("Hub Ethra: нет hub_user_id", "warn")
            return "hub_ethra_collab_skip"

        x_st = self._connect_x_hub_status()
        twitter_on_hub = self._hub_twitter_linked()
        if x_st != "completed" and not twitter_on_hub:
            self.log(
                f"Hub Ethra: Connect X={x_st!r} — нужен completed или X на Hub",
                "warn",
            )
            return "hub_ethra_collab_skip"

        connect_for_claim = (
            "completed" if (x_st == "completed" or twitter_on_hub) else x_st
        )
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        join_id = self.hub.get(
            "join_ethra_discord_rule_id", DEFAULT_JOIN_ETHRA_DISCORD_RULE_ID
        )
        follow_id = self.hub.get("follow_ethra_rule_id", DEFAULT_FOLLOW_ETHRA_RULE_ID)
        like_id = self.hub.get(
            "like_ethra_tweet_rule_id", DEFAULT_LIKE_ETHRA_TWEET_RULE_ID
        )
        ethra_invite = self.hub.get("ethra_discord_invite", ETHRA_DISCORD_INVITE)
        follow_handle = self.hub.get("follow_ethra_handle", DEFAULT_FOLLOW_ETHRA_HANDLE)
        like_tweet_id = self.hub.get("like_ethra_tweet_id", DEFAULT_LIKE_ETHRA_TWEET_ID)
        gm_channel = self.hub.get("ethra_gm_channel_id", ETHRA_DISCORD_GM_CHANNEL_ID)
        gm_text = self.hub.get("ethra_gm_text", ETHRA_DISCORD_GM_TEXT)

        captcha_key = load_2captcha_api_key()
        discord_token = normalize_discord_token(
            self.account.get("discord_token") or ""
        ) or None
        try_discord_join = bool(
            self.discord_join
            and discord_token
            and captcha_key
            and self.account.get("proxy_url")
            and not self.no_discord
        )
        if try_discord_join and discord_token:
            from hub_claim import _discord_join_precheck_ok

            if not _discord_join_precheck_ok(
                discord_token,
                proxy_url=self.account.get("proxy_url"),
                fingerprint=self.fingerprint,
                log=self.log,
            ):
                try_discord_join = False

        auth_token = (self.account.get("twitter_token") or "").strip() or None
        ct0_hint = (self.account.get("twitter_password") or "").strip() or None

        claim = claim_hub_ethra_collab_quests(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            join_ethra_rule_id=join_id,
            ethra_invite=ethra_invite,
            follow_ethra_rule_id=follow_id,
            follow_ethra_handle=follow_handle,
            like_tweet_rule_id=like_id,
            like_tweet_id=like_tweet_id,
            gm_channel_id=gm_channel,
            gm_text=gm_text,
            discord_token=discord_token,
            proxy_url=self.account.get("proxy_url"),
            fingerprint=self.fingerprint,
            captcha_api_key=captcha_key,
            use_discord_join=try_discord_join,
            send_gm=bool(discord_token and not self.no_discord),
            auth_token=auth_token,
            ct0_hint=ct0_hint,
            connect_x_status=connect_for_claim,
            twitter_linked_on_hub=twitter_on_hub,
            log=self.log,
        )
        self._merge_hub_cookies_from_session()
        self._save_hub_session_blob()

        join_st = (claim.get("join_ethra_discord") or {}).get("status")
        follow_st = (claim.get("follow_ethra") or {}).get("status")
        like_st = (claim.get("like_ethra_tweet") or {}).get("status")
        if join_st == "completed":
            self.log("✅ Join Ethra Discord", "ok")
        elif join_st:
            self.log(f"Join Ethra Discord: status={join_st!r}", "warn")
        if follow_st == "completed":
            self.log("✅ Follow Ethra", "ok")
        elif follow_st:
            self.log(f"Follow Ethra: status={follow_st!r}", "warn")
        if like_st == "completed":
            self.log("✅ Like Tweet Ethra", "ok")
        elif like_st:
            self.log(f"Like Tweet Ethra: status={like_st!r}", "warn")

        self.db.add_log(
            self.account["id"],
            "hub_ethra_collab",
            "ok"
            if join_st == "completed" and follow_st == "completed" and like_st == "completed"
            else "pending",
            response_preview=str(claim)[:400],
        )
        return "hub_ethra_collab"

    def _should_hub_checkin(self) -> bool:
        if not self.hub_cookies:
            return False
        if not self._hub_user_id() and not self.account.get("evm_address"):
            return False
        return bool(self.hub.get("daily_checkin_rule_id"))

    def _step_hub_checkin(self) -> str:
        user_id = self._hub_user_id() or self._fetch_hub_user_id()
        if not user_id:
            self.log("Hub Check-in: нет hub_user_id", "warn")
            return "hub_checkin_skip"

        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        rule_id = self.hub.get("daily_checkin_rule_id", DEFAULT_DAILY_CHECKIN_RULE_ID)

        st = fetch_rule_status(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            rule_id=rule_id,
        )
        if st == "completed":
            self.log("Daily Check-in: уже completed на этой неделе", "ok")
            return "hub_checkin_done"

        claim = claim_hub_daily_checkin(
            self.session,
            self.hub_cookies,
            website_id=website_id,
            organization_id=org_id,
            user_id=user_id,
            checkin_rule_id=rule_id,
            log=self.log,
        )
        self._merge_hub_cookies_from_session()
        self._save_hub_session_blob()

        out_st = claim.get("status")
        if out_st == "completed":
            self.log("✅ Daily Check-in (+10 KP)", "ok")
        elif out_st:
            self.log(f"Daily Check-in: status={out_st!r}", "warn")

        self.db.add_log(
            self.account["id"],
            "hub_checkin",
            "ok" if out_st == "completed" else "pending",
            response_preview=str(claim)[:400],
        )
        return "hub_checkin"

    def _step_hub_points(self) -> int:
        website_id = self.hub.get("websiteId", "7857ae2c-2ebf-4871-a775-349bcdc416ce")
        org_id = self.hub.get("organizationId", "dbe51e03-92cc-4a5a-8d57-61c10753246b")
        currency = self.hub.get("loyaltyCurrencyId", "7b5197b5-6728-4403-9705-7dda22ab8031")
        wallet = self.account["evm_address"]
        url = (
            f"https://hub.konnex.world/api/loyalty/accounts"
            f"?limit=100&websiteId={website_id}&organizationId={org_id}"
            f"&walletAddress={wallet}"
        )
        data = self._request("GET", url, cookies=self.hub_cookies)
        total = 0
        for row in data.get("data", []):
            if row.get("loyaltyCurrencyId") == currency:
                total = int(row.get("amount", row.get("balance", 0)) or 0)
        self.log(f"✅ Hub points: {total}", "ok")
        self.db.add_log(self.account["id"], "hub_points", "ok", response_preview=str(total))
        return total


def test_proxy(
    proxy_url: str,
    fingerprint: dict[str, str] | None = None,
    account_id: int = 0,
    proxy_id: int = 0,
) -> tuple[bool, float, str]:
    """Returns ok, latency_ms, ip_or_error."""
    from http_session import build_fingerprint

    proxy_url = fix_proxyshard_host(proxy_url)
    fp = fingerprint or build_fingerprint(account_id, proxy_id)
    t0 = time.time()
    ep, detail = probe_proxy_endpoint(proxy_url, impersonate=fp.get("impersonate", "chrome124"))
    latency = (time.time() - t0) * 1000
    if ep:
        return True, latency, detail
    return False, latency, detail
