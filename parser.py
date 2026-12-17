"""Parse Konnex HAR files and build API templates."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

KONNEX_HOST_RE = re.compile(r"(^|\.)konnex\.world$", re.I)
SKIP_URL_PARTS = (".js", ".css", ".woff", ".png", ".svg", ".ico", "/assets/")

# Action keys used by worker
ACTION_KEYS = {
    "faucet_simple": ("POST", "/api/v1/faucet"),
    "quest_verify_wallet": ("POST", "/api/v1/quest/snag/verify-wallet"),
    "quest_faucet": ("POST", "/api/v1/quest/faucet"),
    "quest_drone_request": ("POST", "/api/v1/quest/drone/request"),
    "quest_drone_poll": ("GET", "/api/v1/quest/drone/request/"),
    "quest_drone_recordings": ("POST", "/api/v1/drone-navigation/recordings"),
    "quest_drone_recordings_poll": ("GET", "/api/v1/drone-navigation/recordings/"),
    "quest_alpha_bought": ("POST", "/api/v1/quest/alpha-bought"),
    "quest_subnets": ("GET", "/api/v1/quest/subnets"),
    "hub_auth_csrf": ("GET", "/api/auth/csrf"),
    "hub_auth_callback": ("POST", "/api/auth/callback/credentials"),
    "hub_auth_session": ("GET", "/api/auth/session"),
    "hub_loyalty_accounts": ("GET", "/api/loyalty/accounts"),
    "hub_rules_status": ("GET", "/api/loyalty/rules/status"),
    "hub_props_websites": ("GET", "/api/props/websites"),
    "hub_twitter_auth": ("GET", "/api/twitter/auth"),
    "hub_discord_auth": ("GET", "/api/discord/auth"),
    "hub_rule_complete": ("POST", "/api/loyalty/rules/"),
    "nucleus_auth_login_x": ("GET", "/v1/auth/login/x"),
}

NUCLEUS_HOST_RE = re.compile(r"(^|\.)(nucleus\.codes|api\.nucleus\.codes)$", re.I)

IMPORTANT_HEADERS = {
    "authorization",
    "content-type",
    "x-api-key",
    "x-csrf-token",
    "x-signature",
    "origin",
    "referer",
    "cookie",
}


@dataclass
class ParsedRequest:
    method: str
    url: str
    path: str
    host: str
    headers: dict[str, str]
    body: str | None
    body_json: dict[str, Any] | None
    response_sample: str | None
    response_status: int = 0
    action_key: str | None = None


@dataclass
class ParseReport:
    requests: list[ParsedRequest] = field(default_factory=list)
    templates: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    hub_constants: dict[str, Any] = field(default_factory=dict)
    chain_constants: dict[str, Any] = field(default_factory=dict)


class KonnexHARParser:
    """Extract Konnex API definitions from browser HAR exports."""

    def builtin_templates(self) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """
        Фолбэк без HAR: шаблоны из уже разобранных HAR Konnex.
        Возвращает (templates, chain_constants, hub_constants).
        """
        templates: dict[str, Any] = {
            "_meta": {
                "origin": "https://subnets.testnet.konnex.world",
                "referer": "https://subnets.testnet.konnex.world/",
            },
            "quest_verify_wallet": {
                "method": "POST",
                "url": "https://testnet-rpc2.konnex.world:30443/api/v1/quest/snag/verify-wallet",
                "headers": {},
                "body_template": {
                    "wallet": "{evm_wallet}",
                    "signature": "{evm_signature}",
                    "message": "{message}",
                    "nonce": "{nonce}",
                },
                "message_template": (
                    "Konnex.world asks you to sign this text message to verify "
                    "this wallet ownership. Nonce: {nonce}"
                ),
            },
            "quest_faucet": {
                "method": "POST",
                "url": "https://testnet-rpc2.konnex.world:30443/api/v1/quest/faucet",
                "headers": {},
                "body_template": {
                    "evm_wallet": "{evm_wallet}",
                    "evm_signature": "{evm_signature}",
                    "knx_wallet": "{knx_wallet}",
                    "message": "{message}",
                    "nonce": "{nonce}",
                },
                "message_template": (
                    "Konnex.world asks you to sign this text message to verify "
                    "this wallet ownership. Nonce: {nonce}"
                ),
            },
            "faucet_simple": {
                "method": "POST",
                "url": "https://testnet-rpc2.konnex.world:30443/api/v1/faucet",
                "headers": {},
                "body_template": {"knx_wallet": "{knx_wallet}"},
            },
            "quest_drone_request": {
                "method": "POST",
                "url": "https://testnet-rpc2.konnex.world:30443/api/v1/quest/drone/request",
                "headers": {},
                "body_template": {"knx_wallet": "{knx_wallet}", "txid": "{txid}", "params": "{params}"},
            },
            "quest_drone_poll": {
                "method": "GET",
                "url_pattern": (
                    "https://testnet-rpc2.konnex.world:30443/api/v1/quest/drone/request/{request_id}"
                ),
                "headers": {},
            },
            "quest_drone_recordings": {
                "method": "POST",
                "url": "https://testnet-rpc2.konnex.world:30443/api/v1/drone-navigation/recordings",
                "headers": {},
                "body_template": {
                    "prompt": "{prompt}",
                    "wallet": "{wallet}",
                    "txid": "{txid}",
                    "max_steps": 8,
                    "record_duration_sec": 45,
                    "fps": 8,
                },
            },
            "quest_drone_recordings_poll": {
                "method": "GET",
                "url_pattern": (
                    "https://testnet-rpc2.konnex.world:30443"
                    "/api/v1/drone-navigation/recordings/{recording_id}"
                ),
                "headers": {},
            },
            "quest_alpha_bought": {
                "method": "POST",
                "url": "https://testnet-rpc2.konnex.world:30443/api/v1/quest/alpha-bought",
                "headers": {},
                "body_template": {"knx_wallet": "{knx_wallet}", "txid": "{txid}", "netuid": "{netuid}"},
            },
            "quest_subnets": {
                "method": "GET",
                "url": "https://testnet-rpc2.konnex.world:30443/api/v1/quest/subnets",
                "headers": {},
                "body_template": None,
            },
            "hub_auth_csrf": {
                "method": "GET",
                "url": "https://hub.konnex.world/api/auth/csrf",
                "headers": {},
                "body_template": None,
                "query_template": {},
            },
            "hub_auth_callback": {
                "method": "POST",
                "url": "https://hub.konnex.world/api/auth/callback/credentials",
                "headers": {},
                "body_template": None,
                "query_template": {},
            },
            "hub_auth_session": {
                "method": "GET",
                "url": "https://hub.konnex.world/api/auth/session",
                "headers": {},
                "body_template": None,
                "query_template": {},
            },
            "hub_loyalty_accounts": {
                "method": "GET",
                "url": "https://hub.konnex.world/api/loyalty/accounts",
                "headers": {},
                "body_template": None,
                "query_template": {},
            },
            "hub_rules_status": {
                "method": "GET",
                "url": "https://hub.konnex.world/api/loyalty/rules/status",
                "headers": {},
                "body_template": None,
                "query_template": {},
            },
            "hub_props_websites": {
                "method": "GET",
                "url": "https://hub.konnex.world/api/props/websites",
                "headers": {},
                "body_template": None,
                "query_template": {},
            },
            "hub_twitter_auth": {
                "method": "GET",
                "url": (
                    "https://hub.konnex.world/api/twitter/auth"
                    "?redirect=https://hub.konnex.world/points"
                ),
                "headers": {"referer": "https://hub.konnex.world/points"},
                "body_template": None,
                "query_template": {"redirect": "https://hub.konnex.world/points"},
            },
            "hub_discord_auth": {
                "method": "GET",
                "url": (
                    "https://hub.konnex.world/api/discord/auth"
                    "?redirect=https://hub.konnex.world/points"
                ),
                "headers": {"referer": "https://hub.konnex.world/points"},
                "body_template": None,
                "query_template": {"redirect": "https://hub.konnex.world/points"},
            },
        }
        chain_constants = {
            "api_base": "https://testnet-rpc2.konnex.world:30443",
            "substrate_ws_url": "wss://testnet-rpc1.konnex.world:39944/",
            "drone_netuid": 4,
            "sample_task_description_hash": (
                "0xc7705715657ab1dbde65c163678ac359bc4cead3f20eea38cb13a6319158a051"
            ),
            "sample_drone_params": {"location": "parking", "task": "inspect"},
            "sample_remark_raw": (
                "konnex-job:v1:4:0xc7705715657ab1dbde65c163678ac359bc4cead3f20eea38cb13a6319158a051"
            ),
            "alpha_hotkey": "5Eh6P75jC9C1mo1SvLQ4jMvSs6b7mmFhm3oKxKSYpz59DWN1",
            "alpha_amount_rao": 10_000_000_000,
            "drone_recording_prompt": (
                "Fly to the parking area, complete the inspect mission, capture key visuals, "
                "and return a text inspection result."
            ),
            "recording_max_steps": 8,
            "recording_duration_sec": 45,
            "recording_fps": 8,
        }
        hub_constants = {
            "websiteId": "7857ae2c-2ebf-4871-a775-349bcdc416ce",
            "organizationId": "dbe51e03-92cc-4a5a-8d57-61c10753246b",
            "loyaltyCurrencyId": "7b5197b5-6728-4403-9705-7dda22ab8031",
            "twitter_connect_rule_id": "7f46c427-1943-483d-bfdd-88215ee3f48e",
            "twitter_connect_rule_name": "Connect X",
            "twitter_oauth_client_id": "TVBRYlFuNzg5RVo4QU11b3EzVV86MTpjaQ",
            "twitter_oauth_redirect_uri": "https://snag-render.com/api/twitter/auth/callback",
            "twitter_oauth_scope": "users.read tweet.read offline.access",
            "twitter_code_challenge_method": "plain",
            "nucleus_visit_rule_id": "177a9b52-5188-419e-8a24-35a510c8e296",
            "nucleus_confirm_rule_id": "52187c02-faec-4672-89f1-7eadb9e698cd",
            "nucleus_x_oauth_client_id": "eHFnbzhTckkxYU1MV0FYRzVhSng6MTpjaQ",
            "nucleus_x_oauth_redirect_uri": "https://api.nucleus.codes/v1/auth/x/callback",
            "discord_oauth_client_id": "1082817417195040808",
            "discord_oauth_redirect_uri": "https://snag-render.com/api/discord/auth/callback",
            "discord_oauth_scope": "identify",
            "join_nucleus_discord_rule_id": "ff6260df-c234-404f-9979-d6b18d30ec7f",
            "join_konnex_discord_rule_id": "ac45f9b7-057f-42fb-8b8e-5816a636b7d1",
            "follow_arc_rule_id": "a5441e96-76aa-4fae-850c-04666ed8ec1f",
            "follow_konnex_x_rule_id": "c4c38ed7-3bc3-4ea0-b792-aa31e1f2924c",
            "follow_arc_handle": "TheARCTERMINAL",
            "follow_konnex_x_handle": "konnex_world",
            "join_arc_discord_rule_id": "6780888e-f396-49d5-9ed5-cddce194314e",
            "join_telegram_rule_id": "e2fbb98e-9c48-464c-a3ad-fc6392ce4b14",
            "arc_discord_invite": "sATZE99u68",
            "telegram_channel_url": "https://t.me/konnex_news",
            "daily_checkin_rule_id": "0b0dacb4-9b51-4b3d-b42e-700959c47bf9",
            "join_ethra_discord_rule_id": "30d9dfaf-87ee-4293-935d-ccae52825449",
            "ethra_discord_invite": "ethraship",
            "ethra_gm_channel_id": "1516323429937184908",
            "ethra_gm_text": "gm",
            "follow_ethra_rule_id": "1e6edd4a-f222-4859-9c22-d382403d62da",
            "follow_ethra_handle": "EthraShip",
            "like_ethra_tweet_rule_id": "445e7cdf-70e7-43bb-8bb7-59d57afac00b",
            "like_ethra_tweet_id": "2067615830737596572",
            "follow_arc_enabled": False,
            "join_arc_enabled": False,
        }
        return templates, chain_constants, hub_constants

    def parse(self, har_path: str | Path) -> ParseReport:
        path = Path(har_path)
        data = json.loads(path.read_text(encoding="utf-8"))
        report = ParseReport()

        for entry in data.get("log", {}).get("entries", []):
            req = entry.get("request", {})
            url = req.get("url", "")
            if not self._is_konnex_url(url):
                continue
            if any(part in url for part in SKIP_URL_PARTS):
                continue
            parsed_url = urlparse(url)
            if (
                "/api" not in parsed_url.path
                and "/v1/" not in parsed_url.path
                and "testnet-rpc2" not in parsed_url.netloc
            ):
                continue
            if req.get("method") == "OPTIONS":
                continue

            path_only = parsed_url.path

            headers = {
                h["name"].lower(): h["value"]
                for h in req.get("headers", [])
                if not h["name"].startswith(":")
            }
            body = req.get("postData", {}).get("text")
            body_json = None
            if body and req.get("postData", {}).get("mimeType", "").startswith("application/json"):
                try:
                    body_json = json.loads(body)
                except json.JSONDecodeError:
                    pass

            resp_text = None
            resp = entry.get("response", {})
            resp_status = int(resp.get("status") or 0)
            if resp_status in (200, 201):
                resp_text = resp.get("content", {}).get("text")

            action_key = self._classify_action(req["method"], path_only)
            resp_headers = {
                h["name"].lower(): h["value"]
                for h in resp.get("headers", [])
            }
            if action_key in (
                "hub_twitter_auth",
                "hub_discord_auth",
                "nucleus_auth_login_x",
            ) and resp_headers.get("location"):
                headers = {**headers, "location": resp_headers["location"]}

            pr = ParsedRequest(
                method=req["method"],
                url=url,
                path=path_only,
                host=parsed_url.netloc,
                headers={k: headers[k] for k in headers if k in IMPORTANT_HEADERS},
                body=body,
                body_json=body_json,
                response_sample=resp_text,
                response_status=resp_status,
                action_key=action_key,
            )
            report.requests.append(pr)
            self._extract_constants(pr, report)

        report.templates = self._build_templates(report.requests)
        self._fill_missing_warnings(report)
        return report

    def parse_many(self, paths: list[str | Path]) -> ParseReport:
        merged = ParseReport()
        for p in paths:
            part = self.parse(p)
            merged.requests.extend(part.requests)
            merged.warnings.extend(part.warnings)
            merged.hub_constants.update(part.hub_constants)
            merged.chain_constants.update(part.chain_constants)
        merged.templates = self._build_templates(merged.requests)
        self._fill_missing_warnings(merged)
        return merged

    def _is_konnex_url(self, url: str) -> bool:
        host = urlparse(url).hostname or ""
        return bool(KONNEX_HOST_RE.search(host)) or bool(NUCLEUS_HOST_RE.search(host))

    def _classify_action(self, method: str, path: str) -> str | None:
        if method == "GET" and "/api/v1/drone-navigation/recordings/" in path:
            tail = path.rstrip("/").rsplit("/", 1)[-1]
            if tail and tail != "recordings":
                return "quest_drone_recordings_poll"
        for key, (m, fragment) in ACTION_KEYS.items():
            if method == m and fragment in path:
                if key == "quest_drone_poll" and path.count("/") < 6:
                    continue
                if key == "quest_drone_recordings_poll":
                    continue
                if key == "hub_rule_complete" and not path.endswith("/complete"):
                    continue
                return key
        return None

    def _request_score(self, pr: ParsedRequest) -> int:
        if not pr.action_key:
            return -1
        score = pr.response_status if pr.response_status in (200, 201) else 0
        if not pr.response_sample:
            return score + (1 if pr.body_json else 0)
        try:
            payload = json.loads(pr.response_sample)
        except json.JSONDecodeError:
            return score
        if payload.get("success") or payload.get("verified") or payload.get("ok"):
            score += 100
        if payload.get("status") in ("completed", "done", "success"):
            score += 50
        result = payload.get("result") or {}
        chain = result.get("chain") or payload.get("chain") or {}
        if chain.get("task_description_hash"):
            score += 40
        if payload.get("recording_id"):
            score += 10
        return score

    def _extract_constants(self, pr: ParsedRequest, report: ParseReport) -> None:
        if pr.action_key == "hub_props_websites" and pr.response_sample:
            try:
                payload = json.loads(pr.response_sample)
                for field in ("websiteId", "organizationId", "name"):
                    if field in payload:
                        report.hub_constants[field] = payload[field]
            except json.JSONDecodeError:
                pass

        if pr.action_key in ("hub_twitter_auth", "hub_discord_auth"):
            loc = pr.headers.get("location")
            if loc and "oauth2/authorize" in loc:
                qs = parse_qs(urlparse(loc).query)
                if "discord.com" in loc:
                    if "client_id" in qs:
                        report.hub_constants["discord_oauth_client_id"] = qs["client_id"][0]
                    if "redirect_uri" in qs:
                        report.hub_constants["discord_oauth_redirect_uri"] = qs[
                            "redirect_uri"
                        ][0]
                    if "scope" in qs:
                        report.hub_constants["discord_oauth_scope"] = qs["scope"][0]
                else:
                    if "client_id" in qs:
                        report.hub_constants["twitter_oauth_client_id"] = qs["client_id"][0]
                    if "redirect_uri" in qs:
                        report.hub_constants["twitter_oauth_redirect_uri"] = qs[
                            "redirect_uri"
                        ][0]
                    if "scope" in qs:
                        report.hub_constants["twitter_oauth_scope"] = qs["scope"][0]
                    if "code_challenge_method" in qs:
                        report.hub_constants["twitter_code_challenge_method"] = qs[
                            "code_challenge_method"
                        ][0]

        if "connected_twitter" in (pr.response_sample or ""):
            try:
                payload = json.loads(pr.response_sample or "{}")
                for group in payload.get("data", []):
                    for item in group.get("loyaltyGroupItems", []):
                        rule = item.get("loyaltyRule") or {}
                        if rule.get("type") == "connected_twitter":
                            report.hub_constants["twitter_connect_rule_id"] = rule.get("id")
                            report.hub_constants["twitter_connect_rule_name"] = rule.get(
                                "name"
                            )
            except json.JSONDecodeError:
                pass

        if pr.action_key == "hub_auth_callback" and pr.body:
            qs = parse_qs(pr.body)
            msg = qs.get("message", [""])[0]
            if msg:
                try:
                    report.hub_constants["siwe_message_template"] = json.loads(msg)
                except json.JSONDecodeError:
                    pass

        if pr.action_key == "quest_subnets" and pr.response_sample:
            try:
                payload = json.loads(pr.response_sample)
                for item in payload.get("items", []):
                    if item.get("subnet") == "drone-navigation":
                        if item.get("alpha_target_hotkey"):
                            report.chain_constants["alpha_hotkey"] = item["alpha_target_hotkey"]
                        if item.get("netuid") is not None:
                            report.chain_constants["drone_netuid"] = item["netuid"]
            except json.JSONDecodeError:
                pass

        if pr.action_key == "quest_alpha_bought" and pr.response_sample:
            try:
                payload = json.loads(pr.response_sample)
                if payload.get("target_hotkey"):
                    report.chain_constants["alpha_hotkey"] = payload["target_hotkey"]
                if payload.get("amount_staked_rao"):
                    report.chain_constants["sample_staked_rao"] = payload["amount_staked_rao"]
                if payload.get("txid"):
                    report.chain_constants["sample_alpha_txid"] = payload["txid"]
            except json.JSONDecodeError:
                pass

        if pr.action_key == "quest_drone_poll" and pr.response_sample:
            try:
                payload = json.loads(pr.response_sample)
                result = payload.get("result") or {}
                chain = result.get("chain") or {}
                if chain.get("task_description_hash"):
                    report.chain_constants["sample_task_description_hash"] = chain[
                        "task_description_hash"
                    ]
                if chain.get("remark_raw"):
                    report.chain_constants["sample_remark_raw"] = chain["remark_raw"]
                if result.get("params"):
                    report.chain_constants["sample_drone_params"] = result["params"]
            except json.JSONDecodeError:
                pass

        if pr.action_key == "quest_drone_recordings" and pr.body_json:
            body = pr.body_json
            if body.get("prompt"):
                report.chain_constants["drone_recording_prompt"] = body["prompt"]
            for key, const_key in (
                ("max_steps", "recording_max_steps"),
                ("record_duration_sec", "recording_duration_sec"),
                ("fps", "recording_fps"),
            ):
                if body.get(key) is not None:
                    report.chain_constants[const_key] = body[key]

        if pr.action_key == "quest_drone_request" and pr.response_sample:
            try:
                payload = json.loads(pr.response_sample)
                result = payload.get("result") or {}
                chain = result.get("chain") or {}
                if chain.get("task_description_hash"):
                    report.chain_constants["sample_task_description_hash"] = chain[
                        "task_description_hash"
                    ]
                if chain.get("remark_raw"):
                    report.chain_constants["sample_remark_raw"] = chain["remark_raw"]
                if result.get("params"):
                    report.chain_constants["sample_drone_params"] = result["params"]
            except json.JSONDecodeError:
                pass

        if pr.url.startswith("wss://"):
            report.chain_constants["substrate_ws_url"] = pr.url

        if "testnet-rpc2.konnex.world" in pr.host:
            report.chain_constants["api_base"] = f"https://{pr.host}"

        if "hub.konnex.world" in pr.url:
            qs = parse_qs(urlparse(pr.url).query)
            if "websiteId" in qs:
                report.hub_constants["websiteId"] = qs["websiteId"][0]
            if "organizationId" in qs:
                report.hub_constants["organizationId"] = qs["organizationId"][0]
            if "loyaltyCurrencyId" in qs:
                report.hub_constants["loyaltyCurrencyId"] = qs["loyaltyCurrencyId"][0]
            m_rule = re.search(
                r"/api/loyalty/rules/([0-9a-f-]{36})/complete",
                pr.path,
                re.I,
            )
            if m_rule and pr.method == "POST":
                rid = m_rule.group(1)
                if rid.startswith("177a9b52"):
                    report.hub_constants["nucleus_visit_rule_id"] = rid
                elif rid.startswith("52187c02"):
                    report.hub_constants["nucleus_confirm_rule_id"] = rid
                elif rid.startswith("ff6260df"):
                    report.hub_constants["join_nucleus_discord_rule_id"] = rid
                elif rid.startswith("ac45f9b7"):
                    report.hub_constants["join_konnex_discord_rule_id"] = rid
                elif rid.startswith("a5441e96"):
                    report.hub_constants["follow_arc_rule_id"] = rid
                elif rid.startswith("c4c38ed7"):
                    report.hub_constants["follow_konnex_x_rule_id"] = rid
                elif rid.startswith("6780888e"):
                    report.hub_constants["join_arc_discord_rule_id"] = rid
                elif rid.startswith("e2fbb98e"):
                    report.hub_constants["join_telegram_rule_id"] = rid
                elif rid.startswith("0b0dacb4"):
                    report.hub_constants["daily_checkin_rule_id"] = rid
                elif rid.startswith("30d9dfaf"):
                    report.hub_constants["join_ethra_discord_rule_id"] = rid
                elif rid.startswith("1e6edd4a"):
                    report.hub_constants["follow_ethra_rule_id"] = rid
                elif rid.startswith("445e7cdf"):
                    report.hub_constants["like_ethra_tweet_rule_id"] = rid

        if pr.action_key == "hub_rules_status" and pr.response_sample:
            if "0b0dacb4-9b51-4b3d-b42e-700959c47bf9" in pr.response_sample:
                report.hub_constants["daily_checkin_rule_id"] = (
                    "0b0dacb4-9b51-4b3d-b42e-700959c47bf9"
                )

        if pr.action_key == "nucleus_auth_login_x":
            loc = pr.headers.get("location") or ""
            if "client_id=" in loc:
                qs = parse_qs(urlparse(loc).query)
                if qs.get("client_id"):
                    report.hub_constants["nucleus_x_oauth_client_id"] = qs["client_id"][0]
                if qs.get("redirect_uri"):
                    report.hub_constants["nucleus_x_oauth_redirect_uri"] = qs["redirect_uri"][0]

        if pr.headers.get("origin"):
            report.chain_constants.setdefault("origin", pr.headers["origin"])
        if pr.headers.get("referer"):
            report.chain_constants.setdefault("referer", pr.headers["referer"])

    def _quest_body_template(self, pr: ParsedRequest) -> dict[str, Any] | None:
        if not pr.body_json:
            return None
        tpl = json.loads(json.dumps(pr.body_json))
        placeholders = {
            "knx_wallet": "{knx_wallet}",
            "wallet": "{wallet}",
            "txid": "{txid}",
            "evm_wallet": "{evm_wallet}",
            "evm_signature": "{evm_signature}",
            "message": "{message}",
            "nonce": "{nonce}",
            "signature": "{signature}",
            "prompt": "{prompt}",
        }
        for key, ph in placeholders.items():
            if key in tpl and isinstance(tpl[key], str):
                tpl[key] = ph
        if pr.action_key == "quest_drone_request" and "params" in tpl:
            tpl["params"] = "{params}"
        if pr.action_key == "quest_alpha_bought" and "netuid" in tpl:
            tpl["netuid"] = "{netuid}"
        return tpl

    def _build_templates(self, requests: list[ParsedRequest]) -> dict[str, Any]:
        by_action: dict[str, ParsedRequest] = {}
        for pr in requests:
            if not pr.action_key:
                continue
            prev = by_action.get(pr.action_key)
            if prev is None or self._request_score(pr) > self._request_score(prev):
                by_action[pr.action_key] = pr

        templates: dict[str, Any] = {
            "_meta": {
                "origin": "https://subnets.testnet.konnex.world",
                "referer": "https://subnets.testnet.konnex.world/",
            }
        }

        if "quest_verify_wallet" in by_action:
            pr = by_action["quest_verify_wallet"]
            templates["quest_verify_wallet"] = {
                "method": pr.method,
                "url": self._strip_query(pr.url),
                "headers": pr.headers,
                "body_template": pr.body_json
                or {
                    "wallet": "{evm_wallet}",
                    "signature": "{evm_signature}",
                    "message": "{message}",
                    "nonce": "{nonce}",
                },
                "message_template": "Konnex.world asks you to sign this text message to verify this wallet ownership. Nonce: {nonce}",
            }

        if "quest_faucet" in by_action:
            pr = by_action["quest_faucet"]
            templates["quest_faucet"] = {
                "method": pr.method,
                "url": self._strip_query(pr.url),
                "headers": pr.headers,
                "body_template": pr.body_json
                or {
                    "evm_wallet": "{evm_wallet}",
                    "evm_signature": "{evm_signature}",
                    "knx_wallet": "{knx_wallet}",
                    "message": "{message}",
                    "nonce": "{nonce}",
                },
                "message_template": "Konnex.world asks you to sign this text message to verify this wallet ownership. Nonce: {nonce}",
            }

        if "faucet_simple" in by_action:
            pr = by_action["faucet_simple"]
            templates["faucet_simple"] = {
                "method": pr.method,
                "url": self._strip_query(pr.url),
                "headers": pr.headers,
                "body_template": pr.body_json or {"knx_wallet": "{knx_wallet}"},
            }

        for key in (
            "quest_drone_request",
            "quest_drone_recordings",
            "quest_alpha_bought",
            "quest_subnets",
        ):
            if key in by_action:
                pr = by_action[key]
                templates[key] = {
                    "method": pr.method,
                    "url": self._strip_query(pr.url),
                    "headers": pr.headers,
                    "body_template": self._quest_body_template(pr) or pr.body_json,
                }

        if "quest_drone_poll" in by_action:
            pr = by_action["quest_drone_poll"]
            templates["quest_drone_poll"] = {
                "method": pr.method,
                "url_pattern": (
                    f"https://{pr.host}/api/v1/quest/drone/request/{{request_id}}"
                ),
                "headers": pr.headers,
            }

        if "quest_drone_recordings_poll" in by_action:
            pr = by_action["quest_drone_recordings_poll"]
            templates["quest_drone_recordings_poll"] = {
                "method": pr.method,
                "url_pattern": (
                    f"https://{pr.host}/api/v1/drone-navigation/recordings/{{recording_id}}"
                ),
                "headers": pr.headers,
            }

        # Hub
        hub_base = "https://hub.konnex.world"
        for key in (
            "hub_auth_csrf",
            "hub_auth_callback",
            "hub_auth_session",
            "hub_loyalty_accounts",
            "hub_rules_status",
            "hub_props_websites",
            "hub_twitter_auth",
            "hub_discord_auth",
        ):
            if key in by_action:
                pr = by_action[key]
                templates[key] = {
                    "method": pr.method,
                    "url": pr.url if pr.url.startswith("http") else hub_base + pr.path,
                    "headers": pr.headers,
                    "body_template": pr.body,
                    "query_template": self._parse_query_template(pr.url),
                }

        return templates

    def build_api_spec_from_har(self, har_path: str | Path) -> dict[str, Any]:
        """Полный api_spec для worker/БД из одного HAR."""
        builtin, chain_defaults, hub_defaults = self.builtin_templates()
        report = self.parse(har_path)
        spec = dict(builtin)
        spec.update(report.templates)
        spec["_chain"] = {**chain_defaults, **report.chain_constants}
        spec["_hub"] = {**hub_defaults, **report.hub_constants}
        spec["_meta"] = {
            **(builtin.get("_meta") or {}),
            **(report.templates.get("_meta") or {}),
        }
        return spec

    def _parse_query_template(self, url: str) -> dict[str, str]:
        parsed = urlparse(url)
        return {k: v[0] for k, v in parse_qs(parsed.query).items()}

    def _strip_query(self, url: str) -> str:
        return url.split("?", 1)[0]

    def _fill_missing_warnings(self, report: ParseReport) -> None:
        required = [
            "quest_verify_wallet",
            "quest_faucet",
            "quest_drone_request",
            "quest_alpha_bought",
            "hub_auth_callback",
            "hub_loyalty_accounts",
        ]
        for name in required:
            if name not in report.templates:
                report.warnings.append(
                    f"⚠ Требуется ручной ввод: эндпоинт «{name}» не найден в загруженных HAR"
                )

    def format_gui_summary(self, report: ParseReport) -> str:
        lines = [f"[✓] Найдено {len(report.requests)} API-запросов Konnex"]
        for key, spec in report.templates.items():
            if key == "_meta":
                continue
            method = spec.get("method", "?")
            url = spec.get("url") or spec.get("url_pattern", "?")
            lines.append(f"[✓] {key}: {method} {url}")
            hdrs = spec.get("headers") or {}
            if hdrs:
                show = ", ".join(f"{k}: {v[:40]}..." if len(v) > 40 else f"{k}: {v}" for k, v in hdrs.items())
                lines.append(f"    Headers: {show}")
            body = spec.get("body_template")
            if body:
                lines.append(f"    Body: {json.dumps(body, ensure_ascii=False)[:200]}")
        for w in report.warnings:
            lines.append(w)
        if report.hub_constants:
            lines.append(f"[i] Hub constants: {json.dumps(report.hub_constants, ensure_ascii=False)[:300]}")
        if report.chain_constants.get("substrate_ws_url"):
            lines.append(f"[i] Substrate WS: {report.chain_constants['substrate_ws_url']}")
        return "\n".join(lines)

    def generate_worker_code_preview(self, report: ParseReport) -> str:
        """Short code hint for GUI."""
        lines = ["# Auto-generated from HAR — используется worker.py", ""]
        for key, spec in report.templates.items():
            if key == "_meta":
                continue
            lines.append(f"# {key}: {spec.get('method')} {spec.get('url') or spec.get('url_pattern')}")
        return "\n".join(lines)
