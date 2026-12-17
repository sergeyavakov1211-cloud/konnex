"""Buy Alpha quest: GET subnets + stake + POST /quest/alpha-bought."""
from __future__ import annotations

import time
from typing import Any, Callable

from quests.errors import QuestAPIError, raise_if_quest_api_error
from quests.utils import (
    LogCallback,
    fill_body_template,
    force_body_fields,
    normalize_txid,
    ws_url,
)
from wallets import submit_alpha_stake_extrinsic, substrate_free_balance

DEFAULT_HOTKEY = "5Eh6P75jC9C1mo1SvLQ4jMvSs6b7mmFhm3oKxKSYpz59DWN1"
DEFAULT_NETUID = 4
DEFAULT_AMOUNT_RAO = 10_000_000_000


def resolve_drone_subnet(
    api_spec: dict[str, Any],
    api_base: str,
    request: Callable[..., Any],
    chain: dict[str, Any],
) -> tuple[int, str]:
    netuid = int(chain.get("drone_netuid", DEFAULT_NETUID))
    hotkey = chain.get("alpha_hotkey") or DEFAULT_HOTKEY

    if "quest_subnets" not in api_spec:
        return netuid, hotkey

    url = api_spec["quest_subnets"].get("url") or f"{api_base}/api/v1/quest/subnets"
    subnets = request("GET", url)
    items = subnets.get("items", subnets.get("data", []))
    if not isinstance(items, list):
        return netuid, hotkey

    for item in items:
        if item.get("subnet") == "drone-navigation":
            netuid = int(item.get("netuid", netuid))
            hotkey = item.get("alpha_target_hotkey") or hotkey
            break
    return netuid, hotkey


def run_alpha_quest(
    *,
    account_id: int,
    knx_wallet: str,
    substrate_seed: str,
    chain: dict[str, Any],
    api_spec: dict[str, Any],
    api_base: str,
    request: Callable[..., Any],
    log: LogCallback,
    add_log: Callable[..., None] | None = None,
) -> str:
    if "quest_alpha_bought" not in api_spec:
        raise QuestAPIError("quest_alpha_bought", "нет шаблона в api_spec")

    netuid, hotkey = resolve_drone_subnet(api_spec, api_base, request, chain)
    amount_rao = int(chain.get("alpha_amount_rao", DEFAULT_AMOUNT_RAO))
    ws = ws_url(chain)
    bal = substrate_free_balance(knx_wallet, ws)
    if bal < amount_rao + 100_000_000:
        raise QuestAPIError(
            "alpha_stake",
            f"недостаточно tKNX: {bal / 1e9:.4f}, нужно ~{amount_rao / 1e9:.2f} для stake",
        )

    log("⛓ Buy Alpha — stake extrinsic…", "warn")
    try:
        txid = submit_alpha_stake_extrinsic(
            substrate_seed,
            netuid=netuid,
            hotkey_ss58=hotkey,
            amount_rao=amount_rao,
            ws_url=ws,
        )
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)
        if "Alpha Bought" in msg or "already" in msg.lower():
            log("Alpha уже куплен — повтор alpha-bought API", "warn")
            sample = chain.get("sample_alpha_txid")
            if not sample:
                raise QuestAPIError(
                    "alpha_stake",
                    "stake уже выполнен, но нет sample_alpha_txid в HAR",
                ) from exc
            txid = sample
        else:
            raise

    txid = normalize_txid(txid)

    spec = api_spec["quest_alpha_bought"]
    body = fill_body_template(
        spec.get("body_template") or {},
        {"knx_wallet": knx_wallet, "txid": txid, "netuid": netuid},
    )
    force_body_fields(body, knx_wallet=knx_wallet, txid=txid, netuid=netuid)

    url = spec.get("url") or f"{api_base}/api/v1/quest/alpha-bought"
    data = request("POST", url, json_body=body)
    raise_if_quest_api_error("quest_alpha_bought", data)

    err = data.get("error")
    if err and "Alpha" in str(err):
        log(f"⚠ alpha-bought: {err} — повтор", "warn")
        time.sleep(5)
        data = request("POST", url, json_body=body)
        raise_if_quest_api_error("quest_alpha_bought", data)

    if data.get("verified") is False and not data.get("success"):
        raise_if_quest_api_error("quest_alpha_bought", data)

    if add_log:
        add_log(account_id, "quest_alpha_bought", "ok", response_preview=str(data)[:500])

    if data.get("success") and data.get("verified"):
        log("✅ alpha-bought verified", "ok")
    elif data.get("success"):
        log("✅ alpha-bought (API ok)", "ok")
    else:
        log(f"⚠ alpha-bought ответ: {data}", "warn")

    return "alpha_bought"
