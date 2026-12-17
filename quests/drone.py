"""Drone quest: konnex-job remark + POST /quest/drone/request (+ poll, recordings)."""
from __future__ import annotations

import time
from typing import Any, Callable
from quests.errors import QuestAPIError, raise_if_quest_api_error
from quests.utils import (
    LogCallback,
    drone_netuid,
    fill_body_template,
    force_body_fields,
    normalize_txid,
    ws_url,
)
from wallets import submit_konnex_job_remark, substrate_free_balance

DEFAULT_DRONE_PARAMS = {"location": "parking", "task": "inspect"}
DEFAULT_TASK_HASH = (
    "0xc7705715657ab1dbde65c163678ac359bc4cead3f20eea38cb13a6319158a051"
)
DEFAULT_RECORDING_PROMPT = (
    "Fly to the parking area, complete the inspect mission, capture key visuals, "
    "and return a text inspection result."
)


def _task_hash(chain: dict[str, Any]) -> str:
    h = (chain.get("sample_task_description_hash") or DEFAULT_TASK_HASH).strip()
    if not h:
        raise ValueError(
            "Нет sample_task_description_hash — импортируйте quest HAR "
            "(subnets.testnet.konnex.world228.har) или укажите hash вручную"
        )
    return h if h.startswith("0x") else "0x" + h.lstrip("0x")


def _recording_poll_url(api_base: str, api_spec: dict[str, Any], rec_data: dict) -> str | None:
    poll_path = rec_data.get("poll_url")
    if isinstance(poll_path, str) and poll_path:
        if poll_path.startswith("http"):
            return poll_path
        base = api_base.rstrip("/")
        return f"{base}{poll_path}" if poll_path.startswith("/") else f"{base}/{poll_path}"
    rec_id = rec_data.get("recording_id")
    poll_spec = api_spec.get("quest_drone_recordings_poll") or {}
    tpl = poll_spec.get("url_pattern")
    if rec_id and tpl:
        return tpl.format(recording_id=rec_id)
    return None


def _poll_drone_request(
    api_spec: dict[str, Any],
    api_base: str,
    request: Callable[..., Any],
    req_id: str,
    log: LogCallback,
) -> None:
    poll_tpl = (api_spec.get("quest_drone_poll") or {}).get("url_pattern")
    if not poll_tpl:
        return
    poll_url = poll_tpl.format(request_id=req_id)
    for i in range(30):
        poll = request("GET", poll_url)
        if poll.get("status") == "completed":
            log("✅ drone request completed (poll)", "ok")
            return
        time.sleep(2 if i < 5 else 3)


def _poll_recording(
    api_base: str,
    api_spec: dict[str, Any],
    request: Callable[..., Any],
    rec_data: dict,
    log: LogCallback,
    *,
    max_polls: int = 25,
) -> None:
    poll_url = _recording_poll_url(api_base, api_spec, rec_data)
    if not poll_url:
        return
    for i in range(max_polls):
        status = request("GET", poll_url)
        st = (status.get("status") or "").lower()
        if st in ("completed", "done", "success"):
            log("✅ drone recording completed", "ok")
            return
        if st in ("failed", "error"):
            raise QuestAPIError("quest_drone_recordings_poll", str(status.get("error") or st))
        time.sleep(3 if i < 8 else 5)


def run_drone_quest(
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
    """
    On-chain System.remark + API submit. Returns extrinsic txid.
    """
    if "quest_drone_request" not in api_spec:
        raise QuestAPIError("quest_drone_request", "нет шаблона в api_spec")

    netuid = drone_netuid(chain)
    params = chain.get("sample_drone_params") or DEFAULT_DRONE_PARAMS
    task_hash = _task_hash(chain)

    ws = ws_url(chain)
    bal = substrate_free_balance(knx_wallet, ws)
    min_fee = int(chain.get("min_balance_remark_rao", 100_000_000))
    if bal < min_fee:
        raise QuestAPIError(
            "drone_remark",
            f"недостаточно tKNX для комиссии: {bal / 1e9:.4f} (нужно ≥ {min_fee / 1e9:.4f})",
        )

    log("⛓ Отправка konnex-job remark…", "warn")
    txid = submit_konnex_job_remark(
        substrate_seed,
        netuid=netuid,
        task_hash=task_hash,
        ws_url=ws,
        proxy_url=chain.get("proxy_url"),
    )
    txid = normalize_txid(txid)
    log(f"✅ remark tx {txid[:18]}…", "ok")

    spec = api_spec["quest_drone_request"]
    body = fill_body_template(
        spec.get("body_template") or {},
        {"knx_wallet": knx_wallet, "txid": txid, "params": params},
    )
    force_body_fields(body, knx_wallet=knx_wallet, txid=txid, params=params)

    url = spec.get("url") or f"{api_base}/api/v1/quest/drone/request"
    data = request("POST", url, json_body=body)
    raise_if_quest_api_error("quest_drone_request", data)

    if add_log:
        add_log(account_id, "quest_drone_request", "ok", response_preview=str(data)[:500])

    snag = data.get("snag_completion") or {}
    if data.get("snag_completion_status") == "failed" and snag.get("error"):
        log(f"⚠ Snag drone points: {snag.get('error')}", "warn")

    req_id = data.get("request_id")
    if req_id:
        if data.get("status") != "completed":
            _poll_drone_request(api_spec, api_base, request, req_id, log)
        elif data.get("status") == "completed":
            log("✅ drone request completed", "ok")

    if "quest_drone_recordings" in api_spec:
        rec_spec = api_spec["quest_drone_recordings"]
        prompt = chain.get("drone_recording_prompt") or DEFAULT_RECORDING_PROMPT
        rec_body = fill_body_template(
            rec_spec.get("body_template") or {},
            {
                "wallet": knx_wallet,
                "txid": txid,
                "prompt": prompt,
            },
        )
        force_body_fields(
            rec_body,
            wallet=knx_wallet,
            txid=txid,
            prompt=prompt,
            max_steps=int(chain.get("recording_max_steps", rec_body.get("max_steps", 8))),
            record_duration_sec=int(
                chain.get("recording_duration_sec", rec_body.get("record_duration_sec", 45))
            ),
            fps=int(chain.get("recording_fps", rec_body.get("fps", 8))),
        )
        rec_url = rec_spec.get("url") or f"{api_base}/api/v1/drone-navigation/recordings"
        rec_data = request("POST", rec_url, json_body=rec_body)
        if isinstance(rec_data, dict) and rec_data.get("ok"):
            try:
                _poll_recording(api_base, api_spec, request, rec_data, log)
            except QuestAPIError as exc:
                log(f"⚠ recording poll: {exc}", "warn")

    if not data.get("success") and data.get("detail"):
        raise QuestAPIError("quest_drone_request", str(data.get("detail"))[:300], data)

    log("✅ drone quest", "ok")
    return txid
