"""Shared helpers for quest modules."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

LogCallback = Callable[[str, str], None]


def fill_body_template(template: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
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


def force_body_fields(body: dict[str, Any], **fields: Any) -> None:
    for key, value in fields.items():
        body[key] = value


def normalize_txid(txid: str) -> str:
    s = str(txid).strip()
    if not s.startswith("0x"):
        s = "0x" + s
    return s


def ws_url(chain: dict[str, Any]) -> str:
    return chain.get("substrate_ws_url") or "wss://testnet-rpc1.konnex.world:39944/"


def drone_netuid(chain: dict[str, Any]) -> int:
    return int(chain.get("drone_netuid", 4))
