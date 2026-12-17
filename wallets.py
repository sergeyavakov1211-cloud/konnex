"""EVM and Substrate wallet helpers."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from eth_account import Account
from eth_account.messages import encode_defunct


def evm_address_from_key(private_key: str) -> str:
    key = private_key if private_key.startswith("0x") else f"0x{private_key}"
    return Account.from_key(key).address


def generate_evm_wallet() -> tuple[str, str]:
    """Новый случайный EVM-кошелёк: (address lower, private_key 0x…)."""
    acct = Account.create()
    key = acct.key.hex()
    if not key.startswith("0x"):
        key = f"0x{key}"
    return acct.address.lower(), key


def sign_evm_text_message(private_key: str, message: str) -> str:
    key = private_key if private_key.startswith("0x") else f"0x{private_key}"
    msg = encode_defunct(text=message)
    signed = Account.sign_message(msg, private_key=key)
    sig_hex = signed.signature.hex()
    if not sig_hex.startswith("0x"):
        sig_hex = "0x" + sig_hex
    return sig_hex


def build_konnex_verify_message(nonce: str | int, template: str | None = None) -> str:
    tpl = template or (
        "Konnex.world asks you to sign this text message to verify this wallet ownership. "
        "Nonce: {nonce}"
    )
    return tpl.format(nonce=str(nonce))


def build_hub_siwe_message(evm_address: str, csrf_token: str) -> dict[str, Any]:
    """SIWE-style payload from hub.konnex.world HAR."""
    return {
        "domain": "hub.konnex.world",
        "address": evm_address,
        "statement": "Sign in to the app. Powered by Snag Solutions.",
        "uri": "https://hub.konnex.world",
        "version": "1",
        "chainId": 1,
        "nonce": csrf_token,
        "issuedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
    }


def format_hub_siwe_text(message_obj: dict[str, Any]) -> str:
    """EIP-4361 текст для personal_sign (как SiweMessage.prepareMessage() в браузере)."""
    return "\n".join(
        [
            f"{message_obj['domain']} wants you to sign in with your Ethereum account:",
            str(message_obj["address"]),
            "",
            str(message_obj["statement"]),
            "",
            f"URI: {message_obj['uri']}",
            f"Version: {message_obj['version']}",
            f"Chain ID: {message_obj['chainId']}",
            f"Nonce: {message_obj['nonce']}",
            f"Issued At: {message_obj['issuedAt']}",
        ]
    )


def sign_hub_siwe(private_key: str, message_obj: dict[str, Any]) -> tuple[str, str]:
    """
    Returns (message_json_str, signature_hex).
    В форму уходит JSON (как в HAR), подпись — по EIP-4361 тексту (как Rabby + Snag).
    """
    message_json = json.dumps(message_obj, separators=(",", ":"))
    siwe_text = format_hub_siwe_text(message_obj)
    sig = sign_evm_text_message(private_key, siwe_text)
    return message_json, sig


def nonce_timestamp() -> str:
    return str(int(time.time()))


def substrate_keypair_from_seed(seed: str):
    from substrateinterface import Keypair

    return Keypair.create_from_mnemonic(seed.strip(), ss58_format=42)


def substrate_address_from_seed(seed: str) -> str:
    return str(substrate_keypair_from_seed(seed).ss58_address)


def _ws_url_candidates(ws_url: str) -> list[str]:
    base = ws_url.strip()
    out: list[str] = []
    for u in (
        base,
        base.rstrip("/"),
        base.rstrip("/") + "/",
    ):
        if u and u not in out:
            out.append(u)
    if base.startswith("wss://"):
        ws_plain = "ws://" + base[len("wss://") :]
        for u in (ws_plain, ws_plain.rstrip("/"), ws_plain.rstrip("/") + "/"):
            if u and u not in out:
                out.append(u)
    return out


def _connect_substrate_with_fallback(ws_url: str):
    from substrateinterface import SubstrateInterface

    last_exc: Exception | None = None
    for candidate in _ws_url_candidates(ws_url):
        try:
            substrate = SubstrateInterface(
                url=candidate,
                ss58_format=42,
                ws_options={"timeout": 30},
            )
            # smoke-check соединения
            _ = substrate.get_block_hash(0)
            return substrate
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            continue
    raise RuntimeError(
        f"Не удалось подключиться к Substrate RPC (rpc1): {ws_url}. Последняя ошибка: {last_exc}"
    )


def substrate_free_balance(address: str, ws_url: str) -> int:
    """Свободный баланс аккаунта в rao (planck)."""
    substrate = _connect_substrate_with_fallback(ws_url)
    try:
        result = substrate.query("System", "Account", [address])
        data = result.value.get("data") or {}
        return int(data.get("free", 0) or 0)
    except Exception:  # noqa: BLE001
        return 0


def submit_konnex_job_remark(
    seed: str,
    netuid: int,
    task_hash: str,
    ws_url: str,
    proxy_url: str | None = None,
) -> str:
    """
    Submit System.remark with konnex-job prefix (from HAR extrinsic).
    Returns extrinsic hash / txid.
    """
    if not task_hash.startswith("0x"):
        task_hash = "0x" + task_hash
    remark_text = f"konnex-job:v1:{netuid}:{task_hash}"
    kp = substrate_keypair_from_seed(seed)

    # Для rpc1 на практике стабильнее прямое ws-подключение без http proxy tunnel.
    # proxy_url оставляем в сигнатуре для обратной совместимости.
    _ = proxy_url
    substrate = _connect_substrate_with_fallback(ws_url)
    call = substrate.compose_call(
        call_module="System",
        call_function="remark",
        call_params={"remark": remark_text.encode("utf-8")},
    )
    extrinsic = substrate.create_signed_extrinsic(call=call, keypair=kp)
    receipt = substrate.submit_extrinsic(extrinsic, wait_for_inclusion=True, wait_for_finalization=True)
    return receipt.extrinsic_hash


def submit_alpha_stake_extrinsic(
    seed: str,
    netuid: int,
    hotkey_ss58: str,
    amount_rao: int,
    ws_url: str,
) -> str:
    """
    Best-effort stake extrinsic for Buy Alpha quest.
    Pallet names may vary; falls back to SubtensorModule.add_stake.
    """
    kp = substrate_keypair_from_seed(seed)
    substrate = _connect_substrate_with_fallback(ws_url)

    for module, func, params in (
        (
            "SubtensorModule",
            "add_stake",
            {"hotkey": hotkey_ss58, "netuid": netuid, "amount_staked": amount_rao},
        ),
        (
            "SubtensorModule",
            "add_stake_limit",
            {"hotkey": hotkey_ss58, "netuid": netuid, "amount_staked": amount_rao, "limit_price": None},
        ),
    ):
        try:
            call = substrate.compose_call(
                call_module=module,
                call_function=func,
                call_params=params,
            )
            extrinsic = substrate.create_signed_extrinsic(call=call, keypair=kp)
            receipt = substrate.submit_extrinsic(
                extrinsic, wait_for_inclusion=True, wait_for_finalization=True
            )
            return receipt.extrinsic_hash
        except Exception:
            continue
    raise RuntimeError(
        "Не удалось отправить extrinsic Buy Alpha. Обновите HAR после ручной покупки Alpha "
        "или проверьте подключение к wss://testnet-rpc1.konnex.world:39944/"
    )
