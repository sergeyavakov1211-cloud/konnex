"""Quest API / chain errors."""
from __future__ import annotations

from typing import Any


class QuestError(Exception):
    """Base quest failure."""


class QuestWalletUnlinkedError(QuestError):
    """knx_wallet not linked after verify-wallet."""


class QuestAPIError(QuestError):
    def __init__(self, action: str, message: str, payload: Any = None) -> None:
        self.action = action
        self.payload = payload
        super().__init__(f"{action}: {message}")


def raise_if_quest_api_error(action: str, data: Any) -> None:
    if not isinstance(data, dict):
        return

    detail = data.get("detail")
    if isinstance(detail, dict):
        err = detail.get("error") or {}
        code = err.get("code") or ""
        msg = err.get("message") or str(detail)
        if code == "quest_wallet_unlinked" or "not linked" in msg.lower():
            raise QuestWalletUnlinkedError(msg)

    if data.get("success") is False:
        err = data.get("error") or data.get("message") or data
        text = str(err).lower()
        if "not linked" in text or "quest_wallet_unlinked" in text:
            raise QuestWalletUnlinkedError(str(err))
        if data.get("verified") is False and "linked" in text:
            raise QuestWalletUnlinkedError(str(err))
