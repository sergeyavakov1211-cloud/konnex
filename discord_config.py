"""Настройки автоматизации Discord — по умолчанию без вызовов discord.com (риск бана)."""
from __future__ import annotations

import os
from typing import Any


def _env_flag(name: str, default: str) -> bool:
    raw = os.environ.get(name, default).strip().lower()
    return raw not in ("0", "false", "no", "off", "")


def discord_safe_mode_enabled(hub: dict[str, Any] | None = None) -> bool:
    """
    True = не трогать discord.com (только Hub /complete).
    Отключить: KONNEX_DISCORD_SAFE=0, --discord-join / --discord-full
    """
    if hub is not None and hub.get("discord_safe_mode") is False:
        return False
    if discord_join_enabled(hub):
        return False
    return _env_flag("KONNEX_DISCORD_SAFE", "1")


def discord_steps_disabled(
    *,
    no_discord: bool = False,
    hub: dict[str, Any] | None = None,
) -> bool:
    """Полностью пропустить Connect Discord и Hub Discord квесты."""
    if no_discord:
        return True
    if hub is not None and hub.get("discord_enabled") is False:
        return True
    return not _env_flag("KONNEX_DISCORD_ENABLE", "1")


def discord_auto_connect_enabled(hub: dict[str, Any] | None = None) -> bool:
    """При discord.txt в аккаунте — OAuth Connect Hub (без join), если не --no-discord."""
    if hub is not None and hub.get("discord_auto_connect") is False:
        return False
    return _env_flag("KONNEX_DISCORD_AUTO_CONNECT", "1")


def discord_oauth_connect_enabled(
    *,
    discord_connect_only: bool = False,
    discord_full: bool = False,
    hub: dict[str, Any] | None = None,
) -> bool:
    """Hub Connect Discord (Snag OAuth) без join."""
    if discord_full:
        return True
    if discord_connect_only:
        return True
    if hub is not None and hub.get("discord_oauth_connect") is True:
        return True
    return _env_flag("KONNEX_DISCORD_CONNECT", "0")


def discord_join_enabled(hub: dict[str, Any] | None = None) -> bool:
    """Вступление в invite (nucleuscodes + konnex) перед Hub /complete."""
    if hub is not None and hub.get("discord_join") is False:
        return False
    return _env_flag("KONNEX_DISCORD_JOIN", "1")


def discord_api_delay_sec() -> float:
    """Пауза перед запросами к discord.com (OAuth / join)."""
    raw = os.environ.get("KONNEX_DISCORD_DELAY", "4")
    try:
        return max(0.0, float(raw))
    except ValueError:
        return 4.0
