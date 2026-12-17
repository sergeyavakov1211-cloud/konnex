"""
Настройки фарма Konnex — включение тасков, shuffle, задержки.

Каждый аккаунт в БД уже 1:1 (EVM + proxy + twitter + discord из data/).
Shuffle перемешивает только порядок аккаунтов целиком — связки не ломаются.
"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Порядок кошельков (атомарные строки БД — proxy/twitter/discord остаются в паре)
# ---------------------------------------------------------------------------
SHUFFLE_WALLETS = True

# Перемешать Hub-таски после bootstrap (checkin, discord, follow, …)
SHUFFLE_HUB_TASKS = True

# Не перемешивать testnet-блок (simple faucet → verify → quest faucet → drone → alpha)
SHUFFLE_TESTNET_TASKS = False

# Порядок фарма: Hub SIWE → Connect X → subnets.testnet/quest → остальной Hub

# ---------------------------------------------------------------------------
# Задержки (секунды, случайно между min и max)
# ---------------------------------------------------------------------------
DELAY_BETWEEN_WALLETS = (20.0, 55.0)
DELAY_BETWEEN_TASKS = (3.0, 9.0)
DELAY_TESTNET_STEPS = (2.5, 5.5)

# ---------------------------------------------------------------------------
# Режим Discord / X (меню main.py может переопределить)
# ---------------------------------------------------------------------------
CONNECT_X = True
DISCORD_JOIN = False
DISCORD_SAFE = False
NO_DISCORD = True
HUB_FOLLOW_X_ONLY = True

# Старые collab (Arc / Nucleus / Join Discord) — выкл, остаётся Ethra + базовый Hub
FOLLOW_ARC_ENABLED = False

# ---------------------------------------------------------------------------
# Таски: False = пропуск модуля (отключённые не входят в TASK_GROUP_*)
# ---------------------------------------------------------------------------
TASKS: dict[str, bool] = {
    # Testnet — subnets.testnet.konnex.world/quest (после hub_auth + connect_x)
    "faucet_simple": True,
    "verify_wallet": True,
    "quest_faucet": True,
    "drone": True,
    "alpha_bought": True,
    # Hub — актуальные
    "hub_auth": True,
    "hub_checkin": True,
    "connect_discord": False,
    "connect_x": True,
    "hub_follow_x": False,
    "hub_ethra_collab": False,
    "hub_points": True,
}

# 1) Hub login + Twitter (фиксированный порядок, без shuffle)
TASK_GROUP_HUB_BOOTSTRAP: tuple[str, ...] = (
    "hub_auth",
    "connect_x",
)

# 2) subnets.testnet.konnex.world/quest — только после bootstrap
TASK_GROUP_TESTNET: tuple[str, ...] = (
    "faucet_simple",
    "verify_wallet",
    "quest_faucet",
    "drone",
    "alpha_bought",
)

# 3) Остальные Hub-квесты (можно shuffle) — без nucleus / join-discord / arc
TASK_GROUP_HUB_REST: tuple[str, ...] = (
    "hub_checkin",
    "connect_discord",
    "hub_follow_x",
    "hub_ethra_collab",
    "hub_points",
)

TASK_GROUP_HUB_FOLLOW_ONLY: tuple[str, ...] = (
    "hub_auth",
    "connect_x",
    "hub_checkin",
    "hub_follow_x",
    "hub_points",
)


@dataclass
class FarmConfig:
    shuffle_wallets: bool = SHUFFLE_WALLETS
    shuffle_hub_tasks: bool = SHUFFLE_HUB_TASKS
    shuffle_testnet_tasks: bool = SHUFFLE_TESTNET_TASKS
    delay_between_wallets: tuple[float, float] = DELAY_BETWEEN_WALLETS
    delay_between_tasks: tuple[float, float] = DELAY_BETWEEN_TASKS
    delay_testnet_steps: tuple[float, float] = DELAY_TESTNET_STEPS
    connect_x: bool = CONNECT_X
    discord_join: bool = DISCORD_JOIN
    discord_safe: bool = DISCORD_SAFE
    no_discord: bool = NO_DISCORD
    hub_follow_x_only: bool = HUB_FOLLOW_X_ONLY
    follow_arc_enabled: bool = FOLLOW_ARC_ENABLED
    tasks: dict[str, bool] = field(default_factory=lambda: dict(TASKS))

    def task_enabled(self, name: str) -> bool:
        return bool(self.tasks.get(name, False))

    def build_task_sequence(self) -> list[str]:
        """Список имён тасков: Hub SIWE → Connect X → testnet quest → Hub rest."""
        if self.hub_follow_x_only:
            groups = (TASK_GROUP_HUB_FOLLOW_ONLY,)
        else:
            groups = (
                TASK_GROUP_HUB_BOOTSTRAP,
                TASK_GROUP_TESTNET,
                TASK_GROUP_HUB_REST,
            )

        sequence: list[str] = []
        for group in groups:
            enabled = [t for t in group if self.task_enabled(t)]
            if not enabled:
                continue
            if group is TASK_GROUP_HUB_BOOTSTRAP:
                pass  # hub_auth → connect_x строго по порядку
            elif group is TASK_GROUP_TESTNET and self.shuffle_testnet_tasks:
                random.shuffle(enabled)
            elif group is TASK_GROUP_HUB_REST and self.shuffle_hub_tasks:
                random.shuffle(enabled)
            sequence.extend(enabled)
        return sequence

    def sleep_between_tasks(self, label: str, *, testnet: bool = False) -> None:
        lo, hi = self.delay_testnet_steps if testnet else self.delay_between_tasks
        delay = random.uniform(lo, hi)
        if label:
            print(f"  [warn] Пауза {delay:.1f}s перед {label}", flush=True)
        time.sleep(delay)

    def sleep_between_wallets(self) -> None:
        lo, hi = self.delay_between_wallets
        delay = random.uniform(lo, hi)
        print(f"\n--- пауза {delay:.1f}s между аккаунтами ---", flush=True)
        time.sleep(delay)


def load_config() -> FarmConfig:
    """Загрузить настройки из констант этого файла."""
    return FarmConfig(
        shuffle_wallets=SHUFFLE_WALLETS,
        shuffle_hub_tasks=SHUFFLE_HUB_TASKS,
        shuffle_testnet_tasks=SHUFFLE_TESTNET_TASKS,
        delay_between_wallets=DELAY_BETWEEN_WALLETS,
        delay_between_tasks=DELAY_BETWEEN_TASKS,
        delay_testnet_steps=DELAY_TESTNET_STEPS,
        connect_x=CONNECT_X,
        discord_join=DISCORD_JOIN,
        discord_safe=DISCORD_SAFE,
        no_discord=NO_DISCORD,
        hub_follow_x_only=HUB_FOLLOW_X_ONLY,
        follow_arc_enabled=FOLLOW_ARC_ENABLED,
        tasks=dict(TASKS),
    )


def apply_menu_overrides(cfg: FarmConfig, mode_key: str) -> FarmConfig:
    """Переопределения из интерактивного меню (не меняет config.py на диске)."""
    if mode_key == "full":
        cfg.discord_join = True
        cfg.discord_safe = False
        cfg.no_discord = False
    elif mode_key == "discord_full":
        cfg.discord_join = True
        cfg.discord_safe = False
        cfg.no_discord = False
    elif mode_key == "hub_follow_x":
        cfg.hub_follow_x_only = True
        cfg.no_discord = True
    elif mode_key == "discord_connect":
        cfg.discord_join = False
        cfg.discord_safe = True
        cfg.no_discord = False
    elif mode_key == "discord_safe":
        cfg.discord_join = False
        cfg.discord_safe = True
    elif mode_key == "no_discord":
        cfg.no_discord = True
    elif mode_key == "no_connect_x":
        cfg.connect_x = False
    return cfg


def shuffle_account_rows(accounts: list[Any], *, enabled: bool = True) -> list[Any]:
    """
    Перемешать аккаунты целиком (sqlite3.Row / dict).
    proxy + twitter + discord остаются на своём account id.
    """
    rows = list(accounts)
    if enabled and len(rows) > 1:
        random.shuffle(rows)
    return rows


def summarize_config(cfg: FarmConfig) -> str:
    on = [k for k, v in cfg.tasks.items() if v]
    lines = [
        f"shuffle_wallets={cfg.shuffle_wallets}  shuffle_hub_tasks={cfg.shuffle_hub_tasks}",
        f"задержки: кошельки {cfg.delay_between_wallets}s, таски {cfg.delay_between_tasks}s",
        f"таски ({len(on)}): {', '.join(on[:8])}{'…' if len(on) > 8 else ''}",
    ]
    if cfg.hub_follow_x_only:
        lines.append("режим: hub_follow_x_only")
    if cfg.no_discord:
        lines.append("discord: выкл")
    return "\n".join(lines)
