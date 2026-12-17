"""Konnex HAR farmer: python main.py — интерактивное меню; CLI-флаги опциональны."""
from __future__ import annotations

import argparse
import os
import random
import sys
import tempfile
import time
from pathlib import Path

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass

from config import (
    FarmConfig,
    apply_menu_overrides,
    load_config,
    shuffle_account_rows,
    summarize_config,
)
from db import Database
from parser import KonnexHARParser
from worker import KonnexWorker


class SingleInstanceLock:
    """Prevents opening multiple app windows simultaneously."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._fh = None

    def acquire(self) -> bool:
        lock_path = os.path.join(tempfile.gettempdir(), f"{self.name}.lock")
        self._fh = open(lock_path, "a+", encoding="utf-8")
        try:
            import msvcrt

            msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
            self._fh.seek(0)
            self._fh.truncate(0)
            self._fh.write(str(os.getpid()))
            self._fh.flush()
            return True
        except OSError:
            return False

    def release(self) -> None:
        if not self._fh:
            return
        try:
            import msvcrt

            self._fh.seek(0)
            msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        self._fh.close()
        self._fh = None


def ensure_api_templates(db: Database) -> dict:
    parser = KonnexHARParser()
    builtin, chain_defaults, hub_defaults = parser.builtin_templates()

    def merge_builtin(spec: dict) -> dict:
        if not spec:
            spec = {}
        chain = dict(chain_defaults)
        chain.update(spec.get("_chain") or {})
        hub = dict(hub_defaults)
        hub.update(spec.get("_hub") or {})
        out = dict(builtin)
        out.update({k: v for k, v in spec.items() if not k.startswith("_")})
        for key in ("quest_drone_poll", "quest_drone_recordings_poll"):
            if key in builtin and key not in out:
                out[key] = builtin[key]
        out["_chain"] = chain
        out["_hub"] = hub
        out["_meta"] = {**(builtin.get("_meta") or {}), **(spec.get("_meta") or {})}
        return out

    if db.has_api_templates():
        return merge_builtin(db.get_api_templates())
    if db.restore_api_templates_from_last_har_session():
        return merge_builtin(db.get_api_templates())
    templates = merge_builtin({})
    db.save_api_templates(templates)
    return db.get_api_templates()


def run_cli(
    import_data: bool,
    connect_x: bool,
    account_ids: list[int] | None,
    *,
    farm_config: FarmConfig | None = None,
    mode_key: str | None = None,
    hub_follow_x_only: bool = False,
    discord_safe: bool = True,
    discord_connect_only: bool = False,
    discord_join: bool = True,
    no_discord: bool = False,
    validate_twitter: bool = True,
    generate_missing_eth: bool = False,
) -> int:
    db = Database()
    if import_data:
        report = db.import_from_data_files(
            require_proxy=True,
            validate_twitter=validate_twitter,
            generate_missing_eth=generate_missing_eth,
        )
        _print_import_report(report)

    api_spec = ensure_api_templates(db)

    accounts = db.list_accounts()
    if account_ids:
        wanted = set(account_ids)
        accounts = [a for a in accounts if int(a["id"]) in wanted]
    if not accounts:
        if ensure_database_from_data():
            accounts = db.list_accounts()
            if account_ids:
                wanted = set(account_ids)
                accounts = [a for a in accounts if int(a["id"]) in wanted]
        if not accounts:
            print(
                "Нет аккаунтов в БД. Заполните data/*.txt → python main.py → "
                "пункт 8 (генерация БД)"
            )
            return 1

    selected_ids = [int(a["id"]) for a in accounts]
    proxy_errors = db.validate_accounts_have_proxy(selected_ids)
    if proxy_errors:
        print("Найдены проблемы с прокси (режим 1:1):")
        for err in proxy_errors:
            print(" -", err)
        return 2

    cfg = farm_config or load_config()
    if mode_key:
        cfg = apply_menu_overrides(cfg, mode_key)
    cfg.connect_x = connect_x
    cfg.hub_follow_x_only = hub_follow_x_only or cfg.hub_follow_x_only
    cfg.discord_safe = discord_safe
    cfg.discord_join = discord_join
    cfg.no_discord = no_discord

    missing_tw = sum(1 for a in accounts if not (a["twitter_token"] or "").strip())
    if missing_tw:
        from loader import sync_twitter_tokens_from_data

        ids_for_sync = [int(a["id"]) for a in accounts]
        tw_upd, tw_skip = sync_twitter_tokens_from_data(
            db, account_ids=ids_for_sync, overwrite=True
        )
        if tw_upd:
            print(
                f"Twitter: подтянуто из data/twitter.txt → {tw_upd} аккаунтов "
                f"(без X API проверки)"
            )
            accounts = db.list_accounts()
            if account_ids:
                wanted = set(account_ids)
                accounts = [a for a in accounts if int(a["id"]) in wanted]
        elif missing_tw:
            print(
                f"Внимание: у {missing_tw} аккаунтов нет twitter_token в БД "
                f"(строк twitter.txt: проверьте data/ или меню 7–8 import)"
            )

    accounts = shuffle_account_rows(accounts, enabled=cfg.shuffle_wallets)
    print("config.py:\n" + summarize_config(cfg))

    if hub_follow_x_only:
        print("Режим: Hub SIWE + Follow Arc + Follow X (без testnet-квестов)")
    elif not no_discord:
        if discord_connect_only and not discord_join:
            print("Discord: OAuth Connect Hub (без join)")
        else:
            parts = ["Connect Hub (discord.txt)"]
            if discord_join:
                parts.append("join nucleuscodes+konnex (2captcha)")
            print("Discord: " + ", ".join(parts))

    total_points = 0
    ok_count = 0
    for idx, acc in enumerate(accounts):
        if idx > 0:
            lo, hi = cfg.delay_between_wallets
            delay = random.uniform(lo, hi)
            print(f"\n--- пауза {delay:.1f}s между аккаунтами ---")
            time.sleep(delay)

        acc_id = int(acc["id"])
        print(f"\n==> #{acc_id} {acc['evm_address']}")
        try:
            worker = KonnexWorker(
                acc,
                api_spec,
                db,
                log=lambda m, l: print(f"  [{l}] {m}"),
                discord_safe=cfg.discord_safe,
                discord_connect_only=discord_connect_only,
                discord_join=cfg.discord_join,
                no_discord=cfg.no_discord,
            )
            if cfg.hub_follow_x_only:
                stats = worker.perform_hub_follow_x_only(farm_config=cfg)
            else:
                stats = worker.perform_weekly_quests(farm_config=cfg)
            pts = int(stats.get("points_delta", 0) or 0)
            total_points += pts
            ok_count += 1
            print(f"  [ok] done, points={pts}")
        except Exception as exc:  # noqa: BLE001
            db.add_log(acc_id, "farm", "error", error=str(exc))
            print(f"  [error] {exc}")
            if "ProxyResolve" in type(exc).__name__ or "resolve proxy" in str(exc).lower():
                print("  Подсказка: python main.py → импорт (7) и проверка прокси (10)")
            err_low = str(exc).lower()
            if "407" in err_low or "invalid credentials" in err_low:
                print(
                    "  Прокси 407: обновите login:pass@host:port в data/proxies.txt "
                    "и импорт data (меню 7)"
                )
            elif "curl: (7)" in err_low or "could not connect" in err_low:
                print(
                    "  Прокси: нет соединения с сервером — свежая строка из панели, "
                    "для ProxyShard не отключайте hostname (исправлено в коде)."
                )
            elif "ProxyAuth" in type(exc).__name__:
                print(
                    "  Прокси: обновите data/proxies.txt и импорт (меню 7)"
                )
            print("  python main.py → проверка прокси (10)")

    print(f"\nИтог: {total_points} points, success {ok_count}/{len(accounts)}")
    return 0 if ok_count else 3


def run_gui() -> None:
    from gui import KonnexGUI

    if not lock.acquire():
        print("Konnex HAR Farmer уже запущен. Второе окно не будет открыто.")
        return
    try:
        app = KonnexGUI()
        app.run()
    finally:
        lock.release()


def run_test_proxy(account_ids: list[int] | None = None) -> int:
    from proxy_utils import (
        check_proxy_dns,
        fetch_public_ip,
        format_proxy_resolve_hint,
        probe_proxy_endpoint,
    )

    db = Database()
    accounts = db.list_accounts()
    if account_ids:
        wanted = set(account_ids)
        accounts = [a for a in accounts if int(a["id"]) in wanted]
    if not accounts:
        print("Нет аккаунтов в БД")
        return 1
    pub = fetch_public_ip()
    if pub:
        print(f"Ваш публичный IP (для Whitelist в панели прокси, если нужен): {pub}")
    for acc in accounts:
        proxy = acc["proxy_url"] or ""
        host_part = proxy.split("@")[-1] if "@" in proxy else proxy
        print(f"\n#{acc['id']} proxy host → {host_part[:80]}")
        if "resident.proxyshard.com" in proxy and "relay-eu" in (
            Path("data/proxies.txt").read_text(encoding="utf-8")
            if Path("data/proxies.txt").is_file()
            else ""
        ):
            print(
                "  Подсказка: в proxies.txt relay-eu, в БД resident — "
                "сначала импорт data (пункт меню 7)"
            )
        ok_dns, dns_msg = check_proxy_dns(proxy)
        print(f"  DNS: {'OK' if ok_dns else dns_msg}")
        if not ok_dns:
            print(f"  {format_proxy_resolve_hint(proxy)}")
            continue
        ep, detail = probe_proxy_endpoint(proxy)
        if ep:
            mode = "whitelist" if ep.auth is None else "login/password"
            print(f"  HTTP: OK ({mode}) — {detail[:100]}")
        else:
            print(f"  HTTP: FAIL — {detail}")
    return 0


def run_filter_twitter() -> int:
    from loader import filter_working_twitter_file

    def _filter_log(msg: str, level: str) -> None:
        print(f"  [{level}] {msg}")

    report = filter_working_twitter_file(log=_filter_log)
    print(report.summary())
    return 0 if report.kept else 2


def run_import_har(har_path: Path) -> int:
    if not har_path.is_file():
        print(f"HAR не найден: {har_path}")
        return 1
    db = Database()
    parser = KonnexHARParser()
    spec = parser.build_api_spec_from_har(har_path)
    db.save_api_templates(spec)
    db.save_har_session(str(har_path.resolve()), spec)
    chain = spec.get("_chain", {})
    keys = [
        "sample_task_description_hash",
        "sample_drone_params",
        "alpha_hotkey",
        "alpha_amount_rao",
        "drone_recording_prompt",
    ]
    print(f"Импортировано из {har_path.name}: {len(spec) - 2} шаблонов")
    for k in keys:
        if chain.get(k):
            print(f"  _chain.{k}: {str(chain[k])[:80]}")
    return 0


def _print_import_report(report) -> None:
    print(report.summary())
    for w in report.warnings[:12]:
        print("WARN:", w)
    for e in report.errors[:12]:
        print("ERR:", e)


def run_import_data(*, validate_twitter: bool = True) -> int:
    db = Database()
    report = db.import_from_data_files(
        require_proxy=True,
        validate_twitter=validate_twitter,
        generate_missing_eth=False,
    )
    _print_import_report(report)
    return 0 if not report.errors else 1


def run_build_database(*, validate_twitter: bool = False) -> int:
    from loader import preview_data_row_counts

    db = Database()
    counts = preview_data_row_counts()
    print(
        "data/: "
        f"eth={counts.get('eth', 0)}  "
        f"proxy={counts.get('proxies', 0)}  "
        f"twitter={counts.get('twitter', 0)}  "
        f"discord={counts.get('discord', 0)}  "
        f"polkadot={counts.get('polkadot', 0)}"
    )
    planned = counts.get("accounts_planned", 0)
    print(f"→ планируется аккаунтов: {planned} (строка N = один аккаунт 1:1)")
    print("  (twitter/discord из data/ подтянутся на аккаунты по номеру строки)")
    if planned == 0:
        print("Нет данных в data/ — заполните proxies.txt и twitter/discord")
        return 1
    if validate_twitter and planned > 20:
        print(
            f"⚠ Проверка {planned} twitter займёт ~{max(2, planned // 20)}–"
            f"{max(5, planned // 8)} мин. Для быстрой сборки ответьте N в меню."
        )
    report = db.build_from_data_files(
        validate_twitter=validate_twitter,
        progress_log=lambda m: print(m, flush=True),
    )
    _print_import_report(report)
    return 0 if report.created or report.updated else (1 if report.errors else 0)


def ensure_database_from_data() -> bool:
    """Если БД пуста, но data/ заполнен — собрать аккаунты автоматически."""
    db = Database()
    if db.account_count() > 0:
        return False
    from loader import preview_data_row_counts

    counts = preview_data_row_counts()
    if not counts.get("proxies") or counts.get("accounts_planned", 0) == 0:
        return False
    print("\nБД пуста — автоматическая сборка из data/…")
    run_build_database(validate_twitter=False)
    return db.account_count() > 0


MENU_MODES: list[tuple[str, str]] = [
    ("full", "Полный фарм (testnet + Hub + Connect X + Discord join)"),
    ("discord_full", "Discord full (OAuth + join nucleuscodes/konnex + клейм)"),
    ("hub_follow_x", "Только Hub: Follow Arc + Follow X"),
    ("discord_connect", "Discord Connect Hub (OAuth, без join)"),
    ("discord_safe", "Discord safe (только Hub /complete)"),
    ("no_discord", "Фарм без Discord"),
    ("no_connect_x", "Фарм без Connect X"),
    ("build_db", "Сгенерировать/обновить БД из data/ (EVM+proxy+twitter+discord)"),
    ("import", "Импорт data/*.txt (только готовые EVM, без генерации)"),
    ("filter_twitter", "Фильтр twitter.txt (оставить рабочие)"),
    ("test_proxy", "Проверка прокси"),
    ("import_har", "Импорт HAR"),
    ("gui", "Графический интерфейс (GUI)"),
]


def _prompt_accounts(db: Database) -> list[int] | None:
    accounts = db.list_accounts()
    if not accounts:
        return None
    print("\nАккаунты в БД:")
    for a in accounts:
        tw = "X" if a["twitter_token"] else "—"
        dc = "DC" if a["discord_token"] else "—"
        print(f"  #{a['id']} {a['evm_address'][:10]}…  twitter:{tw}  discord:{dc}")
    raw = input("\nID аккаунтов (Enter = все, например 1 или 1,2): ").strip()
    if not raw:
        return None
    ids: list[int] = []
    for part in raw.replace(";", ",").split(","):
        part = part.strip()
        if part.isdigit():
            ids.append(int(part))
    return ids or None


def _prompt_yes_no(question: str, *, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    raw = input(f"{question} [{hint}]: ").strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "д", "да", "1")


def _resolve_farm_config(mode_key: str) -> dict:
    """Параметры run_cli из ключа режима меню (импорт + discord_connect_only)."""
    cfg = {
        "import_data": False,
        "connect_x": True,
        "hub_follow_x_only": False,
        "discord_safe": True,
        "discord_connect_only": False,
        "discord_join": True,
        "no_discord": False,
        "validate_twitter": True,
        "generate_missing_eth": False,
        "mode_key": mode_key,
    }
    farm = apply_menu_overrides(load_config(), mode_key)
    cfg["connect_x"] = farm.connect_x
    cfg["hub_follow_x_only"] = farm.hub_follow_x_only
    cfg["discord_safe"] = farm.discord_safe
    cfg["discord_join"] = farm.discord_join
    cfg["no_discord"] = farm.no_discord
    if mode_key == "discord_connect":
        cfg["discord_connect_only"] = True
    return cfg


def run_interactive_menu() -> int:
    ensure_database_from_data()
    print("=" * 52)
    print("  Konnex Farmer — выберите режим")
    print("=" * 52)
    for i, (_key, label) in enumerate(MENU_MODES, start=1):
        print(f"  {i:2}) {label}")
    print(f"   0) Выход")
    print()

    choice = input("Номер режима: ").strip()
    if choice in ("0", "q", "exit", "выход"):
        return 0
    if not choice.isdigit() or not (1 <= int(choice) <= len(MENU_MODES)):
        print("Неверный выбор")
        return 1

    mode_key, mode_label = MENU_MODES[int(choice) - 1]
    print(f"\n→ {mode_label}")

    db = Database()

    if mode_key == "build_db":
        from loader import preview_data_row_counts

        planned = preview_data_row_counts().get("accounts_planned", 0)
        if planned > 20:
            print(
                f"Совет: для {planned} аккаунтов twitter лучше проверить отдельно "
                f"(пункт 10) или при фарме — сборка БД быстрее без проверки."
            )
        validate = _prompt_yes_no(
            "Проверять twitter через X API при сборке? (150 строк ≈ 10+ мин)",
            default=False,
        )
        return run_build_database(validate_twitter=validate)

    if mode_key == "import":
        validate = _prompt_yes_no("Проверять twitter через X API?", default=False)
        return run_import_data(validate_twitter=validate)

    if mode_key == "filter_twitter":
        return run_filter_twitter()

    if mode_key == "import_har":
        default_har = Path("subnets.testnet.konnex.world228.har")
        hint = str(default_har) if default_har.is_file() else "path\\to\\file.har"
        raw = input(f"Путь к HAR [{hint}]: ").strip().strip('"')
        path = Path(raw) if raw else default_har
        return run_import_har(path)

    if mode_key == "gui":
        global lock
        lock = SingleInstanceLock("konnex_har_farmer")
        run_gui()
        return 0

    account_ids = _prompt_accounts(db)

    if mode_key == "test_proxy":
        return run_test_proxy(account_ids)

    farm_cfg = _resolve_farm_config(mode_key)
    if _prompt_yes_no(
        "Обновить БД из data/ перед запуском? (генерация EVM при нехватке)",
        default=False,
    ):
        farm_cfg["import_data"] = True
        farm_cfg["generate_missing_eth"] = True
        if _prompt_yes_no("Проверять twitter при импорте?", default=False):
            farm_cfg["validate_twitter"] = True
        else:
            farm_cfg["validate_twitter"] = False

    return run_cli(
        import_data=farm_cfg["import_data"],
        connect_x=farm_cfg["connect_x"],
        account_ids=account_ids,
        mode_key=farm_cfg.get("mode_key"),
        hub_follow_x_only=farm_cfg["hub_follow_x_only"],
        discord_safe=farm_cfg["discord_safe"],
        discord_connect_only=farm_cfg["discord_connect_only"],
        discord_join=farm_cfg["discord_join"],
        no_discord=farm_cfg["no_discord"],
        validate_twitter=farm_cfg["validate_twitter"],
        generate_missing_eth=farm_cfg.get("generate_missing_eth", False),
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Konnex farmer")
    ap.add_argument("--gui", action="store_true", help="Запуск GUI (по умолчанию CLI)")
    ap.add_argument(
        "--import-data",
        action="store_true",
        help="Импортировать d:\\Konnex\\data\\*.txt перед запуском",
    )
    ap.add_argument(
        "--no-connect-x",
        action="store_true",
        help="Отключить шаг Connect X",
    )
    ap.add_argument(
        "--hub-follow-x",
        action="store_true",
        help="Только Hub: SIWE + Follow Arc + Follow X (X уже привязан вручную)",
    )
    ap.add_argument(
        "--discord-connect",
        action="store_true",
        help="Привязать Discord к Hub (OAuth), без join/2captcha — рекомендуется с новым token",
    )
    ap.add_argument(
        "--discord-join",
        action="store_true",
        help="Вступление в Discord-серверы (по умолчанию включено при discord.txt + 2captcha)",
    )
    ap.add_argument(
        "--no-discord-join",
        action="store_true",
        help="Только Hub /complete, без POST /invites",
    )
    ap.add_argument(
        "--discord-full",
        action="store_true",
        help="OAuth + join + API (то же что --discord-join, без safe)",
    )
    ap.add_argument(
        "--no-discord",
        action="store_true",
        help="Не выполнять Hub Discord квесты и Connect Discord",
    )
    ap.add_argument(
        "--accounts",
        type=str,
        default="",
        help="Список id аккаунтов через запятую, например: 1,2,5",
    )
    ap.add_argument(
        "--test-proxy",
        action="store_true",
        help="Проверить DNS и HTTP прокси для аккаунта #1 (или --accounts)",
    )
    ap.add_argument(
        "--filter-twitter",
        action="store_true",
        help="Проверить data/twitter.txt и перезаписать только рабочие токены",
    )
    ap.add_argument(
        "--no-validate-twitter",
        action="store_true",
        help="При --import-data не проверять twitter через X API",
    )
    ap.add_argument(
        "--generate-db",
        action="store_true",
        help="Собрать БД из data/ с генерацией EVM (или --import-data --generate-db)",
    )
    ap.add_argument(
        "--import-har",
        type=str,
        default="",
        metavar="PATH",
        help="Импорт API-шаблонов из HAR (например subnets.testnet.konnex.world228.har)",
    )
    # Без аргументов — интерактивное меню (без CLI-флагов)
    if len(sys.argv) <= 1:
        raise SystemExit(run_interactive_menu())

    args = ap.parse_args()

    if args.filter_twitter:
        raise SystemExit(run_filter_twitter())

    if args.test_proxy:
        ids = [int(x.strip()) for x in args.accounts.split(",") if x.strip().isdigit()]
        raise SystemExit(run_test_proxy(ids or None))

    if args.import_har:
        raise SystemExit(run_import_har(Path(args.import_har)))

    if args.gui:
        global lock
        lock = SingleInstanceLock("konnex_har_farmer")
        run_gui()
        return

    if args.generate_db and not (
        args.import_data
        or args.hub_follow_x
        or args.discord_full
        or args.discord_connect
        or args.no_discord
        or args.no_connect_x
        or args.accounts
        or args.discord_join
        or args.no_discord_join
    ):
        raise SystemExit(
            run_build_database(validate_twitter=not args.no_validate_twitter)
        )

    ids = [int(x.strip()) for x in args.accounts.split(",") if x.strip().isdigit()]
    discord_full = args.discord_full
    discord_connect = args.discord_connect and not discord_full
    discord_join = not args.no_discord_join
    if args.discord_join or discord_full:
        discord_join = True
    discord_safe = not discord_full and not discord_join
    code = run_cli(
        import_data=args.import_data or args.generate_db,
        connect_x=not args.no_connect_x,
        account_ids=ids or None,
        hub_follow_x_only=args.hub_follow_x,
        discord_safe=discord_safe,
        discord_connect_only=discord_connect,
        discord_join=discord_join,
        no_discord=args.no_discord or args.hub_follow_x,
        validate_twitter=not args.no_validate_twitter,
        generate_missing_eth=getattr(args, "generate_db", False),
    )
    raise SystemExit(code)


if __name__ == "__main__":
    main()
