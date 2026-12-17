"""Tkinter GUI for Konnex HAR farmer."""
from __future__ import annotations

import json
import queue
import random
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import scrolledtext, ttk
from typing import Any

from config import load_config
from db import Database, ProxyAlreadyAssignedError, utc_now
from parser import KonnexHARParser
from worker import KonnexWorker, test_proxy


class KonnexGUI:
    def __init__(self) -> None:
        self.db = Database()
        self.parser = KonnexHARParser()
        self.root = tk.Tk()
        self.root.title("Konnex HAR Farmer")
        self.root.geometry("1100x720")
        self.root.minsize(900, 600)

        self.log_queue: queue.Queue[tuple[str, str]] = queue.Queue()
        self.farm_thread: threading.Thread | None = None
        self.farm_stop = threading.Event()
        self.farm_pause = threading.Event()
        self.account_vars: dict[int, tk.BooleanVar] = {}

        self._build_ui()
        self.root.after(200, self._drain_log_queue)
        self.root.after(300, self._ensure_har_loaded)

    def _build_ui(self) -> None:
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        self.tab_har = ttk.Frame(self.notebook)
        self.tab_accounts = ttk.Frame(self.notebook)
        self.tab_farm = ttk.Frame(self.notebook)
        self.tab_logs = ttk.Frame(self.notebook)
        self.tab_proxy = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_har, text="📁 HAR Analyzer")
        self.notebook.add(self.tab_accounts, text="👥 Аккаунты")
        self.notebook.add(self.tab_farm, text="⚡ Запуск фарминга")
        self.notebook.add(self.tab_logs, text="📊 Логи")
        self.notebook.add(self.tab_proxy, text="🔧 Прокси")

        self._build_har_tab()
        self._build_accounts_tab()
        self._build_farm_tab()
        self._build_logs_tab()
        self._build_proxy_tab()

        self.status_var = tk.StringVar(value="Готово")
        ttk.Label(self.root, textvariable=self.status_var, anchor=tk.W).pack(fill=tk.X, padx=8, pady=(0, 6))

    def _notify(self, msg: str, level: str = "ok") -> None:
        self.status_var.set(msg)
        if hasattr(self, "farm_log"):
            self._farm_log(msg, level)

    # --- HAR ---
    def _build_har_tab(self) -> None:
        top = ttk.Frame(self.tab_har)
        top.pack(fill=tk.X, pady=4)
        ttk.Button(top, text="Обновить HAR из дефолтных путей", command=self._load_har).pack(side=tk.LEFT, padx=4)
        ttk.Button(top, text="Сгенерировать код", command=self._show_code_preview).pack(side=tk.LEFT, padx=4)

        self.har_summary = scrolledtext.ScrolledText(self.tab_har, height=12, font=("Consolas", 10))
        self.har_summary.pack(fill=tk.BOTH, expand=True, pady=4)

        cols = ("enabled", "name", "method", "url")
        self.har_tree = ttk.Treeview(self.tab_har, columns=cols, show="headings", height=10)
        for c, w in zip(cols, (60, 180, 60, 500)):
            self.har_tree.heading(c, text=c)
            self.har_tree.column(c, width=w)
        self.har_tree.pack(fill=tk.BOTH, expand=True)
        self._refresh_har_tree()

    def _load_har(self) -> None:
        paths = self._discover_har_candidates()
        if not paths:
            self._notify("HAR файлы не найдены в дефолтных путях", "warn")
            return
        report = self.parser.parse_many([str(p) for p in paths])
        templates = report.templates
        templates["_chain"] = report.chain_constants
        templates["_hub"] = report.hub_constants
        self.db.save_api_templates(templates)
        for p in paths:
            self.db.save_har_session(str(p), templates)
        self.db.set_setting("default_har_paths", ";".join(str(p) for p in paths))
        self.har_summary.delete("1.0", tk.END)
        self.har_summary.insert(tk.END, self.parser.format_gui_summary(report))
        self._refresh_har_tree()
        self._notify(
            f"HAR обновлён ({len(paths)} файлов): {max(0, len(templates)-2)} API шаблонов",
            "ok",
        )

    def _refresh_har_tree(self) -> None:
        for i in self.har_tree.get_children():
            self.har_tree.delete(i)
        with self.db.connection() as conn:
            rows = conn.execute("SELECT name, enabled, spec_json FROM api_templates").fetchall()
        for row in rows:
            if row["name"].startswith("_"):
                continue
            spec = json.loads(row["spec_json"])
            self.har_tree.insert(
                "",
                tk.END,
                iid=row["name"],
                values=(
                    "✓" if row["enabled"] else " ",
                    row["name"],
                    spec.get("method", ""),
                    spec.get("url") or spec.get("url_pattern", ""),
                ),
            )

    def _show_code_preview(self) -> None:
        templates = self.db.get_api_templates()
        from parser import ParseReport

        report = ParseReport(templates=templates)
        text = self.parser.generate_worker_code_preview(report)
        win = tk.Toplevel(self.root)
        win.title("Код API")
        st = scrolledtext.ScrolledText(win, font=("Consolas", 10))
        st.pack(fill=tk.BOTH, expand=True)
        st.insert(tk.END, text)

    def _ensure_har_loaded(self) -> None:
        if self.db.has_api_templates():
            self._notify("API шаблоны загружены из БД", "ok")
            return
        restored = self.db.restore_api_templates_from_last_har_session()
        if restored:
            self._refresh_har_tree()
            self._notify("API шаблоны восстановлены из последней HAR сессии в БД", "ok")
            return
        auto_loaded = self._autoload_har_from_default_locations()
        if auto_loaded:
            return
        templates, chain, hub = self.parser.builtin_templates()
        templates["_chain"] = chain
        templates["_hub"] = hub
        self.db.save_api_templates(templates)
        self._refresh_har_tree()
        self._notify("HAR не найден: применены встроенные шаблоны запросов", "warn")

    def _discover_har_candidates(self) -> list[Path]:
        candidates: list[Path] = []
        configured = self.db.get_setting("default_har_paths")
        if configured:
            for raw in configured.split(";"):
                p = Path(raw.strip())
                if p.is_file() and p.suffix.lower() == ".har":
                    candidates.append(p)
        workspace = Path(__file__).resolve().parent
        for p in workspace.glob("*.har"):
            candidates.append(p)
        downloads = Path.home() / "Downloads"
        if downloads.is_dir():
            for name in (
                "x.comconnect.har",
                "hub.konnex.worldconnectethwallets.har",
                "subnets.testnet.konnex.quest.har",
                "subnets.testnet.konnex.worldfaucet.har",
                "subnets.testnet.konnex.world228.har",
            ):
                p = downloads / name
                if p.is_file():
                    candidates.append(p)
            for p in downloads.glob("*konnex*.har"):
                if p.is_file():
                    candidates.append(p)
        unique: list[Path] = []
        seen: set[str] = set()
        for p in candidates:
            key = str(p.resolve())
            if key in seen:
                continue
            seen.add(key)
            unique.append(p)
        return unique

    def _autoload_har_from_default_locations(self) -> bool:
        """Без модальных окон: автоматически ищет HAR и грузит шаблоны в БД."""
        unique = self._discover_har_candidates()
        if not unique:
            return False
        try:
            report = self.parser.parse_many([str(p) for p in unique])
            templates = report.templates
            templates["_chain"] = report.chain_constants
            templates["_hub"] = report.hub_constants
            self.db.save_api_templates(templates)
            for p in unique:
                self.db.save_har_session(str(p), templates)
            self.db.set_setting("default_har_paths", ";".join(str(p) for p in unique))
            self.har_summary.delete("1.0", tk.END)
            self.har_summary.insert(tk.END, self.parser.format_gui_summary(report))
            self._refresh_har_tree()
            self._notify(
                f"HAR авто-загружен из {len(unique)} файл(ов), шаблоны сохранены в БД",
                "ok",
            )
            return True
        except Exception as exc:  # noqa: BLE001
            self._notify(f"Автозагрузка HAR не удалась: {exc}", "warn")
            return False

    # --- Accounts ---
    def _build_accounts_tab(self) -> None:
        btns = ttk.Frame(self.tab_accounts)
        btns.pack(fill=tk.X)
        ttk.Button(btns, text="Добавить", command=self._add_account_dialog).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="Удалить", command=self._delete_selected_account).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="Импорт CSV", command=self._import_csv).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="Импорт data/*.txt", command=self._import_data_txt).pack(side=tk.LEFT, padx=2)
        ttk.Button(btns, text="Обновить", command=self._refresh_accounts).pack(side=tk.LEFT, padx=2)

        cols = ("id", "evm", "substrate", "proxy", "twitter", "discord", "tls", "status", "points")
        self.acc_tree = ttk.Treeview(self.tab_accounts, columns=cols, show="headings")
        for c, t, w in zip(
            cols,
            ("ID", "EVM", "Substrate", "Прокси #", "X", "DC", "TLS", "Статус", "Поинты"),
            (40, 120, 120, 100, 35, 35, 70, 50, 50),
        ):
            self.acc_tree.heading(c, text=t)
            self.acc_tree.column(c, width=w)
        self.acc_tree.pack(fill=tk.BOTH, expand=True, pady=4)
        self._refresh_accounts()

    def _refresh_accounts(self) -> None:
        for i in self.acc_tree.get_children():
            self.acc_tree.delete(i)
        self.account_vars.clear()
        for acc in self.db.list_accounts():
            proxy = acc["proxy_resolved_url"] or acc["proxy_url"] or ""
            proxy_label = f"#{acc['proxy_id']} {proxy[:28]}…" if acc["proxy_id"] else "— нет 1:1 —"
            if acc["x_connected_at"]:
                tw = "✓"
            elif acc["twitter_token"] or acc["twitter_username"]:
                tw = "○"
            else:
                tw = "—"
            dc = "✓" if acc["discord_token"] or acc["discord_username"] else "—"
            self.acc_tree.insert(
                "",
                tk.END,
                iid=str(acc["id"]),
                values=(
                    acc["id"],
                    acc["evm_address"],
                    acc["substrate_address"] or "—",
                    proxy_label,
                    tw,
                    dc,
                    acc["impersonate"] or "—",
                    acc["status"],
                    acc["points_balance"] or 0,
                ),
            )
            self.account_vars[acc["id"]] = tk.BooleanVar(value=True)

    def _add_account_dialog(self) -> None:
        d = tk.Toplevel(self.root)
        d.title("Новый аккаунт")
        fields = [
            ("evm_address", "EVM address"),
            ("evm_private_key", "EVM private key"),
            ("substrate_seed", "Substrate seed (mnemonic)"),
            ("proxy_url", "Proxy (обязательно, 1:1) http://user:pass@ip:port"),
        ]
        entries: dict[str, tk.Entry] = {}
        for i, (key, label) in enumerate(fields):
            ttk.Label(d, text=label).grid(row=i, column=0, sticky=tk.W, padx=4, pady=2)
            e = ttk.Entry(d, width=60, show="*" if "key" in key or "seed" in key else "")
            e.grid(row=i, column=1, padx=4, pady=2)
            entries[key] = e

        def save() -> None:
            from wallets import substrate_address_from_seed

            evm = entries["evm_address"].get().strip()
            pk = entries["evm_private_key"].get().strip()
            seed = entries["substrate_seed"].get().strip()
            sub_addr = substrate_address_from_seed(seed) if seed else None
            proxy = entries["proxy_url"].get().strip()
            if not proxy:
                self._notify("Нужен прокси — режим 1:1 (один прокси = один аккаунт)", "warn")
                return
            try:
                self.db.add_account(
                    evm_address=evm,
                    evm_private_key=pk or None,
                    substrate_seed=seed or None,
                    substrate_address=sub_addr,
                    proxy_url=proxy,
                )
                self._refresh_accounts()
                self._refresh_proxy_tree()
                d.destroy()
            except ProxyAlreadyAssignedError as exc:
                self._notify(str(exc), "error")
            except Exception as exc:  # noqa: BLE001
                self._notify(str(exc), "error")

        ttk.Button(d, text="Сохранить", command=save).grid(row=len(fields), column=1, pady=8)

    def _delete_selected_account(self) -> None:
        sel = self.acc_tree.selection()
        if not sel:
            return
        for iid in sel:
            self.db.delete_account(int(iid))
        self._refresh_accounts()

    def _import_csv(self) -> None:
        default_csv = Path(__file__).resolve().parent / "data" / "accounts.csv"
        if not default_csv.is_file():
            self._notify(f"Не найден CSV: {default_csv}", "warn")
            return
        added, errors = self.db.import_accounts_csv(default_csv)
        msg = f"Добавлено: {added}"
        if errors:
            msg += "\n" + "\n".join(errors[:10])
        self._notify(msg, "warn" if errors else "ok")
        self._refresh_accounts()

    def _import_data_txt(self) -> None:
        from loader import DEFAULT_DATA_DIR, import_wallet_files

        report = import_wallet_files(self.db, DEFAULT_DATA_DIR, require_proxy=True)
        msg = report.summary()
        if report.warnings:
            msg += "\n\n" + "\n".join(report.warnings[:8])
        if report.errors:
            msg += "\n\n" + "\n".join(report.errors[:12])
        self._notify(msg, "warn" if (report.warnings or report.errors) else "ok")
        self._refresh_accounts()
        self._refresh_proxy_tree()

    # --- Farm ---
    def _build_farm_tab(self) -> None:
        opts = ttk.Frame(self.tab_farm)
        opts.pack(fill=tk.X)
        ttk.Label(opts, text="Потоков:").pack(side=tk.LEFT)
        self.threads_var = tk.IntVar(value=3)
        ttk.Spinbox(opts, from_=1, to=10, textvariable=self.threads_var, width=5).pack(side=tk.LEFT, padx=4)
        ttk.Label(opts, text="Задержка мин (сек):").pack(side=tk.LEFT, padx=(12, 0))
        self.delay_min = tk.IntVar(value=5)
        ttk.Spinbox(opts, from_=0, to=120, textvariable=self.delay_min, width=5).pack(side=tk.LEFT)
        ttk.Label(opts, text="макс:").pack(side=tk.LEFT)
        self.delay_max = tk.IntVar(value=15)
        ttk.Spinbox(opts, from_=0, to=300, textvariable=self.delay_max, width=5).pack(side=tk.LEFT)
        self.connect_x_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            opts,
            text="Connect X (Twitter)",
            variable=self.connect_x_var,
        ).pack(side=tk.LEFT, padx=(16, 0))
        self.discord_safe_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            opts,
            text="Безопасный Discord (без API)",
            variable=self.discord_safe_var,
        ).pack(side=tk.LEFT, padx=(8, 0))
        self.discord_connect_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            opts,
            text="Connect Discord (OAuth)",
            variable=self.discord_connect_var,
        ).pack(side=tk.LEFT, padx=(4, 0))
        self.discord_join_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            opts,
            text="Join Discord (invite)",
            variable=self.discord_join_var,
        ).pack(side=tk.LEFT, padx=(4, 0))

        ctrl = ttk.Frame(self.tab_farm)
        ctrl.pack(fill=tk.X, pady=4)
        ttk.Button(ctrl, text="Старт", command=self._start_farm).pack(side=tk.LEFT, padx=4)
        ttk.Button(ctrl, text="Пауза", command=self._pause_farm).pack(side=tk.LEFT, padx=4)
        ttk.Button(ctrl, text="Стоп", command=self._stop_farm).pack(side=tk.LEFT, padx=4)
        ttk.Button(ctrl, text="Выбрать все аккаунты", command=self._select_all_accounts).pack(side=tk.LEFT, padx=8)

        self.farm_accounts_frame = ttk.Frame(self.tab_farm)
        self.farm_accounts_frame.pack(fill=tk.X)
        self.progress = ttk.Progressbar(self.tab_farm, mode="determinate")
        self.progress.pack(fill=tk.X, padx=4, pady=4)
        self.farm_log = scrolledtext.ScrolledText(self.tab_farm, height=20, font=("Consolas", 10))
        self.farm_log.pack(fill=tk.BOTH, expand=True)
        self.farm_log.tag_config("ok", foreground="#1a7f37")
        self.farm_log.tag_config("warn", foreground="#b8860b")
        self.farm_log.tag_config("error", foreground="#c0392b")
        self._rebuild_farm_checkboxes()

    def _rebuild_farm_checkboxes(self) -> None:
        for w in self.farm_accounts_frame.winfo_children():
            w.destroy()
        for acc in self.db.list_accounts():
            var = self.account_vars.get(acc["id"])
            if var is None:
                var = tk.BooleanVar(value=True)
                self.account_vars[acc["id"]] = var
            ttk.Checkbutton(
                self.farm_accounts_frame,
                text=f"#{acc['id']} {acc['evm_address'][:10]}…",
                variable=var,
            ).pack(side=tk.LEFT, padx=4)

    def _select_all_accounts(self) -> None:
        for var in self.account_vars.values():
            var.set(True)

    def _farm_log(self, msg: str, level: str = "ok") -> None:
        self.log_queue.put((msg, level))

    def _drain_log_queue(self) -> None:
        while not self.log_queue.empty():
            msg, level = self.log_queue.get_nowait()
            self.farm_log.insert(tk.END, msg + "\n", level)
            self.farm_log.see(tk.END)
        self.root.after(200, self._drain_log_queue)

    def _start_farm(self) -> None:
        if not self.db.has_api_templates():
            self._ensure_har_loaded()
            if not self.db.has_api_templates():
                self._notify("Нет API шаблонов даже после автозагрузки", "error")
                return
        ids = [aid for aid, var in self.account_vars.items() if var.get()]
        if not ids:
            self._notify("Выберите хотя бы один аккаунт", "warn")
            return
        proxy_errors = self.db.validate_accounts_have_proxy(ids)
        if proxy_errors:
            self._notify(
                "Фарм только с выделенным прокси на аккаунт:\n" + "\n".join(proxy_errors[:15]),
                "error",
            )
            return
        if self.farm_thread and self.farm_thread.is_alive():
            self._notify("Фарм уже запущен", "warn")
            return
        self.farm_stop.clear()
        self.farm_pause.clear()
        self.progress["maximum"] = len(ids)
        self.progress["value"] = 0
        api_spec = self.db.get_api_templates()
        threads_n = self.threads_var.get()

        def runner() -> None:
            from concurrent.futures import ThreadPoolExecutor, as_completed

            done = 0
            ok_count = 0
            total_points = 0
            farm_cfg = load_config()
            farm_cfg.connect_x = self.connect_x_var.get()
            run_ids = list(ids)
            if farm_cfg.shuffle_wallets and len(run_ids) > 1:
                random.shuffle(run_ids)

            def work(acc_id: int) -> None:
                if self.farm_stop.is_set():
                    return
                acc = self.db.get_account_bundle(acc_id)
                if not acc:
                    return
                px = acc["proxy_id"] or "?"
                self._farm_log(
                    f"▶ #{acc_id} {acc['evm_address'][:12]}… | proxy #{px} | {acc['impersonate']}",
                    "ok",
                )
                worker = KonnexWorker(
                    acc,
                    api_spec,
                    self.db,
                    log=lambda m, l: self._farm_log(f"  [{acc_id}] {m}", l),
                    pause_check=self.farm_pause.is_set,
                    discord_connect_only=self.discord_connect_var.get(),
                    discord_join=self.discord_join_var.get(),
                    discord_safe=(
                        None
                        if self.discord_connect_var.get()
                        else self.discord_safe_var.get()
                    ),
                )
                try:
                    stats = worker.perform_weekly_quests(farm_config=farm_cfg)
                    pts = stats.get("points_delta", 0)
                    self._farm_log(f"✅ #{acc_id} готово, поинты: {pts}", "ok")
                    return pts, True
                except Exception as exc:  # noqa: BLE001
                    self.db.add_log(acc_id, "farm", "error", error=str(exc))
                    self._farm_log(f"❌ #{acc_id} {exc}", "error")
                    return 0, False

            with ThreadPoolExecutor(max_workers=threads_n) as ex:
                futures = {ex.submit(work, aid): aid for aid in run_ids}
                for fut in as_completed(futures):
                    if self.farm_stop.is_set():
                        break
                    try:
                        pts, ok = fut.result()
                        if ok:
                            ok_count += 1
                        total_points += pts or 0
                    except Exception as exc:  # noqa: BLE001
                        self._farm_log(f"❌ {exc}", "error")
                    done += 1
                    self.progress["value"] = done
                    dmin, dmax = self.delay_min.get(), self.delay_max.get()
                    if dmax > 0 and done < len(ids):
                        time.sleep(random.uniform(dmin, dmax))

            self._farm_log(
                f"🏁 Итого: {total_points} поинтов / {ok_count}/{len(ids)} аккаунтов успешно",
                "ok",
            )

        self.farm_thread = threading.Thread(target=runner, daemon=True)
        self.farm_thread.start()

    def _pause_farm(self) -> None:
        if self.farm_pause.is_set():
            self.farm_pause.clear()
            self._farm_log("▶ Продолжение", "warn")
        else:
            self.farm_pause.set()
            self._farm_log("⏸ Пауза", "warn")

    def _stop_farm(self) -> None:
        self.farm_stop.set()
        self.farm_pause.clear()
        self._farm_log("⏹ Остановка…", "warn")

    # --- Logs ---
    def _build_logs_tab(self) -> None:
        filt = ttk.Frame(self.tab_logs)
        filt.pack(fill=tk.X)
        ttk.Label(filt, text="Account ID:").pack(side=tk.LEFT)
        self.log_filter_acc = ttk.Entry(filt, width=8)
        self.log_filter_acc.pack(side=tk.LEFT, padx=4)
        ttk.Button(filt, text="Обновить", command=self._refresh_logs).pack(side=tk.LEFT, padx=4)
        ttk.Button(filt, text="Экспорт CSV", command=self._export_logs).pack(side=tk.LEFT, padx=4)

        cols = ("id", "account", "action", "status", "time")
        self.log_tree = ttk.Treeview(self.tab_logs, columns=cols, show="headings")
        for c, w in zip(cols, (50, 60, 200, 70, 150)):
            self.log_tree.heading(c, text=c)
            self.log_tree.column(c, width=w)
        self.log_tree.pack(fill=tk.BOTH, expand=True)
        self._refresh_logs()

    def _refresh_logs(self) -> None:
        for i in self.log_tree.get_children():
            self.log_tree.delete(i)
        acc_f = self.log_filter_acc.get().strip()
        acc_id = int(acc_f) if acc_f.isdigit() else None
        for row in self.db.list_logs(account_id=acc_id):
            self.log_tree.insert(
                "",
                tk.END,
                values=(
                    row["id"],
                    row["account_id"],
                    row["action"],
                    row["status"],
                    row["timestamp"],
                ),
            )

    def _export_logs(self) -> None:
        out_dir = Path(__file__).resolve().parent / "exports"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        self.db.export_logs_csv(path)
        self._notify(f"Логи экспортированы: {path}", "ok")

    # --- Proxy ---
    def _build_proxy_tab(self) -> None:
        ttk.Label(
            self.tab_proxy,
            text="Режим 1:1: один прокси = один аккаунт. У каждой пары свой TLS fingerprint (curl_cffi impersonate).",
        ).pack(anchor=tk.W, padx=4, pady=4)
        top = ttk.Frame(self.tab_proxy)
        top.pack(fill=tk.X, padx=4)
        ttk.Button(top, text="Импорт прокси", command=self._import_proxies).pack(side=tk.LEFT, padx=2)
        ttk.Button(top, text="Связать 1:1 автоматически", command=self._auto_pair).pack(side=tk.LEFT, padx=2)
        ttk.Button(top, text="Проверить все", command=self._test_all_proxies_db).pack(side=tk.LEFT, padx=2)
        ttk.Button(top, text="Обновить таблицу", command=self._refresh_proxy_tree).pack(side=tk.LEFT, padx=2)

        self.proxy_text = scrolledtext.ScrolledText(self.tab_proxy, height=5)
        self.proxy_text.pack(fill=tk.X, padx=4, pady=4)

        cols = ("id", "url", "account", "tls", "status", "ip", "ms")
        self.proxy_tree = ttk.Treeview(self.tab_proxy, columns=cols, show="headings", height=12)
        for c, t, w in zip(
            cols,
            ("ID", "URL", "Аккаунт", "impersonate", "Статус", "Exit IP", "ms"),
            (40, 280, 100, 90, 70, 100, 50),
        ):
            self.proxy_tree.heading(c, text=t)
            self.proxy_tree.column(c, width=w)
        self.proxy_tree.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        self.proxy_results = scrolledtext.ScrolledText(self.tab_proxy, height=8, font=("Consolas", 10))
        self.proxy_results.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)
        self._refresh_proxy_tree()

    def _refresh_proxy_tree(self) -> None:
        if not hasattr(self, "proxy_tree"):
            return
        for i in self.proxy_tree.get_children():
            self.proxy_tree.delete(i)
        for p in self.db.list_proxies():
            acc = f"#{p['account_id']}" if p["account_id"] else "— свободен —"
            self.proxy_tree.insert(
                "",
                tk.END,
                iid=str(p["id"]),
                values=(
                    p["id"],
                    (p["url"] or "")[:55],
                    acc,
                    p["impersonate"] or "—",
                    p["status"] or "—",
                    p["exit_ip"] or "—",
                    f"{p['latency_ms']:.0f}" if p["latency_ms"] else "—",
                ),
            )

    def _import_proxies(self) -> None:
        lines = [ln.strip() for ln in self.proxy_text.get("1.0", tk.END).splitlines() if ln.strip()]
        if not lines:
            self._notify("Вставьте прокси в поле выше", "warn")
            return
        added, errors = self.db.import_proxies_bulk(lines)
        msg = f"Добавлено в пул: {added}"
        if errors:
            msg += "\n" + "\n".join(errors[:8])
        self._notify(msg, "warn" if errors else "ok")
        self._refresh_proxy_tree()

    def _auto_pair(self) -> None:
        paired, notes = self.db.pair_accounts_proxies_1to1()
        msg = f"Связано пар 1:1: {paired}"
        if notes:
            msg += "\n" + "\n".join(notes)
        self._notify(msg, "ok")
        self._refresh_accounts()
        self._refresh_proxy_tree()

    def _test_all_proxies_db(self) -> None:
        self.proxy_results.delete("1.0", tk.END)
        proxies = self.db.list_proxies()

        def run() -> None:
            for p in proxies:
                fp = {
                    "impersonate": p["impersonate"] or "chrome124",
                    "user_agent": p["user_agent"] or "",
                    "accept_language": p["accept_language"] or "en-US,en;q=0.9",
                    "sec-ch-ua": p["sec_ch_ua"] or "",
                    "sec-ch-ua-mobile": p["sec_ch_ua_mobile"] or "?0",
                    "sec-ch-ua-platform": p["sec_ch_ua_platform"] or '"Windows"',
                }
                ok, ms, info = test_proxy(
                    p["url"],
                    fingerprint=fp,
                    account_id=int(p["account_id"] or 0),
                    proxy_id=int(p["id"]),
                )
                status = "alive" if ok else "dead"
                self.db.update_proxy(
                    int(p["id"]),
                    status=status,
                    latency_ms=ms,
                    exit_ip=info if ok else None,
                    last_check=utc_now(),
                )
                tag = "OK" if ok else "FAIL"
                line = f"[{tag}] proxy #{p['id']} → {info} ({ms:.0f}ms) TLS={p['impersonate']}\n"
                self.proxy_results.after(0, lambda l=line: self.proxy_results.insert(tk.END, l))
            self.proxy_results.after(0, self._refresh_proxy_tree)

        threading.Thread(target=run, daemon=True).start()

    def run(self) -> None:
        self.root.mainloop()
