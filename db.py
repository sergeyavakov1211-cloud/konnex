"""SQLite: аккаунты, прокси 1:1, API-шаблоны из HAR."""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

from http_session import build_fingerprint

DB_PATH = Path(__file__).resolve().parent / "konnex.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS proxies (
    id INTEGER PRIMARY KEY,
    url TEXT NOT NULL UNIQUE,
    status TEXT DEFAULT 'unchecked',
    latency_ms REAL,
    exit_ip TEXT,
    country TEXT,
    impersonate TEXT,
    user_agent TEXT,
    accept_language TEXT,
    sec_ch_ua TEXT,
    sec_ch_ua_mobile TEXT,
    sec_ch_ua_platform TEXT,
    last_check TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    evm_address TEXT UNIQUE NOT NULL,
    evm_private_key TEXT,
    substrate_address TEXT,
    substrate_seed TEXT,
    proxy_id INTEGER UNIQUE,
    proxy_url TEXT,
    user_agent TEXT,
    status TEXT DEFAULT 'active',
    last_points_claim TIMESTAMP,
    points_balance INTEGER DEFAULT 0,
    jwt_token TEXT,
    refresh_token TEXT,
    hub_session_json TEXT,
    twitter_token TEXT,
    twitter_username TEXT,
    twitter_password TEXT,
    discord_token TEXT,
    discord_username TEXT,
    discord_password TEXT,
    x_connected_at TIMESTAMP,
    hub_user_id TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (proxy_id) REFERENCES proxies(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS har_sessions (
    id INTEGER PRIMARY KEY,
    account_id INTEGER,
    har_file_path TEXT,
    extracted_at TIMESTAMP,
    endpoints_json TEXT,
    FOREIGN KEY (account_id) REFERENCES accounts(id)
);

CREATE TABLE IF NOT EXISTS api_templates (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE,
    enabled INTEGER DEFAULT 1,
    spec_json TEXT NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY,
    account_id INTEGER,
    action TEXT,
    status TEXT,
    error TEXT,
    response_preview TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (account_id) REFERENCES accounts(id)
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_proxy_id ON accounts(proxy_id);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_proxy_url(url: str) -> str:
    from proxy_utils import normalize_proxy_url as _norm

    return _norm(url)


class ProxyAlreadyAssignedError(Exception):
    """Прокси уже привязан к другому аккаунту (нарушение 1:1)."""


class AccountNeedsProxyError(Exception):
    """У аккаунта нет выделенного прокси."""


class Database:
    def __init__(self, path: Path | str = DB_PATH) -> None:
        self.path = Path(path)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA)
            self._migrate(conn)
            conn.commit()

    def _migrate(self, conn: sqlite3.Connection) -> None:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(accounts)").fetchall()}
        for col, ddl in (
            ("evm_private_key", "ALTER TABLE accounts ADD COLUMN evm_private_key TEXT"),
            ("points_balance", "ALTER TABLE accounts ADD COLUMN points_balance INTEGER DEFAULT 0"),
            ("hub_session_json", "ALTER TABLE accounts ADD COLUMN hub_session_json TEXT"),
            ("proxy_id", "ALTER TABLE accounts ADD COLUMN proxy_id INTEGER"),
            ("twitter_token", "ALTER TABLE accounts ADD COLUMN twitter_token TEXT"),
            ("twitter_username", "ALTER TABLE accounts ADD COLUMN twitter_username TEXT"),
            ("twitter_password", "ALTER TABLE accounts ADD COLUMN twitter_password TEXT"),
            ("discord_token", "ALTER TABLE accounts ADD COLUMN discord_token TEXT"),
            ("discord_username", "ALTER TABLE accounts ADD COLUMN discord_username TEXT"),
            ("discord_password", "ALTER TABLE accounts ADD COLUMN discord_password TEXT"),
            ("x_connected_at", "ALTER TABLE accounts ADD COLUMN x_connected_at TIMESTAMP"),
            ("hub_user_id", "ALTER TABLE accounts ADD COLUMN hub_user_id TEXT"),
        ):
            if col not in cols:
                conn.execute(ddl)

        # Старые proxy_url → таблица proxies + proxy_id (1:1)
        rows = conn.execute(
            """
            SELECT id, proxy_url, proxy_id
            FROM accounts
            WHERE proxy_url IS NOT NULL AND proxy_url != ''
            """
        ).fetchall()
        for row in rows:
            if row["proxy_id"]:
                continue
            try:
                pid = self._upsert_proxy_conn(conn, row["proxy_url"], account_id=row["id"])
                conn.execute(
                    "UPDATE accounts SET proxy_id=? WHERE id=?",
                    (pid, row["id"]),
                )
            except sqlite3.IntegrityError:
                pass

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # --- proxies ---
    def _upsert_proxy_conn(
        self,
        conn: sqlite3.Connection,
        proxy_url: str,
        account_id: int | None = None,
    ) -> int:
        url = normalize_proxy_url(proxy_url)
        row = conn.execute("SELECT id FROM proxies WHERE url=?", (url,)).fetchone()
        if row:
            pid = int(row["id"])
        else:
            fp = build_fingerprint(account_id or 0, 0)
            cur = conn.execute(
                """
                INSERT INTO proxies (
                    url, impersonate, user_agent, accept_language,
                    sec_ch_ua, sec_ch_ua_mobile, sec_ch_ua_platform
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    url,
                    fp["impersonate"],
                    fp["user_agent"],
                    fp["accept_language"],
                    fp.get("sec-ch-ua"),
                    fp.get("sec-ch-ua-mobile"),
                    fp.get("sec-ch-ua-platform"),
                ),
            )
            pid = int(cur.lastrowid)

        if account_id:
            fp = build_fingerprint(account_id, pid)
            conn.execute(
                """
                UPDATE proxies SET
                    impersonate=?, user_agent=?, accept_language=?,
                    sec_ch_ua=?, sec_ch_ua_mobile=?, sec_ch_ua_platform=?
                WHERE id=?
                """,
                (
                    fp["impersonate"],
                    fp["user_agent"],
                    fp["accept_language"],
                    fp.get("sec-ch-ua"),
                    fp.get("sec-ch-ua-mobile"),
                    fp.get("sec-ch-ua-platform"),
                    pid,
                ),
            )
        return pid

    def add_proxy(self, proxy_url: str) -> int:
        with self.connection() as conn:
            return self._upsert_proxy_conn(conn, proxy_url)

    def assign_proxy_to_account(self, account_id: int, proxy_id: int) -> None:
        with self.connection() as conn:
            other = conn.execute(
                "SELECT id FROM accounts WHERE proxy_id=? AND id!=?",
                (proxy_id, account_id),
            ).fetchone()
            if other:
                raise ProxyAlreadyAssignedError(
                    f"Прокси #{proxy_id} уже занят аккаунтом #{other['id']}"
                )
            acc = conn.execute(
                "SELECT proxy_id FROM accounts WHERE id=?", (account_id,)
            ).fetchone()
            if acc and acc["proxy_id"] and acc["proxy_id"] != proxy_id:
                conn.execute(
                    "UPDATE accounts SET proxy_id=NULL WHERE id=?", (account_id,)
                )
            fp = build_fingerprint(account_id, proxy_id)
            conn.execute(
                """
                UPDATE proxies SET
                    impersonate=?, user_agent=?, accept_language=?,
                    sec_ch_ua=?, sec_ch_ua_mobile=?, sec_ch_ua_platform=?
                WHERE id=?
                """,
                (
                    fp["impersonate"],
                    fp["user_agent"],
                    fp["accept_language"],
                    fp.get("sec-ch-ua"),
                    fp.get("sec-ch-ua-mobile"),
                    fp.get("sec-ch-ua-platform"),
                    proxy_id,
                ),
            )
            conn.execute(
                "UPDATE accounts SET proxy_id=?, proxy_url=(SELECT url FROM proxies WHERE id=?) WHERE id=?",
                (proxy_id, proxy_id, account_id),
            )

    def find_account_id_by_proxy_url(self, proxy_url: str) -> int | None:
        url = normalize_proxy_url(proxy_url)
        with self.connection() as conn:
            row = conn.execute(
                """
                SELECT a.id FROM accounts a
                LEFT JOIN proxies p ON p.id = a.proxy_id
                WHERE a.proxy_url=? OR p.url=?
                LIMIT 1
                """,
                (url, url),
            ).fetchone()
            return int(row["id"]) if row else None

    def link_account_proxy_url(self, account_id: int, proxy_url: str) -> int:
        """Создать/найти прокси и привязать 1:1 к аккаунту."""
        with self.connection() as conn:
            pid = self._upsert_proxy_conn(conn, proxy_url, account_id=account_id)
            other = conn.execute(
                "SELECT id FROM accounts WHERE proxy_id=? AND id!=?",
                (pid, account_id),
            ).fetchone()
            if other:
                raise ProxyAlreadyAssignedError(
                    f"Этот прокси уже привязан к аккаунту #{other['id']}"
                )
            fp = build_fingerprint(account_id, pid)
            conn.execute(
                """
                UPDATE proxies SET
                    impersonate=?, user_agent=?, accept_language=?,
                    sec_ch_ua=?, sec_ch_ua_mobile=?, sec_ch_ua_platform=?
                WHERE id=?
                """,
                (
                    fp["impersonate"],
                    fp["user_agent"],
                    fp["accept_language"],
                    fp.get("sec-ch-ua"),
                    fp.get("sec-ch-ua-mobile"),
                    fp.get("sec-ch-ua-platform"),
                    pid,
                ),
            )
            conn.execute(
                "UPDATE accounts SET proxy_id=?, proxy_url=? WHERE id=?",
                (pid, normalize_proxy_url(proxy_url), account_id),
            )
            return pid

    def import_proxies_bulk(self, lines: list[str]) -> tuple[int, list[str]]:
        added = 0
        errors: list[str] = []
        with self.connection() as conn:
            for i, line in enumerate(lines, start=1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    self._upsert_proxy_conn(conn, line)
                    added += 1
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"Строка {i}: {exc}")
        return added, errors

    def pair_accounts_proxies_1to1(self) -> tuple[int, list[str]]:
        """Привязать свободные прокси к аккаунтам без прокси (строго 1:1)."""
        paired = 0
        notes: list[str] = []
        with self.connection() as conn:
            accounts = list(
                conn.execute(
                    "SELECT id FROM accounts WHERE proxy_id IS NULL ORDER BY id"
                ).fetchall()
            )
            used = {
                r["proxy_id"]
                for r in conn.execute(
                    "SELECT proxy_id FROM accounts WHERE proxy_id IS NOT NULL"
                ).fetchall()
            }
            free = [
                r["id"]
                for r in conn.execute("SELECT id FROM proxies ORDER BY id").fetchall()
                if r["id"] not in used
            ]
            for acc, pid in zip(accounts, free):
                aid, px = int(acc["id"]), int(pid)
                other = conn.execute(
                    "SELECT id FROM accounts WHERE proxy_id=? AND id!=?", (px, aid)
                ).fetchone()
                if other:
                    continue
                fp = build_fingerprint(aid, px)
                conn.execute(
                    """
                    UPDATE proxies SET
                        impersonate=?, user_agent=?, accept_language=?,
                        sec_ch_ua=?, sec_ch_ua_mobile=?, sec_ch_ua_platform=?
                    WHERE id=?
                    """,
                    (
                        fp["impersonate"],
                        fp["user_agent"],
                        fp["accept_language"],
                        fp.get("sec-ch-ua"),
                        fp.get("sec-ch-ua-mobile"),
                        fp.get("sec-ch-ua-platform"),
                        px,
                    ),
                )
                conn.execute(
                    "UPDATE accounts SET proxy_id=?, proxy_url=(SELECT url FROM proxies WHERE id=?) WHERE id=?",
                    (px, px, aid),
                )
                paired += 1
            if len(accounts) > len(free):
                notes.append(
                    f"Не хватает {len(accounts) - len(free)} прокси для {len(accounts)} аккаунтов"
                )
            if len(free) > len(accounts):
                notes.append(f"Осталось {len(free) - len(accounts)} свободных прокси")
        return paired, notes

    def list_proxies(self) -> list[sqlite3.Row]:
        with self.connection() as conn:
            return list(
                conn.execute(
                    """
                    SELECT p.*, a.id AS account_id, a.evm_address
                    FROM proxies p
                    LEFT JOIN accounts a ON a.proxy_id = p.id
                    ORDER BY p.id
                    """
                ).fetchall()
            )

    def update_proxy(self, proxy_id: int, **fields: Any) -> None:
        if not fields:
            return
        keys = ", ".join(f"{k}=?" for k in fields)
        vals = list(fields.values()) + [proxy_id]
        with self.connection() as conn:
            conn.execute(f"UPDATE proxies SET {keys} WHERE id=?", vals)

    def update_proxy_fingerprint(self, proxy_id: int, account_id: int, fingerprint: dict[str, str]) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                UPDATE proxies SET
                    impersonate=?, user_agent=?, accept_language=?,
                    sec_ch_ua=?, sec_ch_ua_mobile=?, sec_ch_ua_platform=?
                WHERE id=?
                """,
                (
                    fingerprint.get("impersonate"),
                    fingerprint.get("user_agent"),
                    fingerprint.get("accept_language"),
                    fingerprint.get("sec-ch-ua"),
                    fingerprint.get("sec-ch-ua-mobile"),
                    fingerprint.get("sec-ch-ua-platform"),
                    proxy_id,
                ),
            )

    # --- accounts ---
    def add_account(
        self,
        evm_address: str,
        evm_private_key: str | None = None,
        substrate_seed: str | None = None,
        substrate_address: str | None = None,
        proxy_url: str | None = None,
        user_agent: str | None = None,
        twitter_token: str | None = None,
        twitter_username: str | None = None,
        twitter_password: str | None = None,
        discord_token: str | None = None,
        discord_username: str | None = None,
        discord_password: str | None = None,
        *,
        require_proxy: bool = False,
    ) -> int:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO accounts (
                    evm_address, evm_private_key, substrate_seed, substrate_address,
                    user_agent,
                    twitter_token, twitter_username, twitter_password,
                    discord_token, discord_username, discord_password
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evm_address.lower(),
                    evm_private_key,
                    substrate_seed,
                    substrate_address,
                    user_agent,
                    twitter_token,
                    twitter_username,
                    twitter_password,
                    discord_token,
                    discord_username,
                    discord_password,
                ),
            )
            acc_id = int(cur.lastrowid)
            if proxy_url:
                pid = self._upsert_proxy_conn(conn, proxy_url, account_id=acc_id)
                other = conn.execute(
                    "SELECT id FROM accounts WHERE proxy_id=? AND id!=?",
                    (pid, acc_id),
                ).fetchone()
                if other:
                    raise ProxyAlreadyAssignedError(
                        f"Прокси уже привязан к аккаунту #{other['id']}"
                    )
                fp = build_fingerprint(acc_id, pid)
                conn.execute(
                    """
                    UPDATE proxies SET
                        impersonate=?, user_agent=?, accept_language=?,
                        sec_ch_ua=?, sec_ch_ua_mobile=?, sec_ch_ua_platform=?
                    WHERE id=?
                    """,
                    (
                        fp["impersonate"],
                        fp["user_agent"],
                        fp["accept_language"],
                        fp.get("sec-ch-ua"),
                        fp.get("sec-ch-ua-mobile"),
                        fp.get("sec-ch-ua-platform"),
                        pid,
                    ),
                )
                conn.execute(
                    "UPDATE accounts SET proxy_id=?, proxy_url=? WHERE id=?",
                    (pid, normalize_proxy_url(proxy_url), acc_id),
                )
            elif require_proxy:
                raise AccountNeedsProxyError("Для аккаунта обязателен прокси (режим 1:1)")
            return acc_id

    def update_account(self, account_id: int, **fields: Any) -> None:
        if "proxy_url" in fields and fields["proxy_url"]:
            self.link_account_proxy_url(account_id, fields.pop("proxy_url"))
        if not fields:
            return
        keys = ", ".join(f"{k}=?" for k in fields)
        vals = list(fields.values()) + [account_id]
        with self.connection() as conn:
            conn.execute(f"UPDATE accounts SET {keys} WHERE id=?", vals)

    def delete_account(self, account_id: int) -> None:
        with self.connection() as conn:
            conn.execute("DELETE FROM accounts WHERE id=?", (account_id,))

    def list_accounts(self) -> list[sqlite3.Row]:
        with self.connection() as conn:
            return list(
                conn.execute(
                    """
                    SELECT a.*, p.url AS proxy_resolved_url, p.status AS proxy_status,
                           p.impersonate, p.exit_ip
                    FROM accounts a
                    LEFT JOIN proxies p ON p.id = a.proxy_id
                    ORDER BY a.id
                    """
                ).fetchall()
            )

    def get_account(self, account_id: int) -> sqlite3.Row | None:
        return self.get_account_bundle(account_id)

    def get_account_bundle(self, account_id: int) -> sqlite3.Row | None:
        """Аккаунт + прокси + отпечаток для curl_cffi (1:1)."""
        with self.connection() as conn:
            row = conn.execute(
                """
                SELECT
                    a.*,
                    p.id AS proxy_row_id,
                    p.url AS proxy_url,
                    p.status AS proxy_status,
                    p.impersonate,
                    p.user_agent AS proxy_user_agent,
                    p.accept_language,
                    p.sec_ch_ua,
                    p.sec_ch_ua_mobile,
                    p.sec_ch_ua_platform,
                    COALESCE(a.user_agent, p.user_agent) AS effective_user_agent
                FROM accounts a
                LEFT JOIN proxies p ON p.id = a.proxy_id
                WHERE a.id = ?
                """,
                (account_id,),
            ).fetchone()
        return row

    def validate_accounts_have_proxy(self, account_ids: list[int]) -> list[str]:
        errors: list[str] = []
        for aid in account_ids:
            row = self.get_account_bundle(aid)
            if not row:
                errors.append(f"#{aid}: аккаунт не найден")
            elif not row["proxy_id"] or not row["proxy_url"]:
                errors.append(f"#{aid}: нет прокси (нужна связка 1:1)")
        return errors

    # --- api templates ---
    def save_api_templates(self, templates: dict[str, Any]) -> None:
        with self.connection() as conn:
            for name, spec in templates.items():
                conn.execute(
                    """
                    INSERT INTO api_templates (name, spec_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(name) DO UPDATE SET
                        spec_json=excluded.spec_json,
                        updated_at=excluded.updated_at
                    """,
                    (name, json.dumps(spec, ensure_ascii=False), utc_now()),
                )

    def get_api_templates(self) -> dict[str, Any]:
        with self.connection() as conn:
            rows = conn.execute("SELECT name, spec_json, enabled FROM api_templates").fetchall()
        out: dict[str, Any] = {}
        for row in rows:
            if row["name"].startswith("_") or row["enabled"]:
                out[row["name"]] = json.loads(row["spec_json"])
        return out

    def merge_hub_constants(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Дописать/обновить _hub в api_templates (без затирания остального)."""
        spec = self.get_api_templates()
        hub = dict(spec.get("_hub") or {})
        hub.update(updates)
        spec["_hub"] = hub
        self.save_api_templates(spec)
        return hub

    def set_template_enabled(self, name: str, enabled: bool) -> None:
        with self.connection() as conn:
            conn.execute(
                "UPDATE api_templates SET enabled=? WHERE name=?",
                (1 if enabled else 0, name),
            )

    def has_api_templates(self) -> bool:
        with self.connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM api_templates").fetchone()
        return bool(row and row["c"] > 0)

    # --- har sessions ---
    def save_har_session(
        self, har_path: str, endpoints: dict[str, Any], account_id: int | None = None
    ) -> int:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO har_sessions (account_id, har_file_path, extracted_at, endpoints_json)
                VALUES (?, ?, ?, ?)
                """,
                (account_id, har_path, utc_now(), json.dumps(endpoints, ensure_ascii=False)),
            )
            return int(cur.lastrowid)

    def restore_api_templates_from_last_har_session(self) -> bool:
        """
        Восстановить api_templates из последней сохраненной HAR-сессии.
        Возвращает True, если шаблоны восстановлены.
        """
        with self.connection() as conn:
            row = conn.execute(
                """
                SELECT endpoints_json
                FROM har_sessions
                WHERE endpoints_json IS NOT NULL AND endpoints_json != ''
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()
        if not row:
            return False
        try:
            endpoints = json.loads(row["endpoints_json"])
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(endpoints, dict) or not endpoints:
            return False
        self.save_api_templates(endpoints)
        return True

    # --- logs ---
    def add_log(
        self,
        account_id: int | None,
        action: str,
        status: str,
        error: str | None = None,
        response_preview: str | None = None,
    ) -> None:
        preview = (response_preview or "")[:2000]
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO logs (account_id, action, status, error, response_preview)
                VALUES (?, ?, ?, ?, ?)
                """,
                (account_id, action, status, error, preview),
            )

    def list_logs(
        self,
        account_id: int | None = None,
        status: str | None = None,
        limit: int = 500,
    ) -> list[sqlite3.Row]:
        q = "SELECT * FROM logs WHERE 1=1"
        params: list[Any] = []
        if account_id is not None:
            q += " AND account_id=?"
            params.append(account_id)
        if status:
            q += " AND status=?"
            params.append(status)
        q += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connection() as conn:
            return list(conn.execute(q, params))

    def export_logs_csv(self, path: Path) -> None:
        import csv

        rows = self.list_logs(limit=10000)
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["id", "account_id", "action", "status", "error", "response_preview", "timestamp"])
            for r in rows:
                w.writerow(
                    [
                        r["id"],
                        r["account_id"],
                        r["action"],
                        r["status"],
                        r["error"],
                        r["response_preview"],
                        r["timestamp"],
                    ]
                )

    # --- settings ---
    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self.connection() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                (key, value),
            )

    def import_from_data_files(
        self,
        data_dir: Path | str | None = None,
        *,
        require_proxy: bool = True,
        validate_twitter: bool = True,
        generate_missing_eth: bool = False,
        write_eth_file: bool = True,
    ):
        from loader import import_wallet_files

        return import_wallet_files(
            self,
            data_dir,
            require_proxy=require_proxy,
            validate_twitter=validate_twitter,
            generate_missing_eth=generate_missing_eth,
            write_eth_file=write_eth_file,
        )

    def build_from_data_files(
        self,
        data_dir: Path | str | None = None,
        *,
        validate_twitter: bool = False,
        progress_log=None,
    ):
        from loader import build_database_from_data

        return build_database_from_data(
            self,
            data_dir,
            validate_twitter=validate_twitter,
            progress_log=progress_log,
        )

    def account_count(self) -> int:
        with self.connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM accounts").fetchone()
            return int(row["c"]) if row else 0

    def import_accounts_csv(self, csv_path: Path) -> tuple[int, list[str]]:
        import csv

        added = 0
        errors: list[str] = []
        with csv_path.open(encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for i, row in enumerate(reader, start=2):
                evm = (row.get("evm_address") or row.get("evm") or "").strip()
                if not evm:
                    errors.append(f"Row {i}: missing evm_address")
                    continue
                proxy = (row.get("proxy") or row.get("proxy_url") or "").strip() or None
                try:
                    self.add_account(
                        evm_address=evm,
                        evm_private_key=(row.get("evm_private_key") or row.get("private_key") or "").strip()
                        or None,
                        substrate_seed=(row.get("substrate_seed") or row.get("seed") or "").strip() or None,
                        proxy_url=proxy,
                    )
                    added += 1
                except ProxyAlreadyAssignedError as exc:
                    errors.append(f"Row {i}: {exc}")
                except sqlite3.IntegrityError:
                    errors.append(f"Row {i}: duplicate evm_address {evm}")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"Row {i}: {exc}")
        return added, errors
