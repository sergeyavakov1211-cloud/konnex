"""Импорт аккаунтов из wallets_eth.txt, wallets_polkadot.txt, proxies.txt, twitter.txt, discord.txt."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from db import Database, ProxyAlreadyAssignedError
from proxy_utils import check_proxy_dns, parse_proxy_line
from wallets import evm_address_from_key, generate_evm_wallet, substrate_address_from_seed

PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_DATA_DIR = PROJECT_DIR / "data"

FILE_ETH = "wallets_eth.txt"
FILE_POLKADOT = "wallets_polkadot.txt"
FILE_PROXIES = "proxies.txt"
FILE_TWITTER = "twitter.txt"
FILE_DISCORD = "discord.txt"

DISCORD_TOKEN_RE = re.compile(
    r"^[\w-]{20,}\.[\w-]{4,}\.[\w-]{20,}$"
)

ETH_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
ETH_KEY_RE = re.compile(r"^(0x)?[a-fA-F0-9]{64}$")
SUBSTRATE_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{47,48}$")


@dataclass
class ImportReport:
    created: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    line_count: int = 0
    twitter_rejected: int = 0
    generated_eth: int = 0
    updated: int = 0

    def summary(self) -> str:
        lines = [
            f"Создано аккаунтов: {self.created}",
            f"Пропущено строк: {self.skipped}",
            f"Обработано строк (max): {self.line_count}",
        ]
        if self.twitter_rejected:
            lines.append(f"Twitter отсеяно (мёртвые): {self.twitter_rejected}")
        if self.generated_eth:
            lines.append(f"Сгенерировано EVM-кошельков: {self.generated_eth}")
        if self.updated:
            lines.append(f"Обновлено аккаунтов: {self.updated}")
        if self.warnings:
            lines.append(f"Предупреждений: {len(self.warnings)}")
        if self.errors:
            lines.append(f"Ошибок: {len(self.errors)}")
        return "\n".join(lines)


@dataclass
class TwitterFilterReport:
    total: int = 0
    kept: int = 0
    removed_count: int = 0
    kept_lines: list[str] = field(default_factory=list)
    removed_details: list[str] = field(default_factory=list)

    def summary(self) -> str:
        lines = [
            f"twitter.txt: всего {self.total}, рабочих {self.kept}, "
            f"отсеяно {self.removed_count}",
        ]
        for detail in self.removed_details[:12]:
            lines.append(f"  − {detail}")
        if len(self.removed_details) > 12:
            lines.append(f"  … ещё {len(self.removed_details) - 12}")
        return "\n".join(lines)


def read_nonempty_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out


def _is_eth_address(s: str) -> bool:
    return bool(ETH_ADDRESS_RE.match(s.strip()))


def _is_eth_private_key(s: str) -> bool:
    s = s.strip()
    if s.startswith("0x"):
        s = s[2:]
    return len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


def parse_eth_line(line: str) -> tuple[str, str]:
    """private key, address:key, key,address."""
    line = line.strip()
    for sep in (",", ";", "\t", "|"):
        if sep in line and ":" not in line:
            parts = [p.strip() for p in line.split(sep) if p.strip()]
            if len(parts) >= 2:
                a, b = parts[0], parts[1]
                if _is_eth_address(a) and _is_eth_private_key(b):
                    key = b if b.startswith("0x") else f"0x{b}"
                    return a.lower(), key
                if _is_eth_address(b) and _is_eth_private_key(a):
                    key = a if a.startswith("0x") else f"0x{a}"
                    return b.lower(), key

    if ":" in line:
        left, right = [p.strip() for p in line.split(":", 1)]
        if _is_eth_address(left) and _is_eth_private_key(right):
            key = right if right.startswith("0x") else f"0x{right}"
            return left.lower(), key
        if _is_eth_address(right) and _is_eth_private_key(left):
            key = left if left.startswith("0x") else f"0x{left}"
            return right.lower(), key

    token = line.strip()
    if _is_eth_private_key(token):
        key = token if token.startswith("0x") else f"0x{token}"
        return evm_address_from_key(key).lower(), key
    if _is_eth_address(token):
        raise ValueError("Указан только EVM address — нужен private key в wallets_eth.txt")

    raise ValueError(f"Не распознан формат EVM строки: {line[:48]}…")


def _word_count(s: str) -> int:
    return len(s.split())


def parse_polkadot_line(line: str) -> tuple[str | None, str]:
    """
    Форматы:
      mnemonic (12/15/24 слова)
      <address>:<mnemonic>
      <mnemonic>|<address>
    """
    line = line.strip()
    if "|" in line:
        parts = [p.strip() for p in line.split("|", 1)]
        if len(parts) == 2:
            if SUBSTRATE_ADDR_RE.match(parts[0]) and _word_count(parts[1]) >= 12:
                return parts[0], parts[1]
            if SUBSTRATE_ADDR_RE.match(parts[1]) and _word_count(parts[0]) >= 12:
                return parts[1], parts[0]

    if ":" in line and _word_count(line) < 12:
        addr, seed = [p.strip() for p in line.split(":", 1)]
        if SUBSTRATE_ADDR_RE.match(addr) and _word_count(seed) >= 12:
            return addr, seed
        if SUBSTRATE_ADDR_RE.match(seed) and _word_count(addr) >= 12:
            return seed, addr

    if _word_count(line) >= 12:
        seed = line
        try:
            return substrate_address_from_seed(seed), seed
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"Невалидная seed-фраза: {exc}") from exc

    if SUBSTRATE_ADDR_RE.match(line):
        raise ValueError("Только Substrate-адрес без seed — добавьте mnemonic")

    raise ValueError(f"Не распознан формат Polkadot: {line[:40]}…")


def parse_twitter_line(line: str) -> dict[str, str | None]:
    """
    Форматы:
      <auth_token>                    (40 hex, как в типичных twitter.txt)
      login:password
      login:password:email:email_pass
      auth_token:ct0
    """
    line = line.strip()
    if not line:
        return {"twitter_token": None, "twitter_username": None, "twitter_password": None}

    if ":" in line:
        parts = line.split(":")
        if len(parts) == 2 and len(parts[0]) >= 30 and len(parts[1]) >= 20:
            return {
                "twitter_token": parts[0],
                "twitter_username": None,
                "twitter_password": parts[1],
            }
        if len(parts) >= 2:
            return {
                "twitter_username": parts[0] or None,
                "twitter_password": parts[1] or None,
                "twitter_token": parts[-1] if len(parts[-1]) >= 30 else None,
            }

    if re.fullmatch(r"[a-fA-F0-9]{30,}", line):
        # Только auth_token (без ct0) — ct0 доберём на этапе X OAuth
        return {"twitter_token": line, "twitter_username": None, "twitter_password": None}

    return {"twitter_token": line, "twitter_username": None, "twitter_password": None}


def parse_discord_line(line: str) -> dict[str, str | None]:
    from discord_connect import normalize_discord_token
    """
    Форматы:
      <discord_user_token>   (xxx.xxx.xxx)
      email:password:token
      login:password
    """
    line = line.strip()
    if not line:
        return {"discord_token": None, "discord_username": None, "discord_password": None}

    if DISCORD_TOKEN_RE.match(line):
        return {
            "discord_token": normalize_discord_token(line),
            "discord_username": None,
            "discord_password": None,
        }

    if ":" in line:
        parts = line.split(":")
        if len(parts) >= 3 and DISCORD_TOKEN_RE.match(parts[-1]):
            return {
                "discord_username": parts[0] or None,
                "discord_password": parts[1] or None,
                "discord_token": normalize_discord_token(parts[-1]),
            }
        if len(parts) == 2:
            a, b = parts[0].strip(), parts[1].strip()
            if DISCORD_TOKEN_RE.match(b):
                return {
                    "discord_username": a,
                    "discord_password": None,
                    "discord_token": normalize_discord_token(b),
                }
            if DISCORD_TOKEN_RE.match(a):
                return {
                    "discord_username": b,
                    "discord_password": None,
                    "discord_token": normalize_discord_token(a),
                }
            return {
                "discord_username": a,
                "discord_password": b,
                "discord_token": None,
            }

    return {
        "discord_token": normalize_discord_token(line),
        "discord_username": None,
        "discord_password": None,
    }


def resolve_data_paths(data_dir: Path | None = None) -> dict[str, Path]:
    base = Path(data_dir) if data_dir else DEFAULT_DATA_DIR
    root = PROJECT_DIR
    return {
        "eth": _first_existing(base / FILE_ETH, root / FILE_ETH),
        "polkadot": _first_existing(base / FILE_POLKADOT, root / FILE_POLKADOT),
        "proxies": _first_existing(base / FILE_PROXIES, root / FILE_PROXIES),
        "twitter": _first_existing(base / FILE_TWITTER, root / FILE_TWITTER),
        "discord": _first_existing(base / FILE_DISCORD, root / FILE_DISCORD),
    }


def _first_existing(*paths: Path) -> Path:
    for p in paths:
        if p.is_file():
            return p
    return paths[0]


def _twitter_line_valid(
    line: str,
    *,
    row: int,
    proxy_url: str | None,
    log: Callable[[str, str], None] | None = None,
    fast: bool = False,
) -> bool:
    from http_session import build_fingerprint
    from twitter_connect import twitter_token_valid

    parsed = parse_twitter_line(line)
    token = (parsed.get("twitter_token") or "").strip()
    if not token:
        return False
    ct0_hint = (parsed.get("twitter_password") or "").strip() or None
    fp = build_fingerprint(row, 0)
    return twitter_token_valid(
        token,
        ct0_hint=ct0_hint,
        proxy_url=None if fast else proxy_url,
        fingerprint=fp,
        log=log,
        fast=fast,
        timeout_sec=10 if fast else 15,
    )


def filter_working_twitter_file(
    data_dir: Path | str | None = None,
    *,
    rewrite_file: bool = True,
    log: Callable[[str, str], None] | None = None,
) -> TwitterFilterReport:
    """
    Проверяет каждую строку twitter.txt через X API; оставляет только рабочие.
    Строка N проверяется с прокси из proxies.txt (если есть).
    """
    paths = resolve_data_paths(Path(data_dir) if data_dir else None)
    twitter_path = paths["twitter"]
    proxy_lines = read_nonempty_lines(paths["proxies"])
    twitter_lines = read_nonempty_lines(twitter_path)

    report = TwitterFilterReport(total=len(twitter_lines))
    _log = log or (lambda _m, _l: None)

    for i, line in enumerate(twitter_lines):
        row = i + 1
        proxy_url: str | None = None
        if i < len(proxy_lines):
            try:
                proxy_url = parse_proxy_line(proxy_lines[i])
            except ValueError:
                pass
        preview = line[:12] + "…" if len(line) > 12 else line
        _log(f"twitter #{row}: проверка {preview}…", "warn")
        if _twitter_line_valid(line, row=row, proxy_url=proxy_url, log=_log):
            report.kept_lines.append(line)
            report.kept += 1
            _log(f"twitter #{row}: OK", "ok")
        else:
            report.removed_count += 1
            report.removed_details.append(f"#{row} {preview}")

    if rewrite_file and twitter_path.is_file():
        twitter_path.write_text(
            "\n".join(report.kept_lines) + ("\n" if report.kept_lines else ""),
            encoding="utf-8",
        )

    eth_lines = read_nonempty_lines(paths["eth"])
    if report.kept and eth_lines and len(report.kept_lines) != len(eth_lines):
        _log(
            f"Внимание: рабочих twitter ({len(report.kept_lines)}) ≠ "
            f"кошельков ({len(eth_lines)}) — выровняйте строки в data/*.txt",
            "warn",
        )
    return report


def _write_eth_lines_file(eth_path: Path, lines: list[str]) -> None:
    eth_path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(lines)
    if text:
        text += "\n"
    eth_path.write_text(text, encoding="utf-8")


def import_wallet_files(
    db: Database,
    data_dir: Path | str | None = None,
    *,
    require_proxy: bool = True,
    require_eth: bool = True,
    validate_twitter: bool = True,
    generate_missing_eth: bool = False,
    write_eth_file: bool = True,
    skip_proxy_dns: bool = False,
    progress_log: Callable[[str], None] | None = None,
) -> ImportReport:
    """
    Строка N во всех файлах = один аккаунт (1:1 прокси).
    generate_missing_eth: если в wallets_eth.txt нет строки N — сгенерировать EVM.
    write_eth_file: дописать сгенерированные ключи в wallets_eth.txt.
    """
    paths = resolve_data_paths(Path(data_dir) if data_dir else None)
    report = ImportReport()

    required = ("eth", "polkadot", "proxies")
    missing = [name for name in required if not paths[name].is_file()]
    optional_missing = [name for name, p in paths.items() if name not in required and not p.is_file()]
    if optional_missing:
        report.warnings.append(
            "Опциональные файлы не найдены (будут пусты): " + ", ".join(optional_missing)
        )
    if missing:
        report.errors.append(
            "Не найдены файлы: "
            + ", ".join(
                f"{name} ({paths[name]})" for name in missing
            )
        )
        return report

    eth_lines = read_nonempty_lines(paths["eth"])
    dot_lines = read_nonempty_lines(paths["polkadot"])
    proxy_lines = read_nonempty_lines(paths["proxies"])
    twitter_lines = read_nonempty_lines(paths["twitter"])
    discord_lines = read_nonempty_lines(paths["discord"])

    n = max(
        len(eth_lines),
        len(dot_lines),
        len(proxy_lines),
        len(twitter_lines),
        len(discord_lines),
    )
    report.line_count = n

    if n == 0:
        report.errors.append("Все файлы пусты")
        return report

    if len(proxy_lines) < n and require_proxy:
        report.warnings.append(
            f"Прокси ({len(proxy_lines)}) меньше строк ({n}) — часть аккаунтов без proxy"
        )

    eth_out_lines: list[str] = list(eth_lines)
    while len(eth_out_lines) < n:
        eth_out_lines.append("")

    bulk = n >= 10
    fast_twitter = bulk and validate_twitter
    if skip_proxy_dns or bulk:
        skip_proxy_dns = True

    def _progress(msg: str) -> None:
        if progress_log:
            progress_log(msg)

    if validate_twitter and n > 1:
        est_sec = n * (4 if fast_twitter else 12)
        _progress(
            f"Проверка twitter: ~{n} токенов, ориентир ~{max(1, est_sec // 60)} мин "
            f"({'быстрый режим' if fast_twitter else 'полный'})…"
        )

    for i in range(n):
        row = i + 1
        try:
            if progress_log and (row == 1 or row % 5 == 0 or row == n):
                _progress(
                    f"[{row}/{n}] импорт… "
                    f"(создано {report.created}, обновлено {report.updated})"
                )
            evm_address: str | None = None
            evm_key: str | None = None
            if i < len(eth_lines):
                evm_address, evm_key = parse_eth_line(eth_lines[i])

            substrate_address: str | None = None
            substrate_seed: str | None = None
            if i < len(dot_lines):
                try:
                    substrate_address, substrate_seed = parse_polkadot_line(dot_lines[i])
                except ValueError as exc:
                    report.warnings.append(f"Строка {row}: Polkadot — {exc}")

            proxy_url: str | None = None
            if i < len(proxy_lines):
                try:
                    proxy_url = parse_proxy_line(proxy_lines[i])
                    if not skip_proxy_dns:
                        ok_dns, dns_msg = check_proxy_dns(proxy_url)
                        if not ok_dns:
                            report.warnings.append(
                                f"Строка {i + 1} ({FILE_PROXIES}): {dns_msg}"
                            )
                except ValueError as exc:
                    report.errors.append(f"Строка {i + 1} ({FILE_PROXIES}): {exc}")
                    report.skipped += 1
                    continue
            elif require_proxy:
                report.skipped += 1
                report.errors.append(f"Строка {row}: нет прокси в {FILE_PROXIES}")
                continue

            twitter: dict[str, str | None] = {}
            twitter_rejected_row = False
            if i < len(twitter_lines):
                twitter = parse_twitter_line(twitter_lines[i])
                if validate_twitter and twitter.get("twitter_token"):
                    if progress_log and (row == 1 or row % 10 == 0):
                        _progress(f"[{row}/{n}] twitter…")
                    if not _twitter_line_valid(
                        twitter_lines[i],
                        row=row,
                        proxy_url=proxy_url,
                        fast=fast_twitter,
                    ):
                        twitter_rejected_row = True
                        report.twitter_rejected += 1
                        report.warnings.append(
                            f"Строка {row}: twitter не прошёл проверку X — "
                            f"всё равно в БД (Connect X попробует OAuth)"
                        )

            discord: dict[str, str | None] = {}
            if i < len(discord_lines):
                discord = parse_discord_line(discord_lines[i])

            existing_id: int | None = None
            if proxy_url:
                existing_id = db.find_account_id_by_proxy_url(proxy_url)
            if evm_address:
                with db.connection() as conn:
                    row_exist = conn.execute(
                        "SELECT id FROM accounts WHERE lower(evm_address)=?",
                        (evm_address.lower(),),
                    ).fetchone()
                    if row_exist:
                        existing_id = int(row_exist["id"])

            if existing_id is not None and not evm_address:
                bundle = db.get_account_bundle(existing_id)
                if bundle:
                    evm_address = str(bundle["evm_address"])
                    evm_key = bundle["evm_private_key"]

            if not evm_address:
                if generate_missing_eth:
                    evm_address, evm_key = generate_evm_wallet()
                    report.generated_eth += 1
                    key_line = evm_key[2:] if evm_key.startswith("0x") else evm_key
                    eth_out_lines[i] = key_line
                elif require_eth:
                    report.skipped += 1
                    report.errors.append(f"Строка {row}: нет EVM в {FILE_ETH}")
                    continue
                else:
                    report.skipped += 1
                    report.errors.append(f"Строка {row}: нет EVM данных")
                    continue

            if existing_id is not None:
                update_fields: dict[str, str | None] = {}
                if evm_key:
                    update_fields["evm_private_key"] = evm_key
                if substrate_seed:
                    update_fields["substrate_seed"] = substrate_seed
                if substrate_address:
                    update_fields["substrate_address"] = substrate_address
                if i < len(twitter_lines) and twitter.get("twitter_token"):
                    # Восстановить twitter из data/ (в т.ч. если ранее сняли с аккаунта)
                    update_fields["twitter_token"] = twitter.get("twitter_token")
                    update_fields["twitter_username"] = twitter.get("twitter_username")
                    update_fields["twitter_password"] = twitter.get("twitter_password")
                if discord.get("discord_token") is not None:
                    update_fields["discord_token"] = discord.get("discord_token")
                if discord.get("discord_username") is not None:
                    update_fields["discord_username"] = discord.get("discord_username")
                if discord.get("discord_password") is not None:
                    update_fields["discord_password"] = discord.get("discord_password")
                if proxy_url:
                    update_fields["proxy_url"] = proxy_url

                if update_fields:
                    db.update_account(existing_id, **update_fields)
                report.updated += 1
                continue

            db.add_account(
                evm_address=evm_address,
                evm_private_key=evm_key,
                substrate_seed=substrate_seed,
                substrate_address=substrate_address,
                proxy_url=proxy_url,
                twitter_token=twitter.get("twitter_token"),
                twitter_username=twitter.get("twitter_username"),
                twitter_password=twitter.get("twitter_password"),
                discord_token=discord.get("discord_token"),
                discord_username=discord.get("discord_username"),
                discord_password=discord.get("discord_password"),
                require_proxy=require_proxy,
            )
            report.created += 1
            if generate_missing_eth and evm_key and not eth_out_lines[i]:
                key_line = evm_key[2:] if evm_key.startswith("0x") else evm_key
                eth_out_lines[i] = key_line
        except ProxyAlreadyAssignedError as exc:
            report.skipped += 1
            report.errors.append(f"Строка {row}: {exc}")
        except Exception as exc:  # noqa: BLE001
            import sqlite3

            report.skipped += 1
            if isinstance(exc, sqlite3.IntegrityError):
                report.errors.append(f"Строка {row}: дубликат EVM или прокси")
            else:
                report.errors.append(f"Строка {row}: {exc}")

    _progress(
        f"Готово: создано {report.created}, обновлено {report.updated}, "
        f"пропущено {report.skipped}"
    )

    if (
        write_eth_file
        and generate_missing_eth
        and report.generated_eth
        and paths["eth"].parent.exists()
    ):
        _write_eth_lines_file(paths["eth"], eth_out_lines[:n])
        report.warnings.append(
            f"Записано {n} строк в {paths['eth'].name} (в т.ч. сгенерированные EVM)"
        )

    return report


def build_database_from_data(
    db: Database,
    data_dir: Path | str | None = None,
    *,
    validate_twitter: bool = False,
    progress_log: Callable[[str], None] | None = None,
) -> ImportReport:
    """Собрать/обновить konnex.db из data/: прокси + twitter + discord; EVM генерируется при нехватке."""
    return import_wallet_files(
        db,
        data_dir,
        require_proxy=True,
        require_eth=False,
        validate_twitter=validate_twitter,
        generate_missing_eth=True,
        write_eth_file=True,
        skip_proxy_dns=True,
        progress_log=progress_log,
    )


def sync_twitter_tokens_from_data(
    db: Database,
    data_dir: Path | str | None = None,
    *,
    account_ids: list[int] | None = None,
    overwrite: bool = False,
) -> tuple[int, int]:
    """
    Подтянуть twitter из data/twitter.txt в БД по номеру строки (account id = строка N).
    Без проверки X API — для Connect X на фарме.
    Returns (updated, skipped_no_line).
    """
    paths = resolve_data_paths(Path(data_dir) if data_dir else None)
    twitter_lines = read_nonempty_lines(paths["twitter"])
    accounts = db.list_accounts()
    if account_ids:
        wanted = set(account_ids)
        accounts = [a for a in accounts if int(a["id"]) in wanted]

    updated = 0
    skipped = 0
    for acc in accounts:
        aid = int(acc["id"])
        idx = aid - 1
        if idx < 0 or idx >= len(twitter_lines):
            skipped += 1
            continue
        if not overwrite and (acc["twitter_token"] or "").strip():
            continue
        tw = parse_twitter_line(twitter_lines[idx])
        token = (tw.get("twitter_token") or "").strip()
        if not token:
            skipped += 1
            continue
        db.update_account(
            aid,
            twitter_token=token,
            twitter_username=tw.get("twitter_username"),
            twitter_password=tw.get("twitter_password"),
        )
        updated += 1
    return updated, skipped


def preview_data_row_counts(data_dir: Path | str | None = None) -> dict[str, int]:
    paths = resolve_data_paths(Path(data_dir) if data_dir else None)
    counts = {
        name: len(read_nonempty_lines(paths[name]))
        for name in ("eth", "polkadot", "proxies", "twitter", "discord")
        if paths[name].is_file()
    }
    counts["accounts_planned"] = max(counts.values()) if counts else 0
    return counts
