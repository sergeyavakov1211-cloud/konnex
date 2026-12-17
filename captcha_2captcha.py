"""2captcha.com — решение hCaptcha для Discord join."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from proxy_utils import ProxyEndpoint, split_proxy_endpoint

API_IN = "https://2captcha.com/in.php"
API_RES = "https://2captcha.com/res.php"

PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_KEY_FILE = PROJECT_DIR / "data" / "2captcha.txt"

LogFn = Callable[[str, str], None]


class TwoCaptchaError(Exception):
    pass


def load_2captcha_api_key(
    *,
    key_file: Path | None = None,
    env_var: str = "CAPTCHA_2_API_KEY",
) -> str | None:
    """Ключ из data/2captcha.txt (одна строка) или переменной окружения."""
    env = (os.environ.get(env_var) or os.environ.get("TWOCAPTCHA_API_KEY") or "").strip()
    if env:
        return env
    for path in (key_file, DEFAULT_KEY_FILE, PROJECT_DIR / "2captcha.txt"):
        if not path or not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                return line
    return None


def _http_get(params: dict[str, str], timeout: float = 60) -> dict:
    qs = urllib.parse.urlencode(params)
    url = f"{API_RES}?{qs}"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"status": 0, "request": raw}


def _http_post(params: dict[str, str], timeout: float = 60) -> dict:
    body = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(API_IN, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        if raw.startswith("OK|"):
            return {"status": 1, "request": raw.split("|", 1)[1]}
        return {"status": 0, "request": raw}


def _proxy_for_2captcha(proxy_url: str | None) -> tuple[str | None, str | None]:
    """2captcha: proxy=login:pass@host:port, proxytype=HTTP."""
    if not proxy_url:
        return None, None
    try:
        ep: ProxyEndpoint = split_proxy_endpoint(proxy_url)
    except Exception:
        return None, None
    if ep.auth:
        return f"{ep.auth[0]}:{ep.auth[1]}@{ep.hostname}:{ep.port}", "HTTP"
    return f"{ep.hostname}:{ep.port}", "HTTP"


def solve_hcaptcha_2captcha(
    api_key: str,
    *,
    sitekey: str,
    pageurl: str = "https://discord.com/channels/@me",
    rqdata: str | None = None,
    proxy_url: str | None = None,
    timeout_sec: float = 180,
    poll_interval: float = 5.0,
    log: LogFn | None = None,
) -> str:
    """
    Возвращает токен hCaptcha (P1_…).
    rqdata — captcha_rqdata из ответа Discord (обязательно для enterprise).
    """
    _log = log or (lambda _m, _l: None)
    if not api_key.strip():
        raise TwoCaptchaError("Пустой 2captcha API key")

    submit: dict[str, str] = {
        "key": api_key.strip(),
        "method": "hcaptcha",
        "sitekey": sitekey,
        "pageurl": pageurl,
        "json": "1",
    }
    if rqdata:
        submit["data"] = rqdata
    proxy_str, proxy_type = _proxy_for_2captcha(proxy_url)
    if proxy_str:
        submit["proxy"] = proxy_str
        submit["proxytype"] = proxy_type or "HTTP"
        _log("2captcha: hCaptcha с тем же proxy, что и аккаунт", "warn")

    _log("2captcha: отправка hCaptcha…", "warn")
    try:
        created = _http_post(submit)
    except urllib.error.URLError as exc:
        raise TwoCaptchaError(f"2captcha in.php: {exc}") from exc

    if str(created.get("status")) != "1":
        raise TwoCaptchaError(f"2captcha in.php: {created}")

    task_id = str(created.get("request", "")).strip()
    if not task_id:
        raise TwoCaptchaError(f"2captcha: нет task id в {created}")

    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        time.sleep(poll_interval)
        try:
            polled = _http_get(
                {
                    "key": api_key.strip(),
                    "action": "get",
                    "id": task_id,
                    "json": "1",
                }
            )
        except urllib.error.URLError as exc:
            _log(f"2captcha poll: {exc}", "warn")
            continue

        if str(polled.get("status")) == "1":
            token = str(polled.get("request", "")).strip()
            if token:
                _log("2captcha: hCaptcha решена", "ok")
                return token
        req = str(polled.get("request", ""))
        if req == "CAPCHA_NOT_READY":
            continue
        if req.startswith("ERROR_"):
            raise TwoCaptchaError(f"2captcha: {req}")

    raise TwoCaptchaError(f"2captcha: timeout {timeout_sec:.0f}s (task {task_id})")
