"""Парсинг и проверка proxy URL (в т.ч. ProxyShard)."""
from __future__ import annotations

import re
import socket
import subprocess
import sys
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlparse

def normalize_proxy_url(url: str) -> str:
    u = url.strip()
    if not u:
        raise ValueError("Пустой proxy URL")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "http://" + u
    parsed = urlparse(u)
    if not parsed.hostname:
        raise ValueError(f"Некорректный proxy: {url}")
    return u


@dataclass
class ProxyEndpoint:
    """Прокси без логина в URL — auth отдельно для curl_cffi proxy_auth."""

    url: str  # http://host:port
    auth: tuple[str, str] | None
    hostname: str
    port: int

    @property
    def display(self) -> str:
        if self.auth:
            return f"{self.auth[0][:24]}…@{self.hostname}:{self.port}"
        return f"{self.hostname}:{self.port}"

_PROXYSHARD_COLON_RE = re.compile(
    r"^([a-zA-Z0-9.-]+\.proxyshard\.com):(\d+):([^:]+):(.+)$"
)
# Запасной хост только если relay-eu не резолвится (у многих планов auth привязан к relay-eu)
_PROXYSHARD_HOST_FALLBACK = {
    "relay-eu.proxyshard.com": "resident.proxyshard.com",
}


def parse_proxy_line(line: str) -> str:
    """
    Поддерживаемые форматы:
    - http://user:pass@host:port
    - user:pass@host:port
    - host:port:user:pass  (ProxyShard из панели)
    """
    raw = line.strip()
    if not raw or raw.startswith("#"):
        raise ValueError("Пустая строка прокси")

    m = _PROXYSHARD_COLON_RE.match(raw)
    if m:
        host, port, user, password = m.group(1), m.group(2), m.group(3), m.group(4)
        user_q = quote(user, safe="")
        pass_q = quote(password, safe="")
        return normalize_proxy_url(f"http://{user_q}:{pass_q}@{host}:{port}")

    url = normalize_proxy_url(raw)
    url = fix_proxyshard_host(url)
    _warn_if_incomplete_proxyshard_login(url)
    return url


def _warn_if_incomplete_proxyshard_login(proxy_url: str) -> None:
    parsed = urlparse(proxy_url)
    if not parsed.hostname or "proxyshard.com" not in (parsed.hostname or ""):
        return
    user = unquote(parsed.username or "")
    if user and "plan-" in user and "-sid-" not in user:
        raise ValueError(
            f"Неполный логин прокси «{user}»: в ProxyShard логин всегда содержит "
            "-sid-... (скопируйте строку целиком из Proxy list, не сокращайте)"
        )


def fix_proxyshard_host(proxy_url: str) -> str:
    """
    ProxyShard: relay-eu часто рабочий (auth к hostname).
    resident — только если relay-eu не резолвится в DNS.
    """
    parsed = urlparse(normalize_proxy_url(proxy_url))
    host = parsed.hostname or ""
    replacement = _PROXYSHARD_HOST_FALLBACK.get(host)
    if not replacement:
        return normalize_proxy_url(proxy_url)
    if resolve_proxy_host_ips(host):
        return normalize_proxy_url(proxy_url)
    netloc = parsed.netloc.replace(host, replacement, 1)
    fixed = parsed._replace(netloc=netloc).geturl()
    return normalize_proxy_url(fixed)


def proxy_hostname(proxy_url: str) -> str:
    return urlparse(normalize_proxy_url(proxy_url)).hostname or ""


def _resolve_via_public_dns(host: str, server: str = "8.8.8.8") -> list[str]:
    """Публичный DNS (8.8.8.8), если системный не отдаёт proxyshard."""
    if sys.platform == "win32":
        try:
            ps = (
                f"Resolve-DnsName -Name '{host}' -Server {server} -Type A -ErrorAction Stop "
                "| Select-Object -ExpandProperty IPAddress"
            )
            flags = subprocess.CREATE_NO_WINDOW
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=flags,
            )
            ips = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
            ips = [ip for ip in ips if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip)]
            if ips:
                return ips
        except (OSError, subprocess.TimeoutExpired):
            pass

    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    try:
        proc = subprocess.run(
            ["nslookup", host, server],
            capture_output=True,
            text=True,
            timeout=12,
            creationflags=flags,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = (proc.stdout or "") + (proc.stderr or "")
    if "non-existent domain" in text.lower():
        return []
    ips: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s.lower().startswith("address:"):
            continue
        ip = s.split(":", 1)[-1].strip()
        if ip == server or not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
            continue
        if ip not in ips:
            ips.append(ip)
    return ips


def resolve_proxy_host_ips(host: str) -> list[str]:
    try:
        socket.setdefaulttimeout(5)
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = list({item[4][0] for item in infos if item[4]})
        if ips:
            return ips
    except OSError:
        pass
    finally:
        socket.setdefaulttimeout(None)
    return _resolve_via_public_dns(host)


def _proxy_use_hostname_only(host: str) -> bool:
    """ProxyShard/ProxyWing: CONNECT по IP:port часто даёт curl (7), нужен hostname."""
    h = (host or "").lower()
    return (
        "proxyshard.com" in h
        or "proxywing.com" in h
        or h.endswith(".proxyshard.com")
    )


def split_proxy_endpoint(proxy_url: str, *, use_resolved_ip: bool = True) -> ProxyEndpoint:
    """Разбор URL; IP подставляем только если DNS не видит хост (не для ProxyShard)."""
    url = fix_proxyshard_host(proxy_url)
    parsed_host = urlparse(normalize_proxy_url(url)).hostname or ""
    if _proxy_use_hostname_only(parsed_host):
        use_resolved_ip = False
    elif use_resolved_ip:
        url = proxy_url_with_resolved_ip(url)
    parsed = urlparse(normalize_proxy_url(url))
    host = parsed.hostname or ""
    port = parsed.port or 8080
    scheme = parsed.scheme or "http"
    auth = None
    if parsed.username is not None:
        auth = (
            unquote(parsed.username),
            unquote(parsed.password or ""),
        )
    base = f"{scheme}://{host}:{port}"
    return ProxyEndpoint(url=base, auth=auth, hostname=host, port=port)


def proxy_url_with_resolved_ip(proxy_url: str) -> str:
    """
    Если системный DNS не видит хост, подставляем IP с 8.8.8.8 (curl иначе error 5).
    """
    url = fix_proxyshard_host(proxy_url)
    parsed = urlparse(url)
    host = parsed.hostname
    if not host or re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
        return url
    ips = resolve_proxy_host_ips(host)
    if not ips:
        return url
    netloc = parsed.netloc.replace(host, ips[0], 1)
    return urlparse(url)._replace(netloc=netloc).geturl()


def check_proxy_dns(proxy_url: str, timeout: float = 5.0) -> tuple[bool, str]:
    """Проверка, что хост прокси резолвится (системный или 8.8.8.8 DNS)."""
    host = proxy_hostname(proxy_url)
    if not host:
        return False, "не удалось извлечь hostname из proxy URL"
    ips = resolve_proxy_host_ips(host)
    if ips:
        return True, f"{host} -> {ips[0]}"
    return False, f"DNS не находит «{host}» (ни системный, ни 8.8.8.8)"


def format_proxy_resolve_hint(proxy_url: str) -> str:
    host = proxy_hostname(proxy_url)
    hints = [
        f"Хост прокси «{host}» не резолвится (curl error 5).",
        "Проверьте data/proxies.txt — скопируйте свежую строку из панели ProxyShard.",
        "Смените DNS на ПК (1.1.1.1 или 8.8.8.8), если основной DNS режет поддомены.",
    ]
    if host and host in _PROXYSHARD_HOST_FALLBACK:
        hints.append(
            f"Замените хост на {_PROXYSHARD_HOST_FALLBACK[host]} (relay-eu снят с DNS)."
        )
    return " ".join(hints)


def fetch_public_ip(timeout: float = 10.0) -> str | None:
    try:
        import httpx

        r = httpx.get("https://api.ipify.org?format=json", timeout=timeout)
        if r.status_code == 200:
            return r.json().get("ip")
    except Exception:  # noqa: BLE001
        pass
    return None


def probe_proxy_endpoint(
    proxy_url: str,
    *,
    impersonate: str = "chrome124",
    timeout: float = 20.0,
) -> tuple[ProxyEndpoint | None, str]:
    """
    Проверка прокси: сначала с логином, затем без (IP whitelist в панели ProxyShard).
    Возвращает (рабочий endpoint, диагностика).
    """
    from curl_cffi import requests as curl_requests

    url = fix_proxyshard_host(proxy_url)
    test_url = "http://api.ipify.org?format=json"
    parsed_host = urlparse(normalize_proxy_url(url)).hostname or ""
    hostname_only = _proxy_use_hostname_only(parsed_host)

    def _try(endpoint: ProxyEndpoint) -> tuple[bool, str]:
        try:
            r = curl_requests.get(
                test_url,
                proxy=endpoint.url,
                proxy_auth=endpoint.auth,
                impersonate=impersonate,
                timeout=timeout,
            )
            if r.status_code == 200 and "ip" in (r.text or ""):
                return True, r.text.strip()
            if r.status_code == 407:
                return False, "407 Invalid credentials (проверьте логин/пароль в proxies.txt)"
            return False, f"HTTP {r.status_code}"
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            if "Invalid credentials" in msg or "response 407" in msg:
                return False, "407 Invalid credentials (логин/пароль не приняты прокси-провайдером)"
            return False, msg[:200]

    def _connection_error(detail: str) -> bool:
        low = detail.lower()
        return (
            "curl: (7)" in low
            or "could not connect" in low
            or "failed to connect" in low
            or "connection refused" in low
        )

    modes: list[tuple[bool, str]] = [(False, "hostname")]
    if not hostname_only:
        modes.append((True, "resolved-ip"))

    last_detail = ""
    last_ep: ProxyEndpoint | None = None
    for use_ip, _label in modes:
        ep = split_proxy_endpoint(url, use_resolved_ip=use_ip)
        ok, detail = _try(ep)
        last_detail, last_ep = detail, ep
        if ok:
            return ep, detail
        if use_ip is False and _connection_error(detail) and not hostname_only:
            continue
        break

    ep = last_ep or split_proxy_endpoint(url, use_resolved_ip=False)
    if ep.auth:
        ep_no_auth = ProxyEndpoint(
            url=ep.url, auth=None, hostname=ep.hostname, port=ep.port
        )
        ok2, detail2 = _try(ep_no_auth)
        if ok2:
            return ep_no_auth, f"IP whitelist (без логина): {detail2}"
        last_detail = detail2

    pub = fetch_public_ip()
    extra = (
        f" Публичный IP ПК: {pub} — добавьте в Whitelist панели прокси, "
        "если используете авторизацию по IP."
        if pub
        else ""
    )
    if _connection_error(last_detail) and hostname_only:
        extra += (
            " ProxyShard: подключение только по hostname (не по IP). "
            "Скопируйте свежую строку из Proxy list."
        )
    return None, f"{last_detail}.{extra}"


def format_proxy_auth_hint(proxy_url: str) -> str:
    ep = split_proxy_endpoint(proxy_url, use_resolved_ip=False)
    _, diag = probe_proxy_endpoint(proxy_url, timeout=12.0)
    return (
        f"Прокси не работает ({ep.display}). {diag} "
        "Скопируйте новую строку из ProxyShard → Proxy list (логин+пароль целиком) "
        "в data/proxies.txt → py -3 main.py --import-data"
    )
