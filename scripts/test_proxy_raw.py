"""Быстрая проверка ProxyShard без парсера Konnex."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from urllib.parse import quote

from curl_cffi import requests as cr

from proxy_utils import parse_proxy_line, split_proxy_endpoint, fix_proxyshard_host
from urllib.parse import urlparse, unquote


def main() -> None:
    lines = [
        l.strip()
        for l in Path("data/proxies.txt").read_text(encoding="utf-8").splitlines()
        if l.strip() and not l.startswith("#")
    ]
    if not lines:
        print("proxies.txt пуст")
        return

    raw = lines[0]
    print("raw:", raw[:50], "...")

    # Парсинг Konnex
    url = parse_proxy_line(raw)
    p = urlparse(url)
    user = unquote(p.username or "")
    passwd = unquote(p.password or "")
    print("parsed host:", p.hostname, "user:", user[:50], "pass_len:", len(passwd))

    tests: list[tuple[str, str, tuple[str, str] | None]] = []

    # 1) как в боте (resident после fix)
    ep = split_proxy_endpoint(url, use_resolved_ip=False)
    tests.append(("bot split_proxy", ep.url, ep.auth))

    # 2) relay-eu без замены хоста
    if "@" in raw and not raw.startswith("http"):
        raw_url = "http://" + raw
    else:
        raw_url = raw
    pr = urlparse(raw_url if raw_url.startswith("http") else "http://" + raw)
    relay_host = pr.hostname or "relay-eu.proxyshard.com"
    tests.append(
        (
            "relay-eu original",
            f"http://{relay_host}:{pr.port or 8080}",
            (user, passwd),
        )
    )

    # 3) credentials в URL
    u = f"http://{quote(user, safe='')}:{quote(passwd, safe='')}@{p.hostname}:{p.port or 8080}"
    tests.append(("creds in URL", u, None))

    for label, proxy, auth in tests:
        try:
            r = cr.get(
                "http://api.ipify.org?format=json",
                proxy=proxy,
                proxy_auth=auth,
                impersonate="chrome124",
                timeout=20,
            )
            print(f"[{label}] HTTP {r.status_code} {r.text[:60]}")
        except Exception as exc:  # noqa: BLE001
            print(f"[{label}] ERR {str(exc)[:90]}")

    # whitelist без логина
    for host in ("resident.proxyshard.com", "relay-eu.proxyshard.com"):
        try:
            r = cr.get(
                "http://api.ipify.org?format=json",
                proxy=f"http://{host}:8080",
                impersonate="chrome124",
                timeout=15,
            )
            print(f"[noauth {host}] HTTP {r.status_code} {r.text[:60]}")
        except Exception as exc:  # noqa: BLE001
            print(f"[noauth {host}] ERR {str(exc)[:70]}")


if __name__ == "__main__":
    main()
