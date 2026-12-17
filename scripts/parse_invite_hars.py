"""Parse discord invite_claim + tg_invite_claim HAR."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def load_text(path: Path) -> str:
    data = json.loads(path.read_text(encoding="utf-8"))
    chunks: list[str] = []
    for entry in data.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        chunks.append(req.get("url", ""))
        resp = entry.get("response", {}).get("content", {}).get("text") or ""
        chunks.append(resp)
    return "\n".join(chunks)


def main() -> None:
    files = [
        Path(r"c:\Users\admin\Downloads\discord invite_claim.har"),
        Path(r"c:\Users\admin\Downloads\tg_invite_claim.har"),
    ]
    for path in files:
        if not path.is_file():
            print("MISSING", path)
            continue
        print("===", path.name)
        data = json.loads(path.read_text(encoding="utf-8"))
        for entry in data.get("log", {}).get("entries", []):
            url = entry.get("request", {}).get("url", "")
            method = entry.get("request", {}).get("method", "")
            if "discord.com/api" in url and "invites" in url:
                print("DISCORD_JOIN", method, url)
            if "/complete" in url and method == "POST" and "hub.konnex" in url:
                rid = re.search(
                    r"/api/loyalty/rules/([0-9a-f-]{36})/complete", url, re.I
                )
                resp = entry.get("response", {}).get("content", {}).get("text") or ""
                print("HUB_COMPLETE", rid.group(1) if rid else "?", resp[:120])

        blob = load_text(path)
        for rid in (
            "6780888e-f396-49d5-9ed5-cddce194314e",
            "e2fbb98e-9c48-464c-a3ad-fc6392ce4b14",
        ):
            m = re.search(
                rf'"id"\s*:\s*"{rid}"[^}}]{{0,1200}}?"name"\s*:\s*"([^"]+)"',
                blob,
            )
            if not m:
                m = re.search(
                    rf'"name"\s*:\s*"([^"]+)"[^}}]{{0,400}}?"id"\s*:\s*"{rid}"',
                    blob,
                )
            if m:
                print("RULE_NAME", rid, m.group(1))
            m2 = re.search(rf'"{rid}"[^}}]{{0,1500}}?"type"\s*:\s*"([^"]+)"', blob)
            if m2:
                print("RULE_TYPE", rid, m2.group(1))
            for key in ("inviteUrl", "link", "url", "telegramUrl", "discordInvite"):
                m3 = re.search(
                    rf'"{rid}"[^}}]{{0,2000}}?"{key}"\s*:\s*"([^"]+)"', blob
                )
                if m3:
                    print("RULE_LINK", rid, key, m3.group(1)[:80])
        for m in re.finditer(r"discord\.gg/([a-zA-Z0-9-]+)", blob):
            print("DISCORD_INVITE", m.group(1))
        for m in re.finditer(r"t\.me/([a-zA-Z0-9_/+]+)", blob):
            print("TG_LINK", m.group(0)[:60])
        print()


if __name__ == "__main__":
    main()
