"""Extract loyalty rule names from Hub HAR."""
import json
import re
import sys
from pathlib import Path

har = Path(sys.argv[1])
data = json.loads(har.read_text(encoding="utf-8"))
rules: dict[str, str] = {}
for entry in data.get("log", {}).get("entries", []):
    text = entry.get("response", {}).get("content", {}).get("text") or ""
    for m in re.finditer(r'"name":"([^"]{3,80})"[^}]{0,200}?"id":"([a-f0-9-]{36})"', text):
        rules.setdefault(m.group(1), m.group(2))
    for m in re.finditer(
        r'"loyaltyRule":\{[^}]{0,800}?"id":"([a-f0-9-]{36})"[^}]{0,400}?"name":"([^"]{3,80})"',
        text,
    ):
        rules.setdefault(m.group(2), m.group(1))

for name in sorted(rules, key=lambda x: x.lower()):
    low = name.lower()
    if any(
        k in low
        for k in (
            "nucleus",
            "discord",
            "limited",
            "sign in",
            "join",
            "konnex",
            "temporary",
        )
    ):
        print(f"{rules[name]}  {name}")

completes = []
for entry in data.get("log", {}).get("entries", []):
    url = entry.get("request", {}).get("url", "")
    if "/loyalty/rules/" in url and url.endswith("/complete"):
        rid = url.split("/loyalty/rules/")[1].split("/")[0]
        completes.append(rid)

if completes:
    print("\n--- complete POST ---")
    for rid in completes:
        print(rid)

if len(sys.argv) > 2:
    want = set(sys.argv[2:])
    blob = har.read_text(encoding="utf-8")
    for rid in want:
        m = re.search(rf'"id":"{rid}"[^}}]{{0,2000}}', blob)
        print(f"\n=== {rid} ===")
        print(m.group(0)[:1200] if m else "not found")
