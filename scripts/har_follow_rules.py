"""Extract drip_x_follow rules from Hub HAR."""
import json
import re
import sys
from pathlib import Path

har = Path(sys.argv[1])
data = json.loads(har.read_text(encoding="utf-8"))

follow_rules: list[dict] = []
for entry in data["log"]["entries"]:
    text = entry.get("response", {}).get("content", {}).get("text") or ""
    if "drip_x_follow" not in text:
        continue
    # rules list endpoint
    if '"loyaltyRule"' in text or '"type":"drip_x_follow"' in text:
        for m in re.finditer(
            r'"id":"([a-f0-9-]{36})"[^}]{0,200}?"type":"drip_x_follow"[^}]{0,2000}',
            text,
        ):
            chunk = m.group(0)
            name = re.search(r'"name":"([^"]+)"', chunk)
            meta = re.search(r'"metadata":(\{.*?\})(?:,"amount"|,"hideInUi")', chunk)
            follow_rules.append(
                {
                    "id": m.group(1),
                    "name": name.group(1) if name else "",
                    "metadata_raw": meta.group(1)[:500] if meta else "",
                }
            )

# also single rules array
for entry in data["log"]["entries"]:
    text = entry.get("response", {}).get("content", {}).get("text") or ""
    if '"type":"drip_x_follow"' not in text:
        continue
    for m in re.finditer(
        r'\{"amount":"[^"]*".*?"type":"drip_x_follow".*?"name":"([^"]+)"',
        text,
    ):
        pass

# dedupe
seen: set[str] = set()
for r in follow_rules:
    if r["id"] in seen:
        continue
    seen.add(r["id"])
    print(r["id"], r["name"])
    print(" ", r["metadata_raw"][:400])
    print()

# find twitter screen names near drip
blob = har.read_text(encoding="utf-8")
for pat in [
    r'"twitterUsername":"([^"]+)"',
    r'"xUsername":"([^"]+)"',
    r'"screenName":"([^"]+)"',
    r'"twitterUserId":"(\d+)"',
    r'"userId":"(\d{10,})"',
]:
    hits = list(dict.fromkeys(re.findall(pat, blob)))[:20]
    if hits:
        print(pat, hits[:10])

# map rule ids to names from status failed
for rid in ("a5441e96-76aa-4fae-850c-04666ed8ec1f", "c4c38ed7-3bc3-4ea0-b792-aa31e1f2924c"):
    i = blob.find(f'"{rid}"')
    if i < 0:
        continue
    snip = blob[i : i + 800]
    nm = re.search(r'"name":"([^"]+)"', snip)
    print("rule", rid, nm.group(1) if nm else "?")
