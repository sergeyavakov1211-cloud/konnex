"""Extract follow targets for Arc + Follow X rules from HAR."""
import json
import re
import sys
from pathlib import Path

har = Path(sys.argv[1])
data = json.loads(har.read_text(encoding="utf-8"))

TARGETS = {
    "a5441e96-76aa-4fae-850c-04666ed8ec1f": "Follow Arc (Collab)",
    "c4c38ed7-3bc3-4ea0-b792-aa31e1f2924c": "Follow X",
}

for entry in data["log"]["entries"]:
    text = entry.get("response", {}).get("content", {}).get("text") or ""
    if '"type":"drip_x_follow"' not in text or len(text) < 5000:
        continue
    for rid, label in TARGETS.items():
        if rid not in text:
            continue
        # chunk around rule id
        idx = text.find(f'"id":"{rid}"')
        if idx < 0:
            continue
        chunk = text[idx : idx + 4000]
        print(f"\n=== {label} ({rid}) ===")
        for key in (
            "twitterUsername",
            "xUsername",
            "screenName",
            "twitterUserId",
            "userId",
            "href",
            "cta",
        ):
            for m in re.finditer(rf'"{key}":"([^"]*)"', chunk):
                print(f"  {key}: {m.group(1)}")
            for m in re.finditer(rf'"{key}":(\d+)', chunk):
                print(f"  {key}: {m.group(1)}")
        # href in metadata
        for m in re.finditer(r"https://(?:x\.com|twitter\.com)/([^\"/?]+)", chunk):
            print(f"  url_handle: {m.group(1)}")
