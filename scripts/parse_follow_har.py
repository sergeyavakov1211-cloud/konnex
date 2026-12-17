"""Parse follow-X rules from hub claim HAR."""
import json
import re
import sys
from pathlib import Path

har_path = Path(sys.argv[1])
blob = har_path.read_text(encoding="utf-8")
data = json.loads(blob)

for rid in (
    "a5441e96-76aa-4fae-850c-04666ed8ec1f",
    "c4c38ed7-3bc3-4ea0-b792-aa31e1f2924c",
    "35737bae-e155-47a2-aa78-2dffcba9ec95",
):
    print(f"\n=== {rid} ===")
    for m in re.finditer(rf'"id":"{rid}"[^}}]{{0,1200}}', blob):
        print(m.group(0)[:500])

print("\n--- drip_x_follow rules ---")
for m in re.finditer(r'"type":"drip_x_follow"[^}}]{{0,800}}', blob):
    chunk = m.group(0)
    name = re.search(r'"name":"([^"]+)"', chunk)
    rid = re.search(r'"id":"([a-f0-9-]{36})"', chunk)
    meta = re.search(r'"metadata":(\{[^}}]+\})', chunk)
    print(rid.group(1) if rid else "?", name.group(1) if name else "?")
    if meta:
        print("  meta:", meta.group(1)[:300])

print("\n--- X API follow-ish ---")
for e in data["log"]["entries"]:
    url = e["request"]["url"]
    if "friendships" in url or "follow" in url.lower() and "x.com" in url:
        print(e["request"]["method"], url[:150])
