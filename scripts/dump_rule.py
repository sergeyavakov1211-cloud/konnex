import json
import re
import sys
from pathlib import Path

har = Path(sys.argv[1]).read_text(encoding="utf-8")
rid = sys.argv[2]
for m in re.finditer(r'"loyaltyRule":\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', har):
    chunk = m.group(0)
    if rid in chunk:
        print(chunk[:2000])
        break
else:
    idx = har.find(rid)
    print(har[idx : idx + 1500] if idx >= 0 else "not found")
