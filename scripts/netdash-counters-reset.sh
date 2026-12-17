#!/bin/bash
# 每日清零 nft 计数器显示基线（MSS / 放行连接），避免"无限增长"
set -u
F=/var/lib/netdash-counters.json
[ -f "$F" ] || exit 0
python3 - << 'PY'
import json
F = "/var/lib/netdash-counters.json"
try:
    with open(F) as f:
        d = json.load(f)
    d["base"] = dict(d.get("raw") or {})
    with open(F, "w") as f:
        json.dump(d, f, ensure_ascii=False)
except Exception:
    pass
PY
