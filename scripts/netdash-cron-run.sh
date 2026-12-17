#!/bin/bash
# netdash 定时任务统一包装器（2026-12-10）
# 用法: netdash-cron-run.sh <任务名> <命令...>
# 功能: 执行超时保护、执行状态记录（时间/耗时/退出码/日志尾部）、临时禁用
# 环境变量: CRON_TIMEOUT 超时秒数（默认 300）
set -u
NAME="${1:-}"; shift 2>/dev/null || true
if [ -z "$NAME" ] || [ $# -eq 0 ]; then
    echo "用法: $0 <任务名> <命令...>" >&2
    exit 2
fi
LIMIT="${CRON_TIMEOUT:-300}"
STATE=/var/lib/netdash-cron.json
LOGDIR=/var/log/netdash-cron
LOGFILE="$LOGDIR/$NAME.log"
DISABLED=/etc/netdash/cron-disabled.json
mkdir -p "$LOGDIR" 2>/dev/null || true

_st_update() {
    python3 - "$STATE" "$NAME" "$@" <<'PY' 2>/dev/null || true
import json, os, sys
p, name = sys.argv[1], sys.argv[2]
start, end, dur, rc = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
tail = ""
if len(sys.argv) > 7:
    try:
        with open(sys.argv[7], encoding="utf-8", errors="replace") as f:
            tail = "".join(f.readlines()[-40:])
    except Exception:
        pass
d = {}
try:
    if os.path.exists(p):
        d = json.load(open(p)) or {}
except Exception:
    d = {}
d[name] = {"start": start, "end": end, "dur": dur, "rc": rc, "tail": tail}
tmp = p + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(d, f, ensure_ascii=False, indent=1)
os.replace(tmp, p)
PY
}

# ── 临时禁用 ──
if [ -f "$DISABLED" ]; then
    if python3 - "$DISABLED" "$NAME" <<'PY' 2>/dev/null
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    names = d if isinstance(d, list) else (d.get("disabled") or [])
    sys.exit(0 if sys.argv[2] in names else 1)
except Exception:
    sys.exit(1)
PY
    then
        NOW=$(date +%s)
        _st_update "$NOW" "$NOW" 0 0
        echo "[$(date '+%F %T')] 已禁用，跳过执行" >> "$LOGFILE"
        exit 0
    fi
fi

# 日志滚动（>1MB 保留尾部）
if [ -f "$LOGFILE" ] && [ "$(stat -c%s "$LOGFILE" 2>/dev/null || echo 0)" -gt 1048576 ]; then
    tail -n 3000 "$LOGFILE" > "$LOGFILE.tmp" 2>/dev/null && mv -f "$LOGFILE.tmp" "$LOGFILE"
fi

START=$(date +%s)
echo "===== [$(date '+%F %T')] 开始: $* =====" >> "$LOGFILE"
timeout "$LIMIT" "$@" >> "$LOGFILE" 2>&1
RC=$?
END=$(date +%s)
DUR=$((END - START))
if [ "$RC" -eq 124 ]; then
    echo "===== [$(date '+%F %T')] ❌ 超时（>${LIMIT}s） =====" >> "$LOGFILE"
else
    echo "===== [$(date '+%F %T')] 结束 rc=$RC 耗时 ${DUR}s =====" >> "$LOGFILE"
fi
_st_update "$START" "$END" "$DUR" "$RC" "$LOGFILE"
exit 0