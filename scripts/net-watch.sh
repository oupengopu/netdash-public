#!/bin/bash
# ============================================================
# 主路由网络告警看门狗 v1（2026-12-09）
# 部署位置：router /usr/local/bin/net-watch.sh
# 调度：/etc/cron.d/net-watch 每 5 分钟
#
# 检查项：
#   1. PPPoE 状态（ppp0 是否有 IPv4）
#   2. MSS 钳位（nft honk_mss 规则 + ppp0 MTU=1492）
#   3. 国内网络（baidu）
#   4. 国外网络（google，走 honk）
#   5. netdash 数据新鲜度（/api/data 的 ts，>90s 视为过期）
#
# 原则：只在状态「变化」时推送企业微信（避免刷屏）
# ============================================================
set -u

# cron 环境 PATH 不含 /usr/sbin，显式设置（否则 nft/ip 找不到）
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# 一次 Python 读取 alerts/auth + 查 /api/data 年龄，减少单行 python3 启动（2026-12-16）
eval "$(python3 - <<'PY'
import base64, json, shlex, time, urllib.request
def _q(s):
    return shlex.quote(str(s))
try:
    _a = json.load(open('/etc/netdash/alerts.json'))
except Exception:
    _a = {}
try:
    _h = json.load(open('/etc/netdash/auth.json'))
except Exception:
    _h = {}
_u = str(_h.get('user') or 'admin')
_p = str(_h.get('pass') or '')
try:
    _fh = float(_a.get('foreign_hours') or 1)
except Exception:
    _fh = 1.0
_fs = int(_fh * 3600)
_age = 999
for _ in range(3):
    try:
        _req = urllib.request.Request(
            'http://127.0.0.1:8888/api/data',
            headers={'Authorization': 'Basic ' + base64.b64encode((_u + ':' + _p).encode()).decode()})
        with urllib.request.urlopen(_req, timeout=5) as _r:
            _d = json.load(_r)
        _ts = _d.get('ts')
        if _ts:
            _t = float(_ts)
            _now = time.time()
            if _t > 1e12:
                _t /= 1000.0
            _age = int(_now - _t)
            if _age < 90:
                break
    except Exception:
        pass
    time.sleep(1)
print('_NU=' + _q(_u))
print('_NP=' + _q(_p))
print('_alerts_foreign_hours=' + _q(_fh))
print('_alerts_foreign_sec=' + str(_fs))
print('DATA_AGE=' + str(_age))
print('WECOM_KEY=' + _q(_a.get('wecom_key') or ''))
PY
)"
STATE=/var/lib/net-watch.state
LOG=/var/log/net-watch.log
LOCK=/var/lock/net-watch.lock

# 日志滚动（5MB）
if [ -f "$LOG" ] && [ "$(stat -c%s "$LOG" 2>/dev/null || echo 0)" -gt 5242880 ]; then
    mv -f "$LOG" "$LOG.old"
fi

log() { echo "[$(date '+%m-%d %H:%M:%S')] $*" >> "$LOG"; }

wecom() {
    # 走统一发送/补发队列；内部会检查 mute/maintenance 并处理失败入队
    python3 /usr/local/bin/netdash-alert-queue.py send "$1" 2>/dev/null || true
}

# 防并发（cron 重叠时只跑一个）
exec 9>"$LOCK" || exit 0
flock -n 9 || exit 0

# 读取上次状态
declare -A old
if [ -f "$STATE" ]; then
    while IFS='=' read -r k v; do
        [ -n "${k:-}" ] && old[$k]="$v"
    done < "$STATE"
fi

declare -A cur

# ── 1. PPPoE 状态 ──
PPP_IP=$(ip -4 -br addr show ppp0 2>/dev/null | awk '{print $3}' | cut -d/ -f1)
if [ -n "${PPP_IP:-}" ]; then
    cur[ppp]="up"
else
    cur[ppp]="down"
fi

# ── 2. MSS 钳位 ──
MSS_RULE=$(nft list table inet honk_mss 2>/dev/null | grep -c "maxseg size set rt mtu" || echo 0)
MTU=$(ip link show ppp0 2>/dev/null | grep -oP 'mtu \K[0-9]+' || echo 0)
if [ "${MSS_RULE:-0}" -ge 1 ] && [ "${MTU:-0}" -eq 1492 ]; then
    cur[mss]="ok"
else
    cur[mss]="bad rule=${MSS_RULE:-0} mtu=${MTU:-0}"
fi

# ── 3. 国内网络 ──
if curl -4 -s -o /dev/null --max-time 8 https://www.baidu.com 2>/dev/null; then
    cur[cndl]="ok"
else
    cur[cndl]="fail"
fi

# ── 4. 国外网络（走 honk 代理；持续 1 小时不可达才告警）──
GLOBAL_SINCE=/var/lib/net-watch.global_since
GLOBAL_ALERTED=/var/lib/net-watch.global_alerted
# 阈值已在开头随配置一起读取（_alerts_foreign_hours / _alerts_foreign_sec）
if curl -4 -s -o /dev/null --max-time 12 https://www.google.com 2>/dev/null; then
    rm -f "$GLOBAL_SINCE"
    if [ -f "$GLOBAL_ALERTED" ]; then
        cur[global]="recovered"
        rm -f "$GLOBAL_ALERTED"
    else
        cur[global]="ok"
    fi
else
    if [ ! -f "$GLOBAL_SINCE" ]; then
        date +%s > "$GLOBAL_SINCE"
    fi
    _since=$(cat "$GLOBAL_SINCE" 2>/dev/null || date +%s)
    _now=$(date +%s)
    _elapsed=$(( _now - _since ))
    if [ "$_elapsed" -ge "$_alerts_foreign_sec" ]; then
        if [ ! -f "$GLOBAL_ALERTED" ]; then
            cur[global]="fail"
            date +%s > "$GLOBAL_ALERTED"
        else
            cur[global]="fail_sent"
        fi
    else
        cur[global]="down_tmp_${_elapsed}s"
    fi
fi

# ── 5. netdash 数据新鲜度（/api/data 的 ts）──
# ── 5. netdash 数据新鲜度（重试 + 重启豁免 + 两轮去抖，防误报）──
STALE_CNT=/var/lib/net-watch.stale_cnt
# DATA_AGE 已在开头随配置一起读取（含 3 次重试）
# netdash 刚重启（<120s）视为正常，避免重启瞬间误报
_UP_US=$(systemctl show -p ActiveEnterTimestampMonotonic --value netdash 2>/dev/null | tr -dc '0-9')
if [ -n "${_UP_US:-}" ] && [ "${_UP_US:-0}" -gt 0 ] 2>/dev/null; then
    _NOW_M=$(cut -d. -f1 /proc/uptime)
    _AGE_S=$(( ${_NOW_M:-0} - ${_UP_US:-0}/1000000 ))
    if [ "${_AGE_S:-999}" -lt 120 ] 2>/dev/null; then
        DATA_AGE=0
    fi
fi
if [ "${DATA_AGE:-999}" -lt 90 ] 2>/dev/null; then
    rm -f "$STALE_CNT"
    cur[netdash]="ok"
else
    _c=$(cat "$STALE_CNT" 2>/dev/null || echo 0)
    _c=$(( ${_c:-0} + 1 ))
    echo "$_c" > "$STALE_CNT"
    if [ "$_c" -ge 2 ]; then
        cur[netdash]="stale ${DATA_AGE}s"
    else
        cur[netdash]="stale_pending"
    fi
fi

# ── 对比 + 生成告警 ──
msg=""
for k in ppp mss cndl global netdash; do
    new="${cur[$k]:-}"
    prev="${old[$k]:-}"
    [ "$new" = "$prev" ] && continue
    case "$k" in
        ppp)
            if [ "$new" = "down" ]; then msg="${msg}\n❌ PPPoE 掉线（ppp0 无 IPv4）"
            elif [ "$prev" = "down" ]; then msg="${msg}\n✅ PPPoE 已恢复（${PPP_IP:-?}）"; fi
            ;;
        mss)
            if [[ "$new" == bad* ]]; then msg="${msg}\n⚠️ MSS 钳位异常：${new}"
            elif [[ "$prev" == bad* ]]; then msg="${msg}\n✅ MSS 钳位已恢复"; fi
            ;;
        cndl)
            if [ "$new" = "fail" ]; then msg="${msg}\n❌ 国内网络中断（baidu 不可达）"
            elif [ "$prev" = "fail" ]; then msg="${msg}\n✅ 国内网络已恢复"; fi
            ;;
        global)
            if [ "$new" = "fail" ]; then msg="${msg}\n❌ 国外网络中断（持续 ${_alerts_foreign_hours:-1} 小时以上，google 不可达）"
            elif [ "$new" = "recovered" ]; then msg="${msg}\n✅ 国外网络已恢复"; fi
            ;;
        netdash)
            if [[ "$new" == stale\ [0-9]* ]]; then
                if [[ "$prev" != stale\ [0-9]* ]]; then
                    msg="${msg}\n⚠️ netdash 数据过期：${new}（已连续 2 轮不可用）"
                fi
            elif [ "$new" = "ok" ] && [[ "$prev" == stale\ [0-9]* ]]; then
                msg="${msg}\n✅ netdash 数据已恢复"
            fi
            ;;
    esac
done

_extra=$(python3 /usr/local/bin/net-watch-extra.py 2>>"$LOG")
if [ -n "$_extra" ]; then
    if [ -n "$msg" ]; then msg="${msg}\n${_extra}"; else msg="${_extra}"; fi
fi
if [ -n "$msg" ]; then
    body="[主路由告警] $(hostname)\n${msg}\n\n$(date '+%Y-%m-%d %H:%M:%S')"
    wecom "$(echo -e "$body")"
    log "推送:$(echo -e "$msg" | tr '\n' ' ')"
fi

python3 /usr/local/bin/netdash-alert-queue.py flush 2>/dev/null || true

# ── 保存状态 ──
for k in ppp mss cndl global netdash; do
    echo "$k=${cur[$k]:-}"
done > "$STATE"
