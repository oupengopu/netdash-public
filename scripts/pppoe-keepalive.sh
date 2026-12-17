#!/bin/bash
# PPPoE 应用层保活：检测 ppp0 数据面是否通，不通则重拨
# 2026-12-09 创建
# 检测逻辑：
#   1. ppp0 接口存在且有 IP
#   2. 能 ping 通运营商网关（100.64.0.1）
#   3. 能 ping 通公网 DNS（223.5.5.5）
# 三者任一失败 → 重启 pppoe
set -u
LOG=/var/log/pppoe-keepalive.log
PEER=100.64.0.1
PUBLIC=223.5.5.5
FAIL_THRESHOLD=2   # 连续 2 次失败才重拨（避免误判）
STATE=/var/lib/pppoe-keepalive.fail

log() { echo "[$(date '+%F %T')] $*" >> "$LOG"; }

# 1. 接口和 IP
if ! ip -4 addr show ppp0 2>/dev/null | grep -q "inet "; then
    log "❌ ppp0 无 IPv4 地址 → 重拨"
    systemctl restart pppoe
    echo 0 > "$STATE"
    exit 0
fi

# 2. ping 运营商网关
if ! ping -c 2 -W 2 "$PEER" >/dev/null 2>&1; then
    # 3. ping 公网
    if ! ping -c 2 -W 2 "$PUBLIC" >/dev/null 2>&1; then
        FAIL=$(cat "$STATE" 2>/dev/null || echo 0)
        FAIL=$((FAIL + 1))
        echo "$FAIL" > "$STATE"
        log "⚠️ 连通性失败（连续 $FAIL 次）"
        if [ "$FAIL" -ge "$FAIL_THRESHOLD" ]; then
            log "❌ 连续 $FAIL 次失败 → 重启 pppoe"
            systemctl restart pppoe
            echo 0 > "$STATE"
        fi
        exit 0
    fi
fi

# 正常
FAIL=$(cat "$STATE" 2>/dev/null || echo 0)
if [ "$FAIL" -gt 0 ]; then
    log "✅ 连通性恢复（之前失败 $FAIL 次）"
fi
echo 0 > "$STATE"
