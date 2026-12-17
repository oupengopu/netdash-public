#!/bin/bash
# 生成 daens 内的 per-IP 流量计数规则
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# 获取设备 IP（从 netdash API 或者 static_map）
_NU=$(python3 -c "import json;print(json.load(open('/etc/netdash/auth.json'))['user'])" 2>/dev/null)
_NP=$(python3 -c "import json;print(json.load(open('/etc/netdash/auth.json'))['pass'])" 2>/dev/null)
IPS=$(curl -s -u "${_NU:-admin}:${_NP}" --max-time 5 http://127.0.0.1:8888/api/data 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    for x in (d.get("devices") or []):
        ip = x.get("ip", "")
        if ip.startswith("192.168.1."):
            print(ip)
except Exception:
    pass
' 2>/dev/null)

if [ -z "$IPS" ]; then
    echo "无设备 IP"
    exit 0
fi

# 确保表/链存在（不重建，避免清零计数器 → 累计流量不再每 5 分钟归零）
if ! ip netns exec daens nft list table inet netdash_traffic >/dev/null 2>&1; then
    ip netns exec daens nft add table inet netdash_traffic
    ip netns exec daens nft add chain inet netdash_traffic prer '{ type filter hook prerouting priority -300; policy accept; }'
    ip netns exec daens nft add chain inet netdash_traffic post '{ type filter hook postrouting priority 0; policy accept; }'
fi

# 只补缺失规则（已有规则保留计数器）
_exist=$(ip netns exec daens nft list table inet netdash_traffic 2>/dev/null)
for ip in $IPS; do
    echo "$_exist" | grep -q "ip saddr $ip " || \
        ip netns exec daens nft add rule inet netdash_traffic prer ip saddr $ip counter 2>/dev/null
    echo "$_exist" | grep -q "ip daddr $ip " || \
        ip netns exec daens nft add rule inet netdash_traffic post ip daddr $ip counter 2>/dev/null
done

echo "已生成规则（$(echo "$IPS" | wc -l) 个 IP）"
