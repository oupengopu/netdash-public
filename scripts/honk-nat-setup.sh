#!/bin/bash
# honk 路由器 NAT + MSS 钳制（修正版）
set -u
LAN_NET="192.168.1.0/24"

# ═══ 关键：等待 ppp0 就绪（避免启动竞态）═══
# 开机时 pppoe.service 是 Type=simple，systemd 认为"进程启动"就完成，
# 但实际拨号需要 10-20 秒。如果不等待，ip route get 会返回 eth0（管理口），
# 导致 NAT 规则配到错误接口，国内直连全部失败！
echo "[nat] 等待 ppp0 就绪..."
WAIT=0
while [ ! -d /sys/class/net/ppp0 ] && [ $WAIT -lt 60 ]; do
    sleep 1
    WAIT=$((WAIT+1))
done
if [ ! -d /sys/class/net/ppp0 ]; then
    echo "[nat] ⚠️ 60 秒内 ppp0 未出现，强制使用 ppp0"
    WAN_IF="ppp0"
else
    echo "[nat] ppp0 已出现（等待 ${WAIT}s）"
    # 再等 ppp0 拿到 IP
    WAIT_IP=0
    while [ -z "$(ip -br addr show ppp0 2>/dev/null | awk '{print $3}')" ] && [ $WAIT_IP -lt 30 ]; do
        sleep 1
        WAIT_IP=$((WAIT_IP+1))
    done
    PPP_IP=$(ip -br addr show ppp0 2>/dev/null | awk '{print $3}')
    echo "[nat] ppp0 IP: ${PPP_IP:-未获取}（等待 ${WAIT_IP}s）"

    # 用 ip route get 检测（此时 ppp0 已就绪，应该返回 ppp0）
    WAN_IF=$(ip route get 223.5.5.5 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')

    # 如果检测结果不是 ppp0，强制纠正
    if [ "$WAN_IF" != "ppp0" ]; then
        echo "[nat] ⚠️ 检测到 $WAN_IF，但期望 ppp0，强制使用 ppp0"
        WAN_IF="ppp0"
    fi
fi

echo "[nat] 检测到 WAN 接口: $WAN_IF"

# IP 转发
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null || true
sysctl -qw net.ipv4.conf.default.rp_filter=0 2>/dev/null || true
cat > /etc/sysctl.d/99-router.conf <<'SYSEOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
SYSEOF

# NAT（IPv4 masquerade）
nft delete table ip honk_nat 2>/dev/null || true
nft add table ip honk_nat
nft add chain ip honk_nat postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'
nft add rule ip honk_nat postrouting ip saddr $LAN_NET oifname "$WAN_IF" counter masquerade

# MSS 钳制（PPPoE MTU 1492 必须，否则大包被丢）
nft delete table inet honk_mss 2>/dev/null || true
nft add table inet honk_mss
nft add chain inet honk_mss forward '{ type filter hook forward priority 0; policy accept; }'
# 前置 counter：统计所有 forward 链的 SYN（用于区分"没流量"和"规则没命中"）
nft add rule inet honk_mss forward tcp flags syn counter
nft add rule inet honk_mss forward tcp flags syn tcp option maxseg size set rt mtu counter

echo "NAT 规则:"
nft list table ip honk_nat 2>/dev/null | grep masquerade
echo "MSS 规则:"
nft list table inet honk_mss 2>/dev/null | grep maxseg
