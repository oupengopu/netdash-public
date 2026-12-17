#!/bin/bash
# honk 路由器网卡初始化（含 IP 配置）
set -u

LAN_IP="192.168.1.5/24"

echo "[ifup] 启用 ens16 (WAN)..."
ip link set ens16 up 2>/dev/null || echo "[ifup] ens16 不存在"

echo "[ifup] 启用 ens17 (LAN)..."
ip link set ens17 up 2>/dev/null || echo "[ifup] ens17 不存在"

echo "[ifup] 配置 ens17 静态 IP ${LAN_IP}..."
# 只在没有该 IP 时才添加（幂等）
if ! ip addr show ens17 2>/dev/null | grep -q "192.168.1.5/24"; then
    ip addr flush dev ens17 2>/dev/null || true
    ip addr add "$LAN_IP" dev ens17
    echo "[ifup]   ✅ 已添加 $LAN_IP"
else
    echo "[ifup]   ℹ️  $LAN_IP 已存在"
fi

echo "[ifup] 优化网卡 ring buffer..."
for iface in ens16 ens17; do
    ethtool -G $iface rx 4096 tx 4096 2>/dev/null || true
done

echo "[ifup] 防止 ARP flux..."
sysctl -qw net.ipv4.conf.all.arp_ignore=1
sysctl -qw net.ipv4.conf.all.arp_announce=2
sysctl -qw net.ipv4.conf.ens17.arp_ignore=1
sysctl -qw net.ipv4.conf.ens17.arp_announce=2

echo "[ifup] 完成"
ip -br addr show ens16
ip -br addr show ens17

# RPS/XPS 多核分散（在 exit 0 之前）
for i in ens16 ens17 eth0; do
    for q in /sys/class/net/$i/queues/rx-*/rps_cpus; do
        [ -f "$q" ] && echo f > "$q" 2>/dev/null
    done
    for q in /sys/class/net/$i/queues/rx-*/rps_flow_cnt; do
        [ -f "$q" ] && echo 32768 > "$q" 2>/dev/null
    done
done
echo 262144 > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null

# ═══ IRQ 亲和性修复（ens16/ens17 的 4 个队列分散到 4 个 CPU）═══
# 关键：只匹配 TxRx 队列中断，排除基础中断（否则会错位）
# IRQ 号在重启后可能变化，所以必须动态获取
configure_irq_affinity() {
    local iface=$1
    local queue=0

    # 等待网卡出现（最多 10 秒）
    local wait=0
    while [ ! -d "/sys/class/net/${iface}/queues" ] && [ $wait -lt 10 ]; do
        sleep 1
        wait=$((wait+1))
    done

    # 只匹配 <iface>-TxRx-* 队列中断，按 IRQ 号顺序
    for irq in $(grep -E "${iface}-TxRx-" /proc/interrupts 2>/dev/null | awk -F: '{print $1}' | tr -d ' '); do
        local mask=$((1 << queue))
        echo $mask > /proc/irq/${irq}/smp_affinity 2>/dev/null || true
        queue=$((queue+1))
        [ $queue -ge 4 ] && queue=0
    done

    # 验证
    local applied=0
    for irq in $(grep -E "${iface}-TxRx-" /proc/interrupts 2>/dev/null | awk -F: '{print $1}' | tr -d ' '); do
        local aff=$(cat /proc/irq/${irq}/smp_affinity_list 2>/dev/null)
        echo "[ifup] IRQ $irq (${iface}-TxRx) -> CPU $aff"
        applied=$((applied+1))
    done
    echo "[ifup] ${iface}: $applied IRQ queues configured"
}
configure_irq_affinity ens16
configure_irq_affinity ens17


# 2026-12-08: LAN MTU 1492（匹配 PPPoE，避免 IPv6 大包丢）
ip link set ens17 mtu 1492
# dae0 由 honk 创建，此处作为兜底（主设置见 dae0-mtu.service）
ip link set dae0 mtu 1492 2>/dev/null || true

exit 0
