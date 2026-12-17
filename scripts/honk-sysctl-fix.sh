#!/bin/bash
# 纠正被 honk 覆盖的内核参数
set -u

# 记录修改前的值
BEFORE_RMEM=$(cat /proc/sys/net/core/rmem_max)

# 加粗：确保模块已加载
modprobe -a nf_conntrack nft_ct nfnetlink_queue nft_queue tcp_bbr 2>/dev/null || true

# 重新应用 sysctl 配置
/sbin/sysctl --system >/dev/null 2>&1 || true

# 强制设置关键参数（防止被 honk 重置）
sysctl -w net.netfilter.nf_conntrack_max=262144 >/dev/null 2>&1 || true
sysctl -w net.core.rmem_max=67108864 >/dev/null 2>&1 || true
sysctl -w net.core.wmem_max=67108864 >/dev/null 2>&1 || true
sysctl -w net.core.rmem_default=1048576 >/dev/null 2>&1 || true
sysctl -w net.core.wmem_default=1048576 >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_rmem="4096 1048576 67108864" >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_wmem="4096 1048576 67108864" >/dev/null 2>&1 || true
sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.ens17.rp_filter=0 >/dev/null 2>&1 || true

AFTER_RMEM=$(cat /proc/sys/net/core/rmem_max)
echo "[sysctl-fix] rmem_max: $BEFORE_RMEM -> $AFTER_RMEM" | logger -t honk-sysctl-fix
echo "[sysctl-fix] conntrack=$(cat /proc/sys/net/netfilter/nf_conntrack_max) bbr=$(cat /proc/sys/net/ipv4/tcp_congestion_control)" | logger -t honk-sysctl-fix
exit 0
