# 架构与数据流

## 主路由链路

```text
客户端 → ens17 (LAN) → honk (TPROXY/DNS/分流)
                          ├─ 国内：direct → ppp0
                          ├─ 国外：代理节点 → ppp0
                          └─ DNS：国内 223.5.5.5 / 国外 DoH→proxy

WAN: ens16 → pppd → ppp0
NAT: nft table ip honk_nat (masquerade)
MSS: nft table inet honk_mss (maxseg set rt mtu)
DHCP: Kea on ens17 → 客户端租约/网关/DNS
```

## 组件

| 组件 | 位置 | 作用 |
|---|---|---|
| `pppd` + `pppoe.service` | 网关 | PPPoE 拨号，ppp0 MTU 1492 |
| `honk-core` + `honk.service` | 网关 | 透明代理/分流/DNS/节点健康 |
| `honk-ifup/nat/sysctl-late`、`dae0-mtu` | 网关 | 网卡/地址/NAT/MSS/sysctl 启动顺序 |
| `kea-dhcp4-server` + `kea-watchdog` | 网关 | DHCP、租约、假死 watchdog |
| `netdash.py` | 网关 | 面板 + 采集/告警线程 |
| `net-watch.sh` + `net-watch-extra.py` | 网关 | 5 分钟网络巡检、扩展告警 |
| `netdash-alert-queue.py` | 网关 | 企业微信发送/失败补发/静默判断 |
| `netdash-traffic-rules.sh` | 网关 | `daens` netns 每 IP nft 计数器 |
| `netdash-dns-collector.py` | 网关 | 可选被动 DNS |
| `softflowd`/`nfcapd` | 网关 | 可选 NetFlow |
| `netdash-cf-sub.sh` | 网关 | 可选订阅刷新 |
| `pppoe-keepalive.sh` | 网关 | 可选 PPPoE 应用层保活 |

## 数据来源

- 网卡统计：`/sys/class/net/*/statistics/*`
- 设备/在线：`static_map` + `devices.json` + Kea 租约 + ARP/邻居 + 可选 iKuai
- 流量：`daens` nft 计数器 + 接口累计字节 + 可选 NetFlow
- 延迟/DNS：`ping`、`dig` 定时采样
- 服务连通性：`curl` 真实 HTTP 下载/阶段计时
- 分流验证：出口 IP、IPv6 DNS、honk 分组/节点
- DHCP：Kea 控制接口/租约 CSV/租约事件 hook

## 端口/路径

| 项 | 值 |
|---|---|
| netdash HTTP | `0.0.0.0:8888` |
| honk clash API | `127.0.0.1:9090`（secrets 可改） |
| honk native API | `127.0.0.1:9091`（示例） |
| 本地节点 HTTP | `127.0.0.1:8080`（honk-nodes） |
| 配置目录 | `/etc/netdash`、`/etc/honk`、`/etc/kea`、`/etc/ppp/peers` |
| 状态/历史 | `/var/lib/netdash-*`、`/var/lib/honk` |
| 日志 | `/var/log/netdash-*`、`/var/log/net-watch.log`、`/var/log/kea-watchdog.log` |

## 定时任务

| 任务 | 周期 | 说明 |
|---|---|---|
| net-watch | 5 分钟 | 巡检 + 微信告警 |
| netdash-arp | 5 分钟（错峰） | 静态 ARP 重放 |
| netdash-traffic | 5 分钟（错峰） | 流量计数规则 |
| netdash-cf-sub | 15 分钟（错峰） | 可选订阅刷新 |
| pppoe-keepalive | 2 分钟 | 可选 PPPoE 保活 |
| netdash-counters | 每日 | 计数器重置 |
| netdash-domain-map/ip-map/netflow | 按 cron | 可选辅助 |
| kea-watchdog.timer | 1 分钟 | Kea 假死检测/重启 |
| netdash | 常驻 | 面板 + 采集 |

## 设计要点

- **启动顺序**：honk-ifup → pppoe → honk-nat → honk → honk-sysctl-late → dae0-mtu；Kea 在 honk-ifup 之后。
- **NAT/MSS 竞态**：honk-nat 等 ppp0 就绪，避免 NAT 配到 eth0 管理口。
- **honk 会重置 rmem/wmem**：所以 `honk-sysctl-late` 在 honk 启动后重新应用 sysctl。
- **DNS 端口**：honk 绑定 0.0.0.0:53；需关闭 systemd-resolved 的 stub listener 避免冲突。
- **节点格式**：`/var/lib/honk/sub/nodes.txt` 为每行一个 URI；`cf_nodes.yaml` 为 Clash YAML；由 `honk-nodes` 在 127.0.0.1:8080 提供。
- **LAN MTU 1492**：匹配 PPPoE，减少 IPv6/大包问题；da0 MTU 1492。
- **告警去抖**：`net-watch` 状态变化需稳定；关键设备 ping 降频。
- **静默/维护**：`alerts.json` 被多个脚本共同遵守。
- **cron 错峰**：net-watch/arp/traffic/cf-sub 不在同一分钟启动，降低 CPU 尖刺。
- **honk 内存**：`honk.service.d/20-memory-limit.conf` 限制 MemoryHigh/Max，避免 OOM。
