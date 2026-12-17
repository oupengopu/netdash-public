# netdash · 家用主路由与网络监控系统

一套跑在 Debian 网关 VM/裸机上的**主路由 + 网络监控**组合：

- **honk / dae**：透明代理、国内外分流、DNS 分流、TPROXY 透明接管
- **PPPoE**：pppd 拨号、NAT、MSS 钳制
- **Kea DHCP**：租约、静态保留、租约事件
- **netdash**：单文件 Python 监控面板（零第三方 Python 依赖）
- **net-watch / alert-queue**：网络巡检、关键设备离线、企业微信告警
- **可选**：NetFlow Top、被动 DNS、CF 订阅刷新、PPPoE 保活

> **脱敏发布说明**
> 本仓库是个人主路由系统的脱敏版本：真实 IP、账号密码、Token、Key、域名、节点、设备名、截图、个人运维文档均已移除或替换为示例。
> 示例网络使用 `192.168.1.0/24`；请按你的实际网络修改后再部署。
> 本仓库只包含**主路由系统**：不含 HA、Node-RED、ESPHome、Frigate、PVE 备份/VM 监控等其他系统。

---

## 架构

```text
              ISP 光猫 / 上游
                    │
              ens16 (WAN, PPPoE)
                    │  ppp0
          ┌─────────┴─────────────────────────────┐
          │  网关 VM / 裸机（Debian 13）           │
          │  pppd · nftables NAT/MSS              │
          │  honk-core (TPROXY + DNS + 分流)      │
          │  Kea DHCP (ens17)                     │
          │  netdash :8888                        │
          │  net-watch / alert-queue              │
          └─────────┬─────────────────────────────┘
                    │ ens17 (LAN) 192.168.1.5/24
        ┌───────────┴──────────────┐
        │  交换机 / AP / 客户端 ...  │
        └──────────────────────────┘
  eth0 管理口 192.168.1.46（仅管理用，建议禁 IPv6）
```

## 功能

- **honk 分流**：国内直连、国外代理、AI/流媒体/Telegram/TikTok 分组、广告拦截、QUIC 策略、DNS 国内外分流
- **PPPoE + NAT + MSS**：pppd 拨号、nft masquerade、TCP MSS clamp、IPv4 转发、BBR/fq
- **DHCP**：Kea 租约、固定保留、租期、租约事件、假死 watchdog
- **netdash 面板**：带宽、CPU/内存、设备、租约、流量、分流/延迟、服务连通性、告警、历史
- **net-watch**：PPPoE/MSS/国内外网络/DNS/数据新鲜度；honk/TC、DHCP、地址池、关键设备
- **告警**：企业微信、静默/维护、失败补发、关键设备离线
- **可选**：NetFlow Top、被动 DNS、CF/本地订阅刷新、PPPoE 保活

## 目录

```text
netdash.py                 主面板（Python 单文件）
config/
  honk/                    config.dae.example / secrets.dae.example
  ppp/peers/               pppoe.example
  kea/                     kea-dhcp4.conf.example / netdash-lease-event.sh
  nftables.conf            基础 nftables
  sysctl/                  转发/性能参数
scripts/
  honk-ifup.sh / honk-nat-setup.sh / honk-sysctl-fix.sh
  kea-watchdog.sh
  net-watch.sh / net-watch-extra.py / netdash-alert-queue.py
  netdash-traffic-rules.sh / netdash-counters-reset.sh / dhcp-force-renew.sh
  netdash-cf-sub.sh / pppoe-keepalive.sh / netdash-maint
  netdash-dns-collector.py / netdash-domain-map*.py / netdash-ip-map.py
cron.d/                    定时任务示例
systemd/                   honk / pppoe / Kea watchdog / netdash / 辅助服务
examples/                  netdash 配置示例
docs/                      完整部署、配置、架构、安全说明
```

## 完整部署说明

**请从 [docs/INSTALL.md](docs/INSTALL.md) 开始**，按顺序部署：

1. Debian 13 网关 VM/裸机、3 个网口
2. PPPoE 拨号
3. sysctl、nftables、MSS
4. honk-core 安装与配置（含 secrets、订阅、分组、路由、DNS）
5. Kea DHCP 与租约事件
6. netdash 面板
7. net-watch / 告警 / cron
8. 可选辅助（DNS 采集、NetFlow、CF 订阅、PPPoE 保活）
9. 验证与排错

## 必须按环境修改

| 位置 | 说明 |
|---|---|
| `config/ppp/peers/pppoe.example` | 运营商账号/密码、WAN 网卡 |
| `config/honk/secrets.dae.example` | `clash_api.secret` 必须与 `NETDASH_HONK_TOKEN` 一致（netdash 调 `127.0.0.1:9090`） |
| `config/honk/config.dae.example` | 网卡名、订阅地址、节点分组 filter、IPv6 前缀、分流规则 |
| `config/kea/kea-dhcp4.conf.example` | 子网/地址池/网关/DNS/保留 MAC |
| `config/sysctl/99-honk-performance.conf` | 内存、网卡名（示例 ens17/eth0） |
| `scripts/honk-ifup.sh` | `LAN_IP`、ens16/ens17、网卡队列/IRQ |
| `scripts/honk-nat-setup.sh` | `LAN_NET`、WAN 接口 |
| `scripts/kea-watchdog.sh` | 网卡、网关 IP（匹配你的 LAN） |
| `netdash.py` | `static_map`、网卡名、`HONK_AUTH`/`NETDASH_HONK_TOKEN`（必须等于 `secrets.dae` 的 `clash_api.secret`） |
| `examples/auth.json` | 面板登录密码 |
| `examples/alerts.json` | `wecom_key`、关键设备 |
| `scripts/net-watch-extra.py` | 默认关键设备 IP（20 个示例） |
| `scripts/netdash-cf-sub.sh` | `CF_SUB_URL`（不用可删除 cron） |

示例网络：主路由 `192.168.1.2`（上游）、网关 LAN `192.168.1.5`、网关管理 `192.168.1.46`、Kea/DHCP 网段 `192.168.1.0/24`。
管理口 `eth0` 的静态配置示例见 `config/network/10-eth0.network`。

## honk-core 说明

`honk-core` 二进制**不在本仓库**（版本和体积原因）。部署前请从 honk 发布页获取兼容版本（本项目测试于 `v0.1.0-beta.7` 及 `debug.2026.12.14.1` 系列）：
https://github.com/daeuniverse/honk/releases

安装到 `/usr/local/bin/honk-core`，`honk.service` 使用 `-c /etc/honk/config.dae`。配置语法按你获取的版本为准。
节点格式：`nodes.txt` 每行一个 URI（hysteria2/vless 等）；`cf_nodes.yaml` 为 Clash YAML；示例见 `examples/honk/`。

## 不在本仓库

- HA / Node-RED / ESPHome / Frigate 业务配置
- PVE 备份、PVE VM/LXC 监控、PVE 宿主机配置
- 个人运维文档、真实截图、真实设备/节点/订阅/密钥
- `honk-core` 二进制

## License

MIT，见 `LICENSE`。
