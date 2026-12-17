# 配置说明

所有真实值在发布前已移除；以下是占位示例。示例网络 `192.168.1.0/24`。

## 路由器核心

| 文件 | 位置 | 说明 |
|---|---|---|
| `config/ppp/peers/pppoe.example` | `/etc/ppp/peers/pppoe` | 运营商账号/密码、WAN 网卡（示例 ens16） |
| `config/honk/config.dae.example` | `/etc/honk/config.dae` | honk 全局/DNS/订阅/分组/分流 |
| `config/honk/secrets.dae.example` | `/etc/honk/secrets.dae` | honk native/clash API secret；`clash_api.secret` = `NETDASH_HONK_TOKEN` |
| `config/kea/kea-dhcp4.conf.example` | `/etc/kea/kea-dhcp4.conf` | DHCP 子网/池/保留/租期/事件 hook |
| `config/kea/netdash-lease-event.sh` | `/usr/share/kea/scripts/` | 租约事件 → netdash `/api/kea_event` |
| `config/nftables.conf` | `/etc/nftables.conf` | 基础空 filter 表；NAT/MSS 由 honk-nat 建 |
| `config/network/10-eth0.network` | `/etc/systemd/network/` | 可选：管理口静态 IP 示例 |
| `config/sysctl/99-router.conf` | `/etc/sysctl.d/` | IPv4 转发/rp_filter |
| `config/sysctl/99-honk-performance.conf` | `/etc/sysctl.d/` | conntrack/TCP buffer/BBR/fq/eth0 禁 IPv6 |

## honk 关键点

- `global.lan_interface`：LAN 网卡（示例 `ens17`）；`wan_interface: auto`
- `subscription.local_nodes`：`http://127.0.0.1:8080/nodes.txt`，由 `honk-nodes.service` 提供 `/var/lib/honk/sub`
- `subscription.cf_nodes`：可选 CF 订阅；`netdash-cf-sub.sh` 刷新
- `group`：`proxy/ai/streaming/youtube/gemini/tiktok/telegram/final`；`filter` 按你的节点名改
- `routing`：广告拦截、国内直连、国外代理、AI/流媒体/Telegram/TikTok 分组
- `ipversion(6) && dip(2001:db8::/32)`：换成你的 IPv6 前缀，或删除
- `dns`：`bind 0.0.0.0:53`、`[::]:53`；国内 `223.5.5.5`，国外 DoH 走 proxy
- `secrets.dae` 的 **`clash_api.secret`** 必须与 `NETDASH_HONK_TOKEN` 一致；`clash_api.external_controller` 默认 `127.0.0.1:9090`（netdash 用它）；`native_api.secret` 可独立
- `nodes.txt` 每行一个 URI（hysteria2/vless 等），不是 Clash YAML；`cf_nodes.yaml` 才是 Clash YAML；示例见 `examples/honk/`

## netdash 配置文件（`/etc/netdash/`）

| 文件 | 用途 | 示例 |
|---|---|---|
| `auth.json` | 面板登录 | `{"user":"admin","pass":"change-me-please"}` |
| `alerts.json` | 告警/静默/关键设备 | `examples/alerts.json.example` |
| `apitoken.json` | 只读 API Token | `{"token":"","ts":0}` |
| `ikuai.json` | iKuai OpenAPI（可选） | `{"token":"","host":"https://192.168.1.2"}` |
| `devices.json` | 设备名称/类型/备注 | `examples/devices.json.example` |
| `known_macs.json` | 已知 MAC | `examples/known_macs.json.example` |
| `blacklist.json` | 黑名单 | `{}` |
| `policies.json` / `portforwards.json` / `firewall-ports.json` / `whitelist.json` | 可选功能 | 由面板生成 |
| `cron-disabled.json` | 临时禁用 cron | `[]` |

`alerts.json` 字段：

- `wecom_key`：企业微信机器人 key；默认空（不发）
- `foreign_hours` / `new_device` / `ip_conflict` / `alert_honk` / `alert_dhcp` / `alert_pool`
- `alert_key_devices` / `key_offline_minutes` / `key_devices`（`[{"ip":"...","enabled":true}]`）
- `mute_until`（临时静默到时间戳）/ `maintenance_until`（维护到时间戳）

## 环境变量

| 变量 | 作用 | 默认 |
|---|---|---|
| `NETDASH_HONK_TOKEN` | honk API Bearer Token | `change-me` |
| `NETDASH_WECOM_URL` | 企业微信 webhook 基地址 | 官方地址 |
| `NETDASH_GATEWAY_IP` | net-watch-extra 根网关 IP | `192.168.1.2` |
| `NETDASH_KEY_PING_INTERVAL` | 关键设备 ping 间隔（秒） | `600` |
| `CF_SUB_URL` | netdash-cf-sub 订阅地址 | 示例地址 |
| `PPP_GW` | PPPoE 对端网关 | `100.64.0.1` |
| `KEA_WATCHDOG_IFACE` / `KEA_WATCHDOG_WINDOW` / `KEA_WATCHDOG_MIN_REQ` | Kea 假死检测 | `ens17` / `15` / `3` |

`netdash.py` 还有若干 `NETDASH_*` 文件路径变量，通常不需要改。

## 按环境修改清单

- 网卡名：`ens16`（WAN）/ `ens17`（LAN）/ `eth0`（管理）；`eth0` 静态配置见 `config/network/10-eth0.network`
- DNS 53 端口只能由 honk-core 占用；不要与 systemd-resolved 冲突
- 网段：`192.168.1.0/24`、网关 `192.168.1.5`、管理 `192.168.1.46`
- upstream/主路由 `192.168.1.2`（示例；按你的光猫/上游改）
- PPPoE 账号/密码/对端网关
- honk 订阅/节点/分组 filter/IPv6 前缀
- Kea 保留 MAC/IP/租期
- netdash `static_map`/网卡名
- 微信 key、面板密码、honk secret、API token
