# 主路由系统完整部署说明

本说明按 **Debian 13 网关**（物理机或 PVE 虚拟机）编写，示例拓扑：

```text
ens16  WAN 物理口 → 光猫/上游，PPPoE 拨号
ppp0   PPPoE 后的 WAN 接口
ens17  LAN 口，192.168.1.5/24
eth0   管理口，192.168.1.46/24（建议禁 IPv6）
dae0   honk 创建的 TUN 接口
```

> 这是**主路由系统**的部署说明；HA/Node-RED/ESPHome/Frigate/PVE 备份不在范围内。
> 所有示例 IP、账号、Token、节点均为占位值，必须换成你的环境。

---

## 0. 准备

### 硬件/VM

- 2 vCPU 起，1.5–2GB 内存（1GB 能跑但需限制 honk 内存）
- 3 个网口（WAN / LAN / 管理）；或 2 网口 + 管理走 LAN
- Debian 13（12 也可，包名可能略有差异）
- PPPoE 账号密码、你的代理订阅/节点、企业微信机器人 key（可选）

### 安装系统包

```bash
sudo apt update
sudo apt install -y \
  python3 python3-pip curl ca-certificates \
  iproute2 nftables ethtool tcpdump ppp pppoe \
  dnsutils iputils-ping jq \
  kea-dhcp4-server
# 可选
sudo apt install -y softflowd nfdump
```

需要 `honk-core`（见第 5 节，本仓库不包含二进制）。

> DNS 端口 53 不能与 `systemd-resolved` 冲突。若 `ss -lntup | grep :53` 看到 `systemd-resolved`：
> ```bash
> sudo systemctl disable --now systemd-resolved
> # 或设置 /etc/systemd/resolved.conf: DNSStubListener=no 后重启 systemd-resolved
> ```
> 最终应只有 `honk-core` 监听 53。

### 目录

```bash
sudo mkdir -p /etc/netdash /etc/honk /etc/kea \
  /var/lib/honk/sub /var/lib/netdash /var/log
```

---

## 1. 网卡与地址

目标：

```text
ens16: WAN，无 IP（由 pppd 使用）
ens17: LAN，192.168.1.5/24
eth0:  管理，192.168.1.46/24（示例；按你环境）
```

### 1.1 管理口

按你的 Debian 网络方式配置 `eth0` 为 `192.168.1.46/24`（示例）；可参考 `config/network/10-eth0.network`（systemd-networkd 示例）。建议关闭 IPv6 避免 RA 污染：

```bash
echo 'net.ipv6.conf.eth0.disable_ipv6 = 1' | sudo tee /etc/sysctl.d/99-eth0.conf
```

> 若用 netplan/networkd/cloud-init，请把管理口地址写进对应配置，保证重启后仍存在。

### 1.2 LAN 口

`honk-ifup.service` 会调用 `scripts/honk-ifup.sh` 给 `ens17` 配置 `192.168.1.5/24`。
如网卡名不同，修改 `honk-ifup.sh` 中 `LAN_IP` 与 `ens16/ens17`。

### 1.3 WAN 口

`ens16` 只 `ip link set up`，IP 由 PPPoE 获得；不要给它配置静态地址。

---

## 2. PPPoE

```bash
sudo cp config/ppp/peers/pppoe.example /etc/ppp/peers/pppoe
sudo chmod 600 /etc/ppp/peers/pppoe
sudo nano /etc/ppp/peers/pppoe   # 改 user/password/ens16
```

安装 unit：

```bash
sudo cp systemd/pppoe.service /etc/systemd/system/
sudo systemctl daemon-reload
```

测试拨号：

```bash
sudo systemctl enable --now pppoe
sleep 8
ip -br addr show ppp0
ip route
```

期望：`ppp0` 有公网/CGNAT IPv4，默认路由走 `ppp0`。MTU/MRU 1492。

> 若使用 `pppoe` 的其他配置风格（`/etc/ppp/pppoe.conf`），请按你系统实际；本仓库使用 `pppd call pppoe nodetach`。

---

## 3. sysctl / 转发 / NAT / MSS

### 3.1 sysctl

```bash
sudo cp config/sysctl/99-router.conf /etc/sysctl.d/
sudo cp config/sysctl/99-honk-performance.conf /etc/sysctl.d/
sudo sysctl --system
```

`99-honk-performance.conf` 里 `net.ipv6.conf.eth0.*` 按你的管理口改名；内存小可下调 conntrack/buffer。

### 3.2 nftables 基础

```bash
sudo cp config/nftables.conf /etc/nftables.conf
sudo nft -f /etc/nftables.conf
```

### 3.3 honk-ifup / honk-nat

```bash
sudo cp scripts/honk-ifup.sh scripts/honk-nat-setup.sh scripts/honk-sysctl-fix.sh /usr/local/bin/
sudo chmod 755 /usr/local/bin/honk-ifup.sh /usr/local/bin/honk-nat-setup.sh /usr/local/bin/honk-sysctl-fix.sh
sudo cp systemd/honk-ifup.service systemd/honk-nat.service systemd/honk-sysctl-late.service systemd/dae0-mtu.service /etc/systemd/system/
```

- `honk-ifup.service`：ens16 up、ens17 IP、ring buffer、RPS/IRQ 亲和性、LAN MTU 1492
- `honk-nat.service`：等待 ppp0 就绪，建 `honk_nat` masquerade 与 `honk_mss` MSS clamp
- `honk-sysctl-late.service`：honk 启动后重新应用 rmem/wmem/BBR/conntrack
- `dae0-mtu.service`：honk 创建 dae0 后设 MTU 1492

按你的网卡名/内存修改 `honk-ifup.sh`、`honk-nat-setup.sh`、`honk-sysctl-fix.sh`。

---

## 4. Kea DHCP

```bash
sudo cp config/kea/kea-dhcp4.conf.example /etc/kea/kea-dhcp4.conf
sudo mkdir -p /usr/share/kea/scripts
sudo cp config/kea/netdash-lease-event.sh /usr/share/kea/scripts/
sudo chmod 755 /usr/share/kea/scripts/netdash-lease-event.sh
```

编辑 `/etc/kea/kea-dhcp4.conf`：

- `interfaces-config.interfaces`: 你的 LAN 网卡（示例 `ens17`）
- `subnet4[0].subnet` / `pools` / `routers` / `domain-name-servers` / `ntp-servers`
- `reservations`: 你的静态 MAC↔IP
- `client-classes`: 按设备租期（示例 2 条，可删）
- `hooks-libraries`: `netdash-lease-event.sh` 用于把租约事件推给 `http://127.0.0.1:8888/api/kea_event`（先装 netdash 或允许失败）

检查/启动：

```bash
# 确认 Debian 上的 Kea hook 库路径存在（路径随发行版/版本可能不同）
ls /usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_run_script.so
# 注意：Debian 的 AppArmor 可能让 kea-dhcp4 -t 报 Unable to open file（即使配置正确）
# 这种情况直接重启服务看日志：
sudo systemctl restart kea-dhcp4-server
sudo journalctl -u kea-dhcp4-server -n 80 --no-pager
# 若没有 AppArmor 限制：sudo kea-dhcp4 -t /etc/kea/kea-dhcp4.conf
sudo systemctl enable --now kea-dhcp4-server
```

Kea watchdog（可选，防 DHCP 假死）：

```bash
sudo cp scripts/kea-watchdog.sh /usr/local/bin/ && sudo chmod 755 /usr/local/bin/kea-watchdog.sh
sudo cp systemd/kea-watchdog.service systemd/kea-watchdog.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now kea-watchdog.timer
```

`kea-watchdog.sh` 里的网卡、网关 IP（示例 `192.168.1.5`）按你的 LAN 修改；需要 `tcpdump`。

---

## 5. honk-core 安装与配置

### 5.1 二进制

从 honk 发布页下载兼容版本（测试版本：`v0.1.0-beta.7` / `debug.2026.12.14.1`，以你下载的为准）：

https://github.com/daeuniverse/honk/releases

```bash
# 示例：从 release 下载 musl 静态包并解压；实际 asset 名以 release 页面为准
# https://github.com/daeuniverse/honk/releases
sudo install -m 755 honk-core /usr/local/bin/honk-core
honk-core -v
honk-core --help | head
```

本仓库**不包含** `honk-core` 二进制；请遵守 honk 的许可证。

### 5.2 secrets.dae

```bash
sudo cp config/honk/secrets.dae.example /etc/honk/secrets.dae
sudo chmod 600 /etc/honk/secrets.dae
```

修改：

- `native_api.secret` / `clash_api.secret`：换成强随机值
- `clash_api.external_controller`：默认 `127.0.0.1:9090`
- `native_api.listen`：默认 `127.0.0.1:9091`

**netdash 的 `NETDASH_HONK_TOKEN` 必须与这里的 `clash_api.secret` 一致**（`netdash` 通过 `http://127.0.0.1:9090` 调 honk clash API，使用 `Authorization: Bearer`）。`native_api.secret` 是 honk 自带 UI/API 的独立 secret，可与 clash_api 不同。

### 5.3 config.dae

```bash
sudo cp config/honk/config.dae.example /etc/honk/config.dae
```

按你的环境改：

1. `global.lan_interface`（示例 `ens17`）；`wan_interface: auto`
2. `subscription`：
   - 本地节点文件：`http://127.0.0.1:8080/nodes.txt`（由 `honk-nodes.service` 提供）
   - 可选 CF 订阅：`http://127.0.0.1:8080/cf_nodes.yaml`
3. `group` 的 `filter`：按你订阅里的节点名称修改（示例按国家/地区匹配）
4. `routing`：
   - 把 `ipversion(6) && dip(2001:db8::/32)` 改成你的 LAN/ISP IPv6 前缀，或删除该行
   - 示例里的 `platformio.org`、`snssdk.com`、`kuaishouzt.com`、`cftunnel.com` 规则可按需保留/删除
   - 广告拦截 `category-ads-all -> block`、国内 `geosite:cn`/`geoip:cn` 直连、国外 `geolocation-!cn -> proxy`
   - AI/流媒体/Telegram/TikTok 分组按需调整
5. `dns`：`upstream.domestic`/`foreign`、`routing` 按你的 DNS 策略改；默认国内 223.5.5.5、国外 8.8.8.8 DoH 走代理
6. `assets`：geosite/geoip 下载地址；如无法访问 `fastly.jsdelivr.net` 请换镜像

### 5.4 节点/订阅

把节点放到（示例见 `examples/honk/`）：

```text
/var/lib/honk/sub/nodes.txt        # 每行一个节点 URI（hysteria2/vless 等），不是 Clash YAML
/var/lib/honk/sub/cf_nodes.yaml   # 可选：Clash YAML
```

`nodes.txt` 示例：

```text
hysteria2://user:pass@node1.example.com:443?sni=example.com#示例节点-1
vless://uuid@node2.example.com:443?security=reality&pbk=PUBLIC_KEY&sid=SID&sni=example.com#示例节点-2
```

`honk-nodes.service` 用 `python3 -m http.server 8080 --bind 127.0.0.1` 提供本地订阅：

```bash
sudo cp systemd/honk-nodes.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now honk-nodes
```

`netdash-cf-sub.sh`（可选）可定时刷新 `cf_nodes.yaml`；不用可删除对应 cron。

### 5.5 启动顺序

```bash
sudo cp systemd/honk.service systemd/honk-ifup.service systemd/honk-nat.service \
  systemd/honk-sysctl-late.service systemd/dae0-mtu.service /etc/systemd/system/
sudo mkdir -p /etc/systemd/system/honk.service.d /etc/systemd/system/kea-dhcp4-server.service.d
sudo cp systemd/honk.service.d/20-memory-limit.conf /etc/systemd/system/honk.service.d/
sudo cp systemd/kea-dhcp4-server.service.d/20-after-honk-ifup.conf /etc/systemd/system/kea-dhcp4-server.service.d/
sudo systemctl daemon-reload
```

按依赖启用：

```bash
sudo systemctl enable --now honk-ifup
sudo systemctl enable --now pppoe
sudo systemctl enable --now honk-nat
sudo systemctl enable --now honk-nodes
sudo systemctl enable --now honk
sudo systemctl enable --now honk-sysctl-late
sudo systemctl enable --now dae0-mtu
```

> 顺序很重要：`honk-ifup` → `pppoe` → `honk-nat` → `honk`；`honk-sysctl-late` 必须在 honk 之后。
> 首次部署建议逐条启动，检查 `systemctl status` 和 `journalctl -u honk -n 100`。

### 5.6 验证

```bash
systemctl is-active honk pppoe honk-nat honk-ifup
ip -br addr show ens17 ppp0 dae0
nft list table ip honk_nat
nft list table inet honk_mss
curl -s -H "Authorization: Bearer 你的clash_api_secret" http://127.0.0.1:9090/ | head -c 200
```

同时确认 53 端口：

```bash
ss -lntup | grep ':53 '   # 应为 honk-core，而不是 systemd-resolved
```

客户端 DNS 指向 `192.168.1.5`、网关指向 `192.168.1.5` 后，`curl ifconfig.me` 应为代理出口，国内站点应直连。

---

## 6. netdash 面板

```bash
sudo install -m 755 netdash.py /usr/local/bin/netdash.py
sudo install -m 755 scripts/*.sh scripts/*.py /usr/local/bin/
sudo install -m 755 scripts/netdash-maint /usr/local/bin/netdash-maint
```

配置：

```bash
sudo cp examples/auth.json.example /etc/netdash/auth.json
sudo cp examples/alerts.json.example /etc/netdash/alerts.json
sudo cp examples/apitoken.json.example /etc/netdash/apitoken.json
sudo cp examples/ikuai.json.example /etc/netdash/ikuai.json
sudo cp examples/devices.json.example /etc/netdash/devices.json
sudo cp examples/known_macs.json.example /etc/netdash/known_macs.json
sudo cp examples/blacklist.json.example /etc/netdash/blacklist.json
sudo chmod 600 /etc/netdash/auth.json /etc/netdash/alerts.json /etc/netdash/apitoken.json /etc/netdash/ikuai.json
```

- `auth.json`：面板登录账号密码（必改）
- `alerts.json`：`wecom_key` 默认空；填企业微信机器人 key
- `ikuai.json`：不用 iKuai 留空
- 修改 `netdash.py` 的 `static_map`（设备/IP/类型）、网卡名、`HONK_AUTH`/`NETDASH_HONK_TOKEN`

HONK Token 用 systemd 环境：

```bash
sudo systemctl edit netdash
# [Service]
# Environment=NETDASH_HONK_TOKEN=你的honk-secret
```

启动：

```bash
sudo install -m 644 systemd/netdash.service /etc/systemd/system/netdash.service
sudo systemctl daemon-reload
sudo systemctl enable --now netdash
curl -s -u admin:你的密码 http://127.0.0.1:8888/api/health
```

默认 `0.0.0.0:8888`；不要直接暴露公网。

---

## 7. 监控脚本与 cron

```bash
sudo install -m 644 cron.d/net-watch cron.d/netdash-arp cron.d/netdash-traffic \
  cron.d/netdash-cf-sub cron.d/netdash-counters cron.d/pppoe-keepalive /etc/cron.d/
# 可选
sudo install -m 644 cron.d/netdash-domain-map cron.d/netdash-ip-map cron.d/netdash-netflow /etc/cron.d/
```

说明：

- `net-watch`：5 分钟巡检；`net-watch-extra.py` 读 `alerts.json` 的关键设备；默认关键设备是示例 IP，按需改
- `netdash-arp`：静态 ARP 重放（若不用静态 ARP 可禁用）
- `netdash-traffic`：维护 `daens` netns 内每 IP nft 计数器
- `netdash-cf-sub`：可选订阅刷新，设置 `CF_SUB_URL`，不用删除 cron
- `pppoe-keepalive`：可选 PPPoE 保活，`PPP_GW` 按运营商修改
- `netdash-counters`：每日计数器重置

告警：

- `alerts.json` 的 `wecom_key`；面板“告警设置”或手改 JSON
- 静默 `mute_until` / 维护 `maintenance_until` 被 `net-watch`、`alert-queue` 等共同遵守
- `netdash-maint start 60` / `status` / `end` 可在命令行维护

---

## 8. 可选辅助

### 8.1 被动 DNS

```bash
sudo install -m 644 systemd/netdash-dns-collector.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now netdash-dns-collector
```

### 8.2 NetFlow

`systemd/netdash-softflowd.service`、`systemd/netdash-nfcapd.service`；把 `ens17`、`192.168.1.46` 改成你的 LAN 网卡/网关 IP；启用后 `cron.d/netdash-netflow`。

### 8.3 域名/IP 映射

```bash
sudo install -m 644 cron.d/netdash-domain-map cron.d/netdash-ip-map /etc/cron.d/
```

---

## 9. 验证清单

```text
[ ] ppp0 有 IP，默认路由走 ppp0
[ ] ens17 192.168.1.5/24；客户端 DHCP 拿到地址/网关/DNS
[ ] nft honk_nat masquerade；honk_mss maxseg
[ ] honk 运行；国外出口为代理 IP；国内出口为本地 IP
[ ] DNS 国内/国外解析正常
[ ] Kea 租约可分配，租约事件可见
[ ] netdash 登录、各卡片有数据
[ ] net-watch 手动跑一次无报错；微信测试通过（如配置）
[ ] 重启后各服务按顺序自动起来
```

排错：

```bash
journalctl -u honk -n 200 --no-pager
journalctl -u pppoe -n 100 --no-pager
journalctl -u kea-dhcp4-server -n 100 --no-pager
journalctl -u netdash -n 100 --no-pager
nft list ruleset | head -80
ip rule; ip route
tail -50 /var/log/net-watch.log
```

---

## 10. 安全与限制

- 面板/API/Kea/honk 控制端口不要暴露公网；只在内网/VPN 使用。
- 立即修改所有示例密码/Token；`secrets.dae`、`pppoe` 权限 600。
- 示例 IP/网卡/ID/节点/订阅/分流规则必须按你的环境改。
- 本仓库不含 `honk-core` 二进制；需自行从 honk 发布页安装。
- 不同 honk 版本配置语法/内核要求可能变化；升级前备份 `/etc/honk/`。
- 本文档是完整的分步部署指南，但**不是一键安装器**：PPPoE 账号、honk-core、订阅/节点、Kea 保留 MAC、网卡名/网段必须换成你的环境；本仓库未在全新 VM 上做过端到端自动验证。
- 本仓库不含 HA/Node-RED/ESPHome/Frigate/PVE 备份与 VM 监控。
