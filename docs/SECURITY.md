# 安全说明

## 不要提交/公开

- `/etc/ppp/peers/pppoe`：宽带账号密码
- `/etc/honk/secrets.dae`：honk API/clash secret
- `/etc/netdash/auth.json`：面板账号密码
- `/etc/netdash/alerts.json`：企业微信 key、关键设备
- `/etc/netdash/apitoken.json` / `ikuai.json`：API Token
- SSH 私钥、`.env`、真实订阅 URL、代理节点
- `/var/lib/honk/sub/*`：个人订阅节点

本仓库只提供 `.example`，不含真实值。

## 首次部署

1. 修改 `examples/auth.json` 的默认密码，不要用 `admin/change-me-please`。
2. 生成强随机 honk secret，同步到 `secrets.dae` 与 `NETDASH_HONK_TOKEN`。
3. `pppoe`、`secrets.dae` 权限 600。
4. 填 `alerts.json` 的 `wecom_key`；不填不发。
5. 生成/轮换 netdash API Token（面板内），不要用示例空 Token。
6. 不要复用任何旧配置文件到新环境；检查 `/etc/honk`、`/etc/kea` 的 MAC/IP。

## 网络暴露

- `netdash.py` 默认 `0.0.0.0:8888`；建议只内网/VPN，或反向代理 + HTTPS + 认证 + 来源限制。
- honk `clash_api`/`native_api` 保持 `127.0.0.1`；不要暴露。
- Kea 控制 socket 为 unix socket；不要暴露 67/68 到公网。
- 不要直接把面板、honk API、Kea 管理口映射到公网。
- `eth0` 管理口建议禁 IPv6，避免 RA 污染路由。
- 按需启用 `/etc/nftables.conf` 的 input/filter 规则；本仓库只给空 filter 表。

## 权限

- `/etc/netdash`、`/etc/honk` 建议 `700`，敏感 JSON/`secrets.dae`/`pppoe` `600`。
- netdash/honk/pppd 需 root 或相应能力；只部署在可信网关。
- `kea-watchdog.sh` 使用 `tcpdump`，权限较大；仅在需要时启用。

## 数据清理

- 发布前已移除真实 IP/设备名/域名/Token/Key/节点/截图/个人文档。
- 修改配置后请 `git diff` 检查，不要提交真实值。
- 如发现历史中仍有敏感值，使用 `git filter-repo` 清理并轮换对应密钥。

## 报告问题

发现遗留敏感信息请私下联系维护者处理，不要在公开 issue 里引用具体值。
