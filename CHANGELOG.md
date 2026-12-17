# Changelog

## v0.3.0

- Scope clarified to **main router system**: added honk gateway + PPPoE + Kea + nftables + sysctl configs/units/scripts.
- Removed PVE VM/LXC watcher and PVE docs (not part of the router).
- Rewrote README and `docs/INSTALL.md` as a complete main-router deployment guide.
- Added `config/honk/config.dae.example`, `secrets.dae.example`, `config/ppp/peers/pppoe.example`,
  `config/kea/kea-dhcp4.conf.example`, `netdash-lease-event.sh`, `config/nftables.conf`, sysctl files,
  honk helper scripts and systemd units (`honk`, `pppoe`, `honk-ifup/nat`, `honk-nodes`, `honk-sysctl-late`,
  `dae0-mtu`, `kea-watchdog`).
- Sanitized all router configs: PPPoE credentials, honk secrets/nodes/groups/filters, IPv6 prefix,
  Kea MAC/IP/reservations/client-classes, personal names and domains removed.
- `honk-core` binary not included; install from upstream releases.

## v0.2.0

- First sanitized public release: netdash panel + router monitoring/PVE watcher + cron/systemd/examples.
- Removed personal IPs, device names, domains, tokens, docs and screenshots.

## Earlier (private)

- 0.1.x: dashboard, DHCP/Kea, devices, traffic, alerts, history.
