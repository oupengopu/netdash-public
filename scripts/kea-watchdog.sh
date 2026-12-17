#!/bin/bash
set -u
IFACE="${KEA_WATCHDOG_IFACE:-ens17}"
WIN="${KEA_WATCHDOG_WINDOW:-15}"
MINREQ="${KEA_WATCHDOG_MIN_REQ:-3}"
LOG=/var/log/kea-watchdog.log
STATE=/run/kea-watchdog.last-restart
FAIL=/run/kea-watchdog.failures
PAUSE=/run/kea-watchdog.pause-until
TMP=$(mktemp /tmp/kea-watchdog.XXXXXX 2>/dev/null) || { echo "mktemp failed" >&2; exit 1; }
TMP2=$(mktemp /tmp/kea-watchdog-verify.XXXXXX 2>/dev/null) || true
trap 'rm -f "$TMP" "$TMP2"' EXIT

log(){ echo "$(date '+%F %T') $*" >> "$LOG"; logger -t kea-watchdog "$*"; }

if ! command -v tcpdump >/dev/null 2>&1; then
  log "tcpdump not found, skip"
  exit 0
fi

NOW=$(date +%s)

# 连续失败后暂停自动重启，避免无限重启
if [ -f "$PAUSE" ]; then
  UNTIL=$(cat "$PAUSE" 2>/dev/null || echo 0)
  if [ -n "$UNTIL" ] && [ "$UNTIL" -gt "$NOW" ]; then
    log "paused until $(date -d "@$UNTIL" '+%F %T') after repeated failed restarts"
    exit 0
  fi
fi

timeout "$WIN" tcpdump -i "$IFACE" -n -l 'udp port 67 or udp port 68' >"$TMP" 2>/dev/null || true
REQ=$(grep -c 'Request from' "$TMP" 2>/dev/null || true)
REP=$(grep -c '192\.168\.31\.5\.67 >' "$TMP" 2>/dev/null || true)
log "sample req=$REQ reply_from_.5=$REP window=${WIN}s iface=$IFACE"

# 有正常回复，说明 Kea 正常，清理失败计数
if [ "$REP" -gt 0 ]; then
  echo 0 > "$FAIL"
  [ -f "$PAUSE" ] && rm -f "$PAUSE"
  exit 0
fi

if [ "$REQ" -lt "$MINREQ" ]; then
  exit 0
fi

if ! systemctl is-active --quiet kea-dhcp4-server; then
  log "requests=$REQ but kea is not active; skip restart (service state handled by systemd)"
  exit 0
fi

LAST=$(cat "$STATE" 2>/dev/null || echo 0)
if [ -n "$LAST" ] && [ "$LAST" -gt 0 ] && [ $((NOW-LAST)) -lt 300 ]; then
  log "fake-death suspected req=$REQ reply=0, but restart cooldown active (last=${LAST})"
  exit 0
fi

log "fake-death suspected req=$REQ reply=0; restarting kea-dhcp4-server"
systemctl restart kea-dhcp4-server
echo "$NOW" > "$STATE"
sleep 2

if [ -n "${TMP2:-}" ]; then
  timeout 8 tcpdump -i "$IFACE" -n -l 'udp port 67 or udp port 68' >"$TMP2" 2>/dev/null || true
  R2=$(grep -c 'Request from' "$TMP2" 2>/dev/null || true)
  P2=$(grep -c '192\.168\.31\.5\.67 >' "$TMP2" 2>/dev/null || true)
  if [ "$P2" -gt 0 ]; then
    echo 0 > "$FAIL"
    [ -f "$PAUSE" ] && rm -f "$PAUSE"
    log "kea restart OK: verify req=$R2 reply=$P2"
  else
    F=$(cat "$FAIL" 2>/dev/null || echo 0)
    F=$((F+1))
    echo "$F" > "$FAIL"
    log "kea restarted, but verify still req=$R2 reply=$P2; consecutive_failures=$F"
    if [ "$F" -ge 3 ]; then
      echo $((NOW+1800)) > "$PAUSE"
      log "3 consecutive failed restarts; auto-restart paused for 30 minutes"
    fi
  fi
fi
exit 0
