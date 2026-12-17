#!/bin/bash
# Refresh CF Worker clash subscription into local file served by 127.0.0.1:8080
URL="${CF_SUB_URL:-https://example.com/subscription?clash}"
OUT='/var/lib/honk/sub/cf_nodes.yaml'
TMP="/var/lib/honk/sub/.cf_nodes.yaml.$$"
LOG='/var/log/netdash-cf-sub.log'
ts() { date '+%Y-%m-%d %H:%M:%S'; }
if curl -fsSL --connect-timeout 15 --max-time 40 "$URL" -o "$TMP"; then
  if grep -q 'proxies:' "$TMP"; then
    chmod 644 "$TMP"
    mv -f "$TMP" "$OUT"
    echo "$(ts) OK $(wc -c < "$OUT") bytes" >> "$LOG"
    exit 0
  fi
  echo "$(ts) invalid content, keep old" >> "$LOG"
else
  echo "$(ts) fetch failed, keep old" >> "$LOG"
fi
rm -f "$TMP"
exit 1