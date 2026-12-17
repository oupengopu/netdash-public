#!/bin/bash
# 强制设备续租（Kea：删 CSV 租约后重启；isc：删 dhcpd.leases 块后重启）
set -e
TARGET="$1"
if [ -z "$TARGET" ]; then
  echo "用法: $0 <IP>"
  echo "  清空指定设备租约（设备下次 DHCP 请求时重新分配）"
  exit 1
fi

if systemctl is-active --quiet kea-dhcp4-server 2>/dev/null; then
  CSV=/var/lib/kea/kea-leases4.csv
  cp -a "$CSV" "/root/kea-leases4.bak-$(date +%s)"
  python3 - "$TARGET" << 'PYEOF'
import sys, csv
target = sys.argv[1]
p = "/var/lib/kea/kea-leases4.csv"
rows = list(csv.reader(open(p, encoding="utf-8")))
keep = [rows[0]] + [r for r in rows[1:] if r and r[0] != target]
removed = len(rows) - len(keep)
open(p, "w", encoding="utf-8").write("\n".join(",".join(r) for r in keep) + "\n")
print("  删除 %d 个租约（%s）" % (removed, target))
PYEOF
  chown _kea:_kea "$CSV" 2>/dev/null || true
  chmod 640 "$CSV" 2>/dev/null || true
  systemctl restart kea-dhcp4-server
  echo "  kea-dhcp4-server 已重启（设备下次请求时重新分配）"
  exit 0
fi

# isc 回退
LEASE=/var/lib/dhcp/dhcpd.leases
cp -a "$LEASE" "/root/dhcpd.leases.bak-$(date +%s)"
python3 - "$TARGET" << 'PYEOF'
import sys, re
target = sys.argv[1]
p = "/var/lib/dhcp/dhcpd.leases"
text = open(p).read()
blocks = re.split(r'(?=^lease )', text, flags=re.M)
new = [b for b in blocks if not (b.startswith("lease ") and re.match(r'lease (\S+)', b).group(1) == target)]
open(p, "w").write("".join(new))
print("  删除 %d 个租约（%s）" % (len(blocks) - len(new), target))
PYEOF
systemctl restart isc-dhcp-server
echo "  isc-dhcp-server 已重启（设备下次请求时重新分配）"