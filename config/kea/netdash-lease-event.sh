#!/bin/sh
exec python3 - "$@" <<'PY'
import json, os, sys, time, urllib.request

hook = sys.argv[1] if len(sys.argv) > 1 else "unknown"

def val(name, default=""):
    return (os.environ.get(name) or default)

def emit(fields):
    payload = {
        "event": hook,
        "source": "kea",
        "ts": int(time.time()),
    }
    payload.update(fields)
    if not payload.get("ip"):
        return
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8888/api/kea_event",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        urllib.request.urlopen(req, timeout=3).read()
    except Exception:
        pass

BASE = ("LEASE4_ADDRESS", "LEASE4_HWADDR", "LEASE4_HOSTNAME",
        "LEASE4_CLIENT_ID", "LEASE4_SUBNET_ID", "LEASE4_STATE",
        "LEASE4_VALID_LIFETIME", "LEASE4_CLTT")

def fields_from(prefix=""):
    if prefix:
        return {
            "ip": val(prefix + "ADDRESS"),
            "mac": val(prefix + "HWADDR"),
            "hostname": val(prefix + "HOSTNAME"),
            "client_id": val(prefix + "CLIENT_ID"),
            "subnet_id": val(prefix + "SUBNET_ID"),
            "state": val(prefix + "STATE"),
            "valid_lifetime": val(prefix + "VALID_LIFETIME"),
            "cltt": val(prefix + "CLTT"),
        }
    return {
        "ip": val("LEASE4_ADDRESS"),
        "mac": val("LEASE4_HWADDR"),
        "hostname": val("LEASE4_HOSTNAME"),
        "client_id": val("LEASE4_CLIENT_ID"),
        "subnet_id": val("LEASE4_SUBNET_ID"),
        "state": val("LEASE4_STATE"),
        "valid_lifetime": val("LEASE4_VALID_LIFETIME"),
        "cltt": val("LEASE4_CLTT"),
    }

if hook == "leases4_committed":
    try:
        n = int(val("LEASES4_SIZE", "0") or 0)
    except Exception:
        n = 0
    for i in range(n):
        f = fields_from("LEASES4_AT%d_" % i)
        f["lease_index"] = i
        emit(f)
else:
    emit(fields_from())

sys.exit(0)
PY
