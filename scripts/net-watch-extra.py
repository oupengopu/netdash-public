#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""net-watch 扩展告警：honk/TC、DHCP 服务、DHCP 地址池、关键设备离线。
由 net-watch.sh 每 5 分钟调用；只输出需要推送的告警/恢复行，由 net-watch.sh 统一发微信。
状态独立保存在 /var/lib/net-watch-extra.json。
"""
import json
import os
import subprocess
import sys
import time
import urllib.request
import base64
from concurrent.futures import ThreadPoolExecutor

ALERTS = os.environ.get("NETDASH_ALERTS_FILE", "/etc/netdash/alerts.json")
STATE = os.environ.get("NETDASH_EXTRA_STATE", "/var/lib/net-watch-extra.json")
AUTH = os.environ.get("NETDASH_AUTH_FILE", "/etc/netdash/auth.json")
GATEWAY_IP = os.environ.get("NETDASH_GATEWAY_IP", "192.168.1.2")
# 关键设备 ping 间隔：默认 10 分钟（离线阈值仍由 key_offline_minutes 控制，默认 20 分钟）
KEY_PING_INTERVAL = int(os.environ.get("NETDASH_KEY_PING_INTERVAL", "600"))
KEY_PING_WORKERS = 5

DEFAULT_KEY_DEVICES = [
    {"ip": "192.168.1.2", "enabled": True},
    {"ip": "192.168.1.57", "enabled": True},
    {"ip": "192.168.1.90", "enabled": True},
    {"ip": "192.168.1.63", "enabled": True},
    {"ip": "192.168.1.64", "enabled": True},
    {"ip": "192.168.1.65", "enabled": True},
    {"ip": "192.168.1.32", "enabled": True},
    {"ip": "192.168.1.33", "enabled": True},
    {"ip": "192.168.1.42", "enabled": True},
    {"ip": "192.168.1.88", "enabled": True},
    {"ip": "192.168.1.60", "enabled": True},
    {"ip": "192.168.1.53", "enabled": True},
    {"ip": "192.168.1.21", "enabled": True},
    {"ip": "192.168.1.22", "enabled": True},
    {"ip": "192.168.1.23", "enabled": True},
    {"ip": "192.168.1.24", "enabled": True},
    {"ip": "192.168.1.25", "enabled": True},
    {"ip": "192.168.1.26", "enabled": True},
    {"ip": "192.168.1.27", "enabled": True},
    {"ip": "192.168.1.28", "enabled": True},
]


def load_cfg():
    try:
        with open(ALERTS, "r", encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            d = {}
    except Exception:
        d = {}
    return d


def load_state():
    try:
        with open(STATE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_state(st):
    try:
        os.makedirs(os.path.dirname(STATE) or "/var/lib", exist_ok=True)
        tmp = STATE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False)
        os.replace(tmp, STATE)
    except Exception:
        pass


def run(cmd, timeout=6):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None


def check_honk(cfg, st, out):
    if not cfg.get("alert_honk", True):
        return
    bad = []
    for svc in ("honk", "honk-nat"):
        r = run(["systemctl", "is-active", "--quiet", svc], 4)
        if not r or r.returncode != 0:
            bad.append(svc + " 未运行")
    r = run(["tc", "qdisc", "show", "dev", "ens17"], 4)
    tc = (r.stdout if r else "") or ""
    if "clsact" not in tc:
        bad.append("ens17 clsact 缺失")
    r = run(["nft", "list", "tables"], 4)
    nft = (r.stdout if r else "") or ""
    if "honk_nat" not in nft:
        bad.append("honk_nat 表缺失")
    if "honk_nfqueue" not in nft:
        bad.append("honk_nfqueue 表缺失")
    rec = st.setdefault("honk", {"bad": 0, "alerted": False})
    if bad:
        rec["bad"] = int(rec.get("bad") or 0) + 1
        if rec["bad"] >= 2 and not rec.get("alerted"):
            out.append("❌ honk / TC 核心链路异常（连续 2 轮）：" + "；".join(bad))
            rec["alerted"] = True
    else:
        if rec.get("alerted"):
            out.append("✅ honk / honk-nat / TC 核心链路已恢复")
        rec["bad"] = 0
        rec["alerted"] = False


def check_dhcp(cfg, st, out):
    if not cfg.get("alert_dhcp", True):
        return
    r = run(["systemctl", "is-active", "--quiet", "kea-dhcp4-server"], 4)
    bad = not (r and r.returncode == 0)
    rec = st.setdefault("dhcp", {"bad": 0, "alerted": False})
    if bad:
        rec["bad"] = int(rec.get("bad") or 0) + 1
        if rec["bad"] >= 2 and not rec.get("alerted"):
            out.append("❌ DHCP 服务停止（kea-dhcp4-server 未运行，连续 2 轮）")
            rec["alerted"] = True
    else:
        if rec.get("alerted"):
            out.append("✅ DHCP 服务已恢复（kea-dhcp4-server）")
        rec["bad"] = 0
        rec["alerted"] = False


def fetch_api_data():
    try:
        with open(AUTH, "r", encoding="utf-8") as f:
            a = json.load(f)
        tok = base64.b64encode(("%s:%s" % (a.get("user", "admin"), a.get("pass", ""))).encode()).decode()
        req = urllib.request.Request("http://127.0.0.1:8888/api/data",
                                     headers={"Authorization": "Basic " + tok})
        with urllib.request.urlopen(req, timeout=6) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


def check_pool(cfg, st, out):
    if not cfg.get("alert_dhcp_pool", True):
        return
    d = fetch_api_data()
    if not isinstance(d, dict):
        return
    try:
        pool = int(d.get("dhcp_pool") or 0)
        used = int(d.get("dhcp_used") or 0)
        pct = float(d.get("dhcp_pct") or 0)
    except Exception:
        return
    if pool <= 0:
        return
    free = pool - used
    bad = (pct >= 85.0) or (free <= 20)
    rec = st.setdefault("pool", {"bad": 0, "alerted": False})
    if bad:
        rec["bad"] = int(rec.get("bad") or 0) + 1
        if rec["bad"] >= 2 and not rec.get("alerted"):
            out.append("⚠️ DHCP 地址池即将耗尽：%d/%d（%.1f%%，剩余 %d，连续 2 轮）" % (used, pool, pct, free))
            rec["alerted"] = True
    else:
        if rec.get("alerted"):
            out.append("✅ DHCP 地址池已恢复：%d/%d（%.1f%%，剩余 %d）" % (used, pool, pct, free))
        rec["bad"] = 0
        rec["alerted"] = False


def ping_one(ip):
    try:
        r = subprocess.run(["ping", "-4", "-c", "1", "-W", "1", ip],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        return r.returncode == 0
    except Exception:
        return False


def check_keydev(cfg, st, out):
    if not cfg.get("alert_key_devices", True):
        return
    raw = cfg.get("key_devices")
    if raw is None:
        raw = DEFAULT_KEY_DEVICES
    devs = [x for x in raw if isinstance(x, dict) and x.get("ip") and x.get("enabled", True)]
    kd = st.setdefault("keydev", {})
    if not isinstance(kd, dict):
        kd = {}
        st["keydev"] = kd
    enabled_ips = {str(x.get("ip")) for x in devs}
    for ip in list(kd.keys()):
        if ip not in enabled_ips:
            kd.pop(ip, None)
    if not devs:
        return
    try:
        mins = max(1, min(120, int(cfg.get("key_offline_minutes") or 20)))
    except Exception:
        mins = 20
    now = time.time()
    last_ping = float(st.get("keydev_last_ping") or 0)
    do_ping = (not last_ping) or (now - last_ping >= KEY_PING_INTERVAL)
    data = fetch_api_data() or {}
    name_by_ip = {}
    for _d in (data.get("devices") or []):
        if isinstance(_d, dict) and _d.get("ip"):
            name_by_ip[str(_d.get("ip"))] = str(_d.get("name") or "")
    results = []
    if do_ping:
        # 关键设备 ping 只每 10 分钟一轮；并发 5、-W 1，降低瞬时 CPU
        with ThreadPoolExecutor(max_workers=KEY_PING_WORKERS) as ex:
            results = list(ex.map(lambda x: (x, ping_one(str(x.get("ip")))), devs))
        st["keydev_last_ping"] = now
        gw_offline = any(str(x.get("ip")) == GATEWAY_IP and not online for x, online in results)
        downstream_offline = [str(x.get("ip")) for x, online in results
                              if not online and str(x.get("ip")) != GATEWAY_IP]
    else:
        # 非 ping 轮：沿用已有离线状态，仍可到阈值告警；不新增/恢复离线
        gw_offline = GATEWAY_IP in kd
        downstream_offline = [ip for ip in kd if ip != GATEWAY_IP]
    honk_root = bool((st.get("honk") or {}).get("alerted"))
    suppress_down = gw_offline or honk_root
    if do_ping:
        for x, online in results:
            ip = str(x.get("ip"))
            name = name_by_ip.get(ip) or ip
            rec = kd.get(ip)
            if online:
                if isinstance(rec, dict) and rec.get("alerted"):
                    out.append("✅ 关键设备恢复：%s（%s）" % (name, ip))
                kd.pop(ip, None)
                continue
            if not isinstance(rec, dict):
                rec = {"down_since": now, "alerted": False}
                kd[ip] = rec
            elapsed = now - float(rec.get("down_since") or now)
            if ip == GATEWAY_IP:
                if elapsed >= mins * 60 and not rec.get("alerted"):
                    suffix = ""
                    if downstream_offline:
                        suffix = "（核心离线，影响 %d 台下游设备）" % len(downstream_offline)
                    out.append("❌ 关键设备离线：%s（%s）已离线 %d 分钟%s" % (name, ip, int(elapsed // 60), suffix))
                    rec["alerted"] = True
            elif suppress_down:
                rec["suppressed"] = True
            else:
                if elapsed >= mins * 60 and not rec.get("alerted"):
                    out.append("❌ 关键设备离线：%s（%s）已离线 %d 分钟" % (name, ip, int(elapsed // 60)))
                    rec["alerted"] = True
    else:
        for ip, rec in list(kd.items()):
            if not isinstance(rec, dict):
                continue
            name = name_by_ip.get(ip) or ip
            elapsed = now - float(rec.get("down_since") or now)
            if ip == GATEWAY_IP:
                if elapsed >= mins * 60 and not rec.get("alerted"):
                    suffix = ""
                    if downstream_offline:
                        suffix = "（核心离线，影响 %d 台下游设备）" % len(downstream_offline)
                    out.append("❌ 关键设备离线：%s（%s）已离线 %d 分钟%s" % (name, ip, int(elapsed // 60), suffix))
                    rec["alerted"] = True
            elif suppress_down:
                rec["suppressed"] = True
            elif elapsed >= mins * 60 and not rec.get("alerted"):
                out.append("❌ 关键设备离线：%s（%s）已离线 %d 分钟" % (name, ip, int(elapsed // 60)))
                rec["alerted"] = True


def main():
    cfg = load_cfg()
    try:
        _now = time.time()
        if int(cfg.get("mute_until") or 0) > _now:
            return
        if int(cfg.get("maintenance_until") or 0) > _now:
            return
    except Exception:
        pass
    st = load_state()
    out = []
    for fn in (check_honk, check_dhcp, check_pool, check_keydev):
        try:
            fn(cfg, st, out)
        except Exception as e:
            print("extra alert check error %s: %s" % (fn.__name__, e), file=sys.stderr)
    save_state(st)
    if out:
        print("\n".join(out))


if __name__ == "__main__":
    main()
