#!/usr/bin/env python3
"""
netdash.py - 轻量网络监控面板（VM 121 路由器专用）
零依赖，只用 Python 标准库
监听 0.0.0.0:8080
"""
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
import asyncio
import time
import urllib.request
from urllib.parse import parse_qs, urlparse
import concurrent.futures
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Condition, Lock, Thread

PORT = 8888
HISTORY_LEN = 120          # 120 个采样点
SAMPLE_INTERVAL = 3.0      # 3 秒采样（降低探针 CPU）

_lock = Lock()
_probe_info = {}
_proc_cpu_prev = None
_data = {
    "ts": 0,
    "rx_bps": 0, "tx_bps": 0,
    "rx_total": 0, "tx_total": 0,
    "rx_pkt": 0, "tx_pkt": 0,
    "rx_drop": 0, "tx_drop": 0,
    "cpu_total": 0.0,
    "cpu_cores": [],
    "mem_used": 0, "mem_total": 0, "mem_pct": 0.0,
    "swap_used": 0, "swap_total": 0,
    "conntrack": 0, "conntrack_max": 0,
    "ifaces": [],
    "services": [],
    "ppp_ip": "",
    "uptime": "",
    "load": "",
    "honk_nodes": 0,
    "honk_groups": {},
    "honk_groups_detail": {},
    "honk_groups_all": {},
    "honk_node_list": [],
    "honk_conns": 0,
    "conn_direct": 0,
    "conn_proxy": 0,
    "proxy_up": 0, "proxy_dl": 0,
    "direct_up": 0, "direct_dl": 0,
    "top_rules": [],
    "top_devices": [],
    "top_hosts": [],
    "rx_pps": 0, "tx_pps": 0,
    "routing": {},
    "extras": {},
}

# 分流验证结果（后台线程每 60 秒刷新一次）
_routing = {
    "exit_cn": "",          # 国内出口 IP（应为运营商）
    "exit_foreign": "",     # 国外出口 IP（应为代理节点）
    "ipv6_dns": "",         # router 的 IPv6 DNS 地址
    "ipv6_dns_ok": False,   # IPv6 DNS 是否可用
    "updated": 0,
    "error": "",
}

# 扩展采集：延迟 / DNS 耗时 / 磁盘 / 进程 / 防火墙 / IPv6
_extras = {
    "lat_gw": -1,           # 网关延迟 ms
    "lat_dns": -1,          # 阿里 DNS 延迟 ms
    "lat_v6": -1,           # IPv6 延迟 ms
    "lat_proxy": -1,        # 当前代理出口延迟 ms
    "dns_cn": -1,           # 国内域名解析耗时 ms
    "dns_foreign": -1,      # 国外域名解析耗时 ms
    "dns_cn_fail": 0,       # 国内 DNS 连续失败次数
    "dns_foreign_fail": 0,  # 国外 DNS 连续失败次数
    "disk_pct": 0,
    "disk_used_gb": 0.0,
    "disk_total_gb": 0.0,
    "top_procs": [],
    "banned4": 0,
    "banned6": 0,
    "nft_established": 0,
    "nft_ssh_drop": 0,
    "ipv6_ens17": "",
    "ipv6_ppp0": "",
    "ipv6_gw": "",
    "jitter": -1,           # 抖动 ms
    "loss": -1,             # 丢包率 %
    "iface_drops": {},      # 各接口 rx_dropped
    "tcp_estab": 0,
    "tcp_tw": 0,
    "tcp_orphan": 0,
    "ntp_ok": False,
    "ntp_offset": "",
    "ntp_clients": [],
    "arp_cnt": 0,
    "inode_pct": 0,
    "listen_cnt": 0,
    "boot_time": "",
    "services_ok": [],      # 关键服务连通性
    # ── MSS 钳位监控（2026-12-09 新增）──
    "mss_rule_ok": False,   # honk_mss 表是否有 maxseg 规则
    "mss_ppp0_mtu": 0,      # ppp0 当前 MTU
    "mss_expect_v4": 0,     # 预期 IPv4 MSS = MTU - 40
    "mss_expect_v6": 0,     # 预期 IPv6 MSS = MTU - 60
"mss_alert": "",        # 严重告警（空=正常）
    "mss_warn": "",         # 警告（非严重，如 MTU 非基准）
    "mss_syn_total": -1,    # forward 链所有 SYN 计数（前置 counter）
    "mss_miss": 0,          # 漏命中数（syn_total - hits）
    "mss_hits": -1,         # counter 命中数（-1=无counter）
    "mss_active": False,    # 计数是否在增长（规则真的在命中）
    "mss_hit_hist": [],     # 最近 3 轮 counter 历史
    "mss_radvd_mtu": 0,     # radvd 的 AdvLinkMTU（IPv6 侧基准）
    "honk_version": "",     # honk-core 版本（2026-12-11）
    "svc_ver": {},          # 各服务/组件版本号（2026-12-11）
    "updated": 0,
}
_history = {
    "lat_hist": None,
    "rx": deque(maxlen=HISTORY_LEN),
    "tx": deque(maxlen=HISTORY_LEN),
    "cpu": deque(maxlen=HISTORY_LEN),
    "conns": deque(maxlen=HISTORY_LEN),
    "lat": deque(maxlen=HISTORY_LEN),
}
# CPU/内存 15 分钟内存缓存（3s 采样 × 300 = 15min；不落盘，重启清空）
_cm_hist = deque(maxlen=300)
_LAT_MAX = 90
_lat_hist = {
    "gw": deque(maxlen=_LAT_MAX),
    "dns": deque(maxlen=_LAT_MAX),
    "v6": deque(maxlen=_LAT_MAX),
    "cn": deque(maxlen=_LAT_MAX),
    "fr": deque(maxlen=_LAT_MAX),
}

_prev_cpu = None
_prev_net = None

# ── 计数器基线持久化（清零 / 防溢出 / 跨重拨累计）──
_COUNTERS_FILE = "/var/lib/netdash-counters.json"
_counters_cache = {}

def _load_counters():
    global _counters_cache
    try:
        with open(_COUNTERS_FILE, "r", encoding="utf-8") as _f:
            _counters_cache = json.load(_f) or {}
    except Exception:
        if not isinstance(_counters_cache, dict):
            _counters_cache = {}
    return dict(_counters_cache)

def _save_counters(d):
    global _counters_cache
    _counters_cache = dict(d or {})
    try:
        with open(_COUNTERS_FILE, "w", encoding="utf-8") as _f:
            json.dump(_counters_cache, _f, ensure_ascii=False)
    except Exception:
        pass
_prev_pkt = None

# ── 控制台：白名单操作 ──────────────────────────────────────
HONK_AUTH = "Bearer " + os.environ.get("NETDASH_HONK_TOKEN", "change-me")
HONK_BASE = "http://127.0.0.1:9090"
ALLOWED_SERVICES = ["honk", "honk-nat", "pppoe", "ipv4-firewall", "kea-dhcp4-server",
                    "ipv6-firewall", "dhcp6c-ppp0", "radvd", "dae0-mtu",
                    "ens16-modem-ip", "modem-nat"]
ALLOWED_GROUPS = ["proxy", "ai", "streaming", "gemini", "tiktok",
                  "telegram", "youtube", "final"]
_action_log = deque(maxlen=30)


_EVENT_FILE = "/var/lib/netdash-events.jsonl"
_LEASE_EVENTS = deque(maxlen=200)
_LEASE_SEQ = 0
_LEASE_COND = Condition()


def _lease_event_push(payload):
    """接收 Kea run_script 事件，放入短队列并唤醒长轮询。"""
    global _LEASE_SEQ
    if not isinstance(payload, dict):
        return None
    ev = dict(payload)
    ev.setdefault("ts", int(time.time()))
    ev.setdefault("source", "kea")
    with _LEASE_COND:
        _LEASE_SEQ += 1
        ev["seq"] = _LEASE_SEQ
        _LEASE_EVENTS.append(ev)
        _LEASE_COND.notify_all()
    return ev


def _lease_events_wait(since, timeout=25):
    """等待 seq > since 的租约事件；since=-1 表示只取当前序号。"""
    global _LEASE_SEQ
    since = int(since or 0)
    timeout = max(0.0, min(float(timeout or 25), 30.0))
    if since < 0:
        with _LEASE_COND:
            return [], _LEASE_SEQ
    deadline = time.time() + timeout
    with _LEASE_COND:
        while True:
            events = [e for e in _LEASE_EVENTS if int(e.get("seq") or 0) > since]
            if events:
                return events, _LEASE_SEQ
            remaining = deadline - time.time()
            if remaining <= 0:
                return [], _LEASE_SEQ
            _LEASE_COND.wait(remaining)


def _log_event(kind, text, ip="", mac="", name=""):
    """记录事件时间线（JSONL，超过 2MB 保留最近 3000 条）"""
    try:
        rec = {"ts": int(time.time()), "kind": kind, "text": text,
               "ip": ip or "", "mac": mac or "", "name": name or ""}
        with open(_EVENT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        try:
            if os.path.getsize(_EVENT_FILE) > 2 * 1024 * 1024:
                with open(_EVENT_FILE, "r", encoding="utf-8", errors="replace") as f:
                    _ls = f.readlines()[-3000:]
                with open(_EVENT_FILE, "w", encoding="utf-8") as f:
                    f.writelines(_ls)
        except Exception:
            pass
    except Exception:
        pass


def _read_events(limit=60):
    try:
        with open(_EVENT_FILE, "r", encoding="utf-8", errors="replace") as f:
            _ls = f.readlines()[-limit:]
        _out = []
        for _l in _ls:
            try:
                _out.append(json.loads(_l))
            except Exception:
                pass
        _out.reverse()
        return _out
    except Exception:
        return []


_IKUAI_WL_FILE = "/etc/netdash/ikuai-wl-blocks.json"


def _ikuai_api(method, path, body=None):
    token, host = _load_ikuai_token()
    if not token:
        return None, "无 iKuai token"
    import ssl as _ssl
    try:
        ctx = _ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
        _data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(host + path, data=_data, method=method,
                                     headers={"Authorization": "Bearer " + token,
                                              "Accept": "application/json",
                                              "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
            return json.loads(r.read().decode("utf-8", "replace")), None
    except Exception as e:
        return None, str(e)[:120]


def _ikuai_wl_load():
    try:
        with open(_IKUAI_WL_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _ikuai_wl_save(d):
    try:
        os.makedirs("/etc/netdash", exist_ok=True)
        with open(_IKUAI_WL_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def _ikuai_wl_block(mac):
    """AP 侧无线黑名单（需 token 有『黑白名单』权限）"""
    mac = (mac or "").lower()
    if not mac:
        return False, "MAC 无效"
    body = {"enabled": "yes", "tagname": "netdash-" + mac[-5:].replace(":", ""),
            "mode": 0,
            "lmac": {"custom": [mac], "object": []},
            "lssid": "ALL", "lap": "ALL", "week": "1234567",
            "time": "00:00-23:59", "comment": "netdash-block"}
    resp, err = _ikuai_api("POST", "/api/v4.0/wireless/access-control/rules", body)
    if err:
        return False, "AP 侧失败: " + err
    m = _ikuai_wl_load()
    _rid = None
    try:
        _res = (resp or {}).get("results") or {}
        _rid = (resp or {}).get("rowid")
        if _rid is None and isinstance(_res, dict):
            _rid = _res.get("id") or ((_res.get("data") or [{}])[0] or {}).get("id")
    except Exception:
        pass
    if _rid is None:
        _lst, _e2 = _ikuai_api("GET", "/api/v4.0/wireless/access-control/rules")
        try:
            for _r in ((_lst or {}).get("results") or {}).get("data") or []:
                if mac in json.dumps(_r, ensure_ascii=False).lower():
                    _rid = _r.get("id")
                    break
        except Exception:
            pass
    if _rid is None:
        return False, "AP 侧已提交但未拿到规则 ID"
    m[mac] = _rid
    _ikuai_wl_save(m)
    return True, "AP 侧已加入无线黑名单"


def _ikuai_wl_unblock(mac):
    mac = (mac or "").lower()
    m = _ikuai_wl_load()
    _rid = m.pop(mac, None)
    if _rid is None:
        return False, "AP 侧无对应规则"
    _r, err = _ikuai_api("DELETE", "/api/v4.0/wireless/access-control/rules/%s" % _rid)
    _ikuai_wl_save(m)
    if err:
        return False, "AP 侧删除失败: " + err
    return True, "AP 侧已解除"



# ── mDNS 被动监听（设备识别增强）──
_mdns_names = {}      # hostname(no .local) -> set(ip)
_mdns_hosts = {}      # ip -> {"name": friendly, "services": [..]}
_mdns_instances = {}  # instance(local) -> {"service": type, "target": host, "port": int, "txt": {}}
_mdns_lock = Lock()


def _dns_name(data, off, depth=0):
    labels = []
    jumped = False
    end = off
    while True:
        if off >= len(data) or depth > 8:
            break
        ln = data[off]
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            depth += 1
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
    return (".".join(labels), (end if jumped or labels else off + 1))


def _mdns_parse(data):
    try:
        if len(data) < 12:
            return
        _id, _flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        for _ in range(qd):
            _n, off = _dns_name(data, off)
            off += 4
        total = an + ns + ar
        for _ in range(total):
            name, off = _dns_name(data, off)
            if off + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rdata = data[off:off + rdlen]
            off += rdlen
            _lname = (name or "").lower()
            with _mdns_lock:
                if rtype == 1 and rdlen == 4:      # A
                    _ip = ".".join(str(x) for x in rdata)
                    _host = _lname[:-6] if _lname.endswith(".local") else _lname
                    _mdns_names.setdefault(_host, set()).add(_ip)
                elif rtype == 28 and rdlen == 16:  # AAAA
                    try:
                        _ip6 = socket.inet_ntop(socket.AF_INET6, rdata)
                    except Exception:
                        _ip6 = ""
                    if _ip6:
                        _host = _lname[:-6] if _lname.endswith(".local") else _lname
                        _mdns_names.setdefault(_host, set()).add(_ip6)
                elif rtype == 12:                   # PTR
                    try:
                        _inst, _ = _dns_name(rdata, 0)
                    except Exception:
                        _inst = ""
                    if _inst and _lname and not _lname.startswith("_services._dns-sd"):
                        _mdns_instances.setdefault(_inst.lower(), {})["service"] = _lname
                elif rtype == 33:                   # SRV
                    if rdlen >= 7:
                        _port = struct.unpack("!H", rdata[4:6])[0]
                        try:
                            _target, _ = _dns_name(rdata, 6)
                        except Exception:
                            _target = ""
                        if _target:
                            _mdns_instances.setdefault(_lname, {}).update(
                                {"port": _port, "target": _target.lower()})
                elif rtype == 16:                   # TXT
                    _txt = {}
                    _i = 0
                    while _i < len(rdata):
                        _l = rdata[_i]
                        _s = rdata[_i + 1:_i + 1 + _l].decode("utf-8", "replace")
                        if "=" in _s:
                            _k, _v = _s.split("=", 1)
                            _txt[_k] = _v
                        _i += 1 + _l
                    if _txt:
                        _mdns_instances.setdefault(_lname, {})["txt"] = _txt
        # 汇总 ip -> friendly
        for _inst, _info in list(_mdns_instances.items()):
            _target = (_info.get("target") or "").rstrip(".")
            if not _target:
                continue
            _host = _target[:-6] if _target.endswith(".local") else _target
            _ips = _mdns_names.get(_host) or set()
            _friendly = _inst.split("._")[0][:40]
            _svc = ""
            _sup = _info.get("service") or ""
            if _sup.startswith("_"):
                _svc = _sup[1:].split("._")[0]
            for _ip in _ips:
                _cur = _mdns_hosts.setdefault(_ip, {"name": "", "services": []})
                if not _cur.get("name") and _friendly:
                    _cur["name"] = _friendly
                if _svc and _svc not in _cur["services"]:
                    _cur["services"].append(_svc)
    except Exception:
        pass


def _dns_encode(name):
    out = b""
    for _l in (name or "").split("."):
        if _l:
            out += bytes([len(_l)]) + _l.encode("utf-8")
    return out + b"\x00"


_MDNS_COMMON = [
    "_services._dns-sd._udp.local", "_http._tcp.local", "_https._tcp.local",
    "_airplay._tcp.local", "_raop._tcp.local", "_googlecast._tcp.local",
    "_ipp._tcp.local", "_printer._tcp.local", "_scanner._tcp.local",
    "_hap._tcp.local", "_homekit._tcp.local", "_esphomelib._tcp.local",
    "_ssh._tcp.local", "_smb._tcp.local", "_afpovertcp._tcp.local",
    "_companion-link._tcp.local", "_device-info._tcp.local",
    "_workstation._tcp.local", "_sleep-proxy._udp.local",
    "_nut._tcp.local", "_trim._tcp.local", "_mi-connect._udp.local",
    "_sendspin._tcp.local", "_esphomebuilder._tcp.local",
    "_trim_media._tcp.local", "_trim_music._tcp.local",
    "_spotify-connect._tcp.local", "_sonos._tcp.local",
]


def _mdns_send_queries(sock):
    for _name in _MDNS_COMMON:
        try:
            _pkt = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + _dns_encode(_name) + struct.pack("!HH", 12, 1)
            sock.sendto(_pkt, ("224.0.0.251", 5353))
        except Exception:
            pass


def _mdns_thread():
    import socket as _sk
    try:
        _s = _sk.socket(_sk.AF_INET, _sk.SOCK_DGRAM, _sk.IPPROTO_UDP)
        _s.setsockopt(_sk.SOL_SOCKET, _sk.SO_REUSEADDR, 1)
        try:
            _s.setsockopt(_sk.SOL_SOCKET, _sk.SO_REUSEPORT, 1)
        except Exception:
            pass
        _s.bind(("", 5353))
        for _if in ("ens17", "eth0"):
            _ip = _iface_ip(_if)
            if not _ip:
                continue
            try:
                _mreq = _sk.inet_aton("224.0.0.251") + _sk.inet_aton(_ip)
                _s.setsockopt(_sk.IPPROTO_IP, _sk.IP_ADD_MEMBERSHIP, _mreq)
            except Exception:
                pass
        _send_socks = []
        for _if in ("ens17", "eth0"):
            _ip = _iface_ip(_if)
            if not _ip:
                continue
            try:
                _ss = _sk.socket(_sk.AF_INET, _sk.SOCK_DGRAM)
                _ss.setsockopt(_sk.SOL_SOCKET, _sk.SO_REUSEADDR, 1)
                _ss.setsockopt(_sk.IPPROTO_IP, _sk.IP_MULTICAST_IF, _sk.inet_aton(_ip))
                _ss.bind((_ip, 0))
                _send_socks.append(_ss)
            except Exception:
                pass
        for _ss in _send_socks:
            try:
                _ss.settimeout(0.05)
            except Exception:
                pass
        _s.settimeout(0.5)
        _last_q = 0.0
        while True:
            _now = time.time()
            if _now - _last_q > 30:
                _last_q = _now
                for _ss in _send_socks:
                    try:
                        _mdns_send_queries(_ss)
                    except Exception:
                        pass
            # 组播监听 socket
            try:
                _data, _addr = _s.recvfrom(9000)
                try:
                    _mdns_parse(_data)
                except Exception:
                    pass
            except Exception:
                pass
            # 查询 socket 上的 unicast 响应
            for _ss in _send_socks:
                for _ in range(6):
                    try:
                        _data, _addr = _ss.recvfrom(9000)
                    except Exception:
                        break
                    try:
                        _mdns_parse(_data)
                    except Exception:
                        pass
    except Exception:
        pass



# ── DHCP 指纹（Option 55/60/12）采集与分类 ──
_DHCP_FP_FILE = "/etc/netdash/dhcp-fingerprints.json"
_dhcp_fp = {}
_dhcp_fp_dirty = False
_dhcp_fp_lock = Lock()


def _dhcp_fp_load():
    global _dhcp_fp
    try:
        with open(_DHCP_FP_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            _dhcp_fp = d
    except Exception:
        _dhcp_fp = {}


def _dhcp_fp_save():
    global _dhcp_fp_dirty
    if not _dhcp_fp_dirty:
        return
    _dhcp_fp_dirty = False
    try:
        os.makedirs("/etc/netdash", exist_ok=True)
        with open(_DHCP_FP_FILE, "w", encoding="utf-8") as f:
            json.dump(_dhcp_fp, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def _dhcp_fp_classify(opt55, opt60):
    """按 Option 60 / 55 粗分类（只做提示，不作为唯一依据）"""
    _c = (opt60 or "").lower()
    _l55 = list(opt55 or [])
    if "android-dhcp" in _c:
        return "Android", "phone"
    if "msft" in _c or "windows" in _c:
        return "Windows", "pc"
    if "udhcp" in _c:
        return "Linux/嵌入式", "iot"
    if "esphome" in _c or "esp32" in _c:
        return "ESP32", "iot"
    if "pixel" in _c:
        return "Android", "phone"
    if _l55 == [1, 121, 3, 6, 15, 119, 252]:
        return "iOS", "phone"
    if _l55 and _l55[0] == 1 and set([3, 6, 15]).issubset(set(_l55)) and (26 in _l55 or 28 in _l55):
        return "Android", "phone"
    if _l55 and 15 in _l55 and 3 in _l55 and (44 in _l55 or 46 in _l55) and 121 in _l55:
        return "Windows", "pc"
    if _l55:
        return "未知设备", "unknown"
    return "未知", "unknown"


def _dhcp_fp_parse(data):
    """解析一个 DHCP 客户端报文（DISCOVER/REQUEST），返回指纹 dict"""
    try:
        if len(data) < 14 + 20 + 8 + 240:
            return None
        if data[12:14] != b"\x08\x00":
            return None
        ihl = (data[14] & 0x0F) * 4
        if data[14] >> 4 != 4:
            return None
        proto = data[14 + 9]
        if proto != 17:
            return None
        udp = 14 + ihl
        if data[udp + 2:udp + 4] != b"\x00\x43":
            return None
        boot = udp + 8
        if data[boot] != 1:
            return None
        chaddr = data[boot + 28:boot + 34]
        if len(chaddr) < 6:
            return None
        mac = ":".join("%02x" % b for b in chaddr)
        cookie = data[boot + 236:boot + 240]
        if cookie != b"\x63\x82\x53\x63":
            return None
        opts = {}
        i = boot + 240
        while i + 1 < len(data):
            c = data[i]
            if c == 255:
                break
            if c == 0:
                i += 1
                continue
            ln = data[i + 1]
            val = data[i + 2:i + 2 + ln]
            i += 2 + ln
            if c == 53 and ln >= 1:
                opts["msgtype"] = val[0]
            elif c == 55 and ln:
                opts["opt55"] = list(val)
            elif c == 60 and ln:
                opts["opt60"] = val.decode("utf-8", "replace")
            elif c == 12 and ln:
                opts["hostname"] = val.decode("utf-8", "replace")
            elif c == 61 and ln:
                opts["client_id"] = val.hex()
        if not opts:
            return None
        cl, dev = _dhcp_fp_classify(opts.get("opt55"), opts.get("opt60"))
        opts["class"] = cl
        opts["devtype"] = dev
        opts["mac"] = mac
        opts["ts"] = int(time.time())
        return opts
    except Exception:
        return None


def _dhcp_sniff_thread():
    import socket as _sk
    try:
        _s = _sk.socket(_sk.AF_PACKET, _sk.SOCK_RAW, _sk.ntohs(0x0003))
        _s.bind(("ens17", 0))
        _s.settimeout(1.0)
        _lastsave = 0.0
        while True:
            try:
                _fr = _s.recv(4096)
            except Exception:
                _fr = None
            if _fr:
                _fp = _dhcp_fp_parse(_fr)
                if _fp:
                    global _dhcp_fp_dirty
                    with _dhcp_fp_lock:
                        _dhcp_fp[_fp["mac"]] = _fp
                        _dhcp_fp_dirty = True
            if time.time() - _lastsave > 30:
                _lastsave = time.time()
                try:
                    _dhcp_fp_save()
                except Exception:
                    pass
    except Exception:
        pass


def _log_action(msg, ok=True):
    with _lock:
        _action_log.appendleft({"ts": int(time.time()), "msg": msg, "ok": ok})


def _honk_api(method, path, payload=None):
    """调用 honk 的 Clash API"""
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        HONK_BASE + path, data=data, method=method,
        headers={"Authorization": HONK_AUTH,
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status


def do_action(req):
    """执行白名单控制操作，返回 (ok, message)"""
    action = (req.get("action") or "").strip()
    target = (req.get("target") or "").strip()
    node = (req.get("node") or "").strip()
    ok, msg = False, "未知操作"
    try:
        if action == "restart_service":
            if target not in ALLOWED_SERVICES:
                ok, msg = False, "不允许的服务: " + (target or "空")
            else:
                run("systemctl restart %s 2>&1" % target, 45)
                time.sleep(1)
                st = run("systemctl is-active %s 2>/dev/null" % target, 3)
                ok = (st == "active")
                msg = "重启 %s → %s" % (target, st or "unknown")

        elif action == "switch_node":
            if target not in ALLOWED_GROUPS:
                ok, msg = False, "不允许的分组: " + (target or "空")
            elif not node:
                ok, msg = False, "缺少节点名"
            else:
                code = _honk_api("PUT", "/proxies/" + target, {"name": node})
                ok = (code == 204)
                msg = "%s → %s (HTTP %s)" % (target, node, code)

        elif action == "flush_banned":
            run("nft flush set ip ipv4_security banned 2>/dev/null", 5)
            run("nft flush set ip6 ipv6_security banned6 2>/dev/null", 5)
            ok, msg = True, "已清空 IPv4/IPv6 动态封禁列表"

        elif action == "reload_firewall":
            run("systemctl restart ipv4-firewall ipv6-firewall 2>&1", 40)
            ok, msg = True, "IPv4/IPv6 防火墙已重载"

        elif action == "redial":
            run("systemctl restart pppoe 2>&1", 40)
            ok, msg = True, "PPPoE 已重新拨号（约 10-20 秒后生效）"

        elif action == "stop_pppoe":
            # 断开拨号：停止 pppoe 服务（外网断开）
            run("systemctl stop pppoe 2>&1", 30)
            time.sleep(2)
            st = run("systemctl is-active pppoe 2>/dev/null", 3)
            ok = (st != "active")
            if ok:
                msg = ("PPPoE 已断开（服务已停止，外网断开）\n"
                       "恢复方法：点「重新拨号」按钮")
            else:
                msg = "断开失败，当前状态: " + (st or "unknown")

        elif action == "set_pppoe":
            # 修改 PPPoE 账号密码（密码不回显、不写日志、自动备份）
            import shutil
            account = (req.get("account") or "").strip()
            password = (req.get("password") or "").strip()
            # 验证
            bad_chars = set('"\'\\\n\r`$;|&<>')
            if not account or not password:
                ok, msg = False, "账号和密码不能为空"
            elif len(account) > 64 or len(password) > 128:
                ok, msg = False, "账号或密码过长（账号<=64，密码<=128）"
            elif any(ch in bad_chars for ch in (account + password)):
                ok, msg = False, "账号/密码含非法字符（引号/反斜杠/换行/$/;/|/&/<>）"
            else:
                peer = "/etc/ppp/peers/pppoe"
                try:
                    backup = "/root/pppoe-peers.bak-" + str(int(time.time()))
                    shutil.copy2(peer, backup)
                    with open(peer, "r") as f:
                        lines = f.readlines()
                    out_lines = []
                    for ln in lines:
                        s = ln.strip()
                        if s.startswith("user "):
                            out_lines.append('user "%s"\n' % account)
                        elif s.startswith("password "):
                            out_lines.append('password "%s"\n' % password)
                        else:
                            out_lines.append(ln)
                    with open(peer, "w") as f:
                        f.writelines(out_lines)
                    run("systemctl restart pppoe 2>&1", 40)
                    time.sleep(3)
                    ip = run("ip -4 addr show ppp0 2>/dev/null | grep -oE 'inet [0-9.]+' | head -1", 3)
                    if ip:
                        ok, msg = True, ("PPPoE 账号已更新并重拨成功\n"
                                         "当前出口 IP: " + ip.replace("inet ", "") + "\n"
                                         "原配置备份: " + backup)
                    else:
                        ok, msg = True, ("PPPoE 账号已更新，但暂未拨号成功\n"
                                         "可能账号密码有误，或需要更多时间\n"
                                         "请点「pppoe 日志」查看原因")
                except Exception as e:
                    ok, msg = False, "修改失败: " + str(e)[:120]

        elif action == "speedtest":
            # 一键测速：国内源多线程下载（走直连，避免代理干扰）
            # 8 线程（MemoryMax 已提到 192M）+ 10 秒采样
            import concurrent.futures
            url = ("https://mirror.nju.edu.cn/ubuntu-releases/22.04/"
                   "ubuntu-22.04.5-live-server-amd64.iso")

            def _one():
                try:
                    r = subprocess.run(
                        ["curl", "-4", "-s", "-o", "/dev/null",
                         "--max-time", "10", "-w", "%{speed_download}", url],
                        capture_output=True, text=True, timeout=15)
                    return float(r.stdout.strip() or 0)
                except Exception:
                    return 0.0

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                speeds = list(ex.map(lambda _: _one(), range(8)))
            total = sum(speeds)
            mbps = total * 8 / 1e6
            ok = mbps > 1
            if ok:
                msg = ("测速结果: 下行 %.0f Mbps\n"
                       "（8 线程并发，南大镜像源，走直连，10 秒采样）\n"
                       "注: 实测值受源站限速影响，仅作参考" % mbps)
            else:
                msg = "测速失败: 下载速度接近 0（源站可能限速或网络异常）"

        elif action == "get_log":
            svc = target if target in ALLOWED_SERVICES else "honk"
            out = run("journalctl -u %s -n 25 --no-pager 2>/dev/null" % svc, 6)
            ok, msg = True, (out or "（无日志）")

        else:
            ok, msg = False, "未知操作: " + (action or "空")
    except Exception as e:
        ok, msg = False, "执行失败: " + str(e)[:120]

    _log_action(msg, ok)
    return ok, msg


def get_action_log():
    with _lock:
        return list(_action_log)


# ── MSS 告警日志留存（2026-12-09 新增）────────────────────
MSS_LOG = "/var/log/netdash-mss.log"


def _mss_log(event, detail, hits, mtu, radvd_mtu):
    """告警/恢复状态变化时追加一行日志，便于事后追溯变更时间线"""
    try:
        line = "%s\t%s\t%s\thits=%d mtu=%d radvd=%d\n" % (
            time.strftime("%Y-%m-%d %H:%M:%S"), event, detail or "", hits, mtu, radvd_mtu)
        with open(MSS_LOG, "a") as f:
            f.write(line)
        # 日志超过 200 行时只保留最近 200 行
        try:
            if os.path.getsize(MSS_LOG) > 65536:
                with open(MSS_LOG) as f:
                    lines = f.readlines()
                with open(MSS_LOG, "w") as f:
                    f.writelines(lines[-200:])
        except Exception:
            pass
    except Exception:
        pass


# ── 文档渲染（/doc）────────────────────────────────────────
DOC_PATH = "/root/network-doc-20261209.md"


def _read_doc():
    try:
        with open(DOC_PATH, encoding="utf-8") as f:
            return f.read()
    except Exception:
        return ""


def _esc(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;")
             .replace(">", "&gt;"))


def _inline(s):
    """行内格式：**粗体**、`代码`"""
    s = _esc(s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return s


def render_doc():
    """把 Markdown 粗渲染成 HTML（够看即可）"""
    md = _read_doc()
    if not md:
        return "<p>文档不存在: " + DOC_PATH + "</p>"
    out = []
    in_code = False
    code_buf = []
    in_table = False
    table_buf = []

    def flush_table():
        nonlocal in_table, table_buf
        if not table_buf:
            in_table = False
            return
        rows = table_buf
        table_buf = []
        in_table = False
        html = ["<table>"]
        for i, r in enumerate(rows):
            cells = [c.strip() for c in r.strip().strip("|").split("|")]
            if i == 1 and all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                continue  # 分隔行
            tag = "th" if i == 0 else "td"
            html.append("<tr>" + "".join(
                "<%s>%s</%s>" % (tag, _inline(c), tag) for c in cells) + "</tr>")
        html.append("</table>")
        out.append("".join(html))

    for line in md.split("\n"):
        if line.startswith("```"):
            if in_code:
                out.append("<pre><code>" + _esc("\n".join(code_buf)) + "</code></pre>")
                code_buf = []
                in_code = False
            else:
                flush_table()
                in_code = True
            continue
        if in_code:
            code_buf.append(line)
            continue

        if line.startswith("|"):
            if not in_table:
                in_table = True
                table_buf = []
            table_buf.append(line)
            continue
        else:
            flush_table()

        s = line.rstrip()
        if not s:
            continue
        if s.startswith("### "):
            out.append("<h3>" + _inline(s[4:]) + "</h3>")
        elif s.startswith("## "):
            out.append("<h2>" + _inline(s[3:]) + "</h2>")
        elif s.startswith("# "):
            out.append("<h1>" + _inline(s[2:]) + "</h1>")
        elif s.startswith("> "):
            out.append("<blockquote>" + _inline(s[2:]) + "</blockquote>")
        elif re.match(r"^[-*] ", s):
            out.append("<li>" + _inline(s[2:]) + "</li>")
        elif re.match(r"^\d+\. ", s):
            out.append("<li>" + _inline(re.sub(r"^\d+\. ", "", s)) + "</li>")
        elif s.strip() == "---":
            out.append("<hr>")
        else:
            out.append("<p>" + _inline(s) + "</p>")
    flush_table()
    if in_code and code_buf:
        out.append("<pre><code>" + _esc("\n".join(code_buf)) + "</code></pre>")
    return "\n".join(out)


DOC_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>网络文档 · 192.168.1.5</title>
<style>
body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;
     padding:20px 28px;line-height:1.7;max-width:1100px;margin:0 auto}
h1{color:#58a6ff;font-size:22px;margin:18px 0 10px;border-bottom:1px solid #30363d;padding-bottom:8px}
h2{color:#79c0ff;font-size:17px;margin:22px 0 8px;border-bottom:1px solid #21262d;padding-bottom:5px}
h3{color:#a5d6ff;font-size:14px;margin:16px 0 6px}
p{margin:6px 0;font-size:13px}
code{font-family:ui-monospace,Consolas,monospace;background:#161b22;color:#79c0ff;
     padding:1px 5px;border-radius:3px;font-size:12px}
pre{background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;overflow:auto;margin:10px 0}
pre code{background:none;color:#c9d1d9;padding:0;font-size:12px;line-height:1.55}
table{border-collapse:collapse;margin:10px 0;font-size:12px;width:100%}
th,td{border:1px solid #30363d;padding:5px 10px;text-align:left}
th{background:#161b22;color:#8b949e;font-weight:600}
tr:nth-child(even){background:#0f141b}
blockquote{border-left:3px solid #30363d;padding:6px 12px;margin:8px 0;color:#8b949e;background:#0f141b}
li{margin:3px 0 3px 22px;font-size:13px}
hr{border:none;border-top:1px solid #21262d;margin:18px 0}
a{color:#58a6ff}
.top{position:sticky;top:0;background:#0d1117;padding:8px 0 12px;border-bottom:1px solid #21262d;margin-bottom:16px}
.top a{background:#21262d;border:1px solid #30363d;color:#c9d1d9;padding:6px 14px;
       border-radius:6px;text-decoration:none;font-size:13px}
.top a:hover{background:#30363d;color:#79c0ff}
@media (max-width: 900px) {
  body{padding:8px}
  thead th:nth-child(4), tbody td:nth-child(4),
  thead th:nth-child(5), tbody td:nth-child(5),
  thead th:nth-child(6), tbody td:nth-child(6),
  thead th:nth-child(8), tbody td:nth-child(8),
  thead th:nth-child(11), tbody td:nth-child(11) { display:none }
  .grid{grid-template-columns:1fr !important}
}
</style></head><body>
<div class="top"><a href="/">← 返回监控面板</a></div>
__CONTENT__

  <!-- 设备详情弹窗 -->

</body></html>"""



def rd(path, default=""):
    try:
        with open(path) as f:
            return f.read().strip()
    except Exception:
        return default


def run(cmd, timeout=3):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True,
                              text=True, timeout=timeout).stdout.strip()
    except Exception:
        return ""


def read_cpu():
    """返回 (总使用率%, 每核使用率列表)"""
    global _prev_cpu
    try:
        lines = [l for l in rd("/proc/stat").split("\n") if l.startswith("cpu")]
    except Exception:
        return 0.0, []
    cur = []
    for line in lines:
        f = line.split()
        cur.append([int(x) for x in f[1:8]])
    if _prev_cpu is None:
        _prev_cpu = cur
        return 0.0, [0.0] * (len(cur) - 1)

    def pct(prev, cur):
        ta = sum(prev); tb = sum(cur)
        dt = tb - ta
        if dt <= 0:
            return 0.0
        idle_prev = prev[3] + (prev[4] if len(prev) > 4 else 0)
        idle_cur = cur[3] + (cur[4] if len(cur) > 4 else 0)
        idle_dt = idle_cur - idle_prev
        used = dt - idle_dt
        return max(0.0, min(100.0, used * 100.0 / dt))

    total = pct(_prev_cpu[0], cur[0])
    cores = [pct(_prev_cpu[i], cur[i]) for i in range(1, len(cur)) if i < len(_prev_cpu)]
    _prev_cpu = cur
    return total, cores


def read_net():
    """返回 ppp0 rx/tx 字节数，若不存在返回 None"""
    rx = rd("/sys/class/net/ppp0/statistics/rx_bytes")
    tx = rd("/sys/class/net/ppp0/statistics/tx_bytes")
    if not rx or not tx:
        return None
    return int(rx), int(tx)


def read_ifaces():
    out = []
    try:
        names = [n for n in os.listdir("/sys/class/net") if n != "lo"]
    except Exception:
        return out
    for n in sorted(names):
        base = f"/sys/class/net/{n}"
        state = rd(f"{base}/operstate", "?")
        # PPP 接口 operstate=unknown 但 carrier=1，视为 up
        try:
            carrier = int(rd(f"{base}/carrier", "0"))
        except Exception:
            carrier = 0
        if state == "unknown" and carrier == 1:
            state = "up"
        mac = rd(f"{base}/address", "")
        speed = rd(f"{base}/speed", "")
        try:
            rx = int(rd(f"{base}/statistics/rx_bytes", "0"))
            tx = int(rd(f"{base}/statistics/tx_bytes", "0"))
        except Exception:
            rx = tx = 0
        # 地址：用 ip -4 / ip -6 分别取（避免 ppp0 的 peer 地址误判）
        addr4 = addr6 = ""
        try:
            a4 = run(f"ip -4 -br addr show {n} 2>/dev/null", 1).split()
            addr4 = a4[2] if len(a4) > 2 else ""
        except Exception:
            pass
        try:
            a6 = run(f"ip -6 -br addr show {n} 2>/dev/null", 1).split()
            for x in a6[2:]:
                if not x.startswith("fe80:"):
                    addr6 = x
                    break
        except Exception:
            pass
        mtu = rd(f"{base}/mtu", "")
        try:
            sp_int = int(speed)
        except Exception:
            sp_int = -1
        sp_txt = speed if sp_int > 0 else ""
        out.append({
            "name": n, "state": state, "mac": mac,
            "speed": sp_txt, "addr": addr4, "addr6": addr6, "mtu": mtu,
            "rx": rx, "tx": tx,
        })
    return out


# ── 在线探测缓存（主动 ping，5 分钟更新）──
_online_cache = set()
_online_cache_ts = 0.0
_last_seen = {}   # ip -> (ts, src)  最近一次被任何来源发现的时间
_neigh_seen = {}  # ip -> (ts, mac, state)  netlink neighbor events
_passive_cache = set()  # ips with passive evidence at the last probe
_neigh_monitor_started = False
_neigh_monitor_lock = Lock()
NEIGH_ONLINE_TTL = 90
DNS_ONLINE_TTL = 60
FULL_PROBE_INTERVAL = 1800
_last_full_probe_ts = 0.0
_dns_ev_cache = {"ts": 0.0, "ips": set()}

_arp_scan_cache = {}
_arp_scan_ts = 0.0


def _iface_mac(iface):
    try:
        with open("/sys/class/net/" + iface + "/address", "r") as _f:
            return _f.read().strip().lower()
    except Exception:
        return ""


def _iface_ip(iface):
    """取网卡 IPv4，优先 192.168.1.x（避免拿到 169.254 链路本地地址）"""
    try:
        _o = run("ip -4 -o addr show dev %s 2>/dev/null" % iface, 2) or ""
        _cands = []
        for _l in _o.splitlines():
            _p = _l.split()
            if len(_p) >= 4 and "/" in _p[3]:
                _cands.append(_p[3].split("/")[0])
        for _c in _cands:
            if _c.startswith("192.168.1."):
                return _c
        return _cands[0] if _cands else ""
    except Exception:
        pass
    return ""


def _arp_scan_iface(iface, timeout=2.0, target_range=(2, 255), targets=None):
    """二层 ARP 扫描：不依赖 ICMP，禁 ping 设备也能发现"""
    import socket as _sk
    _mac = _iface_mac(iface)
    _ip = _iface_ip(iface)
    if not _mac or not _ip:
        return {}
    try:
        _smac = bytes(int(x, 16) for x in _mac.split(":"))
    except Exception:
        return {}
    _sip = _sk.inet_aton(_ip)
    _prefix = ".".join(_ip.split(".")[:3])
    _found = {}
    try:
        _s = _sk.socket(_sk.AF_PACKET, _sk.SOCK_RAW, _sk.ntohs(0x0003))
        _s.bind((iface, 0))
        _s.settimeout(0.15)
        # 构造并发送 ARP 请求
        from_count = 0
        _tlist = []
        if targets is not None:
            for _t in targets:
                if _t.startswith(_prefix + "."):
                    try:
                        _tlist.append(_sk.inet_aton(_t))
                    except Exception:
                        pass
        else:
            for _i in range(target_range[0], target_range[1]):
                _tlist.append(_sk.inet_aton("%s.%d" % (_prefix, _i)))
        for _tip in _tlist:
            _arp = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + _smac + _sip + b"\x00" * 6 + _tip)
            _frame = b"\xff" * 6 + _smac + b"\x08\x06" + _arp
            try:
                _s.send(_frame)
                from_count += 1
            except Exception:
                pass
        # 收 ARP 应答（0.5s 无新帧即提前结束）
        _deadline = time.time() + timeout
        _last_frame = time.time()
        while time.time() < _deadline:
            try:
                _fr = _s.recv(2048)
                _last_frame = time.time()
            except Exception:
                if time.time() - _last_frame > 0.5:
                    break
                continue
            try:
                if len(_fr) < 42 or _fr[12:14] != b"\x08\x06":
                    continue
                _op = struct.unpack("!H", _fr[20:22])[0]
                if _op != 2:
                    continue
                _r_mac = ":".join("%02x" % b for b in _fr[22:28])
                _r_ip = _sk.inet_ntoa(_fr[28:32])
                if _r_ip.startswith(_prefix + "."):
                    _found[_r_ip] = _r_mac
            except Exception:
                continue
        _s.close()
    except Exception:
        pass
    return _found


def _arp_scan_refresh():
    global _arp_scan_cache, _arp_scan_ts
    _arp_scan_ts = time.time()
    _all = {}
    _targets = set()
    try:
        for _x in (_data.get("devices") or []):
            _ip = _x.get("ip") or ""
            if _ip.startswith("192.168.1."):
                _targets.add(_ip)
    except Exception:
        pass
    for _name in ("_online_prev", "_last_seen", "_state_cache"):
        try:
            _targets.update(k for k in globals().get(_name, {}) if str(k).startswith("192.168.1."))
        except Exception:
            pass
    try:
        _targets.update(_refresh_arp_cache().keys())
    except Exception:
        pass
    for _if in ("ens17", "eth0"):
        if os.path.isdir("/sys/class/net/" + _if):
            try:
                _all.update(_arp_scan_iface(_if, 1.5, targets=_targets))
            except Exception:
                pass
    if _all:
        _arp_scan_cache = _all
    _arp_scan_ts = time.time()


_NEIGH_STRONG = {"REACHABLE", "DELAY", "PROBE"}


def _handle_neigh_line(line):
    """Handle one `ip monitor neigh` line; only strong states count."""
    try:
        s = (line or "").strip()
        if not s:
            return
        toks = s.split()
        if toks[0] == "Deleted":
            ip = toks[1] if len(toks) > 1 else ""
            if ip:
                _neigh_seen.pop(ip, None)
            return
        ip = toks[0]
        state = ""
        mac = ""
        for i, t in enumerate(toks):
            if t in _NEIGH_STRONG or t in ("STALE", "FAILED", "INCOMPLETE", "PERMANENT"):
                state = t
            if t == "lladdr" and i + 1 < len(toks):
                mac = toks[i + 1].lower()
        if state not in _NEIGH_STRONG:
            return
        now = time.time()
        if ip.startswith("192.168.1."):
            _neigh_seen[ip] = (now, mac, state)
        elif ":" in ip and mac:
            try:
                for d in (_data.get("devices") or []):
                    if (d.get("mac") or "").lower() == mac and (d.get("ip") or "").startswith("192.168.1."):
                        _neigh_seen[d["ip"]] = (now, mac, state)
                        break
            except Exception:
                pass
        if len(_neigh_seen) > 2000:
            cutoff = now - 600
            for k in list(_neigh_seen):
                if _neigh_seen.get(k, (0,))[0] < cutoff:
                    _neigh_seen.pop(k, None)
    except Exception:
        pass


def _neigh_monitor_loop(family):
    while True:
        try:
            p = subprocess.Popen(
                ["stdbuf", "-oL", "-eL", "ip", family, "monitor", "neigh"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1)
            for line in p.stdout:
                _handle_neigh_line(line)
            try:
                p.wait(timeout=2)
            except Exception:
                p.kill()
        except Exception:
            pass
        time.sleep(2)


def start_neigh_monitor():
    global _neigh_monitor_started
    with _neigh_monitor_lock:
        if _neigh_monitor_started:
            return
        _neigh_monitor_started = True
    for fam in ("-4", "-6"):
        Thread(target=_neigh_monitor_loop, args=(fam,), daemon=True).start()


def _dns_evidence(ttl=DNS_ONLINE_TTL):
    """Clients with a DNS query or TLS SNI within the freshness window."""
    now = time.time()
    if _dns_ev_cache["ts"] and (now - _dns_ev_cache["ts"]) < 10:
        return _dns_ev_cache["ips"]
    ips = set()
    try:
        con = sqlite3.connect("file:" + DNSLOG_DB + "?mode=ro", uri=True, timeout=2)
        cutoff = int(now) - ttl
        for tbl in ("queries", "sni"):
            try:
                for row in con.execute(
                        "SELECT client,MAX(ts) FROM " + tbl +
                        " WHERE ts>=? GROUP BY client", (cutoff,)):
                    if row[0]:
                        ips.add(row[0])
            except Exception:
                pass
        con.close()
    except Exception:
        pass
    try:
        ip6map = _ip6_device_map()
        byname = {}
        for d in (_data.get("devices") or []):
            if d.get("ip"):
                byname.setdefault(d.get("name") or "", d["ip"])
        for c in list(ips):
            if ":" in c:
                nm = ip6map.get(c)
                if nm and byname.get(nm):
                    ips.add(byname[nm])
    except Exception:
        pass
    _dns_ev_cache["ts"] = now
    _dns_ev_cache["ips"] = ips
    return ips


def _passive_online_ips(ips):
    """Return ip -> first strong passive evidence source."""
    now = time.time()
    ev = {}
    try:
        ikuai = _fetch_ikuai_online() or {}
    except Exception:
        ikuai = {}
    try:
        traffic = _fetch_traffic() or {}
    except Exception:
        traffic = {}
    for ip in ips:
        if ip in ikuai:
            ev[ip] = "ikuai"
            continue
        rec = _neigh_seen.get(ip)
        if rec and (now - float(rec[0])) < NEIGH_ONLINE_TTL:
            ev[ip] = "neigh"
            continue
        tr = traffic.get(ip) or {}
        if (tr.get("up_rate") or 0) > 0 or (tr.get("down_rate") or 0) > 0:
            ev[ip] = "traffic"
    return ev


PROBE_CONCURRENCY = 10
PROBE_TIMEOUT = 1.0
_probe_loop = None
_probe_loop_lock = Lock()
_arp_cache = {}
_arp_cache_ts = 0.0


def _refresh_arp_cache(force=False):
    """读取 /proc/net/arp，做本地缓存；不 fork 进程。"""
    global _arp_cache, _arp_cache_ts
    now = time.time()
    if not force and _arp_cache_ts and (now - _arp_cache_ts) < 10:
        return _arp_cache
    found = {}
    try:
        with open("/proc/net/arp", "r", encoding="utf-8", errors="replace") as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) < 6:
                    continue
                ip = p[0]
                if not ip.startswith("192.168.1."):
                    continue
                try:
                    flags = int(p[2], 16)
                except Exception:
                    continue
                # 0x2 = complete entry；只收完整 IPv4 ARP
                if not (flags & 0x2):
                    continue
                mac = (p[3] or "").lower()
                if not mac or mac == "00:00:00:00:00:00":
                    continue
                found[ip] = {"mac": mac, "dev": p[5], "flags": flags}
    except Exception:
        pass
    if found or not _arp_cache:
        _arp_cache = found
    _arp_cache_ts = now
    return _arp_cache


def _probe_loop_thread(loop):
    asyncio.set_event_loop(loop)
    loop.run_forever()


def _ensure_probe_loop():
    global _probe_loop
    with _probe_loop_lock:
        if _probe_loop is None or _probe_loop.is_closed():
            loop = asyncio.new_event_loop()
            _probe_loop = loop
            Thread(target=_probe_loop_thread, args=(loop,), daemon=True).start()
        return _probe_loop


async def _probe_many_async(ips, source):
    import icmplib
    sem = asyncio.Semaphore(PROBE_CONCURRENCY)

    async def one(ip):
        async with sem:
            try:
                h = await asyncio.to_thread(
                    icmplib.ping,
                    ip,
                    count=1,
                    timeout=PROBE_TIMEOUT,
                    privileged=True,
                    source=source,
                )
                return ip if h.is_alive else None
            except Exception:
                return None

    results = await asyncio.gather(*(one(ip) for ip in ips))
    return [x for x in results if x]


def _probe_many_fping(ips, source):
    """One C fping process, one raw socket, all targets in parallel."""
    exe = "/usr/bin/fping"
    if not os.path.exists(exe):
        return None
    ipset = set(ips)
    try:
        r = subprocess.run(
            [exe, "-a", "-t", str(int(PROBE_TIMEOUT * 1000)), "-r", "0", "-f", "-"],
            input="\n".join(ips) + "\n",
            capture_output=True, text=True, timeout=15)
        alive = [x.strip() for x in (r.stdout or "").splitlines() if x.strip() in ipset]
        return alive
    except Exception:
        return None


def probe_online():
    """asyncio + icmplib 并发探测；无 subprocess ping。"""
    global _online_cache, _online_cache_ts, _probe_info, _passive_cache, _last_full_probe_ts
    pt0 = time.time()
    _online_cache_ts = time.time()
    try:
        _arp = _refresh_arp_cache()
        ips = set(_arp.keys())
        try:
            ips |= set(_online_prev.keys()) | set(_last_seen.keys()) | set(_state_cache.keys()) | set(_neigh_seen.keys())
        except Exception:
            pass
        try:
            for _x in (_data.get("devices") or []):
                _ipx = _x.get("ip") or ""
                if _ipx.startswith("192.168.1."):
                    ips.add(_ipx)
        except Exception:
            pass
        if not ips:
            return
        source = _iface_ip("ens17") or "192.168.1.5"
        _full = (time.time() - _last_full_probe_ts) >= FULL_PROBE_INTERVAL
        if _full:
            _last_full_probe_ts = time.time()
            passive = {}
        else:
            try:
                passive = _passive_online_ips(ips)
            except Exception:
                passive = {}
        _passive_cache = set(passive.keys())
        ping_ips = sorted(set(ips) - set(passive.keys()))
        try:
            results = _probe_many_fping(ping_ips, source) if ping_ips else []
        except Exception:
            results = None
        if results is not None:
            _online_cache = set(results)
            _online_cache_ts = time.time()
            _probe_info = {
                "ts": int(time.time()),
                "ms": int((time.time() - pt0) * 1000),
                "ips": len(ips),
                "passive": len(passive),
                "ping": len(ping_ips),
                "skipped": len(passive),
                "full": bool(_full),
                "mode": "fping-full" if _full else "fping",
                "neigh_seen": len(_neigh_seen),
            }
            return
        loop = _ensure_probe_loop()
        fut = asyncio.run_coroutine_threadsafe(_probe_many_async(ping_ips, source), loop)
        results = fut.result(timeout=30)
        _online_cache = set(results)
        _online_cache_ts = time.time()
        _probe_info = {
            "ts": int(time.time()),
            "ms": int((time.time() - pt0) * 1000),
            "ips": len(ips),
            "passive": len(passive),
            "ping": len(ping_ips),
            "skipped": len(passive),
            "full": bool(_full),
            "mode": "icmplib-full" if _full else "icmplib-async",
            "concurrency": PROBE_CONCURRENCY,
            "neigh_seen": len(_neigh_seen),
        }
    except Exception as e:
        _probe_info = {
            "ts": int(time.time()),
            "ms": int((time.time() - pt0) * 1000),
            "ips": len(locals().get("ips", [])),
            "mode": "icmplib-error",
            "error": str(e)[:160],
        }
        try:
            _probe_online_legacy()
        except Exception:
            pass


def _probe_online_legacy():
    """并发 ping 所有已知 IP，缓存在线结果"""
    global _online_cache, _online_cache_ts, _probe_info, _passive_cache, _last_full_probe_ts
    _pt0 = time.time()
    _passive_cache = set()
    _last_full_probe_ts = time.time()
    # 立即更新 ts（防止 sampler 重复触发）
    _online_cache_ts = time.time()
    try:
        ips = set()
        # 从 ARP 拿（有 MAC 的）
        for _l in run("ip neigh show 2>/dev/null", 2).split("\n"):
            _p = _l.split()
            if len(_p) >= 5 and "lladdr" in _p and _p[0].startswith("192.168.1."):
                ips.add(_p[0])
        # 只 ping 已知设备，避免每 5 分钟对 2-254 全段做 ICMP 探测
        try:
            ips |= set(_online_prev.keys()) | set(_last_seen.keys()) | set(_state_cache.keys())
        except Exception:
            pass
        try:
            for _x in (_data.get("devices") or []):
                _ipx = _x.get("ip") or ""
                if _ipx.startswith("192.168.1."):
                    ips.add(_ipx)
        except Exception:
            pass
        def ping_one(ip):
            try:
                r = subprocess.run(["ping", "-c", "1", "-W", "1", ip],
                                   timeout=2, capture_output=True)
                return ip if r.returncode == 0 else None
            except Exception:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
            results = list(ex.map(ping_one, sorted(ips)))
        _online_cache = set(x for x in results if x)
        _online_cache_ts = time.time()
        _probe_info = {"ts": int(time.time()), "ms": int((time.time() - _pt0) * 1000),
                       "ips": len(ips)}
    except Exception:
        pass

def _is_random_mac(mac):
    """判断是否随机 MAC（本地管理位）"""
    try:
        first = int(mac.split(":")[0], 16)
        return bool(first & 0x02)
    except Exception:
        return False

# ── 陌生设备检测（新 MAC）──
KNOWN_MAC_FILE = "/etc/netdash/known_macs.json"
_known_macs = None

def _load_known_macs():
    global _known_macs
    if _known_macs is not None:
        return _known_macs
    try:
        if os.path.exists(KNOWN_MAC_FILE):
            with open(KNOWN_MAC_FILE) as f:
                _known_macs = json.load(f)
                if not isinstance(_known_macs, dict):
                    _known_macs = {}
        else:
            _known_macs = {}
    except Exception:
        _known_macs = {}
    return _known_macs

def _save_known_macs():
    try:
        os.makedirs("/etc/netdash", exist_ok=True)
        with open(KNOWN_MAC_FILE, "w") as f:
            json.dump(_known_macs or {}, f, ensure_ascii=False, indent=1)
    except Exception:
        pass

def _new_dev_alert_suppressed(mac):
    """已批准、或会被自动批准的随机 MAC：不再发新设备微信。"""
    m = (mac or "").lower()
    if not m:
        return True
    try:
        d = _wl_load()
    except Exception:
        d = {}
    try:
        if m in (d.get("approved") or {}):
            return True
    except Exception:
        pass
    try:
        if _is_random_mac(m) and d.get("auto_random", True):
            if not d.get("fp_strict", False):
                return True
            _fp = _dhcp_fp.get(m) or {}
            _cl = _fp.get("class") or ""
            if _cl and _cl not in ("未知", "未知设备"):
                return True
    except Exception:
        pass
    return False


def _check_new_mac(mac, name="", ip=""):
    """新设备：从未见过，或者最近 1 天内首次见到"""
    if not mac or mac == "-":
        return False
    m = mac.lower()
    known = _load_known_macs()
    now = int(time.time())
    if m not in known:
        known[m] = now
        _save_known_macs()
        try:
            if not _new_dev_alert_suppressed(m):
                _notify_new_device(m, name, ip)
        except Exception:
            pass
        return True
    first = known.get(m, 0)
    try:
        first = int(first)
    except Exception:
        first = 0
    # 最近 1 天内首次见到 → 算新
    if first and (now - first) < 86400:
        return True
    return False

# ── MAC 黑名单 ──
BLACKLIST_FILE = "/etc/netdash/blacklist.json"

def _load_blacklist():
    try:
        if os.path.exists(BLACKLIST_FILE):
            with open(BLACKLIST_FILE) as f:
                d = json.load(f)
                if isinstance(d, dict):
                    return d
    except Exception:
        pass
    return {}

def _save_blacklist(d):
    try:
        os.makedirs("/etc/netdash", exist_ok=True)
        with open(BLACKLIST_FILE, "w") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
    except Exception:
        pass

def _is_blacklisted(mac):
    if not mac or mac == "-":
        return False
    bl = _load_blacklist()
    v = bl.get(mac.lower())
    if v is None:
        return False
    exp = v.get("exp", 0) if isinstance(v, dict) else 0
    if exp and time.time() > float(exp):
        return False
    return True

def _bl_expiry(v):
    if isinstance(v, dict):
        return float(v.get("exp") or 0)
    return 0.0

# ── 登录会话（cookie）──
_sessions = {}

def _session_new():
    import secrets as _sec
    sid = _sec.token_hex(16)
    _sessions[sid] = time.time() + 86400
    return sid

def _session_valid(sid):
    exp = _sessions.get(sid or "")
    if not exp:
        return False
    if time.time() > exp:
        _sessions.pop(sid, None)
        return False
    _sessions[sid] = time.time() + 86400
    return True

# ── 每日流量归档 / API Token ──
_DAILY_FILE = "/var/lib/netdash-daily.json"
_APITOKEN_FILE = "/etc/netdash/apitoken.json"

def _load_daily():
    try:
        with open(_DAILY_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except Exception:
        return []

def _save_daily(d):
    try:
        with open(_DAILY_FILE, "w", encoding="utf-8") as f:
            json.dump(d[-90:], f, ensure_ascii=False)
    except Exception:
        pass

def _load_apitoken():
    try:
        with open(_APITOKEN_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}

def _save_apitoken(d):
    try:
        with open(_APITOKEN_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
    except Exception:
        pass

# ── 告警配置 / WeCom 推送 / OUI 厂商 ──
ALERTS_FILE = "/etc/netdash/alerts.json"
_ipconf_rounds = {}
_NEW_NOTIFIED_FILE = "/etc/netdash/new_notified.json"
_IPCONF_NOTIFIED_FILE = "/etc/netdash/ipconf_notified.json"
_alerts_cache = None
_alerts_mtime = None

def _alerts_cfg():
    global _alerts_cache, _alerts_mtime
    default = {"wecom_key": "",
               "foreign_hours": 1, "new_device": True, "ip_conflict": True,
               "mute_until": 0, "maintenance_until": 0, "maintenance_reason": "",
               "alert_honk": True, "alert_dhcp": True, "alert_dhcp_pool": True,
               "alert_key_devices": True, "key_offline_minutes": 20,
               "key_devices": [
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
                   {"ip": "192.168.1.28", "enabled": True}
               ]}
    try:
        _mt = os.stat(ALERTS_FILE).st_mtime_ns
    except Exception:
        _mt = 0
    if _alerts_cache is not None and _alerts_mtime == _mt:
        return dict(_alerts_cache)
    try:
        with open(ALERTS_FILE, "r", encoding="utf-8") as f:
            d = json.load(f) or {}
        if not isinstance(d, dict):
            d = {}
        _alerts_cache = dict(default, **d)
    except Exception:
        _alerts_cache = dict(default)
    _alerts_mtime = _mt
    return dict(_alerts_cache or default)

def _save_alerts_cfg(d):
    global _alerts_cache
    cfg = _alerts_cfg()
    for k in ("wecom_key", "foreign_hours", "new_device", "ip_conflict", "mute_until",
              "maintenance_until", "maintenance_reason",
              "alert_honk", "alert_dhcp", "alert_dhcp_pool", "alert_key_devices",
              "key_offline_minutes", "key_devices"):
        if k in d:
            cfg[k] = d[k]
    try:
        cfg["mute_until"] = int(cfg.get("mute_until") or 0)
    except Exception:
        cfg["mute_until"] = 0
    try:
        cfg["maintenance_until"] = int(cfg.get("maintenance_until") or 0)
    except Exception:
        cfg["maintenance_until"] = 0
    cfg["maintenance_reason"] = str(cfg.get("maintenance_reason") or "")[:120]
    try:
        cfg["foreign_hours"] = float(cfg.get("foreign_hours") or 1)
    except Exception:
        cfg["foreign_hours"] = 1.0
    for k in ("new_device", "ip_conflict", "alert_honk", "alert_dhcp", "alert_dhcp_pool", "alert_key_devices"):
        cfg[k] = bool(cfg.get(k, True))
    try:
        cfg["key_offline_minutes"] = max(5, min(120, int(cfg.get("key_offline_minutes") or 20)))
    except Exception:
        cfg["key_offline_minutes"] = 20
    if isinstance(cfg.get("key_devices"), list):
        _kd = []
        for _x in cfg["key_devices"]:
            if isinstance(_x, dict) and _x.get("ip"):
                _kd.append({"ip": str(_x.get("ip")).strip(),
                            "enabled": bool(_x.get("enabled", True))})
        cfg["key_devices"] = _kd
    _alerts_cache = cfg
    try:
        with open(ALERTS_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=1)
        try:
            global _alerts_mtime
            _alerts_mtime = os.stat(ALERTS_FILE).st_mtime_ns
        except Exception:
            pass
    except Exception:
        pass
    return cfg

ALERT_QUEUE_FILE = "/var/lib/netdash-alert-queue.jsonl"

def _alert_queue_put(msg):
    try:
        import time as _t
        with open(ALERT_QUEUE_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": _t.time(), "msg": msg}, ensure_ascii=False) + "\n")
    except Exception:
        pass

def _wecom_send(msg, force=False):
    cfg = _alerts_cfg()
    try:
        if not force:
            _now = time.time()
            if int(cfg.get("mute_until") or 0) > _now:
                return False
            if int(cfg.get("maintenance_until") or 0) > _now:
                return False
    except Exception:
        pass
    key = cfg.get("wecom_key") or ""
    if not key:
        return False
    try:
        import urllib.request as _ur
        body = json.dumps({"msgtype": "text", "text": {"content": msg}}, ensure_ascii=False).encode()
        _wurl = os.environ.get("NETDASH_WECOM_URL", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send")
        req = _ur.Request(_wurl + "?key=" + key,
                          data=body, headers={"Content-Type": "application/json"})
        with _ur.urlopen(req, timeout=8) as _wr:
            _wraw = _wr.read().decode("utf-8", "replace")
        try:
            _wj = json.loads(_wraw)
        except Exception:
            _wj = {}
        if int(_wj.get("errcode", -1)) != 0:
            raise RuntimeError("wecom errcode %s" % _wj.get("errcode"))
        return True
    except Exception:
        if not force:
            _alert_queue_put(msg)
        return False

def _alert_queue_loop():
    while True:
        time.sleep(60)
        try:
            if os.path.exists(ALERT_QUEUE_FILE) and os.path.getsize(ALERT_QUEUE_FILE) > 0:
                import subprocess as _sp
                _sp.run(["python3", "/usr/local/bin/netdash-alert-queue.py", "flush"],
                        capture_output=True, timeout=35)
        except Exception:
            pass

def _load_json_file(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else default
    except Exception:
        return default

def _save_json_file(path, d):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
    except Exception:
        pass

def _notify_new_device(mac, name="", ip=""):
    cfg = _alerts_cfg()
    if not cfg.get("new_device", True):
        return
    m = (mac or "").lower()
    if not m:
        return
    if _new_dev_alert_suppressed(m):
        return
    seen = _load_json_file(_NEW_NOTIFIED_FILE, {})
    if m in seen:
        return
    seen[m] = int(time.time())
    _save_json_file(_NEW_NOTIFIED_FILE, seen)
    vul = _oui_vendor(m)
    _nm = (name or "").strip() or "-"
    _wecom_send("[面板告警] 新设备接入\n设备: %s\nMAC: %s\nIP: %s\n厂商: %s\n\n%s" %
                (_nm, m, ip or "-", vul or "未知", time.strftime("%Y-%m-%d %H:%M:%S")))

def _notify_ip_conflict(confs):
    cfg = _alerts_cfg()
    if not cfg.get("ip_conflict", True):
        return
    seen = _load_json_file(_IPCONF_NOTIFIED_FILE, {})
    now = int(time.time())
    changed = False
    for c in confs:
        key = c.get("ip") + "|" + ",".join(c.get("macs") or [])
        if key in seen and (now - int(seen[key])) < 21600:
            continue
        seen[key] = now
        changed = True
        _wecom_send("[面板告警] IP 冲突\nIP: %s\nMAC: %s\n\n%s" %
                    (c.get("ip"), " / ".join(c.get("macs") or []), time.strftime("%Y-%m-%d %H:%M:%S")))
    if changed:
        _save_json_file(_IPCONF_NOTIFIED_FILE, seen)

_OUI_VENDORS = [
    ("bc:24:11", "Proxmox 虚拟"),
    ("5c:01:3b", "Espressif"),
    ("8c:3f:44", "Espressif"),
    ("24:0a:c4", "Espressif"),
    ("84:0d:8e", "Espressif"),
    ("08:9e:4b", "iKuai"),
    ("08:9b:4b", "iKuai"),
    ("80:ae:54", "TP-Link"),
    ("10:63:4b", "MERCURY"),
    ("24:d3:37", "Xiaomi"),
    ("b8:88:80", "Xiaomi"),
    ("8c:53:c3", "Xiaomi"),
    ("dc:32:62", "Modbus"),
    ("a0:02:4a", "Modbus"),
    ("00:d0:b4", "软路由/虚拟"),
    ("ac:17:94", "Sony"),
    ("84:e6:57", "Sony"),
    ("9c:c1:2d", "Midea"),
    ("54:b8:74", "Midea"),
    ("44:35:d3", "Midea"),
    ("f8:2a:53", "Midea/美的"),
    ("ac:82:26", "Haier"),
    ("6c:94:66", "Realtek"),
    ("70:c9:32", "TP-Link"),
    ("24:9e:7d", "Xiaomi"),
    ("4c:24:ce", "AI-Link"),
    ("68:e4:78", "Haier"),
    ("ac:82:26", "Haier"),
    ("e8:4a:54", "Xiaomi"),
    ("58:ea:1f", "Xiaomi"),
    ("2c:19:5c", "Xiaomi"),
    ("c4:93:bb", "Xiaomi"),
    ("bc:24:11", "Proxmox"),
    ("08:9b:4b", "H3C"),
]

def _oui_vendor(mac):
    m = (mac or "").lower()
    if not m or ":" not in m:
        return ""
    for pre, name in _OUI_VENDORS:
        if m.startswith(pre):
            return name
    return ""

# ── 黑名单同步到 isc-dhcp-server ──
def _sync_blacklist_to_isc():
    """把黑名单写入 isc 的 deny 条目"""
    try:
        bl = _load_blacklist()
        _nowb = time.time()
        _valid = {}
        for _m, _v in bl.items():
            _exp = _bl_expiry(_v)
            if _exp and _nowb > _exp:
                continue
            _valid[_m] = _v
        if len(_valid) != len(bl):
            _save_blacklist(_valid)
        if _dhcp_backend() == "kea":
            return _apply_blacklist_nft(_valid)
        bl = _valid
        conf = "/etc/dhcp/dhcpd.conf"
        with open(conf, "r", encoding="utf-8") as f:
            lines = f.readlines()
        # 删除旧的 deny 条目
        new_lines = []
        skip = False
        for l in lines:
            if l.strip().startswith("host deny-"):
                skip = True
                continue
            if skip:
                if l.strip() == "}":
                    skip = False
                continue
            new_lines.append(l)
        # 加新 deny 条目
        for mac in bl.keys():
            name = "deny-" + mac.replace(":", "-")
            new_lines.append("host %s { hardware ethernet %s; deny booting; }\n" % (name, mac))
        # 2026-12-11：内容没变化就不写配置、不重启 DHCP（避免每次 netdash 重启都重启 dhcpd）
        if "".join(new_lines) == "".join(lines):
            return True, "黑名单无变化（%d 个），跳过重启" % len(bl)
        with open(conf, "w", encoding="utf-8") as f:
            f.writelines(new_lines)
        # 语法检查 + 重启
        import subprocess
        r = subprocess.run(["dhcpd", "-t", "-cf", conf], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return False, "isc 配置语法错误: " + (r.stderr or "")[:100]
        subprocess.run(["systemctl", "restart", "isc-dhcp-server"], timeout=30)
        return True, "已同步 %d 个黑名单" % len(bl)
    except Exception as e:
        return False, "同步失败: " + str(e)[:120]

# ── DHCP 后端：Kea（isc-dhcp 已于 2026-12-12 移除）────────────────
_KEA_CONF = "/etc/kea/kea-dhcp4.conf"
_KEA_LEASES = "/var/lib/kea/kea-leases4.csv"
_ISC_CONF = "/etc/dhcp/dhcpd.conf"
_ISC_LEASES = "/var/lib/dhcp/dhcpd.leases"


def _dhcp_backend():
    """旧 isc-dhcp 已卸载，固定使用 Kea（保留函数以兼容既有调用点）"""
    return "kea"


def _kea_read():
    try:
        with open(_KEA_CONF, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


_KEA_HIST_DIR = "/var/lib/netdash-kea-history"
_DHCP_HIST_FILE = "/var/lib/netdash-dhcp-hist.json"
_dhcp_hist_cache = []


def _kea_backup(tag="write"):
    """保存 Kea 配置历史版本（保留 30 份）"""
    try:
        os.makedirs(_KEA_HIST_DIR, exist_ok=True)
        if not os.path.exists(_KEA_CONF):
            return ""
        import glob as _gl
        _ts = time.strftime("%Y%m%d-%H%M%S")
        _safe = re.sub(r"[^A-Za-z0-9_-]", "", tag or "auto")[:16] or "auto"
        _dst = os.path.join(_KEA_HIST_DIR, "kea-dhcp4.conf.%s.%s" % (_ts, _safe))
        with open(_KEA_CONF, "rb") as _f:
            _data = _f.read()
        with open(_dst, "wb") as _f:
            _f.write(_data)
        _all = sorted(_gl.glob(_KEA_HIST_DIR + "/kea-dhcp4.conf.*"))
        for _old in _all[:-30]:
            try:
                os.unlink(_old)
            except Exception:
                pass
        return os.path.basename(_dst)
    except Exception:
        return ""


def _load_dhcp_hist():
    global _dhcp_hist_cache
    try:
        with open(_DHCP_HIST_FILE, "r", encoding="utf-8") as _f:
            _d = json.load(_f) or {}
        _s = _d.get("series") or []
        _dhcp_hist_cache = _s if isinstance(_s, list) else []
    except Exception:
        _dhcp_hist_cache = []
    return _dhcp_hist_cache


def _record_dhcp_hist(leases, online):
    global _dhcp_hist_cache
    try:
        _now = int(time.time())
        _s = list(_dhcp_hist_cache or [])
        if _s and _now - int(_s[-1].get("ts") or 0) < 240:
            return
        _s.append({"ts": _now, "leases": int(leases or 0), "online": int(online or 0)})
        _s = _s[-288:]
        _dhcp_hist_cache = _s
        _tmp = _DHCP_HIST_FILE + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as _f:
            json.dump({"series": _s}, _f, ensure_ascii=False)
        os.replace(_tmp, _DHCP_HIST_FILE)
    except Exception:
        pass


def _kea_write(cfg):
    _kea_backup("write")
    tmp = _KEA_CONF + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=4)
        f.write("\n")
    os.replace(tmp, _KEA_CONF)


def _kea_subnet(cfg):
    s4 = ((cfg or {}).get("Dhcp4") or {}).get("subnet4") or []
    return s4[0] if s4 else {}


def _dhcp_service():
    return "kea-dhcp4-server" if _dhcp_backend() == "kea" else "isc-dhcp-server"


def _dhcp_test_conf():
    try:
        if _dhcp_backend() == "kea":
            r = subprocess.run(["runuser", "-u", "_kea", "--", "kea-dhcp4", "-t", _KEA_CONF],
                               capture_output=True, text=True, timeout=25)
        else:
            r = subprocess.run(["dhcpd", "-t", "-cf", _ISC_CONF],
                               capture_output=True, text=True, timeout=25)
        return (r.returncode == 0, ((r.stdout or "") + (r.stderr or "")))
    except Exception as e:
        return (False, str(e)[:120])


def _dhcp_restart():
    try:
        import traceback as _tb
        _caller = _tb.extract_stack()[-2].name
        _log_event("DHCP重启", "Kea 重启（来源：%s）" % _caller)
    except Exception:
        pass
    try:
        return subprocess.run(["systemctl", "restart", _dhcp_service()],
                              capture_output=True, text=True, timeout=30)
    except Exception as e:
        return None


def _dhcp_reload():
    """Kea 配置热加载；不重启进程，不断 DHCP。失败时回退到 restart。"""
    try:
        import traceback as _tb
        _caller = _tb.extract_stack()[-2].name
    except Exception:
        _caller = "?"
    if _dhcp_backend() == "kea":
        try:
            _j = _kea_ctrl_raw({"command": "config-reload"}, timeout=10)
            if isinstance(_j, dict) and _j.get("result") == 0:
                try:
                    _log_event("DHCP热重载", "Kea 热加载（来源：%s）" % _caller)
                except Exception:
                    pass
                return True
        except Exception:
            pass
    # 非 Kea 或热加载失败，才走重启
    _dhcp_restart()
    return False


def _dhcp_leases():
    # 优先从 Kea 控制接口读内存租约（避免 LFC 轮转后 CSV 显示 0/偏少）
    try:
        _r = _kea_ctrl({"command": "lease4-get-all", "arguments": {"subnets": [1]}}, timeout=4)
        if isinstance(_r, dict) and _r.get("result") in (0, 1):
            _ls = (_r.get("arguments") or {}).get("leases")
            if isinstance(_ls, list) and _ls:
                _now = int(time.time())
                _o = []
                for _l in _ls:
                    try:
                        _exp = int(_l.get("expire") or 0)
                    except Exception:
                        _exp = 0
                    if _exp <= _now:
                        continue
                    _o.append({"ip": _l.get("ip-address") or "",
                               "mac": (_l.get("hw-address") or "").lower(),
                               "name": _l.get("hostname") or "",
                               "state": "active", "exp": _exp})
                if _o:
                    return _o
    except Exception:
        pass
    out = []
    try:
        if _dhcp_backend() == "kea" and os.path.exists(_KEA_LEASES):
            import csv as _csv
            with open(_KEA_LEASES, "r", encoding="utf-8", errors="replace") as f:
                for r in _csv.DictReader(f):
                    try:
                        exp = int(float(r.get("expire") or 0))
                    except Exception:
                        exp = 0
                    if exp <= int(time.time()):
                        continue
                    st = str(r.get("state") or "0").strip()
                    if st not in ("0", "default", ""):
                        continue
                    out.append({"ip": r.get("address") or "", "mac": (r.get("hwaddr") or "").lower(),
                                "name": r.get("hostname") or "", "state": "active", "exp": exp})
        else:
            _cur = None
            for _l in rd(_ISC_LEASES, "").splitlines():
                _s = _l.strip()
                if _s.startswith("lease ") and "{" in _s:
                    _cur = {"ip": _s.split()[1], "mac": "", "name": "", "state": ""}
                elif _cur is not None:
                    if _s.startswith("hardware ethernet "):
                        _cur["mac"] = _s.split()[2].rstrip(";")
                    elif _s.startswith("client-hostname "):
                        _cur["name"] = _s.split('"')[1] if '"' in _s else ""
                    elif _s.startswith("binding state "):
                        _cur["state"] = _s.split()[2].rstrip(";")
                    elif _s.startswith("ends "):
                        try:
                            _p = _s.rstrip(";").split()
                            _cur["exp"] = int(time.mktime(time.strptime(_p[2] + " " + _p[3], "%Y/%m/%d %H:%M:%S")))
                        except Exception:
                            _cur["exp"] = 0
                    elif _s == "}":
                        if _cur.get("state") == "active":
                            out.append(_cur)
                        _cur = None
    except Exception:
        pass
    try:
        _byip = {}
        for _L in out:
            _o = _byip.get(_L.get("ip"))
            if not _o or int(_L.get("exp") or 0) > int(_o.get("exp") or 0):
                _byip[_L.get("ip")] = _L
        out = sorted(_byip.values(), key=lambda x: int(x.get("exp") or 0), reverse=True)
    except Exception:
        pass
    return out


def _dhcp_fixed():
    fixed, static_n = {}, 0
    try:
        if _dhcp_backend() == "kea":
            cfg = _kea_read()
            for rv in (_kea_subnet(cfg).get("reservations") or []):
                static_n += 1
                mac = (rv.get("hw-address") or "").lower()
                ip = rv.get("ip-address") or ""
                if mac and ip:
                    fixed[mac] = ip
        else:
            for _l in rd(_ISC_CONF, "").splitlines():
                _s = _l.strip()
                if _s.startswith("host "):
                    static_n += 1
                    _hm = re.search(r"hardware ethernet\s+([0-9a-fA-F:]{17})", _s)
                    _fm = re.search(r"fixed-address\s+([0-9.]+)", _s)
                    if _hm and _fm:
                        fixed[_hm.group(1).lower()] = _fm.group(1)
    except Exception:
        pass
    return fixed, static_n


def _dhcp_pool():
    start, end = "", ""
    try:
        if _dhcp_backend() == "kea":
            cfg = _kea_read()
            pools = _kea_subnet(cfg).get("pools") or []
            if pools:
                _m = re.findall(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", pools[0].get("pool") or "")
                if len(_m) >= 2:
                    start, end = _m[0], _m[1]
        else:
            for _l in rd(_ISC_CONF, "").splitlines():
                _s = _l.strip()
                if _s.startswith("range "):
                    _m = re.findall(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", _s)
                    if len(_m) >= 2:
                        start, end = _m[0], _m[1]
    except Exception:
        pass
    size = 206
    try:
        if start and end:
            size = (int.from_bytes(bytes([int(x) for x in end.split(".")]), "big")
                    - int.from_bytes(bytes([int(x) for x in start.split(".")]), "big") + 1)
    except Exception:
        size = 206
    return start, end, size


def _dhcp_lease_times():
    d = mx = 0
    try:
        if _dhcp_backend() == "kea":
            d4 = (_kea_read() or {}).get("Dhcp4") or {}
            d = int(d4.get("valid-lifetime") or 0)
            mx = int(d4.get("max-valid-lifetime") or 0)
        else:
            for _l in rd(_ISC_CONF, "").splitlines():
                _m = re.match(r"\s*default-lease-time\s+(\d+);", _l)
                if _m:
                    d = int(_m.group(1))
                _m = re.match(r"\s*max-lease-time\s+(\d+);", _l)
                if _m:
                    mx = int(_m.group(1))
    except Exception:
        pass
    return d, mx


def _device_lease_overrides():
    """读取 Kea 按设备租期（devlease_<mac> class）→ {mac: hours}"""
    try:
        cfg = _kea_read() or {}
        classes = ((cfg.get("Dhcp4") or {}).get("client-classes") or [])
        out = {}
        for c in classes:
            n = (c.get("name") or "")
            if not n.startswith("devlease_"):
                continue
            mac = n[len("devlease_"):].replace("_", ":").lower()
            try:
                h = float(c.get("valid-lifetime") or 0) / 3600.0
            except Exception:
                continue
            if mac and h > 0:
                out[mac] = int(h) if abs(h - int(h)) < 1e-9 else round(h, 2)
        return out
    except Exception:
        return {}


def _set_device_lease(mac, hours):
    """按 MAC 设置每设备租期；hours<=0 恢复默认/策略。Kea 使用全局 client-class（置最前，优先于 iot/printer）。"""
    try:
        mac = (mac or "").strip().lower()
        if not re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", mac):
            return False, "MAC 格式无效"
        try:
            hours = float(hours or 0)
        except Exception:
            return False, "租期无效"
        if hours < 0 or hours > 720:
            return False, "租期需在 1~720 小时之间"
        if hours > 0 and hours < 1:
            return False, "按设备租期最小 1 小时"
        if _dhcp_backend() != "kea":
            return False, "当前不是 Kea，暂不支持按设备租期"
        raw = open(_KEA_CONF, "r", encoding="utf-8").read()
        try:
            cfg = json.loads(raw)
            d4 = cfg.setdefault("Dhcp4", {})
            classes = list(d4.get("client-classes") or [])
            name = "devlease_" + mac.replace(":", "_")
            classes = [c for c in classes if (c.get("name") or "") != name]
            if hours > 0:
                secs = int(round(hours * 3600))
                mx = int(d4.get("max-valid-lifetime") or 0)
                if secs > mx:
                    d4["max-valid-lifetime"] = secs * 2
                classes.insert(0, {"name": name,
                                   "test": "substring(pkt4.mac,0,6) == 0x" + mac.replace(":", ""),
                                   "valid-lifetime": secs})
                d4["client-classes"] = classes
            else:
                if classes:
                    d4["client-classes"] = classes
                else:
                    d4.pop("client-classes", None)
            _kea_write(cfg)
            okc, out = _dhcp_test_conf()
            if not okc:
                open(_KEA_CONF, "w", encoding="utf-8").write(raw)
                return False, "Kea 配置检查失败（已回滚）: " + out[:120]
            _dhcp_reload()
            if hours > 0:
                mxh = int(d4.get("max-valid-lifetime") or 0) / 3600
                return True, "已设置此设备租期 %g 小时（最大 %g 小时），Kea 已热加载" % (hours, mxh)
            return True, "已恢复默认/策略租期，Kea 已热加载"
        except Exception as e:
            open(_KEA_CONF, "w", encoding="utf-8").write(raw)
            return False, "修改 Kea 配置失败: " + str(e)[:120]
    except Exception as e:
        return False, "设置租期失败: " + str(e)[:120]


def _set_dhcp_fixed(mac, new_type, ip):
    """固定/静态：Kea 写 reservations（IP 不再分配给其他设备）；动态：删除保留。"""
    try:
        if _dhcp_backend() == "kea":
            _raw = open(_KEA_CONF, "r", encoding="utf-8").read()
            try:
                cfg = json.loads(_raw)
                sn = _kea_subnet(cfg)
                _cur = [r for r in (sn.get("reservations") or [])
                        if (r.get("hw-address") or "").lower() == mac]
                _want_fixed = new_type in ("固定", "静态")
                if _want_fixed:
                    if _cur and (_cur[0].get("ip-address") or "") == ip:
                        return True, "已是固定绑定（%s），无需重启" % ip
                else:
                    if not _cur:
                        return True, "已是动态，无需重启"
                rvs = [r for r in (sn.get("reservations") or [])
                       if (r.get("hw-address") or "").lower() != mac]
                if _want_fixed:
                    if not ip or not ip.startswith("192.168."):
                        return False, "固定/静态绑定需要有效 IP"
                    # 同一 IP 若被其他 MAC 保留，一并移除，避免 IP 重复
                    _extra = {}
                    if _cur:
                        for _k3 in ("option-data", "client-classes", "next-server",
                                    "boot-file-name", "server-hostname"):
                            if _k3 in _cur[0]:
                                _extra[_k3] = _cur[0][_k3]
                    rvs = [r for r in rvs if (r.get("ip-address") or "") != ip]
                    _newres = {"hostname": "dev-" + ip.split(".")[-1],
                               "hw-address": mac, "ip-address": ip}
                    _newres.update(_extra)
                    rvs.append(_newres)
                sn["reservations"] = rvs
                _kea_write(cfg)
                _okc, _out = _dhcp_test_conf()
                if not _okc:
                    open(_KEA_CONF, "w", encoding="utf-8").write(_raw)
                    return False, "Kea 配置检查失败（已回滚）: " + _out[:120]
                _dhcp_reload()
                return True, "已保存 + Kea 已热加载（%s）" % new_type
            except Exception as e:
                open(_KEA_CONF, "w", encoding="utf-8").write(_raw)
                return False, "Kea 更新失败: " + str(e)[:100]
        # isc 回退
        conf = _ISC_CONF
        with open(conf, "r", encoding="utf-8") as f:
            old = f.readlines()
        new = [l for l in old if not (l.strip().startswith("host ") and mac in l.lower())]
        if new_type in ("固定", "静态"):
            new.append("host %s { hardware ethernet %s; fixed-address %s; }\n"
                       % ("dev-" + ip.split(".")[-1], mac, ip))
        with open(conf, "w", encoding="utf-8") as f:
            f.writelines(new)
        if not _dhcp_test_conf()[0]:
            with open(conf, "w", encoding="utf-8") as f:
                f.writelines(old)
            return False, "isc 语法错误（已回滚）"
        _dhcp_restart()
        return True, "已保存 + isc 已更新（%s）" % new_type
    except Exception as e:
        return False, "DHCP 更新失败: " + str(e)[:100]


def _sync_fixed_reservations():
    """启动时把 devices.json 中 固定/静态 的设备写入 Kea 保留；动态设备移除保留。"""
    if _dhcp_backend() != "kea":
        return 0
    try:
        raw_dev = rd("/etc/netdash/devices.json", "")
        devs = json.loads(raw_dev) if raw_dev.strip() else {}
        if not isinstance(devs, dict):
            return 0
    except Exception:
        return 0
    _raw = open(_KEA_CONF, "r", encoding="utf-8").read()
    try:
        cfg = json.loads(_raw)
        sn = _kea_subnet(cfg)
    except Exception:
        return 0
    rvs = sn.get("reservations") or []
    before = {((r.get("hw-address") or "").lower(), r.get("ip-address") or "") for r in rvs}
    changed = False
    for ip, e in devs.items():
        if not isinstance(e, dict):
            continue
        ip = str(ip)
        if not ip.startswith("192.168.1."):
            continue
        typ = e.get("type") or ""
        mac = (e.get("mac") or "").lower()
        if not mac:
            continue
        try:
            last = int(ip.split(".")[-1])
        except Exception:
            continue
        if last < 50:
            continue
        if typ in ("固定", "静态"):
            cur = [r for r in rvs if (r.get("hw-address") or "").lower() == mac]
            if cur and (cur[0].get("ip-address") or "") == ip:
                continue
            rvs = [r for r in rvs if (r.get("hw-address") or "").lower() != mac]
            _oldres = cur[0] if cur else {}
            _extra = {}
            for _k4 in ("option-data", "client-classes", "next-server",
                        "boot-file-name", "server-hostname"):
                if _k4 in _oldres:
                    _extra[_k4] = _oldres[_k4]
            rvs = [r for r in rvs if (r.get("ip-address") or "") != ip]
            _newres = {"hostname": "dev-" + ip.split(".")[-1],
                       "hw-address": mac, "ip-address": ip}
            _newres.update(_extra)
            rvs.append(_newres)
            changed = True
        elif typ == "动态":
            n = [r for r in rvs if (r.get("hw-address") or "").lower() != mac]
            if len(n) != len(rvs):
                rvs = n
                changed = True
    after = {((r.get("hw-address") or "").lower(), r.get("ip-address") or "") for r in rvs}
    if not changed and before == after:
        return 0
    sn["reservations"] = rvs
    _kea_write(cfg)
    ok, out = _dhcp_test_conf()
    if not ok:
        open(_KEA_CONF, "w", encoding="utf-8").write(_raw)
        print("fixed-reservation sync failed: " + str(out)[:200], flush=True)
        return 0
    _dhcp_reload()
    return len(rvs) - len(before)


def _fp_follow_tick():
    """随机 MAC 设备换 MAC 后，按 hostname+指纹唯一匹配迁移固定/静态保留。"""
    global _FP_FOLLOW_LAST
    _now0 = time.time()
    if _now0 - _FP_FOLLOW_LAST < 30:
        return
    _FP_FOLLOW_LAST = _now0
    st = _fp_follow_load()
    if not st.get("enabled"):
        return
    try:
        with _dhcp_fp_lock:
            fps = {k: dict(v) for k, v in _dhcp_fp.items()}
    except Exception:
        return
    if not fps:
        return
    try:
        raw_dev = rd("/etc/netdash/devices.json", "")
        devs = json.loads(raw_dev) if raw_dev.strip() else {}
        if not isinstance(devs, dict):
            return
    except Exception:
        return
    def _sig(fp):
        return (
            str(fp.get("hostname") or "").strip().lower(),
            str(fp.get("opt60") or ""),
            json.dumps(fp.get("opt55") or [], sort_keys=True),
            str(fp.get("class") or ""),
        )
    def _local_mac(mac):
        try:
            return bool(int(str(mac).split(":")[0], 16) & 2)
        except Exception:
            return False
    dev_macs = {}
    for ip, e in devs.items():
        if not isinstance(e, dict):
            continue
        m = (e.get("mac") or "").lower()
        if m:
            dev_macs[m] = str(ip)
    now = time.time()
    for ip, e in devs.items():
        if not isinstance(e, dict):
            continue
        ip = str(ip)
        if not ip.startswith("192.168.1."):
            continue
        typ = e.get("type") or ""
        old_mac = (e.get("mac") or "").lower()
        if typ not in ("固定", "静态") or not old_mac:
            continue
        old_fp = fps.get(old_mac)
        if not old_fp or not _local_mac(old_mac):
            continue
        osig = _sig(old_fp)
        if not osig[0]:
            continue
        matches = []
        for nmac, nfp in fps.items():
            if nmac == old_mac:
                continue
            try:
                if now - float(nfp.get("ts") or 0) > 900:
                    continue
            except Exception:
                continue
            if _sig(nfp) != osig:
                continue
            if nmac in dev_macs and dev_macs[nmac] != ip:
                continue
            matches.append(nmac)
        if len(matches) != 1:
            continue
        new_mac = matches[0]
        try:
            cfg = _kea_read()
            sn = _kea_subnet(cfg)
        except Exception:
            continue
        rvs = sn.get("reservations") or []
        oldr = [r for r in rvs
                if (r.get("hw-address") or "").lower() == old_mac
                and (r.get("ip-address") or "") == ip]
        if not oldr:
            continue
        _raw = open(_KEA_CONF, "r", encoding="utf-8").read()
        new_rvs = [r for r in rvs
                   if (r.get("hw-address") or "").lower() not in (old_mac, new_mac)]
        new_rvs.append({"hostname": oldr[0].get("hostname") or ("dev-" + ip.split(".")[-1]),
                        "hw-address": new_mac, "ip-address": ip})
        sn["reservations"] = new_rvs
        _kea_write(cfg)
        ok, out = _dhcp_test_conf()
        if not ok:
            open(_KEA_CONF, "w", encoding="utf-8").write(_raw)
            continue
        _dhcp_restart()
        e["mac"] = new_mac
        try:
            with open("/etc/netdash/devices.json", "w", encoding="utf-8") as f:
                json.dump(devs, f, ensure_ascii=False, indent=1)
        except Exception:
            pass
        st.setdefault("moves", []).append({
            "ts": int(now), "ip": ip, "old": old_mac, "new": new_mac,
            "hostname": old_fp.get("hostname") or ""})
        st["moves"] = st["moves"][-50:]
        _fp_follow_save(st)
        # 指纹跟随同时迁移准入批准，避免换 MAC 后重新待批准
        try:
            _wd = _wl_load()
            if old_mac in (_wd.get("approved") or {}):
                _old_ae = dict(_wd["approved"].pop(old_mac))
                _old_ae["name"] = _old_ae.get("name") or (old_fp.get("hostname") or "")
                _old_ae["ip"] = _old_ae.get("ip") or ip
                _old_ae["ts"] = int(time.time())
                _old_ae["auto"] = "fingerprint-follow"
                _old_ae["fp_class"] = old_fp.get("class") or _old_ae.get("fp_class") or ""
                _wd["approved"][new_mac] = _old_ae
                _wd.get("pending", {}).pop(new_mac, None)
                _wl_save(_wd)
                _log_event("指纹跟随", "%s 准入批准同步：%s → %s" % (ip, old_mac, new_mac),
                           ip=ip, mac=new_mac, name=_old_ae.get("name") or "")
            else:
                if new_mac in (_wd.get("pending") or {}):
                    _wd["pending"].pop(new_mac, None)
                    _wl_save(_wd)
        except Exception:
            pass
        try:
            _log_event("指纹跟随", "%s 随机 MAC 变化：%s → %s" % (ip, old_mac, new_mac), ip=ip)
        except Exception:
            pass
        return


def _apply_blacklist_nft(bl):
    """Kea 模式：拉黑 = 立即阻断该 MAC 的全部流量（ens17 + eth0 ingress），含 DHCP"""
    try:
        secs = sorted({str(m).lower() for m in list(bl.keys()) if m})
        ifaces = []
        for _i in ("ens17", "eth0"):
            if os.path.isdir("/sys/class/net/" + _i):
                ifaces.append(_i)
        lines = ["table netdev netdash_bl {"]
        for _i in ifaces:
            _c = "i_" + _i.replace("-", "_")
            lines.append("    chain %s {" % _c)
            lines.append('        type filter hook ingress device "%s" priority -10; policy accept;' % _i)
            if secs:
                lines.append("        ether saddr { %s } drop" % ", ".join(secs))
            lines.append("    }")
        lines.append("}")
        os.makedirs("/etc/nftables.d", exist_ok=True)
        path = "/etc/nftables.d/netdash-blacklist.nft"
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        run("nft delete table netdev netdash_bl 2>/dev/null", 5)
        out = run("nft -f " + path + " 2>&1", 10) or ""
        if "error" in out.lower():
            return False, "nft 应用失败: " + out[:120]
        return True, ("已封禁 %d 个 MAC（全部流量已阻断，含 DHCP）" % len(secs)) if secs else "黑名单为空（已恢复放行）"
    except Exception as e:
        return False, "同步失败: " + str(e)[:120]


# ── 爱快 API（准确在线检测）──
IKUAI_TOKEN_FILE = "/etc/netdash/ikuai.json"
_ikuai_cache = {}
_ikuai_ts = 0.0

def _load_ikuai_token():
    try:
        if os.path.exists(IKUAI_TOKEN_FILE):
            with open(IKUAI_TOKEN_FILE) as f:
                d = json.load(f)
                return d.get("token", ""), d.get("host", "https://192.168.1.2")
    except Exception:
        pass
    return "", "https://192.168.1.2"

# ── 在线率（presence）/ 历史采样 / WOL / DHCP 检查 ──
_PRESENCE_FILE = "/var/lib/netdash-presence.json"
_HISTORY_FILE = "/var/lib/netdash-hist.json"
_hist_pts = []
_presence = {}
_history = []

def _load_presence():
    global _presence
    try:
        with open(_PRESENCE_FILE, "r", encoding="utf-8") as f:
            _presence = json.load(f) or {}
    except Exception:
        _presence = {}
    return _presence

def _save_presence():
    try:
        with open(_PRESENCE_FILE, "w", encoding="utf-8") as f:
            json.dump(_presence, f, ensure_ascii=False)
    except Exception:
        pass

_hist_state = {"ts": 0.0}
_dev_ctx = {"devices": []}


def _dev_name_map():
    """IP / IPv6 -> 设备名（用上一轮设备列表，避免重复采集）"""
    mp = {}
    for d in (_dev_ctx.get("devices") or []):
        nm = (d.get("name") or "").strip()
        if not nm:
            continue
        ip = (d.get("ip") or "").strip()
        if ip:
            mp[ip] = nm
        v6 = d.get("ipv6") or ""
        if isinstance(v6, str):
            for a in v6.replace(",", " ").split():
                a = a.split("/")[0].strip()
                if a:
                    mp[a] = nm
        elif isinstance(v6, (list, tuple)):
            for a in v6:
                a = str(a).split("/")[0].strip()
                if a:
                    mp[a] = nm
    return mp

def _load_peak():
    try:
        with open("/var/lib/netdash-peak.json", "r", encoding="utf-8") as f:
            d = json.load(f) or {}
        if d.get("day") == time.strftime("%Y-%m-%d"):
            return d
    except Exception:
        pass
    return {"day": time.strftime("%Y-%m-%d"), "rx": 0, "tx": 0}


def _peak_update(rx, tx):
    d = _load_peak()
    # 防护：计数器基线错位时可能出现天文数字的瞬时值（如重启后首采样），忽略
    _MAXR = 200 * 1024 * 1024   # 1.6 Gbps
    try:
        if int(rx or 0) > _MAXR or int(tx or 0) > _MAXR:
            return d
    except Exception:
        return d
    ch = False
    if int(rx or 0) > int(d.get("rx") or 0):
        d["rx"] = int(rx or 0); ch = True
    if int(tx or 0) > int(d.get("tx") or 0):
        d["tx"] = int(tx or 0); ch = True
    if ch:
        try:
            with open("/var/lib/netdash-peak.json", "w", encoding="utf-8") as f:
                json.dump(d, f)
        except Exception:
            pass
    return d


def _load_services_cache():
    try:
        with open("/var/lib/netdash-services.json", "r", encoding="utf-8") as f:
            d = json.load(f) or {}
        if time.time() - float(d.get("ts") or 0) < 86400:
            return d.get("list") or []
    except Exception:
        pass
    return []


def _load_routing_cache():
    try:
        with open("/var/lib/netdash-routing.json", "r", encoding="utf-8") as f:
            d = json.load(f) or {}
        if time.time() - float(d.get("ts") or 0) < 86400:
            return d.get("routing") or {}
    except Exception:
        pass
    return {}


def _save_routing_cache(rt):
    try:
        with open("/var/lib/netdash-routing.json", "w", encoding="utf-8") as f:
            json.dump({"ts": int(time.time()), "routing": rt}, f, ensure_ascii=False)
    except Exception:
        pass


def _load_history():
    global _hist_pts
    try:
        with open(_HISTORY_FILE, "r", encoding="utf-8") as f:
            _hist_pts = json.load(f) or []
    except Exception:
        _hist_pts = []
    return _hist_pts

def _save_history(h):
    global _hist_pts
    _hist_pts = h
    try:
        with open(_HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(h, f, ensure_ascii=False)
    except Exception:
        pass

_load_presence()
_load_history()

def _update_presence(devs):
    """统计每台设备今日在线时长/在线率/最近离线时间"""
    now = time.time()
    today = time.strftime("%Y-%m-%d")
    for d in devs:
        ip = d.get("ip")
        if not ip:
            continue
        cur = bool(d.get("online"))
        p = _presence.get(ip)
        if not p or p.get("day") != today:
            p = {"day": today, "secs": 0.0, "total": 0.0, "last_ts": now,
                 "online": cur, "since": now if cur else 0,
                 "last_off": 0 if cur else now}
            _presence[ip] = p
        else:
            dt = max(0.0, min(120.0, now - float(p.get("last_ts") or now)))
            p["total"] = float(p.get("total") or 0) + dt
            if cur:
                p["secs"] = float(p.get("secs") or 0) + dt
            if cur != bool(p.get("online")):
                p["since"] = now
                if not cur:
                    p["last_off"] = now
            p["online"] = cur
            p["last_ts"] = now
        tot = float(p.get("total") or 0)
        secs = float(p.get("secs") or 0)
        d["online_pct"] = round((secs / tot * 100.0) if tot > 0 else (100.0 if cur else 0.0), 1)
        d["last_offline"] = int(p.get("last_off") or 0)
        d["online_secs"] = int(secs)
        d["online_since"] = int(p.get("since") or 0)

def _send_wol(mac):
    m = (mac or "").replace(":", "").replace("-", "").replace(" ", "").lower()
    if len(m) != 12 or any(c not in "0123456789abcdef" for c in m):
        return False, "MAC 无效"
    try:
        import socket as _sk
        payload = b"\xff" * 6 + bytes.fromhex(m) * 16
        s = _sk.socket(_sk.AF_INET, _sk.SOCK_DGRAM)
        s.setsockopt(_sk.SOL_SOCKET, _sk.SO_BROADCAST, 1)
        for dst in ("255.255.255.255", "192.168.1.255"):
            try:
                s.sendto(payload, (dst, 9))
            except Exception:
                pass
        s.close()
        return True, "已发送魔术包 → " + mac
    except Exception as e:
        return False, str(e)[:100]

def _toggle_raw_cron(rid, disable):
    """暂停/启用 /etc/cron.d、/etc/crontab 里的原始任务（注释/取消注释，带备份）"""
    import glob as _gl, shutil as _sh, time as _tm
    if not re.fullmatch(r"raw:[0-9a-f]{12}", rid or ""):
        return False, "任务 ID 无效"
    for _fp in sorted(_gl.glob("/etc/cron.d/*")) + ["/etc/crontab"]:
        try:
            with open(_fp, "r", encoding="utf-8", errors="replace") as _f:
                _lines = _f.readlines()
        except Exception:
            continue
        for _i, _ln in enumerate(_lines):
            _s = _ln.rstrip("\n").strip()
            _paused = _s.startswith("#netdash-paused# ")
            _orig = _s[len("#netdash-paused# "):].strip() if _paused else _s
            if not _orig:
                continue
            if not _paused and _orig.startswith(("MAILTO=", "SHELL=", "PATH=", "#")):
                continue
            if ("raw:" + hashlib.sha1((_fp + "|" + _orig).encode()).hexdigest()[:12]) != rid:
                continue
            _bak = "/etc/netdash/cron-raw-backup"
            try:
                os.makedirs(_bak, exist_ok=True)
                _sh.copy2(_fp, os.path.join(_bak, _fp.strip("/").replace("/", "_") + "." + str(int(_tm.time()))))
            except Exception:
                pass
            if disable and not _paused:
                _lines[_i] = "#netdash-paused# " + _orig + "\n"
            elif (not disable) and _paused:
                _lines[_i] = _orig + "\n"
            else:
                return True, "状态未变化"
            try:
                with open(_fp, "w", encoding="utf-8") as _f:
                    _f.writelines(_lines)
            except Exception as _e:
                return False, "写入失败: " + str(_e)[:100]
            try:
                subprocess.run(["systemctl", "restart", "cron"], capture_output=True, timeout=15)
            except Exception:
                pass
            return True, ("已暂停（注释）" if disable else "已启用（取消注释）") + "：" + _orig[:60]
    return False, "未找到该任务"


def _kea_ctrl_raw(obj, timeout=8):
    """通过 Kea control socket 执行命令，返回原始 JSON 响应。"""
    import socket as _sock
    try:
        _s = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
        _s.settimeout(timeout)
        _s.connect("/run/kea/kea4-ctrl-socket")
        _s.sendall((json.dumps(obj) + "\n").encode())
        _buf = b""
        while b"\n" not in _buf:
            _c = _s.recv(65536)
            if not _c:
                break
            _buf += _c
        _s.close()
        _txt = _buf.decode("utf-8", "replace").strip()
        return json.loads(_txt.splitlines()[0]) if _txt else {}
    except Exception:
        return {}


def _kea_ctrl(obj, timeout=4):
    """通过 Kea control socket 执行命令，返回 arguments（失败返回 {}）"""
    import socket as _sock
    try:
        _s = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
        _s.settimeout(timeout)
        _s.connect("/run/kea/kea4-ctrl-socket")
        _s.sendall((json.dumps(obj) + "\n").encode())
        _buf = b""
        while b"\n" not in _buf:
            _c = _s.recv(65536)
            if not _c:
                break
            _buf += _c
        _s.close()
        _txt = _buf.decode("utf-8", "replace").strip()
        _j = json.loads(_txt.splitlines()[0]) if _txt else {}
        return (_j.get("arguments") or {}) if _j.get("result") == 0 else {}
    except Exception:
        return {}


_dhcp_stats_cache = {"ts": 0.0, "data": {}}


def _dhcp_stats():
    """Kea stat_cmds: 池总量/已分配/declined（15 秒缓存）。"""
    global _dhcp_stats_cache
    now = time.time()
    if _dhcp_stats_cache["data"] and (now - _dhcp_stats_cache["ts"] < 15):
        return _dhcp_stats_cache["data"]
    try:
        _r = _kea_ctrl({"command": "stat-lease4-get", "arguments": {"subnet-id": 1}}, timeout=5)
        _rs = (_r or {}).get("result-set") or {}
        _rows = _rs.get("rows") or []
        _row = _rows[0] if _rows else []
        _d = {
            "total": int(_row[1] or 0) if len(_row) > 1 else 0,
            "cumulative": int(_row[2] or 0) if len(_row) > 2 else 0,
            "assigned": int(_row[3] or 0) if len(_row) > 3 else 0,
            "declined": int(_row[4] or 0) if len(_row) > 4 else 0,
        }
        _dhcp_stats_cache = {"ts": now, "data": _d}
        return _d
    except Exception:
        return _dhcp_stats_cache["data"]


def _kea_options():
    """读取当前 DHCP 选项（域名/DNS/NTP/搜索域/PXE）"""
    try:
        cfg = _kea_read()
    except Exception:
        cfg = {}
    D = cfg.get("Dhcp4") or {}
    glob = D.get("option-data") or []
    sn = _kea_subnet(cfg) or {}
    snopts = sn.get("option-data") or []
    def _g(name, lst):
        for o in lst:
            if (o.get("name") or "") == name:
                return o.get("data") or ""
        return ""
    _pool = ""
    try:
        _p = (sn.get("pools") or [])[0] or ""
        _pool = (_p.get("pool") or "") if isinstance(_p, dict) else str(_p)
    except Exception:
        _pool = ""
    _ps = _pe = ""
    if "-" in _pool:
        _a, _b = _pool.split("-", 1)
        _ps, _pe = _a.strip(), _b.strip()
    return {
        "dns": _g("domain-name-servers", snopts) or _g("domain-name-servers", glob),
        "domain_name": _g("domain-name", glob),
        "domain_search": _g("domain-search", glob),
        "ntp": _g("ntp-servers", glob),
        "next_server": D.get("next-server") or "",
        "boot_file": D.get("boot-file-name") or "",
        "subnet": sn.get("subnet") or "",
        "router": _g("routers", snopts) or _g("routers", glob),
        "pool_start": _ps,
        "pool_end": _pe,
    }


def _kea_set_options(req):
    """保存 DHCP 选项：先备份、再校验、失败回滚"""
    import copy as _cp
    try:
        cfg = _kea_read()
    except Exception as e:
        return False, "读取 Kea 配置失败: " + str(e)[:80]
    _raw = open(_KEA_CONF, "r", encoding="utf-8").read()
    D = cfg.setdefault("Dhcp4", {})
    _dns = (req.get("dns") or "").strip()
    _vals = {
        "domain-name": (req.get("domain_name") or "").strip(),
        "domain-search": (req.get("domain_search") or "").strip(),
        "ntp-servers": (req.get("ntp") or "").strip(),
        "domain-name-servers": _dns,
    }
    glob = [o for o in (D.get("option-data") or [])
            if (o.get("name") or "") not in _vals]
    for _n, _v in _vals.items():
        if _v:
            glob.append({"name": _n, "data": _v})
    D["option-data"] = glob
    sn = _kea_subnet(cfg)
    if isinstance(sn, dict):
        sopts = [o for o in (sn.get("option-data") or [])
                 if (o.get("name") or "") != "domain-name-servers"]
        if _dns:
            sopts.append({"name": "domain-name-servers", "data": _dns})
        sn["option-data"] = sopts
    # 地址池范围（可选）
    _ps = (req.get("pool_start") or "").strip()
    _pe = (req.get("pool_end") or "").strip()
    if _ps or _pe:
        _ip_re = r"^192\.168\.31\.(\d{1,3})$"
        _m1 = re.match(_ip_re, _ps)
        _m2 = re.match(_ip_re, _pe)
        if not _m1 or not _m2:
            return False, "地址池必须在 192.168.1.0/24 内（格式 192.168.1.x）"
        _a = int(_m1.group(1)); _b = int(_m2.group(1))
        if not (2 <= _a < _b <= 255):
            return False, "地址池范围无效：起始 < 结束，且范围在 .2 ~ .255"
        if (_a <= 5 <= _b) or (_a <= 46 <= _b):
            return False, "地址池不能包含网关 .5 / .46"
        if isinstance(sn, dict):
            _oldpools = sn.get("pools") or []
            sn["pools"] = [{"pool": "192.168.1.%d - 192.168.1.%d" % (_a, _b)}] + [
                p for p in _oldpools
                if not (isinstance(p, dict) and "192.168.1." in (p.get("pool") or ""))]
    _ns = (req.get("next_server") or "").strip()
    _bf = (req.get("boot_file") or "").strip()
    if _ns:
        D["next-server"] = _ns
    else:
        D.pop("next-server", None)
    if _bf:
        D["boot-file-name"] = _bf
    else:
        D.pop("boot-file-name", None)
    _kea_write(cfg)
    _ok, _out = _dhcp_test_conf()
    if not _ok:
        try:
            open(_KEA_CONF, "w", encoding="utf-8").write(_raw)
        except Exception:
            pass
        return False, "Kea 配置校验失败，已回滚: " + _out[:120]
    _dhcp_restart()
    return True, "DHCP 选项已更新（Kea 已重启）"


_lease_prev = {"ts": 0.0, "n": None}


def _kea_mem_lease_count():
    try:
        r = _kea_ctrl({"command": "lease4-get-all", "arguments": {"subnets": [1]}}, timeout=5)
        if isinstance(r, dict):
            ls = (r.get("arguments") or {}).get("leases")
            if isinstance(ls, list):
                return len(ls)
    except Exception:
        pass
    return None


def _lease_guard():
    """租约数异常监控：单次掉超过 50% 时记录事件与快照"""
    _now = time.time()
    if _now - _lease_prev["ts"] < 60:
        return
    _lease_prev["ts"] = _now
    _n = _kea_mem_lease_count()
    if _n is None:
        try:
            _n = len(_dhcp_leases())
        except Exception:
            return
    _p = _lease_prev["n"]
    if _p is not None and _p >= 10 and _n < _p * 0.5:
        try:
            _log_event("租约异常", "活跃租约从 %d 掉到 %d" % (_p, _n))
            with open("/var/lib/netdash-lease-alert.json", "w", encoding="utf-8") as _f:
                json.dump({"ts": int(_now), "prev": _p, "now": _n}, _f)
        except Exception:
            pass
    _lease_prev["n"] = _n


def _kea_stats():
    """Kea 报文统计（取每项最新采样值）"""
    _a = _kea_ctrl({"command": "statistic-get-all", "arguments": {}})
    def _latest(k):
        _v = _a.get(k)
        if not _v:
            return 0
        try:
            # Kea statistic-get-all 的采样列表是「最新在前」
            return int(_v[0][0])
        except Exception:
            return 0
    return {
        "discover": _latest("pkt4-discover-received"),
        "offer": _latest("pkt4-offer-sent"),
        "request": _latest("pkt4-request-received"),
        "ack": _latest("pkt4-ack-sent"),
        "nak": _latest("pkt4-nak-sent"),
        "decline": _latest("declined-addresses"),
        "assigned": _latest("subnet[1].assigned-addresses"),
        "total": _latest("subnet[1].total-addresses"),
        "cumulative": _latest("subnet[1].cumulative-assigned-addresses"),
        "reclaimed": _latest("reclaimed-leases"),
    }


def _kick_device(ip, v6, seconds=120):
    """踢下线：删租约 + 清 ARP + nft 临时丢包（forward 链，自动过期）"""
    _msgs = []
    try:
        _r = _kea_ctrl({"command": "lease4-del", "arguments": {"ip-address": ip}})
        _msgs.append("租约已删" if _r else "租约删除失败/无租约")
    except Exception:
        _msgs.append("租约删除异常")
    try:
        run("ip neigh del %s dev ens17 2>/dev/null" % ip, 3)
    except Exception:
        pass
    if v6:
        try:
            run("ip -6 neigh del %s dev ens17 2>/dev/null" % v6, 3)
        except Exception:
            pass
    try:
        if not run("nft list table inet netdash_kick 2>/dev/null", 3).strip():
            run("nft add table inet netdash_kick 2>/dev/null", 3)
            run("nft add set inet netdash_kick v4 '{ type ipv4_addr; flags timeout; }' 2>/dev/null", 3)
            run("nft add set inet netdash_kick v6 '{ type ipv6_addr; flags timeout; }' 2>/dev/null", 3)
            run("nft 'add chain inet netdash_kick forward { type filter hook forward priority -5; policy accept; }' 2>/dev/null", 3)
            run("nft add rule inet netdash_kick forward ip saddr @v4 drop 2>/dev/null", 3)
            run("nft add rule inet netdash_kick forward ip6 saddr @v6 drop 2>/dev/null", 3)
        _sec = max(10, min(3600, int(seconds)))
        run("nft add element inet netdash_kick v4 '{ %s timeout %ds }' 2>/dev/null" % (ip, _sec), 5)
        if v6:
            run("nft add element inet netdash_kick v6 '{ %s timeout %ds }' 2>/dev/null" % (v6, _sec), 5)
        _msgs.append("已临时禁止转发 %d 秒" % _sec)
    except Exception as _e:
        _msgs.append("nft 失败: " + str(_e)[:60])
    return True, "；".join(_msgs)


def _dhcp_check():
    """DHCP 配置冲突检查"""
    issues = []
    try:
        if _dhcp_backend() == "kea":
            _sn = _kea_subnet(_kea_read() or {})
            conf = ""
            _pl = ((_sn.get("pools") or [{}])[0].get("pool") or "")
            _pm = re.findall(r"([0-9.]+)", _pl)
            if len(_pm) >= 2:
                conf += "range %s %s;\n" % (_pm[0], _pm[1])
            for _rv in (_sn.get("reservations") or []):
                conf += "host x { hardware ethernet %s; fixed-address %s; }\n" % (
                    (_rv.get("hw-address") or "").lower(), _rv.get("ip-address") or "")
        else:
            with open(_ISC_CONF, "r", encoding="utf-8") as f:
                conf = f.read()
    except Exception as e:
        return ["读取配置失败: " + str(e)[:80]]
    import re as _re
    pool = []
    for m in _re.finditer(r"range\s+([0-9.]+)\s+([0-9.]+);", conf):
        pool.append((m.group(1), m.group(2)))
    def _ip2i(s):
        try:
            a = [int(x) for x in s.split(".")]
            return (a[0] << 24) + (a[1] << 16) + (a[2] << 8) + a[3]
        except Exception:
            return -1
    hosts = []
    for m in _re.finditer(r"host\s+(\S+)\s*\{[^}]*hardware ethernet ([0-9a-fA-F:]+);\s*fixed-address ([0-9.]+);", conf):
        hosts.append((m.group(1), m.group(2).lower(), m.group(3)))
    seen_ip = {}
    seen_mac = {}
    for name, mac, ip in hosts:
        if ip in seen_ip:
            issues.append("IP 重复: %s（%s 与 %s）" % (ip, seen_ip[ip], name))
        else:
            seen_ip[ip] = name
        if mac in seen_mac:
            issues.append("MAC 重复: %s（%s 与 %s）" % (mac, seen_mac[mac], name))
        else:
            seen_mac[mac] = name
    if "host deny-" in conf:
        pass
    return issues

# ── 链路信息缓存（爱快只报活跃终端，离线/VM 兜底显示上次已知）──
_LINK_CACHE_FILE = "/var/lib/netdash-link.json"
_link_cache = {}

def _load_link_cache():
    global _link_cache
    try:
        with open(_LINK_CACHE_FILE, "r", encoding="utf-8") as _f:
            _link_cache = json.load(_f) or {}
    except Exception:
        if not isinstance(_link_cache, dict):
            _link_cache = {}
    return _link_cache

def _save_link_cache():
    try:
        with open(_LINK_CACHE_FILE, "w", encoding="utf-8") as _f:
            json.dump(_link_cache, _f, ensure_ascii=False)
    except Exception:
        pass

_load_link_cache()

def _oui_link_guess(mac):
    """按 MAC 前缀猜测链路（爱快不报的兜底）"""
    m = (mac or "").lower()
    if not m or ":" not in m:
        return ""
    if m.startswith("bc:24:11"):
        return "有线"      # Proxmox 虚拟 MAC
    if m.startswith("dc:32:62"):
        return "有线"      # Modbus 转 TCP
    if m.startswith("a0:02:4a"):
        return "有线"      # Modbus 开关量
    if m.startswith("5c:01:3b"):
        return "WiFi 2.4G"  # ESP32
    if m.startswith("8c:3f:44"):
        return "WiFi 2.4G"  # 美的空调（Espressif WiFi 模块）
    if m.startswith("08:9e:4b") or m.startswith("08:9b:4b"):
        return "有线"      # 爱快网关 / AP 上联
    if m.startswith("80:ae:54"):
        return "有线"      # 摄像头
    if m.startswith("00:d0:b4"):
        return "有线"      # PVE 宿主机
    return ""

def _fetch_ikuai_online(force=False):
    """调爱快 API 拿在线终端（缓存 15 秒）"""
    global _ikuai_cache, _ikuai_ts
    now = time.time()
    if not force and (now - _ikuai_ts) < 15 and _ikuai_cache:
        return _ikuai_cache
    token, host = _load_ikuai_token()
    if not token:
        return _ikuai_cache
    _ikuai_ts = now
    try:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(
            host + "/api/v4.0/monitoring/clients-online?limit=500",
            headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        items = (data.get("results") or {}).get("data") or []
        cache = {}
        for it in items:
            ip = it.get("ip_addr") or ""
            mac = (it.get("mac") or "").lower()
            if ip:
                sig = it.get("signal") or 0
                freq = (it.get("frequencies") or "").strip()
                # 链路类型
                if sig and int(sig) != 0:
                    _link = "WiFi " + (("5G" if freq.upper().startswith("5") else "2.4G") if freq else "")
                    _link = _link.strip()
                else:
                    _link = "有线"
                cache[ip] = {
                    "mac": mac,
                    "termname": it.get("termname") or "",
                    "link": _link,
                    "signal": int(sig) if str(sig).lstrip("-").isdigit() else 0,
                    "uprate": it.get("uprate") or "",
                    "downrate": it.get("downrate") or "",
                    "uptime": it.get("uptime") or "",
                    "ssid": it.get("ssid") or "",
                    "uplink_dev": it.get("uplink_dev") or "",
                    "uplink_addr": (it.get("uplink_addr") or "").lower(),
                }
        _ikuai_cache = cache
        # 更新链路缓存（供离线/VM 兜底显示）
        try:
            _now3 = time.time()
            for _lip, _lv in cache.items():
                _link_cache[_lip] = {
                    "link": _lv.get("link", ""),
                    "signal": _lv.get("signal", 0),
                    "uprate": _lv.get("uprate", ""),
                    "downrate": _lv.get("downrate", ""),
                    "uptime": _lv.get("uptime", ""),
                    "uplink_dev": _lv.get("uplink_dev", ""),
                    "uplink_addr": _lv.get("uplink_addr", ""),
                    "ts": _now3,
                }
            _save_link_cache()
        except Exception:
            pass
    except Exception:
        pass
    return _ikuai_cache

# ── 流量统计（daens 内 nft counter）──
_traffic_cache = {}   # ip -> {up_bytes, down_bytes, up_rate, down_rate}
_traffic_prev = {}    # ip -> {up, down}（上次）
_traffic_ts = 0.0

_DEV_TOTAL_FILE = "/var/lib/netdash-traffic-total.json"
_dev_total_state = {"base": {}, "last": {}, "ts": 0.0, "loaded": False}


def _load_dev_total():
    global _dev_total_state
    try:
        with open(_DEV_TOTAL_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            _dev_total_state["base"] = d.get("base") or {}
            _dev_total_state["last"] = d.get("last") or {}
    except Exception:
        pass
    _dev_total_state["loaded"] = True


def _save_dev_total():
    try:
        with open(_DEV_TOTAL_FILE, "w", encoding="utf-8") as f:
            json.dump({"base": _dev_total_state["base"],
                       "last": _dev_total_state["last"]}, f)
    except Exception:
        pass


def _fetch_traffic():
    """读 daens 的 nft counter，差分计算速率（缓存 3 秒）"""
    global _traffic_cache, _traffic_prev, _traffic_ts
    if not _dev_total_state.get("loaded"):
        _load_dev_total()
    now = time.time()
    if (now - _traffic_ts) < 3 and _traffic_cache:
        return _traffic_cache
    try:
        r = subprocess.run(["ip", "netns", "exec", "daens", "nft", "list", "table", "inet", "netdash_traffic"],
                           capture_output=True, text=True, timeout=5)
        text = r.stdout
        up = {}
        down = {}
        import re as _re
        for line in text.splitlines():
            line = line.strip()
            m = _re.match(r'ip saddr ([\d.]+) counter packets (\d+) bytes (\d+)', line)
            if m:
                up[m.group(1)] = int(m.group(3))
                continue
            m = _re.match(r'ip daddr ([\d.]+) counter packets (\d+) bytes (\d+)', line)
            if m:
                down[m.group(1)] = int(m.group(3))
        # 差分
        if _traffic_prev and (now - _traffic_ts) > 0:
            dt = now - _traffic_ts
            cache = {}
            for ip in set(up) | set(down):
                pu = _traffic_prev.get(ip, {}).get("up", 0)
                pd = _traffic_prev.get(ip, {}).get("down", 0)
                cur_up = up.get(ip, 0)
                cur_down = down.get(ip, 0)
                # 溢出处理（计数器回滚）
                if cur_up < pu or cur_down < pd:
                    up_rate = down_rate = 0
                else:
                    up_rate = (cur_up - pu) / dt
                    down_rate = (cur_down - pd) / dt
                _l = _dev_total_state["last"].get(ip) or {}
                _b = _dev_total_state["base"].get(ip) or {}
                _bu = int(_b.get("up", 0))
                _bd = int(_b.get("down", 0))
                _lu = int(_l.get("up", 0))
                _ld = int(_l.get("down", 0))
                if cur_up < _lu:
                    _bu += _lu
                if cur_down < _ld:
                    _bd += _ld
                _dev_total_state["base"][ip] = {"up": _bu, "down": _bd}
                _dev_total_state["last"][ip] = {"up": cur_up, "down": cur_down}
                cache[ip] = {"up_bytes": _bu + cur_up, "down_bytes": _bd + cur_down,
                             "up_rate": up_rate, "down_rate": down_rate}
            _traffic_cache = cache
        _traffic_prev = {ip: {"up": up.get(ip, 0), "down": down.get(ip, 0)}
                         for ip in set(up) | set(down)}
        _traffic_ts = now
        if now - _dev_total_state.get("ts", 0) > 60:
            _save_dev_total()
            _dev_total_state["ts"] = now
    except Exception:
        pass
    return _traffic_cache

_online_prev = {}
_online_pending = {}
_online_prev_dirty = False
_ONLINE_PREV_FILE = "/var/lib/netdash-online-prev.json"
_STATE_ONLINE_HOLD = 90      # 有强在线证据后，保持 online 至少 90 秒
_STATE_UNKNOWN_HOLD = 60     # 从 online 降级后，保持 unknown 至少 60 秒
_state_cache = {}            # ip -> {"state":..., "since":..., "last_strong":...}
_EVENT_WARMUP_UNTIL = time.time() + 180   # 启动后前 3 分钟只建基线，不写上线/离线事件
_ONLINE_EVENT_STABLE_SEC = 120   # 上线/离线事件需稳定 2 分钟才写入日志


def _smooth_online_state(ip, raw):
    """对 online/unknown/offline 做迟滞，避免秒级抖动。"""
    global _state_cache
    now = time.time()
    rec = _state_cache.get(ip)
    if not rec:
        rec = {"state": raw, "since": now, "last_strong": now if raw == "online" else 0.0}
        _state_cache[ip] = rec
        return raw
    prev = rec.get("state") or raw
    last_strong = float(rec.get("last_strong") or 0)
    since = float(rec.get("since") or now)
    if raw == "online":
        rec["last_strong"] = now
        state = "online"
    elif raw == "unknown":
        if prev == "online" and (now - last_strong) < _STATE_ONLINE_HOLD:
            state = "online"
        else:
            state = "unknown"
    else:  # offline
        if prev == "online" and (now - last_strong) < _STATE_ONLINE_HOLD:
            state = "unknown"
        elif prev == "unknown" and (now - since) < _STATE_UNKNOWN_HOLD:
            state = "unknown"
        else:
            state = "offline"
    if state != prev:
        rec["since"] = now
    rec["state"] = state
    return state


def _load_online_prev():
    try:
        with open(_ONLINE_PREV_FILE, "r", encoding="utf-8") as _f:
            _d = json.load(_f)
        if isinstance(_d, dict):
            return {str(k): bool(v) for k, v in _d.items()}
    except Exception:
        pass
    return {}


def _save_online_prev():
    global _online_prev_dirty
    try:
        _tmp = _ONLINE_PREV_FILE + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as _f:
            json.dump(_online_prev, _f, ensure_ascii=False)
        os.replace(_tmp, _ONLINE_PREV_FILE)
        _online_prev_dirty = False
    except Exception:
        pass


_online_prev = _load_online_prev()
_new_logged = None
_NEW_LOGGED_FILE = "/etc/netdash/new_logged.json"


def _get_new_logged():
    global _new_logged
    if _new_logged is not None:
        return _new_logged
    s = set()
    try:
        with open(_NEW_LOGGED_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, list):
            s.update(str(x).lower() for x in d if x)
        elif isinstance(d, dict):
            s.update(str(x).lower() for x in d.keys() if x)
    except Exception:
        pass
    # 首次迁移：从已有事件日志里补齐，避免升级后第一条又刷一次
    if not s:
        try:
            with open("/var/lib/netdash-events.jsonl", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        r = json.loads(line)
                    except Exception:
                        continue
                    if r.get("kind") == "新设备" and r.get("mac"):
                        s.add(str(r["mac"]).lower())
        except Exception:
            pass
    _new_logged = s
    _save_new_logged()
    return _new_logged


def _save_new_logged():
    try:
        os.makedirs("/etc/netdash", exist_ok=True)
        with open(_NEW_LOGGED_FILE, "w", encoding="utf-8") as f:
            json.dump(sorted(_new_logged or []), f, ensure_ascii=False, indent=1)
    except Exception:
        pass


_WL_FILE = "/etc/netdash/whitelist.json"
_FP_FOLLOW_FILE = "/etc/netdash/fp-follow.json"
_FP_FOLLOW_LAST = 0.0


def _fp_follow_load():
    try:
        with open(_FP_FOLLOW_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            d = {}
    except Exception:
        d = {}
    d.setdefault("enabled", False)
    d.setdefault("moves", [])
    return d


def _fp_follow_save(d):
    try:
        os.makedirs("/etc/netdash", exist_ok=True)
        with open(_FP_FOLLOW_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
    except Exception:
        pass
_wl_cache = None
_wl_enforce_ts = 0.0
_wl_enforce_sig = ""
_wl_blocked = 0


def _wl_nft_apply(block_ips4, block_ips6):
    """执行模式：网关 forward 按源 IP 阻断未批准设备（DHCP 仍可用）"""
    run("nft add table inet netdash_wl 2>/dev/null", 3)
    run("nft 'add set inet netdash_wl v4 { type ipv4_addr; }' 2>/dev/null", 3)
    run("nft 'add set inet netdash_wl v6 { type ipv6_addr; }' 2>/dev/null", 3)
    run("nft 'add chain inet netdash_wl fwd { type filter hook forward priority -6; policy accept; }' 2>/dev/null", 3)
    run("nft add rule inet netdash_wl fwd ip saddr @v4 drop 2>/dev/null", 3)
    run("nft add rule inet netdash_wl fwd ip6 saddr @v6 drop 2>/dev/null", 3)
    run("nft flush set inet netdash_wl v4 2>/dev/null", 3)
    run("nft flush set inet netdash_wl v6 2>/dev/null", 3)
    if block_ips4:
        run("nft add element inet netdash_wl v4 { %s } 2>/dev/null" % ", ".join(block_ips4[:200]), 8)
    if block_ips6:
        run("nft add element inet netdash_wl v6 { %s } 2>/dev/null" % ", ".join(block_ips6[:100]), 8)


def _wl_nft_clear():
    run("nft delete table inet netdash_wl 2>/dev/null", 5)


def _wl_apply_enforce(devs):
    """根据白名单计算并应用阻断（仅执行模式）"""
    global _wl_enforce_ts, _wl_enforce_sig, _wl_blocked
    d = _wl_load()
    if (d.get("mode") or "observe") != "enforce":
        if _wl_enforce_sig == "cleared":
            return
        _wl_nft_clear()
        _wl_enforce_sig = "cleared"
        _wl_blocked = 0
        return
    approved = set(k.lower() for k in (d.get("approved") or {}).keys())
    ips4, ips6 = [], []
    for _x in devs or []:
        _mac = (_x.get("mac") or "").lower()
        if not _mac or _mac == "-" or _x.get("is_self"):
            continue
        if _mac in approved:
            continue
        _ip = _x.get("ip") or ""
        if _ip.startswith("192.168.1."):
            ips4.append(_ip)
        _v6 = _x.get("ipv6") or ""
        if _v6 and not _v6.startswith("fe80"):
            ips6.append(_v6)
    _sig = ",".join(sorted(ips4)) + "|" + ",".join(sorted(ips6))
    _now = time.time()
    if _sig == _wl_enforce_sig and (_now - _wl_enforce_ts) < 30:
        return
    _wl_enforce_sig = _sig
    _wl_enforce_ts = _now
    _wl_blocked = len(ips4) + len(ips6)
    _wl_nft_apply(ips4, ips6)


def _wl_load():
    global _wl_cache
    if _wl_cache is not None:
        return _wl_cache
    try:
        with open(_WL_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
    except Exception:
        d = None
    if not isinstance(d, dict):
        d = None
    if d is None:
        _wl_cache = {"mode": "observe", "approved": {}, "pending": {}, "cleared": {}}
    else:
        d.setdefault("mode", "observe")
        d.setdefault("approved", {})
        d.setdefault("pending", {})
        d.setdefault("cleared", {})
        _wl_cache = d
    return _wl_cache


def _wl_save(d):
    global _wl_cache
    _wl_cache = d
    try:
        os.makedirs("/etc/netdash", exist_ok=True)
        with open(_WL_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def _wl_tick(devs):
    """观察模式：维护已批准/待批准；随机 MAC 自动批准"""
    d = _wl_load()
    first = not os.path.exists(_WL_FILE)
    changed = False
    # 清理路由器自身的待批准项（其 MAC 可能显示为 -）
    for _pm, _pv in list(d["pending"].items()):
        if (_pv.get("ip") or "") in ("192.168.1.5", "192.168.1.46"):
            d["pending"].pop(_pm, None)
            changed = True
    # 临时批准到期
    _now0 = int(time.time())
    for _am, _av in list(d["approved"].items()):
        if (_av.get("exp") or 0) and int(_av.get("exp") or 0) <= _now0:
            d["approved"].pop(_am, None)
            changed = True
            _log_event("到期", "临时批准到期：%s" % _am, mac=_am)
    for _x in devs or []:
        _mac = (_x.get("mac") or "").lower()
        if not _mac or _mac == "-":
            continue
        _ip = _x.get("ip") or ""
        _nm = _x.get("name") or _mac
        if _x.get("is_self") or _ip in ("192.168.1.5", "192.168.1.46"):
            if d["pending"].pop(_mac, None) is not None:
                changed = True
            continue
        # 清除过的设备：本次在线会话不再提示；等它下线后再次上线才重新出现
        _cleared = d.setdefault("cleared", {})
        _nowc = int(time.time())
        for _cm, _cv in list(_cleared.items()):
            if _nowc - int(_cv.get("ts") or 0) > 7 * 86400:
                _cleared.pop(_cm, None)
                changed = True
        _cl = _cleared.get(_mac)
        if _cl and _mac in (d.get("approved") or {}):
            _cleared.pop(_mac, None)
            _cl = None
            changed = True
        if _cl:
            _cl_on = bool(_x.get("online"))
            if _cl_on:
                if _cl.get("seen_online", True):
                    continue
                _cleared.pop(_mac, None)
                changed = True
            else:
                if _cl.get("seen_online", True):
                    _cl["seen_online"] = False
                    changed = True
                continue
        if first:
            d["approved"][_mac] = {"name": _nm, "ip": _ip, "ts": int(time.time()), "auto": "initial"}
            if d.get("cleared", {}).pop(_mac, None) is not None:
                changed = True
            changed = True
            continue
        if _mac in d["approved"]:
            _ae = d["approved"][_mac]
            if d.get("cleared", {}).pop(_mac, None) is not None:
                changed = True
            if _ae.get("ip") != _ip or ((not _ae.get("name_custom")) and _ae.get("name") != _nm):
                _ae["ip"] = _ip
                if not _ae.get("name_custom"):
                    _ae["name"] = _nm
                changed = True
            continue
        if _x.get("random_mac") and d.get("auto_random", True):
            _fp = _dhcp_fp.get(_mac) or {}
            _cl = _fp.get("class") or ""
            _known = bool(_fp and _cl and _cl not in ("未知", "未知设备"))
            _strict = bool(d.get("fp_strict", False))
            if (not _strict) or _known:
                d["approved"][_mac] = {"name": _nm, "ip": _ip, "ts": int(time.time()),
                                       "auto": ("dhcp-fp" if _known else "random-mac"),
                                       "fp_class": _cl}
                d["pending"].pop(_mac, None)
                d.get("cleared", {}).pop(_mac, None)
                changed = True
                _log_event("批准", ("指纹自动批准：" if _known else "随机 MAC 自动批准：") +
                           "%s（%s / %s）" % (_nm, _cl or "无指纹", _mac),
                           ip=_ip, mac=_mac, name=_nm)
                continue
            if _mac not in d["pending"]:
                d["pending"][_mac] = {"name": _nm, "ip": _ip, "ts": int(time.time())}
                d.get("cleared", {}).pop(_mac, None)
                changed = True
                _log_event("待指纹", "随机 MAC 待指纹确认：%s（%s）" % (_nm, _ip),
                           ip=_ip, mac=_mac, name=_nm)
            continue
        _pe = d["pending"].get(_mac)
        if _pe is None:
            d["pending"][_mac] = {"name": _nm, "ip": _ip, "ts": int(time.time())}
            d.get("cleared", {}).pop(_mac, None)
            changed = True
            _log_event("待批准", "新设备待批准：%s（%s）" % (_nm, _ip), ip=_ip, mac=_mac, name=_nm)
        elif _pe.get("ip") != _ip or ((not _pe.get("name_custom")) and _pe.get("name") != _nm):
            _pe["ip"] = _ip
            if not _pe.get("name_custom"):
                _pe["name"] = _nm
            changed = True
    # 同一 IP 只保留当前设备 MAC 的批准，清理指纹跟随/换 MAC 留下的旧批准
    try:
        _cmap = {}
        _cur_macs = set()
        for _x in devs or []:
            _m = (_x.get("mac") or "").lower()
            _ip = _x.get("ip") or ""
            if _m and _m != "-":
                _cur_macs.add(_m)
                if _ip.startswith("192.168.1."):
                    _cmap[_ip] = _m
        for _am, _av in list(d.get("approved", {}).items()):
            _aip = _av.get("ip") or ""
            _cm = _cmap.get(_aip)
            if _cm and _am != _cm and _am not in _cur_macs:
                d["approved"].pop(_am, None)
                changed = True
                try:
                    _log_event("清理", "清理旧批准：%s（%s，当前 %s）" %
                               (_am, _aip, _cm), mac=_am, ip=_aip)
                except Exception:
                    pass
    except Exception:
        pass
    if changed or first:
        _wl_save(d)
    try:
        _wl_apply_enforce(devs)
    except Exception:
        pass


def _wl_status():
    d = _wl_load()
    _devmap = {}
    try:
        for _x in (_data.get("devices") or []):
            _m = (_x.get("mac") or "").lower()
            if _m and _m != "-":
                _devmap[_m] = _x
    except Exception:
        pass
    _pend = []
    for _m, _v in (d.get("pending") or {}).items():
        _pf = _dhcp_fp.get(_m) or {}
        _dev = _devmap.get(_m) or {}
        _pend.append({"mac": _m, "name": _v.get("name") or _m, "ip": _v.get("ip") or "",
                      "ts": _v.get("ts") or 0, "note": _v.get("note") or "",
                      "fp_class": _pf.get("class") or "", "opt60": _pf.get("opt60") or "",
                      "hostname": _pf.get("hostname") or "",
                      "vendor": _dev.get("vendor") or "",
                      "random_mac": bool(_dev.get("random_mac")),
                      "link": _dev.get("link") or "",
                      "signal": _dev.get("signal") or 0,
                      "online": bool(_dev.get("online"))})
    _pend.sort(key=lambda x: x.get("ts") or 0, reverse=True)
    _appr = []
    for _am, _av in (d.get("approved") or {}).items():
        _af = _dhcp_fp.get(_am) or {}
        _appr.append({"mac": _am, "name": _av.get("name") or _am, "ip": _av.get("ip") or "",
                      "auto": _av.get("auto") or "", "exp": _av.get("exp") or 0,
                      "ts": _av.get("ts") or 0,
                      "note": _av.get("note") or "",
                      "fp_class": _af.get("class") or _av.get("fp_class") or "",
                      "opt60": _af.get("opt60") or ""})
    _appr.sort(key=lambda x: (x.get("name") or "").lower())
    return {"mode": d.get("mode") or "observe",
            "approved_count": len(d.get("approved") or {}),
            "approved": _appr,
            "auto_random": bool(d.get("auto_random", True)),
            "fp_strict": bool(d.get("fp_strict", False)),
            "pending": _pend[:30],
            "blocked_count": _wl_blocked,
            "enforce_active": (d.get("mode") == "enforce")}


def _wl_action(q):
    d = _wl_load()
    _act = (q.get("action") or "").strip()
    _mac = (q.get("mac") or "").strip().lower()
    if _act == "set_mode":
        _m = (q.get("mode") or "").strip()
        if _m not in ("observe", "enforce"):
            return False, "模式无效"
        d["mode"] = _m
        _wl_save(d)
        _log_event("准入", "白名单切换到 " + ("执行模式" if _m == "enforce" else "观察模式"))
        try:
            _wl_apply_enforce(read_devices())
        except Exception:
            pass
        return True, "已切换为" + ("执行模式（未批准设备将被阻断上网）" if _m == "enforce" else "观察模式")
    if _act == "set_auto_random":
        d["auto_random"] = bool(q.get("enabled", True))
        _wl_save(d)
        _log_event("准入", "随机 MAC 自动批准：" + ("开" if d["auto_random"] else "关"))
        return True, "随机 MAC 自动批准已" + ("开启" if d["auto_random"] else "关闭")
        if _act == "set_fp_strict":
            d["fp_strict"] = bool(q.get("enabled", False))
            _wl_save(d)
            _log_event("准入", "随机 MAC 指纹严格模式：" + ("开" if d["fp_strict"] else "关"))
            return True, "指纹严格模式已" + ("开启" if d["fp_strict"] else "关闭")
    if _act == "clear" and _mac:
        _v = d["pending"].pop(_mac, None)
        if _v is None:
            return False, "不在待批准列表"
            _on = False
            _found = False
            try:
                for _x in (_data.get("devices") or []):
                    if (_x.get("mac") or "").lower() == _mac:
                        _found = True
                        _on = True
                        break
            except Exception:
                pass
            d.setdefault("cleared", {})[_mac] = {
                "ts": int(time.time()), "seen_online": (_on if _found else False)}
        d["_last_undo"] = {"action": "clear", "mac": _mac, "entry": dict(_v)}
        _wl_save(d)
        _log_event("清除", "清除待批准：%s（%s）" % (_v.get("name") or _mac, _mac),
                   ip=_v.get("ip") or "", mac=_mac, name=_v.get("name") or _mac)
        return True, "已清除（下一次上线会重新出现）"
    if _act == "rename" and _mac:
        _name = (q.get("name") or "").strip()[:40]
        _note = (q.get("note") or "").strip()[:120]
        _store = None
        if _mac in d["pending"]:
            _store = d["pending"][_mac]
        elif _mac in d["approved"]:
            _store = d["approved"][_mac]
        if _store is None:
            return False, "设备不存在"
        _old = {"name": _store.get("name") or _mac, "note": _store.get("note") or "",
                "name_custom": bool(_store.get("name_custom"))}
        if _name:
            _store["name"] = _name
            _store["name_custom"] = True
        _store["note"] = _note
        d["_last_undo"] = {"action": "rename", "mac": _mac,
                           "pending": _mac in d["pending"], "old": _old}
        _wl_save(d)
        _log_event("命名", "设备命名：%s（%s）" % (_store.get("name") or _mac, _mac),
                   mac=_mac, name=_store.get("name") or _mac)
        return True, "已更新名称/备注"
    if _act in ("approve_lan_only", "approve_wan_only", "approve_isolate") and _mac:
        _v = d["pending"].pop(_mac, None) or {"name": _mac, "ip": "", "ts": int(time.time())}
        _ip = (q.get("ip") or _v.get("ip") or "").strip()
        if not _ip:
            d["pending"][_mac] = _v
            return False, "缺少设备 IP"
        d["approved"][_mac] = {"name": _v.get("name") or _mac, "ip": _ip,
                               "ts": int(time.time()), "auto": "manual-scope"}
        d.get("cleared", {}).pop(_mac, None)
        _prev_pol = None
        try:
            _allp = _policy_load()
            _prev_pol = _allp.get(_ip)
        except Exception:
            pass
        d["_last_undo"] = {"action": _act, "mac": _mac, "ip": _ip,
                           "entry": dict(_v), "policy_prev": _prev_pol}
        _wl_save(d)
        try:
            _allp = _policy_load()
            _p = _policy_defaults()
            if _prev_pol:
                _p.update(_prev_pol)
            _p["mac"] = _mac
            _p["internet"] = True
            if _act == "approve_lan_only":
                _p["lan_only"] = True
                _p["wan_only"] = False
                _p["isolate"] = False
            elif _act == "approve_wan_only":
                _p["lan_only"] = False
                _p["wan_only"] = True
                _p["isolate"] = False
            else:
                _p["lan_only"] = False
                _p["wan_only"] = False
                _p["isolate"] = True
            _allp[_ip] = _p
            _policy_save(_allp)
            _policy_apply_all(force=True)
        except Exception as e:
            _log_event("策略", "准入范围策略下发失败：%s（%s）" % (_mac, str(e)[:80]),
                       ip=_ip, mac=_mac)
        _scope = ("只允许内网（禁外网）" if _act == "approve_lan_only"
                  else ("只允许外网（禁内网）" if _act == "approve_wan_only"
                        else "禁内网 + 禁外网（完全隔离）"))
        _log_event("批准", "%s：%s（%s）" % (_scope, _v.get("name") or _mac, _mac),
                   ip=_ip, mac=_mac)
        try:
            _wl_apply_enforce(read_devices())
        except Exception:
            pass
        return True, "已批准：" + _scope
    if _act == "approve_fixed" and _mac:
        _v = d["pending"].pop(_mac, None) or {"name": _mac, "ip": "", "ts": int(time.time())}
        _ip = (q.get("ip") or _v.get("ip") or "").strip()
        if not _ip:
            d["pending"][_mac] = _v
            return False, "需要固定 IP"
        d["approved"][_mac] = {"name": _v.get("name") or _mac, "ip": _ip,
                               "ts": int(time.time()), "auto": "manual-fixed"}
        d.get("cleared", {}).pop(_mac, None)
        d["_last_undo"] = {"action": "approve_fixed", "mac": _mac,
                           "entry": dict(_v), "ip": _ip}
        _wl_save(d)
        _ok, _msg = _set_dhcp_fixed(_mac, "固定", _ip)
        if _ok:
            d["_last_undo"]["fixed_ok"] = True
            _wl_save(d)
        _log_event("批准", "允许并固定 %s -> %s（%s）" % (_mac, _ip, _msg),
                   ip=_ip, mac=_mac, name=_v.get("name") or _mac)
        try:
            _wl_apply_enforce(read_devices())
        except Exception:
            pass
        return _ok, ("已批准并固定 %s" % _ip) if _ok else ("已批准，但固定失败：%s" % _msg)
    if _act == "deny_kick" and _mac:
        _v = d["pending"].pop(_mac, None) or {"name": _mac, "ip": "", "ts": int(time.time())}
        _ip = (q.get("ip") or _v.get("ip") or "").strip()
        d["_last_undo"] = {"action": "deny", "mac": _mac, "entry": dict(_v)}
        _wl_save(d)
        try:
            _bl = _load_blacklist()
            _bl[_mac] = {"ts": int(time.time()), "exp": 0}
            _save_blacklist(_bl)
            _sync_blacklist_to_isc()
            _ikuai_wl_block(_mac)
        except Exception:
            pass
        _kick_msg = ""
        if _ip:
            try:
                _ok, _kick_msg = _kick_device(_ip, "", 120)
            except Exception as e:
                _kick_msg = str(e)[:80]
        _log_event("封禁", "封禁并踢下线：%s（%s）" % (_mac, _ip), ip=_ip, mac=_mac)
        return True, "已封禁并踢下线" + (("：" + _kick_msg) if _kick_msg else "")
    if _act == "undo":
        _u = d.pop("_last_undo", None)
        if not _u:
            return False, "没有可撤销的操作"
        _ua = _u.get("action")
        _um = (_u.get("mac") or "").lower()
        if _ua == "clear":
            d.get("cleared", {}).pop(_um, None)
            if _u.get("entry"):
                d["pending"][_um] = _u["entry"]
        elif _ua == "rename":
            _store = d["pending"].get(_um) if _u.get("pending") else d["approved"].get(_um)
            if _store is not None:
                _store["name"] = _u["old"].get("name") or _um
                _store["note"] = _u["old"].get("note") or ""
                _store["name_custom"] = bool(_u["old"].get("name_custom"))
        elif _ua in ("approve_lan_only", "approve_wan_only", "approve_isolate"):
            d["approved"].pop(_um, None)
            if _u.get("entry"):
                d["pending"][_um] = _u["entry"]
            try:
                _allp = _policy_load()
                _uip = _u.get("ip") or ""
                if _u.get("policy_prev"):
                    _allp[_uip] = _u["policy_prev"]
                else:
                    _allp.pop(_uip, None)
                _policy_save(_allp)
                _policy_apply_all(force=True)
            except Exception:
                pass
        elif _ua == "approve_fixed":
            if _u.get("fixed_ok"):
                try:
                    _set_dhcp_fixed(_um, "动态", "")
                except Exception:
                    pass
            d["approved"].pop(_um, None)
            if _u.get("entry"):
                d["pending"][_um] = _u["entry"]
        elif _ua in ("approve", "approve_temp"):
            d["approved"].pop(_um, None)
            if _u.get("entry"):
                d["pending"][_um] = _u["entry"]
        elif _ua == "deny":
            try:
                _bl = _load_blacklist()
                _bl.pop(_um, None)
                _save_blacklist(_bl)
                _sync_blacklist_to_isc()
                _ikuai_wl_unblock(_um)
            except Exception:
                pass
            if _u.get("entry"):
                d["pending"][_um] = _u["entry"]
        _wl_save(d)
        _log_event("撤销", "撤销上一次操作：%s（%s）" % (_ua, _um), mac=_um)
        try:
            _wl_apply_enforce(read_devices())
        except Exception:
            pass
        return True, "已撤销：%s" % _ua
    if _act == "approve_temp" and _mac:
        try:
            _hrs = float(q.get("hours") or 2)
        except Exception:
            _hrs = 2.0
        _hrs = max(0.25, min(72.0, _hrs))
        _v = d["pending"].pop(_mac, None) or {"name": _mac, "ip": ""}
        d["approved"][_mac] = {"name": _v.get("name") or _mac, "ip": _v.get("ip") or "",
                               "ts": int(time.time()), "auto": "temp",
                               "exp": int(time.time() + _hrs * 3600)}
        _wl_save(d)
        _log_event("临时批准", "临时批准 %s（%.1f 小时）" % (_mac, _hrs), mac=_mac)
        try:
            _wl_apply_enforce(read_devices())
        except Exception:
            pass
        return True, "已临时批准 %s（%.1f 小时）" % (_mac, _hrs)
    if _act == "approve_all":
        _n = 0
        for _m2, _v2 in list(d["pending"].items()):
            d["approved"][_m2] = {"name": _v2.get("name") or _m2, "ip": _v2.get("ip") or "",
                                  "ts": int(time.time()), "auto": "bulk"}
            d["pending"].pop(_m2, None)
            _n += 1
        _wl_save(d)
        if _n:
            _log_event("批准", "批量批准 %d 台待批准设备" % _n)
        try:
            _wl_apply_enforce(read_devices())
        except Exception:
            pass
        return True, "已批准 %d 台" % _n
    if _act == "deny_all":
        _n = 0
        _bl = _load_blacklist()
        for _m2 in list(d["pending"].keys()):
            d["pending"].pop(_m2, None)
            _bl[_m2] = {"ts": int(time.time()), "exp": 0}
            _ikuai_wl_block(_m2)
            _n += 1
        _wl_save(d)
        _save_blacklist(_bl)
        _sync_blacklist_to_isc()
        try:
            _wl_apply_enforce(read_devices())
        except Exception:
            pass
        if _n:
            _log_event("封禁", "批量封禁 %d 台待批准设备" % _n)
        return True, "已封禁 %d 台" % _n
    if _act == "add" and _mac:
        d["approved"][_mac] = {"name": d["approved"].get(_mac, {}).get("name") or _mac,
                               "ip": d["approved"].get(_mac, {}).get("ip") or "",
                               "ts": int(time.time()), "auto": "manual"}
        d["pending"].pop(_mac, None)
        _wl_save(d)
        _log_event("批准", "手动添加批准 %s" % _mac, mac=_mac)
        try:
            _wl_apply_enforce(read_devices())
        except Exception:
            pass
        return True, "已批准 " + _mac
    if _act == "approve" and _mac:
        _v = d["pending"].pop(_mac, None) or {"name": _mac, "ip": "", "ts": int(time.time())}
        d["approved"][_mac] = {"name": _v.get("name") or _mac, "ip": _v.get("ip") or "",
                               "ts": int(time.time()), "auto": "manual"}
        d["_last_undo"] = {"action": "approve", "mac": _mac, "entry": dict(_v)}
        _wl_save(d)
        _log_event("批准", "手动批准 %s（%s）" % (d["approved"][_mac]["name"], _mac), mac=_mac)
        return True, "已批准 " + _mac
    if _act == "revoke" and _mac:
        d["approved"].pop(_mac, None)
        _wl_save(d)
        _log_event("撤销", "撤销批准 %s" % _mac, mac=_mac)
        return True, "已撤销批准 " + _mac
    if _act == "deny" and _mac:
        _v = d["pending"].pop(_mac, None) or {"name": _mac, "ip": "", "ts": int(time.time())}
        d["_last_undo"] = {"action": "deny", "mac": _mac, "entry": dict(_v)}
        _wl_save(d)
        try:
            _bl = _load_blacklist()
            _bl[_mac] = {"ts": int(time.time()), "exp": 0}
            _save_blacklist(_bl)
            _sync_blacklist_to_isc()
            _ikuai_wl_block(_mac)
        except Exception:
            pass
        _log_event("封禁", "待批准设备被拒绝并封禁：%s" % _mac, mac=_mac)
        return True, "已封禁 " + _mac
    return False, "未知操作"

def _log_device_events(devs):
    global _online_prev_dirty
    _now = time.time()
    for _x in devs or []:
        _ip = _x.get("ip") or ""
        if not _ip or _x.get("is_self"):
            continue
        _st = _x.get("online_state") or ("online" if _x.get("online") else "offline")
        # 未知状态不产生上线/离线事件，避免三态切换刷屏
        if _st == "unknown":
            _online_pending.pop(_ip, None)
            continue
        _on = (_st == "online")
        _prev = _online_prev.get(_ip)
        # 启动预热：只建立基线，不写事件
        if _now < _EVENT_WARMUP_UNTIL:
            if _prev is None:
                _online_prev[_ip] = _on
                _online_prev_dirty = True
            _online_pending.pop(_ip, None)
            continue
        if _prev is None:
            _online_prev[_ip] = _on
            _online_prev_dirty = True
            _online_pending.pop(_ip, None)
            continue
        if _prev == _on:
            _online_pending.pop(_ip, None)
            continue
        # 状态变化先挂起，稳定 _ONLINE_EVENT_STABLE_SEC 秒才落事件，避免抖动刷屏
        _p = _online_pending.get(_ip)
        if not _p or bool(_p.get("state")) != _on:
            _online_pending[_ip] = {"state": _on, "since": _now}
            continue
        if _now - float(_p.get("since") or _now) < _ONLINE_EVENT_STABLE_SEC:
            continue
        _online_prev[_ip] = _on
        _online_prev_dirty = True
        _online_pending.pop(_ip, None)
        _log_event("上线" if _on else "离线",
                   "%s %s" % (_x.get("name") or _ip, "上线" if _on else "离线"),
                   ip=_ip, mac=_x.get("mac"), name=_x.get("name"))
        _mac = (_x.get("mac") or "").lower()
        _nl = _get_new_logged()
        if _x.get("is_new") and _mac and _mac not in _nl:
            _nl.add(_mac)
            _save_new_logged()
            _log_event("新设备", "新设备接入：%s（%s）" % (_x.get("name") or _mac, _ip),
                       ip=_ip, mac=_mac, name=_x.get("name"))
    if _online_prev_dirty:
        _save_online_prev()


_FW_FILE = "/etc/netdash/firewall-ports.json"
_fw_sig = None
_fw_last_check = 0.0


def _fw_load():
    try:
        with open(_FW_FILE, "r", encoding="utf-8") as _f:
            _d = json.load(_f)
        return _d if isinstance(_d, list) else []
    except Exception:
        return []


def _fw_save(_d):
    try:
        _tmp = _FW_FILE + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as _f:
            json.dump(_d, _f, ensure_ascii=False, indent=1)
        os.replace(_tmp, _FW_FILE)
        return True
    except Exception:
        return False


def _fw_apply(force=False):
    global _fw_sig, _fw_last_check
    if not force and _fw_sig is not None and (time.time() - _fw_last_check) < 60:
        return
    _rules = _fw_load()
    if not run("nft list table ip ipv4_security 2>/dev/null", 3).strip():
        return
    _fw_last_check = time.time()
    _need = force
    _input_txt = run("nft list chain ip ipv4_security input 2>/dev/null", 3)
    if not run("nft list chain ip ipv4_security netdash_block 2>/dev/null", 3).strip():
        run("nft add chain ip ipv4_security netdash_block 2>/dev/null", 3)
        _need = True
    if "jump netdash_block" not in _input_txt:
        # 封锁链必须在所有放行规则之前
        run("nft insert rule ip ipv4_security input jump netdash_block 2>/dev/null", 3)
        _need = True
    if not run("nft list chain ip ipv4_security netdash_allow 2>/dev/null", 3).strip():
        run("nft add chain ip ipv4_security netdash_allow 2>/dev/null", 3)
        _need = True
    if "jump netdash_allow" not in _input_txt:
        run("nft add rule ip ipv4_security input jump netdash_allow 2>/dev/null", 3)
        _need = True
    _sig = json.dumps(_rules, sort_keys=True)
    if not _need and _sig == _fw_sig:
        return
    run("nft flush chain ip ipv4_security netdash_block 2>/dev/null", 3)
    run("nft flush chain ip ipv4_security netdash_allow 2>/dev/null", 3)
    for _r in _rules:
        if not _r.get("enabled", True):
            continue
        _proto = (_r.get("proto") or "tcp").lower()
        if _proto not in ("tcp", "udp", "tcpudp"):
            continue
        try:
            _port = int(_r.get("port") or 0)
        except Exception:
            continue
        if not (1 <= _port <= 65535):
            continue
        _src = (_r.get("source") or "lan").lower()
        _saddr = ""
        if _src == "lan":
            _saddr = "ip saddr 192.168.1.0/24 "
        elif _src not in ("any", "all") and _src.count(".") == 3:
            _saddr = "ip saddr " + _src + " "
        _act = (_r.get("action") or "allow").lower()
        if _act not in ("allow", "deny"):
            _act = "allow"
        _chain = "netdash_block" if _act == "deny" else "netdash_allow"
        _verdict = "drop" if _act == "deny" else "accept"
        _protos = ["tcp", "udp"] if _proto == "tcpudp" else [_proto]
        for _p in _protos:
            run("nft add rule ip ipv4_security %s %smeta l4proto %s %s dport %d %s 2>/dev/null"
                % (_chain, _saddr, _p, _p, _port, _verdict), 3)
    _fw_sig = _sig


def _fw_query():
    """读取 ipv4_security 当前 accept 端口（含静态规则），供面板查询。"""
    _out = []
    try:
        _txt = run("nft list table ip ipv4_security 2>/dev/null", 5)
        import re as _re3
        for _line in _txt.splitlines():
            if "accept" not in _line or "dport" not in _line:
                continue
            _m = _re3.search(r"(tcp|udp)\s+dport\s+(\{[^}]+\}|[0-9]+(?:-[0-9]+)?)", _line)
            if not _m:
                continue
            _s = _re3.search(r"ip\s+saddr\s+(\S+)", _line)
            _src = _s.group(1) if _s else "any"
            _out.append({"proto": _m.group(1), "ports": _m.group(2).strip(),
                         "source": _src})
    except Exception:
        pass
    return _out


_PF_FILE = "/etc/netdash/portforwards.json"
_pf_sig = None
_pf_last_check = 0.0


def _pf_load():
    try:
        with open(_PF_FILE, "r", encoding="utf-8") as _f:
            _d = json.load(_f)
        return _d if isinstance(_d, list) else []
    except Exception:
        return []


def _pf_save(_d):
    try:
        _tmp = _PF_FILE + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as _f:
            json.dump(_d, _f, ensure_ascii=False, indent=1)
        os.replace(_tmp, _PF_FILE)
        return True
    except Exception:
        return False


def _pf_apply(force=False):
    global _pf_sig, _pf_last_check
    if not force and _pf_sig is not None and (time.time() - _pf_last_check) < 60:
        return
    _pf_last_check = time.time()
    _rules = _pf_load()
    try:
        _wan = (_data.get("ppp_ip") or "").strip()
    except Exception:
        _wan = ""
    if not _wan:
        _ww = run("ip -4 addr show ppp0 2>/dev/null | grep -oE 'inet [0-9.]+' | head -1", 3)
        _wan = _ww.replace("inet ", "").strip() if _ww else ""
    _sig = json.dumps({"rules": _rules, "wan": _wan}, sort_keys=True)
    if not force and _sig == _pf_sig:
        return
    try:
        if not run("nft list table ip netdash_pf 2>/dev/null", 3).strip():
            run("nft add table ip netdash_pf 2>/dev/null", 3)
        if not run("nft list chain ip netdash_pf prerouting 2>/dev/null", 3).strip():
            run("nft add chain ip netdash_pf prerouting '{ type nat hook prerouting priority dstnat; policy accept; }' 2>/dev/null", 3)
        if not run("nft list chain ip netdash_pf postrouting 2>/dev/null", 3).strip():
            run("nft add chain ip netdash_pf postrouting '{ type nat hook postrouting priority srcnat; policy accept; }' 2>/dev/null", 3)
        run("nft flush chain ip netdash_pf prerouting 2>/dev/null", 3)
        run("nft flush chain ip netdash_pf postrouting 2>/dev/null", 3)
        # LAN 访问内网目标时，DNAT 后做 SNAT，避免回包不对称 / hairpin 失效
        run("nft add rule ip netdash_pf postrouting ip saddr 192.168.1.0/24 ct status dnat oifname \"ens17\" masquerade 2>/dev/null", 3)

        def _add_rule(_iface, _daddr, _proto, _ext, _ip, _intp):
            if _daddr:
                _match = 'iifname "%s" ip daddr %s' % (_iface, _daddr)
            else:
                _match = 'iifname "%s"' % _iface
            run("nft add rule ip netdash_pf prerouting %s meta l4proto %s %s dport %d dnat to %s:%d 2>/dev/null"
                % (_match, _proto, _proto, _ext, _ip, _intp), 4)

        for _r in _rules:
            if not _r.get("enabled", True):
                continue
            _proto = (_r.get("proto") or "tcp").lower()
            _scope = (_r.get("scope") or "both").lower()
            if _proto not in ("tcp", "udp", "tcpudp"):
                continue
            _protos = ["tcp", "udp"] if _proto == "tcpudp" else [_proto]
            try:
                _ext = int(_r.get("ext") or 0)
                _intp = int(_r.get("int") or 0)
                _ip = str(_r.get("ip") or "")
            except Exception:
                continue
            if not (1 <= _ext <= 65535 and 1 <= _intp <= 65535):
                continue
            if not _ip.startswith("192.168.1."):
                continue
            for _proto_one in _protos:
                if _scope in ("both", "wan"):
                    _add_rule("ppp0", "", _proto_one, _ext, _ip, _intp)
                    if _wan:
                        _add_rule("ens17", _wan, _proto_one, _ext, _ip, _intp)
                if _scope in ("both", "lan"):
                    _add_rule("ens17", "{ 192.168.1.5, 192.168.1.46 }", _proto_one, _ext, _ip, _intp)
        _pf_sig = _sig
    except Exception:
        pass


_POLICY_FILE = "/etc/netdash/policies.json"
_policy_sig = None
_policy_tc_ips = set()
_policy_audit_ts = 0.0


def _policy_defaults():
    return {"internet": True, "schedule_enabled": False, "start": "22:00",
            "end": "07:00", "lan_only": False, "wan_only": False, "isolate": False,
            "rate_up": 0, "rate_down": 0,
            "periods": []}


def _policy_hhmm(_v, _default):
    try:
        _p = str(_v or "").strip().split(":")
        _h = max(0, min(23, int(_p[0])))
        _m = max(0, min(59, int(_p[1] if len(_p) > 1 else 0)))
        return "%02d:%02d" % (_h, _m)
    except Exception:
        return _default


def _policy_days(_v):
    """0=周一 .. 6=周日；空/缺省=每天。"""
    if not isinstance(_v, list) or not _v:
        return [0, 1, 2, 3, 4, 5, 6]
    _out = []
    for _d in _v:
        try:
            _n = int(_d)
        except Exception:
            continue
        if 0 <= _n <= 6 and _n not in _out:
            _out.append(_n)
    return sorted(_out) if _out else [0, 1, 2, 3, 4, 5, 6]


def _policy_periods(_p):
    """返回规范化的分时段列表；兼容旧版单个 schedule_enabled/start/end。"""
    _raw = _p.get("periods")
    if isinstance(_raw, list) and _raw:
        _out = []
        for _x in _raw:
            if not isinstance(_x, dict):
                continue
            _act = str(_x.get("action") or "block").lower()
            if _act not in ("block", "limit"):
                _act = "block"
            _out.append({
                "start": _policy_hhmm(_x.get("start"), "22:00"),
                "end": _policy_hhmm(_x.get("end"), "07:00"),
                "action": _act,
                "rate_up": max(0, min(1000000, int(_x.get("rate_up") or 0))),
                "rate_down": max(0, min(1000000, int(_x.get("rate_down") or 0))),
                "days": _policy_days(_x.get("days")),
                "enabled": bool(_x.get("enabled", True)),
            })
        return _out
    if _p.get("schedule_enabled"):
        return [{"start": _policy_hhmm(_p.get("start"), "22:00"),
                 "end": _policy_hhmm(_p.get("end"), "07:00"),
                 "action": "block", "rate_up": 0, "rate_down": 0,
                 "days": [0, 1, 2, 3, 4, 5, 6], "enabled": True}]
    return []


def _policy_in_window(_start, _end, _now, _days=None, _weekday=None):
    try:
        _sh, _sm = [int(x) for x in _start.split(":")[:2]]
        _eh, _em = [int(x) for x in _end.split(":")[:2]]
        _s = _sh * 60 + _sm
        _e = _eh * 60 + _em
        if _s <= _e:
            if _days and _weekday is not None and _weekday not in _days:
                return False
            return _s <= _now < _e
        # 跨午夜：按“开始日”判断；凌晨 00:00-end 属于前一天
        if _now >= _s:
            if _days and _weekday is not None and _weekday not in _days:
                return False
            return True
        if _now < _e:
            if _days and _weekday is not None and ((_weekday - 1) % 7) not in _days:
                return False
            return True
        return False
    except Exception:
        return False


def _policy_rates(_p):
    """基础限速 + 当前生效的 limit 时段；后出现的时段覆盖前面的。"""
    try:
        _up = max(0, int(_p.get("rate_up") or 0))
        _dn = max(0, int(_p.get("rate_down") or 0))
    except Exception:
        _up = _dn = 0
    try:
        from datetime import datetime as _dt
        from zoneinfo import ZoneInfo as _zi
        _now = _dt.now(_zi("Asia/Shanghai"))
        _n = _now.hour * 60 + _now.minute
        _wd = _now.weekday()
        for _x in _policy_periods(_p):
            if not _x.get("enabled", True) or _x.get("action") != "limit":
                continue
            if _policy_in_window(_x["start"], _x["end"], _n, _x.get("days"), _wd):
                _up = int(_x.get("rate_up") or 0)
                _dn = int(_x.get("rate_down") or 0)
    except Exception:
        pass
    return _up, _dn


_policy_cache = {"mtime": None, "data": {}}


def _policy_load():
    try:
        _mt = os.stat(_POLICY_FILE).st_mtime
        if _policy_cache["mtime"] == _mt:
            return _policy_cache["data"]
        with open(_POLICY_FILE, "r", encoding="utf-8") as _f:
            _d = json.load(_f)
        _d = _d if isinstance(_d, dict) else {}
        _policy_cache["mtime"] = _mt
        _policy_cache["data"] = _d
        return _d
    except Exception:
        return {}


def _policy_save(_d):
    try:
        _tmp = _POLICY_FILE + ".tmp"
        with open(_tmp, "w", encoding="utf-8") as _f:
            json.dump(_d, _f, ensure_ascii=False, indent=1)
        os.replace(_tmp, _POLICY_FILE)
        _policy_cache["mtime"] = None
        _policy_cache["data"] = {}
        return True
    except Exception:
        return False


def _policy_blocked(_p):
    if not isinstance(_p, dict):
        return False
    if not _p.get("internet", True):
        return True
    if _p.get("lan_only"):
        return True
    if _p.get("isolate"):
        return True
    try:
        from datetime import datetime as _dt
        from zoneinfo import ZoneInfo as _zi
        _now = _dt.now(_zi("Asia/Shanghai"))
        _n = _now.hour * 60 + _now.minute
        _wd = _now.weekday()
        for _x in _policy_periods(_p):
            if _x.get("enabled", True) and _x.get("action") == "block" and _policy_in_window(_x["start"], _x["end"], _n, _x.get("days"), _wd):
                return True
    except Exception:
        pass
    return False


def _policy_apply_nft(_pols):
    try:
        if not run("nft list table inet netdash_policy 2>/dev/null", 3).strip():
            run("nft add table inet netdash_policy 2>/dev/null", 3)
            run("nft add set inet netdash_policy lanonly_mac '{ type ether_addr; }' 2>/dev/null", 3)
            run("nft add set inet netdash_policy wanonly_mac '{ type ether_addr; }' 2>/dev/null", 3)
            run("nft add chain inet netdash_policy forward '{ type filter hook forward priority -4; policy accept; }' 2>/dev/null", 3)
            run("nft add rule inet netdash_policy forward ether saddr @lanonly_mac ip daddr != 192.168.1.0/24 drop 2>/dev/null", 3)
            run("nft add rule inet netdash_policy forward ether saddr @lanonly_mac ip6 daddr != fe80::/10 drop 2>/dev/null", 3)
            run("nft add rule inet netdash_policy forward ether saddr @wanonly_mac ip daddr 192.168.1.0/24 drop 2>/dev/null", 3)
            run("nft add rule inet netdash_policy forward ether daddr @wanonly_mac ip saddr 192.168.1.0/24 drop 2>/dev/null", 3)
        else:
            _ptxt = run("nft list table inet netdash_policy 2>/dev/null", 3)
            if "wanonly_mac" not in _ptxt:
                run("nft add set inet netdash_policy wanonly_mac '{ type ether_addr; }' 2>/dev/null", 3)
                run("nft add rule inet netdash_policy forward ether saddr @wanonly_mac ip daddr 192.168.1.0/24 drop 2>/dev/null", 3)
                run("nft add rule inet netdash_policy forward ether daddr @wanonly_mac ip saddr 192.168.1.0/24 drop 2>/dev/null", 3)
        run("nft flush set inet netdash_policy lanonly_mac 2>/dev/null", 3)
        run("nft flush set inet netdash_policy wanonly_mac 2>/dev/null", 3)
        for _ip, _p in _pols.items():
            _mac = (_p.get("mac") or "").lower()
            if _mac and (_p.get("wan_only") or _p.get("isolate")):
                run("nft add element inet netdash_policy wanonly_mac { %s } 2>/dev/null" % _mac, 3)
            if _mac and _policy_blocked(_p):
                run("nft add element inet netdash_policy lanonly_mac { %s } 2>/dev/null" % _mac, 3)
    except Exception:
        pass


def _policy_tc_apply(_ip, _p):
    iface = "ens17"
    try:
        run("tc qdisc add dev %s clsact 2>/dev/null" % iface, 3)
        _up, _dn = _policy_rates(_p)
        # 按 100ms 令牌桶估算 burst；低速率至少 4k，避免 256k 造成大突发
        _burst = max(4, min(64, int(max(_up, _dn) * 1000 / 8 / 10 / 1024)))
        if _up > 0:
            run("tc filter add dev %s ingress protocol ip flower src_ip %s action police rate %dkbit burst %dk drop 2>/dev/null" % (iface, _ip, _up, _burst), 4)
        if _dn > 0:
            run("tc filter add dev %s egress protocol ip flower dst_ip %s action police rate %dkbit burst %dk drop 2>/dev/null" % (iface, _ip, _dn, _burst), 4)
        return _up > 0 or _dn > 0
    except Exception:
        return False


def _policy_tc_egress_block(_pols):
    """被断网/仅局域网的设备：在 ens17 egress 丢弃发往设备的互联网回包。
    允许路由器自身（.5）及 DHCP/DNS/NTP/ICMPv6/RA 等基础服务通过。
    honk 代理/直连回包都经过 ens17 egress，可覆盖走 dae0 绕开 nft forward 的流量。
    """
    try:
        run("tc qdisc add dev ens17 clsact 2>/dev/null", 3)
        for _ip, _p in _pols.items():
            _mac = (_p.get("mac") or "").lower()
            if not _mac or not _policy_blocked(_p):
                continue
            # IPv4: 路由器自身来源全部放行（DNS/DHCP/NTP/管理）
            run("tc filter add dev ens17 egress pref 1 protocol ip flower dst_mac %s src_ip 192.168.1.5 action pass 2>/dev/null" % _mac, 3)
            # IPv6/基础服务：DNS/DHCP/NTP/ICMPv6/RA
            for _proto, _expr in (
                    ("ip", "ip_proto udp src_port 53"), ("ip", "ip_proto tcp src_port 53"),
                    ("ip", "ip_proto udp src_port 67"), ("ip", "ip_proto udp src_port 123"),
                    ("ipv6", "ip_proto udp src_port 53"), ("ipv6", "ip_proto tcp src_port 53"),
                    ("ipv6", "ip_proto udp src_port 547"), ("ipv6", "ip_proto udp src_port 123"),
                    ("ipv6", "ip_proto 58")):
                run("tc filter add dev ens17 egress pref 1 protocol %s flower dst_mac %s %s action pass 2>/dev/null" % (_proto, _mac, _expr), 3)
            # 其余发往该设备的流量（互联网回包、代理回包）丢弃
            run("tc filter add dev ens17 egress pref 2 protocol all flower dst_mac %s action drop 2>/dev/null" % _mac, 3)
    except Exception:
        pass


def _policy_apply_all(force=False):
    global _policy_sig, _policy_tc_ips, _policy_audit_ts
    _pols = _policy_load()
    _sig = json.dumps({k: [bool(_policy_blocked(v)), *_policy_rates(v), (v.get("mac") or "").lower()]
                       for k, v in _pols.items()}, sort_keys=True)
    if not force and _sig == _policy_sig:
        # 每 60s 对账一次，防止外部/历史残留 filter 叠加
        if time.time() - _policy_audit_ts < 60:
            return
        _policy_audit_ts = time.time()
        try:
            import re as _re_tc
            _exp_in = sorted([ip for ip, p in _pols.items() if int(_policy_rates(p)[0] or 0) > 0])
            _exp_eg = sorted([ip for ip, p in _pols.items() if int(_policy_rates(p)[1] or 0) > 0])
            _act_in = sorted(_re_tc.findall(r"src_ip\s+([0-9.]+)",
                run("tc filter show dev ens17 ingress 2>/dev/null", 3)))
            _act_eg = sorted(_re_tc.findall(r"dst_ip\s+([0-9.]+)",
                run("tc filter show dev ens17 egress 2>/dev/null", 3)))
            if _act_in == _exp_in and _act_eg == _exp_eg:
                return
        except Exception:
            return
        # 对账不一致，继续走下面的全量重建
    # 先清掉所有策略 tc filter，避免历史重复 filter 叠加
    try:
        run("tc filter del dev ens17 ingress 2>/dev/null", 3)
        run("tc filter del dev ens17 egress 2>/dev/null", 3)
    except Exception:
        pass
    _policy_apply_nft(_pols)
    _new_ips = set()
    for _ip, _p in _pols.items():
        if _policy_tc_apply(_ip, _p):
            _new_ips.add(_ip)
    for _old in (_policy_tc_ips - _new_ips):
        run("tc filter del dev ens17 ingress protocol ip flower src_ip %s 2>/dev/null" % _old, 3)
        run("tc filter del dev ens17 egress protocol ip flower dst_ip %s 2>/dev/null" % _old, 3)
    _policy_tc_ips = _new_ips
    _policy_tc_egress_block(_pols)
    _policy_sig = _sig


def _build_healthcheck():
    """基于当前缓存 + 轻量实时探测做一键体检，不扫全网。"""
    with _lock:
        d = dict(_data)
        ex = dict(_extras)
    items = []

    def add(name, ok, detail, level=None):
        items.append({"name": name, "ok": bool(ok),
                      "level": level or ("ok" if ok else "bad"),
                      "detail": detail or ""})

    ppp = d.get("ppp_ip") or ""
    if not ppp:
        _pp = run("ip -4 addr show ppp0 2>/dev/null | grep -oE 'inet [0-9.]+' | head -1", 3)
        ppp = _pp.replace("inet ", "").strip() if _pp else ""
    add("PPPoE 外网", bool(ppp), ppp or "未获取到公网 IP")

    try:
        gw = float(ex.get("lat_gw") or -1)
    except Exception:
        gw = -1.0
    if gw < 0:
        gw = _ping_ms("192.168.1.2")
    add("网关连通", gw >= 0, ("%sms" % gw) if gw >= 0 else "ping 超时", "ok" if gw >= 0 else "warn")

    try:
        dcn = float(ex.get("dns_cn") or -1)
    except Exception:
        dcn = -1.0
    if dcn < 0:
        dcn = _dns_ms("www.baidu.com")
    try:
        dfr = float(ex.get("dns_foreign") or -1)
    except Exception:
        dfr = -1.0
    if dfr < 0:
        dfr = _dns_ms("www.google.com")
    add("DNS 国内解析", dcn >= 0, ("%sms" % dcn) if dcn >= 0 else "失败", "ok" if dcn >= 0 else "bad")
    add("DNS 国外解析", dfr >= 0, ("%sms" % dfr) if dfr >= 0 else "失败", "ok" if dfr >= 0 else "warn")

    dhcp = d.get("dhcp_active") or ""
    if not dhcp:
        dhcp = run("systemctl is-active kea-dhcp4-server 2>/dev/null", 3)
    add("DHCP 服务", dhcp == "active", dhcp or "未知", "ok" if dhcp == "active" else "bad")

    ntp_ok = bool(ex.get("ntp_ok"))
    ntp_off = ex.get("ntp_offset") or ""
    if not ntp_ok or not ntp_off:
        tout = run("timedatectl 2>/dev/null", 3)
        ntp_ok = "synchronized: yes" in (tout or "")
        ct = run("/usr/bin/chronyc tracking 2>/dev/null", 5)
        m = re.search(r"Last offset\s*:\s*([+\-0-9.]+)", ct or "")
        if not m:
            m = re.search(r"System time\s*:\s*([+\-0-9.]+)", ct or "")
        ntp_off = (m.group(1) + "s") if m else ntp_off
    add("NTP 同步", ntp_ok, ("已同步 " + ntp_off) if ntp_ok else "未同步",
        "ok" if ntp_ok else "bad")

    ncl = ex.get("ntp_clients") or []
    if not ncl:
        try:
            for _nl in run("/usr/bin/chronyc clients 2>/dev/null", 6).splitlines()[2:]:
                _np = _nl.split()
                if len(_np) >= 6:
                    try:
                        ncl.append({"host": _np[0], "ntp": int(_np[1])})
                    except Exception:
                        pass
        except Exception:
            pass
    add("NTP 授时", bool(ncl), ("%d 个客户端" % len(ncl)) if ncl else "暂无客户端",
        "ok" if ncl else "warn")

    conf = ex.get("ip_conflicts") or []
    add("IP 冲突", not conf, ("无" if not conf else ("%d 个冲突" % len(conf))),
        "ok" if not conf else "bad")

    mss = bool(ex.get("mss_rule_ok")) and not (ex.get("mss_alert") or "")
    if not mss:
        mout = run("nft list ruleset 2>/dev/null | grep -ci 'maxseg'", 3)
        mss = bool(mout and int(mout) > 0)
    mss_detail = ex.get("mss_alert") or ("规则正常" if mss else "规则缺失")
    add("MSS / MTU", mss, mss_detail, "ok" if mss else "warn")

    try:
        loss = float(ex.get("loss") or 0)
        jit = float(ex.get("jitter") or -1)
    except Exception:
        loss, jit = 0.0, -1.0
    if jit < 0:
        jit, loss = _ping_quality("223.5.5.5")
    netok = loss <= 2 and jit >= 0
    add("丢包 / 抖动", netok,
        ("丢包 %.1f%% / 抖动 %sms" % (loss, jit)) if jit >= 0 else "无探测数据",
        "ok" if netok else "warn")

    svc = {x.get("name"): x.get("state") for x in (d.get("services") or [])}
    if not svc:
        svc = {}
        for _n in ("ipv4-firewall", "ipv6-firewall", "honk"):
            svc[_n] = run("systemctl is-active %s 2>/dev/null" % _n, 3)
    fw = svc.get("ipv4-firewall") == "active" and svc.get("ipv6-firewall") == "active"
    add("防火墙", fw, "IPv4/IPv6 均运行" if fw else "有防火墙未运行", "ok" if fw else "bad")
    honk = svc.get("honk") == "active"
    add("honk 分流", honk, "运行中" if honk else "未运行", "ok" if honk else "warn")

    try:
        dpct = float(ex.get("disk_pct") or 0)
    except Exception:
        dpct = 0.0
    if dpct <= 0:
        try:
            import shutil as _sh
            _u = _sh.disk_usage("/")
            dpct = round(_u.used * 100.0 / _u.total, 1)
        except Exception:
            dpct = 0.0
    add("磁盘 / inode", dpct < 85, "磁盘 %s%% / inode %s%%" % (dpct, ex.get("inode_pct") or 0),
        "ok" if dpct < 85 else "warn")

    _bad = sum(1 for x in items if x["level"] == "bad")
    _warn = sum(1 for x in items if x["level"] == "warn")
    return {"ts": int(time.time()), "items": items,
            "ok": _bad == 0 and _warn == 0, "bad": _bad, "warn": _warn,
            "summary": ("全部正常" if (_bad == 0 and _warn == 0)
                        else ("%d 项异常 / %d 项警告" % (_bad, _warn)))}


def read_devices():
    """合并 静态设备 + dhcp-host 绑定 + dnsmasq 租约 + ARP，返回设备列表"""
    static_map = {
        # 示例：按你的网络修改 IP / 名称 / 类型
        "192.168.1.2": ("主路由", "静态"),
        "192.168.1.3": ("PVE 宿主机", "静态"),
        "192.168.1.5": ("网关虚拟机(honk)", "静态"),
        "192.168.1.46": ("网关虚拟机管理口", "静态"),
        "192.168.1.10": ("Home Assistant", "静态"),
        "192.168.1.53": ("服务机", "静态"),
        "192.168.1.60": ("Frigate", "静态"),
        "192.168.1.63": ("摄像头 1", "静态"),
        "192.168.1.64": ("摄像头 2", "静态"),
        "192.168.1.65": ("摄像头 3", "静态"),
        "192.168.1.21": ("ESP32 1", "静态"),
        "192.168.1.22": ("ESP32 2", "静态"),
        "192.168.1.101": ("手机 1", "固定"),
        "192.168.1.102": ("电脑 1", "固定"),
    }
    hosts = {}
    try:
        _fmx, _ = _dhcp_fixed()
        for _mx, _ipx in _fmx.items():
            hosts[_ipx] = {"name": "", "mac": _mx}
    except Exception:
        pass
    # ── DHCP 租约（Kea/isc 统一）──
    leases = {}
    try:
        for _L in _dhcp_leases():
            leases[_L.get("ip")] = {"name": _L.get("name") or "", "mac": (_L.get("mac") or "").lower(),
                                    "state": "active"}
    except Exception:
        pass
    arp = {}
    arp_state = {}
    _arp_rank = {"REACHABLE": 4, "DELAY": 3, "PROBE": 3,
                 "STALE": 1, "PERMANENT": 0, "FAILED": 0, "INCOMPLETE": 0}
    try:
        for _l in run("ip neigh show 2>/dev/null", 2).split("\n"):
            _parts = _l.split()
            if len(_parts) >= 5 and "lladdr" in _parts:
                _ip, _mac, _st = _parts[0], _parts[4], (_parts[-1] or "").upper()
                _old = arp_state.get(_ip, "")
                if _ip not in arp or _arp_rank.get(_st, 0) > _arp_rank.get(_old, 0):
                    arp[_ip] = _mac
                    arp_state[_ip] = _st
    except Exception:
        pass
    # ── IPv6 邻居表（MAC → IPv6）──
    ipv6_map = {}
    try:
        for _l in run("ip -6 neigh show 2>/dev/null", 2).split("\n"):
            _parts = _l.split()
            if len(_parts) >= 5 and "lladdr" in _parts:
                _mac = _parts[4].lower()
                _v6 = _parts[0]
                if _mac not in ipv6_map:
                    ipv6_map[_mac] = _v6
                elif not _v6.startswith("fe80") and ipv6_map[_mac].startswith("fe80"):
                    ipv6_map[_mac] = _v6
    except Exception:
        pass
    # IPv6 邻居状态
    v6state = {}
    try:
        for _l in run("ip -6 neigh show 2>/dev/null", 2).splitlines():
            _p = _l.split()
            if _p:
                _st = _p[-1] if _p[-1] in ("REACHABLE", "STALE", "DELAY", "PROBE", "FAILED", "INCOMPLETE") else ""
                if _st:
                    v6state[_p[0].lower()] = _st
    except Exception:
        pass


    # ── 用户自定义配置（devices.json，面板上编辑的）──
    user_cfg = {}
    try:
        _raw = rd("/etc/netdash/devices.json", "")
        if _raw.strip():
            _j = json.loads(_raw)
            if isinstance(_j, dict):
                user_cfg = _j
    except Exception:
        pass

    # ── 本机 IP（router 自己）──
    LOCAL_IPS = {"192.168.1.5", "192.168.1.46"}

    # ── MAC OUI 厂商映射（新设备名推断用）──
    OUI_VENDORS = {
        "5c:01:3b": "ESP32",
        "08:9b:4b": "爱快",
        "08:9e:4b": "爱快",
        "80:ae:54": "TP-LINK",
        "10:63:4b": "水星",
        "44:35:d3": "美的",
        "9c:c1:2d": "美的",
        "54:b8:74": "美的",
        "84:e6:57": "Sony",
        "24:d3:37": "小米",
        "6c:94:66": "Intel",
        "dc:32:62": "沁恒",
        "a0:02:4a": "Modbus",
        "bc:24:11": "虚拟机",
        "00:d0:b4": "PVE",
        "ac:17:94": "电视",
        "e8:4a:54": "设备",
        "b8:88:80": "小米",
        "70:c9:32": "设备",
        "4c:24:ce": "设备",
        "68:e4:78": "设备",
        "58:ea:1f": "设备",
        "8c:3f:44": "设备",
        "f8:2a:53": "设备",
        "6e:82:0d": "设备",
        "ac:82:26": "设备",
        "24:9e:7d": "设备",
        "c4:93:bb": "设备",
        "2c:19:5c": "设备",
        "14:c1:9f": "设备",
        "ac:a7:04": "设备",
        "00:04:5f": "设备",
        "3c:2a:f4": "设备",
        "08:9e:4b": "爱快",
    }
    _scan = dict(_arp_scan_cache or {})
    for _sip, _smac in _scan.items():
        if _sip not in arp:
            arp[_sip] = _smac
    all_ips = set(static_map) | set(hosts) | set(leases) | set(arp) | set(user_cfg) | set(_scan)
    devices = []
    for ip in all_ips:
        if not ip.startswith("192.168.1."):
            continue
        name = ""; mac = ""; dtype = ""; bind = ""
        # 类型判断：以实际为准（按 MAC 匹配 isc host）
        if ip in static_map:
            name = static_map[ip][0]
        if ip in hosts:
            name = name or hosts[ip]["name"]
            mac = mac or hosts[ip]["mac"]
            bind = "dhcp-host"
        if ip in leases:
            name = name or leases[ip]["name"]
            mac = mac or leases[ip]["mac"]
        # 按 MAC 判断固定（isc host 的 MAC 集合）
        _host_macs = set(v["mac"].lower() for v in hosts.values() if v.get("mac"))
        if mac and mac.lower() in _host_macs:
            dtype = "固定"
        elif ip in leases:
            dtype = "动态"
        else:
            dtype = "静态" if ip in static_map else "未知"
            bind = bind or "lease"
        if ip in arp and not mac:
            mac = arp[ip]
        src = "扫描" if ip in _scan else ("ARP" if ip in arp else "")
        if ip in static_map:
            src = "映射"
        elif ip in hosts:
            src = "dhcp-host"
        elif ip in leases:
            src = "lease"
        if ip in arp and src == "":
            src = "ARP"
        # ── 用户覆盖（名称/类型/ARP 绑定）──
        arp_bind = False
        if ip in user_cfg:
            _u = user_cfg[ip]
            if isinstance(_u, dict):
                if _u.get("name"):
                    name = str(_u["name"])
                    src = src + "+编辑"
                if _u.get("type"):
                    dtype = str(_u["type"])
                arp_bind = bool(_u.get("arp_bind"))
        # ── 新设备名推断（static_map/hosts/leases/user_cfg 都没名字时）──
        if not name and mac and mac != "-":
            _oui = mac[:8].lower()
            _vendor = OUI_VENDORS.get(_oui, "")
            if _vendor:
                name = _vendor + "-" + mac[-5:].replace(":", "").upper()[:4]
            else:
                name = "设备-" + ip.split(".")[-1]
        ipv6 = ipv6_map.get((mac or "").lower(), "")
        # ── mDNS / DHCP 主机名增强（只覆盖自动生成的名字）──
        _md = _mdns_hosts.get(ip) or {}
        _mdns_name = _md.get("name") or ""
        _mdns_services = list(_md.get("services") or [])
        _auto_name = (not name) or bool(re.match(r"^(设备[-_]|WiFi设备|虚拟机[-_]|dev-\d+|ESP32-|sun-pane|设备-高活跃)", name))
        if _mdns_name and _auto_name:
            name = _mdns_name
            src = (src + "+mdns") if "mdns" not in src else src
        _iku_name = ""
        try:
            _iku_name = str((_fetch_ikuai_online().get(ip) or {}).get("termname") or "").strip()
        except Exception:
            _iku_name = ""
        if _iku_name and _auto_name and not _mdns_name:
            name = _iku_name
            _auto_name = False
        _fp_host = ((_dhcp_fp.get((mac or "").lower()) or {}).get("hostname") or "").strip()
        if _fp_host and _auto_name and not _mdns_name and not _iku_name:
            name = _fp_host
            _auto_name = False
        # ── 在线判断：ping 通 > ARP 有 > 离线 ──
        _iku = _fetch_ikuai_online()
        _is_ikuai = ip in _iku
        _is_ping = ip in _online_cache
        _is_scan = ip in _scan and (time.time() - _arp_scan_ts) < 180
        _neigh_rec = _neigh_seen.get(ip)
        _is_neigh = bool(_neigh_rec and (time.time() - _neigh_rec[0]) < NEIGH_ONLINE_TTL)
        try:
            _is_dns = ip in _dns_evidence()
        except Exception:
            _is_dns = False
        _is_passive = ip in _passive_cache
        _arp_st = (arp_state.get(ip) or "").upper()
        # 静态 ARP（PERMANENT）= 地址绑定，不代表设备在线；只认近期活跃邻居状态
        _is_arp = ip in arp and _arp_st in ("REACHABLE", "DELAY", "PROBE")
        _is_self = ip in LOCAL_IPS
        _blk = _is_blacklisted(mac) if (mac and mac != "-") else False
        _traffic = _fetch_traffic().get(ip) or {}
        _has_traffic = (_traffic.get("up_rate") or 0) > 0 or (_traffic.get("down_rate") or 0) > 0
        _nowts = time.time()
        _detected = None
        if _is_self:
            _detected = "self"
        elif _is_ikuai:
            _detected = "ikuai"
        elif _is_ping:
            _detected = "ping"
        elif _is_neigh:
            _detected = "neigh"
        elif _is_dns:
            _detected = "dns"
        elif _is_passive:
            _detected = "passive"
        elif _is_scan:
            _detected = "scan"
        elif _is_arp or _has_traffic:
            _detected = "arp" if _is_arp else "traffic"
        if _detected:
            _last_seen[ip] = (_nowts, _detected)
            _online_src = _detected
        else:
            _ls = _last_seen.get(ip)
            if _ls and (_nowts - float(_ls[0])) < 180:
                _online_src = "recent"       # 5 分钟内任何来源见过 → 仍算在线
            else:
                _online_src = "offline"
        try:
            _pols = _policy_load()
        except Exception:
            _pols = {}
        # 静态 ARP/旧 last_seen 不能单独证明在线
        if _arp_st == "PERMANENT" and not (_is_self or _is_ikuai or _is_ping or _is_scan or _has_traffic):
            _detected = None
            _online_src = "offline"
            try:
                _last_seen.pop(ip, None)
            except Exception:
                pass
        # 已封禁设备强制离线，避免静态 ARP/旧 last_seen 让它一直显示在线
        if _blk:
            _detected = None
            _online_src = "blocked"
            try:
                _last_seen.pop(ip, None)
            except Exception:
                pass
        # ── 三态：online / offline / unknown ──
        _strong_online = bool(_is_ping or _is_self or _is_ikuai or _is_neigh or _is_dns or _is_passive or _is_scan or
                              (_is_arp and _arp_st in ("REACHABLE", "DELAY", "PROBE")) or
                              _has_traffic)
        _weak_online = bool(_is_ping or _online_src == "recent" or
                            _arp_st == "PERMANENT" or arp_bind)
        if _blk:
            _online_state = "offline"
            _state_cache[ip] = {"state": "offline", "since": _nowts, "last_strong": 0.0}
        elif _strong_online:
            _online_state = _smooth_online_state(ip, "online")
        elif _weak_online:
            _online_state = _smooth_online_state(ip, "unknown")
        else:
            _online_state = _smooth_online_state(ip, "offline")
        _online = (_online_state == "online")
        # 链路元数据：爱快实时 > 上次缓存 > OUI 猜测
        _m = _iku.get(ip) or {}
        if not _m.get("link"):
            _c = _link_cache.get(ip) or {}
            if _c.get("link") and (time.time() - float(_c.get("ts") or 0)) < 604800:
                _m = dict(_c)
        if not _m.get("link"):
            _g = _oui_link_guess(mac)
            if _g:
                _m = {"link": _g, "signal": 0, "uprate": "", "downrate": "", "uptime": ""}
        devices.append({
            "name": name or "-",
            "ip": ip,
            "mac": mac or "-",
            "type": dtype or "未知",
            "bind": bind or "-",
            "online": _online,
            "online_state": _online_state,
            "online_src": _online_src,
            "is_self": (ip in LOCAL_IPS),
            "random_mac": _is_random_mac(mac) if (mac and mac != "-") else False,
            "is_new": (_check_new_mac(mac, name, ip) if (mac and mac != "-") else False) and (ip not in LOCAL_IPS),
            "is_blacklisted": _blk,
            "policy": _pols.get(ip) or {},
            "policy_active": _policy_blocked(_pols.get(ip) or {}),
            "ipv6_state": v6state.get((ipv6 or "").lower(), ""),
            "note": (user_cfg.get(ip) or {}).get("note", ""),
            "star": bool((user_cfg.get(ip) or {}).get("star")),
            "vendor": _oui_vendor(mac),
            "link": _m.get("link", ""),
            "signal": _m.get("signal", 0),
            "uprate": _m.get("uprate", ""),
            "downrate": _m.get("downrate", ""),
            "uptime": _m.get("uptime", ""),
            "uplink_dev": _m.get("uplink_dev", ""),
            "uplink_mac": (_m.get("uplink_addr") or "").lower(),
            "up_rate": round(_traffic.get("up_rate", 0), 0),
            "down_rate": round(_traffic.get("down_rate", 0), 0),
            "up_total": _traffic.get("up_bytes", 0),
            "down_total": _traffic.get("down_bytes", 0),
            "src": src or "-",
            "ipv6": ipv6,
            "arp_bind": arp_bind,
            "mdns_name": _mdns_name,
            "mdns_services": _mdns_services,
            "dhcp_fp": (_dhcp_fp.get((mac or "").lower()) or {}),
        })
    def _sort_key(x):
        try:
            return [int(p) for p in x["ip"].split(".")]
        except Exception:
            return [0, 0, 0, 0]
    devices.sort(key=_sort_key)
    # ── 按 MAC 去重（同一 MAC 保留一个，优先固定/静态 IP，去掉旧动态）──
    _by_mac = {}
    for _d in devices:
        _m = (_d.get("mac") or "").lower()
        if not _m or _m == "-":
            continue
        _prev = _by_mac.get(_m)
        if _prev is None:
            _by_mac[_m] = _d
            continue
        _pri = {"静态": 3, "固定": 2, "动态": 1}
        if _pri.get(_d.get("type"), 0) > _pri.get(_prev.get("type"), 0):
            _by_mac[_m] = _d
    _dedup = list(_by_mac.values())
    for _d in devices:
        _m = (_d.get("mac") or "").lower()
        if not _m or _m == "-":
            _dedup.append(_d)
    devices = _dedup

    _mac_names = {}
    _mac_tail = {}
    for _d in devices:
        _mm = (_d.get("mac") or "").lower()
        if _mm and _mm != "-" and _d.get("name"):
            _mac_names.setdefault(_mm, _d.get("name"))
            _mac_tail.setdefault(_mm[-8:], []).append(_d.get("name"))
    for _d in devices:
        _um = (_d.get("uplink_mac") or "").lower()
        _ud = _d.get("uplink_dev") or ""
        _tail = _mac_tail.get(_um[-8:], []) if _um else []
        _tail_name = _tail[0] if len(_tail) == 1 else ""
        _d["uplink"] = _mac_names.get(_um) or _tail_name or _ud or _um

    return devices

_svc_state_cache = {"ts": 0, "list": []}


def read_services():
    _now = time.time()
    if _svc_state_cache["list"] and (_now - _svc_state_cache["ts"] < 20):
        return _svc_state_cache["list"]
    names = ["honk", "honk-nat", "pppoe", "honk-ifup", "honk-nodes",
             "honk-sysctl-late", "ipv4-firewall", "ipv6-firewall",
             "dhcp6c-ppp0", "radvd", "dae0-mtu", "ens16-modem-ip",
                 "modem-nat", "kea-dhcp4-server", "kea-watchdog.timer", "netdash",
             "netdash-softflowd", "netdash-nfcapd", "netdash-dns-collector",
             "systemd-networkd", "cron", "ssh", "chrony",
             "unattended-upgrades", "exim4"]
    out = []
    for s in names:
        st = run(f"systemctl is-active {s} 2>/dev/null", 2) or "inactive"
        out.append({"name": s, "state": st})
    # 内核版本作为伪服务显示在「服务状态」里
    out.append({"name": "kernel", "state": "active"})
    _svc_state_cache["ts"] = time.time()
    _svc_state_cache["list"] = out
    return out


_SVC_VER_CMDS = {
    "honk": "/usr/local/bin/honk-core --version",
    "pppoe": "/usr/sbin/pppd --version",
    "radvd": "/usr/sbin/radvd --version 2>&1",
    "kea-dhcp4-server": "kea-dhcp4 -v 2>&1",
    "ssh": "ssh -V 2>&1",
    "chrony": "/usr/sbin/chronyd --version",
    "cron": "dpkg-query -W -f='${Version}' cron",
    "dhcp6c-ppp0": "dpkg-query -W -f='${Version}' wide-dhcpv6-client",
    "ipv4-firewall": "nft --version",
    "ipv6-firewall": "nft --version",
    "netdash-softflowd": "dpkg-query -W -f='${Version}' softflowd",
    "netdash-nfcapd": "dpkg-query -W -f='${Version}' nfdump",
    "systemd-networkd": "dpkg-query -W -f='${Version}' systemd",
    "unattended-upgrades": "dpkg-query -W -f='${Version}' unattended-upgrades",
    "exim4": "dpkg-query -W -f='${Version}' exim4-daemon-light",
}
_SVC_VER_FILES = {
    "netdash": "/usr/local/bin/netdash.py",
    "honk-nat": "/usr/local/bin/honk-nat-setup.sh",
    "honk-ifup": "/usr/local/bin/honk-ifup.sh",
    "honk-nodes": "/usr/local/bin/netdash.py",
    "honk-sysctl-late": "/usr/local/bin/honk-sysctl-fix.sh",
    "dae0-mtu": "/usr/local/bin/netdash.py",
    "ens16-modem-ip": "/usr/local/bin/netdash.py",
    "modem-nat": "/usr/local/bin/netdash.py",
}


def _ver_from_text(txt):
    txt = (txt or "").strip()
    if not txt:
        return ""
    for _pat in (r"honk-core\s+(\S+)", r"pppd version (\S+)", r"isc-dhcpd-(\S+)",
                 r"OpenSSH_([^\s,]+)", r"(?i)version[:\s]+([0-9][0-9A-Za-z.()#_+-]*)",
                 r"nftables v(\S+)", r"([0-9]+\.[0-9][0-9A-Za-z.()#_+-]*)"):
        m = re.search(_pat, txt)
        if m:
            return m.group(1)[:24]
    return txt.splitlines()[0].strip()[:24]


def read_svc_versions():
    """服务/组件版本号（每 30s 采集）"""
    out = {}
    for _n, _c in _SVC_VER_CMDS.items():
        try:
            out[_n] = _ver_from_text(run(_c, 4))
        except Exception:
            out[_n] = ""
    for _n, _f in _SVC_VER_FILES.items():
        try:
            out[_n] = time.strftime("%Y-%m-%d", time.localtime(os.path.getmtime(_f)))
        except Exception:
            out[_n] = ""
    try:
        out["kernel"] = (run("uname -r", 2) or "").strip()[:40]
    except Exception:
        out["kernel"] = ""
    return out


# ── 更新检查（与官方/Debian 仓库对比，2026-12-11）──────────────
_UPD_FILE = "/var/lib/netdash-updates.json"
_SVC_PKGS = {
    "pppoe": "ppp",
    "radvd": "radvd",
    "kea-dhcp4-server": "kea-dhcp4-server",
    "ssh": "openssh-server",
    "chrony": "chrony",
    "cron": "cron",
    "dhcp6c-ppp0": "wide-dhcpv6-client",
    "ipv4-firewall": "nftables",
    "ipv6-firewall": "nftables",
}
_UPD_HONK_REPO = "daeuniverse/honk"
_updates = {}
_upd_lock = Lock()


def _save_updates(obj):
    try:
        tmp = _UPD_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False)
        os.replace(tmp, _UPD_FILE)
    except Exception:
        pass


def _load_updates():
    global _updates
    try:
        with open(_UPD_FILE, "r", encoding="utf-8") as f:
            _updates = json.load(f) or {}
    except Exception:
        _updates = {}


def _parse_apt_policy(text):
    """apt-cache policy 多包输出 → {pkg: (installed, candidate)}"""
    out = {}
    cur = None
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        if s.endswith(":") and not s.startswith(("Installed", "Candidate", "Version")):
            cur = s[:-1]
            continue
        if cur and s.startswith("Installed:"):
            out.setdefault(cur, ["", ""])[0] = s.split(":", 1)[1].strip()
        elif cur and s.startswith("Candidate:"):
            out.setdefault(cur, ["", ""])[1] = s.split(":", 1)[1].strip()
    return {k: (v[0], v[1]) for k, v in out.items()}


def _ver_key(v):
    """把版本字符串转成可比较元组（支持 v1.2.3 / 1.2.3-alpha.4 / 1:2.20-1+b1 这类前缀）"""
    if not v:
        return None
    m = re.match(r"^(?:\d+:)?v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([a-zA-Z]+)\.?(\d+))?", str(v))
    if not m:
        return None
    pre = {"alpha": 0, "beta": 1, "rc": 2, None: 3}.get((m.group(4) or "").lower(), -1)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0), pre, int(m.group(5) or 0))


def _check_updates():
    """对比安装版本 vs 官方/Debian 最新版本；结果写入 _updates + 缓存文件"""
    global _updates
    items, latest = {}, {}
    # Debian 包
    try:
        pkgs = sorted(set(_SVC_PKGS.values()))
        pol = _parse_apt_policy(run("apt-cache policy " + " ".join(pkgs) + " 2>/dev/null", 30))
        for svc, pkg in _SVC_PKGS.items():
            inst, cand = pol.get(pkg, ("", ""))
            if not inst:
                continue
            latest[svc] = {"cur": inst, "latest": cand or inst}
            if cand and cand != inst:
                items[svc] = {"cur": inst, "new": cand}
    except Exception:
        pass
    # honk（GitHub releases.atom，含 prerelease）
    hinst, hnew = "", ""
    try:
        hraw = run("/usr/local/bin/honk-core --version 2>/dev/null", 5) or ""
        m = re.search(r"(v[0-9][0-9A-Za-z.\-+]*)", hraw)
        hinst = m.group(1) if m else ""
        atom = run("curl -sL --max-time 15 https://github.com/" + _UPD_HONK_REPO +
                   "/releases.atom 2>/dev/null | grep -oE 'https://github.com/daeuniverse/honk/releases/tag/[0-9A-Za-z._-]+'", 30) or ""
        _tags = []
        for _m3 in re.finditer(r"/daeuniverse/honk/releases/tag/([0-9A-Za-z._-]+)", atom or ""):
            _t = _m3.group(1)
            if re.match(r"^v\d+\.\d+\.\d+([-.][0-9A-Za-z.]+)?$", _t) and _t not in _tags:
                _tags.append(_t)
        hnew = ""
        if _tags:
            _keyed = [(t, _ver_key(t)) for t in _tags]
            _keyed = [(t, k) for t, k in _keyed if k]
            if _keyed:
                hnew = max(_keyed, key=lambda x: x[1])[0]
            else:
                hnew = _tags[0]
        if hinst:
            latest["honk"] = {"cur": hinst, "latest": hnew or hinst}
            _ik, _nk = _ver_key(hinst), _ver_key(hnew)
            if _ik and _nk and _nk > _ik:
                items["honk"] = {"cur": hinst, "new": hnew}
    except Exception:
        pass
    res = {"ts": int(time.time()), "items": items, "latest": latest,
           "honk_latest": hnew, "apt_ts": 0}
    for _p in ("/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists"):
        try:
            res["apt_ts"] = int(os.path.getmtime(_p))
            break
        except Exception:
            continue
    with _upd_lock:
        _updates = res
    _save_updates(res)


def updates_loop():
    """启动 2 分钟后首查，之后每 6 小时一次"""
    time.sleep(120)
    while True:
        try:
            _check_updates()
        except Exception:
            pass
        time.sleep(6 * 3600)


_load_updates()


def read_honk():
    """读取 honk 节点与分组信息（/proxies）"""
    nodes = 0
    groups = {}
    groups_detail = {}
    groups_all = {}
    node_list = []
    try:
        raw = run(
            'curl -s --max-time 2 -H "Authorization: ' + HONK_AUTH + '" '
            'http://127.0.0.1:9090/proxies 2>/dev/null', 3)
        if raw:
            d = json.loads(raw)
            px = d.get("proxies", {})
            for name, x in px.items():
                if x.get("type") in ("Hysteria2", "Vless", "Trojan", "Shadowsocks", "Tuic"):
                    h = x.get("history") or []
                    delay = h[-1].get("delay", 0) if h else 0
                    if delay > 0:
                        nodes += 1
                    node_list.append({"name": name, "delay": delay})
            for g in ["proxy", "ai", "streaming", "gemini", "tiktok",
                      "telegram", "youtube", "final"]:
                if g in px:
                    grp = px[g]
                    now = grp.get("now") or "-"
                    groups[g] = now
                    groups_all[g] = grp.get("all") or []
                    node = px.get(now) or {}
                    h = node.get("history") or []
                    delay = h[-1].get("delay", 0) if h else 0
                    groups_detail[g] = {
                        "node": now,
                        "delay": delay,
                        "type": grp.get("type", ""),
                    }
    except Exception:
        pass
    node_list.sort(key=lambda x: -x["delay"])
    return nodes, groups, groups_detail, node_list, groups_all


def _rule_label(rule, payload):
    """把 honk 的 rule + rulePayload 翻译成易读标签"""
    r = (rule or "").strip()
    p = (payload or "").strip()
    if r == "geoip":
        if p == "cn":
            return "geoip 国内 IP → 直连"
        if p == "private":
            return "geoip 内网 → 直连"
        if p == "!cn":
            return "geoip 国外 IP → 代理"
        return "geoip " + p
    if r == "geosite":
        if p == "cn":
            return "geosite 国内域名 → 直连"
        if p == "geolocation-!cn":
            return "geosite 国外域名 → 代理"
        if p == "category-ads-all":
            return "geosite 广告 → 拦截"
        if p == "private":
            return "geosite 内网 → 直连"
        return "geosite " + p
    if r.lower() == "fallback":
        return "兜底规则 → final"
    if r == "dip":
        return "目标 IP " + p
    if r == "domain":
        return "域名 " + p
    if r == "pname":
        return "进程 " + p
    return (r + (" " + p if p else "")).strip() or "(未匹配)"


def read_conn_stats():
    """从 honk /connections 统计连接数、直连/代理分布、命中规则、Top 设备/域名"""
    conns = direct = proxy = 0
    proxy_up = proxy_dl = direct_up = direct_dl = 0
    rules = {}
    devices = {}
    hosts = {}
    try:
        raw = run(
            'curl -s --max-time 2 -H "Authorization: ' + HONK_AUTH + '" '
            'http://127.0.0.1:9090/connections 2>/dev/null', 3)
        if raw:
            d = json.loads(raw)
            cs = d.get("connections") or []
            conns = len(cs)
            for c in cs:
                chains = c.get("chains") or []
                is_direct = "direct" in chains
                if is_direct:
                    direct += 1
                else:
                    proxy += 1
                up = c.get("upload") or 0
                dl = c.get("download") or 0
                if is_direct:
                    direct_up += up; direct_dl += dl
                else:
                    proxy_up += up; proxy_dl += dl
                label = _rule_label(c.get("rule"), c.get("rulePayload"))
                rules[label] = rules.get(label, 0) + 1
                md = c.get("metadata") or {}
                sip = (md.get("sourceIP") or "").strip()
                if sip:
                    devices[sip] = devices.get(sip, 0) + 1
                host = (md.get("host") or "").strip()
                if host:
                    hosts[host] = hosts.get(host, 0) + 1
    except Exception:
        pass
    top = sorted(rules.items(), key=lambda kv: -kv[1])[:8]
    _nmap = _dev_name_map()
    top_dev = [{"ip": k, "n": v, "name": _nmap.get(k, "")}
               for k, v in sorted(devices.items(), key=lambda kv: -kv[1])[:6]]
    top_host = [{"host": k, "n": v}
                for k, v in sorted(hosts.items(), key=lambda kv: -kv[1])[:8]]
    return (conns, direct, proxy,
            proxy_up, proxy_dl, direct_up, direct_dl,
            [{"rule": r, "n": n} for r, n in top],
            top_dev, top_host)


def check_routing():
    """后台线程：验证分流是否生效（每 60 秒）"""
    while True:
        try:
            exit_cn = run(
                "curl -4 -s --max-time 8 http://ip.3322.net 2>/dev/null | head -1", 12)
            exit_cn = (exit_cn or "").strip()
            exit_foreign = run(
                "curl -4 -s --max-time 10 https://api.ipify.org 2>/dev/null | head -1", 14)
            exit_foreign = (exit_foreign or "").strip()

            vm6 = run(
                "ip -6 addr show ens17 2>/dev/null | grep 'scope global' "
                "| awk '{print $2}' | cut -d/ -f1 | head -1", 2)
            vm6 = (vm6 or "").strip()
            dns_ok = False
            if vm6:
                r = run(
                    "dig +short +time=2 +tries=1 A www.baidu.com @" + vm6 +
                    " 2>/dev/null | grep -E '^[0-9]' | head -1", 6)
                dns_ok = bool((r or "").strip())

            with _lock:
                _routing.update({
                    "exit_cn": exit_cn,
                    "exit_foreign": exit_foreign,
                    "ipv6_dns": vm6,
                    "ipv6_dns_ok": dns_ok,
                    "updated": int(time.time()),
                    "error": "",
                })
        except Exception as e:
            with _lock:
                _routing["error"] = str(e)[:120]
        time.sleep(300)  # 2026-12-11: 5 分钟一次，减少走代理的外网探测


def _ping_ms(host, v6=False):
    """返回 ping 平均延迟 ms，失败返回 -1"""
    flag = "-6" if v6 else "-4"
    out = run("ping %s -c 2 -W 1 %s 2>/dev/null | tail -1" % (flag, host), 5)
    m = re.search(r"= [0-9.]+/([0-9.]+)/", out or "")
    return round(float(m.group(1)), 1) if m else -1


def _dns_ms(name):
    """返回 dig 解析耗时 ms，失败返回 -1"""
    out = run("dig A %s @127.0.0.1 2>/dev/null | grep -oE 'Query time: [0-9]+'" % name, 8)
    m = re.search(r"([0-9]+)", out or "")
    return int(m.group(1)) if m else -1


def _nft_set_count(table, setname):
    """统计 nft 动态集合中的元素个数"""
    out = run("nft -j list set %s %s 2>/dev/null" % (table, setname), 3)
    try:
        d = json.loads(out)
        n = 0
        for item in d.get("nftables") or []:
            st = item.get("set") or {}
            n += len(st.get("elem") or [])
        return n
    except Exception:
        return 0


def _ping_quality(host, count=5):
    """返回 (抖动 mdev ms, 丢包率 %)，失败返回 (-1, -1)"""
    out = run("ping -c %d -W 1 %s 2>/dev/null | tail -2" % (count, host), 10)
    if not out:
        return -1, -1
    loss = -1.0
    m = re.search(r"([0-9.]+)% packet loss", out)
    if m:
        loss = float(m.group(1))
    jitter = -1.0
    m = re.search(r"= [0-9.]+/[0-9.]+/[0-9.]+/([0-9.]+) ms", out)
    if m:
        jitter = float(m.group(1))
    return round(jitter, 3), round(loss, 1)


def check_extras():
    """后台线程：延迟 / DNS 耗时 / 磁盘 / 进程 / 防火墙 / IPv6"""
    tick = 0
    while True:
        try:
            _ct0 = time.time()
            upd = {}
            # 每次（10s）：延迟 + DNS 耗时
            upd["lat_gw"] = _ping_ms("192.168.1.2")
            upd["lat_dns"] = _ping_ms("223.5.5.5")
            upd["lat_v6"] = _ping_ms("2400:3200::1", v6=True)
            for _lk, _lv in (("gw", upd.get("lat_gw")), ("dns", upd.get("lat_dns")),
                             ("v6", upd.get("lat_v6"))):
                try:
                    if isinstance(_lv, (int, float)) and _lv >= 0:
                        _lat_hist[_lk].append(round(float(_lv), 1))
                except Exception:
                    pass
            upd["dns_cn"] = _dns_ms("www.baidu.com")
            upd["dns_foreign"] = _dns_ms("www.google.com")
            for _lk2, _lv2 in (("cn", upd.get("dns_cn")), ("fr", upd.get("dns_foreign"))):
                try:
                    if isinstance(_lv2, (int, float)) and _lv2 >= 0:
                        _lat_hist[_lk2].append(round(float(_lv2), 1))
                except Exception:
                    pass
            _dfx = _extras.get("_dns_fail") or {}
            try:
                _dfx["cn"] = (int(_dfx.get("cn") or 0) + 1) if upd["dns_cn"] < 0 else 0
                _dfx["foreign"] = (int(_dfx.get("foreign") or 0) + 1) if upd["dns_foreign"] < 0 else 0
            except Exception:
                _dfx = {"cn": 0, "foreign": 0}
            upd["_dns_fail"] = _dfx
            upd["dns_cn_fail"] = _dfx["cn"]
            upd["dns_foreign_fail"] = _dfx["foreign"]

            # 抖动 / 丢包
            jit, loss = _ping_quality("223.5.5.5")
            upd["jitter"] = jit
            upd["loss"] = loss

            # 各接口丢包：同时记录包数，前端算丢包率（累计数单独显示容易误判）
            drops = {}
            drop_stats = {}
            for i in ("ppp0", "ens16", "ens17", "dae0", "eth0"):
                def _istat(_n):
                    v = rd("/sys/class/net/%s/statistics/%s" % (i, _n), "0")
                    try:
                        return int(v)
                    except Exception:
                        return 0
                rx_d = _istat("rx_dropped")
                rx_p = _istat("rx_packets")
                tx_d = _istat("tx_dropped")
                tx_p = _istat("tx_packets")
                drops[i] = rx_d
                drop_stats[i] = {"rx_dropped": rx_d, "rx_packets": rx_p,
                                 "tx_dropped": tx_d, "tx_packets": tx_p}
            upd["iface_drops"] = drops
            upd["iface_drop_stats"] = drop_stats

            # TCP 状态分布
            sout = run("ss -s 2>/dev/null | grep 'TCP:' | head -1", 3)
            m = re.search(r"estab (\d+)", sout or "")
            upd["tcp_estab"] = int(m.group(1)) if m else 0
            m = re.search(r"timewait (\d+)", sout or "")
            upd["tcp_tw"] = int(m.group(1)) if m else 0
            m = re.search(r"orphaned (\d+)", sout or "")
            upd["tcp_orphan"] = int(m.group(1)) if m else 0

            # 每 10s：进程 Top
            procs = []
            out = run("ps aux --sort=-%cpu 2>/dev/null | grep -v 'ps aux' | head -7", 3)
            for line in (out or "").split("\n")[1:]:
                f = line.split(None, 10)
                if len(f) >= 11:
                    cmd = f[10].split("/")[-1]
                    if cmd.startswith("ps aux") or cmd == "ps":
                        continue
                    procs.append({"name": cmd[:30], "cpu": f[2], "mem": f[3]})
            upd["top_procs"] = procs

            # 每 30s：磁盘 / 防火墙 / IPv6
            if tick % 3 == 0:
                try:
                    _hv = run("/usr/local/bin/honk-core --version 2>/dev/null", 3) or ""
                    _hv = _hv.strip().splitlines()[0].strip() if _hv.strip() else ""
                    if _hv:
                        upd["honk_version"] = _hv
                    upd["svc_ver"] = read_svc_versions()
                    upd["dhcp_stats"] = _kea_stats()
                    upd["updates"] = _updates
                    try:
                        _et = run("ps -o etimes= -C dhcpd 2>/dev/null | head -1", 3) or ""
                        upd["dhcp_uptime"] = int((_et.strip() or "0"))
                        upd["dhcp_pid"] = (run("pgrep -o dhcpd 2>/dev/null", 3) or "").strip()
                    except Exception:
                        upd["dhcp_uptime"] = 0
                        upd["dhcp_pid"] = ""
                except Exception:
                    pass
                out = run("df -k / 2>/dev/null | tail -1", 2)
                p = (out or "").split()
                if len(p) >= 6:
                    try:
                        total_kb = int(p[1]); used_kb = int(p[2])
                        upd["disk_total_gb"] = round(total_kb / 1048576.0, 1)
                        upd["disk_used_gb"] = round(used_kb / 1048576.0, 1)
                        upd["disk_pct"] = int(p[4].rstrip("%"))
                    except Exception:
                        pass
                upd["banned4"] = _nft_set_count("ip ipv4_security", "banned")
                upd["banned6"] = _nft_set_count("ip6 ipv6_security", "banned6")
                rules = run("nft list ruleset 2>/dev/null", 4)
                m = re.search(r"ct state established,related counter packets (\d+)", rules or "")
                upd["nft_established"] = int(m.group(1)) if m else 0
                m = re.search(r"tcp dport 22 ct state new .*? drop counter packets (\d+)", rules or "")
                upd["nft_ssh_drop"] = int(m.group(1)) if m else 0
                upd["ipv6_ens17"] = run(
                    "ip -6 addr show ens17 2>/dev/null | grep 'scope global' "
                    "| awk '{print $2}' | head -1", 2)
                upd["ipv6_ppp0"] = run(
                    "ip -6 addr show ppp0 2>/dev/null | grep 'scope global' "
                    "| awk '{print $2}' | head -1", 2)
                upd["ipv6_ppp0_link"] = run(
                    "ip -6 addr show ppp0 2>/dev/null | grep 'scope link' "
                    "| awk '{print $2}' | head -1", 2)
                upd["ipv6_gw"] = run(
                    "ip -6 route show default 2>/dev/null | head -1 | awk '{print $3}'", 2)

                # ── MSS 钳位监控（2026-12-09 三轮增强）──
                # 1) honk_mss 表的 maxseg 规则是否存在
                mss_rules = run("nft list table inet honk_mss 2>/dev/null", 3)
                upd["mss_rule_ok"] = "maxseg size set rt mtu" in (mss_rules or "")
                # 2) 两个 counter：所有 forward SYN（前置）vs 被钳位的 SYN
                m_total = re.search(r"tcp flags syn counter packets (\d+)", mss_rules or "")
                m_clamp = re.search(r"maxseg size set rt mtu counter packets (\d+)", mss_rules or "")
                syn_total = int(m_total.group(1)) if m_total else -1
                hits = int(m_clamp.group(1)) if m_clamp else -1
                # 兼容没有前置 counter 的旧规则
                if syn_total < 0 and hits >= 0:
                    syn_total = hits
                upd["mss_hits"] = hits
                upd["mss_syn_total"] = syn_total
                # 3) 最近 3 轮 hits 历史（判断是否有新流量）
                hist = list(_extras.get("mss_hit_hist") or [])
                if hits >= 0:
                    hist.append(hits)
                hist = hist[-3:]
                upd["mss_hit_hist"] = hist
                traffic_seen = bool(len(hist) >= 2 and hist[-1] > hist[-2])
                upd["mss_active"] = traffic_seen
                # 4) 漏命中数（syn_total - hits）
                miss = (syn_total - hits) if (syn_total >= 0 and hits >= 0) else 0
                upd["mss_miss"] = miss
                # 5) ppp0 MTU
                try:
                    mtu = int(rd("/sys/class/net/ppp0/mtu", "0") or 0)
                except Exception:
                    mtu = 0
                upd["mss_ppp0_mtu"] = mtu
                upd["mss_expect_v4"] = (mtu - 40) if mtu > 0 else 0
                upd["mss_expect_v6"] = (mtu - 60) if mtu > 0 else 0
                # 6) radvd AdvLinkMTU（IPv6 侧基准）
                try:
                    radvd_out = run(
                        "grep -oE 'AdvLinkMTU [0-9]+' /etc/radvd.conf 2>/dev/null | head -1", 2)
                    m2 = re.search(r"AdvLinkMTU\s+(\d+)", radvd_out or "")
                    radvd_mtu = int(m2.group(1)) if m2 else 0
                except Exception:
                    radvd_mtu = 0
                upd["mss_radvd_mtu"] = radvd_mtu
                # 7) 告警分级：alerts=严重，warns=警告（避免噪音）
                alerts = []
                warns = []
                if not upd["mss_rule_ok"]:
                    alerts.append("MSS 规则缺失")
                if mtu:
                    if mtu < 1280:
                        alerts.append("ppp0 MTU=%d(<1280 严重)" % mtu)
                    elif mtu != 1492:
                        warns.append("ppp0 MTU=%d(非基准1492)" % mtu)
                if radvd_mtu and mtu and radvd_mtu != mtu:
                    alerts.append("radvd=%d≠ppp0 MTU=%d" % (radvd_mtu, mtu))
                # 有流量但钳位计数明显落后 → 规则漏命中
                if traffic_seen and hits >= 0 and syn_total > hits + 10:
                    alerts.append("规则漏命中(%d/%d)" % (hits, syn_total))
                upd["mss_alert"] = " / ".join(alerts)
                upd["mss_warn"] = " / ".join(warns)
                # 8) 日志留存（严重告警/警告/恢复 变化时写）
                old_alert = _extras.get("mss_alert", "")
                old_warn = _extras.get("mss_warn", "")
                if upd["mss_alert"] and upd["mss_alert"] != old_alert:
                    _mss_log("ALERT", upd["mss_alert"], hits, mtu, radvd_mtu)
                elif upd["mss_warn"] and upd["mss_warn"] != old_warn:
                    _mss_log("WARN", upd["mss_warn"], hits, mtu, radvd_mtu)
                elif not upd["mss_alert"] and not upd["mss_warn"] and (old_alert or old_warn):
                    _mss_log("RECOVER", (old_alert or old_warn), hits, mtu, radvd_mtu)
                # ── 计数器清零基线（防无限增长 / 回滚检测）──
                try:
                    _cd3 = _load_counters()
                    _raw = _cd3.get("raw") or {}
                    _base = _cd3.get("base") or {}
                    _vals = {}
                    if syn_total >= 0:
                        _vals["mss_syn"] = int(syn_total)
                    if hits >= 0:
                        _vals["mss_hits"] = int(hits)
                    try:
                        _vals["nft_est"] = int(upd.get("nft_established") or 0)
                    except Exception:
                        pass
                    for _k, _v in _vals.items():
                        if _v < int(_raw.get(_k) or 0):
                            _base[_k] = 0
                            _raw[_k] = 0
                        _raw[_k] = _v
                        if _k not in _base:
                            _base[_k] = _v   # 首次基线 = 当前值（显示从 0 开始）
                    _cd3["raw"] = _raw
                    _cd3["base"] = _base
                    _save_counters(_cd3)
                    if "mss_syn" in _vals:
                        upd["mss_syn_total"] = max(0, _vals["mss_syn"] - int(_base.get("mss_syn") or 0))
                    if "mss_hits" in _vals:
                        upd["mss_hits"] = max(0, _vals["mss_hits"] - int(_base.get("mss_hits") or 0))
                    if "nft_est" in _vals:
                        upd["nft_established"] = max(0, _vals["nft_est"] - int(_base.get("nft_est") or 0))
                except Exception:
                    pass

                try:
                    _policy_apply_all()
                except Exception:
                    pass
                try:
                    _pf_apply()
                except Exception:
                    pass
                try:
                    _fw_apply()
                except Exception:
                    pass
                # NTP 同步
                tout = run("timedatectl 2>/dev/null", 3)
                upd["ntp_ok"] = "synchronized: yes" in (tout or "")
                m = re.search(r"Last offset: ([+\-0-9.]+)", tout or "")
                if not m:
                    cout = run("/usr/bin/chronyc tracking 2>/dev/null", 5)
                    m = re.search(r"Last offset\s*:\s*([+\-0-9.]+)", cout or "")
                    if not m:
                        m = re.search(r"System time\s*:\s*([+\-0-9.]+)", cout or "")
                upd["ntp_offset"] = (m.group(1) + "s") if m else ""
                # NTP 授时客户端记录（chronyc clients）
                try:
                    _ncl = []
                    for _nl in run("/usr/bin/chronyc clients 2>/dev/null", 6).splitlines()[2:]:
                        _np = _nl.split()
                        if len(_np) >= 6:
                            try:
                                _lv = str(_np[5])
                                _mult = 1
                                if _lv.endswith("m"):
                                    _mult, _lv = 60, _lv[:-1]
                                elif _lv.endswith("h"):
                                    _mult, _lv = 3600, _lv[:-1]
                                elif _lv.endswith("s"):
                                    _lv = _lv[:-1]
                                _ncl.append({"host": _np[0], "ntp": int(_np[1]),
                                             "drop": int(_np[2]),
                                             "last": int(float(_lv or 0) * _mult)})
                            except Exception:
                                pass
                    upd["ntp_clients"] = _ncl[:12]
                except Exception:
                    upd["ntp_clients"] = []

                # ARP / inode / 监听端口
                # IP 冲突检测（同接口、同 IP 多 MAC，仅可达状态，连续 3 轮确认）
                try:
                    _ipmac = {}
                    for _l in run("ip -4 neigh show 2>/dev/null", 3).splitlines():
                        _p = _l.split()
                        if len(_p) >= 5 and "lladdr" in _p:
                            _if = _p[2] if len(_p) > 2 else ""
                            _st = _p[-1]
                            if _st not in ("REACHABLE", "DELAY", "PROBE"):
                                continue
                            _ipmac.setdefault((_if, _p[0]), set()).add(_p[4].lower())
                    _conf_now = [{"ip": _k[1], "macs": sorted(_v)} for _k, _v in _ipmac.items() if len(_v) > 1]
                    _conf = []
                    _seen = set()
                    for _c in _conf_now:
                        _key = _c["ip"] + "|" + ",".join(_c["macs"])
                        _seen.add(_key)
                        _ipconf_rounds[_key] = _ipconf_rounds.get(_key, 0) + 1
                        if _ipconf_rounds[_key] >= 3:
                            _conf.append(_c)
                    for _k in list(_ipconf_rounds.keys()):
                        if _k not in _seen:
                            _ipconf_rounds.pop(_k, None)
                    upd["ip_conflicts"] = _conf
                    if _conf:
                        try:
                            _notify_ip_conflict(_conf)
                        except Exception:
                            pass
                except Exception:
                    pass
                upd["arp_cnt"] = len([l for l in
                                      run("ip -4 neigh show 2>/dev/null", 3).split("\n")
                                      if l.strip()])
                iout = run("df -i / 2>/dev/null | tail -1", 2)
                ip_ = (iout or "").split()
                if len(ip_) >= 6:
                    try:
                        upd["inode_pct"] = int(ip_[4].rstrip("%"))
                    except Exception:
                        pass
                upd["listen_cnt"] = max(0, len([
                    l for l in run("ss -tuln 2>/dev/null", 3).split("\n")[1:]
                    if l.strip()]))
                upd["boot_time"] = run(
                    "systemd-analyze 2>/dev/null | head -1 | sed 's/Startup finished in //'", 3)

            # 历史采样（每分钟 1 点，保留 24h）+ presence 落盘
            try:
                _h = _load_history()
                if (not _h) or (time.time() - float((_h[-1] or {}).get("t") or 0) >= 60):
                    _h.append({"t": int(time.time()), "rx": int(rx_bps), "tx": int(tx_bps), "cpu": round(cpu_total, 1)})
                    _cut = time.time() - 86400
                    _h = [x for x in _h if float(x.get("t") or 0) >= _cut][-1500:]
                    _save_history(_h)
            except Exception:
                pass
            try:
                _save_presence()
            except Exception:
                pass
            upd["updated"] = int(time.time())
            upd["check_ms"] = int((time.time() - _ct0) * 1000)
            with _lock:
                _extras.update(upd)
            tick += 1
        except Exception:
            pass
        time.sleep(30)


_SERVICES = [
    ("百度", "https://www.baidu.com/", "domestic"),
    ("网易", "https://www.163.com/", "domestic"),
    ("优酷", "https://www.youku.com/", "domestic"),
    ("Bilibili", "https://www.bilibili.com/", "domestic"),
    ("YouTube", "https://www.youtube.com/", "foreign"),
    ("Google", "https://www.google.com/", "foreign"),
    ("ChatGPT", "https://chatgpt.com/", "foreign"),
    ("Netflix", "https://www.netflix.com/", "foreign"),
]
_SERVICE_GROUPS = [("domestic", 2), ("foreign", 4)]  # 国内低并发 2；国外单独一组


_services_lock = Lock()


def _probe_services():
    """立即探测一轮关键服务：国内 2 并发、国外单独一组 4 并发；
    返回 list（每项含 TTFB/DNS/TLS/传输速度/页面大小），手动刷新与后台线程共用。"""
    def _one(item):
        name, url = item
        cmd = ("curl -4 -s -L --max-redirs 3 --compressed "
               "-A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36' "
               "-o /dev/null --max-time 12 "
               "-w '%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{size_download} %{speed_download}' '"
               + url + "' 2>/dev/null")
        t0 = time.time()
        raw = (run(cmd, 15) or "").strip()
        wall_ms = int((time.time() - t0) * 1000)
        try:
            parts = raw.split()
            code = parts[0] if parts[0].isdigit() else "000"
            dns_s = max(0.0, float(parts[1]))
            conn_s = max(0.0, float(parts[2]))
            tls_s = max(0.0, float(parts[3]))
            start_s = max(0.0, float(parts[4]))
            total_s = max(0.0, float(parts[5]))
            size = int(float(parts[6]))
            speed_bps = max(0.0, float(parts[7]))
        except Exception:
            code, dns_s, conn_s, tls_s, start_s, total_s, size, speed_bps = (
                "000", 0.0, 0.0, 0.0, 0.0, wall_ms / 1000.0, 0, 0.0)
        if size <= 0:
            speed_bps = 0.0
        transfer_s = max(0.0, total_s - start_s)
        transfer_bps = (size / transfer_s) if (size > 0 and transfer_s > 1e-6) else 0.0
        tcp_connect_ms = max(0, int((conn_s - dns_s) * 1000))
        tls_handshake_ms = max(0, int((tls_s - conn_s) * 1000))
        server_ms = max(0, int((start_s - tls_s) * 1000))
        return {"name": name, "code": code,
                "ms": int(total_s * 1000),
                "ttfb_ms": int(start_s * 1000),
                "dns_ms": int(dns_s * 1000),
                "connect_ms": int(conn_s * 1000),
                "tls_ms": int(tls_s * 1000),
                "tcp_connect_ms": tcp_connect_ms,
                "tls_handshake_ms": tls_handshake_ms,
                "server_ms": server_ms,
                "transfer_ms": int(transfer_s * 1000),
                "bytes": size,
                "speed_bps": round(speed_bps),
                "speed_mbps": round(speed_bps * 8 / 1e6, 2),
                "speed_mb_s": round(speed_bps / 1e6, 2),
                "transfer_bps": round(transfer_bps),
                "transfer_mbps": round(transfer_bps * 8 / 1e6, 2),
                "url": url}

    with _services_lock:
        res = []
        for _group, _workers in _SERVICE_GROUPS:
            _items = [(n, u) for (n, u, g) in _SERVICES if g == _group]
            if not _items:
                continue
            with concurrent.futures.ThreadPoolExecutor(max_workers=_workers) as ex:
                res.extend(ex.map(_one, _items))
        ts = int(time.time())
        with _lock:
            _extras["services_ok"] = res
            _extras["services_ts"] = ts
        try:
            with open("/var/lib/netdash-services.json", "w", encoding="utf-8") as _sf:
                json.dump({"ts": ts, "list": res}, _sf, ensure_ascii=False)
        except Exception:
            pass
        return res, ts


def check_services():
    """后台线程：关键服务连通性探测（每 5 分钟）"""
    while True:
        try:
            _probe_services()
        except Exception:
            pass
        time.sleep(300)


# ── NetFlow Top（nfdump 读取最近完成文件）──
_nf_cache = {"ts": 0.0, "file": "", "src": [], "proto": []}
_NF_PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 58: "ICMP6", 132: "SCTP"}


def _netflow_top(force=False):
    import glob as _g
    import csv as _csv
    import io as _io
    _now = time.time()
    if (not force) and _nf_cache["src"] and (_now - _nf_cache["ts"]) < 60:
        return _nf_cache
    _files = sorted(_g.glob("/var/lib/nfdump/nfcapd.2*"), key=os.path.getmtime, reverse=True)
    if not _files:
        return {"ts": int(_now), "file": "", "src": [], "proto": []}
    _f = _files[0]

    def _top(stat):
        _r = run('nfdump -r "%s" -s %s/bytes -n 8 -o csv 2>/dev/null' % (_f, stat), 8)
        _rows = []
        try:
            for _row in _csv.DictReader(_io.StringIO(_r)):
                _v = (_row.get("val") or "").strip()
                if not _v:
                    continue
                try:
                    _b = int(_row.get("byt") or 0)
                except Exception:
                    _b = 0
                try:
                    _fl = int(_row.get("fl") or 0)
                except Exception:
                    _fl = 0
                _rows.append({"val": _v, "bytes": _b, "flows": _fl})
        except Exception:
            pass
        return _rows

    _src = _top("srcip")
    _proto = _top("proto")
    for _p in _proto:
        try:
            _n = int(_p["val"])
        except Exception:
            _n = -1
        _p["label"] = _NF_PROTO.get(_n, _p["val"])
    _nf_cache.update({"ts": _now, "file": os.path.basename(_f), "src": _src, "proto": _proto})
    return _nf_cache


def policy_loop():
    """独立线程：每 15s 检查策略，60s 对账 tc filter。"""
    while True:
        try:
            _policy_apply_all()
        except Exception:
            pass
        time.sleep(15)


def sampler():
    global _prev_net, _prev_pkt, _proc_cpu_prev
    while True:
        try:
            try:
                _lease_guard()
            except Exception:
                pass
            cpu_total, cores = read_cpu()

            mem_total = 0; mem_avail = 0
            for line in rd("/proc/meminfo").split("\n"):
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    mem_avail = int(line.split()[1])
            mem_used = mem_total - mem_avail
            mem_pct = (mem_used * 100.0 / mem_total) if mem_total else 0

            swap_total = 0; swap_free = 0
            for line in rd("/proc/meminfo").split("\n"):
                if line.startswith("SwapTotal:"):
                    swap_total = int(line.split()[1])
                elif line.startswith("SwapFree:"):
                    swap_free = int(line.split()[1])

            ct_max = rd("/proc/sys/net/netfilter/nf_conntrack_max", "0")
            ct_cnt = rd("/proc/sys/net/netfilter/nf_conntrack_count", "0")

            net = read_net()
            rx_bps = tx_bps = 0
            rx_tot = tx_tot = 0
            _today_rx = _today_tx = 0
            if net:
                rx_tot, tx_tot = net
                if _prev_net:
                    dt = SAMPLE_INTERVAL
                    rx_bps = max(0, int((rx_tot - _prev_net[0]) / dt))
                    tx_bps = max(0, int((tx_tot - _prev_net[1]) / dt))
                _prev_net = net
                # 累计流量持久化（跨 PPPoE 重拨，防回滚）
                try:
                    _cd2 = _load_counters()
                    _np = _cd2.get("net_prev") or {}
                    if _np:
                        _prx = int(_np.get("rx") or 0)
                        _ptx = int(_np.get("tx") or 0)
                        if rx_tot < _prx or tx_tot < _ptx:
                            _cd2["net_base_rx"] = int(_cd2.get("net_base_rx") or 0) + _prx
                            _cd2["net_base_tx"] = int(_cd2.get("net_base_tx") or 0) + _ptx
                    _today = time.strftime("%Y-%m-%d")
                    if _cd2.get("today_date") != _today:
                        _cd2["today_date"] = _today
                        _cd2["today_rx"] = 0
                        _cd2["today_tx"] = 0
                    if _np:
                        _prx0 = int(_np.get("rx") or 0)
                        _ptx0 = int(_np.get("tx") or 0)
                        if rx_tot >= _prx0 and tx_tot >= _ptx0:
                            _cd2["today_rx"] = int(_cd2.get("today_rx") or 0) + (rx_tot - _prx0)
                            _cd2["today_tx"] = int(_cd2.get("today_tx") or 0) + (tx_tot - _ptx0)
                    _today_rx = int(_cd2.get("today_rx") or 0)
                    _today_tx = int(_cd2.get("today_tx") or 0)
                    _today_str = time.strftime("%Y-%m-%d")
                    if _cd2.get("daily_saved_date") != _today_str:
                        try:
                            _dl = _load_daily()
                            _prev_day = _cd2.get("daily_saved_date") or ""
                            if _prev_day:
                                _dl.append({"date": _prev_day,
                                            "rx": int(_cd2.get("today_rx") or 0),
                                            "tx": int(_cd2.get("today_tx") or 0)})
                                _save_daily(_dl)
                            _cd2["daily_saved_date"] = _today_str
                        except Exception:
                            pass
                    _cd2["net_prev"] = {"rx": rx_tot, "tx": tx_tot}
                    _save_counters(_cd2)
                    rx_tot = int(_cd2.get("net_base_rx") or 0) + rx_tot
                    tx_tot = int(_cd2.get("net_base_tx") or 0) + tx_tot
                except Exception:
                    pass

            # 每秒包数
            rx_pps = tx_pps = 0
            try:
                rp = int(rd("/sys/class/net/ppp0/statistics/rx_packets", "0") or 0)
                tp = int(rd("/sys/class/net/ppp0/statistics/tx_packets", "0") or 0)
                if _prev_pkt:
                    rx_pps = max(0, rp - _prev_pkt[0])
                    tx_pps = max(0, tp - _prev_pkt[1])
                _prev_pkt = (rp, tp)
            except Exception:
                pass

            ppp_ip = ""
            pppip_raw = run("ip -br addr show ppp0 2>/dev/null", 1)
            if pppip_raw:
                parts = pppip_raw.split()
                if len(parts) > 2:
                    ppp_ip = parts[2]

            nodes, groups, groups_detail, node_list, groups_all = read_honk()
            (conns, conn_direct, conn_proxy,
             proxy_up, proxy_dl, direct_up, direct_dl,
             top_rules, top_devices, top_hosts) = read_conn_stats()
            with _lock:
                routing_snap = dict(_routing)
                extras_snap = dict(_extras)
                try:
                    _lh = {k: list(v) for k, v in _lat_hist.items()}
                    _lr = {}
                    for _k2, _arr in _lh.items():
                        if _arr:
                            _lr[_k2] = [round(min(_arr), 1), round(max(_arr), 1),
                                        round(sum(_arr) / len(_arr), 1)]
                    extras_snap["lat_hist"] = _lh
                    extras_snap["lat_range"] = _lr
                except Exception:
                    pass

            # ── DHCP 租约采集（Kea CSV / isc 兼容，见 _dhcp_leases）──
            dhcp_leases = _dhcp_leases()
            _fixed_map, dhcp_static = _dhcp_fixed()
            _pool_start, _pool_end, _pool_size = _dhcp_pool()
            # 地址池已用：租约 IP ∪ 固定绑定 IP（按 IP 去重，避免固定设备重复计数）
            try:
                _used_ips = {}
                for _L2 in dhcp_leases:
                    _used_ips[_L2.get("ip")] = 1
                for _fv in _fixed_map.values():
                    _used_ips[_fv] = 1
                _used_cnt = len([x for x in _used_ips if x])
            except Exception:
                _used_cnt = len(dhcp_leases) + (dhcp_static or 0)
            # DHCP 服务状态 + 租期配置（Kea / isc 自动识别）
            _dhcp_active = "unknown"
            try:
                _dhcp_active = (run("systemctl is-active " + _dhcp_service() + " 2>/dev/null", 3) or "").strip() or "unknown"
            except Exception:
                pass
            _lease_def, _lease_max = _dhcp_lease_times()
            # 在线探测（每 5 分钟）
            if time.time() - _online_cache_ts > 300:
                Thread(target=probe_online, daemon=True).start()

                # ppp0 丢包计数（纳入每日清零基线）
                try:
                    _rxd = int(rd("/sys/class/net/ppp0/statistics/rx_dropped", "0") or 0)
                    _txd = int(rd("/sys/class/net/ppp0/statistics/tx_dropped", "0") or 0)
                except Exception:
                    _rxd = _txd = 0
                try:
                    _cd5 = _load_counters()
                    _raw5 = _cd5.get("raw") or {}
                    _base5 = _cd5.get("base") or {}
                    for _k5, _v5 in (("rx_drop", _rxd), ("tx_drop", _txd)):
                        if _v5 < int(_raw5.get(_k5) or 0):
                            _base5[_k5] = 0
                            _raw5[_k5] = 0
                        _raw5[_k5] = _v5
                        if _k5 not in _base5:
                            _base5[_k5] = _v5
                    _cd5["raw"] = _raw5
                    _cd5["base"] = _base5
                    _save_counters(_cd5)
                    _rxd = max(0, _rxd - int(_base5.get("rx_drop") or 0))
                    _txd = max(0, _txd - int(_base5.get("tx_drop") or 0))
                except Exception:
                    pass
            _devs = read_devices()
            try:
                _lov = _device_lease_overrides()
                for _d in _devs:
                    _d["lease_hours"] = _lov.get((_d.get("mac") or "").lower(), 0)
            except Exception:
                pass
            _dev_ctx["devices"] = _devs
            try:
                _fp_follow_tick()
            except Exception:
                pass
            try:
                _dnm = {(_x.get("ip") or ""): (_x.get("name") or "") for _x in _devs}
                for _L in dhcp_leases:
                    _nmx = _dnm.get(_L.get("ip"))
                    if _nmx:
                        _L["lease_name"] = _L.get("name") or ""
                        _L["name"] = _nmx
            except Exception:
                pass
            try:
                _log_device_events(_devs)
            except Exception:
                pass
            try:
                _wl_tick(_devs)
            except Exception:
                pass
            try:
                _record_dhcp_hist(len(dhcp_leases), sum(1 for _x in _devs if _x.get("online")))
            except Exception:
                pass
            try:
                _update_presence(_devs)
            except Exception:
                pass
            _flow_top = []
            try:
                _tr = _fetch_traffic()
                _nm = {d["ip"]: (d.get("name") or "-") for d in _devs}
                for _fip, _fv in _tr.items():
                    _r = float(_fv.get("up_rate") or 0) + float(_fv.get("down_rate") or 0)
                    if _r > 0:
                        _flow_top.append({"ip": _fip, "rate": _r, "up": float(_fv.get("up_rate") or 0), "down": float(_fv.get("down_rate") or 0), "name": _nm.get(_fip, "-")})
                _flow_top.sort(key=lambda x: -x["rate"])
                _flow_top = _flow_top[:10]
            except Exception:
                _flow_top = []
            try:
                if routing_snap:
                    _save_routing_cache(routing_snap)
                else:
                    _crt = _load_routing_cache()
                    if _crt:
                        routing_snap = _crt
            except Exception:
                pass
            try:
                if not (extras_snap or {}).get("services_ok"):
                    _csv = _load_services_cache()
                    if _csv:
                        extras_snap = dict(extras_snap or {})
                        extras_snap["services_ok"] = _csv
            except Exception:
                pass
            try:
                _pk = _peak_update(rx_bps, tx_bps)
            except Exception:
                _pk = {"rx": 0, "tx": 0, "day": ""}
            snap = {
                "ts": int(time.time()),
                "rx_bps": rx_bps, "tx_bps": tx_bps,
                "peak_rx": int(_pk.get("rx") or 0), "peak_tx": int(_pk.get("tx") or 0),
                "peak_day": _pk.get("day"),
                "rx_total": rx_tot, "tx_total": tx_tot,
                "cpu_total": round(cpu_total, 1),
                "cpu_cores": [round(c, 1) for c in cores],
                "mem_used": mem_used // 1024, "mem_total": mem_total // 1024,
                "mem_pct": round(mem_pct, 1),
                "swap_used": (swap_total - swap_free) // 1024,
                "swap_total": swap_total // 1024,
                "conntrack": int(ct_cnt or 0), "conntrack_max": int(ct_max or 0),
                "ifaces": read_ifaces(),
                "dhcp_leases": dhcp_leases,
                "dhcp_count": len(dhcp_leases),
                "dhcp_static": dhcp_static,
                "dhcp_used": _used_cnt,
                "dhcp_pool": _pool_size,
                "dhcp_stats": _dhcp_stats(),
                "dhcp_pool_start": _pool_start,
                "dhcp_pool_end": _pool_end,
                "dhcp_fixed": _fixed_map,
                "dhcp_pct": round(_used_cnt * 100.0 / (_pool_size or 206), 1),
                    "dhcp_active": _dhcp_active,
                    "dhcp_lease_default": _lease_def,
                    "dhcp_lease_max": _lease_max,
                "today_rx": _today_rx, "today_tx": _today_tx,
                "flow_top": _flow_top,
                "devices": _devs,
                "dhcp_hist": _dhcp_hist_cache,
                "services": read_services(),
                "ppp_ip": ppp_ip,
                "uptime": run("uptime -p 2>/dev/null", 2),
                "load": rd("/proc/loadavg", "").split()[:3].__str__(),
                "honk_nodes": nodes, "honk_groups": groups, "honk_conns": conns,
                "honk_groups_detail": groups_detail,
                "honk_groups_all": groups_all,
                "honk_node_list": node_list,
                "conn_direct": conn_direct, "conn_proxy": conn_proxy,
                "proxy_up": proxy_up, "proxy_dl": proxy_dl,
                "direct_up": direct_up, "direct_dl": direct_dl,
                "top_rules": top_rules,
                "top_devices": top_devices,
                "top_hosts": top_hosts,
                "rx_pps": rx_pps, "tx_pps": tx_pps,
                "routing": routing_snap,
                "extras": extras_snap,
                "rx_drop": _rxd,
                "tx_drop": _txd,
            }
            with _lock:
                _data.update(snap)
                try:
                    _st = open("/proc/self/stat").read().split()
                    _ticks = int(_st[13]) + int(_st[14])
                    _hz = os.sysconf("SC_CLK_TCK")
                    _nowc = time.time()
                    if _proc_cpu_prev:
                        _dtc = _nowc - _proc_cpu_prev[0]
                        _dc = _ticks - _proc_cpu_prev[1]
                        _data["proc_cpu_pct"] = round(100.0 * _dc / _hz / _dtc, 1) if _dtc > 0 else 0.0
                    _proc_cpu_prev = (_nowc, _ticks)
                except Exception:
                    _data["proc_cpu_pct"] = 0.0
                _data["probe_info"] = dict(_probe_info)
                try:
                    _cm_hist.append({"t": int(time.time()),
                                     "cpu": round(float(cpu_total or 0), 1),
                                     "mem": round(float(mem_pct or 0), 1)})
                except Exception:
                    pass
                # 历史采样（每分钟 1 点，保留 24h）
                try:
                    if time.time() - _hist_state["ts"] >= 60:
                        _h = _load_history()
                        _h.append({"t": int(time.time()), "rx": int(rx_bps), "tx": int(tx_bps), "cpu": round(cpu_total, 1)})
                        _cut = time.time() - 86400
                        _h = [x for x in _h if float(x.get("t") or 0) >= _cut][-1500:]
                        _save_history(_h)
                        _hist_state["ts"] = time.time()
                except Exception:
                    pass
                try:
                    _history["rx"].append(rx_bps)
                    _history["tx"].append(tx_bps)
                    _history["cpu"].append(cpu_total)
                    _history["conns"].append(conns)
                    _lat = extras_snap.get("lat_dns", 0)
                    _history["lat"].append(_lat if isinstance(_lat, (int, float)) and _lat > 0 else 0)
                except Exception:
                    pass
        except Exception as e:
            pass
        time.sleep(SAMPLE_INTERVAL)


HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>路由器监控 · 192.168.1.5</title>
<link rel="icon" type="image/png" href="/logo.png">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;padding:16px}
h1{font-size:18px;margin-bottom:12px;color:#58a6ff;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.badge{font-size:12px;padding:2px 8px;border-radius:10px;background:#21262d;color:#8b949e;font-weight:400}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:12px;margin-bottom:12px;align-items:start}
#dev-tbody tr:nth-child(even){background:rgba(255,255,255,0.065)}
#dev-tbody tr:hover{background:rgba(88,166,255,0.08)}
.card{height:auto;background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px}
.card h2{font-size:13px;color:#8b949e;font-weight:500;margin-bottom:8px;text-transform:uppercase;letter-spacing:.5px}
.big{font-size:28px;font-weight:600;color:#58a6ff;line-height:1.2}
.big small{font-size:14px;color:#8b949e;font-weight:400}
.row{display:flex;justify-content:space-between;padding:4px 0;font-size:13px;border-bottom:1px solid #21262d}
.row:last-child{border-bottom:none}
.row .k{color:#8b949e}
.ok{color:#3fb950}.warn{color:#d29922}.bad{color:#f85149}
canvas{width:100%;height:90px;display:block;margin-top:6px}
.bars{display:flex;gap:6px;align-items:flex-end;height:40px;margin-top:8px}
.bar{flex:1;background:#21262d;border-radius:3px;position:relative;overflow:hidden}
.bar i{position:absolute;bottom:0;left:0;right:0;background:linear-gradient(180deg,#58a6ff,#1f6feb);transition:height .3s}
.bar span{position:absolute;top:-16px;left:0;right:0;text-align:center;font-size:10px;color:#8b949e}
.grp{display:flex;justify-content:space-between;font-size:12px;padding:3px 0}
.grp .n{color:#8b949e;min-width:70px}
.grp .v{color:#c9d1d9;text-align:right;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.flex{display:flex;flex-wrap:wrap;gap:8px}
#services{max-height:none;overflow:visible}
.modal-card{height:auto;background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px}
.svc{font-size:12px;padding:3px 8px;border-radius:4px;background:#21262d}
.v6{font-family:ui-monospace,Consolas,monospace;font-size:11px;color:#8b949e;max-width:62%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-align:right}
.mini{display:flex;justify-content:space-between;font-size:11px;padding:2px 0;gap:8px}
.mini .mk{color:#8b949e;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mini .mv{color:#c9d1d9;white-space:nowrap}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.cmd-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(400px,1fr));gap:22px}
.cmd-head{font-size:13px;color:#58a6ff;font-weight:600;margin-bottom:8px;padding-bottom:5px;border-bottom:1px solid #30363d}
.cmd-sub{font-size:11px;color:#6e7681;margin:10px 0 4px;letter-spacing:.5px}
.cmd-row{display:flex;gap:12px;align-items:center;padding:3px 0;font-size:12px;flex-wrap:wrap}
.cmd-row code{font-family:ui-monospace,Consolas,monospace;color:#79c0ff;background:#0d1117;padding:2px 7px;border-radius:4px;border:1px solid #21262d;white-space:nowrap;user-select:all}
.cmd-row span{color:#8b949e}
.cmd-row.danger code{color:#ff7b72;border-color:#5a1e1e}
.cmd-row.danger span{color:#f85149}
.cmd-note{font-size:11px;color:#8b949e;margin-top:12px;padding:8px 10px;background:#0d1117;border-radius:5px;line-height:1.7;border-left:2px solid #30363d}
.ctl-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:20px}
@media (max-width:1200px){.grid{grid-template-columns:repeat(auto-fit,minmax(260px,1fr)) !important}}
@media (max-width:820px){.grid{grid-template-columns:1fr !important}.ctl-grid{grid-template-columns:1fr}}
.ctl-title{font-size:12px;color:#8b949e;margin-bottom:8px;letter-spacing:.5px}
.ctl-btns{display:flex;flex-wrap:wrap;gap:8px}
.btn{background:#21262d;border:1px solid #30363d;color:#c9d1d9;padding:6px 13px;border-radius:6px;font-size:12px;cursor:pointer;transition:.15s;font-family:inherit}
.btn:hover{background:#30363d;border-color:#58a6ff;color:#79c0ff}
.btn:active{transform:scale(.97)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn.danger{border-color:#5a1e1e;color:#ff7b72}
.btn.danger:hover{background:#3d1515;border-color:#f85149;color:#ff9b95}
.ctl-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.ctl-row select{background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:6px 8px;border-radius:6px;font-size:12px;max-width:200px;font-family:inherit}
.ctl-hint{font-size:11px;color:#6e7681;margin-top:6px}
.ctl-out{margin-top:14px;background:#0d1117;border:1px solid #21262d;border-radius:6px;padding:10px 12px;font-size:11px;color:#8b949e;max-height:220px;overflow:auto;white-space:pre-wrap;line-height:1.6;font-family:ui-monospace,Consolas,monospace}
#node-list::-webkit-scrollbar{width:6px}
#node-list::-webkit-scrollbar-thumb{background:#30363d;border-radius:3px}
</style>
</head>
<body>
<h1><img src="/logo.png" alt="logo" style="width:34px;height:34px;border-radius:9px;object-fit:contain;background:#161b22;border:1px solid #30363d">路由器监控 <span class="badge" id="ip">-</span> <span class="badge" id="up">-</span> <span class="badge" id="ts">-</span>
  <a href="/doc" style="margin-left:auto;font-size:12px;color:#58a6ff;text-decoration:none">📖 网络文档</a>
</h1>

<div id="health-bar" style="display:flex;align-items:center;gap:10px;padding:7px 12px;margin:0 0 12px;background:#161b22;border:1px solid #30363d;border-radius:8px;font-size:12px;flex-wrap:wrap">
  <span id="hb-state" style="font-weight:600">检测中…</span>
  <span id="hb-detail" style="color:#8b949e;font-size:11px"></span>
</div>

<div class="grid" style="grid-template-columns:repeat(6,1fr);align-items:stretch">
  <div class="card">
    <h2>实时带宽 (ppp0)</h2>
    <div class="big"><span id="rx">0</span><small> Mbps 下载</small></div>
    <div style="font-size:13px;color:#8b949e;margin-top:2px"><span id="tx">0</span> Mbps 上传</div>
    <div class="row" style="margin-top:6px"><span class="k">累计下行</span><span id="rx-tot">-</span></div>
    <div class="row"><span class="k">累计上行</span><span id="tx-tot">-</span></div>
    <div class="row"><span class="k">今日下行</span><span id="today-rx" style="color:#58a6ff">-</span></div>
    <div class="row"><span class="k">今日上行</span><span id="today-tx" style="color:#3fb950">-</span></div>
    <div class="row"><span class="k">包速率</span><span id="pps">-</span></div>
    <div class="row"><span class="k" title="今日峰值（按天重置）">峰值</span><span id="peak">-</span></div>
    <canvas id="c1"></canvas>
  </div>
  <div class="card">
    <h2>CPU / 内存 / 连接</h2>
    <div style="display:flex;gap:12px;align-items:baseline;flex-wrap:wrap;justify-content:space-between">
      <div class="big" style="margin:0"><span id="cpu">0</span><small>%</small><small id="cpu-hint" style="font-size:11px;color:#8b949e;margin-left:6px"></small></div>
      <div style="font-size:14px;color:#8b949e"><span id="mem">0</span> / <span id="memt">0</span></div>
    </div>
    <div class="bars" id="cores"></div>
    <div class="bars" style="margin-top:4px"><div class="bar"><i id="membar" style="height:0%"></i></div></div>
    <div style="display:flex;justify-content:space-between;font-size:11px;color:#8b949e;margin-top:4px;flex-wrap:wrap;gap:6px">
      <span>Swap: <span id="swap">0</span> MB</span>
      <span><b style="color:#c9d1d9"><span id="conns">0</span></b> honk 连接</span>
    </div>
    <div class="row"><span class="k">负载</span><span id="load">-</span></div>
    <div class="row"><span class="k">conntrack</span><span id="ct">-</span></div>
    <div class="row"><span class="k">丢包 (ppp0)</span><span id="drop">-</span></div>
    <div style="font-size:10px;color:#8b949e;margin-top:8px;display:flex;justify-content:space-between">
      <span>CPU / 内存 · 近 15 分钟</span>
      <span><span style="color:#58a6ff">●CPU</span> <span style="color:#3fb950">●内存</span></span>
    </div>
    <canvas id="cpu-mem-chart" style="height:150px"></canvas>
    <canvas id="c4"></canvas>
    <div style="border-top:1px solid #21262d;margin-top:8px;padding-top:6px">
      <div style="display:flex;justify-content:space-between;font-size:10px;color:#8b949e;margin-bottom:3px"><span>探针 / 采样开销</span><span id="probe-cpu" style="color:#58a6ff">-</span></div>
      <div class="row" style="font-size:11px"><span class="k">在线探针</span><span id="probe-online">-</span></div>
      <div class="row" style="font-size:11px"><span class="k">后台检查</span><span id="probe-check">-</span></div>
      <div class="row" style="font-size:11px"><span class="k">采样 / 页面刷新</span><span>3.0s / 3.0s</span></div>
    </div>
  </div>
  <div class="card">
    <h2>准入控制 / 事件日志 <span class="badge" id="acl-mode" style="color:#d29922">观察模式</span></h2>
    <div id="acl-pending" style="font-size:11px;max-height:130px;overflow-y:auto"><div class="row"><span class="k">加载中…</span></div></div>
    <div style="display:flex;gap:6px;margin-top:6px;flex-wrap:wrap;align-items:center">
          <button id="acl-mode-btn" onclick="aclModeToggle()" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">切换为执行模式</button>
          <button onclick="aclAll('approve_all')" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">全部允许</button>
          <button onclick="aclAll('deny_all')" style="background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">全部封禁</button>
          <button onclick="aclUndo()" style="background:#21262d;border:1px solid #30363d;color:#f0883e;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">撤销上次</button>
        </div>
    <div style="display:flex;gap:6px;margin-top:4px">
      <input id="acl-add-mac" placeholder="手动批准 MAC" style="flex:1 1 auto;min-width:0;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 6px;font-size:10px">
      <button onclick="aclAdd()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:3px;padding:1px 8px;cursor:pointer;font-size:10px">添加</button>
    </div>
    <div id="acl-info" style="font-size:10px;color:#8b949e;margin-top:6px">已批准 <span id="acl-approved">-</span> 台 · 已阻断 <span id="acl-blocked">-</span> · 观察模式不拦截</div>
    <div style="border-top:1px solid #21262d;margin-top:8px;padding-top:5px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:3px">
        <span style="font-size:10px;color:#8b949e">事件日志</span>
        <button onclick="clearEvents()" style="background:#21262d;border:1px solid #30363d;color:#f0883e;border-radius:3px;padding:1px 7px;cursor:pointer;font-size:10px">清理</button>
      </div>
      <div id="warn-log" style="max-height:180px;overflow-y:auto;font-size:10px"><div class="row"><span class="k">加载中…</span></div></div>
    </div>
    <div style="display:flex;gap:10px;align-items:center;margin-top:6px;flex-wrap:wrap;font-size:10px;color:#8b949e">
      <label style="cursor:pointer"><input type="checkbox" id="acl-auto-random" onchange="aclAutoRandom(this.checked)"> 随机 MAC 自动批准</label>
      <label style="cursor:pointer"><input type="checkbox" id="acl-fp-strict" onchange="aclFpStrict(this.checked)"> 需指纹确认（严格）</label>
      <button onclick="loadAcl()" style="background:#21262d;border:1px solid #30363d;color:#8b949e;border-radius:3px;padding:1px 8px;cursor:pointer;font-size:10px">刷新</button>
    </div>
    <div style="margin-top:6px;font-size:10px">
      <span onclick="aclToggleList()" style="cursor:pointer;color:#58a6ff">已批准设备（<span id="acl-approved-count">-</span>）▾</span>
      <div id="acl-approved-box" style="display:none;margin-top:4px;max-height:160px;overflow-y:auto">
        <input id="acl-approved-search" placeholder="搜索已批准设备" oninput="aclRenderApproved()" style="width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:2px 6px;font-size:10px;margin-bottom:3px">
        <div id="acl-approved-list"></div>
      </div>
    </div>
  </div>
  <div class="card">
    <h2>DHCP 租约</h2>
    <div class="big"><span id="dhcp-count">0</span><small> 个租约</small></div>
    <div class="row"><span class="k">固定绑定</span><span id="dhcp-static">0</span></div>
    <div class="row"><span class="k">地址池使用</span><span id="dhcp-used">0 / 206 (0%)</span></div>
    <div class="row"><span class="k">Kea 池统计</span><span id="dhcp-pool-stats">-</span></div>
    <div class="row"><span class="k">租期策略</span><span style="font-size:10px;color:#8b949e">IoT/空调/打印机 12h + NTP .5 · 其他 6h</span></div>
    <div class="row"><span class="k">保留标识</span><span style="font-size:10px;color:#8b949e">hw-address + client-id</span></div>
    <div class="row"><span class="k">服务状态</span><span id="dhcp-status" style="color:#8b949e">-</span></div>
    <div class="row"><span class="k">运行状态</span><span id="dhcp-run" style="color:#8b949e">-</span></div>
    <div class="row"><span class="k">报文统计</span><span id="dhcp-stats" style="font-size:10px;color:#8b949e">-</span></div>
          <div class="row"><span class="k">即将到期</span><span id="dhcp-expiring" style="color:#8b949e">0 条</span></div>
    <div style="display:flex;gap:6px;align-items:center;margin-top:6px;flex-wrap:wrap">
      <span style="color:#8b949e;font-size:12px">租期</span>
      <select id="dhcp-lease" onchange="this.dataset.touched='1';this.style.borderColor='#58a6ff'" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:2px 6px;border-radius:4px;font-size:11px">
        <option value="1">1 小时</option>
        <option value="2">2 小时</option>
        <option value="6">6 小时</option>
        <option value="12">12 小时</option>
        <option value="24">24 小时</option>
        <option value="48">48 小时</option>
      </select>
      <span id="dhcp-lease-cur" style="font-size:10px;color:#8b949e"></span>
      <button onclick="dhcpSetLease()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">保存租期</button>
    </div>
    <div style="display:flex;gap:6px;margin-top:6px;flex-wrap:wrap">
      <button onclick="dhcpCtl('start')" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">启动</button>
      <button onclick="dhcpCtl('restart')" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">重启</button>
      <button onclick="dhcpCtl('stop')" style="background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">停止</button>
      <button onclick="loadKeaHist()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">🗂 配置历史</button>
      <button onclick="loadDhcpOpts()" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">⚙ DHCP 选项</button>
    </div>
    <div style="display:flex;align-items:center;gap:8px;margin-top:6px;font-size:11px;color:#8b949e;flex-wrap:wrap">
      <label style="display:flex;align-items:center;gap:5px;cursor:pointer">
        <input type="checkbox" id="fp-follow" onchange="setFpFollow(this)" style="accent-color:#58a6ff">
        <span>指纹跟随</span>
      </label>
      <span style="font-size:10px;color:#6e7681">随机 MAC 换 MAC 后，按 hostname+指纹唯一匹配自动迁移固定 IP（下次重连生效）</span>
    </div>
    <div id="kea-hist" style="display:none;font-size:10px;margin-top:4px;max-height:110px;overflow-y:auto;color:#8b949e"></div>
    <div id="dhcp-opts" style="display:none;font-size:10px;margin-top:4px;line-height:1.9;color:#8b949e">
      <div>网段 <span id="opt-subnet" style="color:#58a6ff">-</span> &nbsp; 网关 <span id="opt-router" style="color:#58a6ff">-</span></div>
      <div>地址池 <input id="opt-pool-start" placeholder="192.168.1.50" style="width:32%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 4px"> ~ <input id="opt-pool-end" placeholder="192.168.1.255" style="width:32%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 4px"></div>
      <div>DNS 服务器 <input id="opt-dns" placeholder="192.168.1.5, 192.168.1.44" style="width:70%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 4px"></div>
      <div>域名 domain-name <input id="opt-domain" placeholder="lan" style="width:50%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 4px"></div>
      <div>搜索域 domain-search <input id="opt-search" placeholder="lan, home.arpa" style="width:55%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 4px"></div>
      <div>NTP ntp-servers <input id="opt-ntp" placeholder="192.168.1.5" style="width:50%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 4px"></div>
      <div>PXE next-server <input id="opt-next" placeholder="192.168.1.11" style="width:50%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 4px">
        boot-file <input id="opt-boot" placeholder="pxelinux.0" style="width:36%;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 4px"></div>
      <div style="margin-top:3px"><button onclick="saveDhcpOpts()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:3px;padding:1px 8px;cursor:pointer;font-size:10px">保存选项</button>
        <span style="color:#6e7681">（留空=不设置；保存会自动备份+校验+重启 DHCP）</span></div>
    </div>
    <div style="display:flex;gap:8px;font-size:10px;color:#6e7681;margin-top:6px;padding:0 2px 3px;border-bottom:1px solid #21262d"><span style="flex:0 0 auto;min-width:100px">IP</span><span style="flex:1 1 auto">设备</span><span style="flex:0 0 auto">剩余时间</span></div><div id="dhcp-list" style="font-size:11px;margin-top:2px;max-height:130px;overflow-y:auto;padding-right:10px"></div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:6px">
      <span style="font-size:10px;color:#8b949e">Kea 租约事件（实时）</span>
      <span id="lease-events-ts" style="font-size:9px;color:#6e7681"></span>
    </div>
    <div id="lease-events" style="font-size:10px;margin-top:2px;height:120px;max-height:120px;overflow-y:scroll;color:#8b949e;border-bottom:1px solid #21262d;padding-bottom:3px;padding-right:10px">暂无（租约变化时出现）</div>
    <div style="margin-top:6px">
      <button onclick="loadDhcpLogs()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">📜 DHCP日志</button>
      <div id="dhcp-logs" style="font-size:10px;margin-top:4px;max-height:120px;overflow-y:auto;color:#8b949e;display:none"></div>
    </div>
  </div>
  <div class="card" style="grid-column:span 2">
    <h2>网络接口 / 分流 / 延迟 <span class="badge" id="routing-ts">检测中</span></h2>
    <div id="ifaces"></div>
    <div class="row"><span class="k">国内出口（应直连）</span><span id="exit-cn">-</span></div>
    <div class="row"><span class="k">国外出口（应代理）</span><span id="exit-foreign">-</span></div>
    <div class="row"><span class="k">当前代理节点</span><span id="proxy-node">-</span></div>
    <div class="row"><span class="k">IPv6 DNS</span><span id="dns6">-</span></div>
    <div class="row"><span class="k">连接分布</span><span id="conn-dist">-</span></div>
    <div style="border-top:1px solid #21262d;margin-top:6px;padding-top:5px;font-size:10px;color:#8b949e">延迟 / DNS</div>
    <div class="row"><span class="k">网关 192.168.1.2</span><span id="lat-gw">-</span></div>
    <div class="row"><span class="k">阿里 DNS 223.5.5.5</span><span id="lat-dns">-</span></div>
    <div class="row"><span class="k">IPv6 2400:3200::1</span><span id="lat-v6">-</span></div>
    <div class="row"><span class="k">抖动 / 丢包</span><span id="jitter">-</span></div>
    <div class="row"><span class="k">DNS 国内 / 国外</span><span id="dns-cost">-</span></div>
    <div class="row"><span class="k">DNS 连续失败</span><span id="dns-fail">-</span></div>
    <canvas id="c3"></canvas>
    <div style="font-size:9px;color:#6e7681;margin-top:2px"><span style="color:#58a6ff">●网关</span> <span style="color:#3fb950">●阿里DNS</span> <span style="color:#bc8cff">●IPv6</span> · 近 15 分钟</div>
    <div style="font-size:9px;color:#6e7681;line-height:1.6;margin-top:5px;border-top:1px solid #21262d;padding-top:4px">
      接口/速率：每 3 秒 · 丢包：每 30 秒 · 出口/IPv6 DNS：每 5 分钟 · 延迟/DNS/抖动：每 30 秒<br>
      抖动/丢包 = 5 次 ping 到 223.5.5.5 · DNS = www.baidu.com / www.google.com（本机 127.0.0.1）· 节点延迟来自 honk node_list
    </div>
  </div>
</div>
<div class="grid" style="grid-template-columns:repeat(4,1fr)">
  <div class="card" style="grid-column:1/-1">
    <h2>设备列表（<span id="dev-total">0</span> 台，<span style="color:#3fb950">在线 <span id="dev-online">0</span></span>，<span style="color:#d29922">未知 <span id="dev-unknown">0</span></span>，<span style="color:#8b949e">离线 <span id="dev-offline">0</span></span>）</h2>
    <div style="display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap;align-items:center">
      <input id="dev-search" placeholder="🔍 搜索名称/IP/MAC" oninput="renderDevs()" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:5px 10px;border-radius:6px;font-size:12px;width:180px">
      <select id="dev-filter" onchange="renderDevs()" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:5px 8px;border-radius:6px;font-size:12px">
        <option value="">全部</option>
        <option value="online">在线</option>
        <option value="unknown">未知</option>
        <option value="offline">离线</option>
        <option value="policy">已设策略</option>
        <option value="random">随机MAC</option>
        <option value="new">新设备🆕</option>
        <option value="blacklisted">黑名单🚫</option>
        <option value="static">静态</option>
        <option value="fixed">固定</option>
        <option value="dynamic">动态</option>
        <option value="iot">智能家居</option>
        <option value="phone">手机</option>
        <option value="computer">电脑</option>
        <option value="network">网络设备</option>
      </select>
      <select id="dev-sort" onchange="renderDevs()" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:5px 8px;border-radius:6px;font-size:12px">
        <option value="ip">按 IP</option>
        <option value="name">按名称</option>
        <option value="status">按状态</option>
      </select>
      <button onclick="exportCsv()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;padding:5px 12px;border-radius:6px;cursor:pointer;font-size:12px">📥 导出CSV</button>
      <span id="dev-shown" style="color:#8b949e;font-size:11px"></span>
    </div>
    <div style="font-size:12px;max-height:520px;overflow-y:auto;border:1px solid #21262d;border-radius:6px">
      <table style="width:100%;border-collapse:collapse;table-layout:fixed">
        <colgroup>
          <col style="width:14%"><col style="width:8%"><col style="width:10%"><col style="width:10%">
          <col style="width:8%"><col style="width:7%"><col style="width:7%"><col style="width:6%"><col style="width:4%"><col style="width:6%"><col style="width:2%">
          <col style="width:8%"><col style="width:4%"><col style="width:4%"><col style="width:8%">
        </colgroup>
        <thead>
          <tr style="color:#8b949e;text-align:left;background:#161b22;position:sticky;top:0;z-index:2">
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">设备名</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">IP</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">MAC</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">IPv6</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">链路</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">上联</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d;text-align:right">速率</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">类型</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">绑定</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d;text-align:center">策略</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d;text-align:center">状态</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d;text-align:center">新</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d">来源</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d;text-align:center">操作</th>
            <th style="padding:5px 8px;border-bottom:1px solid #30363d;text-align:center">黑名单</th>
          </tr>
        </thead>
        <tbody id="dev-tbody"></tbody>
      </table>
    </div>
  </div>
  <div class="card">
    <h2>服务状态 <span class="badge" id="svc-upd" style="display:none;background:#9e6a03;color:#e6edf3">0</span></h2>
    <div class="flex" id="services"></div>
  </div>
  <div class="card">
    <h2>honk 节点 <span class="badge" id="nodes">0</span> <span class="badge" id="honk-ver" style="font-size:9px">-</span></h2>
    <div id="groups"></div>
  </div>
  <div class="card">
    <h2>分流规则命中</h2>
    <div id="rules"><div class="row"><span class="k">等待连接数据…</span></div></div>
  </div>
  <div class="card" style="grid-column:1/-1">
    <h2>设备访问（DNS） <span class="badge" id="dnslog-ts">加载中</span></h2>
    <div style="display:flex;gap:6px;align-items:center;margin-bottom:6px;flex-wrap:wrap">
      <select id="dnslog-client" onchange="loadDnsLog()" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:2px 6px;font-size:11px;max-width:220px"><option value="">全部设备</option></select>
      <select id="dnslog-hours" onchange="loadDnsLog()" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:2px 6px;font-size:11px">
        <option value="1">最近 1 小时</option>
        <option value="6">最近 6 小时</option>
        <option value="24" selected>最近 24 小时</option>
        <option value="168">最近 7 天</option>
      </select>
      <button onclick="loadDnsLog()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">刷新</button>
      <span id="dnslog-total" style="font-size:10px;color:#8b949e"></span>
    </div>
    <div id="dns-health" style="display:flex;gap:8px;font-size:9px;color:#8b949e;margin-bottom:6px;flex-wrap:wrap;align-items:center"></div>
    <div style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.4fr);gap:10px">
      <div>
        <div style="font-size:10px;color:#8b949e;margin-bottom:3px">常访问域名</div>
        <div style="display:flex;gap:6px;padding:0 2px 2px;border-bottom:1px solid #21262d;color:#6e7681;font-size:9px"><span style="min-width:34px;text-align:right">次数</span><span style="flex:1 1 auto">域名</span><span style="flex:0 0 auto">APP/服务</span></div>
        <div id="dnslog-top" style="font-size:10px;max-height:190px;overflow-y:auto;padding-right:12px"><div class="row"><span class="k">加载中…</span></div></div>
      </div>
      <div>
        <div style="font-size:10px;color:#8b949e;margin-bottom:3px">最近查询</div>
        <div style="display:flex;gap:6px;padding:0 2px 2px;border-bottom:1px solid #21262d;color:#6e7681;font-size:9px"><span>时间</span><span style="max-width:88px">设备</span><span style="flex:1 1 auto">域名</span><span style="flex:0 0 auto">APP/服务</span></div>
        <div id="dnslog-recent" style="font-size:10px;max-height:190px;overflow-y:auto;padding-right:12px"><div class="row"><span class="k">加载中…</span></div></div>
      </div>
    </div>
    <div style="border-top:1px solid #21262d;margin-top:8px;padding-top:6px">
      <div style="font-size:10px;color:#8b949e;margin-bottom:3px">TLS SNI（HTTPS 域名） <span id="sni-total" style="color:#6e7681"></span></div>
      <div style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.4fr);gap:10px">
        <div>
          <div style="display:flex;gap:6px;padding:0 2px 2px;border-bottom:1px solid #21262d;color:#6e7681;font-size:9px"><span style="min-width:34px;text-align:right">次数</span><span style="flex:1 1 auto">SNI 域名</span><span style="flex:0 0 auto">APP/服务</span></div>
          <div id="sni-top" style="font-size:10px;max-height:150px;overflow-y:auto;padding-right:12px"><div class="row"><span class="k">加载中…</span></div></div>
        </div>
        <div>
          <div style="display:flex;gap:6px;padding:0 2px 2px;border-bottom:1px solid #21262d;color:#6e7681;font-size:9px"><span>时间</span><span style="max-width:88px">设备</span><span style="flex:1 1 auto">SNI 域名</span><span style="flex:0 0 auto">APP/服务</span></div>
          <div id="sni-recent" style="font-size:10px;max-height:150px;overflow-y:auto;padding-right:12px"><div class="row"><span class="k">加载中…</span></div></div>
        </div>
      </div>
    </div>
    <div style="border-top:1px solid #21262d;margin-top:8px;padding-top:6px">
      <div style="font-size:10px;color:#8b949e;margin-bottom:3px">连接行为（NetFlow，最近约 5 分钟）</div>
      <div id="flowdev-summary" style="font-size:10px;color:#8b949e;margin-bottom:3px">选择设备查看</div>
      <div style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:10px">
        <div>
          <div style="display:flex;gap:6px;padding:0 2px 2px;border-bottom:1px solid #21262d;color:#6e7681;font-size:9px"><span style="flex:1 1 auto">目标 IP / 归属（按流量）</span><span style="flex:0 0 auto">流量</span></div>
          <div id="flowdev-ip" style="font-size:10px;max-height:120px;overflow-y:auto;padding-right:12px"><div class="row"><span class="k">暂无数据</span></div></div>
        </div>
        <div>
          <div style="display:flex;gap:6px;padding:0 2px 2px;border-bottom:1px solid #21262d;color:#6e7681;font-size:9px"><span style="flex:1 1 auto">目标端口（按流量）</span><span style="flex:0 0 auto">流量</span></div>
          <div id="flowdev-port" style="font-size:10px;max-height:120px;overflow-y:auto;padding-right:12px"><div class="row"><span class="k">暂无数据</span></div></div>
        </div>
      </div>
      <div style="font-size:9px;color:#6e7681;margin-top:3px">IP 归属：iptoasn.com（开源 IP→ASN 数据）</div>
    </div>
    <div style="font-size:9px;color:#6e7681;margin-top:5px">被动采集客户端明文 DNS；DoH/DoT/QUIC 查询可能不在其中。APP 为域名推断，不是精确识别。</div>
  </div>
</div>


<div class="grid">
  <div class="card">
    <h2>控制台 <span class="badge" id="ctl-status">就绪</span></h2>
    <div class="ctl-grid">
      <div>
        <div class="ctl-title">服务控制</div>
        <div class="ctl-btns">
          <button class="btn" onclick="act('restart_service','honk',1)">重启 honk</button>
          <button class="btn" onclick="act('restart_service','honk-nat',1)">重启 NAT</button>
          <button class="btn" onclick="act('redial',null,1)">重新拨号</button>
          <button class="btn danger" onclick="act('stop_pppoe',null,2)">断开拨号</button>
          <button class="btn" onclick="act('speedtest',null,0)">一键测速</button>
          <button class="btn" onclick="act('reload_firewall',null,1)">重载防火墙</button>
          <button class="btn" onclick="act('restart_service','dhcp6c-ppp0',1)">重取 IPv6</button>
          <button class="btn" onclick="act('restart_service','radvd',0)">重启 radvd</button>
          <button class="btn" onclick="act('restart_service','kea-dhcp4-server',1)">重启 DHCP</button>
        </div>
      </div>
      <div>
        <div class="ctl-title">PPPoE 账号</div>
        <button class="btn" onclick="openPppoeModal()">打开 PPPoE 设置</button>
        <div class="ctl-hint">修改账号密码并重拨；在弹窗中操作</div>
      </div>
      <div>
        <div class="ctl-title">代理节点切换</div>
        <div class="ctl-row">
          <select id="ctl-group" onchange="fillNodeSelect()"></select>
          <select id="ctl-node"></select>
          <button class="btn" onclick="switchNode()">切换</button>
        </div>
        <div class="ctl-hint">selector 组（gemini / youtube 等）：手动选择会保持；url_test 组按延迟自动优选，手动切换会被覆盖</div>
      </div>
      <div>
        <div class="ctl-title">安全 / 诊断</div>
        <div class="ctl-btns">
          <button class="btn danger" onclick="act('flush_banned',null,1)">清空封禁列表</button>
          <select id="ctl-log-src" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:2px 6px;border-radius:4px;font-size:10px">
            <option value="honk">honk</option>
            <option value="pppoe">pppoe</option>
            <option value="ipv4-firewall">ipv4-firewall</option>
            <option value="ipv6-firewall">ipv6-firewall</option>
            <option value="kea-dhcp4-server">kea-dhcp4-server</option>
            <option value="radvd">radvd</option>
            <option value="dhcp6c-ppp0">dhcp6c-ppp0</option>
            <option value="dae0-mtu">dae0-mtu</option>
            <option value="honk-nat">honk-nat</option>
            <option value="modem-nat">modem-nat</option>
          </select>
          <button class="btn" onclick="showCtlLog()">查看日志</button>
        </div>
      </div>
    </div>
    <pre id="ctl-output" class="ctl-out">（操作结果会显示在这里）</pre>
  </div>
</div>

<div class="grid">
  <div class="card">
    <h2>IPv6 状态</h2>
    <div class="row"><span class="k">LAN (ens17)</span><span id="v6-lan" class="v6">-</span></div>
    <div class="row"><span class="k">WAN (ppp0)</span><span id="v6-wan" class="v6">-</span></div>
    <div class="row"><span class="k">默认网关</span><span id="v6-gw" class="v6">-</span></div>
    <div class="row"><span class="k">RDNSS 地址</span><span id="v6-rdnss" class="v6">-</span></div>
  </div>
  <div class="card">
    <h2>MSS 钳位 <span class="badge" id="mss-state">-</span></h2>
    <div class="row"><span class="k">forward 链规则</span><span id="mss-rule">-</span></div>
    <div class="row"><span class="k">所有 SYN / 已钳位</span><span id="mss-hits">-</span></div>
    <div class="row"><span class="k">漏命中</span><span id="mss-miss">-</span></div>
    <div style="font-size:10px;color:#6e7681;margin-top:2px">漏命中不再增长 = 正常（历史静态计数）</div>
    <div class="row"><span class="k">ppp0 MTU</span><span id="mss-mtu">-</span></div>
    <div class="row"><span class="k">radvd AdvLinkMTU</span><span id="mss-radvd">-</span></div>
    <div class="row"><span class="k">预期 IPv4 MSS</span><span id="mss-v4">-</span></div>
    <div class="row"><span class="k">预期 IPv6 MSS</span><span id="mss-v6">-</span></div>
    <div class="row"><span class="k">严重告警</span><span id="mss-alert">-</span></div>
    <div class="row"><span class="k">警告</span><span id="mss-warn">-</span></div>
    <div class="row"><span class="k">数据新鲜度</span><span id="data-age">-</span></div>
        <div style="margin-top:6px"><button onclick="resetCounters()" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">计数器清零</button></div>
    <div style="margin-top:6px;font-size:11px;color:#8b949e">
      规则由 honk-nat.service 创建·重载 ipv4/ipv6 防火墙不影响·日志 /var/log/netdash-mss.log
    </div>
  </div>
  <div class="card">
    <h2>系统</h2>
    <div class="row"><span class="k">磁盘 /</span><span id="disk">-</span></div>
    <div class="row"><span class="k">inode / 监听端口</span><span id="sys-info">-</span></div>
    <div class="row"><span class="k">NTP 同步</span><span id="ntp">-</span></div>
    <div class="row"><span class="k">NTP 授时</span><span id="ntp-clients-count" style="font-size:11px;color:#8b949e">-</span></div>
    <div style="margin-top:6px"><button onclick="openHealthCheck()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:3px 9px;cursor:pointer;font-size:10px">🩺 网络体检</button></div>
    <div id="ntp-clients" style="font-size:10px;margin-top:2px;max-height:92px;overflow-y:auto;color:#8b949e;border-bottom:1px solid #21262d;padding-bottom:3px;padding-right:8px">暂无</div>
    <div class="row"><span class="k">ARP 条目</span><span id="arp">-</span></div>
    <div class="row"><span class="k">运行时间</span><span id="uptime2">-</span></div>
    <div class="row"><span class="k">开机耗时</span><span id="boot">-</span></div>
    <div style="margin-top:6px;font-size:12px;color:#8b949e">进程 Top（CPU）</div>
    <div id="procs"></div>
  </div>
</div>

<div class="grid">
  <div class="card">
    <h2 title="首字节 TTFB = DNS + TCP 建连 + TLS 握手 + 服务器处理；不是 ping">服务连通性 <span class="badge" id="svc-ts">检测中</span> <button id="svc-refresh-btn" onclick="refreshServices()" style="margin-left:auto;background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:1px 8px;cursor:pointer;font-size:10px">手动刷新</button></h2>
    <div style="overflow-x:auto">
      <table style="width:100%;min-width:620px;border-collapse:collapse;font-size:10px;table-layout:auto">
        <thead>
          <tr style="color:#6e7681;font-size:9px;border-bottom:1px solid #30363d">
            <th style="text-align:left;padding:3px 4px;font-weight:500" title="服务名称">服务</th>
            <th style="text-align:left;padding:3px 4px;font-weight:500" title="HTTP 状态">状态</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="DNS 域名解析耗时（time_namelookup）">DNS</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="TCP 连接建立耗时（time_connect - time_namelookup）">TCP 建连</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="TLS 握手耗时（time_appconnect - time_connect）">TLS 握手</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="等待站点返回首字节（time_starttransfer - time_appconnect）">服务器</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="首字节 TTFB = DNS + TCP 建连 + TLS 握手 + 服务器（time_starttransfer）">首字节</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="页面内容下载耗时（time_total - time_starttransfer）">传输</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="整个 HTTP 请求总耗时（time_total）">总耗时</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="页面字节 / 传输耗时，不是带宽">速度</th>
            <th style="text-align:right;padding:3px 4px;font-weight:500" title="实际下载的页面字节数（压缩后）">页面</th>
          </tr>
        </thead>
        <tbody id="svc-list"><tr><td colspan="11" style="padding:6px 4px;color:#8b949e">等待探测…</td></tr></tbody>
      </table>
    </div>
    <div id="svc-legend" style="font-size:9px;color:#6e7681;line-height:1.6;border-top:1px solid #21262d;margin-top:6px;padding-top:5px">
      首字节 = DNS + TCP 建连 + TLS 握手 + 服务器处理 · 总耗时 = 首字节 + 传输 · 速度 = 页面大小 / 传输时间（不是 ping；悬停看 URL/HTTP）
    </div>
  </div>
  <div class="card">
    <h2>TCP 连接 / 流量 / 防火墙</h2>
    <div class="row"><span class="k">TCP 建立 / TIME_WAIT</span><span id="tcp-st">-</span></div>
    <div class="row"><span class="k">TCP orphaned</span><span id="tcp-orph">-</span></div>
    <div class="row"><span class="k">代理流量 上/下</span><span id="proxy-traffic">-</span></div>
    <div class="row"><span class="k">直连流量 上/下</span><span id="direct-traffic">-</span></div>
    <div style="border-top:1px solid #21262d;margin-top:6px;padding-top:5px;font-size:10px;color:#8b949e">防火墙 / 安全</div>
    <div class="row"><span class="k">动态封禁 IPv4</span><span id="b4">-</span></div>
    <div class="row"><span class="k">动态封禁 IPv6</span><span id="b6">-</span></div>
    <div class="row"><span class="k">放行已建立连接（包）</span><span id="nft-est">-</span></div>
    <div class="row"><span class="k">SSH 超限拦截</span><span id="nft-ssh">-</span></div>
    <div class="row"><span class="k">IP 冲突</span><span id="ip-conf">-</span></div>
  </div>
</div>

<div class="grid">
  <div class="card">
    <h2>连接 Top 设备 <small style='font-size:11px;color:#8b949e'>活跃连接数</small></h2>
    <div id="top-dev"><div class="row"><span class="k">等待数据…</span></div></div>
  </div>
  <div class="card">
    <h2>连接 Top 域名 <small style='font-size:11px;color:#8b949e'>活跃连接数</small></h2>
    <div id="top-host"><div class="row"><span class="k">等待数据…</span></div></div>
  </div>
</div>

    <div class="grid">
      <div class="card">
        <h2>流量 Top 设备 <small style="font-size:11px;color:#8b949e">实时速率</small></h2>
        <div id="flow-top"><div class="row"><span class="k">等待数据…</span></div></div>
      </div>
      <div class="card">
        <h2>历史流量 <span class="badge" id="hist-badge">1h</span></h2>
        <div style="margin-bottom:6px;display:flex;gap:6px">
          <button onclick="loadHistory('1h')" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:11px">1 小时</button>
          <button onclick="loadHistory('24h')" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:11px">24 小时</button>
        </div>
        <div style="font-size:10px;color:#8b949e;margin-bottom:2px">下行<span style="color:#6e7681;margin-left:6px">纵轴 速率（B/s→KB/MB 自动）· 横轴 时间</span></div>
        <canvas id="hist-rx" style="height:86px;width:100%"></canvas>
        <div style="font-size:10px;color:#8b949e;margin:4px 0 2px">上行</div>
        <canvas id="hist-tx" style="height:68px;width:100%"></canvas>
      </div>
      <div class="card">
        <h2>NetFlow 流量 Top <span class="badge" id="nf-file">-</span></h2>
        <div style="font-size:10px;color:#8b949e;margin-bottom:4px">最近 5 分钟 · 采样 1:100（LAN 侧）</div>
        <div style="display:flex;gap:10px">
          <div style="flex:1 1 auto;min-width:0">
            <div style="font-size:10px;color:#6e7681;margin-bottom:2px">源设备</div>
            <div id="nf-src" style="font-size:11px;max-height:150px;overflow-y:auto"><div class="row"><span class="k">加载中…</span></div></div>
          </div>
          <div style="flex:0 0 36%;min-width:0">
            <div style="font-size:10px;color:#6e7681;margin-bottom:2px">协议</div>
            <div id="nf-proto" style="font-size:11px;max-height:150px;overflow-y:auto"><div class="row"><span class="k">加载中…</span></div></div>
          </div>
        </div>
      </div>
      <div class="card">
        <h2>唤醒（WOL）</h2>
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
          <select id="wol-sel" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:4px 8px;border-radius:4px;font-size:12px;max-width:180px"><option value="">选择设备…</option></select>
          <input id="wol-mac" placeholder="或手动填 MAC" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:4px 8px;border-radius:4px;font-size:12px;width:150px">
          <button onclick="doWol()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:4px 12px;cursor:pointer;font-size:12px">唤醒</button>
        </div>
        <div style="font-size:10px;color:#8b949e;margin-top:6px">发送魔术包（UDP 9 广播）；目标机需网卡支持 WoL 且与本网关同网段</div>
      </div>
    </div>
    <div class="grid">
      <div class="card">
        <h2>静态 ARP 绑定 <span class="badge" id="arp-cnt">0</span></h2>
        <div id="arp-binds" style="max-height:200px;overflow-y:auto;font-size:11px"></div>
      </div>
      <div class="card">
        <h2>DHCP 配置检查 <span class="badge" id="dhcp-chk">-</span></h2>
        <div id="dhcp-issues" style="font-size:11px;max-height:200px;overflow-y:auto"><div class="row"><span class="k">检查中…</span></div></div>
        <div style="margin-top:6px"><button onclick="checkDhcp()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">重新检查</button></div>
      </div>
    </div>
    <div class="grid">
      <div class="card">
        <h2>黑名单管理 <span class="badge" id="bl-cnt">0</span></h2>
        <div id="bl-list" style="max-height:200px;overflow-y:auto;font-size:11px"><div class="row"><span class="k">加载中…</span></div></div>
        <div style="margin-top:6px"><button onclick="clearBl()" style="background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">全部解除</button></div>
      </div>
      <div class="card">
        <h2>备份 / 恢复</h2>
        <div style="font-size:11px;color:#8b949e;line-height:1.7">备份包含：Kea 配置/租约、dhcpd.conf、devices.json、blacklist.json、known_macs.json、alerts.json、网卡配置</div>
        <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <a href="/api/backup" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:4px 12px;text-decoration:none;font-size:12px">⬇ 下载备份</a>
          <input type="file" id="restore-file" accept=".gz,.tgz,application/gzip" style="font-size:11px;color:#8b949e;max-width:170px">
          <button onclick="doRestore()" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:4px 10px;cursor:pointer;font-size:11px">恢复</button>
        </div>
        <div style="font-size:10px;color:#8b949e;margin-top:6px">恢复前会自动备份当前文件（.bak-restore-时间戳）</div>
      </div>
      <div class="card">
        <h2>告警设置</h2>
        <div style="display:flex;gap:6px;align-items:center;margin-bottom:6px">
          <span style="color:#8b949e;font-size:12px">国外中断阈值</span>
          <input id="al-foreign" type="number" min="0.25" max="72" step="0.25" style="width:70px;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:3px 6px;border-radius:4px;font-size:12px">
          <span style="color:#8b949e;font-size:11px">小时</span>
          <span style="font-size:10px;color:#6e7681">连续不通超过该时长才告警</span>
        </div>
        <label style="display:flex;align-items:center;gap:8px;color:#c9d1d9;font-size:12px;margin:4px 0;cursor:pointer">
          <input type="checkbox" id="al-newdev" style="accent-color:#58a6ff"> 新设备上线微信通知
        </label>
        <label style="display:flex;align-items:center;gap:8px;color:#c9d1d9;font-size:12px;margin:4px 0;cursor:pointer">
          <input type="checkbox" id="al-ipconf" style="accent-color:#58a6ff"> IP 冲突微信通知
        </label>
        <label style="display:flex;align-items:center;gap:8px;color:#c9d1d9;font-size:12px;margin:4px 0;cursor:pointer">
          <input type="checkbox" id="al-honk" style="accent-color:#58a6ff"> honk / honk-nat / TC 核心链路异常
        </label>
        <label style="display:flex;align-items:center;gap:8px;color:#c9d1d9;font-size:12px;margin:4px 0;cursor:pointer">
          <input type="checkbox" id="al-dhcp" style="accent-color:#58a6ff"> DHCP 服务停止
        </label>
        <label style="display:flex;align-items:center;gap:8px;color:#c9d1d9;font-size:12px;margin:4px 0;cursor:pointer">
          <input type="checkbox" id="al-pool" style="accent-color:#58a6ff"> DHCP 地址池即将耗尽（≥85% 或剩余 ≤20）
        </label>
        <label style="display:flex;align-items:center;gap:8px;color:#c9d1d9;font-size:12px;margin:4px 0;cursor:pointer">
          <input type="checkbox" id="al-keydev" style="accent-color:#58a6ff"> 关键设备离线微信通知
        </label>
        <div style="display:flex;gap:6px;align-items:center;margin:2px 0 4px 4px;flex-wrap:wrap">
          <span style="color:#8b949e;font-size:11px">关键设备离线阈值</span>
          <input id="al-keymins" type="number" min="5" max="120" step="1" value="20" style="width:56px;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:2px 6px;border-radius:4px;font-size:11px">
          <span style="font-size:11px;color:#8b949e">分钟</span>
          <span style="font-size:10px;color:#6e7681">连续离线超过该时长才告警</span>
        </div>
        <div style="display:flex;gap:8px;align-items:center;margin:4px 0 4px 4px;flex-wrap:wrap">
          <button onclick="openKeyDevPicker()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 10px;cursor:pointer;font-size:11px">选择关键设备</button>
          <span id="al-keydev-count" style="font-size:10px;color:#8b949e"></span>
        </div>
        <div id="al-keydev-summary" style="margin:0 0 4px 4px;max-height:66px;overflow-y:auto;font-size:10px;line-height:1.6;color:#8b949e"></div>
        <div style="display:flex;gap:6px;align-items:center;margin:6px 0;flex-wrap:wrap">
          <span style="color:#8b949e;font-size:12px">临时静默</span>
          <input id="al-mute" type="number" min="1" max="72" value="2" style="width:56px;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:2px 6px;border-radius:4px;font-size:11px">
          <span style="font-size:11px;color:#8b949e">小时</span>
          <button onclick="muteAlerts()" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">静默</button>
          <button onclick="unmuteAlerts()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">取消静默</button>
          <span id="al-mute-state" style="font-size:10px;color:#8b949e"></span>
        </div>
        <div style="display:flex;gap:6px;align-items:center;margin:6px 0;flex-wrap:wrap">
          <span style="color:#8b949e;font-size:12px">维护模式</span>
          <span id="al-maint-state" style="font-size:10px;color:#8b949e">（未开启）</span>
          <button onclick="maintStart()" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">维护 1 小时</button>
          <button onclick="maintEnd()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">结束维护</button>
        </div>
        <div style="margin-top:6px;display:flex;gap:8px;flex-wrap:wrap">
          <button onclick="saveAlertCfg()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:4px 12px;cursor:pointer;font-size:11px">保存设置</button>
          <button onclick="testWecom()" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:4px 12px;cursor:pointer;font-size:11px">测试微信通知</button>
        </div>
      </div>
    </div>
    <div class="grid">
          <div style="flex:0 0 36%;min-width:0">
            <div style="font-size:10px;color:#6e7681;margin-bottom:2px">协议</div>
            <div id="nf-proto" style="font-size:11px;max-height:150px;overflow-y:auto"><div class="row"><span class="k">加载中…</span></div></div>
          </div>
        </div>
      </div>
      <div class="card">
        <h2>定时任务 <span class="badge" id="cron-cnt">0</span></h2>
        <div id="cron-list" style="font-size:10px;max-height:190px;overflow-y:auto"><div class="row"><span class="k">加载中…</span></div></div>
        <div id="cron-log" style="display:none;font-size:9px;color:#8b949e;background:#0d1117;border:1px solid #30363d;border-radius:4px;margin-top:4px;padding:4px;max-height:140px;overflow:auto;white-space:pre-wrap;font-family:monospace"></div>
      </div>
      <div class="card">
        <h2>API Token <span class="badge">给 HASS / Node-RED</span></h2>
        <button class="btn" onclick="openApiTokenModal()">打开 API Token 设置</button>
        <div class="ctl-hint">只读接口可用 ?token=xxx 或 Authorization: Bearer xxx</div>
      </div>
        </div>
      </div>
    </div>
<div class="grid">
  <div class="card">
    <h2>全部代理节点 <span class="badge" id="node-cnt">0</span></h2>
    <div id="node-list" style="max-height:260px;overflow-y:auto;columns:2;column-gap:24px"></div>
  </div>
</div>

<div class="grid">
  <div class="card">
    <h2 style="display:flex;align-items:center;gap:10px">命令行工具 <span class="badge">SSH 到 PVE 192.168.1.3 执行</span>
      <a href="/doc" style="margin-left:auto;font-size:12px;color:#58a6ff;text-decoration:none">📖 完整文档</a>
    </h2>
    <div class="cmd-grid">
      <div>
        <div class="cmd-head">/root/gw.sh — 网关控制</div>
        <div class="cmd-sub">查询</div>
        <div class="cmd-row"><code>/root/gw.sh</code><span>查看完整状态（默认）</span></div>
        <div class="cmd-row"><code>/root/gw.sh status</code><span>查看完整状态</span></div>
        <div class="cmd-row"><code>/root/gw.sh watch</code><span>实时监控（每 2 秒刷新）</span></div>
        <div class="cmd-row"><code>/root/gw.sh test</code><span>完整连通性测试</span></div>
        <div class="cmd-sub">拨号</div>
        <div class="cmd-row"><code>/root/gw.sh dial</code><span>拨号（连接 PPPoE）</span></div>
        <div class="cmd-row danger"><code>/root/gw.sh hangup</code><span>断开拨号 ⚠️ 会断网（需输入 yes 确认）</span></div>
        <div class="cmd-sub">服务 / 虚拟机</div>
        <div class="cmd-row"><code>/root/gw.sh restart</code><span>重启网关服务（PPPoE + NAT + honk）</span></div>
        <div class="cmd-row"><code>/root/gw.sh start</code><span>启动网关 VM</span></div>
        <div class="cmd-row danger"><code>/root/gw.sh stop</code><span>关闭网关 VM ⚠️ 会断网（需输入 yes 确认）</span></div>
        <div class="cmd-row danger"><code>/root/gw.sh reboot</code><span>重启网关 VM ⚠️ 断网 1-2 分钟（需输入 yes 确认）</span></div>
      </div>
      <div>
        <div class="cmd-head">/root/net-status.sh — 网络诊断</div>
        <div class="cmd-sub">诊断</div>
        <div class="cmd-row"><code>/root/net-status.sh</code><span>单次诊断</span></div>
        <div class="cmd-row"><code>/root/net-status.sh watch</code><span>实时监控</span></div>
        <div class="cmd-row"><code>/root/net-status.sh fix</code><span>自动修复</span></div>
        <div class="cmd-note">
          <b>诊断项：</b>路由器 VM / 物理网口 / PPPoE 拨号 / 默认路由 / 关键服务 / 连通性 / 诊断结论
        </div>
        <div class="cmd-note" style="margin-top:8px">
          <b>提示：</b>网关 VM 的 SSH 地址是 <code style="background:none;border:none;padding:0">root@192.168.1.46</code>，
          面板地址是 <code style="background:none;border:none;padding:0">http://192.168.1.5:8888</code>
        </div>
      </div>
    </div>
  </div>
</div>

<script>
function fmt(n){ if(n>=1048576) return (n/1048576).toFixed(2)+' MB'; if(n>=1024) return (n/1024).toFixed(1)+' KB'; return n; }
function mbps(bps){ return (bps*8/1e6).toFixed(1); }

function fmtRate(v){
  if (v >= 1048576) return (v/1048576).toFixed(1) + ' MB/s';
  if (v >= 1024) return (v/1024).toFixed(1) + ' KB/s';
  return Math.round(v) + ' B/s';
}
function niceMax(v){
  if (!(v > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const n = v / p;
  const m = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
  return m * p;
}
function drawHistChart(canvas, pts, key, color){
  if (!canvas) return;
  const dpr = window.devicePixelRatio || 1;
  const ctx = canvas.getContext('2d');
  const w = canvas.width = canvas.clientWidth * dpr;
  const h = canvas.height = canvas.clientHeight * dpr;
  ctx.clearRect(0, 0, w, h);
  const padL = 66*dpr, padR = 10*dpr, padT = 8*dpr, padB = 18*dpr;
  const pw = Math.max(1, w - padL - padR), ph = Math.max(1, h - padT - padB);
  ctx.font = (10*dpr) + 'px -apple-system,Segoe UI,sans-serif';
  ctx.textBaseline = 'middle';
  if (!pts || !pts.length) {
    ctx.fillStyle = '#8b949e'; ctx.textAlign = 'center';
    ctx.fillText('暂无数据（每分钟采样 1 点）', w/2, (h-padB)/2);
    return;
  }
  const arr = pts.map(p => p[key] || 0);
  const mx = niceMax(Math.max.apply(null, arr.concat([1])));
  // 横向网格 + 纵轴刻度
  ctx.strokeStyle = '#21262d'; ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = padT + ph*i/4;
    ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
    const v = mx * (1 - i/4);
    ctx.textAlign = 'right'; ctx.fillStyle = '#8b949e';
    ctx.fillText(fmtRate(v), padL - 6*dpr, y);
  }
  // 折线 + 填充
  const t0 = pts[0].t || 0, t1 = pts[pts.length-1].t || (t0 + 1);
  const span = Math.max(1, t1 - t0);
  const px = p => padL + (((p.t || t0) - t0) / span) * pw;
  const py = v => padT + ph - (v/mx) * ph;
  ctx.strokeStyle = color; ctx.lineWidth = 2*dpr;
  ctx.beginPath();
  pts.forEach((p, i) => {
    const x = px(p), y = py(arr[i]);
    i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
  });
  ctx.stroke();
  ctx.lineTo(px(pts[pts.length-1]), padT + ph);
  ctx.lineTo(padL, padT + ph);
  ctx.closePath();
  ctx.fillStyle = color + '22'; ctx.fill();
  // 横轴时间刻度（HH:MM）
  const p2 = n => (n < 10 ? '0' : '') + n;
  for (let i = 0; i <= 3; i++) {
    const fr = i/3;
    const x = padL + pw*fr;
    const d = new Date((t0 + span*fr) * 1000);
    const lb = p2(d.getHours()) + ':' + p2(d.getMinutes());
    ctx.fillStyle = '#8b949e';
    ctx.textAlign = (i === 0) ? 'left' : (i === 3) ? 'right' : 'center';
    ctx.fillText(lb, x, h - padB/2);
  }
}
function drawLine(canvas, arr, color, max){
  const ctx = canvas.getContext('2d');
  const w = canvas.width = canvas.clientWidth * (window.devicePixelRatio||1);
  const h = canvas.height = canvas.clientHeight * (window.devicePixelRatio||1);
  ctx.clearRect(0,0,w,h);
  if(!arr.length) return;
  const mx = Math.max(max||0, ...arr, 1);
  // 网格
  ctx.strokeStyle='#21262d'; ctx.lineWidth=1;
  for(let i=0;i<=4;i++){ const y=h*i/4; ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(w,y); ctx.stroke(); }
  // 折线
  ctx.strokeStyle=color; ctx.lineWidth=2*(window.devicePixelRatio||1);
  ctx.beginPath();
  arr.forEach((v,i)=>{
    const x = w*i/(arr.length-1||1);
    const y = h - (v/mx)*h*0.95;
    i? ctx.lineTo(x,y) : ctx.moveTo(x,y);
  });
  ctx.stroke();
  // 填充
  ctx.lineTo(w,h); ctx.lineTo(0,h); ctx.closePath();
  ctx.fillStyle = color+'22'; ctx.fill();
}

let _cmHist = [];
async function loadCpuMemHist(){
  try{
    const r = await fetch('/api/cpu_mem_hist');
    const j = await r.json();
    if(!Array.isArray(j.points)) return;
    _cmHist = j.points.map(p => ({t: (Number(p.t)||0)*1000, cpu: Number(p.cpu)||0, mem: Number(p.mem)||0})).filter(p => p.t > 0);
    drawCpuMemChart();
  }catch(e){}
}
function drawCpuMemChart(){
  const c = document.getElementById('cpu-mem-chart');
  if(!c) return;
  const dpr = window.devicePixelRatio || 1;
  const w = c.clientWidth || 320, h = c.clientHeight || 150;
  c.width = Math.max(1, Math.round(w * dpr));
  c.height = Math.max(1, Math.round(h * dpr));
  const ctx = c.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const ml = 34, mr = 8, mt = 8, mb = 18;
  const pw = w - ml - mr, ph = h - mt - mb;
  const now = Date.now(), span = 15 * 60 * 1000;
  const px = t => ml + pw * (1 - (now - t) / span);
  const py = v => mt + ph * (1 - Math.max(0, Math.min(100, v)) / 100);

  ctx.font = '9px monospace';
  ctx.textBaseline = 'middle';
  ctx.textAlign = 'right';
  for(let i = 0; i <= 4; i++){
    const val = 100 - i * 25;
    const y = mt + ph * i / 4;
    ctx.strokeStyle = '#21262d';
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(ml, y); ctx.lineTo(w - mr, y); ctx.stroke();
    ctx.fillStyle = '#6e7681';
    ctx.fillText(val + '%', ml - 4, y);
  }
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';
  for(let i = 0; i <= 5; i++){
    const x = ml + pw * i / 5;
    ctx.fillStyle = '#6e7681';
    ctx.fillText(i === 5 ? '现在' : '-' + (15 - i * 3) + 'm', x, mt + ph + 4);
  }

  const arr = _cmHist.filter(p => p.t >= now - span);
  if(arr.length < 2) return;
  const drawOne = (key, color) => {
    ctx.beginPath();
    arr.forEach((p, i) => {
      const x = px(p.t), y = py(p[key]);
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.lineTo(px(arr[arr.length - 1].t), mt + ph);
    ctx.lineTo(px(arr[0].t), mt + ph);
    ctx.closePath();
    ctx.fillStyle = color + '18';
    ctx.fill();
  };
  drawOne('cpu', '#58a6ff');
  drawOne('mem', '#3fb950');
}

function drawCores(cores){
  const el = document.getElementById('cores');
  if(el.children.length !== cores.length){
    el.innerHTML = cores.map((_,i)=>`<div class="bar"><span>CPU${i}</span><i></i></div>`).join('');
  }
  cores.forEach((v,i)=>{
    const bar = el.children[i].querySelector('i');
    bar.style.height = Math.max(0, Math.min(100, v)) + '%';
    bar.style.background = v>80 ? 'linear-gradient(180deg,#f85149,#da3633)' : 'linear-gradient(180deg,#58a6ff,#1f6feb)';
  });
}

// ── 设备编辑（名称/类型/ARP 绑定）──
async function resetCounters() {
  if (!confirm('把「MSS 计数 / 放行连接数」显示清零（只重置显示基线，不影响防护）？')) return;
  try {
    const r = await fetch('/api/counters_reset', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
  } catch(e) { alert('请求失败: ' + e); }
}
async function loadFpFollow() {
  try {
    const r = await fetch('/api/fp_follow');
    const j = await r.json();
    const cb = document.getElementById('fp-follow');
    if (cb) cb.checked = !!j.enabled;
  } catch(e) {}
}
async function setFpFollow(el) {
  try {
    const r = await fetch('/api/fp_follow', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({enabled: !!el.checked})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
  } catch(e) { alert('失败: ' + e); }
}
async function dhcpCtl(action) {
  if (action === 'stop' && !confirm('停止 DHCP 后，新设备将无法获取 IP（已连接的设备不受影响）。确定？')) return;
  const label = {start:'启动', stop:'停止', restart:'重启'}[action] || action;
  try {
    const r = await fetch('/api/dhcp', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action: action})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || label));
  } catch(e) { alert('请求失败: ' + e); }
}
async function dhcpSetLease() {
  const sel = document.getElementById('dhcp-lease');
  const h = Number(sel.value);
  sel.dataset.touched = '1';
  if (!confirm('把 DHCP 租期改为 ' + h + ' 小时？会重启 DHCP 服务（已连接设备不受影响）。')) return;
  try {
    const r = await fetch('/api/dhcp', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'set_lease', hours: h})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
  } catch(e) { alert('请求失败: ' + e); }
}
function _drawDhcpHist(series) {
  const cv = document.getElementById('c5');
  if (!cv) return;
  const dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth || 280, h = 46;
  if (cv.width !== Math.round(w*dpr) || cv.height !== Math.round(h*dpr)) {
    cv.width = Math.round(w*dpr); cv.height = Math.round(h*dpr); cv.style.height = h + 'px';
  }
  const g = cv.getContext('2d');
  if (!g) return;
  g.setTransform(dpr,0,0,dpr,0,0);
  g.clearRect(0,0,w,h);
  if (!series || series.length < 2) {
    g.fillStyle = '#6e7681'; g.font = '10px sans-serif';
    const _n = series ? series.length : 0;
    g.fillText(_n === 0 ? '历史采集中…（每 4 分钟 1 点）' : ('已采 1 点，第 2 点后开始画线（每 4 分钟）'), 8, h/2 + 3);
    return;
  }
  const pad = 3, n = series.length;
  const maxV = Math.max(5, ...series.map(function(p){return p.online||0;}), ...series.map(function(p){return p.leases||0;}));
  function draw(key, color) {
    g.beginPath();
    for (let i = 0; i < n; i++) {
      const x = pad + (w-2*pad) * (i/(n-1));
      const v = series[i][key] || 0;
      const y = h - pad - (h-2*pad) * (v/maxV);
      if (i === 0) g.moveTo(x,y); else g.lineTo(x,y);
    }
    g.strokeStyle = color; g.lineWidth = 1.4; g.stroke();
  }
  draw('online', '#3fb950');
  draw('leases', '#58a6ff');
  g.fillStyle = '#6e7681'; g.font = '9px sans-serif';
  g.fillText('在线 ' + (series[n-1].online||0) + ' / 租约 ' + (series[n-1].leases||0), pad, 10);
}
async function loadDhcpOpts() {
  const el = document.getElementById('dhcp-opts');
  if (!el) return;
  if (el.style.display === 'block') { el.style.display = 'none'; return; }
  el.style.display = 'block';
  try {
    const r = await fetch('/api/dhcp_options');
    const j = await r.json();
    const o = j.options || {};
    document.getElementById('opt-subnet').textContent = o.subnet || '-';
    document.getElementById('opt-router').textContent = o.router || '-';
    document.getElementById('opt-pool-start').value = o.pool_start || '';
    document.getElementById('opt-pool-end').value = o.pool_end || '';
    document.getElementById('opt-dns').value = o.dns || '';
    document.getElementById('opt-domain').value = o.domain_name || '';
    document.getElementById('opt-search').value = o.domain_search || '';
    document.getElementById('opt-ntp').value = o.ntp || '';
    document.getElementById('opt-next').value = o.next_server || '';
    document.getElementById('opt-boot').value = o.boot_file || '';
  } catch(e) { alert('读取失败: ' + e); }
}
async function saveDhcpOpts() {
  const body = {
    dns: document.getElementById('opt-dns').value.trim(),
    domain_name: document.getElementById('opt-domain').value.trim(),
    domain_search: document.getElementById('opt-search').value.trim(),
    ntp: document.getElementById('opt-ntp').value.trim(),
    next_server: document.getElementById('opt-next').value.trim(),
    boot_file: document.getElementById('opt-boot').value.trim(),
    pool_start: document.getElementById('opt-pool-start').value.trim(),
    pool_end: document.getElementById('opt-pool-end').value.trim()
  };
  try {
    const r = await fetch('/api/dhcp_options', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
  } catch(e) { alert('失败: ' + e); }
}
async function loadKeaHist() {
  const el = document.getElementById('kea-hist');
  if (!el) return;
  if (el.style.display === 'block') { el.style.display = 'none'; return; }
  el.style.display = 'block'; el.textContent = '加载中…';
  try {
    const r = await fetch('/api/kea_history');
    const j = await r.json();
    const items = j.items || [];
    el.innerHTML = items.length ? items.map(function(x){
      return '<div style="display:flex;justify-content:space-between;gap:8px;padding:2px 0;border-bottom:1px solid #21262d">' +
        '<span>' + x.ts + ' <span style="color:#6e7681">(' + x.tag + ')</span></span>' +
        '<button onclick="keaRestore(\'' + x.name + '\')" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:3px;padding:0 5px;cursor:pointer;font-size:9px">回滚</button></div>';
    }).join('') : '<div>暂无备份（面板改租期/固定绑定时会自动生成）</div>';
  } catch(e) { el.textContent = '加载失败: ' + e; }
}
async function keaRestore(name) {
  if (!confirm('把 Kea 配置回滚到 ' + name + '？\n会先备份当前配置，再校验并重启 DHCP（约 1~2 秒）。')) return;
  try {
    const r = await fetch('/api/kea_history', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({restore: name})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
    if (j.ok) { loadKeaHist(); }
  } catch(e) { alert('失败: ' + e); }
}
async function loadLeaseEvents() {
  const el = document.getElementById('lease-events');
  if (!el) return;
  try {
    const r = await fetch('/api/lease_events_recent?limit=8');
    const j = await r.json();
    const evs = j.events || [];
    const labels = {'lease4_renew':'续租','leases4_committed':'新租约/提交','lease4_release':'释放',
                    'lease4_expire':'过期','lease4_decline':'冲突拒绝','lease4_recover':'恢复'};
    const esc = s => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
    if (!evs.length) {
      el.innerHTML = '<span style="color:#6e7681">暂无（租约变化时出现）</span>';
    } else {
      el.innerHTML = evs.slice().reverse().map(e => {
        const t = new Date((e.ts||0)*1000).toLocaleTimeString('zh-CN',{hour12:false});
        const ev = labels[e.event] || e.event || '事件';
        const who = e.hostname || e.ip || e.mac || '-';
        return `<div style="display:flex;justify-content:space-between;gap:8px;padding:1px 0"><span><span style="color:#58a6ff">${t}</span> <span style="color:#d29922">${esc(ev)}</span> ${esc(who)}</span><span style="color:#6e7681">${esc(e.ip||'')}</span></div>`;
      }).join('');
    }
    const tsEl = document.getElementById('lease-events-ts');
    if (tsEl) tsEl.textContent = evs.length ? ('seq ' + (j.seq||'')) : '';
  } catch(e) {}
}
async function loadDhcpLogs() {
  const el = document.getElementById('dhcp-logs');
  if (el.style.display === 'block') { el.style.display = 'none'; return; }
  el.style.display = 'block';
  el.textContent = '加载中...';
  try {
    const r = await fetch('/api/dhcp_logs');
    const j = await r.json();
    const logs = j.logs || [];
    el.innerHTML = logs.slice(-30).map(l => {
      const esc = l.replace(/&/g,'&amp;').replace(/</g,'&lt;');
      return `<div style="padding:1px 0;border-bottom:1px solid #21262d">${esc}</div>`;
    }).join('') || '无日志';
  } catch (e) {
    el.textContent = '加载失败: ' + e;
  }
}
function fmtCnt(n) {
  n = Number(n) || 0;
  if (n >= 1e8) return (n/1e8).toFixed(2) + ' 亿';
  if (n >= 1e4) return (n/1e4).toFixed(1) + ' 万';
  return n.toLocaleString();
}
function _fmtBytes(b) {
  b = Number(b) || 0;
  if (b >= 1073741824) return (b/1073741824).toFixed(2) + ' GB';
  if (b >= 1048576) return (b/1048576).toFixed(2) + ' MB';
  if (b >= 1024) return (b/1024).toFixed(1) + ' KB';
  return b.toFixed(0) + ' B';
}
function _drawSpark(rx, tx) {
  const cv = document.getElementById('c1');
  if (!cv) return;
  window._spark = window._spark || [];
  window._spark.push({r: rx||0, t: tx||0});
  while (window._spark.length > 60) window._spark.shift();
  const dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth || 260, h = 84;
  if (cv.width !== Math.round(w*dpr) || cv.height !== Math.round(h*dpr)) {
    cv.width = Math.round(w*dpr); cv.height = Math.round(h*dpr); cv.style.height = h + 'px';
  }
  const g = cv.getContext('2d');
  if (!g) return;
  g.setTransform(dpr,0,0,dpr,0,0);
  g.clearRect(0,0,w,h);

  // 绘图区（留出左轴/下轴）
  const padL = 34, padR = 3, padT = 4, padB = 15;
  const pw = Math.max(10, w - padL - padR);
  const ph = Math.max(10, h - padT - padB);
  const arr = window._spark;
  const maxv = Math.max(1, arr.reduce(function(m,x){ return Math.max(m, x.r, x.t); }, 1));

  // 纵轴刻度（0 / 50% / 100%）+ 网格线
  const fmtA = function(v){
    if (v >= 1000000) return (v/1000000).toFixed(1) + 'M';
    if (v >= 1000) return Math.round(v/1000) + 'K';
    return Math.round(v) + '';
  };
  g.font = '8px -apple-system, "Segoe UI", sans-serif';
  g.lineWidth = 1;
  for (var i = 0; i <= 2; i++) {
    var vy = padT + ph - (i/2)*ph;
    g.strokeStyle = '#21262d';
    g.beginPath(); g.moveTo(padL + 0.5, vy + 0.5); g.lineTo(padL + pw, vy + 0.5); g.stroke();
    g.fillStyle = '#6e7681';
    g.textAlign = 'right'; g.textBaseline = 'middle';
    g.fillText(fmtA(maxv * i/2), padL - 4, vy);
  }
  // 左轴 + 下轴
  g.strokeStyle = '#30363d';
  g.beginPath(); g.moveTo(padL + 0.5, padT); g.lineTo(padL + 0.5, padT + ph); g.stroke();
  g.beginPath(); g.moveTo(padL, padT + ph + 0.5); g.lineTo(padL + pw, padT + ph + 0.5); g.stroke();
  // 横轴刻度：-2m / -1m / now（60 点 × 2s）
  g.fillStyle = '#6e7681';
  g.textAlign = 'center'; g.textBaseline = 'top';
  var xl = ['-2m', '-1m', 'now'];
  for (var k = 0; k < 3; k++) {
    g.fillText(xl[k], padL + (k/2)*pw, padT + ph + 3);
  }
  // 单位
  g.textAlign = 'left'; g.textBaseline = 'top';
  g.fillStyle = '#6e7681';
  g.fillText('B/s', 1, 1);

  var line = function(key, color){
    g.beginPath();
    arr.forEach(function(x, idx){
      var px = padL + (arr.length > 1 ? (idx/(arr.length-1))*pw : 0);
      var py = padT + ph - (x[key]/maxv)*ph;
      idx ? g.lineTo(px, py) : g.moveTo(px, py);
    });
    g.strokeStyle = color; g.lineWidth = 1.2; g.stroke();
  };
  line('r','#58a6ff');
  line('t','#3fb950');
}


function _drawLatChart(ex) {
  const cv = document.getElementById('c3');
  if (!cv) return;
  const H = ex.lat_hist || {};
  const R = ex.lat_range || {};
  const series = [['gw','#58a6ff'],['dns','#3fb950'],['v6','#bc8cff']];
  const arrs = series.map(function(s){ return H[s[0]] || []; });
  if (!arrs.some(function(a){ return a.length > 1; })) return;
  const dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth || 260, h = 96;
  if (cv.width !== Math.round(w*dpr) || cv.height !== Math.round(h*dpr)) {
    cv.width = Math.round(w*dpr); cv.height = Math.round(h*dpr); cv.style.height = h + 'px';
  }
  const g = cv.getContext('2d');
  if (!g) return;
  g.setTransform(dpr,0,0,dpr,0,0);
  g.clearRect(0,0,w,h);

  const padL = 26, padR = 3, padT = 4, padB = 15;
  const pw = Math.max(10, w - padL - padR);
  const ph = Math.max(10, h - padT - padB);
  let maxv = 1;
  arrs.forEach(function(a){ a.forEach(function(v){ if (v > maxv) maxv = v; }); });
  maxv = Math.ceil(maxv / 10) * 10;

  g.font = '8px -apple-system, "Segoe UI", sans-serif';
  g.lineWidth = 1;
  for (var i = 0; i <= 2; i++) {
    var vy = padT + ph - (i/2)*ph;
    g.strokeStyle = '#21262d';
    g.beginPath(); g.moveTo(padL + 0.5, vy + 0.5); g.lineTo(padL + pw, vy + 0.5); g.stroke();
    g.fillStyle = '#6e7681';
    g.textAlign = 'right'; g.textBaseline = 'middle';
    g.fillText(Math.round(maxv * i/2) + '', padL - 4, vy);
  }
  g.strokeStyle = '#30363d';
  g.beginPath(); g.moveTo(padL + 0.5, padT); g.lineTo(padL + 0.5, padT + ph); g.stroke();
  g.beginPath(); g.moveTo(padL, padT + ph + 0.5); g.lineTo(padL + pw, padT + ph + 0.5); g.stroke();
  g.fillStyle = '#6e7681'; g.textAlign = 'center'; g.textBaseline = 'top';
  var xl = ['-15m', '-7m', 'now'];
  for (var k = 0; k < 3; k++) g.fillText(xl[k], padL + (k/2)*pw, padT + ph + 3);
  g.textAlign = 'left'; g.textBaseline = 'top';
  g.fillText('ms', 1, 1);

  series.forEach(function(s, si){
    const arr = arrs[si];
    if (arr.length < 2) return;
    const mx = Math.max.apply(null, arr);
    g.beginPath();
    arr.forEach(function(v, idx){
      var px = padL + (idx/(arr.length-1))*pw;
      var py = padT + ph - (v/maxv)*ph;
      idx ? g.lineTo(px, py) : g.moveTo(px, py);
    });
    g.strokeStyle = s[1]; g.lineWidth = 1.1; g.stroke();
    // 尖刺标记（>3×均值 且高出 20ms 以上）
    const av = R[s[0]] ? R[s[0]][2] : (arr.reduce(function(a,b){return a+b;},0)/arr.length);
    const _spTh = {gw: 50, dns: 200, v6: 200};
    if (mx > (_spTh[s[0]] || 0) && mx > Math.max(av*3, av+20)) {
      var mi = arr.indexOf(mx);
      var px2 = padL + (mi/(arr.length-1))*pw;
      var py2 = padT + ph - (mx/maxv)*ph;
      g.beginPath(); g.arc(px2, py2, 2, 0, Math.PI*2);
      g.fillStyle = '#f85149'; g.fill();
    }
  });
  cv.title = '近 15 分钟延迟（ms）：网关 ' + ((R.gw||[]).slice(0,3).join('/') || '-') +
             '；阿里DNS ' + ((R.dns||[]).slice(0,3).join('/') || '-') +
             '；IPv6 ' + ((R.v6||[]).slice(0,3).join('/') || '-') + '（最小/最大/平均）';
}


function _fmtRate(bps) {
  bps = Number(bps) || 0;
  if (bps >= 1048576) return (bps/1048576).toFixed(2) + ' MB/s';
  if (bps >= 1024) return (bps/1024).toFixed(1) + ' KB/s';
  return bps.toFixed(0) + ' B/s';
}
async function measureJitter(ip) {
  const el = document.getElementById('jitter-result');
  if (el) el.textContent = '测速中...';
  try {
    const r = await fetch('/api/jitter?ip=' + encodeURIComponent(ip));
    const j = await r.json();
    if (el) {
      if (j.ok && j.count > 0) {
        el.style.color = j.jitter_ms > 20 ? '#f85149' : '#3fb950';
        el.textContent = 'avg ' + j.avg_ms + 'ms / jitter ' + j.jitter_ms + 'ms（' + j.count + '/5，丢' + j.loss + '）';
      } else if (j.ok) {
        el.style.color = '#8b949e';
        el.textContent = '5 次全丢（设备禁 ping？）';
      } else {
        el.textContent = '失败: ' + (j.msg || '');
      }
    }
  } catch (e) {
    if (el) el.textContent = '失败: ' + e;
  }
}
function devState(x) {
  return x.online_state || (x.online ? 'online' : 'offline');
}
function showDetail(ip) {
  const x = (window._devsAll || []).find(d => d.ip === ip) || {};
  const rows = [
    ['设备名', x.name || '-'],
    ['IP', x.ip || '-'],
    ['MAC', x.mac || '-'],
    ['厂商', x.vendor || '-'],
    ['类型', x.type || '-'],
    ['绑定', x.bind || '-'],
    ['状态', x.is_self ? '本机' : (devState(x) === 'unknown' ? '未知' : (x.online ? '在线' : '离线'))],
    ['来源', x.src || '-'],
    ['IPv6', x.ipv6 || '无'],
    ['随机MAC', x.random_mac ? '是 🎲' : '否'],
    ['新设备', x.is_new ? '是 🆕' : '否'],
    ['黑名单', x.is_blacklisted ? '是 🚫' : '否'],
    ['链路', x.link || '-'],
    ['WiFi 信号', x.signal ? (x.signal + ' dBm') : '-'],
    ['协议速率', (x.uprate || x.downrate) ? ('↑' + (x.uprate||'-') + ' ↓' + (x.downrate||'-')) : '-'],
    ['在线时长', x.uptime || '-'],
    ['今日在线率', (x.online_pct !== undefined && x.online_pct !== null) ? (x.online_pct + '%') : '-'],
    ['最近离线', x.last_offline ? new Date(x.last_offline*1000).toLocaleString() : '-'],
    ['IPv6 邻居', x.ipv6_state || '-'],
    ['租约时间', (function(){
      const lh = Number(x.lease_hours || 0);
      const opts = [1,2,4,6,8,12,24,48];
      if (lh > 0 && opts.indexOf(lh) < 0) opts.push(lh);
      opts.sort((a,b)=>a-b);
      const sel = '<select id="detail-lease-hour" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:2px 6px;border-radius:4px;font-size:11px">' +
        '<option value="0"' + (lh ? '' : ' selected') + '>默认/策略</option>' +
        opts.map(h => '<option value="' + h + '"' + (lh === h ? ' selected' : '') + '>' + h + ' 小时</option>').join('') +
        '</select> ' +
        '<button onclick="setDeviceLease(\'' + (x.ip || '') + '\')" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:1px 6px;cursor:pointer;font-size:10px">保存</button>';
      return (x.mac && x.mac !== '-') ? sel : '-';
    })()],
    ['强制续租', `<button onclick="forceRenew('${x.ip||''}')" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:1px 6px;cursor:pointer;font-size:10px">续租此 IP</button>`],
    ['限时封禁', `<button onclick="blTemp('${x.mac||''}')" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:1px 6px;cursor:pointer;font-size:10px">临时封 30 分钟</button>`],
    ['实时流量', '↑' + _fmtRate(x.up_rate||0) + ' ↓' + _fmtRate(x.down_rate||0)],
    ['总流量', '↑' + _fmtBytes(x.up_total||0) + ' ↓' + _fmtBytes(x.down_total||0)],
    ['抖动', `<span id="jitter-result" style="color:#8b949e">点此测抖动</span> <button onclick="measureJitter('${x.ip||''}')" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:1px 6px;cursor:pointer;font-size:10px">测</button>`],
  ];
  document.getElementById('detail-body').innerHTML = rows.map(r => {
    const val = (r[0] === '抖动' || r[0] === '限时封禁' || r[0] === '强制续租' || r[0] === '租约时间') ? r[1] : String(r[1]).replace(/</g, '&lt;');
    return `<div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid #21262d"><span style="color:#8b949e">${r[0]}</span><span style="color:#c9d1d9;font-family:monospace;text-align:right">${val}</span></div>`;
  }).join('');
  document.getElementById('detail-modal').style.display = 'flex';
}
function closeDetail() {
  document.getElementById('detail-modal').style.display = 'none';
}
async function setDeviceLease(ip) {
  const x = (window._devsAll || []).find(d => d.ip === ip) || {};
  const sel = document.getElementById('detail-lease-hour');
  if (!sel || !x.mac || x.mac === '-') { alert('该设备没有 MAC，无法设置租期'); return; }
  const h = Number(sel.value || 0);
  const who = x.name || x.ip || '该设备';
  if (h > 0 && !confirm('把 ' + who + ' 的 DHCP 租期设为 ' + h + ' 小时？')) return;
  if (!h && !confirm('恢复 ' + who + ' 的默认/策略租期？')) return;
  try {
    const r = await fetch('/api/dhcp', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'set_device_lease', mac:x.mac, hours:h})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
    if (j.ok) {
      // API 数据由后台采样器刷新；轮询到新值再重绘，避免弹窗显示旧租期
      (async function(){
        for (let i = 0; i < 12; i++) {
          await new Promise(r => setTimeout(r, 500));
          try { if (window.tick) await tick(); } catch(e) {}
          const nd = (window._devsAll || []).find(d => d.ip === ip);
          if (nd && Number(nd.lease_hours || 0) === Number(h)) { showDetail(ip); return; }
        }
        showDetail(ip);
      })();
    }
  } catch(e) { alert('设置失败: ' + e); }
}
async function kickDevice(ip, mac, name) {
  const who = name ? (name + ' (' + ip + ')') : ip;
  if (!confirm('把 ' + who + ' 踢下线 120 秒？\n期间该设备无法通过网关转发流量，120 秒后自动恢复。')) return;
  try {
    const r = await fetch('/api/kick', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({ip: ip, seconds: 120})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
    setTimeout(function(){ loadDevices && loadDevices(); }, 800);
  } catch(e) { alert('失败: ' + e); }
}
async function toggleBlacklist(ip, mac, isBlk) {
  if (!isBlk && !confirm('封禁 ' + ip + '（' + mac + '）？\n会立即断网、删除租约，并阻断其全部流量与 DHCP，直到手动解除。')) return;
  if (isBlk && !confirm('解除 ' + ip + ' 的封禁？')) return;
  try {
    const r = await fetch('/api/blacklist', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ip: ip, mac: mac, action: isBlk ? 'remove' : 'add'})
    });
    const j = await r.json();
    if (j.ok) { alert(j.msg); } else { alert('失败: ' + j.msg); }
  } catch (e) { alert('请求失败: ' + e); }
}
async function editDev(ip) {
  const dev = (window._devs || []).find(x => x.ip === ip) || {};
  window._editIp = ip;
  window._editStatic = (dev.type === '静态');
  window._editFixed = (dev.type === '固定');
  document.getElementById('edit-ip').textContent = ip;
  document.getElementById('edit-name').value = dev.name || '';
  const sel = document.getElementById('edit-type');
  const st = document.getElementById('edit-type-static');
  sel.style.display = 'block';
  if (st) st.style.display = 'none';
  sel.value = dev.type || '动态';
  sel.disabled = false;
  const warnEl = document.getElementById('edit-warn');
  if (warnEl) warnEl.style.display = dev.random_mac ? 'block' : 'none';
  document.getElementById('edit-arp').checked = !!dev.arp_bind;
  const _en = document.getElementById('edit-note'); if (_en) _en.value = dev.note || '';
  const _es = document.getElementById('edit-star'); if (_es) _es.checked = !!dev.star;
  document.getElementById('edit-modal').style.display = 'flex';
}
function closeEdit() {
  document.getElementById('edit-modal').style.display = 'none';
}
async function saveEdit() {
  const ip = window._editIp;
  const name = document.getElementById('edit-name').value.trim();
  const type = document.getElementById('edit-type').value;
  const arp = document.getElementById('edit-arp').checked;
  const _note = (document.getElementById('edit-note') || {}).value || '';
  const _star = !!(document.getElementById('edit-star') || {}).checked;
  try {
    const r = await fetch('/api/device_update', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ip: ip, name: name, type: type, arp_bind: arp, note: _note, star: _star, mac: (window._devs || []).find(x => x.ip === window._editIp)?.mac || ''})
    });
    const j = await r.json();
    if (j.ok) {
      closeEdit();
      alert("已保存：" + ip + " → " + name + " / " + type + (arp ? " / ARP锁定" : ""));
    } else {
      alert("保存失败: " + (j.msg || "未知错误"));
    }
  } catch (e) {
    alert("请求失败: " + e);
  }
}

// CSV 导出
function exportCsv() {
  try {
    const rows = [['设备名','IP','MAC','类型','绑定','策略','状态','来源','IPv6','链路','信号dBm','协议上行','协议下行','实时上行B/s','实时下行B/s','今日在线率%']];
    (window._devsAll || []).forEach(x => rows.push([
      x.name||'', x.ip||'', x.mac||'', x.type||'', x.bind||'', policyText(x),
      x.is_self ? '本机' : (devState(x) === 'unknown' ? '未知' : (x.online ? '在线' : '离线')),
      x.src||'', x.ipv6||'',
      x.link||'', x.signal||0, x.uprate||'', x.downrate||'',
      x.up_rate||0, x.down_rate||0,
      (x.online_pct !== undefined ? x.online_pct : '')
    ]));
    const csv = rows.map(r => r.map(c => '"' + String(c).replace(/"/g,'""') + '"').join(',')).join('\r\n');
    const blob = new Blob(['\ufeff' + csv], {type:'text/csv;charset=utf-8'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'devices-' + new Date().toISOString().slice(0,10) + '.csv';
    a.click();
  } catch(e) { alert('导出失败: ' + e); }
}
async function loadDaily() {
  try {
    const r = await fetch('/api/daily');
    const j = await r.json();
    const d = (j.daily || []).slice(-7).reverse();
    document.getElementById('daily-list').innerHTML = d.length ? d.map(x =>
      `<div style="display:flex;gap:6px;padding:2px 0;border-bottom:1px solid #21262d">
        <span style="flex:0 0 auto;min-width:80px;color:#8b949e">${x.date}</span>
        <span style="flex:1 1 auto;text-align:right;color:#58a6ff">↓${_fmtBytes(x.rx||0)}</span>
        <span style="flex:1 1 auto;text-align:right;color:#3fb950">↑${_fmtBytes(x.tx||0)}</span>
      </div>`).join('') : '<div class="row"><span class="k">暂无（明天开始有数据）</span></div>';
  } catch(e) {}
}
async function loadCron() {
  try {
    const r = await fetch('/api/cron');
    const j = await r.json();
    const items = j.items || [];
    const st = j.state || {};
    const dis = j.disabled || [];
    const el = document.getElementById('cron-cnt'); if (el) el.textContent = items.length;
    const fmtTs = function(ts){ return ts ? new Date(ts*1000).toLocaleTimeString('zh-CN', {hour12:false}) : '-'; };
    const fmtDur = function(d){ return d < 60 ? (d + 's') : (Math.floor(d/60) + 'm' + (d%60)); };
    document.getElementById('cron-list').innerHTML = items.length ? items.map(function(x){
      const nm = x.name || '';
      const isRaw = !nm && x.id;
      const s = nm ? (st[nm] || {}) : {};
      const isDis = nm ? (dis.indexOf(nm) >= 0) : !!x.paused;
      const rc = (s.rc === undefined || s.rc === null) ? null : s.rc;
      const rcColor = rc === null ? '#6e7681' : (rc === 0 ? '#3fb950' : '#f85149');
      const rcText = rc === null ? '未运行' : ('rc=' + rc);
      const meta = isRaw
        ? '<span style="color:#8b949e;font-size:9px">系统任务</span>'
        : (nm ? ('<span style="color:' + rcColor + ';font-size:9px">' + rcText +
            (s.dur !== undefined ? ' · ' + fmtDur(s.dur) : '') +
            (s.end ? ' · ' + fmtTs(s.end) : '') + '</span>') : '');
      const disp = isDis ? '<span style="color:#d29922;font-size:9px">已暂停</span>' : '';
      let toggle = '';
      if (isRaw) {
        toggle = '<button onclick="cronToggleRaw(\'' + x.id + '\',' + (isDis ? 'true' : 'false') + ')" ' +
          'style="background:#21262d;border:1px solid #30363d;color:' + (isDis ? '#3fb950' : '#d29922') +
          ';border-radius:3px;padding:0 5px;cursor:pointer;font-size:9px">' + (isDis ? '启用' : '暂停') + '</button>';
      } else if (nm) {
        toggle = '<button onclick="cronToggle(\'' + nm + '\',' + (isDis ? 'true' : 'false') + ')" ' +
          'style="background:#21262d;border:1px solid #30363d;color:' + (isDis ? '#3fb950' : '#d29922') +
          ';border-radius:3px;padding:0 5px;cursor:pointer;font-size:9px">' + (isDis ? '启用' : '暂停') + '</button>';
      }
      const nameEl = '<span style="color:#58a6ff;font-size:10px;' + (nm ? 'cursor:pointer' : '') + '"' +
        (nm ? (' onclick="cronLog(\'' + nm + '\')"') : '') + '>' + (nm || x.file) + '</span>';
      return '<div style="padding:3px 0;border-bottom:1px solid #21262d;overflow:hidden">' +
        '<div style="display:flex;gap:6px;align-items:baseline;justify-content:space-between">' +
        nameEl + '<span style="display:flex;gap:6px;align-items:baseline">' + meta + disp + toggle + '</span></div>' +
        '<div style="color:#6e7681;font-family:monospace;font-size:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="' +
        String(x.line).replace(/"/g, '&quot;').replace(/</g, '&lt;') + '">' +
        String(x.line).replace(/</g, '&lt;') + '</div></div>';
    }).join('') : '<div class="row"><span class="k">无</span></div>';
  } catch(e) {}
}
async function cronToggleRaw(id, isDis) {
  const act = isDis ? '启用' : '暂停';
  if (!confirm(act + '这个系统任务？（会注释/取消注释 /etc/cron.d 或 /etc/crontab 里的对应行，原文件自动备份）')) return;
  try {
    const r = await fetch('/api/cron_toggle', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({id: id, disabled: !isDis})});
    const j = await r.json();
    if (j.ok) { loadCron(); }
    else { alert('❌ ' + (j.msg || '操作失败')); }
  } catch(e) { alert('失败: ' + e); }
}
async function cronLog(nm) {
  const el = document.getElementById('cron-log');
  if (!el) return;
  if (el.dataset.name === nm && el.style.display !== 'none') { el.style.display = 'none'; el.dataset.name = ''; return; }
  el.style.display = 'block'; el.dataset.name = nm; el.textContent = '加载中…';
  try {
    const r = await fetch('/api/cron_log?name=' + encodeURIComponent(nm));
    const j = await r.json();
    el.textContent = (j.log || '').trim() || '（暂无日志）';
  } catch(e) { el.textContent = '读取失败: ' + e; }
}
async function cronToggle(nm, isDis) {
  try {
    const r = await fetch('/api/cron_toggle', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({name: nm, disabled: !isDis})});
    const j = await r.json();
    if (j.ok) loadCron(); else alert('❌ 操作失败');
  } catch(e) { alert('失败: ' + e); }
}
async function loadApiToken() {
  try {
    const r = await fetch('/api/apitoken');
    const j = await r.json();
    document.getElementById('api-token').textContent = j.token || '（未生成）';
  } catch(e) {}
}
async function genApiToken() {
  if (!confirm('生成新 Token？（旧 Token 立即失效）')) return;
  try {
    const r = await fetch('/api/apitoken', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
    const j = await r.json();
    if (j.ok) { document.getElementById('api-token').textContent = j.token; alert('✅ 新 Token 已生成'); }
    else alert('❌ 失败');
  } catch(e) { alert('失败: '+e); }
}
async function loadBl2() {
  try {
    const r = await fetch('/api/blacklist');
    const j = await r.json();
    const lst = j.list || [];
    const el = document.getElementById('bl-cnt'); if (el) el.textContent = lst.length;
    document.getElementById('bl-list').innerHTML = lst.length ? lst.map(b => {
      const exp = b.exp ? (b.remain_min > 0 ? (b.remain_min + ' 分钟后到期') : '已到期') : '永久';
      return `<div style="display:flex;gap:6px;align-items:center;padding:3px 2px;border-bottom:1px solid #21262d">
        <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:monospace">${b.mac}</span>
        <span style="flex:0 0 auto;color:${b.exp?'#d29922':'#8b949e'}">${exp}</span>
        <button onclick="unbanBl('${b.mac}')" style="flex:0 0 auto;background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:2px 6px;cursor:pointer;font-size:10px">解除</button>
      </div>`;
    }).join('') : '<div class="row"><span class="k">黑名单为空</span></div>';
  } catch(e) {}
}
async function unbanBl(mac) {
  try {
    const r = await fetch('/api/blacklist', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({mac: mac, action:'remove'})});
    const j = await r.json();
    alert((j.ok?'✅ ':'❌ ')+(j.msg||''));
    loadBl2();
  } catch(e) { alert('失败: '+e); }
}
async function clearBl() {
  if (!confirm('解除所有黑名单？')) return;
  try {
    const r = await fetch('/api/blacklist', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({action:'clear'})});
    const j = await r.json();
    alert((j.ok?'✅ ':'❌ ')+(j.msg||''));
    loadBl2();
  } catch(e) { alert('失败: '+e); }
}
function _kdEsc(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
}
function _kdNamesByIp() {
  const byIp = {};
  (window._devsAll || []).forEach(x => { if (x.ip) byIp[x.ip] = x.name || ''; });
  return byIp;
}
function renderKeyDevSummary() {
  const byIp = _kdNamesByIp();
  const ips = window._keydevSelected || [];
  const el = document.getElementById('al-keydev-summary');
  const cnt = document.getElementById('al-keydev-count');
  if (cnt) cnt.textContent = '已选 ' + ips.length + ' 台';
  if (el) {
    if (!ips.length) { el.textContent = '未选择关键设备'; el.title = ''; }
    else {
      const names = ips.map(ip => byIp[ip] || ip);
      el.textContent = '已选：' + names.join('、');
      el.title = names.join('、');
    }
  }
}
function refreshKeyDevNames() {
  const byIp = _kdNamesByIp();
  renderKeyDevSummary();
  document.querySelectorAll('.kd-pick-cb').forEach(cb => {
    const nm = byIp[cb.dataset.ip] || cb.dataset.ip;
    const sp = cb.parentElement && cb.parentElement.querySelector('.kd-pick-name');
    if (sp && sp.textContent !== nm) sp.textContent = nm;
    if (cb.parentElement) cb.parentElement.dataset.search = (nm + ' ' + cb.dataset.ip).toLowerCase();
  });
}
function renderKeyDevPicker() {
  const list = document.getElementById('kd-pick-list');
  if (!list) return;
  const byIp = _kdNamesByIp();
  const sel = window._keydevPickSel || new Set(window._keydevSelected || []);
  const devs = (window._devsAll || []).map(x => ({ip: x.ip || '', name: byIp[x.ip] || x.name || '', online: x.online_state || (x.online ? 'online' : 'offline')}))
    .filter(x => x.ip).sort((a, b) => {
      const na = a.ip.split('.').map(n => parseInt(n, 10));
      const nb = b.ip.split('.').map(n => parseInt(n, 10));
      for (let i = 0; i < 4; i++) { if ((na[i] || 0) !== (nb[i] || 0)) return (na[i] || 0) - (nb[i] || 0); }
      return 0;
    });
  list.innerHTML = devs.length ? devs.map(d => {
    const nm = _kdEsc(d.name || d.ip);
    const st = d.online === 'online' ? '<span style="color:#3fb950;font-size:10px">在线</span>' : (d.online === 'unknown' ? '<span style="color:#6e7681;font-size:10px">未知</span>' : '<span style="color:#8b949e;font-size:10px">离线</span>');
    return '<label class="kd-pick-row" data-search="' + _kdEsc((d.name + ' ' + d.ip).toLowerCase()) + '" style="display:flex;align-items:center;gap:5px;cursor:pointer;padding:2px 0"><input type="checkbox" class="kd-pick-cb" data-ip="' + _kdEsc(d.ip) + '"' + (sel.has(d.ip) ? ' checked' : '') + ' onchange="kdPickCount()" style="accent-color:#58a6ff"> <span class="kd-pick-name">' + nm + '</span> <span style="color:#6e7681;font-size:10px">' + _kdEsc(d.ip) + '</span> ' + st + '</label>';
  }).join('') : '<div style="color:#8b949e;font-size:11px">设备列表为空</div>';
  kdPickCount();
  filterKeyDevPicker();
}
function kdPickCount() {
  const n = document.querySelectorAll('.kd-pick-cb:checked').length;
  const el = document.getElementById('kd-pick-count');
  if (el) el.textContent = '已选 ' + n + ' 台';
}
function kdPickAll(on) {
  document.querySelectorAll('.kd-pick-cb').forEach(cb => { cb.checked = !!on; });
  kdPickCount();
}
function filterKeyDevPicker() {
  const q = ((document.getElementById('kd-pick-search') || {}).value || '').trim().toLowerCase();
  document.querySelectorAll('.kd-pick-row').forEach(row => {
    row.style.display = (!q || (row.dataset.search || '').includes(q)) ? 'flex' : 'none';
  });
}
function openKeyDevPicker() {
  const m = document.getElementById('keydev-modal');
  if (!m) return;
  window._keydevPickSel = new Set(window._keydevSelected || []);
  const q = document.getElementById('kd-pick-search'); if (q) q.value = '';
  renderKeyDevPicker();
  m.style.display = 'flex';
}
function closeKeyDevPicker() {
  const m = document.getElementById('keydev-modal');
  if (m) m.style.display = 'none';
}
function confirmKeyDevPicker() {
  const ips = [...document.querySelectorAll('.kd-pick-cb:checked')].map(cb => cb.dataset.ip);
  window._keydevSelected = ips;
  closeKeyDevPicker();
  renderKeyDevSummary();
  saveAlertCfg();
}
async function loadAlertCfg() {
  try {
    const r = await fetch('/api/alert_cfg');
    const j = await r.json();
    const c = j.cfg || {};
    const f = document.getElementById('al-foreign'); if (f) f.value = c.foreign_hours || 1;
    const nd = document.getElementById('al-newdev'); if (nd) nd.checked = c.new_device !== false;
    const ic = document.getElementById('al-ipconf'); if (ic) ic.checked = c.ip_conflict !== false;
    const ah = document.getElementById('al-honk'); if (ah) ah.checked = c.alert_honk !== false;
    const ad = document.getElementById('al-dhcp'); if (ad) ad.checked = c.alert_dhcp !== false;
    const ap = document.getElementById('al-pool'); if (ap) ap.checked = c.alert_dhcp_pool !== false;
    const ak = document.getElementById('al-keydev'); if (ak) ak.checked = c.alert_key_devices !== false;
    const km = document.getElementById('al-keymins'); if (km) km.value = c.key_offline_minutes || 20;
    const _kdCfg = Array.isArray(c.key_devices) ? c.key_devices : [];
    window._keydevSelected = _kdCfg.filter(d => d && d.ip && d.enabled !== false).map(d => d.ip);
    renderKeyDevSummary();
    const ms = document.getElementById('al-mute-state');
    if (ms) {
      const mu = Number(c.mute_until || 0);
      ms.textContent = (mu > Date.now()/1000)
        ? '（静默至 ' + new Date(mu*1000).toLocaleString() + '）'
        : '（未静默）';
    }
    const mm = document.getElementById('al-maint-state');
    if (mm) {
      const mt = Number(c.maintenance_until || 0);
      mm.textContent = (mt > Date.now()/1000)
        ? ('（维护至 ' + new Date(mt*1000).toLocaleString() + (c.maintenance_reason ? ' · ' + c.maintenance_reason : '') + '）')
        : '（未开启）';
    }
  } catch(e) {}
}
async function muteAlerts() {
  const h = Number((document.getElementById('al-mute')||{}).value || 2);
  const until = Math.floor(Date.now()/1000) + Math.max(1, h) * 3600;
  try {
    const r = await fetch('/api/alert_cfg', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({mute_until: until})});
    const j = await r.json();
    if (j.ok) { alert('✅ 已静默 ' + Math.max(1,h) + ' 小时'); loadAlertCfg(); }
    else alert('❌ 静默失败');
  } catch(e) { alert('失败: ' + e); }
}
async function unmuteAlerts() {
  try {
    const r = await fetch('/api/alert_cfg', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({mute_until: 0})});
    const j = await r.json();
    if (j.ok) { alert('✅ 已取消静默'); loadAlertCfg(); }
    else alert('❌ 取消失败');
  } catch(e) { alert('失败: ' + e); }
}
async function saveAlertCfg() {
  try {
    const body = {
      foreign_hours: Number((document.getElementById('al-foreign')||{}).value || 1),
      new_device: !!(document.getElementById('al-newdev')||{}).checked,
      ip_conflict: !!(document.getElementById('al-ipconf')||{}).checked,
      alert_honk: !!(document.getElementById('al-honk')||{}).checked,
      alert_dhcp: !!(document.getElementById('al-dhcp')||{}).checked,
      alert_dhcp_pool: !!(document.getElementById('al-pool')||{}).checked,
      alert_key_devices: !!(document.getElementById('al-keydev')||{}).checked,
      key_offline_minutes: Number((document.getElementById('al-keymins')||{}).value || 20),
      key_devices: (window._keydevSelected || []).map(ip => ({ip: ip, enabled: true}))
    };
    const r = await fetch('/api/alert_cfg', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    const j = await r.json();
    alert((j.ok?'✅ ':'❌ ')+'告警设置已保存');
  } catch(e) { alert('失败: '+e); }
}
async function maintStart() {
  const until = Math.floor(Date.now()/1000) + 3600;
  try {
    const r = await fetch('/api/alert_cfg', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({maintenance_until: until, maintenance_reason: '面板手动'})});
    const j = await r.json();
    alert(j.ok ? '✅ 已进入维护模式 1 小时' : '❌ 开启失败'); loadAlertCfg();
  } catch(e) { alert('失败: ' + e); }
}
async function maintEnd() {
  try {
    const r = await fetch('/api/alert_cfg', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({maintenance_until: 0, maintenance_reason: ''})});
    const j = await r.json();
    alert(j.ok ? '✅ 已结束维护模式' : '❌ 操作失败'); loadAlertCfg();
  } catch(e) { alert('失败: ' + e); }
}
async function testWecom() {
  try {
    const r = await fetch('/api/alert_test', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
  } catch(e) { alert('测试失败: ' + e); }
}
function showCtlLog() {
  const sel = document.getElementById('ctl-log-src');
  const src = sel ? sel.value : 'honk';
  if (typeof act === 'function') act('get_log', src, 0);
}
async function loadLogs() {
  const src = (document.getElementById('log-src')||{}).value || 'honk';
  const box = document.getElementById('log-box');
  if (box) box.textContent = '加载中…';
  try {
    const r = await fetch('/api/logs?src=' + encodeURIComponent(src));
    const j = await r.json();
    if (box) box.textContent = (j.lines || []).join('\n') || '（空）';
  } catch(e) { if (box) box.textContent = '读取失败: ' + e; }
}
async function doRestore() {
  const f = document.getElementById('restore-file');
  if (!f || !f.files || !f.files[0]) { alert('先选择备份文件（.tar.gz）'); return; }
  if (!confirm('用备份覆盖当前配置？会先自动备份当前文件。')) return;
  try {
    const buf = await f.files[0].arrayBuffer();
    const r = await fetch('/api/restore', {method:'POST', headers:{'Content-Type':'application/gzip'}, body: buf});
    const j = await r.json();
    alert((j.ok?'✅ ':'❌ ')+(j.msg||''));
  } catch(e) { alert('失败: '+e); }
}
async function loadHistory(range) {
  window._histRange = range || '1h';
  try {
    const r = await fetch('/api/history');
    const j = await r.json();
    let pts = j.points || [];
    const now = Date.now()/1000;
    const span = window._histRange === '24h' ? 86400 : 3600;
    pts = pts.filter(p => (now - (p.t||0)) <= span);
    const b = document.getElementById('hist-badge'); if (b) b.textContent = window._histRange;
    drawHistChart(document.getElementById('hist-rx'), pts, 'rx', '#58a6ff');
    drawHistChart(document.getElementById('hist-tx'), pts, 'tx', '#3fb950');
  } catch(e) {}
}
async function doWol() {
  const mac = (document.getElementById('wol-mac').value.trim() || document.getElementById('wol-sel').value || '').trim();
  if (!mac) { alert('选择设备或填 MAC'); return; }
  try {
    const r = await fetch('/api/wol', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({mac: mac})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
  } catch(e) { alert('失败: ' + e); }
}
async function loadNetflow() {
  try {
    // 把 NetFlow 卡片移动到「流量 Top 设备 / 历史流量」同一行
    const _cards = Array.from(document.querySelectorAll('.card'));
    const _nf = _cards.find(c => c.textContent.indexOf('NetFlow 流量 Top') >= 0);
    const _flow = _cards.find(c => c.textContent.indexOf('流量 Top 设备') >= 0);
    if (_nf && _flow && _flow.parentElement && _nf.parentElement !== _flow.parentElement) {
      _flow.parentElement.style.gridTemplateColumns = 'repeat(3, 1fr)';
      _flow.parentElement.appendChild(_nf);
    }
    const r = await fetch('/api/flows');
    const j = await r.json();
    const esc = s => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
    const _normIp = s => String(s || '').split('/')[0].trim().toLowerCase();
    const nameOf = ip => {
      const n = _normIp(ip);
      if (!n) return '';
      const d = (window._devsAll || []).find(x => {
        if (_normIp(x.ip) === n) return true;
        const v6 = x.ipv6;
        if (typeof v6 === 'string') {
          return v6.replace(/,/g, ' ').split(/\s+/).some(a => _normIp(a) === n);
        }
        if (Array.isArray(v6)) return v6.some(a => _normIp(a) === n);
        return false;
      });
      return d && d.name ? d.name : '';
    };
    const src = (j.src || []);
    const total = src.reduce((a, x) => a + (x.bytes || 0), 0) || 1;
    document.getElementById('nf-file').textContent = j.file ? j.file.replace('nfcapd.','') : '暂无';
    document.getElementById('nf-src').innerHTML = src.length ? src.map(x =>
      `<div style="display:flex;gap:6px;padding:1px 0;border-bottom:1px solid #161b22">
        <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(nameOf(x.val) || x.val)} <span style="color:#6e7681;font-size:9px">${esc(x.val)}</span></span>
        <span style="flex:0 0 auto;color:#58a6ff">${_fmtBytes(x.bytes||0)}</span>
        <span style="flex:0 0 auto;color:#8b949e;font-size:9px">${(x.bytes*100/total).toFixed(0)}%</span>
      </div>`).join('') : '<div class="row"><span class="k">暂无 NetFlow 数据</span></div>';
    const proto = (j.proto || []);
    const pt = proto.reduce((a, x) => a + (x.bytes || 0), 0) || 1;
    document.getElementById('nf-proto').innerHTML = proto.length ? proto.map(x =>
      `<div style="display:flex;justify-content:space-between;gap:6px;padding:1px 0;border-bottom:1px solid #161b22">
        <span>${esc(x.label || x.val)}</span>
        <span style="color:#8b949e">${_fmtBytes(x.bytes||0)} · ${(x.bytes*100/pt).toFixed(0)}%</span>
      </div>`).join('') : '<div class="row"><span class="k">-</span></div>';
  } catch(e) {}
}
async function loadAcl() {
  try {
    const r = await fetch('/api/whitelist');
    const j = await r.json();
    const esc = s => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
    const pend = j.pending || [];
    const me = document.getElementById('acl-mode');
    if (me) { me.textContent = (j.mode === 'enforce' ? '执行模式' : '观察模式');
              me.style.color = (j.mode === 'enforce' ? '#f85149' : '#d29922'); }
    const mb = document.getElementById('acl-mode-btn');
    if (mb) { mb.textContent = (j.mode === 'enforce' ? '切换为观察模式' : '切换为执行模式');
              mb.style.color = (j.mode === 'enforce' ? '#3fb950' : '#d29922'); }
    const ap = document.getElementById('acl-approved');
    if (ap) ap.textContent = (j.approved_count || 0);
    const bl = document.getElementById('acl-blocked');
    if (bl) bl.textContent = (j.blocked_count || 0);
    const ar = document.getElementById('acl-auto-random'); if (ar) ar.checked = !!j.auto_random;
    const fs = document.getElementById('acl-fp-strict'); if (fs) fs.checked = !!j.fp_strict;
    window._aclApproved = j.approved || [];
    const acnt = document.getElementById('acl-approved-count'); if (acnt) acnt.textContent = (j.approved_count || 0);
    if (document.getElementById('acl-approved-box') && document.getElementById('acl-approved-box').style.display === 'block') aclRenderApproved();
    window._aclPending = pend;
    const info = document.getElementById('acl-info');
    if (info) {
      info.innerHTML = '已批准 <span id="acl-approved">' + (j.approved_count || 0) + '</span> 台 · 已阻断 <span id="acl-blocked">' +
        (j.blocked_count || 0) + '</span> · ' + (j.mode === 'enforce' ? '<span style="color:#f85149">执行模式：未批准设备禁止上网</span>' : '观察模式不拦截');
    }
    document.getElementById('acl-pending').innerHTML = pend.length ? pend.map(p =>
      `<div style="display:flex;gap:4px;align-items:center;padding:3px 2px;border-bottom:1px solid #21262d">
        <span onclick="aclDetails('${p.mac}')" style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:pointer">${esc(p.name || p.mac)} <span style="color:#6e7681">${esc(p.ip||'')}</span> <span style="color:#d29922;font-size:9px">${esc(p.fp_class||'待指纹')}</span>${p.note ? ' <span style="color:#6e7681;font-size:9px">'+esc(p.note)+'</span>' : ''}</span>
        <button onclick="aclAct('approve','${p.mac}')" style="flex:0 0 auto;background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:3px;padding:1px 4px;cursor:pointer;font-size:9px">允许</button>
        <button onclick="aclTemp('${p.mac}')" style="flex:0 0 auto;background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:3px;padding:1px 4px;cursor:pointer;font-size:9px">临时</button>
        <button onclick="aclAct('deny','${p.mac}')" style="flex:0 0 auto;background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:3px;padding:1px 4px;cursor:pointer;font-size:9px">封禁</button>
        <button onclick="aclAct('clear','${p.mac}')" style="flex:0 0 auto;background:#21262d;border:1px solid #30363d;color:#8b949e;border-radius:3px;padding:1px 4px;cursor:pointer;font-size:9px">清除</button>
        <select onchange="aclMore('${p.mac}',this.value);this.value=''" style="flex:0 0 auto;background:#0d1117;border:1px solid #30363d;color:#58a6ff;border-radius:3px;padding:0 1px;font-size:9px;max-width:44px">
          <option value="">⋯</option>
          <option value="details">详情</option>
          <option value="rename">命名/备注</option>
          <option value="approve_lan_only">只允许内网（禁外网）</option>
          <option value="approve_wan_only">只允许外网（禁内网）</option>
          <option value="approve_isolate">禁内网 + 禁外网（完全隔离）</option>
          <option value="approve_fixed">允许并固定IP</option>
          <option value="deny_kick">封禁并踢下线</option>
        </select>
      </div>`).join('') : '<div class="row"><span class="k">暂无待批准设备（新设备会自动出现在这里）</span></div>';
  } catch(e) {}
}
async function aclModeToggle() {
  try {
    const r = await fetch('/api/whitelist');
    const j = await r.json();
    const next = (j.mode === 'enforce') ? 'observe' : 'enforce';
    const tip = next === 'enforce'
      ? '切换到执行模式？\n未批准设备将无法上网（DHCP 仍可用，便于面板发现并批准）。'
      : '切换回观察模式？未批准设备将恢复放行。';
    if (!confirm(tip)) return;
    const r2 = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'set_mode', mode: next})});
    const j2 = await r2.json();
    if (!j2.ok) alert('❌ ' + (j2.msg || '失败'));
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
async function aclAll(action) {
  const label = action === 'approve_all' ? '允许全部待批准设备' : '封禁全部待批准设备（会断网+拉黑）';
  if (!confirm(label + '？')) return;
  try {
    const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action: action})});
    const j = await r.json();
    if (!j.ok) alert('❌ ' + (j.msg || '失败'));
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
async function aclAdd() {
  const el = document.getElementById('acl-add-mac');
  const mac = (el.value || '').trim().toLowerCase();
  if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) { alert('MAC 格式不正确'); return; }
  try {
    const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'add', mac: mac})});
    const j = await r.json();
    if (j.ok) { el.value = ''; } else { alert('❌ ' + (j.msg || '失败')); }
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
async function aclToggleList() {
  const box = document.getElementById('acl-approved-box');
  if (!box) return;
  if (box.style.display === 'block') { box.style.display = 'none'; return; }
  box.style.display = 'block';
  aclRenderApproved();
}
function aclRenderApproved() {
  const box = document.getElementById('acl-approved-list');
  if (!box) return;
  const q = ((document.getElementById('acl-approved-search') || {}).value || '').trim().toLowerCase();
  const esc = s => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
  const list = (window._aclApproved || []).filter(a =>
    !q || ((a.name||'') + (a.ip||'') + (a.mac||'')).toLowerCase().indexOf(q) >= 0);
  box.innerHTML = list.length ? list.map(a =>
    `<div style="display:flex;gap:6px;align-items:center;padding:2px 0;border-bottom:1px solid #161b22">
      <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(a.name || a.mac)} <span style="color:#6e7681">${esc(a.ip||'')}</span> <span style="color:#6e7681;font-size:9px">${esc(a.fp_class||'')}</span>${a.exp ? ' <span style="color:#d29922">临时</span>' : ''}</span>
      <button onclick="aclRevoke('${a.mac}')" style="flex:0 0 auto;background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:3px;padding:0 5px;cursor:pointer;font-size:9px">撤销</button>
    </div>`).join('') : '<div style="color:#6e7681">无匹配</div>';
}
async function aclRevoke(mac) {
  if (!confirm('撤销对 ' + mac + ' 的批准？执行模式下该设备会被阻断。')) return;
  try {
    const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'revoke', mac: mac})});
    const j = await r.json();
    if (!j.ok) alert('❌ ' + (j.msg || '失败'));
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
async function aclTemp(mac) {
  const h = prompt('临时允许多少小时？（0.25 ~ 72）', '2');
  if (!h) return;
  try {
    const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'approve_temp', mac: mac, hours: parseFloat(h)})});
    const j = await r.json();
    if (!j.ok) alert('❌ ' + (j.msg || '失败'));
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
async function aclFpStrict(enabled) {
  try {
    const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'set_fp_strict', enabled: !!enabled})});
    const j = await r.json();
    if (!j.ok) alert('❌ ' + (j.msg || '失败'));
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
async function aclAutoRandom(enabled) {
  try {
    const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'set_auto_random', enabled: !!enabled})});
    const j = await r.json();
    if (!j.ok) alert('❌ ' + (j.msg || '失败'));
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
async function aclAct(action, mac) {
  if (action === 'deny' && !confirm('封禁 ' + mac + '？（会立即断网并拉黑）')) return;
  try {
    const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action: action, mac: mac})});
    const j = await r.json();
    if (!j.ok) alert('❌ ' + (j.msg || '失败'));
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
function aclDetails(mac) {
  const p = (window._aclPending || []).find(x => x.mac === mac);
  if (!p) return;
  const lines = [
    '名称: ' + (p.name || '-'),
    'MAC: ' + (p.mac || '-') + (p.random_mac ? '（随机 MAC）' : ''),
    'IP: ' + (p.ip || '-'),
    '主机名: ' + (p.hostname || '-'),
    '厂商: ' + (p.vendor || '-'),
    '设备类别: ' + (p.fp_class || '-'),
    'DHCP 指纹: ' + (p.opt60 || '-'),
    '链路: ' + (p.link || '-'),
    '信号: ' + (p.signal || 0) + ' dBm',
    '当前在线: ' + (p.online ? '是' : '否'),
    '备注: ' + (p.note || '-')
  ];
  alert(lines.join('\n'));
}
async function aclMore(mac, action) {
  if (!action) return;
  if (action === 'details') { aclDetails(mac); return; }
  const p = (window._aclPending || []).find(x => x.mac === mac) || {mac: mac};
  if (action === 'rename') {
    const name = prompt('设备名称（留空表示不修改）', p.name || '');
    if (name === null) return;
    const note = prompt('备注（可留空）', p.note || '');
    if (note === null) return;
    try {
      const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({action:'rename', mac: mac, name: name, note: note})});
      const j = await r.json();
      if (!j.ok) alert('❌ ' + (j.msg || '失败'));
      loadAcl();
    } catch(e) { alert('失败: ' + e); }
    return;
  }
  if (action === 'approve_lan_only' || action === 'approve_wan_only' || action === 'approve_isolate') {
    if (!confirm(action === 'approve_lan_only'
      ? '批准并只允许内网（禁止访问互联网）？'
      : (action === 'approve_wan_only'
        ? '批准并只允许外网（禁止访问局域网）？'
        : '批准并完全隔离（禁内网 + 禁外网）？'))) return;
    try {
      const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({action: action, mac: mac, ip: p.ip || ''})});
      const j = await r.json();
      alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
      loadAcl();
    } catch(e) { alert('失败: ' + e); }
    return;
  }
  if (action === 'approve_fixed') {
    const ip = prompt('固定 IP（默认使用当前 IP）', p.ip || '');
    if (!ip) return;
    try {
      const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({action:'approve_fixed', mac: mac, ip: ip})});
      const j = await r.json();
      alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
      loadAcl();
    } catch(e) { alert('失败: ' + e); }
    return;
  }
  if (action === 'deny_kick') {
    if (!confirm('封禁 ' + mac + ' 并立即踢下线？')) return;
    try {
      const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({action:'deny_kick', mac: mac, ip: p.ip || ''})});
      const j = await r.json();
      alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
      loadAcl();
    } catch(e) { alert('失败: ' + e); }
  }
}
async function aclUndo() {
  if (!confirm('撤销上一次准入操作？')) return;
  try {
    const r = await fetch('/api/whitelist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'undo'})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
    loadAcl();
  } catch(e) { alert('失败: ' + e); }
}
let _dnsClientsSig = '';
function _dnsEsc(s){return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;');}
function _dnsTime(ts){const d=new Date(ts*1000);return d.toTimeString().slice(0,8);}
function _ipLabel(x){const ip=_dnsEsc(x.val);const org=x.name?`<span style="color:#c9d1d9">${_dnsEsc(x.name)}</span> <span style="color:#6e7681;font-size:9px">${ip}</span>`:`<span>${ip}</span>`;const dom=x.domain?`<span style="color:#d29922">${_dnsEsc(x.app||'未分类')}</span> <span style="color:#8b949e">${_dnsEsc(x.domain)}</span>`:'';return `<span title="${_dnsEsc(x.org||'')}">${dom?dom+' · '+org:org}</span>`;}
function _fmtBytes(n){n=Number(n||0);if(n>1073741824)return (n/1073741824).toFixed(1)+' GB';if(n>1048576)return (n/1048576).toFixed(1)+' MB';if(n>1024)return (n/1024).toFixed(0)+' KB';return n+' B';}
function _sniRows(rows, topMode){
  return rows.length ? rows.map(x =>
    `<div style="display:flex;gap:6px;padding:2px 0;border-bottom:1px solid #161b22">
      <span style="flex:0 0 auto;min-width:34px;color:#58a6ff;text-align:right">${x.count}</span>
      <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_dnsEsc(x.sni)}</span>
      <span style="flex:0 0 auto;color:#d29922;font-size:9px">${_dnsEsc(x.app || '未分类')}</span>
    </div>`).join('') : '<div class="row"><span class="k">暂无数据</span></div>';
}
async function loadDnsAux(j){
  const st=document.getElementById('sni-total');
  if(st) st.textContent='共 '+(j.sni_total||0)+' 条';
  const stop=document.getElementById('sni-top');
  if(stop) stop.innerHTML=_sniRows(j.sni_top||[]);
  const srec=document.getElementById('sni-recent');
  if(srec) srec.innerHTML=(j.sni_recent||[]).length ? (j.sni_recent||[]).map(x =>
    `<div style="display:flex;gap:6px;padding:2px 0;border-bottom:1px solid #161b22">
      <span style="flex:0 0 auto;color:#6e7681;font-variant-numeric:tabular-nums">${_dnsTime(x.ts)}</span>
      <span style="flex:0 0 auto;color:#58a6ff;max-width:88px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_dnsEsc(x.name || x.client)}</span>
      <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_dnsEsc(x.sni)}</span>
      <span style="flex:0 0 auto;color:#d29922;font-size:9px">${_dnsEsc(x.app || '未分类')}</span>
    </div>`).join('') : '<div class="row"><span class="k">暂无数据</span></div>';
  const hh=document.getElementById('dns-health');
  if(hh){const h=j.health||{};const now=Date.now()/1000;const age=t=>t?Math.max(0,Math.round(now-t))+'s前':'无';const ok=h.collector==='active';const bits=[['采集',ok?'正常':'异常',ok?'#3fb950':'#f85149'],['DNS',age(h.dns_last),''],['SNI',age(h.sni_last),''],['域名表',age(h.domain_map_ts),''],['IP表',age(h.ipasn_ts),''],['NetFlow',age(h.netflow_ts),'']];hh.innerHTML=bits.map(b=>`<span style="color:${b[2]||'#8b949e'}">${b[0]} ${b[1]}</span>`).join('<span style="color:#30363d">·</span>');}
  const sel=document.getElementById('dnslog-client');
  const device=sel ? (sel.value||'') : '';
  const sum=document.getElementById('flowdev-summary');
  const fip=document.getElementById('flowdev-ip');
  const fpt=document.getElementById('flowdev-port');
  if(!device){ if(sum) sum.textContent='选择一个设备查看连接目标'; if(fip) fip.innerHTML='<div class="row"><span class="k">暂无数据</span></div>'; if(fpt) fpt.innerHTML='<div class="row"><span class="k">暂无数据</span></div>'; return; }
  try {
    const r=await fetch('/api/flowdev?device='+encodeURIComponent(device));
    const d=await r.json();
    if(sum) sum.textContent=(d.hint||'') || ('最近文件：'+(d.file||'-')+'（只统计当前 NetFlow 文件）');
    const rowsI=d.dstip||[], rowsP=d.dstport||[];
    if(fip) fip.innerHTML=rowsI.length ? rowsI.map(x=>`<div style="display:flex;gap:6px;padding:2px 0;border-bottom:1px solid #161b22"><span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_ipLabel(x)}</span><span style="flex:0 0 auto;color:#58a6ff">${_fmtBytes(x.bytes)} · ${x.flows}流</span></div>`).join('') : '<div class="row"><span class="k">暂无数据</span></div>';
    if(fpt) fpt.innerHTML=rowsP.length ? rowsP.map(x=>`<div style="display:flex;gap:6px;padding:2px 0;border-bottom:1px solid #161b22"><span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_dnsEsc(x.val)}</span><span style="flex:0 0 auto;color:#58a6ff">${_fmtBytes(x.bytes)} · ${x.flows}流</span></div>`).join('') : '<div class="row"><span class="k">暂无数据</span></div>';
  } catch(e) {}
}
async function loadDnsLog() {
  const sel = document.getElementById('dnslog-client');
  const hours = (document.getElementById('dnslog-hours') || {}).value || '24';
  const device = sel ? (sel.value || '') : '';
  try {
    const r = await fetch('/api/dnslog?hours=' + encodeURIComponent(hours) + '&device=' + encodeURIComponent(device));
    const j = await r.json();
    if (!j.ok) return;
    const clients = j.clients || [];
    const sig = clients.map(x => (x.key||x.client) + '|' + x.name + '|' + x.count).join(',');
    if (sel && _dnsClientsSig !== sig) {
      const cur = sel.value;
      sel.innerHTML = '<option value="">全部设备</option>' + clients.map(x =>
        `<option value="${_dnsEsc(x.key||x.client)}">${_dnsEsc(x.name)} · ${x.count}</option>`).join('');
      if (cur) sel.value = cur;
      _dnsClientsSig = sig;
    }
    const tot = document.getElementById('dnslog-total');
    if (tot) tot.textContent = '共 ' + (j.total || 0) + ' 条 · ' + (j.hours || hours) + ' 小时';
    const ts = document.getElementById('dnslog-ts');
    if (ts) { const h=j.health||{}; if(h.collector==='active'){ts.textContent='正常';ts.style.color='#3fb950';} else {ts.textContent='采集异常';ts.style.color='#f85149';} }
    const top = document.getElementById('dnslog-top');
    if (top) {
      const rows = j.top || [];
      top.innerHTML = rows.length ? rows.map(x =>
        `<div style="display:flex;gap:6px;padding:2px 0;border-bottom:1px solid #161b22">
          <span style="flex:0 0 auto;min-width:34px;color:#58a6ff;text-align:right">${x.count}</span>
          <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_dnsEsc(x.domain)}</span>
          <span style="flex:0 0 auto;color:#d29922;font-size:9px">${_dnsEsc(x.app || '未分类')}</span>
        </div>`).join('') : '<div class="row"><span class="k">暂无数据</span></div>';
    }
    const rec = document.getElementById('dnslog-recent');
    if (rec) {
      const rows = j.recent || [];
      rec.innerHTML = rows.length ? rows.map(x =>
        `<div style="display:flex;gap:6px;padding:2px 0;border-bottom:1px solid #161b22">
          <span style="flex:0 0 auto;color:#6e7681;font-variant-numeric:tabular-nums">${_dnsTime(x.ts)}</span>
          <span style="flex:0 0 auto;color:#58a6ff;max-width:88px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_dnsEsc(x.name || x.client)}</span>
          <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_dnsEsc(x.domain)}</span>
          <span style="flex:0 0 auto;color:#d29922;font-size:9px">${_dnsEsc(x.app || '未分类')}</span>
        </div>`).join('') : '<div class="row"><span class="k">暂无数据</span></div>';
    }
    loadDnsAux(j);
  } catch(e) {}
}
async function clearEvents() {
  if (!confirm('清空事件时间线？会先备份到 /var/lib/netdash-events.jsonl.bak-*')) return;
  try {
    const r = await fetch('/api/events_clear', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
    if (j.ok) loadEvents();
  } catch(e) { alert('失败: ' + e); }
}
async function loadEvents() {
  try {
    const r = await fetch('/api/events');
    const j = await r.json();
    const nw = (j.netwatch || []).filter(x => String(x).trim()).slice(-25).reverse();
    const ac = (j.actions || []).slice(-15).reverse();
    const esc = s => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
    const tl = (j.timeline || []);
    const tlColor = { '上线': '#3fb950', '离线': '#8b949e', '新设备': '#d29922', '封禁': '#f85149',
                      '解除封禁': '#3fb950', '踢下线': '#f0883e', '清除': '#8b949e',
                      '命名': '#58a6ff', '撤销': '#f0883e' };
    const fmtT = ts => new Date(ts*1000).toLocaleTimeString('zh-CN', {hour12:false});
    document.getElementById('warn-log').innerHTML =
      (tl.length ? '<div style="color:#8b949e;font-size:10px;margin-bottom:2px">— 事件时间线 —</div>' +
        tl.map(e => `<div style="padding:1px 0;border-bottom:1px solid #161b22;color:#c9d1d9;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${esc(e.text||'')}"><span style="color:#6e7681">${fmtT(e.ts||0)}</span><span style="color:${tlColor[e.kind]||'#8b949e'};margin-left:4px">[${esc(e.kind||'')}]</span><span style="margin-left:4px">${esc(e.text||'')}</span></div>`).join('') : '')
      + (nw.length ? '<div style="margin-top:8px;color:#8b949e;font-size:10px">— net-watch —</div>' +
        nw.map(l => `<div style="padding:2px 0;border-bottom:1px solid #21262d;color:#c9d1d9;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${esc(l)}">${esc(l)}</div>`).join('') : '')
      + (ac.length ? `<div style="margin-top:8px;color:#8b949e;font-size:10px">— 面板操作 —</div>` +
         ac.map(a => `<div style="padding:1px 0;color:#8b949e">${esc(a)}</div>`).join('') : '');
  } catch(e) {}
}
async function loadArpBinds() {
  try {
    const r = await fetch('/api/arp_binds');
    const j = await r.json();
    const bs = j.binds || [];
    const el = document.getElementById('arp-cnt'); if (el) el.textContent = bs.length;
    document.getElementById('arp-binds').innerHTML = bs.length ? bs.map(b =>
      `<div style="display:flex;gap:6px;align-items:center;padding:3px 2px;border-bottom:1px solid #21262d">
        <span style="flex:0 0 auto;min-width:92px;color:#8b949e">${b.ip}</span>
        <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${b.mac}">${b.name}</span>
        <button onclick="unbindArp('${b.ip}','${b.mac}')" style="flex:0 0 auto;background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:4px;padding:2px 6px;cursor:pointer;font-size:10px">解绑</button>
      </div>`).join('') : '<div class="row"><span class="k">暂无绑定（设备详情里可勾选 ARP 锁定）</span></div>';
  } catch(e) {}
}
async function unbindArp(ip, mac) {
  if (!confirm('解绑 ' + ip + ' 的静态 ARP？')) return;
  try {
    const r = await fetch('/api/device_update', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({ip: ip, mac: mac, type: '固定', arp_bind: false})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
    loadArpBinds();
  } catch(e) { alert('失败: ' + e); }
}
async function checkDhcp() {
  try {
    const r = await fetch('/api/dhcp_check');
    const j = await r.json();
    const iss = j.issues || [];
    const b = document.getElementById('dhcp-chk');
    if (b) { b.textContent = iss.length ? (iss.length + ' 个问题') : 'OK'; b.style.color = iss.length ? '#f85149' : '#3fb950'; }
    document.getElementById('dhcp-issues').innerHTML = iss.length
      ? iss.map(x => `<div style="padding:1px 0;color:#d29922">• ${String(x).replace(/</g,'&lt;')}</div>`).join('')
      : '<div style="color:#3fb950">未发现冲突</div>';
  } catch(e) {}
}
async function forceRenew(ip) {
  if (!confirm('强制 ' + ip + ' 续租？（删除其租约并重启 DHCP，约 3 秒）')) return;
  try {
    const r = await fetch('/api/force_renew', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip: ip})});
    const j = await r.json();
    alert((j.ok?'✅ ':'❌ ')+(j.msg||''));
  } catch(e) { alert('失败: '+e); }
}
async function blTemp(mac) {
  if (!mac || mac === '-') { alert('该设备无 MAC'); return; }
  if (!confirm('临时封禁 ' + mac + ' 30 分钟？')) return;
  try {
    const r = await fetch('/api/blacklist', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({mac: mac, action: 'add', minutes: 30})});
    const j = await r.json();
    alert((j.ok ? '✅ ' : '❌ ') + (j.msg || ''));
  } catch(e) { alert('失败: ' + e); }
}
function rowCards() {
  const rows = [
    ['服务状态', '服务连通性', '定时任务', 'honk 节点', '分流规则命中'],
    ['IPv6 状态', 'MSS 钳位', '系统', 'TCP 连接 / 流量', '连接 Top 设备', '连接 Top 域名'],
    ['流量 Top 设备', '历史流量', 'NetFlow 流量 Top', '静态 ARP 绑定', '黑名单管理'],
    ['全部代理节点', '命令行工具']
  ];
  rows.forEach(titles => {
    const cards = [];
    document.querySelectorAll('.card').forEach(c => {
      if (c.dataset.row) return;
      const h = c.querySelector('h2');
      if (!h) return;
      const t = (h.textContent || '').trim();
      if (titles.some(k => t.indexOf(k) >= 0)) cards.push(c);
    });
    if (cards.length < 2) return;
    const grid = document.createElement('div');
    grid.className = 'grid';
    grid.style.cssText = 'grid-template-columns:repeat(' + cards.length + ',minmax(0,1fr));align-items:stretch';
    const first = cards[0];
    const oldGrid = first.parentNode;
    const container = oldGrid.parentNode || oldGrid;
    container.insertBefore(grid, oldGrid);
    cards.forEach(c => {
      c.dataset.row = '1';
      c.style.height = '100%';
      c.style.overflow = 'hidden';
      grid.appendChild(c);
    });
  });
  document.querySelectorAll('.grid').forEach(g => { if (!g.querySelector('.card')) g.remove(); });
}
function groupCards() {
  const groups = [
    {title: '控制台 / 设置', keys: ['控制台', '备份 / 恢复', '告警设置', 'API Token', '唤醒（WOL）', 'DHCP 配置检查', '端口转发', '防火墙端口']},
  ];
  const allCards = Array.from(document.querySelectorAll('.card'));
  groups.forEach(g => {
    if (g.done) return;
    const cards = allCards.filter(c => {
      if (c.dataset.grp) return false;
      const h = c.querySelector('h2');
      if (!h) return false;
      const t = (h.textContent || '').trim();
      return g.keys.some(k => t.indexOf(k) > -1);
    });
    if (cards.length < 2) return;
    g.done = true;
    const host = cards[0];
    host.dataset.grp = '1';
    host.style.gridColumn = '1/-1';
    const h0 = host.querySelector('h2');
    if (h0) {
      const _kids = Array.prototype.slice.call(h0.childNodes).filter(n => n.nodeType !== 3);
      h0.textContent = g.title;
      _kids.forEach(function (k) { h0.appendChild(k); });
    }
    // 把 host 原内容包成 section
    function wrapSection(card, label, keepTitle) {
      const sec = document.createElement('div');
      sec.dataset.label = label || '';
      sec.style.cssText = 'flex:1 1 320px;min-width:0;overflow:hidden';
      if (label) {
        const t = document.createElement('div');
        t.style.cssText = 'font-size:11px;color:#58a6ff;font-weight:600;letter-spacing:.4px;margin:0 0 7px;padding-bottom:5px;border-bottom:1px solid #21262d';
        t.textContent = label;
        sec.appendChild(t);
      }
      if (label && label.indexOf('日志') >= 0) sec.style.flex = '1.5 1 380px';
      const h = card.querySelector('h2');
      while (card.firstChild) {
        const n = card.firstChild;
        if (n === h) { card.removeChild(n); continue; }
        sec.appendChild(n);
      }
      return sec;
    }
    const _h0 = host.querySelector('h2');
    const sections = [wrapSection(host, '')];
    if (_h0) host.insertBefore(_h0, host.firstChild);
    cards.slice(1).forEach(c => {
      const ch = c.querySelector('h2');
      const label = ch ? (ch.textContent || '').trim() : '';
      sections.push(wrapSection(c, label));
      c.remove();
    });
    const box = document.createElement('div');
    box.style.cssText = 'display:flex;gap:16px;flex-wrap:wrap;align-items:stretch';
    if (g.title === '控制台 / 设置' && sections.length) {
      sections[0].style.flex = '2 1 520px';
    }
    if (g.title === '状态总览') {
      box.style.cssText = 'display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:14px;align-items:stretch';
      sections.forEach(s => { s.style.flex = 'none'; s.style.minWidth = '0'; s.style.overflow = 'hidden'; });
    }
    // 端口转发 / 防火墙端口单独排成底部两列，避免和控制台顶部 7 列混排
    const _extraLabels = ['端口转发', '防火墙端口'];
    const _extra = [];
    const _normal = [];
    sections.forEach(s => {
      if (g.title === '控制台 / 设置' && _extraLabels.includes(s.dataset.label || '')) _extra.push(s);
      else _normal.push(s);
    });
    _normal.forEach(s => box.appendChild(s));
    host.appendChild(box);
    if (_extra.length) {
      const er = document.createElement('div');
      er.style.cssText = 'display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:14px;margin-top:14px;align-items:start';
      _extra.forEach(s => {
        s.style.flex = 'none';
        s.style.minWidth = '0';
        s.style.cssText += ';background:#0f141b;border:1px solid #21262d;border-radius:7px;padding:11px 12px';
        er.appendChild(s);
      });
      host.appendChild(er);
    }
  });
  Array.from(document.querySelectorAll('.grid')).forEach(g => {
    if (!g.querySelector('.card')) g.remove();
  });
}
function reorderRows() {
  const cards = Array.from(document.querySelectorAll('.card'));
  const htext = c => { const h = c.querySelector('h2'); return h ? h.textContent.trim() : ''; };
  const host = cards.find(c => htext(c).indexOf('控制台 / 设置') === 0);
  const svc = cards.find(c => htext(c).indexOf('服务状态') === 0);
  if (!host || !svc) return;
  const rowOf = c => c.closest('.grid') || c;
  const hostRow = rowOf(host), svcRow = rowOf(svc);
  if (!hostRow || !svcRow || hostRow === svcRow) return;
  if (hostRow.contains(svcRow) || svcRow.contains(hostRow)) return;
  svcRow.parentNode.insertBefore(hostRow, svcRow);
}
setTimeout(function(){ rowCards(); groupCards(); setTimeout(reorderRows, 80); }, 300);
let _svcRefreshing = false;
function renderServices(svc, ts, stale) {
  const list = document.getElementById('svc-list');
  if (!list) return;
  const svcShow = svc || [];
  const fmtMs = (v, isTo) => (isTo || v == null) ? '-' : (Number(v) <= 0 ? '<1ms' : Number(v) + 'ms');
  const fmtSize = kb => kb
    ? (kb >= 1048576 ? (kb / 1048576).toFixed(1) + 'MB'
       : (kb >= 1024 ? (kb / 1024).toFixed(kb >= 102400 ? 0 : 1) + 'KB' : kb + 'B'))
    : '0B';
  const td = (txt, color) => `<td style="padding:3px 4px;text-align:right;white-space:nowrap;color:${color || '#8b949e'}">${txt}</td>`;
  list.innerHTML = svcShow.map(s => {
    const code = String(s.code || '000');
    const to = code === '000';
    const bad = !to && !(code.charAt(0) === '2' || code.charAt(0) === '3');
    const cls = to ? 'bad' : (bad ? 'warn' : 'ok');
    const st = to ? '超时' : (bad ? '失败' : '正常');
    const bps = Number(s.transfer_bps != null ? s.transfer_bps : (s.speed_bps || 0));
    const speed = (!to && !bad)
      ? (bps >= 1e6 ? (bps / 1e6).toFixed(2) + ' MB/s'
         : bps >= 1e3 ? (bps / 1e3).toFixed(0) + ' KB/s' : '0 KB/s')
      : '';
    const kb = Number(s.bytes || 0);
    const size = fmtSize(kb);
    const hasPhases = s.tcp_connect_ms != null;
    const tip = `${s.url || ''} · HTTP ${code} · 页面 ${size}`
      + (hasPhases
         ? ` · DNS ${s.dns_ms ?? '-'}ms + TCP 建连 ${s.tcp_connect_ms ?? '-'}ms + TLS 握手 ${s.tls_handshake_ms ?? '-'}ms + 服务器 ${s.server_ms ?? '-'}ms = 首字节 ${s.ttfb_ms ?? '-'}ms`
         : ` · 首字节 ${s.ttfb_ms != null ? s.ttfb_ms : '-'}ms`)
      + ` · 传输 ${s.transfer_ms != null ? s.transfer_ms : '-'}ms`
      + ` · 总耗时 ${(Number(s.ms || 0) / 1000).toFixed(2)}s`
      + ` · 传输速度 = 页面字节/(总耗时-首字节) ${speed || '-'} · 不是 ping`;
    return `<tr style="border-bottom:1px solid #1b2028" title="${tip}">
      <td style="padding:3px 4px;text-align:left;white-space:nowrap;color:#c9d1d9">${s.name}</td>
      <td style="padding:3px 4px;text-align:left;white-space:nowrap" class="${cls}">${st}</td>
      ${td(fmtMs(s.dns_ms, to))}
      ${td(fmtMs(s.tcp_connect_ms, to))}
      ${td(fmtMs(s.tls_handshake_ms, to))}
      ${td(fmtMs(s.server_ms, to))}
      ${td(fmtMs(s.ttfb_ms, to), '#c9d1d9')}
      ${td(fmtMs(s.transfer_ms, to))}
      ${td(to ? '-' : (Number(s.ms || 0) / 1000).toFixed(2) + 's')}
      ${td(speed || '-', speed ? '#c9d1d9' : '#8b949e')}
      ${td((to || bad) ? '-' : size)}
    </tr>`;
  }).join('') || '<tr><td colspan="11" style="padding:6px 4px;color:#8b949e">等待探测…</td></tr>';
  if (stale && svcShow.length) {
    list.innerHTML += '<tr><td colspan="11" style="padding:3px 4px;color:#6e7681;font-size:9px">（上一轮结果，等待新探测）</td></tr>';
  }
  const svcTs = document.getElementById('svc-ts');
  if (svcTs) svcTs.textContent = ts
    ? new Date(ts * 1000).toLocaleTimeString()
    : (svcShow.length ? '上次结果' : '检测中');
}
async function refreshServices() {
  if (_svcRefreshing) return;
  _svcRefreshing = true;
  const b = document.getElementById('svc-refresh-btn');
  const oldTxt = b ? b.textContent : '手动刷新';
  if (b) { b.disabled = true; b.style.opacity = '0.6'; b.textContent = '刷新中…'; }
  const badge = document.getElementById('svc-ts');
  if (badge) badge.textContent = '检测中…';
  try {
    const r = await fetch('/api/services/refresh', { cache: 'no-store' });
    const j = await r.json();
    if (j.ok && Array.isArray(j.list)) {
      window._lastSvc = j.list;
      window._lastSvcTs = j.ts || Math.floor(Date.now() / 1000);
      renderServices(j.list, j.ts || Math.floor(Date.now() / 1000), false);
    } else {
      alert('刷新失败：' + (j.msg || '未知错误'));
      if (badge) badge.textContent = '刷新失败';
    }
  } catch (e) {
    alert('刷新失败：' + e);
    if (badge) badge.textContent = '刷新失败';
  } finally {
    _svcRefreshing = false;
    if (b) { b.disabled = false; b.style.opacity = ''; b.textContent = oldTxt; }
  }
}
async function tick(){
  try{
    const r = await fetch('/api/data');
    const d = await r.json();
    const ex = d.extras || {};

    document.getElementById('ip').textContent = 'PPPoE ' + (d.ppp_ip || '未拨号');
    document.getElementById('up').textContent = d.uptime || '-';
    document.getElementById('ts').textContent = new Date(d.ts*1000).toLocaleTimeString();

    document.getElementById('rx').textContent = mbps(d.rx_bps);
    document.getElementById('tx').textContent = mbps(d.tx_bps);

    const fmtB = n => {
      n = n||0;
      if (n >= 1099511627776) return (n/1099511627776).toFixed(2) + ' TB';
      if(n>=1073741824) return (n/1073741824).toFixed(2)+' GB';
      if(n>=1048576) return (n/1048576).toFixed(1)+' MB';
      if(n>=1024) return (n/1024).toFixed(1)+' KB';
      return n+' B';
    };
    document.getElementById('rx-tot').textContent = fmtB(d.rx_total);
    document.getElementById('tx-tot').textContent = fmtB(d.tx_total);
    document.getElementById('pps').textContent = (d.rx_pps||0)+' / '+(d.tx_pps||0)+' pps';
    const _pkEl = document.getElementById('peak');
    if (_pkEl) {
      _pkEl.innerHTML = '<span style="color:#58a6ff">↓' + fmtB(d.peak_rx||0) + '/s</span> / ' +
        '<span style="color:#3fb950">↑' + fmtB(d.peak_tx||0) + '/s</span>';
      _pkEl.title = '今日峰值（' + (d.peak_day||'') + '）';
    }
    _drawSpark(d.rx_bps, d.tx_bps);
    document.getElementById('uptime2').textContent = d.uptime || '-';
    const _pi = d.probe_info || {};
    const _pc = document.getElementById('probe-cpu');
    if (_pc) _pc.textContent = (d.proc_cpu_pct !== undefined ? d.proc_cpu_pct + '%' : '-');
    const _po = document.getElementById('probe-online');
    if (_po) _po.textContent = _pi.ips ? (_pi.ips + ' IP / ' + _pi.ms + 'ms') : '-';
    const _pk = document.getElementById('probe-check');
    if (_pk) _pk.textContent = (ex.check_ms !== undefined ? ex.check_ms + 'ms' : '-');
    document.getElementById('cpu').textContent = d.cpu_total;
    (function(){
      const _ch = document.getElementById('cpu-hint');
      if (!_ch) return;
      const _nc = (d.cpu_cores || []).length || 4;
      _ch.textContent = '(' + _nc + ' 核合计 ≈' + ((d.cpu_total||0)/100*_nc).toFixed(2) + ' 核)';
    })();
    document.getElementById('mem').textContent = d.mem_used;
    document.getElementById('memt').textContent = d.mem_total + ' MB';
    document.getElementById('swap').textContent = d.swap_used;
    _cmHist.push({t: Date.now(), cpu: Number(d.cpu_total) || 0, mem: Number(d.mem_pct) || 0});
    if(_cmHist.length > 300) _cmHist.shift();
    drawCpuMemChart();
    document.getElementById('membar').style.height = d.mem_pct + '%';
    document.getElementById('membar').style.background = d.mem_pct>85 ? 'linear-gradient(180deg,#f85149,#da3633)' : 'linear-gradient(180deg,#3fb950,#238636)';
    document.getElementById('conns').textContent = d.honk_conns;
    document.getElementById('load').textContent = d.load;
    (function(){
      const el = document.getElementById('ct');
      if (!el) return;
      const c = d.conntrack || 0, m = d.conntrack_max || 0;
      const pct = m ? (c*100/m) : 0;
      el.textContent = c + ' / ' + m + ' (' + pct.toFixed(1) + '%)';
      el.style.color = pct > 80 ? '#f85149' : (pct > 50 ? '#d29922' : '');
      el.title = 'conntrack 使用率 ' + pct.toFixed(1) + '%（>50% 黄 / >80% 红）';
    })();
    document.getElementById('drop').textContent = d.rx_drop + ' / ' + d.tx_drop;
    document.getElementById('nodes').textContent = d.honk_nodes;
      (function(){ const el = document.getElementById('honk-ver'); if (el) el.textContent = (ex.honk_version || '-').replace(/^honk-core\s+/, ''); })();

    drawCores(d.cpu_cores);

    // 网络接口
    const ifEl = document.getElementById('ifaces');
    const drops = ex.iface_drops || {};
    const dstats = ex.iface_drop_stats || {};
    const _ifNow = Date.now() / 1000;
    const _ifPrev = window._ifPrev;
    ifEl.innerHTML = (d.ifaces||[]).map(i=>{
      const cls = i.state==='up' ? 'ok' : (i.state==='down'?'bad':'warn');
      const dr = drops[i.name];
      const ds = dstats[i.name];
      let dtxt = '';
      if (ds) {
        const rxD = Number(ds.rx_dropped || 0), rxP = Number(ds.rx_packets || 0);
        const pct = rxP > 0 ? rxD * 100 / rxP : 0;
        const dcls = pct >= 10 ? 'bad' : (pct >= 1 ? 'warn' : '');
        const pctTxt = (rxD > 0 && pct < 0.01) ? '<0.01%' : pct.toFixed(2) + '%';
        dtxt = ` · <span class="${dcls}" title="rx_dropped ${rxD} / rx_packets ${rxP} = ${pct.toFixed(2)}%；tx_dropped ${ds.tx_dropped || 0} / tx_packets ${ds.tx_packets || 0}">↓丢包 ${pctTxt} (${rxD.toLocaleString()})</span>`;
      } else if (dr !== undefined) {
        dtxt = ` · <span title="rx_dropped（旧数据）">↓丢包 ${dr}</span>`;
      }
      let wanRate = '';
      if (i.name === 'ppp0' && _ifPrev && _ifPrev.map && _ifPrev.map[i.name]) {
        const dt = _ifNow - _ifPrev.ts;
        if (dt > 0.5) {
          const p = _ifPrev.map[i.name];
          const dn = Math.max(0, ((i.rx || 0) - (p.rx || 0)) / dt);
          const up = Math.max(0, ((i.tx || 0) - (p.tx || 0)) / dt);
          const f = v => ((v * 8 / 1e6) >= 1 ? (v * 8 / 1e6).toFixed(1) + ' Mbps' : (v * 8 / 1e3).toFixed(0) + ' Kbps');
          wanRate = ` · <span style="color:#3fb950" title="ppp0 实时接收">↓ ${f(dn)}</span> <span style="color:#58a6ff" title="ppp0 实时发送">↑ ${f(up)}</span>`;
        }
      }
      // 地址：IPv4 + IPv6（IPv6 只显示 /64 前缀省空间）
      let addrTxt = i.addr || '';
      if(i.addr6){
        const p6 = i.addr6.replace(/\/[0-9]+$/, '/64');
        addrTxt += ` <span class="v6">${p6}</span>`;
      }
      return `<div class="row"><span class="k"><span class="dot" style="background:${i.state==='up'?'#3fb950':'#f85149'}"></span>${i.name}</span><span class="${cls}">${i.state} ${i.speed?i.speed+'M':''}${i.mtu?' / '+i.mtu:''} ${addrTxt}${wanRate}${dtxt}</span></div>`;
    }).join('');
    window._ifPrev = {ts: _ifNow, map: Object.fromEntries((d.ifaces||[]).map(x => [x.name, {rx: x.rx || 0, tx: x.tx || 0}]))};

    // 设备列表
    window._devs = d.devices || [];
    window._devsAll = d.devices || [];
    try { refreshKeyDevNames(); } catch(e) {}
    document.getElementById('dev-total').textContent = window._devsAll.length;
    document.getElementById('dev-online').textContent = window._devsAll.filter(x=>devState(x)==='online').length;
    document.getElementById('dev-unknown').textContent = window._devsAll.filter(x=>devState(x)==='unknown').length;
    document.getElementById('dev-offline').textContent = window._devsAll.filter(x=>devState(x)==='offline').length;
    renderDevs();
    // 渲染函数（过滤/排序/显示）
    function policyText(x) {
      const p = x.policy || {};
      const tags = [];
      const kfmt = v => (v >= 1000 ? ((v / 1000).toFixed(v % 1000 ? 1 : 0) + 'M') : (v + 'k'));
      if (p.internet === false) tags.push('🚫断网');
      if (p.lan_only) tags.push('🏠仅内网');
      if (p.wan_only) tags.push('🌐仅外网');
      if (p.isolate) tags.push('🚫完全隔离');
      const _ps = Array.isArray(p.periods) ? p.periods : [];
      if (_ps.length) {
        _ps.slice(0, 3).forEach(r => {
          if (r.enabled === false) return;
          if (r.action === 'limit') {
            const _r = [];
            if (r.rate_up > 0) _r.push('↑' + kfmt(r.rate_up));
            if (r.rate_down > 0) _r.push('↓' + kfmt(r.rate_down));
            tags.push('⏱' + _polDayText(r) + ' ' + (r.start || '') + '-' + (r.end || '') + (_r.length ? ' ' + _r.join(' ') : ''));
          } else {
            tags.push('⛔' + _polDayText(r) + ' ' + (r.start || '') + '-' + (r.end || ''));
          }
        });
        if (_ps.length > 3) tags.push('+' + (_ps.length - 3) + '段');
      } else if (p.schedule_enabled) {
        tags.push('⛔' + (p.start || '') + '-' + (p.end || ''));
      }
      if (p.rate_up > 0) tags.push('↑' + kfmt(p.rate_up));
      if (p.rate_down > 0) tags.push('↓' + kfmt(p.rate_down));
      return tags.length ? tags.join('<br>') : '-';
    }
    function devState(x) {
      return x.online_state || (x.online ? 'online' : 'offline');
    }
    function _devTag(x) {
      const fp = x.dhcp_fp || {};
      const typeMap = {phone: '手机', pc: '电脑', iot: 'IoT'};
      const parts = [];
      if (x.random_mac) parts.push('随机MAC');
      if (x.vendor) parts.push(String(x.vendor).replace('Sichuan AI-Link', 'AI-Link'));
      let t = typeMap[fp.devtype] || '';
      if (!t && fp.class && fp.class !== '未知设备' && fp.class !== '未知') t = fp.class;
      if (t) parts.push(t);
      return Array.from(new Set(parts)).join('·');
    }
    function renderDevs() {
      let _devs = (window._devsAll || []).slice();
      const q = (document.getElementById('dev-search').value || '').toLowerCase();
      if (q) _devs = _devs.filter(x => ((x.name||'')+(x.ip||'')+(x.mac||'')+(x.uplink||'')).toLowerCase().includes(q));
      const f = document.getElementById('dev-filter').value;
      if (f === 'online') _devs = _devs.filter(x => devState(x) === 'online');
      else if (f === 'unknown') _devs = _devs.filter(x => devState(x) === 'unknown');
      else if (f === 'offline') _devs = _devs.filter(x => devState(x) === 'offline');
      else if (f === 'policy') _devs = _devs.filter(x => policyText(x) !== '-');
      else if (f === 'random') _devs = _devs.filter(x => x.random_mac);
      else if (f === 'static') _devs = _devs.filter(x => x.type === '静态');
      else if (f === 'fixed') _devs = _devs.filter(x => x.type === '固定');
      else if (f === 'dynamic') _devs = _devs.filter(x => x.type === '动态');
      else if (f === 'new') _devs = _devs.filter(x => x.is_new);
      else if (f === 'blacklisted') _devs = _devs.filter(x => x.is_blacklisted);
      else if (f === 'iot') _devs = _devs.filter(x => /ESP32|Modbus|摄像头|空调|Sony|Hub|midea|xiaomi-gateway/i.test((x.name||'') + (x.mac||'')));
      else if (f === 'phone') _devs = _devs.filter(x => x.random_mac || /手机|iPhone|Xiaomi-13|iQOO/i.test(x.name||''));
      else if (f === 'computer') _devs = _devs.filter(x => /电脑|Windows|laptop|LAPTOP|DESKTOP/i.test(x.name||''));
      else if (f === 'network') _devs = _devs.filter(x => /爱快|交换机|AP|网关|router|PVE/i.test(x.name||''));
      // 动态设备离线自动隐藏（静态/固定离线保留）
      _devs = _devs.filter(x => {
        const st = devState(x);
        if (x.is_self || st !== 'offline') return true;
        if (x.type === '静态' || x.type === '固定') return true;
        return false;
      });
      const sk = document.getElementById('dev-sort').value;
      if (sk === 'name') _devs.sort((a,b) => (a.name||'').localeCompare(b.name||'', 'zh'));
      else if (sk === 'status') {
        const _sr = {online:0, unknown:1, offline:2};
        _devs.sort((a,b) => ((_sr[devState(a)]||9)-(_sr[devState(b)]||9)) || a.ip.localeCompare(b.ip, undefined, {numeric:true}));
      }
      else _devs.sort((a,b) => a.ip.localeCompare(b.ip, undefined, {numeric:true}));
      _devs.sort((a,b) => (b.star?1:0)-(a.star?1:0));
      document.getElementById('dev-shown').textContent = '显示 ' + _devs.length + ' / ' + (window._devsAll||[]).length;
      document.getElementById('dev-tbody').innerHTML = _devs.map(x=>{
      const _st = devState(x);
      const dot = _st === 'online' ? '●' : (_st === 'unknown' ? '◐' : '○');
      const color = _st === 'online' ? '#3fb950' : (_st === 'unknown' ? '#d29922' : '#8b949e');
      const nm = (x.name||'-').replace(/&/g,'&amp;').replace(/</g,'&lt;');
      const mdns = (x.mdns_name||'').replace(/&/g,'&amp;').replace(/</g,'&lt;');
      const tag = _devTag(x).replace(/&/g,'&amp;').replace(/</g,'&lt;');
      const mac = (x.mac||'-').replace('192.168.1.','.');
      const typeColor = x.type==='静态' ? '#58a6ff' : (x.type==='固定' ? '#3fb950' : (x.type==='动态' ? '#d29922' : '#8b949e'));
      const v6 = x.ipv6 || '';
      const v6short = v6 ? (v6.length > 26 ? v6.slice(0,26) + '…' : v6) : '-';
      const v6color = v6 ? (v6.startsWith('fe80') ? '#6e7681' : '#58a6ff') : '#6e7681';
      const arpMark = x.arp_bind ? ' 🔒' : '';
      return `<tr style="border-bottom:1px solid #21262d">`+
        `<td style="padding:4px 8px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:pointer" title="${nm}${x.note?(" 备注: "+x.note):""}${x.vendor?(" / "+x.vendor):""}${x.dhcp_fp&&x.dhcp_fp.class?(" / 指纹: "+x.dhcp_fp.class+(x.dhcp_fp.opt60?(" ("+x.dhcp_fp.opt60+")"):"")):""}" onclick="showDetail('${x.ip}')">${x.star?"⭐ ":""}${nm}${(mdns && mdns !== nm) ? ` <span style="color:#6e7681;font-size:9px">${mdns}</span>` : ''}${tag ? ' <span style="color:#8b949e;font-size:9px;border:1px solid #30363d;border-radius:3px;padding:0 3px">' + tag + '</span>' : ''}</td>`+
        `<td style="padding:4px 8px;font-family:monospace;font-size:11px">${x.ip}</td>`+
        `<td style="padding:4px 8px;color:#8b949e;font-size:11px">${x.mac}${x.random_mac ? ' 🎲' : ''}</td>`+
        `<td style="padding:4px 8px;color:${v6color};font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${v6||'无 IPv6'}">${v6short}</td>`+
        `<td style="padding:4px 8px;color:#8b949e;font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${x.link||'未知'}">${x.link ? (x.link + (x.signal ? ' ' + x.signal : '')) : '-'}</td>`+
        `<td style="padding:4px 8px;color:#8b949e;font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${(x.uplink||'') + (x.uplink_mac ? ' / ' + x.uplink_mac : '')}">${(x.uplink||'-').replace(/&/g,'&amp;').replace(/</g,'&lt;')}</td>`+
        `<td style="padding:4px 8px;font-size:10px;text-align:right;white-space:nowrap;color:#58a6ff" title="实时速率">${(x.up_rate||0)||(x.down_rate||0) ? ('↑' + _fmtRate(x.up_rate||0) + ' ↓' + _fmtRate(x.down_rate||0)) : '-'}</td>`+
        `<td style="padding:4px 8px;color:${typeColor}">${x.type}</td>`+
        `<td style="padding:4px 8px;color:#8b949e;font-size:11px">${x.bind}${arpMark}</td>`+
        `<td style="padding:4px 8px;color:#d29922;font-size:10px;text-align:center" title="${policyText(x)}">${policyText(x)}</td>`+
        `<td style="padding:4px 8px;color:${x.is_self ? '#d29922' : color};text-align:center;font-size:11px" title="${(x.online_pct !== undefined && x.online_pct !== null) ? ('今日在线率 ' + x.online_pct + '%') : ''}${x.online_src ? (' · 检测源 ' + x.online_src) : ''}${x.last_offline ? ' / 最近离线 ' + new Date(x.last_offline*1000).toLocaleString() : ''}">${x.is_self ? '本机' : (devState(x) === 'unknown' ? '未知' : (x.online ? '在线' : '离线'))}${(x.online_pct !== undefined && x.online_pct !== null) ? `<br><span style="font-size:9px;color:#6e7681">${x.online_pct}%</span>` : ''}</td>`+
        `<td style="padding:2px 4px;text-align:center">${x.is_new ? '🆕' : ''}</td>`+
        `<td style="padding:4px 8px;color:#8b949e;font-size:11px">${x.src||'-'}</td>`+
        `<td style="padding:2px 4px;text-align:center;white-space:nowrap"><button onclick="showPolicy('${x.ip}')" title="设备策略：限时/断网/限速" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:2px 5px;cursor:pointer;font-size:10px;margin-right:2px">🧭</button><button onclick="showDetail('${x.ip}')" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:2px 5px;cursor:pointer;font-size:10px;margin-right:2px" title="详情">📋</button><button onclick="editDev('${x.ip}')" style="background:#21262d;border:1px solid #30363d;color:#58a6ff;border-radius:4px;padding:2px 6px;cursor:pointer;font-size:11px" title="编辑">✏️</button></td>`+
        `<td style="padding:2px 4px;text-align:center;white-space:nowrap">${x.is_blacklisted ? '🚫' : ''}<button onclick="kickDevice('${x.ip}','${x.mac}','${(x.name||'').replace(/'/g,'')}')" title="踢下线 120 秒（临时禁止转发，自动恢复）" style="background:#21262d;border:1px solid #30363d;color:#f0883e;border-radius:4px;padding:2px 5px;cursor:pointer;font-size:10px;margin-right:2px">踢</button><button onclick="toggleBlacklist('${x.ip}','${x.mac}',${x.is_blacklisted})" style="background:#21262d;border:1px solid #30363d;color:${x.is_blacklisted ? '#3fb950' : '#f85149'};border-radius:4px;padding:2px 4px;cursor:pointer;font-size:10px" title="${x.is_blacklisted ? '解除封禁（恢复放行）' : '封禁：立即断网并阻止再次接入（全部流量+DHCP）'}">${x.is_blacklisted ? '解除' : '封禁'}</button></td>`+
        `</tr>`;
      }).join('') || '<tr><td colspan="9" style="padding:6px;color:#8b949e">无设备</td></tr>';
    }
    // DHCP 租约
    document.getElementById('dhcp-count').textContent = d.dhcp_count || 0;
    document.getElementById('dhcp-static').textContent = d.dhcp_static || 0;
    const _used = d.dhcp_used || 0;
    const _pool = d.dhcp_pool || 206;
    const _pct = d.dhcp_pct || 0;
    const _usedEl = document.getElementById('dhcp-used');
    if (_usedEl) {
      _usedEl.textContent = _used + ' / ' + _pool + ' (' + _pct + '%)';
      if (d.dhcp_pool_start && d.dhcp_pool_end) {
        _usedEl.title = '地址池 ' + d.dhcp_pool_start + ' – ' + d.dhcp_pool_end + '（共 ' + _pool + ' 个）';
      }
    }
    // 即将到期（30 分钟内）
    const _nowS = Date.now()/1000;
    const _expSoon = (d.dhcp_leases || []).filter(l => l.exp && (l.exp - _nowS) > 0 && (l.exp - _nowS) < 1800).length;
    const _expEl = document.getElementById('dhcp-expiring');
    if (_expEl) {
      _expEl.textContent = _expSoon + ' 条';
      _expEl.style.color = _expSoon > 0 ? '#d29922' : '#8b949e';
    }
    const _dst = document.getElementById('dhcp-status');
    if (_dst) {
      const _da = d.dhcp_active || 'unknown';
      _dst.textContent = _da;
      _dst.style.color = _da === 'active' ? '#3fb950' : '#f85149';
    }
    const _drun = document.getElementById('dhcp-run');
    if (_drun) {
      const _da2 = d.dhcp_active || 'unknown';
      const _du = Number(ex.dhcp_uptime) || 0;
      if (_da2 === 'active' && _du > 0) {
        const _d = Math.floor(_du / 86400), _h = Math.floor(_du % 86400 / 3600), _m = Math.floor(_du % 3600 / 60);
        const _txt = _d ? (_d + ' 天 ' + _h + ' 小时') : (_h ? (_h + ' 小时 ' + _m + ' 分') : (_m + ' 分'));
        _drun.textContent = '● 运行中 · 已运行 ' + _txt;
        _drun.style.color = '#3fb950';
        _drun.title = 'PID ' + (ex.dhcp_pid || '-');
      } else if (_da2 === 'active') {
        _drun.textContent = '● 运行中';
        _drun.style.color = '#3fb950';
      } else {
        _drun.textContent = '● 未运行';
        _drun.style.color = '#f85149';
      }
    }
    const _dlc = document.getElementById('dhcp-lease-cur');
    if (_dlc && d.dhcp_lease_default) {
      _dlc.textContent = '（当前 ' + (d.dhcp_lease_default/3600) + 'h / 最大 ' + (d.dhcp_lease_max/3600) + 'h）';
    }
    const _dsel = document.getElementById('dhcp-lease');
    if (_dsel && d.dhcp_lease_default && !_dsel.dataset.touched) {
      const _h = String(d.dhcp_lease_default/3600);
      if ([..._dsel.options].some(o => o.value === _h)) _dsel.value = _h;
    }
    (function(){
      const _st = ex.dhcp_stats || null;
      const _el = document.getElementById('dhcp-stats');
      if (!_el) return;
      if (!_st) { _el.textContent = (d.dhcp_active === 'active') ? '等待采集…' : '未运行'; return; }
      _el.textContent = 'D ' + _st.discover + ' · O ' + _st.offer + ' · R ' + _st.request +
        ' · A ' + _st.ack + ' · N ' + _st.nak;
      _el.title = 'DHCP 报文（累计）：Discover ' + _st.discover + ' / Offer ' + _st.offer +
        ' / Request ' + _st.request + ' / ACK ' + _st.ack + ' / NAK ' + _st.nak +
        '\n地址池：已分配 ' + _st.assigned + ' / ' + _st.total +
        '，累计分配 ' + _st.cumulative + '，declined ' + _st.decline + '，回收 ' + _st.reclaimed;
    })();
    try { _drawDhcpHist(d.dhcp_hist || []); } catch(e) {}
    const _bar = document.getElementById('dhcp-bar');
    if (_bar) {
      _bar.style.height = Math.min(100, _pct) + '%';
      _bar.style.background = _pct > 80 ? 'linear-gradient(180deg,#f85149,#da3633)' : 'linear-gradient(180deg,#58a6ff,#1f6feb)';
    }
    const _dl = d.dhcp_leases || [];
    const _fixed = d.dhcp_fixed || {};
    // 前端兜底去重（同 IP 保留到期时间最大的一条）
    const _uniq = {};
    _dl.forEach(l => {
      const _k = l.ip;
      if (!_uniq[_k] || (l.exp||0) > (_uniq[_k].exp||0)) _uniq[_k] = l;
    });
    const _list = Object.values(_uniq).sort((a,b)=>a.ip.localeCompare(b.ip,undefined,{numeric:true}));
    // 剩余时间：<30 分钟黄、<5 分钟红、过期红
    const _fmtLeft = s => {
      if (!s || s <= 0) return {t:'已到期', c:'#f85149'};
      if (s < 300) return {t: Math.ceil(s/60) + ' 分钟', c:'#f85149'};
      if (s < 1800) return {t: Math.ceil(s/60) + ' 分钟', c:'#d29922'};
      if (s < 3600) return {t: Math.ceil(s/60) + ' 分钟', c:'#8b949e'};
      const h = Math.floor(s/3600), m = Math.round((s%3600)/60);
      return {t: h + ' 小时' + (m ? ' ' + m + ' 分' : ''), c:'#8b949e'};
    };
    // 来源：固定绑定 / 动态 / 固定但 IP 漂移
    const _srcOf = l => {
      const _fp = _fixed[(l.mac||'').toLowerCase()];
      if (!_fp) return {t:'动态', c:'#8b949e'};
      if (_fp === l.ip) return {t:'固定', c:'#3fb950'};
      return {t:'固定·' + _fp, c:'#d29922'};
    };
        const _openDev = ip => {
          if ((window._devsAll || []).some(function(x){ return x.ip === ip; })) { showDetail(ip); }
          else { alert('设备列表中暂无 ' + ip + '（可能离线或未采集）'); }
        };
        // inline onclick 在全局作用域执行，需要显式挂到 window
        window._openDev = _openDev;
    document.getElementById('dhcp-list').innerHTML = _list.length
      ? _list.map(l=>{
          const _dvnm = (((window._devsAll || []).find(x => x.ip === l.ip)) || {}).name || '';
          const nm = (_dvnm || l.name || '(无主机名)').replace(/&/g,'&amp;').replace(/</g,'&lt;');
          const fl = _fmtLeft(l.exp ? (l.exp - Date.now()/1000) : 0);
          const sc = _srcOf(l);
          return `<div onclick="_openDev('${l.ip}')" style="display:flex;gap:8px;align-items:baseline;padding:2px 2px;border-bottom:1px solid #21262d;cursor:pointer" title="点击查看设备详情 · MAC ${l.mac||'-'}">`+
            `<span style="flex:0 0 auto;min-width:100px;color:#8b949e">${l.ip}</span>`+
            `<span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#c9d1d9">${nm} <span style="font-size:9px;color:${sc.c};border:1px solid #30363d;border-radius:3px;padding:0 3px;margin-left:2px">${sc.t}</span></span>`+
            `<span style="flex:0 0 auto;color:${fl.c};font-variant-numeric:tabular-nums">${fl.t}</span></div>`;
        }).join('')
      : '<div class="row"><span class="k">暂无租约（设备未续租）</span></div>';

    // 今日流量
    const _trxEl = document.getElementById('today-rx'); if (_trxEl) _trxEl.textContent = _fmtBytes(d.today_rx||0);
    const _ttxEl = document.getElementById('today-tx'); if (_ttxEl) _ttxEl.textContent = _fmtBytes(d.today_tx||0);
    // 流量 Top（实时速率）
    const _ftEl = document.getElementById('flow-top');
    if (_ftEl) {
      const _arr = d.flow_top || [];
      _ftEl.innerHTML = _arr.length ? _arr.map(x =>
        `<div style="display:flex;gap:6px;padding:2px 0;border-bottom:1px solid #21262d">
          <span style="flex:0 0 auto;min-width:92px;color:#8b949e">${x.ip}</span>
          <span style="flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${x.name||'-'}</span>
          <span style="flex:0 0 auto;color:#58a6ff;white-space:nowrap">↑${_fmtRate(x.up||0)} ↓${_fmtRate(x.down||0)}</span>
        </div>`).join('') : '<div class="row"><span class="k">暂无流量</span></div>';
    }
    // WOL 设备下拉
    const _wsEl = document.getElementById('wol-sel');
    if (_wsEl) {
      const _wdevs = (d.devices||[]).filter(x => x.mac && x.mac !== '-');
      const _wsig = _wdevs.map(x => x.mac).join(',');
      if (_wsEl.dataset.sig !== _wsig) {
        const _wcur = _wsEl.value;
        const _esc = s => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
        _wsEl.innerHTML = '<option value="">选择设备…</option>' + _wdevs
          .map(x => `<option value="${x.mac}">${_esc(x.name)} (${x.ip || '-'})</option>`).join('');
        _wsEl.dataset.sig = _wsig;
        if (_wcur && [..._wsEl.options].some(o => o.value === _wcur)) _wsEl.value = _wcur;
      }
    }
    // 定期刷新扩展
    window._tickN = (window._tickN||0) + 1;
 if (!window._inited) { window._inited = 1; loadEvents(); loadArpBinds(); checkDhcp(); loadHistory('1h'); loadBl2(); loadAlertCfg(); loadCron(); loadLeaseEvents(); loadPortForwards(); loadFirewallPorts(); loadApiToken(); loadAcl(); loadNetflow(); loadFpFollow(); loadDnsLog(); }
 if (window._tickN % 30 === 0) { loadEvents(); loadArpBinds(); loadAcl(); loadNetflow(); loadDnsLog(); }
    if (window._tickN % 20 === 0) { loadHistory(window._histRange || '1h'); }
    // 服务
    const _updItems = (ex.updates && ex.updates.items) || {};
    const _updCnt = Object.keys(_updItems).length;
    const _cue = document.getElementById('svc-upd');
    if (_cue) { _cue.textContent = _updCnt + ' 个可更新'; _cue.style.display = _updCnt ? '' : 'none'; }
    document.getElementById('services').innerHTML = (d.services||[]).map(s=>{
      const cls = s.state==='active' ? 'ok' : 'bad';
      const _v = (ex.svc_ver || {})[s.name] || '';
      const _vv = _v ? `<span style="font-size:9px;color:#6e7681;margin-left:4px;font-weight:400">${_v}</span>` : '';
      const _u = _updItems[s.name];
      const _lt = ((ex.updates || {}).latest || {})[s.name] || null;
      const _ub = _u ? `<span style="font-size:9px;color:#d29922;margin-left:4px;font-weight:600" title="可更新：${_u.cur} → ${_u.new}">↑${_u.new}</span>` : '';
      const _tip = s.name + (_v ? ' · ' + _v : '') + (_u ? ' · 可更新 ' + _u.new : (_lt ? ' · 最新 ' + _lt.latest : ''));
      return `<span class="svc ${cls}" title="${_tip}">${s.name}${_vv}${_ub}</span>`;
    }).join('');

    // honk 分组（含延迟）
    const g = d.honk_groups_detail || {};
    document.getElementById('groups').innerHTML = Object.keys(g).map(k=>{
      const it = g[k] || {};
      const dl = it.delay || 0;
      const cls = dl ? (dl<250?'ok':(dl<500?'warn':'bad')) : 'bad';
      const dlTxt = dl ? dl+'ms' : '超时';
      const nm = (it.node||'-').replace(/&/g,'&amp;').replace(/</g,'&lt;');
      return `<div class="grp"><span class="n">${k}</span><span class="v" title="${nm}">${nm} <span class="${cls}">${dlTxt}</span></span></div>`;
    }).join('') || '<div class="row"><span class="k">honk 未运行</span></div>';

    // 分流状态
    let rt = d.routing || {};
    if (rt && rt.updated) { window._lastRt = rt; }
    else if (window._lastRt) { rt = window._lastRt; }
    // ── 顶部健康汇总（2026-12-10）──
    (function(){
      const ck = [];
      const add = (name, ok, detail) => ck.push({name:name, ok:!!ok, detail:detail||''});
      const svcs = d.services || [];
      const sAct = n => { const x = svcs.find(s => s.name === n); return !!(x && x.state === 'active'); };
      add('PPPoE', !!d.ppp_ip, d.ppp_ip || '无公网 IP');
      add('网关', ex.lat_gw >= 0, ex.lat_gw >= 0 ? (ex.lat_gw + 'ms') : 'ping 超时');
      add('honk', sAct('honk'), sAct('honk') ? '运行中' : '未运行');
      add('DHCP', d.dhcp_active === 'active', d.dhcp_active || '未知');
      add('NTP', !!ex.ntp_ok, ex.ntp_ok ? '已同步' : '未同步');
      add('MSS', !!ex.mss_rule_ok && !ex.mss_alert, ex.mss_alert || (ex.mss_rule_ok ? '规则存在' : '规则缺失'));
      add('IPv6', !!(ex.ipv6_ens17 || ex.ipv6_ppp0) && ex.lat_v6 >= 0, (ex.ipv6_ens17 || ex.ipv6_ppp0) ? '正常' : '无公网 IPv6');
      add('防火墙', sAct('ipv4-firewall') && sAct('ipv6-firewall'), 'ipv4/ipv6 规则');
      const bad = ck.filter(x => !x.ok);
      const st = document.getElementById('hb-state');
      const dt = document.getElementById('hb-detail');
      if (!st) return;
      if (!bad.length) {
        st.textContent = '✅ 全部正常';
        st.style.color = '#3fb950';
        dt.textContent = '(' + ck.length + '/' + ck.length + ') ' + ck.map(x => x.name).join(' · ');
      } else {
        st.textContent = '⚠️ ' + bad.length + ' 项异常';
        st.style.color = bad.length > 1 ? '#f85149' : '#d29922';
        dt.textContent = '异常: ' + bad.map(x => x.name + '(' + x.detail + ')').join(' · ') +
          ' ｜ 正常 ' + (ck.length - bad.length) + '/' + ck.length;
      }
    })();
    const ec = rt.exit_cn || '';
    const ef = rt.exit_foreign || '';
    const isIP = v => /^\d+\.\d+\.\d+\.\d+$/.test(v||'');
    const cnEl = document.getElementById('exit-cn');
    const fgEl = document.getElementById('exit-foreign');
    if (isIP(ec)) {
      const same = ec === ef;
      cnEl.textContent = ec + (same ? ' ⚠ 与代理相同' : ' 直连');
      cnEl.className = same ? 'bad' : 'ok';
    } else { cnEl.textContent = ec || '检测中…'; cnEl.className = 'warn'; }
    if (isIP(ef)) {
      const same = ef === ec;
      fgEl.textContent = ef + (same ? ' ⚠ 未走代理' : ' 代理');
      fgEl.className = same ? 'bad' : 'ok';
    } else { fgEl.textContent = ef || '检测中…'; fgEl.className = 'warn'; }
    const pnEl = document.getElementById('proxy-node');
    if (pnEl) {
      const gdAll = d.honk_groups_detail || {};
      const gd = gdAll.proxy || {};
      if (gd.node) {
        const dl = Number(gd.delay || 0);
        const pcls = dl <= 0 ? '' : (dl >= 800 ? 'bad' : (dl >= 400 ? 'warn' : 'ok'));
        pnEl.innerHTML = `<span class="${pcls}">${gd.node}</span> <span style="color:#8b949e;font-size:10px">· 延迟 ${dl}ms</span>`;
        pnEl.title = 'honk proxy 组当前节点（delay 来自 honk node_list）；final 组当前：'
          + ((gdAll.final && gdAll.final.node) ? gdAll.final.node + ' / ' + (gdAll.final.delay || 0) + 'ms' : '-');
      } else { pnEl.textContent = '-'; pnEl.title = ''; }
    }

    const dnsEl = document.getElementById('dns6');
    if (rt.ipv6_dns) {
      dnsEl.textContent = (rt.ipv6_dns_ok ? '✅ 工作 ' : '❌ 异常 ') + rt.ipv6_dns;
      dnsEl.className = rt.ipv6_dns_ok ? 'ok' : 'bad';
    } else { dnsEl.textContent = '检测中…'; dnsEl.className = 'warn'; }

    document.getElementById('conn-dist').innerHTML =
      `<span class="ok">直连 ${d.conn_direct||0}</span> / <span style="color:#58a6ff">代理 ${d.conn_proxy||0}</span>`;

    document.getElementById('routing-ts').textContent = rt.updated
      ? new Date(rt.updated*1000).toLocaleTimeString() : '检测中';

    // 分流规则命中 Top
    const rules = d.top_rules || [];
    document.getElementById('rules').innerHTML = rules.length
      ? rules.map(r=>{
          const short = r.rule.length > 46 ? r.rule.slice(0,46)+'…' : r.rule;
          const esc = short.replace(/&/g,'&amp;').replace(/</g,'&lt;');
          return `<div class="row"><span class="k" title="${r.rule.replace(/"/g,'&quot;')}" style="max-width:75%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc}</span><span>${r.n}</span></div>`;
        }).join('')
      : '<div class="row"><span class="k">暂无活跃连接</span></div>';

    // 延迟与 DNS
    const latCls = v => (v<0 || v===undefined) ? 'bad' : (v<50?'ok':(v<150?'warn':'bad'));
    const _lrng = ex.lat_range || {};
    const _rng = function(k){
      const r = _lrng[k];
      if (!r || r.length < 3) return '';
      const mn = r[0], mx = r[1], av = r[2];
      const _spTh = {gw: 50, dns: 200, v6: 200};
      const spike = mx > (_spTh[k] || Math.max(av*3, av+20)) && mx > Math.max(av*3, av+20);
      return ' <span style="font-size:9px;color:' + (spike ? '#f85149' : '#6e7681') + '"' +
        ' title="近 15 分钟：最小 ' + mn + ' / 最大 ' + mx + ' / 平均 ' + av + ' ms' + (spike ? '（有尖刺）' : '') + '">' +
        mn + '–' + mx + '</span>';
    };
    const setLat = (id,v,key)=>{ const el=document.getElementById(id); if(!el)return;
      if(v===undefined||v===null||v<0){el.innerHTML='超时';el.className='bad';}
      else { el.innerHTML = v+' ms' + _rng(key); el.className=latCls(v); } };
    setLat('lat-gw', ex.lat_gw, 'gw');
    setLat('lat-dns', ex.lat_dns, 'dns');
    setLat('lat-v6', ex.lat_v6, 'v6');
    _drawLatChart(ex);
    const dcn = ex.dns_cn, dfr = ex.dns_foreign;
    const dcEl = document.getElementById('dns-cost');
    if(dcEl){
      const f = v => (v===undefined||v<0)?'超时':(v+'ms');
      const dnsCls = v => (v===undefined||v<0)?'bad':(v<80?'ok':(v<300?'warn':'bad'));
      const failCn = ex.dns_cn_fail || 0, failFr = ex.dns_foreign_fail || 0;
      dcEl.innerHTML = '<span style="color:#6e7681">国内</span> <span class="' + dnsCls(dcn) + '">' + f(dcn) + '</span>' +
        ' / <span style="color:#6e7681">国外</span> <span class="' + dnsCls(dfr) + '">' + f(dfr) + '</span>' +
        (failCn > 0 ? ' <span class="warn">国内失败 ' + failCn + '</span>' : '') +
        (failFr > 0 ? ' <span class="warn">国外失败 ' + failFr + '</span>' : '');
    }
    const dnfEl = document.getElementById('dns-fail');
    if (dnfEl) {
      const fc = ex.dns_cn_fail || 0, ff = ex.dns_foreign_fail || 0;
      dnfEl.innerHTML = `国内 <span class="${fc > 0 ? 'bad' : 'ok'}">${fc} 次</span> / 国外 <span class="${ff > 0 ? 'bad' : 'ok'}">${ff} 次</span>`;
      dnfEl.title = '连续失败次数（成功一次即归零）；失败判定：dig 超时或无结果';
    }

    // IPv6 状态
    document.getElementById('v6-lan').textContent = ex.ipv6_ens17 || '-';
    var _v6wan = ex.ipv6_ppp0 || '';
    document.getElementById('v6-wan').textContent = _v6wan
      ? _v6wan
      : (ex.ipv6_ppp0_link ? ex.ipv6_ppp0_link + '（仅链路本地）' : '-');
    document.getElementById('v6-gw').textContent = ex.ipv6_gw || '-';
    (function(){
      const el = document.getElementById('v6-rdnss');
      if (!el) return;
      const rdnss = rt.ipv6_dns || '';
      const lan = ex.ipv6_ens17 || '';
      const pfx = s => s ? s.split(':').slice(0, 4).join(':') : '';
      if (!rdnss) { el.textContent = '-'; el.className = 'bad'; return; }
      const okDns = !!rt.ipv6_dns_ok;
      const samePfx = (pfx(rdnss) && pfx(lan)) ? (pfx(rdnss) === pfx(lan)) : null;
      el.textContent = rdnss + (okDns ? ' ✅' : ' ❌') +
        (samePfx === true ? ' · 与 LAN 前缀一致' : (samePfx === false ? ' · ⚠️ 与 LAN 前缀不同' : ''));
      el.className = okDns ? 'ok' : 'bad';
      el.title = 'RDNSS 地址=' + rdnss + ' / LAN=' + (lan || '-') + '（RDNSS 是路由器 LAN IPv6，与 PPPoE WAN 前缀不同属正常）';
    })();

    // ── MSS 钳位监控（2026-12-09 增强版）──
    const mssOk = !!ex.mss_rule_ok;
    const mssAlert = ex.mss_alert || '';
    const mssWarn = ex.mss_warn || '';
    const mssHits = (ex.mss_hits === undefined || ex.mss_hits === null) ? -1 : ex.mss_hits;
    const mssTotal = (ex.mss_syn_total === undefined || ex.mss_syn_total === null) ? -1 : ex.mss_syn_total;
    const mssMiss = ex.mss_miss || 0;
    const mssActive = !!ex.mss_active;
    const mssSt = document.getElementById('mss-state');
    if(mssSt){
      if(mssAlert){ mssSt.textContent='告警'; mssSt.style.color='#f85149'; }
      else if(mssWarn){ mssSt.textContent='注意'; mssSt.style.color='#d29922'; }
      else { mssSt.textContent='正常'; mssSt.style.color='#3fb950'; }
    }
    const mssRule = document.getElementById('mss-rule');
    if(mssRule){
      mssRule.textContent = mssOk ? '✅ 存在' : '❌ 缺失';
      mssRule.className = mssOk ? 'ok' : 'bad';
    }
    const mssHitsEl = document.getElementById('mss-hits');
    if(mssHitsEl){
      if(mssHits < 0){
        mssHitsEl.textContent = '无 counter';
        mssHitsEl.className = 'warn';
      } else {
        mssHitsEl.textContent = (mssTotal >= 0 ? fmtCnt(mssTotal) : '?') + ' / ' + fmtCnt(mssHits) + (mssActive ? ' ↑' : '');
        mssHitsEl.className = (mssHits > 0 && mssMiss <= 10) ? 'ok' : 'warn';
      }
    }
    const mssMissEl = document.getElementById('mss-miss');
    if(mssMissEl){
      mssMissEl.textContent = mssMiss + ' 个';
      mssMissEl.className = (mssMiss <= 10) ? 'ok' : 'bad';
    }
    const mssMtu = document.getElementById('mss-mtu');
    if(mssMtu) mssMtu.textContent = (ex.mss_ppp0_mtu||0) + ' 字节';
    const mssRadvd = document.getElementById('mss-radvd');
    if(mssRadvd){
      const rv = ex.mss_radvd_mtu || 0;
      mssRadvd.textContent = rv ? (rv + ' 字节') : '未配置';
      if(rv && ex.mss_ppp0_mtu && rv !== ex.mss_ppp0_mtu){ mssRadvd.className='bad'; }
      else { mssRadvd.className = rv ? 'ok' : 'warn'; }
    }
    const mssV4 = document.getElementById('mss-v4');
    if(mssV4) mssV4.textContent = (ex.mss_expect_v4||0) + ' 字节';
    const mssV6 = document.getElementById('mss-v6');
    if(mssV6) mssV6.textContent = (ex.mss_expect_v6||0) + ' 字节';
    const mssAl = document.getElementById('mss-alert');
    if(mssAl){
      mssAl.textContent = mssAlert || '无';
      mssAl.className = mssAlert ? 'bad' : 'ok';
    }
    const mssWarnEl = document.getElementById('mss-warn');
    if(mssWarnEl){
      mssWarnEl.textContent = mssWarn || '无';
      mssWarnEl.className = mssWarn ? 'warn' : 'ok';
    }
    // 数据新鲜度
    const ageEl = document.getElementById('data-age');
    if(ageEl){
      const upd = ex.updated || 0;
      if(!upd){ ageEl.textContent='从未采集'; ageEl.className='bad'; }
      else {
        const age = Math.max(0, Math.round(Date.now()/1000 - upd));
        ageEl.textContent = age + ' 秒前' + (age > 90 ? ' ⚠️ 采集卡住' : '');
        ageEl.className = (age > 90) ? 'bad' : (age > 45 ? 'warn' : 'ok');
      }
    }

    // 系统
    const dk = document.getElementById('disk');
    if(ex.disk_total_gb){
      dk.textContent = `${ex.disk_used_gb} / ${ex.disk_total_gb} GB (${ex.disk_pct}%)`;
      dk.className = ex.disk_pct>85?'bad':(ex.disk_pct>70?'warn':'ok');
    } else { dk.textContent = '-'; }
    document.getElementById('procs').innerHTML = (ex.top_procs||[]).map(p=>
      `<div class="mini"><span class="mk" title="${p.name}">${p.name}</span><span class="mv">${p.cpu}% / ${p.mem}%</span></div>`
    ).join('') || '<div class="mini"><span class="mk">-</span></div>';

    // 系统信息
    const si = document.getElementById('sys-info');
    if(si) si.textContent = `${ex.inode_pct||0}% / ${ex.listen_cnt||0} 个`;
    const ntpEl = document.getElementById('ntp');
    if(ntpEl){
      ntpEl.textContent = ex.ntp_ok
        ? ('✅ 已同步' + (ex.ntp_offset ? ' ' + ex.ntp_offset : ''))
        : '❌ 未同步';
      ntpEl.className = ex.ntp_ok ? 'ok' : 'bad';
    }
    // NTP 授时客户端
    try {
      const _ncs = ex.ntp_clients || [];
      const _ncEl = document.getElementById('ntp-clients');
      const _ncCnt = document.getElementById('ntp-clients-count');
      if (_ncCnt) _ncCnt.textContent = _ncs.length ? (_ncs.length + ' 个客户端') : '暂无';
      if (_ncEl) {
        if (!_ncs.length) {
          _ncEl.innerHTML = '<span style="color:#6e7681">暂无授时记录</span>';
        } else {
          _ncEl.innerHTML = _ncs.map(c => {
            const _last = parseInt(c.last || '0', 10) || 0;
            const _ago = _last < 60 ? (_last + ' 秒前') : (_last < 3600 ? (Math.floor(_last/60) + ' 分钟前') : (Math.floor(_last/3600) + ' 小时前'));
            return `<div style="display:flex;justify-content:space-between;gap:8px;padding:1px 0"><span style="color:#58a6ff">${c.host}</span><span>${c.ntp} 次 · ${_ago}</span></div>`;
          }).join('');
        }
      }
    } catch(e) {}
    const arpEl = document.getElementById('arp');
    if(arpEl) arpEl.textContent = (ex.arp_cnt||0) + ' 条';
    const bootEl = document.getElementById('boot');
    if(bootEl) bootEl.textContent = ex.boot_time || '-';

    // 抖动 / 丢包
    const jEl = document.getElementById('jitter');
    if(jEl){
      const j = ex.jitter, l = ex.loss;
      if(j===undefined || j<0){ jEl.textContent='-'; jEl.className=''; }
      else {
        jEl.innerHTML = `${j} ms / <span class="${l>0?'warn':'ok'}">${l}%</span>`;
        jEl.className = j<5?'ok':(j<20?'warn':'bad');
      }
    }

    // 服务连通性
    const svc = ex.services_ok || [];
    const _svcTsEx = ex.services_ts || 0;
    const _svcTsLast = window._lastSvcTs || 0;
    let svcShow = window._lastSvc || [];
    let svcTsShow = _svcTsLast || ex.updated;
    if (svc.length && _svcTsEx >= _svcTsLast) {
      window._lastSvc = svc;
      window._lastSvcTs = _svcTsEx;
      svcShow = svc;
      svcTsShow = _svcTsEx || ex.updated;
    } else if (!svcShow.length) {
      svcShow = svc;
      svcTsShow = _svcTsEx || ex.updated;
    }
    renderServices(svcShow, svcTsShow, (!svc.length && svcShow.length));

    // TCP 连接 / 流量（2026-12-10：加阈值颜色 + 速率）
    const _tw = ex.tcp_tw || 0, _orph = ex.tcp_orphan || 0;
    const _twEl = document.getElementById('tcp-st');
    _twEl.textContent = (ex.tcp_estab||0) + ' / ' + _tw;
    _twEl.style.color = _tw > 2000 ? '#f85149' : (_tw > 500 ? '#d29922' : '');
    _twEl.title = _tw > 500 ? 'TIME_WAIT 偏多（>500 黄 / >2000 红）' : '';
    const _orphEl = document.getElementById('tcp-orph');
    _orphEl.textContent = _orph + ' 个';
    _orphEl.style.color = _orph > 500 ? '#f85149' : (_orph > 100 ? '#d29922' : '');
    const _flowNow = Date.now()/1000;
    const _fp = window._flowPrev;
    const _rate = (cur, key) => {
      if (!_fp) return 0;
      const dt = _flowNow - _fp.ts;
      if (dt <= 0) return 0;
      return Math.max(0, ((cur||0) - (_fp[key]||0)) / dt);
    };
    const _rUp = _rate(d.proxy_up, 'proxy_up'), _rDl = _rate(d.proxy_dl, 'proxy_dl');
    const _rUpD = _rate(d.direct_up, 'direct_up'), _rDlD = _rate(d.direct_dl, 'direct_dl');
    window._flowPrev = {ts:_flowNow, proxy_up:d.proxy_up||0, proxy_dl:d.proxy_dl||0,
                        direct_up:d.direct_up||0, direct_dl:d.direct_dl||0};
    const _pEl = document.getElementById('proxy-traffic');
    _pEl.innerHTML = fmtB(d.proxy_up) + ' / ' + fmtB(d.proxy_dl) +
      ' <span style="color:#6e7681;font-size:10px">↑' + _fmtRate(_rUp) + ' ↓' + _fmtRate(_rDl) + '</span>';
    const _dEl = document.getElementById('direct-traffic');
    _dEl.innerHTML = fmtB(d.direct_up) + ' / ' + fmtB(d.direct_dl) +
      ' <span style="color:#6e7681;font-size:10px">↑' + _fmtRate(_rUpD) + ' ↓' + _fmtRate(_rDlD) + '</span>';

    // 流量 Top 设备
    document.getElementById('top-dev').innerHTML = (d.top_devices||[]).length
      ? (d.top_devices||[]).map(x=>{
          const ip = x.ip || '';
          const nm = x.name || '';
          const label = nm
            ? `<span class="k" title="${ip}">${nm} <span style="color:#6e7681;font-size:9px">${ip}</span></span>`
            : `<span class="k mono" title="${ip}">${ip}</span>`;
          return `<div class="row" title="${ip} 当前活跃连接 ${x.n} 个">${label}<span>${x.n} 个</span></div>`;
        }).join('')
      : '<div class="row"><span class="k">暂无</span></div>';

    // 流量 Top 域名
    document.getElementById('top-host').innerHTML = (d.top_hosts||[]).length
      ? (d.top_hosts||[]).map(x=>{
          const h = x.host.length>34 ? x.host.slice(0,34)+'…' : x.host;
          const esc = h.replace(/&/g,'&amp;').replace(/</g,'&lt;');
          return `<div class="row"><span class="k" title="${x.host.replace(/"/g,'&quot;')}" style="max-width:78%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc}</span><span>${x.n} 个</span></div>`;
        }).join('')
      : '<div class="row"><span class="k">暂无</span></div>';

    // 防火墙 / 安全
    document.getElementById('b4').textContent = (ex.banned4||0) + ' 个';
    document.getElementById('b4').className = ex.banned4 ? 'warn' : 'ok';
    document.getElementById('b6').textContent = (ex.banned6||0) + ' 个';
    document.getElementById('b6').className = ex.banned6 ? 'warn' : 'ok';
    document.getElementById('nft-est').textContent = fmtCnt((ex.nft_established||0)) + ' 包';
    try {
      const _ds = d.dhcp_stats || {};
      const _ps = document.getElementById('dhcp-pool-stats');
      if (_ps) _ps.textContent = (_ds.assigned||0) + ' / ' + (_ds.total||0) + ' 已分配 · declined ' + (_ds.declined||0);
    } catch(e) {}
    document.getElementById('nft-ssh').textContent = fmtCnt(ex.nft_ssh_drop||0) + ' 次';
    const _ipcEl = document.getElementById('ip-conf');
    if (_ipcEl) {
      const _ipc = (ex.ip_conflicts || []);
      _ipcEl.textContent = _ipc.length ? (_ipc.length + ' 个') : '无';
      _ipcEl.style.color = _ipc.length ? '#f85149' : '#3fb950';
      _ipcEl.title = _ipc.map(c => c.ip + ': ' + (c.macs||[]).join(' / ')).join('\n');
    }

    // 全部节点
    const nl = d.honk_node_list || [];
    document.getElementById('node-cnt').textContent = nl.length;
    document.getElementById('node-list').innerHTML = nl.map(n=>{
      const c = n.delay>0 ? latCls(n.delay) : 'bad';
      const t = n.delay>0 ? n.delay+'ms' : '超时';
      const nm = n.name.replace(/&/g,'&amp;').replace(/</g,'&lt;');
      return `<div class="mini"><span class="mk" title="${nm}">${nm}</span><span class="mv ${c}">${t}</span></div>`;
    }).join('') || '<div class="mini"><span class="mk">honk 未运行</span></div>';

    // 控制台：分组/节点下拉
    if(d.honk_groups_all){
      _groupsAll = d.honk_groups_all;
      const gSel = document.getElementById('ctl-group');
      if(gSel && gSel.options.length === 0){
        gSel.innerHTML = Object.keys(_groupsAll).map(k=>
          `<option value="${k}">${k}</option>`).join('');
        fillNodeSelect();
      }
    }

    // 图表
    const h = await (await fetch('/api/history')).json();
    drawLine(document.getElementById('c1'), h.rx.map(v=>v*8/1e6), '#58a6ff', 1200);
    // c3 由 _drawLatChart 绘制（延迟历史多序列）
    const connArr = h.conns||[];
    drawLine(document.getElementById('c4'), connArr, '#58a6ff',
             Math.max(60, ...connArr.map(v=>v||0)));
  }catch(e){ console.error(e); }
}

let _groupsAll = {};

function fillNodeSelect(){
  const g = document.getElementById('ctl-group');
  const nSel = document.getElementById('ctl-node');
  if(!g || !nSel) return;
  const list = _groupsAll[g.value] || [];
  nSel.innerHTML = list.map(n=>
    `<option value="${n.replace(/"/g,'&quot;')}">${n}</option>`
  ).join('') || '<option value="">（无节点）</option>';
}

async function act(action, target, needConfirm){
  if(needConfirm === 2){
    // 危险操作：两次确认（confirm + 输入 yes）
    const label = action + (target ? ' → ' + target : '');
    if(!confirm('⚠️ 危险操作：' + label + '\n\n这会断开外网！\n必须手动点「重新拨号」才能恢复。\n\n确认继续？')) return;
    const typed = prompt('请输入 yes（全小写）确认执行：\n' + label);
    if((typed || '').trim().toLowerCase() !== 'yes') return;
  } else if(needConfirm){
    const label = action + (target ? ' → ' + target : '');
    if(!confirm('确认执行：' + label + ' ?')) return;
  }
  const out = document.getElementById('ctl-output') || {textContent:'', scrollTop:0};
  const st = document.getElementById('ctl-status') || {textContent:'', className:''};
  st.textContent = '执行中…';
  st.className = 'badge';
  out.textContent = '> ' + action + (target ? ' ' + target : '') + '\n执行中…';
  try{
    const r = await fetch('/api/action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action: action, target: target || ''})
    });
    const d = await r.json();
    st.textContent = d.ok ? '成功' : '失败';
    st.className = 'badge ' + (d.ok ? 'ok' : 'bad');
    out.textContent = '> ' + action + (target ? ' ' + target : '') + '\n' +
                      (d.ok ? '✅ ' : '❌ ') + d.msg;
    out.scrollTop = 0;
  }catch(e){
    st.textContent = '错误';
    out.textContent = '❌ ' + e;
  }
}

// ── 控制按钮防连点（2026-12-10）──
(function(){
  const SEL = 'button[onclick^="act("],button[onclick="switchNode()"],button[onclick="setPPPoE()"]';
  function withBusy(fn){
    if (typeof fn !== 'function') return fn;
    return async function(){
      const btns = Array.prototype.slice.call(document.querySelectorAll(SEL));
      btns.forEach(function(b){ b.disabled = true; });
      try { return await fn.apply(this, arguments); }
      finally { btns.forEach(function(b){ b.disabled = false; }); }
    };
  }
  act = withBusy(act);
  if (typeof switchNode === 'function') switchNode = withBusy(switchNode);
  if (typeof setPPPoE === 'function') setPPPoE = withBusy(setPPPoE);
})();

function togglePwd(){
  const el = document.getElementById('pppoe-pwd');
  const btn = document.getElementById('pwd-toggle');
  if(!el) return;
  if(el.type === 'password'){ el.type = 'text'; if(btn) btn.textContent = '隐藏'; }
  else { el.type = 'password'; if(btn) btn.textContent = '显示'; }
}

async function loadPPPoE(){
  try{
    const r = await fetch('/api/pppoe');
    const d = await r.json();
    const accEl = document.getElementById('pppoe-acc');
    const pwdEl = document.getElementById('pppoe-pwd');
    if(accEl && d.account) accEl.value = d.account;
    if(pwdEl && d.password) pwdEl.value = d.password;
  }catch(e){}
}

async function setPPPoE(){
  const acc = (document.getElementById('pppoe-acc').value || '').trim();
  const pwd = document.getElementById('pppoe-pwd').value || '';
  if(!acc || !pwd){ alert('账号和密码都要填'); return; }
  // 危险操作：两次确认
  if(!confirm('⚠️ 危险操作：修改 PPPoE 账号密码\n\n修改后会自动重拨，外网断开约 10-20 秒。\n如果账号密码错误，会拨号失败（可从备份恢复）。\n\n确认继续？')) return;
  const typed = prompt('请输入 yes（全小写）确认修改账号密码');
  if((typed || '').trim().toLowerCase() !== 'yes') return;
  const out = document.getElementById('ctl-output') || {textContent:'', scrollTop:0};
  const st = document.getElementById('ctl-status') || {textContent:'', className:''};
  st.textContent = '执行中…';
  st.className = 'badge';
  out.textContent = '> set_pppoe\n执行中…';
  try{
    const r = await fetch('/api/action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action: 'set_pppoe', account: acc, password: pwd})
    });
    const d = await r.json();
    st.textContent = d.ok ? '成功' : '失败';
    st.className = 'badge ' + (d.ok ? 'ok' : 'bad');
    out.textContent = '> set_pppoe\n' + (d.ok ? '✅ ' : '❌ ') + d.msg;
    if(d.ok){ document.getElementById('pppoe-pwd').value = ''; }
  }catch(e){
    st.textContent = '错误';
    out.textContent = '❌ ' + e;
  }
}

async function switchNode(){
  const g = document.getElementById('ctl-group');
  const n = document.getElementById('ctl-node');
  if(!g || !n || !g.value || !n.value) return;
  if(!confirm('切换分组 ' + g.value + ' 到：\n' + n.value)) return;
  const out = document.getElementById('ctl-output') || {textContent:'', scrollTop:0};
  const st = document.getElementById('ctl-status') || {textContent:'', className:''};
  st.textContent = '执行中…';
  st.className = 'badge';
  out.textContent = '> switch_node ' + g.value + ' → ' + n.value + '\n执行中…';
  try{
    const r = await fetch('/api/action', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({action:'switch_node', target:g.value, node:n.value})
    });
    const d = await r.json();
    st.textContent = d.ok ? '成功' : '失败';
    st.className = 'badge ' + (d.ok ? 'ok' : 'bad');
    out.textContent = '> switch_node ' + g.value + ' → ' + n.value + '\n' +
                      (d.ok ? '✅ ' : '❌ ') + d.msg;
  }catch(e){
    st.textContent = '错误';
    out.textContent = '❌ ' + e;
  }
}

tick();
loadPPPoE();
loadCpuMemHist();
setInterval(function(){ if (!document.hidden) tick(); }, 3000);
setInterval(function(){ if (!document.hidden) loadCpuMemHist(); }, 60000);
setInterval(function(){ if (!document.hidden) loadLeaseEvents(); }, 10000);
</script>
  <!-- 设备编辑弹窗 -->
  <div id="edit-modal" style="display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.75);z-index:9999;align-items:center;justify-content:center">
    <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;padding:22px;width:420px;box-shadow:0 8px 32px rgba(0,0,0,0.6)">
      <h3 style="margin:0 0 16px;color:#c9d1d9;font-size:15px">✏️ 编辑设备</h3>
      <div style="margin-bottom:12px">
        <div style="color:#8b949e;font-size:12px;margin-bottom:4px">IP 地址</div>
        <div id="edit-ip" style="color:#58a6ff;font-size:14px;font-family:monospace"></div>
        <div id="edit-warn" style="display:none;color:#d29922;font-size:11px;margin-top:4px">⚠️ 该设备使用随机 MAC（隐私 MAC），固定绑定可能失效</div>
      </div>
      <div style="margin-bottom:12px">
        <div style="color:#8b949e;font-size:12px;margin-bottom:4px">设备名称</div>
        <input id="edit-name" style="width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 10px;border-radius:6px;font-size:13px" placeholder="如：ESP32-1">
      </div>
      <div style="margin-bottom:12px">
        <div style="color:#8b949e;font-size:12px;margin-bottom:4px">设备类型</div>
        <select id="edit-type" style="width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 10px;border-radius:6px;font-size:13px">
          <option value="固定">固定（DHCP 保留 IP）</option>
          <option value="静态">静态（保留 IP，不使用 DHCP）</option>
          <option value="动态">动态（释放 IP，可分配给别人）</option>
        </select>
        <div id="edit-type-static" style="display:none;background:#0d1117;border:1px solid #30363d;color:#58a6ff;padding:8px 10px;border-radius:6px;font-size:13px">静态（系统自动识别，不可修改）</div>
      </div>
      <div style="margin-bottom:18px">
        <label style="display:flex;align-items:center;gap:8px;color:#c9d1d9;font-size:13px;cursor:pointer">
          <input type="checkbox" id="edit-arp" style="width:16px;height:16px;accent-color:#58a6ff">
          <span>ARP 绑定（锁定 MAC↔IP，防 ARP 欺骗）</span>
        </label>
      </div>
      <div style="margin-bottom:12px">
        <div style="color:#8b949e;font-size:12px;margin-bottom:4px">备注</div>
        <input id="edit-note" placeholder="例如：电视 / 手机" style="width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:8px 10px;border-radius:6px;font-size:13px">
      </div>
      <div style="margin-bottom:18px">
        <label style="display:flex;align-items:center;gap:8px;color:#c9d1d9;font-size:13px;cursor:pointer">
          <input type="checkbox" id="edit-star" style="width:16px;height:16px;accent-color:#d29922">
          <span>⭐ 收藏（列表置顶）</span>
        </label>
      </div>
      <div style="display:flex;gap:10px;justify-content:flex-end">
        <button onclick="closeEdit()" style="background:#21262d;border:1px solid #30363d;color:#c9d1d9;padding:8px 18px;border-radius:6px;cursor:pointer;font-size:13px">取消</button>
        <button onclick="saveEdit()" style="background:#238636;border:1px solid #2ea043;color:#fff;padding:8px 18px;border-radius:6px;cursor:pointer;font-size:13px;font-weight:600">保存</button>
      </div>
    </div>
  </div>

  <div class="card" style="grid-column:1/-1;margin-top:12px">
    <h2>端口转发</h2>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px">
      <span style="font-size:10px;color:#6e7681">已设置 <span id="pf-count" style="color:#58a6ff">0</span> 条 · 仅 IPv4 · <span id="pf-wan">WAN -</span></span>
      <button onclick="showPfModal()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:3px 10px;cursor:pointer;font-size:11px">＋ 添加转发</button>
    </div>
    <div style="font-size:10px;color:#6e7681;margin-bottom:6px">外网端口 → 内网 IP:端口</div>
    <div id="pf-list" style="font-size:11px;max-height:220px;overflow-y:auto">加载中...</div>
  </div>

  <div class="card" style="grid-column:1/-1;margin-top:12px">
    <h2>防火墙端口</h2>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px">
      <span style="font-size:10px;color:#6e7681">已设置 <span id="fw-count" style="color:#58a6ff">0</span> 条</span>
      <button onclick="showFwModal()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:3px 10px;cursor:pointer;font-size:11px">＋ 添加端口</button>
    </div>
    <div style="font-size:10px;color:#6e7681;margin-bottom:6px">放行/封锁到路由器本机服务；封锁优先；转发到内网主机请用「端口转发」</div>
    <div id="fw-managed" style="font-size:11px;max-height:180px;overflow-y:auto">加载中...</div>
    <div style="font-size:10px;color:#8b949e;margin-top:8px;border-top:1px solid #21262d;padding-top:5px">当前 IPv4 防火墙已开放的端口（查询）</div>
    <div id="fw-open" style="font-size:10px;color:#6e7681;max-height:120px;overflow-y:auto;margin-top:3px">加载中...</div>
  </div>
  <div id="keydev-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,0.65);z-index:10000;align-items:center;justify-content:center">
    <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px;width:min(620px,94vw);max-height:84vh;display:flex;flex-direction:column;box-shadow:0 8px 32px rgba(0,0,0,0.6)">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
        <b style="font-size:14px;color:#c9d1d9">选择关键设备</b>
        <button onclick="closeKeyDevPicker()" style="background:#21262d;border:1px solid #30363d;color:#8b949e;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:11px">关闭</button>
      </div>
      <div style="font-size:10px;color:#6e7681;margin-bottom:8px">从设备列表选择任意设备；离线超过阈值才提醒；可搜索设备名或 IP</div>
      <div style="display:flex;gap:6px;align-items:center;margin-bottom:8px">
        <input id="kd-pick-search" oninput="filterKeyDevPicker()" placeholder="搜索设备名 / IP" style="flex:1;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:4px 8px;border-radius:4px;font-size:12px">
        <button onclick="kdPickAll(true)" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:3px 8px;cursor:pointer;font-size:10px">全选</button>
        <button onclick="kdPickAll(false)" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:3px 8px;cursor:pointer;font-size:10px">清空</button>
      </div>
      <div id="kd-pick-list" style="overflow-y:auto;display:grid;grid-template-columns:1fr 1fr;gap:2px 10px;font-size:12px;color:#c9d1d9;padding:2px 0"></div>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:10px;gap:8px">
        <span id="kd-pick-count" style="font-size:10px;color:#8b949e"></span>
        <div style="display:flex;gap:8px">
          <button onclick="closeKeyDevPicker()" style="background:#21262d;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:4px 12px;cursor:pointer;font-size:11px">取消</button>
          <button onclick="confirmKeyDevPicker()" style="background:#238636;border:1px solid #2ea043;color:#fff;border-radius:4px;padding:4px 12px;cursor:pointer;font-size:11px;font-weight:600">确定并保存</button>
        </div>
      </div>
    </div>
  </div>

  <div id="detail-modal" style="display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.75);z-index:9998;align-items:center;justify-content:center">
    <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;padding:22px;width:520px;box-shadow:0 8px 32px rgba(0,0,0,0.6)">
      <h3 style="margin:0 0 16px;color:#c9d1d9;font-size:15px">📋 设备详情</h3>
      <div id="detail-body" style="font-size:13px;line-height:1.8"></div>
      <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:16px">
        <button onclick="closeDetail()" style="background:#21262d;border:1px solid #30363d;color:#c9d1d9;padding:8px 18px;border-radius:6px;cursor:pointer;font-size:13px">关闭</button>
      </div>
    </div>
  </div>

<div id="fw-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:9999;align-items:center;justify-content:center">
  <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;width:min(460px,92vw);padding:16px">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><b style="font-size:14px;color:#c9d1d9">🛡 防火墙端口</b><button onclick="document.getElementById('fw-modal').style.display='none'" style="background:#21262d;border:1px solid #30363d;color:#8b949e;border-radius:4px;padding:2px 8px;cursor:pointer">关闭</button></div>
    <div style="display:grid;grid-template-columns:90px 1fr;gap:8px;align-items:center;font-size:12px;color:#8b949e">
      <span>名称</span><input id="fw-name" placeholder="例如 SSH / Web" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:3px 6px">
      <span>协议</span><select id="fw-proto" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:3px 6px;border-radius:4px"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcpudp">TCP + UDP</option></select>
      <span>端口</span><input id="fw-port" type="number" min="1" max="65535" value="8080" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:3px 6px">
      <span>来源</span><select id="fw-source" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:3px 6px;border-radius:4px"><option value="lan">仅局域网</option><option value="any">任意来源（含外网）</option></select>
      <span>动作</span><select id="fw-action" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:3px 6px;border-radius:4px"><option value="allow">放行</option><option value="deny">封锁</option></select>
      <span>启用</span><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="fw-enabled" checked> <span>允许访问</span></label>
    </div>
    <input type="hidden" id="fw-id">
    <div style="font-size:10px;color:#d29922;margin-top:10px">⚠️ 选择「任意来源」会向公网开放路由器本机端口，请确认服务安全</div>
    <div style="display:flex;justify-content:flex-end;margin-top:10px"><button onclick="saveFw()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:4px 12px;cursor:pointer">保存</button></div>
    <div id="fw-msg" style="font-size:11px;color:#8b949e;margin-top:8px"></div>
  </div>
</div>
<div id="pf-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:9999;align-items:center;justify-content:center">
  <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;width:min(480px,92vw);padding:16px">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><b style="font-size:14px;color:#c9d1d9">🔀 端口转发</b><button onclick="document.getElementById('pf-modal').style.display='none'" style="background:#21262d;border:1px solid #30363d;color:#8b949e;border-radius:4px;padding:2px 8px;cursor:pointer">关闭</button></div>
    <div style="display:grid;grid-template-columns:90px 1fr;gap:8px;align-items:center;font-size:12px;color:#8b949e">
      <span>名称</span><input id="pf-name" placeholder="例如 NAS / 摄像头" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:3px 6px">
      <span>协议</span><select id="pf-proto" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:3px 6px;border-radius:4px"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcpudp">TCP + UDP</option></select>
      <span>外网端口</span><input id="pf-ext" type="number" min="1" max="65535" value="8080" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:3px 6px">
      <span>内网 IP</span><input id="pf-ip" placeholder="192.168.1.10" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:3px 6px">
      <span>内网端口</span><input id="pf-int" type="number" min="1" max="65535" value="80" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:3px 6px">
      <span>生效范围</span><select id="pf-scope" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:3px 6px;border-radius:4px"><option value="both">外网 + 内网</option><option value="wan">仅外网</option><option value="lan">仅内网</option></select>
      <span>启用</span><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="pf-enabled" checked> <span>允许转发</span></label>
    </div>
    <input type="hidden" id="pf-id">
    <div style="font-size:10px;color:#d29922;margin-top:10px">⚠️ 开放端口会直接暴露内网服务，请确认目标服务有认证</div>
    <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:10px"><button onclick="savePf()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:4px 12px;cursor:pointer">保存</button></div>
    <div id="pf-msg" style="font-size:11px;color:#8b949e;margin-top:8px"></div>
  </div>
</div>
<div id="policy-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:9999;align-items:center;justify-content:center">
  <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;width:min(680px,94vw);max-height:88vh;overflow:auto;padding:16px">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px"><b style="font-size:14px;color:#c9d1d9">🧭 设备策略 <span id="pol-ip" style="color:#58a6ff;font-size:11px"></span></b><button onclick="document.getElementById('policy-modal').style.display='none'" style="background:#21262d;border:1px solid #30363d;color:#8b949e;border-radius:4px;padding:2px 8px;cursor:pointer">关闭</button></div>
    <div style="font-size:11px;color:#6e7681;margin-bottom:10px">分时段规则只阻断互联网、保留局域网；断网和限速可建多个时段；限速单位 kbit/s，0=不限</div>
    <div style="display:grid;grid-template-columns:110px 1fr;gap:8px;align-items:center;font-size:12px;color:#8b949e">
      <span>互联网</span><select id="pol-internet" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:3px 6px;border-radius:4px"><option value="1">允许</option><option value="0">禁止（仅局域网）</option></select>
      <span>仅局域网</span><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="pol-lanonly" onchange="if(this.checked){document.getElementById('pol-wanonly').checked=false}"> <span>禁止访问互联网</span></label>
      <span>仅外网</span><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="pol-wanonly" onchange="if(this.checked){document.getElementById('pol-lanonly').checked=false}"> <span>禁止访问局域网（只允许外网）</span></label>
      <span>完全隔离</span><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="pol-isolate" onchange="if(this.checked){document.getElementById('pol-lanonly').checked=false;document.getElementById('pol-wanonly').checked=false}"> <span>禁内网 + 禁外网</span></label>
      <span>默认限速</span><span style="display:flex;gap:6px;align-items:center;flex-wrap:wrap"><span style="font-size:10px;color:#6e7681">↑</span><input id="pol-up" type="number" min="0" value="0" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:3px 6px;width:100px"><span style="font-size:10px;color:#6e7681">↓</span><input id="pol-down" type="number" min="0" value="0" style="background:#0d1117;border:1px solid #30363d;color:#c9d1d9;border-radius:4px;padding:3px 6px;width:100px"><span style="font-size:10px;color:#6e7681">kbit/s（时段外）</span></span>
      <span style="grid-column:1/-1;color:#58a6ff;font-size:11px;font-weight:600;border-top:1px solid #21262d;padding-top:8px;margin-top:4px">分时段规则 <button type="button" onclick="addPolicyPeriod()" style="float:right;background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:2px 8px;cursor:pointer;font-size:10px">＋ 添加时段</button></span>
      <div id="pol-periods" style="grid-column:1/-1;display:flex;flex-direction:column;gap:6px"></div>
      <div style="grid-column:1/-1;font-size:10px;color:#6e7681">断网：该时段禁止互联网；限速：该时段应用 ↑/↓ 限速，0=不限；日期按开始日计算，跨午夜延续到次日</div>
    </div>
    <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px"><button onclick="savePolicy()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:4px 12px;cursor:pointer">保存策略</button></div>
    <div id="pol-msg" style="font-size:11px;color:#8b949e;margin-top:8px"></div>
  </div>
</div>
<div id="hc-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:9999;align-items:center;justify-content:center">
  <div style="background:#161b22;border:1px solid #30363d;border-radius:10px;width:min(520px,92vw);max-height:80vh;overflow:auto;padding:16px">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><b style="font-size:14px;color:#c9d1d9">🩺 网络体检</b><button onclick="document.getElementById('hc-modal').style.display='none'" style="background:#21262d;border:1px solid #30363d;color:#8b949e;border-radius:4px;padding:2px 8px;cursor:pointer">关闭</button></div>
    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:8px">
      <span id="hc-summary" style="font-size:12px;color:#8b949e">点击「开始体检」后才会执行检测</span>
      <button onclick="runHealthCheck()" style="background:#21262d;border:1px solid #30363d;color:#3fb950;border-radius:4px;padding:3px 10px;cursor:pointer;font-size:11px;white-space:nowrap">开始体检</button>
    </div>
    <div id="hc-list" style="font-size:12px"></div>
  </div>
</div>
<script>
let _polMac = "";
let _polPeriods = [];
function _polDays(p) {
  const d = Array.isArray(p.days) ? p.days.map(Number).filter(x => x >= 0 && x <= 6) : [];
  return d.length ? [...new Set(d)].sort() : [0, 1, 2, 3, 4, 5, 6];
}
function _polDayText(p) {
  const d = _polDays(p);
  if (d.length === 7) return '每天';
  if (d.length === 5 && d.every((v, i) => v === i)) return '工作日';
  if (d.length === 2 && d.includes(5) && d.includes(6)) return '周末';
  return d.map(x => '一二三四五六日'[x]).join('');
}
function _polDayBoxes(p, i) {
  const days = _polDays(p);
  return ['一','二','三','四','五','六','日'].map((l, idx) =>
    `<label style="display:flex;gap:2px;align-items:center;cursor:pointer;color:${days.includes(idx)?'#79c0ff':'#6e7681'}"><input type="checkbox" ${days.includes(idx)?'checked':''} onchange="togglePolicyDay(${i},${idx},this.checked)" style="margin:0">${l}</label>`
  ).join('');
}
function _polPeriodRow(p, i) {
  const act = p.action === 'limit' ? 'limit' : 'block';
  const dis = act === 'block' ? 'opacity:.45' : '';
  return `<div style="background:#0d1117;border:1px solid #21262d;border-radius:5px;padding:4px 6px;margin:2px 0">
    <div style="display:grid;grid-template-columns:76px 12px 76px 82px 84px 84px 58px 28px;gap:4px;align-items:center">
      <input type="time" value="${p.start||'22:00'}" oninput="_polPeriods[${i}].start=this.value" style="background:#161b22;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 3px;font-size:11px">
      <span style="color:#6e7681;text-align:center">~</span>
      <input type="time" value="${p.end||'07:00'}" oninput="_polPeriods[${i}].end=this.value" style="background:#161b22;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 3px;font-size:11px">
      <select onchange="_polPeriods[${i}].action=this.value;renderPolicyPeriods()" style="background:#161b22;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 2px;font-size:11px"><option value="block" ${act==='block'?'selected':''}>断网</option><option value="limit" ${act==='limit'?'selected':''}>限速</option></select>
      <input type="number" min="0" value="${p.rate_up||0}" title="上传 kbit/s" oninput="_polPeriods[${i}].rate_up=parseInt(this.value||'0',10)" style="background:#161b22;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 3px;font-size:11px;${dis}">
      <input type="number" min="0" value="${p.rate_down||0}" title="下载 kbit/s" oninput="_polPeriods[${i}].rate_down=parseInt(this.value||'0',10)" style="background:#161b22;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 3px;font-size:11px;${dis}">
      <label style="display:flex;gap:3px;align-items:center;font-size:10px;color:#8b949e"><input type="checkbox" ${p.enabled!==false?'checked':''} onchange="_polPeriods[${i}].enabled=this.checked">启用</label>
      <button type="button" onclick="_polPeriods.splice(${i},1);renderPolicyPeriods()" style="background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:3px;padding:1px 5px;cursor:pointer;font-size:10px">删</button>
    </div>
    <div style="display:flex;gap:7px;align-items:center;margin-top:4px;font-size:10px;color:#8b949e;flex-wrap:wrap">
      <span>日期</span>${_polDayBoxes(p, i)}
      <button type="button" onclick="setPolicyDays(${i},'all')" style="background:#21262d;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 5px;cursor:pointer;font-size:10px">每天</button>
      <button type="button" onclick="setPolicyDays(${i},'work')" style="background:#21262d;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 5px;cursor:pointer;font-size:10px">工作日</button>
      <button type="button" onclick="setPolicyDays(${i},'weekend')" style="background:#21262d;border:1px solid #30363d;color:#c9d1d9;border-radius:3px;padding:1px 5px;cursor:pointer;font-size:10px">周末</button>
      <span style="color:#6e7681">${_polDayText(p)}</span>
    </div>
  </div>`;
}
function renderPolicyPeriods() {
  const el = document.getElementById('pol-periods');
  if (!el) return;
  el.innerHTML = _polPeriods.length ? _polPeriods.map(_polPeriodRow).join('') : '<span style="font-size:11px;color:#6e7681">暂无分时段规则</span>';
}
function togglePolicyDay(i, d, on) {
  const p = _polPeriods[i];
  if (!p) return;
  let days = _polDays(p);
  if (on) { if (!days.includes(d)) days.push(d); }
  else { days = days.filter(x => x !== d); }
  if (!days.length) days = [0, 1, 2, 3, 4, 5, 6];
  p.days = [...new Set(days)].sort();
  if (!on && p.days.length === 7) renderPolicyPeriods();
}
function setPolicyDays(i, preset) {
  const p = _polPeriods[i];
  if (!p) return;
  p.days = preset === 'work' ? [0, 1, 2, 3, 4] : (preset === 'weekend' ? [5, 6] : [0, 1, 2, 3, 4, 5, 6]);
  renderPolicyPeriods();
}
function addPolicyPeriod() {
  _polPeriods.push({start:'22:00', end:'07:00', action:'block', rate_up:0, rate_down:0, days:[0,1,2,3,4,5,6], enabled:true});
  renderPolicyPeriods();
}
const _fwSrcLabel = s => s === 'any' ? '任意' : (s === 'lan' ? '局域网' : s);
async function loadFirewallPorts() {
  try {
    const r = await fetch('/api/firewall_ports');
    const j = await r.json();
    window._fwRules = j.managed || [];
    const cnt = document.getElementById('fw-count');
    if (cnt) cnt.textContent = window._fwRules.length;
    const el = document.getElementById('fw-managed');
    if (el) {
      if (!window._fwRules.length) el.innerHTML = '<span style="color:#6e7681">暂无额外放行端口</span>';
      else el.innerHTML = window._fwRules.map(r => `<div style="display:flex;align-items:center;gap:8px;padding:4px 2px;border-bottom:1px solid #21262d">
        <span style="color:${r.enabled === false ? '#8b949e' : '#3fb950'}">${r.enabled === false ? '○' : '●'}</span>
        <span style="color:${(r.action||'allow')==='deny'?'#f85149':'#3fb950'};min-width:110px">${(r.action||'allow')==='deny'?'⛔ 封锁':'✅ 放行'} ${r.proto === 'tcpudp' ? 'TCP+UDP' : r.proto.toUpperCase()} ${r.port}</span>
        <span style="color:#8b949e;flex:1">${_fwSrcLabel(r.source)}</span>
        <span style="color:#6e7681;font-size:10px">${r.name || ''}</span>
        <button onclick="showFwModal('${r.id}')" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:3px;padding:1px 6px;cursor:pointer;font-size:10px">编辑</button>
        <button onclick="deleteFw('${r.id}')" style="background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:3px;padding:1px 6px;cursor:pointer;font-size:10px">删除</button>
      </div>`).join('');
    }
    const op = document.getElementById('fw-open');
    if (op) op.innerHTML = (j.open || []).map(x => `<span style="display:inline-block;margin:2px 8px 2px 0">${x.proto.toUpperCase()} <span style="color:#58a6ff">${x.ports}</span> <span style="color:#6e7681">(${x.source})</span></span>`).join('') || '暂无';
  } catch(e) {}
}
function showFwModal(id) {
  const m = document.getElementById('fw-modal');
  if (m) m.style.display = 'flex';
  const r = id ? (window._fwRules || []).find(x => String(x.id) === String(id)) : null;
  document.getElementById('fw-id').value = r ? r.id : '';
  document.getElementById('fw-name').value = r ? (r.name || '') : '';
  document.getElementById('fw-proto').value = r ? (r.proto || 'tcp') : 'tcp';
  document.getElementById('fw-port').value = r ? r.port : 8080;
  document.getElementById('fw-source').value = r ? (r.source || 'lan') : 'lan';
  document.getElementById('fw-action').value = r ? (r.action || 'allow') : 'allow';
  document.getElementById('fw-enabled').checked = r ? (r.enabled !== false) : true;
  document.getElementById('fw-msg').textContent = '';
}
async function saveFw() {
  const req = {
    id: document.getElementById('fw-id').value,
    name: document.getElementById('fw-name').value,
    proto: document.getElementById('fw-proto').value,
    port: parseInt(document.getElementById('fw-port').value || '0', 10),
    source: document.getElementById('fw-source').value,
    action: document.getElementById('fw-action').value,
    enabled: document.getElementById('fw-enabled').checked
  };
  try {
    const r = await fetch('/api/firewall_port_save', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(req)});
    const j = await r.json();
    document.getElementById('fw-msg').textContent = (j.ok ? '✅ ' : '❌ ') + (j.msg || '');
    document.getElementById('fw-msg').style.color = j.ok ? '#3fb950' : '#f85149';
    if (j.ok) { document.getElementById('fw-modal').style.display = 'none'; loadFirewallPorts(); }
  } catch(e) { document.getElementById('fw-msg').textContent = '保存失败: ' + e; }
}
async function deleteFw(id) {
  if (!confirm('删除这条防火墙端口放行？')) return;
  try {
    const r = await fetch('/api/firewall_port_delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({id:id})});
    const j = await r.json();
    if (j.ok) loadFirewallPorts(); else alert(j.msg || '删除失败');
  } catch(e) { alert('删除失败: ' + e); }
}
async function loadPortForwards() {
  try {
    const r = await fetch('/api/portforwards');
    const j = await r.json();
    window._pfRules = j.rules || [];
    const wan = document.getElementById('pf-wan');
    if (wan) wan.textContent = 'WAN ' + (j.wan_ip || '-');
    const cnt = document.getElementById('pf-count');
    if (cnt) cnt.textContent = window._pfRules.length;
    const el = document.getElementById('pf-list');
    if (!el) return;
    if (!window._pfRules.length) {
      el.innerHTML = '<span style="color:#6e7681">暂无端口转发</span>';
      return;
    }
    el.innerHTML = window._pfRules.map(r => {
      const on = r.enabled !== false;
      return `<div style="display:flex;align-items:center;gap:8px;padding:4px 2px;border-bottom:1px solid #21262d">
        <span style="color:${on ? '#3fb950' : '#8b949e'};font-size:10px">${on ? '●' : '○'}</span>
        <span style="color:#58a6ff;min-width:100px">${r.proto === 'tcpudp' ? 'TCP+UDP' : r.proto.toUpperCase()} ${r.ext}</span>
        <span style="color:#6e7681;font-size:9px">${r.scope === 'wan' ? '外' : (r.scope === 'lan' ? '内' : '内外')}</span>
        <span style="color:#8b949e">→</span>
        <span style="flex:1">${r.ip}:${r.int}</span>
        <span style="color:#6e7681;font-size:10px">${r.name || ''}</span>
        <button onclick="showPfModal('${r.id}')" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:3px;padding:1px 6px;cursor:pointer;font-size:10px">编辑</button>
        <button onclick="deletePf('${r.id}')" style="background:#21262d;border:1px solid #30363d;color:#f85149;border-radius:3px;padding:1px 6px;cursor:pointer;font-size:10px">删除</button>
      </div>`;
    }).join('');
  } catch(e) {}
}
function showPfModal(id) {
  const m = document.getElementById('pf-modal');
  if (m) m.style.display = 'flex';
  const rules = window._pfRules || [];
  const r = id ? rules.find(x => String(x.id) === String(id)) : null;
  document.getElementById('pf-id').value = r ? r.id : '';
  document.getElementById('pf-name').value = r ? (r.name || '') : '';
  document.getElementById('pf-proto').value = r ? (r.proto || 'tcp') : 'tcp';
  document.getElementById('pf-ext').value = r ? r.ext : 8080;
  document.getElementById('pf-ip').value = r ? r.ip : '';
  document.getElementById('pf-int').value = r ? r.int : 80;
  document.getElementById('pf-scope').value = r ? (r.scope || 'both') : 'both';
  document.getElementById('pf-enabled').checked = r ? (r.enabled !== false) : true;
  document.getElementById('pf-msg').textContent = '';
}
async function savePf() {
  const req = {
    id: document.getElementById('pf-id').value,
    name: document.getElementById('pf-name').value,
    proto: document.getElementById('pf-proto').value,
    ext: parseInt(document.getElementById('pf-ext').value || '0', 10),
    ip: document.getElementById('pf-ip').value.trim(),
    int: parseInt(document.getElementById('pf-int').value || '0', 10),
    scope: document.getElementById('pf-scope').value,
    enabled: document.getElementById('pf-enabled').checked
  };
  try {
    const r = await fetch('/api/portforward_save', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(req)});
    const j = await r.json();
    document.getElementById('pf-msg').textContent = (j.ok ? '✅ ' : '❌ ') + (j.msg || '');
    document.getElementById('pf-msg').style.color = j.ok ? '#3fb950' : '#f85149';
    if (j.ok) { document.getElementById('pf-modal').style.display = 'none'; loadPortForwards(); }
  } catch(e) { document.getElementById('pf-msg').textContent = '保存失败: ' + e; }
}
async function deletePf(id) {
  if (!confirm('删除这条端口转发？')) return;
  try {
    const r = await fetch('/api/portforward_delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({id:id})});
    const j = await r.json();
    if (j.ok) loadPortForwards(); else alert(j.msg || '删除失败');
  } catch(e) { alert('删除失败: ' + e); }
}
async function showPolicy(ip) {
  const m = document.getElementById('policy-modal');
  if (m) m.style.display = 'flex';
  document.getElementById('pol-ip').textContent = ip;
  document.getElementById('pol-msg').textContent = '';
  try {
    const r = await fetch('/api/policy?ip=' + encodeURIComponent(ip));
    const j = await r.json();
    const p = j.policy || {};
    _polMac = (x => x && x.mac || '')( (window._devsAll||[]).find(x=>x.ip===ip) );
        document.getElementById('pol-internet').value = p.internet === false ? '0' : '1';
        document.getElementById('pol-lanonly').checked = !!p.lan_only;
        document.getElementById('pol-wanonly').checked = !!p.wan_only;
        document.getElementById('pol-isolate').checked = !!p.isolate;
    document.getElementById('pol-up').value = p.rate_up || 0;
    document.getElementById('pol-down').value = p.rate_down || 0;
    _polPeriods = (Array.isArray(p.periods) ? p.periods.slice() : []).map(r => Object.assign({}, r, {
      days: (Array.isArray(r.days) && r.days.length) ? r.days.slice() : [0,1,2,3,4,5,6]
    }));
    if (!_polPeriods.length && p.schedule_enabled) {
      _polPeriods = [{start:p.start||'22:00', end:p.end||'07:00', action:'block', rate_up:0, rate_down:0, days:[0,1,2,3,4,5,6], enabled:true}];
    }
    renderPolicyPeriods();
  } catch(e) { document.getElementById('pol-msg').textContent = '读取失败: ' + e; }
}
async function savePolicy() {
  const ip = document.getElementById('pol-ip').textContent;
  const policy = {
        internet: document.getElementById('pol-internet').value === '1',
        lan_only: document.getElementById('pol-lanonly').checked,
        wan_only: document.getElementById('pol-wanonly').checked,
        isolate: document.getElementById('pol-isolate').checked,
    rate_up: parseInt(document.getElementById('pol-up').value || '0', 10),
    rate_down: parseInt(document.getElementById('pol-down').value || '0', 10),
    periods: _polPeriods.map(p => ({
      start: p.start || '22:00', end: p.end || '07:00',
      action: p.action === 'limit' ? 'limit' : 'block',
      rate_up: parseInt(p.rate_up || '0', 10),
      rate_down: parseInt(p.rate_down || '0', 10),
      days: _polDays(p),
      enabled: p.enabled !== false
    }))
  };
  try {
    const r = await fetch('/api/policy_save', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ip:ip, mac:_polMac, policy:policy})});
    const j = await r.json();
    document.getElementById('pol-msg').textContent = (j.ok ? '✅ ' : '❌ ') + (j.msg || '');
    document.getElementById('pol-msg').style.color = j.ok ? '#3fb950' : '#f85149';
  } catch(e) { document.getElementById('pol-msg').textContent = '保存失败: ' + e; }
}
function openHealthCheck() {
  const m = document.getElementById('hc-modal');
  const s = document.getElementById('hc-summary');
  const l = document.getElementById('hc-list');
  if (m) m.style.display = 'flex';
  if (s) {
    s.textContent = '点击「开始体检」后才会执行检测';
    s.style.color = '#8b949e';
  }
  if (l) l.innerHTML = '';
}
async function runHealthCheck() {
  const m = document.getElementById('hc-modal');
  const s = document.getElementById('hc-summary');
  const l = document.getElementById('hc-list');
  if (m) m.style.display = 'flex';
  if (s) s.textContent = '检测中...';
  if (l) l.innerHTML = '';
  try {
    const r = await fetch('/api/healthcheck');
    const j = await r.json();
    if (s) {
      s.innerHTML = (j.bad ? '⚠️ ' : '✅ ') + (j.summary || '') +
        ' <span style="color:#6e7681">· ' + (j.items || []).length + ' 项</span>';
      s.style.color = j.bad ? '#d29922' : '#3fb950';
    }
    if (l) l.innerHTML = (j.items || []).map(x => {
      const icon = x.level === 'ok' ? '✅' : (x.level === 'warn' ? '⚠️' : '❌');
      const col = x.level === 'ok' ? '#3fb950' : (x.level === 'warn' ? '#d29922' : '#f85149');
      return '<div style="display:flex;justify-content:space-between;gap:10px;padding:5px 0;border-bottom:1px solid #21262d"><span>' + icon + ' ' + x.name + '</span><span style="color:' + col + ';text-align:right;font-size:11px">' + (x.detail || '') + '</span></div>';
    }).join('');
  } catch(e) {
    if (s) s.textContent = '体检失败: ' + e;
  }
}

function openModal(id){const m=document.getElementById(id);if(m)m.style.display='flex';}
function closeModal(id){const m=document.getElementById(id);if(m)m.style.display='none';}
function openPppoeModal(){openModal('pppoe-modal');}
function openApiTokenModal(){openModal('api-token-modal');}
document.addEventListener('keydown',function(e){if(e.key==='Escape'){['pppoe-modal','api-token-modal'].forEach(closeModal);}});
</script>

<!-- PPPoE 弹窗 -->
<div id="pppoe-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.65);z-index:9999;align-items:center;justify-content:center" onclick="if(event.target===this)closeModal('pppoe-modal')">
  <div class="modal-card" style="width:min(520px,92vw);margin:0;background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px" onclick="event.stopPropagation()">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><h2 style="margin:0">PPPoE 账号</h2><button class="btn" onclick="closeModal('pppoe-modal')">关闭</button></div>
        <div class="ctl-row">
          <input id="pppoe-acc" placeholder="宽带账号" style="width:110px;padding:4px 6px;background:#0d1117;border:1px solid #30363d;border-radius:4px;color:#c9d1d9;font-size:12px">
          <input id="pppoe-pwd" type="password" placeholder="宽带密码" style="width:100px;padding:4px 6px;background:#0d1117;border:1px solid #30363d;border-radius:4px;color:#c9d1d9;font-size:12px">
          <button class="btn" onclick="togglePwd()" id="pwd-toggle" style="padding:4px 8px">显示</button>
          <button class="btn danger" onclick="setPPPoE()">修改重拨</button>
        </div>
        <div class="ctl-hint">修改后自动重拨（约 10-20 秒断网）；原配置自动备份</div>
  </div>
</div>
<!-- API Token 弹窗 -->
<div id="api-token-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.65);z-index:9999;align-items:center;justify-content:center" onclick="if(event.target===this)closeModal('api-token-modal')">
  <div class="modal-card" style="width:min(620px,92vw);margin:0;background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px" onclick="event.stopPropagation()">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><h2 style="margin:0">API Token <span class="badge">给 HASS / Node-RED</span></h2><button class="btn" onclick="closeModal('api-token-modal')">关闭</button></div>
        <div style="font-size:11px;color:#8b949e;line-height:1.6">只读接口可用：<code>?token=xxx</code> 或 <code>Authorization: Bearer xxx</code></div>
        <div id="api-token" style="font-family:monospace;font-size:11px;color:#58a6ff;word-break:break-all;margin:6px 0">（未生成）</div>
        <button onclick="genApiToken()" style="background:#21262d;border:1px solid #30363d;color:#d29922;border-radius:4px;padding:4px 10px;cursor:pointer;font-size:11px">生成 / 轮换</button>
  </div>
</div>
</body>
</html>
"""


DNSLOG_DB = "/var/lib/netdash/dnslog.db"
DNS_APP_MAP_FILE = "/etc/netdash/domain_app_map.json"
_dns_app_map = None
_dns_app_map_mtime = -1

_DNS_APP_RULES = [
    (("weixin", "wechat", "wx.qq", "servicewechat"), "微信"),
    (("qq.com", "qpic", "gtimg", "tencent", "tencent-cloud"), "腾讯/QQ"),
    (("douyin", "bytedance", "tiktok", "snssdk", "ixigua", "byteimg"), "抖音/字节"),
    (("bilibili", "bilivideo", "hdslb"), "B站"),
    (("taobao", "tmall", "alicdn", "alipay", "alibaba", "aliyun", "goofish"), "阿里/淘宝"),
    (("jd.com", "360buyimg", "jdpay"), "京东"),
    (("baidu", "bdstatic", "baidupcs"), "百度"),
    (("apple", "icloud", "mzstatic", "aaplimg"), "Apple"),
    (("xiaomi", "mi.com", "miui", "mijia"), "小米"),
    (("huawei", "hicloud", "hwcdn"), "华为"),
    (("netease", "126.net", "163.com", "126.com"), "网易"),
    (("google", "gstatic", "youtube", "googlevideo", "ggpht"), "Google"),
    (("github", "githubusercontent"), "GitHub"),
    (("deepseek",), "DeepSeek"),
    (("openai", "chatgpt", "oaistatic"), "OpenAI"),
    (("akamai", "cloudflare", "fastly", "edgekey", "edgesuite"), "CDN"),
    (("doubleclick", "google-analytics", "umeng", "bugly", "beacon", "app-measurement"), "广告/统计"),
]


def _load_dns_app_map():
    global _dns_app_map, _dns_app_map_mtime
    try:
        mt = os.stat(DNS_APP_MAP_FILE).st_mtime
        if _dns_app_map is not None and mt == _dns_app_map_mtime:
            return _dns_app_map
        with open(DNS_APP_MAP_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        e = d.get("entries") if isinstance(d, dict) else None
        if isinstance(e, dict):
            _dns_app_map = e
            _dns_app_map_mtime = mt
    except Exception:
        pass
    return _dns_app_map or {}


def _dns_app(qname):
    q = (qname or "").lower()
    m = _load_dns_app_map()
    if m:
        parts = q.rstrip(".").split(".")
        for i in range(len(parts)):
            key = ".".join(parts[i:])
            hit = m.get(key)
            if hit:
                return hit
    for patterns, label in _DNS_APP_RULES:
        if any(p in q for p in patterns):
            return label
    return ""


_ip6_neigh_cache = {"ts": 0, "map": {}}


def _ip6_device_map():
    """Map global IPv6 addresses to device names via the NDP neighbor table."""
    now = time.time()
    if now - _ip6_neigh_cache["ts"] < 30:
        return _ip6_neigh_cache["map"]
    by_mac = {}
    try:
        for _d in (_data.get("devices") or []):
            if _d.get("mac"):
                by_mac[str(_d["mac"]).lower()] = _d.get("name") or _d.get("ip") or _d["mac"]
    except Exception:
        pass
    mapping = {}
    try:
        r = subprocess.run(["ip", "-6", "neigh", "show"],
                           capture_output=True, text=True, timeout=3)
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0]:
                try:
                    if "lladdr" in parts:
                        mac = parts[parts.index("lladdr") + 1].lower()
                        if mac in by_mac:
                            mapping[parts[0]] = by_mac[mac]
                except Exception:
                    pass
    except Exception:
        pass
    _ip6_neigh_cache["ts"] = now
    _ip6_neigh_cache["map"] = mapping
    return mapping


def _device_ips_for(key):
    """Resolve a device key/name to all of its IPv4 + IPv6 addresses."""
    key = (key or "").strip()
    if not key:
        return []
    devs = _data.get("devices") or []
    ip6map = _ip6_device_map()
    target = None
    for d in devs:
        vals = [d.get("ip") or ""]
        vals += [x for x in re.split(r"[,\s]+", str(d.get("ipv6") or "")) if x]
        if (key == (d.get("ip") or "") or key == (d.get("mac") or "")
                or key == (d.get("name") or "") or key in vals):
            target = d
            break
    if target is None and key in ip6map:
        for d in devs:
            if (d.get("name") or "") == ip6map[key]:
                target = d
                break
    if target is not None:
        out = []
        seen = set()

        def add(x):
            x = (x or "").strip()
            if x and x not in seen:
                seen.add(x)
                out.append(x)

        add(target.get("ip"))
        for x in re.split(r"[,\s]+", str(target.get("ipv6") or "")):
            add(x)
        nm = target.get("name") or ""
        for ip6, n in ip6map.items():
            if n == nm:
                add(ip6)
        return out
    if re.match(r"^[0-9a-fA-F:.]+$", key):
        return [key]
    return []


_dns_health_cache = {"ts": 0, "data": {}}


def _dns_health():
    now = time.time()
    if _dns_health_cache["data"] and now - _dns_health_cache["ts"] < 15:
        return _dns_health_cache["data"]
    out = {"ok": True, "collector": "unknown", "dns_last": 0, "sni_last": 0,
           "domain_map_ts": 0, "ipasn_ts": 0, "netflow_ts": 0,
           "netflow_file": "", "cron_domain": False, "cron_ip": False,
           "now": int(now)}
    try:
        r = subprocess.run(["systemctl", "is-active", "netdash-dns-collector"],
                           capture_output=True, text=True, timeout=3)
        out["collector"] = (r.stdout or "").strip() or "unknown"
    except Exception:
        out["collector"] = "unknown"
    try:
        con = sqlite3.connect("file:" + DNSLOG_DB + "?mode=ro", uri=True, timeout=2)
        for tbl, key in (("queries", "dns_last"), ("sni", "sni_last")):
            try:
                row = con.execute("SELECT MAX(ts) FROM " + tbl).fetchone()
                out[key] = int(row[0] or 0) if row else 0
            except Exception:
                pass
        con.close()
    except Exception:
        pass
    for path, key in ((DNS_APP_MAP_FILE, "domain_map_ts"),
                      ("/var/lib/netdash/ipasn.db", "ipasn_ts")):
        try:
            out[key] = int(os.path.getmtime(path))
        except Exception:
            pass
    try:
        import glob
        files = sorted(glob.glob("/var/lib/nfdump/nfcapd.2*"),
                       key=os.path.getmtime, reverse=True)
        if files:
            out["netflow_ts"] = int(os.path.getmtime(files[0]))
            out["netflow_file"] = os.path.basename(files[0])
    except Exception:
        pass
    out["cron_domain"] = os.path.exists("/etc/cron.d/netdash-domain-map")
    out["cron_ip"] = os.path.exists("/etc/cron.d/netdash-ip-map")
    _dns_health_cache["ts"] = now
    _dns_health_cache["data"] = out
    return out

def _dnslog_api(hours=24, client="", device=""):
    try:
        hours = max(1, min(168, int(hours)))
    except Exception:
        hours = 24
    client = (client or "").strip()
    device = (device or "").strip()
    since = int(time.time()) - hours * 3600
    base_where = "ts >= ?"
    base_args = [since]
    out = {"ok": True, "hours": hours, "client": client, "device": device,
           "total": 0, "top": [], "recent": [], "clients": [],
           "sni_total": 0, "sni_top": [], "sni_recent": [],
           "health": _dns_health()}
    if not os.path.exists(DNSLOG_DB):
        return out
    try:
        con = sqlite3.connect("file:" + DNSLOG_DB + "?mode=ro", uri=True, timeout=3)
        con.row_factory = sqlite3.Row
        devmap = {}
        devices = _data.get("devices") or []
        ip6map = _ip6_device_map()
        for _d in devices:
            _nm = _d.get("name") or _d.get("ip") or _d.get("ipv6") or ""
            for _key in ("ip", "ipv6"):
                _val = _d.get(_key)
                if not _val:
                    continue
                for _one in re.split(r"[,\s]+", str(_val).strip()):
                    if _one:
                        devmap[_one] = _nm or _one
        devmap.update(ip6map)

        counts = {}
        for r in con.execute(
                "SELECT client,COUNT(*) AS c FROM queries WHERE " + base_where +
                " GROUP BY client", base_args):
            counts[r["client"]] = int(r["c"])

        groups = []
        by_name = {}
        seen = set()
        for _d in devices:
            _ip = (_d.get("ip") or "").strip()
            if not _ip:
                continue
            _nm = _d.get("name") or _ip
            _cnt = counts.get(_ip, 0)
            _ips = [_ip]
            seen.add(_ip)
            for _v in re.split(r"[,\s]+", str(_d.get("ipv6") or "")):
                if _v and _v not in seen:
                    seen.add(_v)
                    _ips.append(_v)
                    _cnt += counts.get(_v, 0)
            _g = {"key": _ip, "client": _ip, "name": _nm,
                  "count": _cnt, "ips": _ips}
            groups.append(_g)
            by_name.setdefault(_nm, _g)
        for _c, _cnt in counts.items():
            if _c in seen:
                continue
            _nm = devmap.get(_c, _c)
            if ":" in _c and _nm in by_name:
                _g = by_name[_nm]
                _g["ips"].append(_c)
                _g["count"] += _cnt
                seen.add(_c)
        for _c, _cnt in counts.items():
            if _c in seen:
                continue
            _nm = devmap.get(_c, _c)
            _label = (_nm + " (IPv6)") if ":" in _c else _nm
            groups.append({"key": _c, "client": _c, "name": _label,
                           "count": _cnt, "ips": [_c]})
            seen.add(_c)
        groups.sort(key=lambda g: (-int(g.get("count") or 0),
                                   str(g.get("name") or "")))
        out["clients"] = [{"key": g["key"], "client": g["key"],
                           "name": g["name"], "count": g["count"]}
                          for g in groups[:200]]

        where = base_where
        args = list(base_args)
        if client:
            where += " AND client = ?"
            args.append(client)
        elif device:
            grp = next((g for g in groups if g["key"] == device), None)
            ips = grp["ips"] if grp else _device_ips_for(device)
            if ips:
                where += " AND client IN (" + ",".join("?" * len(ips)) + ")"
                args += ips
            else:
                where += " AND 1=0"

        out["total"] = int(con.execute(
            "SELECT COUNT(*) FROM queries WHERE " + where, args).fetchone()[0])
        for r in con.execute(
                "SELECT qname,COUNT(*) AS c FROM queries WHERE " + where +
                " GROUP BY qname ORDER BY c DESC LIMIT 20", args):
            qn = r["qname"] or ""
            out["top"].append({"domain": qn, "count": int(r["c"]),
                               "app": _dns_app(qn)})
        for r in con.execute(
                "SELECT ts,client,qname,qtype FROM queries WHERE " + where +
                " ORDER BY ts DESC LIMIT 40", args):
            out["recent"].append({
                "ts": int(r["ts"]), "client": r["client"],
                "name": devmap.get(r["client"], r["client"]),
                "domain": r["qname"] or "",
                "qtype": int(r["qtype"] or 0),
                "app": _dns_app(r["qname"] or ""),
            })
        try:
            out["sni_total"] = int(con.execute(
                "SELECT COUNT(*) FROM sni WHERE " + where, args).fetchone()[0])
            for r in con.execute(
                    "SELECT sni,COUNT(*) AS c FROM sni WHERE " + where +
                    " GROUP BY sni ORDER BY c DESC LIMIT 20", args):
                sn = r["sni"] or ""
                out["sni_top"].append({"sni": sn, "count": int(r["c"]),
                                       "app": _dns_app(sn)})
            for r in con.execute(
                    "SELECT ts,client,sni FROM sni WHERE " + where +
                    " ORDER BY ts DESC LIMIT 40", args):
                out["sni_recent"].append({
                    "ts": int(r["ts"]), "client": r["client"],
                    "name": devmap.get(r["client"], r["client"]),
                    "sni": r["sni"] or "",
                    "app": _dns_app(r["sni"] or ""),
                })
        except Exception:
            pass
        con.close()
    except Exception as e:
        out["error"] = str(e)[:120]
    out["health"] = _dns_health()
    return out


IPASN_DB = "/var/lib/netdash/ipasn.db"
_ip_info_cache = {}
_ipasn_mtime = -1


def _ip_info(ip):
    """Return {name,org,asn,country} for an IP from the local iptoasn DB."""
    global _ipasn_mtime, _ip_info_cache
    ip = (ip or "").strip()
    if not ip:
        return {}
    try:
        mt = os.stat(IPASN_DB).st_mtime
        if mt != _ipasn_mtime:
            _ipasn_mtime = mt
            _ip_info_cache = {}
    except Exception:
        return {}
    if ip in _ip_info_cache:
        return _ip_info_cache[ip]
    out = {}
    try:
        a = ipaddress.ip_address(ip)
        con = sqlite3.connect("file:" + IPASN_DB + "?mode=ro", uri=True, timeout=2)
        if a.version == 4:
            key = int(a)
            row = con.execute(
                "SELECT end,name,org,asn,country FROM v4 WHERE start<=? "
                "ORDER BY start DESC LIMIT 1", (key,)).fetchone()
            if row and int(row[0]) >= key:
                out = {"name": row[1] or "", "org": row[2] or "",
                       "asn": int(row[3] or 0), "country": row[4] or ""}
        else:
            key = a.packed
            row = con.execute(
                "SELECT end,name,org,asn,country FROM v6 WHERE start<=? "
                "ORDER BY start DESC LIMIT 1", (key,)).fetchone()
            if row and row[0] >= key:
                out = {"name": row[1] or "", "org": row[2] or "",
                       "asn": int(row[3] or 0), "country": row[4] or ""}
        con.close()
    except Exception:
        out = {}
    _ip_info_cache[ip] = out
    if len(_ip_info_cache) > 2000:
        _ip_info_cache.clear()
    return out


def _ip_domain(ip):
    """Best-known domain for a destination IP: SNI dst first, then DNS answers."""
    ip = (ip or "").strip()
    if not ip or not os.path.exists(DNSLOG_DB):
        return {}
    try:
        con = sqlite3.connect("file:" + DNSLOG_DB + "?mode=ro", uri=True, timeout=2)
        dom = ""
        try:
            cutoff = int(time.time()) - 7 * 86400
            row = con.execute(
                "SELECT sni FROM sni WHERE dst=? AND ts>=? ORDER BY ts DESC LIMIT 1",
                (ip, cutoff)).fetchone()
            if row and row[0]:
                dom = row[0]
        except Exception:
            pass
        if not dom:
            try:
                row = con.execute(
                    "SELECT domain FROM ip_domains WHERE ip=? ORDER BY ts DESC LIMIT 1",
                    (ip,)).fetchone()
                if row and row[0]:
                    dom = row[0]
            except Exception:
                pass
        con.close()
        if dom:
            return {"domain": dom, "app": _dns_app(dom)}
    except Exception:
        pass
    return {}

_flowdev_cache = {}


def _flowdev_api(client="", device=""):
    """Per-device destination/port summary from the latest nfdump file."""
    import glob
    import csv
    import io as _io
    import subprocess as _sp
    client = (client or "").strip()
    device = (device or "").strip()
    now = time.time()
    ck = (device, client, int(now // 60))
    if ck in _flowdev_cache:
        return _flowdev_cache[ck]
    if device:
        ips = _device_ips_for(device)
    elif client and re.match(r"^[0-9a-fA-F:.]+$", client):
        ips = [client]
    else:
        ips = []
    out = {"ok": True, "client": client, "device": device, "ips": ips,
           "dstip": [], "dstport": [], "file": ""}
    if not ips:
        out["hint"] = "选择一个设备查看连接目标"
        return out
    files = sorted(glob.glob("/var/lib/nfdump/nfcapd.2*"),
                   key=os.path.getmtime, reverse=True)
    if not files:
        out["hint"] = "暂无 NetFlow 文件"
        return out
    f = files[0]
    out["file"] = os.path.basename(f)

    def top(stat, ip):
        try:
            r = _sp.run(
                ["nfdump", "-r", f, "-s", stat + "/bytes", "-n", "10",
                 "-o", "csv", "src ip " + ip],
                capture_output=True, text=True, timeout=8)
            rows = []
            for row in csv.DictReader(_io.StringIO(r.stdout or "")):
                try:
                    rows.append({
                        "val": (row.get("val") or "").strip(),
                        "bytes": int(row.get("byt") or 0),
                        "flows": int(row.get("fl") or 0),
                    })
                except Exception:
                    pass
            return rows
        except Exception:
            return []

    def merge(stat):
        acc = {}
        for ip in ips:
            for row in top(stat, ip):
                val = row["val"]
                if not val:
                    continue
                if val in acc:
                    acc[val]["bytes"] += int(row["bytes"] or 0)
                    acc[val]["flows"] += int(row["flows"] or 0)
                else:
                    acc[val] = dict(row)
        rows = list(acc.values())
        rows.sort(key=lambda x: -int(x.get("bytes") or 0))
        return rows[:10]

    out["dstip"] = merge("dstip")
    out["dstport"] = merge("dstport")
    for _row in out["dstip"]:
        _row.update(_ip_info(_row.get("val") or ""))
        _row.update(_ip_domain(_row.get("val") or ""))
    _flowdev_cache[ck] = out
    if len(_flowdev_cache) > 100:
        _flowdev_cache.clear()
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _check_auth(self):
        try:
            import base64
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Basic "):
                return False
            decoded = base64.b64decode(auth[6:]).decode("utf-8", "replace")
            u, pw = decoded.split(":", 1)
            with open("/etc/netdash/auth.json", "r", encoding="utf-8") as f:
                creds = json.load(f)
            return u == creds.get("user") and pw == creds.get("pass")
        except Exception:
            return False

    def _require_auth(self):
        self._auth_via = ""
        if self.path.startswith("/login") or self.path.startswith("/logout") or self.path.startswith("/logo.png"):
            return True
        try:
            _ck = self.headers.get("Cookie") or ""
            for _part in _ck.split(";"):
                _p2 = _part.strip().split("=", 1)
                if len(_p2) == 2 and _p2[0] == "ndsid" and _session_valid(_p2[1]):
                    self._auth_via = "cookie"
                    return True
        except Exception:
            pass
        try:
            _tk = _load_apitoken().get("token") or ""
            if _tk:
                _hdr = self.headers.get("Authorization") or ""
                _q = (self.path.split("token=")[1].split("&")[0]) if "token=" in self.path else ""
                if _hdr == "Bearer " + _tk or (_q and _q == _tk):
                    self._auth_via = "token"
                    return True
        except Exception:
            pass
        if self._check_auth():
            self._auth_via = "basic"
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="netdash"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def do_GET(self):
        if not self._require_auth():
            return
        if self.path.startswith("/login"):
            _html = """<!doctype html><html><head><meta charset="utf-8"><title>登录 · 路由器监控</title>
<link rel="icon" type="image/png" href="/logo.png">
<style>body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:28px;width:300px}
h1{font-size:16px;color:#58a6ff;margin:0 0 16px;display:flex;align-items:center;gap:8px}
input{width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;color:#c9d1d9;padding:9px 11px;border-radius:6px;font-size:13px;margin-bottom:10px}
button{width:100%;background:#238636;border:1px solid #2ea043;color:#fff;padding:9px;border-radius:6px;font-size:13px;cursor:pointer}
.err{color:#f85149;font-size:12px;margin-bottom:8px}
</style></head><body><div class="box"><h1><img src="/logo.png" style="width:26px;height:26px;border-radius:7px">路由器监控</h1>
__ERR__<form method="post" action="/login"><input name="user" placeholder="用户名" autocomplete="username"><input name="pass" type="password" placeholder="密码" autocomplete="current-password"><button type="submit">登录</button></form></div></body></html>"""
            _err = ""
            if "err=1" in self.path:
                _err = '<div class="err">用户名或密码错误</div>'
            _body = _html.replace("__ERR__", _err).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(_body)))
            self.end_headers()
            self.wfile.write(_body)
            return
        if self.path.startswith("/logout"):
            try:
                _ck = self.headers.get("Cookie") or ""
                for _part in _ck.split(";"):
                    _p2 = _part.strip().split("=", 1)
                    if len(_p2) == 2 and _p2[0] == "ndsid":
                        _sessions.pop(_p2[1], None)
            except Exception:
                pass
            self.send_response(302)
            self.send_header("Set-Cookie", "ndsid=; Path=/; Max-Age=0")
            self.send_header("Location", "/login")
            self.end_headers()
            return
        if self.path == "/" or self.path.startswith("/index"):
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/cron" or self.path.startswith("/api/cron?"):
            _items = []
            try:
                import glob as _gl
                for _fp in sorted(_gl.glob("/etc/cron.d/*")) + ["/etc/crontab"]:
                    if not _fp:
                        continue
                    try:
                        with open(_fp, "r", encoding="utf-8", errors="replace") as _f:
                            for _l in _f:
                                _s = _l.rstrip("\n").strip()
                                _paused = _s.startswith("#netdash-paused# ")
                                _orig = _s[len("#netdash-paused# "):].strip() if _paused else _s
                                if not _orig:
                                    continue
                                if not _paused and _orig.startswith(("MAILTO=", "SHELL=", "PATH=")):
                                    continue
                                if not _paused and _orig.startswith("#"):
                                    continue
                                _rid = "raw:" + hashlib.sha1((_fp + "|" + _orig).encode()).hexdigest()[:12]
                                _items.append({"file": _fp.split("/")[-1], "line": _orig,
                                               "raw": True, "path": _fp, "id": _rid,
                                               "paused": bool(_paused)})
                    except Exception:
                        pass
            except Exception:
                pass
            _timers = []
            _o = run("systemctl list-timers --all --no-pager --no-legend 2>/dev/null", 6)
            for _l in (_o or "").splitlines():
                _p = _l.split()
                if len(_p) >= 2:
                    _timers.append(_l.strip())
            _state = {}
            try:
                with open("/var/lib/netdash-cron.json", "r", encoding="utf-8") as _sf:
                    _state = json.load(_sf) or {}
            except Exception:
                _state = {}
            _cdis = []
            try:
                with open("/etc/netdash/cron-disabled.json", "r", encoding="utf-8") as _df:
                    _dd0 = json.load(_df)
                    _cdis = _dd0 if isinstance(_dd0, list) else (_dd0.get("disabled") or [])
            except Exception:
                _cdis = []
            for _it in _items:
                _mm = re.search(r"netdash-cron-run\.sh\s+([A-Za-z0-9_.-]+)", _it.get("line") or "")
                _it["name"] = _mm.group(1) if _mm else ""
                if not _it["name"]:
                    _fn = _it.get("file") or ""
                    if _fn.startswith("netdash-") and _fn != "netdash-cron":
                        _it["name"] = _fn
            for _it in _items:
                if _it.get("name"):
                    _it["raw"] = False
            # 同名任务只显示一条（*/5 与 @reboot 两条合并展示），系统任务置后
            _seen = {}
            _named = []
            _sysitems = []
            for _it in _items:
                _nmx = _it.get("name") or ""
                if _nmx:
                    if _nmx in _seen:
                        continue
                    _seen[_nmx] = 1
                    _named.append(_it)
                else:
                    _sysitems.append(_it)
            _items = _named + _sysitems
            body = json.dumps({"items": _items, "timers": _timers[:20],
                               "state": _state, "disabled": _cdis}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/cron_log"):
            import urllib.parse as _up2
            _q2 = _up2.parse_qs(_up2.urlparse(self.path).query)
            _nm2 = (_q2.get("name") or [""])[0]
            _txt2 = ""
            if _nm2 and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", _nm2):
                try:
                    with open("/var/log/netdash-cron/%s.log" % _nm2, "r", encoding="utf-8", errors="replace") as _lf2:
                        _txt2 = "".join(_lf2.readlines()[-80:])
                except Exception:
                    _txt2 = ""
            body = json.dumps({"name": _nm2, "log": _txt2}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/daily"):
            body = json.dumps({"daily": _load_daily()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/apitoken"):
            _tk = _load_apitoken()
            body = json.dumps({"token": _tk.get("token", ""), "ts": _tk.get("ts", 0)},
                              ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/dhcp_options"):
            body = json.dumps({"options": _kea_options()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/kea_history"):
            _items = []
            try:
                import glob as _gl2
                for _p in sorted(_gl2.glob(_KEA_HIST_DIR + "/kea-dhcp4.conf.*"), reverse=True):
                    _b = os.path.basename(_p)
                    _parts = _b.split(".")
                    _ts = _parts[2] if len(_parts) > 3 else ""
                    _tag = _parts[3] if len(_parts) > 4 else (_parts[-1] if len(_parts) > 2 else "")
                    _items.append({"name": _b, "ts": _ts, "tag": _tag,
                                   "size": (os.path.getsize(_p) if os.path.exists(_p) else 0)})
            except Exception:
                pass
            body = json.dumps({"items": _items[:30]}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/updates"):
            if "refresh=1" in self.path:
                try:
                    _check_updates()
                except Exception:
                    pass
            body = json.dumps(_updates, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/services/refresh"):
            try:
                _sres, _sts = _probe_services()
                body = json.dumps({"ok": True, "ts": _sts, "list": _sres}, ensure_ascii=False).encode("utf-8")
            except Exception as _e:
                body = json.dumps({"ok": False, "msg": str(_e)[:160]}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/blacklist"):
            _bl = _load_blacklist()
            _lst = []
            _nowb = time.time()
            for _m, _v in _bl.items():
                _exp = _bl_expiry(_v)
                _lst.append({"mac": _m,
                             "exp": int(_exp) if _exp else 0,
                             "remain_min": int((_exp - _nowb) / 60) if _exp else -1})
            _lst.sort(key=lambda x: (x["exp"] or 9e18))
            body = json.dumps({"list": _lst}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/alert_cfg"):
            body = json.dumps({"cfg": _alerts_cfg()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/backup"):
            if getattr(self, "_auth_via", "") == "token":
                body = b'{"ok":false,"msg":"API Token \u53ea\u8bfb\uff0c\u4e0d\u5141\u8bb8\u4e0b\u8f7d\u5907\u4efd"}'
                self.send_response(403)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            import io as _io, tarfile as _tf, time as _t
            _buf = _io.BytesIO()
            with _tf.open(fileobj=_buf, mode="w:gz") as _tar:
                for _fp, _arc in (("/etc/dhcp/dhcpd.conf", "dhcpd.conf"),
                                  ("/etc/netdash/devices.json", "devices.json"),
                                  ("/etc/netdash/blacklist.json", "blacklist.json"),
                                  ("/etc/netdash/known_macs.json", "known_macs.json"),
                                  ("/etc/netdash/alerts.json", "alerts.json"),
                                  ("/etc/kea/kea-dhcp4.conf", "kea-dhcp4.conf"),
                                  ("/var/lib/kea/kea-leases4.csv", "kea-leases4.csv"),
                                  ("/etc/netdash/new_notified.json", "new_notified.json"),
                                  ("/etc/netdash/ipconf_notified.json", "ipconf_notified.json")):
                    try:
                        _tar.add(_fp, arcname=_arc)
                    except Exception:
                        pass
            body = _buf.getvalue()
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Disposition",
                             "attachment; filename=netdash-backup-%s.tar.gz" % time.strftime("%Y%m%d-%H%M%S"))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/logs"):
            import urllib.parse as _up2
            _qs = _up2.urlparse(self.path).query
            _src = (_up2.parse_qs(_qs).get("src", ["honk"])[0] or "honk")
            _srcmap = {"honk": "honk", "netdash": "netdash", "dhcp": _dhcp_service(),
                       "pppoe": "pppoe", "fw": "ipv4-firewall", "radvd": "radvd"}
            _lines = []
            try:
                if _src == "netwatch":
                    with open("/var/log/net-watch.log", "r", encoding="utf-8", errors="replace") as _f:
                        _lines = [l.rstrip() for l in _f.readlines()[-80:]]
                elif _src == "mss":
                    with open("/var/log/netdash-mss.log", "r", encoding="utf-8", errors="replace") as _f:
                        _lines = [l.rstrip() for l in _f.readlines()[-80:]]
                else:
                    _u = _srcmap.get(_src, "honk")
                    _o = run("journalctl -u %s --no-pager -n 80 -o short-iso 2>/dev/null" % _u, 8)
                    _lines = [l for l in (_o or "").splitlines()][-80:]
            except Exception as _e:
                _lines = ["读取失败: " + str(_e)[:80]]
            body = json.dumps({"src": _src, "lines": _lines}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/cpu_mem_hist"):
            try:
                _cm = list(_cm_hist)
            except Exception:
                _cm = []
            body = json.dumps({"points": _cm}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/history"):
            try:
                _hh = _load_history()
            except Exception:
                _hh = []
            body = json.dumps({"points": _hh}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/dhcp_fp"):
            with _dhcp_fp_lock:
                _items = sorted(_dhcp_fp.items(), key=lambda kv: kv[1].get("ts") or 0, reverse=True)
            body = json.dumps({"items": [v for k, v in _items[:200]],
                               "count": len(_items)}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/fp_follow"):
            _st = _fp_follow_load()
            body = json.dumps({"enabled": bool(_st.get("enabled")),
                               "moves": _st.get("moves") or []},
                              ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/flows"):
            body = json.dumps(_netflow_top(), ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/whitelist"):
            body = json.dumps(_wl_status(), ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/dnslog"):
            _q = parse_qs(urlparse(self.path).query)
            _h = (_q.get("hours") or ["24"])[0]
            _c = (_q.get("client") or [""])[0]
            _d = (_q.get("device") or [""])[0]
            body = json.dumps(_dnslog_api(_h, _c, _d), ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/flowdev"):
            _q = parse_qs(urlparse(self.path).query)
            _c = (_q.get("client") or [""])[0]
            _d = (_q.get("device") or [""])[0]
            body = json.dumps(_flowdev_api(_c, _d), ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/events"):
            _nw = []
            try:
                with open("/var/log/net-watch.log", "r", encoding="utf-8", errors="replace") as _f:
                    _nw = [l.rstrip() for l in _f.readlines()[-40:]]
            except Exception:
                _nw = []
            body = json.dumps({"netwatch": _nw, "actions": get_action_log()[-30:],
                               "timeline": _read_events(60)},
                              ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/dhcp_check"):
            try:
                _iss = _dhcp_check()
            except Exception as _e:
                _iss = ["检查失败: " + str(_e)[:80]]
            body = json.dumps({"ok": not _iss, "issues": _iss}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/arp_binds"):
            _ab = []
            try:
                _dj = json.load(open("/etc/netdash/devices.json"))
                for _aip, _av in _dj.items():
                    if _av.get("arp_bind"):
                        _ab.append({"ip": _aip, "mac": _av.get("mac") or "",
                                    "name": _av.get("name") or "-"})
            except Exception:
                pass
            body = json.dumps({"binds": _ab}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/dhcp_logs"):
            # DHCP 日志（最近 50 条）
            try:
                import subprocess
                r = subprocess.run(["journalctl", "-u", _dhcp_service(), "--no-pager", "-n", "50", "--output=short"],
                                   capture_output=True, text=True, timeout=5)
                logs = r.stdout.strip().splitlines()
            except Exception:
                logs = []
            body = json.dumps({"logs": logs}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/jitter"):
            # 按需抖动检测（ping 5 次，算 RTT 方差）
            import urllib.parse as _up
            qs = _up.urlparse(self.path).query
            ip = _up.parse_qs(qs).get("ip", [""])[0]
            result = {"ok": False, "ip": ip}
            if ip and ip.startswith("192.168.1."):
                try:
                    import subprocess as _sp
                    rtts = []
                    for _ in range(5):
                        r = _sp.run(["ping", "-c", "1", "-W", "1", ip],
                                           capture_output=True, text=True, timeout=3)
                        m = __import__("re").search(r"time=([\d.]+)", r.stdout)
                        if m:
                            rtts.append(float(m.group(1)))
                        time.sleep(0.1)
                    if rtts:
                        avg = sum(rtts) / len(rtts)
                        var = sum((x - avg) ** 2 for x in rtts) / len(rtts)
                        jitter = var ** 0.5
                        result = {"ok": True, "ip": ip, "count": len(rtts),
                                  "avg_ms": round(avg, 1), "jitter_ms": round(jitter, 1),
                                  "min_ms": round(min(rtts), 1), "max_ms": round(max(rtts), 1),
                                  "loss": 5 - len(rtts)}
                    else:
                        result = {"ok": True, "ip": ip, "count": 0, "avg_ms": 0,
                                  "jitter_ms": 0, "min_ms": 0, "max_ms": 0, "loss": 5}
                except Exception as e:
                    result = {"ok": False, "ip": ip, "msg": str(e)[:80]}
            body = json.dumps(result, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/lease_events_recent"):
            try:
                import urllib.parse as _up_lr
                _lqs = _up_lr.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                _llim = max(1, min(30, int((_lqs.get("limit") or ["8"])[0] or 8)))
            except Exception:
                _llim = 8
            with _LEASE_COND:
                _lrev = list(_LEASE_EVENTS)[-_llim:]
                _lseq = _LEASE_SEQ
            body = json.dumps({"seq": _lseq, "events": _lrev}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/lease_events"):
            try:
                import urllib.parse as _up_le
                _qs = _up_le.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                _since = int((_qs.get("since") or ["0"])[0] or 0)
                _timeout = float((_qs.get("timeout") or ["25"])[0] or 25)
            except Exception:
                _since, _timeout = 0, 25.0
            _lev, _lseq = _lease_events_wait(_since, _timeout)
            body = json.dumps({"seq": _lseq, "events": _lev}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/ha"):
            # ── Home Assistant 专用扁平接口（2026-12-10）──
            try:
                with _lock:
                    _d = dict(_data)
                    _ex = dict(_extras)
                    _rt = dict(_routing)
            except Exception:
                _d, _ex, _rt = {}, {}, {}
            def _f(v, dec=2, dflt=0):
                try:
                    return round(float(v), dec)
                except Exception:
                    return dflt
            def _i(v, dflt=0):
                try:
                    return int(v)
                except Exception:
                    return dflt
            _rx = _f(_d.get("rx_bps"))
            _tx = _f(_d.get("tx_bps"))
            _devs = _d.get("devices") or []
            _online = sum(1 for x in _devs if x.get("online"))
            _ct = _i(_d.get("conntrack"))
            _ctm = _i(_d.get("conntrack_max"))
            _svc = {s.get("name"): (s.get("state") == "active") for s in (_d.get("services") or [])}
            _cron_failed = 0
            _cron_total = 0
            try:
                with open("/var/lib/netdash-cron.json", "r", encoding="utf-8") as _cf:
                    _cd = json.load(_cf) or {}
                _cron_total = len(_cd)
                for _v2 in _cd.values():
                    try:
                        if int(_v2.get("rc") or 0) != 0:
                            _cron_failed += 1
                    except Exception:
                        pass
            except Exception:
                pass
            _ppp = _d.get("ppp_ip") or ""
            _mss_ok = bool(_ex.get("mss_rule_ok")) and not (_ex.get("mss_alert") or "")
            _lat_v6 = _f(_ex.get("lat_v6"), 1, -1)
            _ipv6_ok = bool(_ex.get("ipv6_ens17") or _ex.get("ipv6_ppp0")) and _lat_v6 >= 0
            _honk_ok = bool(_svc.get("honk"))
            _ntp_ok = bool(_ex.get("ntp_ok"))
            _dhcp_ok = (_d.get("dhcp_active") == "active")
            _warn = 0
            for _okx in (_mss_ok, _ipv6_ok, _honk_ok, _ntp_ok, _dhcp_ok, bool(_ppp),
                         (_f(_ex.get("lat_gw"), 1, -1) >= 0)):
                if not _okx:
                    _warn += 1
            _dnscn = _f(_ex.get("dns_cn"), 0, -1)
            _dnsfr = _f(_ex.get("dns_foreign"), 0, -1)
            _mss_hits = _ex.get("mss_hits")
            _mss_syn = _ex.get("mss_syn_total")
            _out = {
                "ts": int(time.time()),
                "status": "ok" if _warn == 0 else ("warn" if _warn <= 2 else "bad"),
                "warn_count": _warn,
                "pppoe_ip": _ppp,
                "pppoe_up": 1 if _ppp else 0,
                "rx_mbps": _f(_rx * 8 / 1e6),
                "tx_mbps": _f(_tx * 8 / 1e6),
                "peak_rx_mbps": _f(_i(_d.get("peak_rx")) * 8 / 1e6),
                "peak_tx_mbps": _f(_i(_d.get("peak_tx")) * 8 / 1e6),
                "rx_total_gb": _f(_i(_d.get("rx_total")) / 1073741824.0),
                "tx_total_gb": _f(_i(_d.get("tx_total")) / 1073741824.0),
                "today_rx_gb": _f(_i(_d.get("today_rx")) / 1073741824.0),
                "today_tx_gb": _f(_i(_d.get("today_tx")) / 1073741824.0),
                "rx_pps": _i(_d.get("rx_pps")),
                "tx_pps": _i(_d.get("tx_pps")),
                "cpu_pct": _f(_d.get("cpu_total"), 1),
                "mem_pct": _f(_d.get("mem_pct"), 1),
                "mem_used_mb": _i(_d.get("mem_used")),
                "mem_total_mb": _i(_d.get("mem_total")),
                "swap_used_mb": _i(_d.get("swap_used")),
                "disk_pct": _i(_ex.get("disk_pct")),
                "lat_gw_ms": _f(_ex.get("lat_gw"), 1, -1),
                "lat_dns_ms": _f(_ex.get("lat_dns"), 1, -1),
                "lat_v6_ms": _lat_v6,
                "jitter_ms": _f(_ex.get("jitter"), 3),
                "loss_pct": _f(_ex.get("loss"), 1),
                "dns_cn_ms": _dnscn,
                "dns_foreign_ms": _dnsfr,
                "dns_cn_fail": _i(_ex.get("dns_cn_fail")),
                "dns_foreign_fail": _i(_ex.get("dns_foreign_fail")),
                "tcp_estab": _i(_ex.get("tcp_estab")),
                "tcp_tw": _i(_ex.get("tcp_tw")),
                "tcp_orphan": _i(_ex.get("tcp_orphan")),
                "conntrack": _ct,
                "conntrack_max": _ctm,
                "conntrack_pct": _f(_ct * 100.0 / _ctm, 1) if _ctm else 0,
                "conn_proxy": _i(_d.get("conn_proxy")),
                "conn_direct": _i(_d.get("conn_direct")),
                "honk_conns": _i(_d.get("honk_conns")),
                "honk_nodes": _i(_d.get("honk_nodes")),
                "dhcp_leases": _i(_d.get("dhcp_count")),
                "dhcp_static": _i(_d.get("dhcp_static")),
                "dhcp_used": _i(_d.get("dhcp_used")),
                "dhcp_pool": _i(_d.get("dhcp_pool")),
                "dhcp_pct": _f(_d.get("dhcp_pct"), 1),
                "dhcp_active": 1 if _dhcp_ok else 0,
                "online_devices": int(_online),
                "total_devices": int(len(_devs)),
                "mss_ok": 1 if _mss_ok else 0,
                "mss_miss": _i(_ex.get("mss_miss")),
                "mss_hits": _i(_mss_hits, -1) if _mss_hits is not None else -1,
                "mss_syn": _i(_mss_syn, -1) if _mss_syn is not None else -1,
                "mss_mtu": _i(_ex.get("mss_ppp0_mtu")),
                "ntp_ok": 1 if _ntp_ok else 0,
                "ipv6_ok": 1 if _ipv6_ok else 0,
                "honk_active": 1 if _honk_ok else 0,
                "exit_cn": _rt.get("exit_cn") or "",
                "exit_foreign": _rt.get("exit_foreign") or "",
                "devices": [{
                    "name": _dv.get("name") or "",
                    "ip": _dv.get("ip") or "",
                    "mac": (_dv.get("mac") or "").lower(),
                    "online": 1 if _dv.get("online") else 0,
                    "online_state": _dv.get("online_state") or ("online" if _dv.get("online") else "offline"),
                    "link": _dv.get("link") or "",
                    "vendor": _dv.get("vendor") or "",
                    "type": _dv.get("type") or "",
                    "online_src": _dv.get("online_src") or "",
                    "is_self": 1 if _dv.get("is_self") else 0,
                    "last_offline": _dv.get("last_offline") or 0,
                } for _dv in _devs],
                "device_count": len(_devs),
                "cron_total": _cron_total,
                "cron_failed": _cron_failed,
            }
            body = json.dumps(_out, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/firewall_ports"):
            body = json.dumps({"ok": True, "managed": _fw_load(),
                               "open": _fw_query()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/portforwards"):
            body = json.dumps({"ok": True, "wan_ip": (_data.get("ppp_ip") or ""),
                               "rules": _pf_load()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/policy"):
            try:
                import urllib.parse as _up
                _qs = _up.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                _ip = (_qs.get("ip") or [""])[0]
            except Exception:
                _ip = ""
            _p = _policy_load().get(_ip) or {}
            _out = _policy_defaults()
            _out.update(_p)
            body = json.dumps({"ok": True, "ip": _ip, "policy": _out},
                              ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/healthcheck"):
            body = json.dumps(_build_healthcheck(), ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/data"):
            with _lock:
                d = dict(_data)
            body = json.dumps(d, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/pppoe"):
            # 返回当前 PPPoE 账号密码（私人内网，页面加载时填充输入框）
            account = password = ""
            try:
                with open("/etc/ppp/peers/pppoe", "r") as f:
                    for ln in f:
                        s = ln.strip()
                        if s.startswith("user "):
                            account = s[5:].strip().strip('"')
                        elif s.startswith("password "):
                            password = s[9:].strip().strip('"')
            except Exception:
                pass
            body = json.dumps({"account": account, "password": password},
                              ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        elif self.path.startswith("/api/actions"):
            body = json.dumps({"log": get_action_log()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/logo.png"):
            try:
                with open("/usr/local/share/netdash/logo.png", "rb") as _lf:
                    _lb = _lf.read()
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(_lb)))
                self.send_header("Cache-Control", "public, max-age=86400")
                self.end_headers()
                self.wfile.write(_lb)
            except Exception:
                self.send_response(404)
                self.end_headers()
        elif self.path.startswith("/doc"):
            html = DOC_HTML.replace("__CONTENT__", render_doc())
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        try:
            with open("/var/log/netdash-access.log", "a", encoding="utf-8") as _alf:
                _alf.write("%s %s %s %s\n" % (
                    time.strftime("%Y-%m-%d %H:%M:%S"),
                    (self.client_address[0] if self.client_address else "-"),
                    (self.headers.get("User-Agent") or "-")[:70],
                    self.path))
        except Exception:
            pass
        # Kea run_script hook 只允许从本机 POST 进来，不需要面板 token
        if self.path.startswith("/api/kea_event"):
            _src = (self.client_address[0] if self.client_address else "")
            if _src not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                self.send_response(403)
                self.end_headers()
                return
            try:
                _ln = int(self.headers.get("Content-Length") or 0)
                _raw = self.rfile.read(_ln) if _ln else b"{}"
                _ev = json.loads(_raw.decode("utf-8", "replace"))
                _saved = _lease_event_push(_ev)
                body = json.dumps({"ok": bool(_saved), "seq": (_saved or {}).get("seq")},
                                  ensure_ascii=False).encode("utf-8")
            except Exception as _e:
                body = json.dumps({"ok": False, "msg": str(_e)[:120]},
                                  ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if not self._require_auth():
            return
        if getattr(self, "_auth_via", "") == "token":
            body = json.dumps({"ok": False, "msg": "API Token 只读，不能执行写操作"},
                              ensure_ascii=False).encode("utf-8")
            self.send_response(403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/login"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                import urllib.parse as _up3
                form = _up3.parse_qs(raw.decode("utf-8", "replace"))
                _u = (form.get("user", [""])[0] or "").strip()
                _p = form.get("pass", [""])[0] or ""
                creds = {}
                try:
                    with open("/etc/netdash/auth.json", "r", encoding="utf-8") as _f:
                        creds = json.load(_f)
                except Exception:
                    creds = {}
                if _u and _p and _u == creds.get("user") and _p == creds.get("pass"):
                    _sid = _session_new()
                    self.send_response(302)
                    self.send_header("Set-Cookie", "ndsid=%s; Path=/; HttpOnly; Max-Age=86400" % _sid)
                    self.send_header("Location", "/")
                    self.end_headers()
                else:
                    self.send_response(302)
                    self.send_header("Location", "/login?err=1")
                    self.end_headers()
                return
            except Exception:
                self.send_response(302)
                self.send_header("Location", "/login?err=1")
                self.end_headers()
                return
        if self.path.startswith("/api/fp_follow"):
            try:
                _fl = int(self.headers.get("Content-Length") or 0)
                _fr = self.rfile.read(_fl) if _fl else b"{}"
                _freq = json.loads((_fr or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                _freq = {}
            _st = _fp_follow_load()
            if "enabled" in _freq:
                _st["enabled"] = bool(_freq.get("enabled"))
            _fp_follow_save(_st)
            body = json.dumps({"ok": True, "enabled": bool(_st.get("enabled")),
                               "msg": "指纹跟随已" + ("开启" if _st.get("enabled") else "关闭")},
                              ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/events_clear"):
            _ok = True
            _msg = ""
            try:
                import shutil as _sh
                if os.path.exists(_EVENT_FILE):
                    _bak = _EVENT_FILE + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
                    _sh.copy2(_EVENT_FILE, _bak)
                    _msg = "已备份到 " + os.path.basename(_bak)
                with open(_EVENT_FILE, "w", encoding="utf-8") as _f:
                    _f.write("")
                _msg = ("事件日志已清空；" + _msg).strip("；")
            except Exception as _e:
                _ok = False
                _msg = "清理失败: " + str(_e)[:100]
            body = json.dumps({"ok": _ok, "msg": _msg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/dhcp_options"):
            try:
                _oln = int(self.headers.get("Content-Length") or 0)
                _oraw = self.rfile.read(_oln) if _oln else b"{}"
                _oreq = json.loads((_oraw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                _oreq = {}
            _ook, _omsg = _kea_set_options(_oreq)
            body = json.dumps({"ok": _ook, "msg": _omsg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/whitelist"):
            try:
                _wln = int(self.headers.get("Content-Length") or 0)
                _wlr = self.rfile.read(_wln) if _wln else b"{}"
                _wlq = json.loads((_wlr or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                _wlq = {}
            _wok, _wmsg = _wl_action(_wlq)
            body = json.dumps({"ok": _wok, "msg": _wmsg, "status": _wl_status()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/cron_toggle"):
            try:
                _len3 = int(self.headers.get("Content-Length") or 0)
                _raw3 = self.rfile.read(_len3) if _len3 else b"{}"
                _req3 = json.loads((_raw3 or b"{}").decode("utf-8", "replace") or "{}")
                _nm3 = (_req3.get("name") or "").strip()
                _id3 = (_req3.get("id") or "").strip()
                _dis3 = bool(_req3.get("disabled"))
                if _id3.startswith("raw:"):
                    _ok3, _msg3 = _toggle_raw_cron(_id3, _dis3)
                    body = json.dumps({"ok": _ok3, "msg": _msg3}, ensure_ascii=False).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                _ok3 = bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", _nm3 or ""))
                _lst3 = []
                try:
                    with open("/etc/netdash/cron-disabled.json", "r", encoding="utf-8") as _df3:
                        _dd3 = json.load(_df3)
                        _lst3 = _dd3 if isinstance(_dd3, list) else (_dd3.get("disabled") or [])
                except Exception:
                    _lst3 = []
                if _ok3:
                    _lst3 = [x for x in _lst3 if x != _nm3]
                    if _dis3:
                        _lst3.append(_nm3)
                    try:
                        with open("/etc/netdash/cron-disabled.json", "w", encoding="utf-8") as _df3:
                            json.dump(_lst3, _df3, ensure_ascii=False, indent=1)
                    except Exception:
                        _ok3 = False
                body = json.dumps({"ok": _ok3, "disabled": _lst3}, ensure_ascii=False).encode()
            except Exception as _e3:
                body = json.dumps({"ok": False, "msg": str(_e3)}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/force_renew"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                req = json.loads((raw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                req = {}
            _ip = (req.get("ip") or "").strip()
            _ok, _msg = False, "IP 无效"
            if _ip.startswith("192.168.1."):
                try:
                    _r = subprocess.run(["/usr/local/bin/dhcp-force-renew.sh", _ip],
                                        capture_output=True, text=True, timeout=40)
                    _ok = _r.returncode == 0
                    _msg = (_r.stdout or _r.stderr or "")[:200].strip() or ("已强制续租 " + _ip)
                except Exception as _e:
                    _ok, _msg = False, str(_e)[:120]
            body = json.dumps({"ok": _ok, "msg": _msg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/apitoken"):
            _new = {"token": __import__("secrets").token_hex(20), "ts": int(time.time())}
            _save_apitoken(_new)
            body = json.dumps({"ok": True, "token": _new["token"]}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/restore"):
            _msg = ""
            try:
                import io as _io2, tarfile as _tf2
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                _map = {"dhcpd.conf": "/etc/dhcp/dhcpd.conf",
                        "kea-dhcp4.conf": "/etc/kea/kea-dhcp4.conf",
                        "kea-leases4.csv": "/var/lib/kea/kea-leases4.csv",
                        "devices.json": "/etc/netdash/devices.json",
                        "blacklist.json": "/etc/netdash/blacklist.json",
                        "known_macs.json": "/etc/netdash/known_macs.json",
                        "alerts.json": "/etc/netdash/alerts.json",
                        "auth.json": "/etc/netdash/auth.json",
                        "apitoken.json": "/etc/netdash/apitoken.json",
                        "ikuai.json": "/etc/netdash/ikuai.json",
                        "new_notified.json": "/etc/netdash/new_notified.json",
                        "ipconf_notified.json": "/etc/netdash/ipconf_notified.json"}
                _restored = []
                if length > 0 and raw:
                    with _tf2.open(fileobj=_io2.BytesIO(raw), mode="r:gz") as _tar:
                        for _m in _tar.getmembers():
                            _name = _m.name.split("/")[-1]
                            if _name in _map and _m.isfile():
                                _dst = _map[_name]
                                try:
                                    import shutil as _sh
                                    _sh.copy2(_dst, _dst + ".bak-restore-" + time.strftime("%Y%m%d%H%M%S"))
                                except Exception:
                                    pass
                                _src = _tar.extractfile(_m)
                                if _src is not None:
                                    with open(_dst, "wb") as _w:
                                        _w.write(_src.read())
                                    _restored.append(_name)
                if _restored:
                    for _pf in ("/etc/netdash/ikuai.json", "/etc/netdash/apitoken.json"):
                        try:
                            os.chmod(_pf, 0o600)
                        except Exception:
                            pass
                    try:
                        _dhcp_restart()
                    except Exception:
                        pass
                    _msg = "已恢复: " + ", ".join(_restored)
                    body_json = {"ok": True, "msg": _msg}
                else:
                    body_json = {"ok": False, "msg": "备份包中没有可恢复文件"}
            except Exception as e:
                body_json = {"ok": False, "msg": "恢复失败: " + str(e)[:120]}
            body = json.dumps(body_json, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/alert_test"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
            except Exception:
                pass
            _okt = _wecom_send(
                "[面板告警] 测试通知\n这是一条来自 netdash 的微信告警测试。\n时间: %s" % time.strftime("%Y-%m-%d %H:%M:%S"),
                force=True)
            body = json.dumps({"ok": bool(_okt),
                               "msg": ("测试通知已发送，请查看微信" if _okt else "发送失败，请检查微信 Webhook Key / 网络")},
                              ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/alert_cfg"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                req = json.loads((raw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                req = {}
            cfg = _save_alerts_cfg(req)
            body = json.dumps({"ok": True, "cfg": cfg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/wol"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                req = json.loads((raw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                req = {}
            _ok, _msg = _send_wol(req.get("mac") or "")
            body = json.dumps({"ok": _ok, "msg": _msg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/counters_reset"):
            try:
                _cd4 = _load_counters()
                _cd4["base"] = dict(_cd4.get("raw") or {})
                _save_counters(_cd4)
                body = json.dumps({"ok": True, "msg": "计数器已清零（MSS / 放行连接）"}, ensure_ascii=False).encode()
            except Exception as _e:
                body = json.dumps({"ok": False, "msg": str(_e)[:100]}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/dhcp"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                req = json.loads((raw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                req = {}
            ok, msg = False, "未知"
            try:
                import subprocess as _spc
                action = (req.get("action") or "").strip()
                _svc = _dhcp_service()
                if action in ("start", "stop", "restart"):
                    r = _spc.run(["systemctl", action, _svc],
                                 capture_output=True, text=True, timeout=30)
                    st = _spc.run(["systemctl", "is-active", _svc],
                                  capture_output=True, text=True, timeout=5).stdout.strip()
                    label = {"start": "启动", "stop": "停止", "restart": "重启"}[action]
                    if r.returncode == 0:
                        ok, msg = True, "已" + label + "（当前：" + st + "）"
                    else:
                        ok, msg = False, label + "失败: " + (r.stderr or r.stdout or "")[:100]
                elif action == "set_lease":
                    hours = float(req.get("hours") or 0)
                    if hours < 0.25 or hours > 720:
                        ok, msg = False, "租期需在 0.25~720 小时之间"
                    else:
                        secs = int(hours * 3600)
                        if _dhcp_backend() == "kea":
                            _raw = open(_KEA_CONF, "r", encoding="utf-8").read()
                            try:
                                _kc = json.loads(_raw)
                                _kc.setdefault("Dhcp4", {})["valid-lifetime"] = secs
                                _kc["Dhcp4"]["max-valid-lifetime"] = secs * 2
                                _kea_write(_kc)
                                _okc, _out = _dhcp_test_conf()
                                if not _okc:
                                    open(_KEA_CONF, "w", encoding="utf-8").write(_raw)
                                    ok, msg = False, "Kea 配置检查失败（已回滚）: " + _out[:120]
                                else:
                                    _dhcp_restart()
                                    ok, msg = True, "租期已改为 %g 小时（最大 %g 小时），Kea 已重启" % (hours, hours * 2)
                            except Exception as _e:
                                open(_KEA_CONF, "w", encoding="utf-8").write(_raw)
                                ok, msg = False, "修改 Kea 配置失败: " + str(_e)[:120]
                        else:
                            conf = _ISC_CONF
                            with open(conf, "r", encoding="utf-8") as _cf:
                                _oldl = _cf.readlines()
                            _newl = []
                            _has_def = _has_max = False
                            for _l in _oldl:
                                _s = _l.strip()
                                if _s.startswith("default-lease-time"):
                                    _newl.append("default-lease-time %d;\n" % secs); _has_def = True
                                elif _s.startswith("max-lease-time"):
                                    _newl.append("max-lease-time %d;\n" % (secs * 2)); _has_max = True
                                else:
                                    _newl.append(_l)
                            if not _has_def:
                                _newl.insert(0, "default-lease-time %d;\n" % secs)
                            if not _has_max:
                                _newl.insert(0, "max-lease-time %d;\n" % (secs * 2))
                            with open(conf, "w", encoding="utf-8") as _cf:
                                _cf.writelines(_newl)
                            if not _dhcp_test_conf()[0]:
                                with open(conf, "w", encoding="utf-8") as _cf:
                                    _cf.writelines(_oldl)
                                ok, msg = False, "配置语法错误（已回滚）"
                            else:
                                _dhcp_restart()
                                ok, msg = True, "租期已改为 %g 小时（最大 %g 小时），DHCP 已重启" % (hours, hours * 2)
                elif action == "set_device_lease":
                    _mac = (req.get("mac") or "").strip().lower()
                    try:
                        _hrs = float(req.get("hours") or 0)
                    except Exception:
                        _hrs = -1
                    if _hrs < 0:
                        ok, msg = False, "租期无效"
                    else:
                        ok, msg = _set_device_lease(_mac, _hrs)
                else:
                    ok, msg = False, "未知操作: " + action
            except Exception as e:
                ok, msg = False, "错误: " + str(e)[:120]
            body = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/kea_history"):
            try:
                _hl = int(self.headers.get("Content-Length") or 0)
                _hr = self.rfile.read(_hl) if _hl else b"{}"
                _hreq = json.loads((_hr or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                _hreq = {}
            _hname = os.path.basename((_hreq.get("restore") or "").strip())
            _hok, _hmsg = False, "文件名无效"
            if _hname and re.match(r"^kea-dhcp4\.conf\.[0-9A-Za-z_.-]+$", _hname):
                _hpath = os.path.join(_KEA_HIST_DIR, _hname)
                if os.path.exists(_hpath):
                    try:
                        _cur = open(_KEA_CONF, "rb").read() if os.path.exists(_KEA_CONF) else b""
                        _kea_backup("pre-restore")
                        with open(_KEA_CONF, "wb") as _hf:
                            _hf.write(open(_hpath, "rb").read())
                        _hokc, _hout = _dhcp_test_conf()
                        if not _hokc:
                            with open(_KEA_CONF, "wb") as _hf:
                                _hf.write(_cur)
                            _hok, _hmsg = False, "回滚配置校验失败，已还原: " + _hout[:100]
                        else:
                            _dhcp_restart()
                            _hok, _hmsg = True, "已回滚到 " + _hname
                    except Exception as _he:
                        _hok, _hmsg = False, "回滚失败: " + str(_he)[:100]
                else:
                    _hmsg = "文件不存在"
            body = json.dumps({"ok": _hok, "msg": _hmsg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/kick"):
            try:
                _ln = int(self.headers.get("Content-Length") or 0)
                _raw = self.rfile.read(_ln) if _ln else b"{}"
                _req = json.loads((_raw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                _req = {}
            _ip = (_req.get("ip") or "").strip()
            _v6 = (_req.get("ipv6") or "").strip()
            try:
                _sec = int(_req.get("seconds") or 120)
            except Exception:
                _sec = 120
            if not re.match(r"^192\.168\.31\.\d{1,3}$", _ip):
                _okx, _msgx = False, "IP 无效"
            else:
                _okx, _msgx = _kick_device(_ip, _v6, _sec)
                if _okx:
                    _log_event("踢下线", "踢下线 %s（%d 秒）" % (_ip, _sec), ip=_ip)
            body = json.dumps({"ok": _okx, "msg": _msgx}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/blacklist"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                req = json.loads((raw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                req = {}
            ok, msg = False, "未知"
            try:
                mac = (req.get("mac") or "").strip().lower()
                action = (req.get("action") or "").strip()
                if not mac or ":" not in mac:
                    ok, msg = False, "MAC 无效"
                else:
                    bl = _load_blacklist()
                    if action == "add":
                        _mins = int(req.get("minutes") or 0)
                        bl[mac] = {"ts": int(time.time()),
                                   "exp": (int(time.time()) + _mins * 60) if _mins > 0 else 0}
                        _save_blacklist(bl)
                        _bip = (req.get("ip") or "").strip()
                        if _bip.startswith("192.168.1."):
                            try:
                                _kea_ctrl({"command": "lease4-del", "arguments": {"ip-address": _bip}})
                            except Exception:
                                pass
                            try:
                                subprocess.run(["ip", "neigh", "del", _bip, "dev", "ens17"],
                                               capture_output=True, timeout=3)
                            except Exception:
                                pass
                        _ok2, _msg2 = _sync_blacklist_to_isc()
                        _apok, _apmsg = _ikuai_wl_block(mac)
                        _log_event("封禁", "封禁 %s（%s）" % (mac, (_apmsg if _apok else "仅网关侧")),
                                   ip=_bip, mac=mac)
                        ok, msg = True, "已封禁 " + mac + "（立即断网 + " + _msg2 + "；" + _apmsg + "）"
                    elif action == "clear":
                        _save_blacklist({})
                        _ok2, _msg2 = _sync_blacklist_to_isc()
                        ok, msg = True, "已清空黑名单（" + _msg2 + "）"
                    elif action == "remove":
                        bl.pop(mac, None)
                        _save_blacklist(bl)
                        _ok2, _msg2 = _sync_blacklist_to_isc()
                        _apok2, _apmsg2 = _ikuai_wl_unblock(mac)
                        _log_event("解除封禁", "解除封禁 %s" % mac, mac=mac)
                        ok, msg = True, "已解除 " + mac + "（" + _msg2 + "；" + _apmsg2 + "）"
                    else:
                        ok, msg = False, "action 无效"
            except Exception as e:
                ok, msg = False, "内部错误: " + str(e)[:120]
            body = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/device_update"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                req = json.loads((raw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                req = {}
            ok, msg = False, "未知"
            try:
                ip = (req.get("ip") or "").strip()
                if not ip or not ip.startswith("192.168.1."):
                    ok, msg = False, "IP 无效"
                else:
                    try:
                        os.makedirs("/etc/netdash", exist_ok=True)
                    except Exception:
                        pass
                    d = {}
                    try:
                        _raw = rd("/etc/netdash/devices.json", "")
                        if _raw.strip():
                            _j = json.loads(_raw)
                            if isinstance(_j, dict):
                                d = _j
                    except Exception:
                        d = {}
                    entry = d.get(ip) or {}
                    if not isinstance(entry, dict):
                        entry = {}
                    if "name" in req:
                        entry["name"] = str(req["name"])[:40]
                    if "type" in req:
                        entry["type"] = str(req["type"])[:10]
                    if "note" in req:
                        entry["note"] = str(req["note"])[:60]
                    if "star" in req:
                        entry["star"] = bool(req["star"])
                    if "arp_bind" in req:
                        entry["arp_bind"] = bool(req["arp_bind"])
                    _m0 = (req.get("mac") or "").strip().lower()
                    if _m0 and _m0 != "-":
                        entry["mac"] = _m0
                    d[ip] = entry
                    with open("/etc/netdash/devices.json", "w", encoding="utf-8") as _f:
                        json.dump(d, _f, ensure_ascii=False, indent=1)
                    ok, msg = True, "已保存 " + ip
                    # ── ARP 绑定：静态 ARP（真生效）──
                    _arp_bind = req.get("arp_bind")
                    _mac2 = (req.get("mac") or "").strip().lower()
                    if _mac2 and _mac2 != "-":
                        try:
                            if _arp_bind:
                                subprocess.run(["ip", "neigh", "replace", ip, "lladdr", _mac2, "dev", "ens17", "nud", "permanent"], timeout=5)
                                msg += " + ARP静态"
                            else:
                                subprocess.run(["ip", "neigh", "del", ip, "dev", "ens17"], timeout=5)
                        except Exception:
                            pass
                    # ── 固定/动态切换（Kea 写 reservations / isc 写 host 行）──
                    _mac = (req.get("mac") or "").strip().lower()
                    _new_type = (req.get("type") or "").strip()
                    if _mac and _new_type in ("固定", "静态", "动态"):
                        ok, msg = _set_dhcp_fixed(_mac, _new_type, ip)
            except Exception as e:
                ok, msg = False, "内部错误: " + str(e)[:120]
            body = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/firewall_port_save") or self.path.startswith("/api/firewall_port_delete"):
            try:
                _ln = int(self.headers.get("Content-Length") or 0)
                _raw = self.rfile.read(_ln) if _ln else b"{}"
                _req = json.loads((_raw or b"{}").decode("utf-8", "replace") or "{}")
                _rules = _fw_load()
                if self.path.startswith("/api/firewall_port_delete"):
                    _id = str(_req.get("id") or "")
                    _rules = [r for r in _rules if str(r.get("id") or "") != _id]
                else:
                    _id = str(_req.get("id") or "")
                    _proto = (_req.get("proto") or "tcp").lower()
                    _port = int(_req.get("port") or 0)
                    _source = str(_req.get("source") or "lan").strip().lower()
                    _action = str(_req.get("action") or "allow").strip().lower()
                    if _action not in ("allow", "deny"):
                        raise ValueError("动作必须是 allow/deny")
                    if _proto not in ("tcp", "udp", "tcpudp"):
                        raise ValueError("协议必须是 tcp/udp/tcpudp")
                    if not (1 <= _port <= 65535):
                        raise ValueError("端口必须 1-65535")
                    if _source not in ("lan", "any") and not (_source.count(".") == 3):
                        raise ValueError("来源必须是 lan/any/IP")
                    _item = {"id": _id or str(int(time.time() * 1000)),
                             "name": str(_req.get("name") or "")[:64],
                             "proto": _proto, "port": _port,
                             "source": _source,
                             "action": _action,
                             "enabled": bool(_req.get("enabled", True))}
                    _rules = [r for r in _rules if str(r.get("id") or "") != _item["id"]]
                    _rules.append(_item)
                if len(_rules) > 100:
                    raise ValueError("规则过多（最多 100 条）")
                if not _fw_save(_rules):
                    raise ValueError("保存失败")
                _fw_apply(force=True)
                _ok, _msg = True, "防火墙端口已保存并下发"
            except Exception as _e:
                _ok, _msg = False, "防火墙端口保存失败: " + str(_e)[:120]
            body = json.dumps({"ok": _ok, "msg": _msg, "managed": _fw_load()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/portforward_save") or self.path.startswith("/api/portforward_delete"):
            try:
                _ln = int(self.headers.get("Content-Length") or 0)
                _raw = self.rfile.read(_ln) if _ln else b"{}"
                _req = json.loads((_raw or b"{}").decode("utf-8", "replace") or "{}")
                _rules = _pf_load()
                if self.path.startswith("/api/portforward_delete"):
                    _id = str(_req.get("id") or "")
                    _rules = [r for r in _rules if str(r.get("id") or "") != _id]
                else:
                    _id = str(_req.get("id") or "")
                    _proto = (_req.get("proto") or "tcp").lower()
                    _ext = int(_req.get("ext") or 0)
                    _intp = int(_req.get("int") or 0)
                    _ip = str(_req.get("ip") or "").strip()
                    if _proto not in ("tcp", "udp", "tcpudp"):
                        raise ValueError("协议必须 tcp/udp/tcpudp")
                    if not (1 <= _ext <= 65535 and 1 <= _intp <= 65535):
                        raise ValueError("端口范围 1-65535")
                    if not _ip.startswith("192.168.1."):
                        raise ValueError("内网 IP 必须是 192.168.1.x")
                    _item = {"id": _id or str(int(time.time() * 1000)),
                             "name": str(_req.get("name") or "")[:64],
                             "proto": _proto, "ext": _ext, "ip": _ip,
                             "int": _intp, "enabled": bool(_req.get("enabled", True)),
                             "scope": (_req.get("scope") or "both").lower()}
                    _rules = [r for r in _rules if str(r.get("id") or "") != _item["id"]]
                    _rules.append(_item)
                if len(_rules) > 100:
                    raise ValueError("规则过多（最多 100 条）")
                if not _pf_save(_rules):
                    raise ValueError("保存失败")
                _pf_apply(force=True)
                _ok, _msg = True, "端口转发已保存并下发"
            except Exception as _e:
                _ok, _msg = False, "端口转发保存失败: " + str(_e)[:120]
            body = json.dumps({"ok": _ok, "msg": _msg, "rules": _pf_load()}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/policy_save"):
            try:
                _ln = int(self.headers.get("Content-Length") or 0)
                _raw = self.rfile.read(_ln) if _ln else b"{}"
                _req = json.loads((_raw or b"{}").decode("utf-8", "replace") or "{}")
                _ip = (_req.get("ip") or "").strip()
                _pol = _req.get("policy") or {}
                if not _ip.startswith("192.168.1."):
                    raise ValueError("无效 IP")
                _mac = (_req.get("mac") or "").strip().lower()
                _p = _policy_defaults()
                _p["internet"] = bool(_pol.get("internet", True))
                _p["schedule_enabled"] = bool(_pol.get("schedule_enabled", False))
                _p["start"] = str(_pol.get("start") or "22:00")[:5]
                _p["end"] = str(_pol.get("end") or "07:00")[:5]
                _p["lan_only"] = bool(_pol.get("lan_only", False))
                _p["wan_only"] = bool(_pol.get("wan_only", False))
                _p["isolate"] = bool(_pol.get("isolate", False))
                if _p["isolate"]:
                    _p["lan_only"] = False
                    _p["wan_only"] = False
                if _p["wan_only"]:
                    _p["lan_only"] = False
                _p["rate_up"] = max(0, min(1000000, int(_pol.get("rate_up") or 0)))
                _p["rate_down"] = max(0, min(1000000, int(_pol.get("rate_down") or 0)))
                _periods = _pol.get("periods")
                if isinstance(_periods, list):
                    _clean = []
                    for _x in _periods[:20]:
                        if not isinstance(_x, dict):
                            continue
                        _act = str(_x.get("action") or "block").lower()
                        if _act not in ("block", "limit"):
                            raise ValueError("时段动作必须是 block/limit")
                        _clean.append({
                            "start": _policy_hhmm(_x.get("start"), "22:00"),
                            "end": _policy_hhmm(_x.get("end"), "07:00"),
                            "action": _act,
                            "rate_up": max(0, min(1000000, int(_x.get("rate_up") or 0))),
                            "rate_down": max(0, min(1000000, int(_x.get("rate_down") or 0))),
                            "days": _policy_days(_x.get("days")),
                            "enabled": bool(_x.get("enabled", True)),
                        })
                    _p["periods"] = _clean
                    _p["schedule_enabled"] = False
                if _mac:
                    _p["mac"] = _mac
                _all = _policy_load()
                _all[_ip] = _p
                if not _policy_save(_all):
                    raise ValueError("保存失败")
                _policy_apply_all(force=True)
                _ok, _msg = True, "策略已保存并下发"
            except Exception as _e:
                _ok, _msg = False, "策略保存失败: " + str(_e)[:120]
            body = json.dumps({"ok": _ok, "msg": _msg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/action"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                req = json.loads((raw or b"{}").decode("utf-8", "replace") or "{}")
            except Exception:
                req = {}
            try:
                ok, msg = do_action(req)
            except Exception as e:
                ok, msg = False, "内部错误: " + str(e)[:120]
            body = json.dumps({"ok": ok, "msg": msg}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


def _resolve_mac_map():
    """ip -> mac：来源 dhcpd.conf / 现网 ARP / 租约文件"""
    m = {}
    try:
        _fmx, _ = _dhcp_fixed()
        for _mx, _ipx in _fmx.items():
            m.setdefault(_ipx, _mx)
    except Exception:
        pass
    try:
        for _l in run("ip -4 neigh show 2>/dev/null", 3).splitlines():
            _p = _l.split()
            if len(_p) >= 5 and "lladdr" in _p:
                m.setdefault(_p[0], _p[4].lower())
    except Exception:
        pass
    try:
        for _L in _dhcp_leases():
            if _L.get("ip") and _L.get("mac"):
                m.setdefault(_L["ip"], _L["mac"].lower())
    except Exception:
        pass
    return m


def _reapply_arps():
    """开机/cron 重放静态 ARP 绑定（内核状态重启即丢）"""
    applied = 0
    try:
        d = json.load(open("/etc/netdash/devices.json"))
    except Exception:
        return 0
    if not isinstance(d, dict):
        return 0
    macmap = _resolve_mac_map()
    for _ip, _v in d.items():
        if not isinstance(_v, dict) or not _v.get("arp_bind"):
            continue
        _mac = (_v.get("mac") or "").strip().lower()
        if not _mac or _mac == "-":
            _mac = macmap.get(_ip, "")
        if not _mac:
            continue
        try:
            subprocess.run(["ip", "neigh", "replace", _ip, "lladdr", _mac,
                            "dev", "ens17", "nud", "permanent"], timeout=5)
            _v["mac"] = _mac
            applied += 1
        except Exception:
            pass
    try:
        with open("/etc/netdash/devices.json", "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
    except Exception:
        pass
    return applied


if __name__ == "__main__":
    try:
        Thread(target=_mdns_thread, daemon=True).start()
    except Exception:
        pass
    try:
        _dhcp_fp_load()
        Thread(target=_dhcp_sniff_thread, daemon=True).start()
    except Exception:
        pass
    if "--apply-arp" in sys.argv:
        print("static ARP applied:", _reapply_arps())
        sys.exit(0)
    # 启动时重放：静态 ARP + 黑名单修剪（都依赖内核/isc 运行态）
    try:
        _n = _reapply_arps()
        if _n:
            print("startup: restored %d static ARP entries" % _n, flush=True)
    except Exception:
        pass
    try:
        _sync_blacklist_to_isc()
    except Exception:
        pass
    try:
        _nfix = _sync_fixed_reservations()
        if _nfix:
            print("startup: reservation sync delta=%d" % _nfix, flush=True)
    except Exception:
        pass
    try:
        import glob as _gl3
        _load_dhcp_hist()
        if not _gl3.glob(_KEA_HIST_DIR + "/kea-dhcp4.conf.*"):
            _kea_backup("initial")
    except Exception:
        pass
    try:
        start_neigh_monitor()
    except Exception:
        pass
    try:
        Thread(target=_arp_scan_refresh, daemon=True).start()
    except Exception:
        pass
    t = Thread(target=sampler, daemon=True)
    t.start()
    tr = Thread(target=check_routing, daemon=True)
    tr.start()
    te = Thread(target=check_extras, daemon=True)
    te.start()
    tp = Thread(target=policy_loop, daemon=True)
    tp.start()
    ts = Thread(target=check_services, daemon=True)
    ts.start()
    tu = Thread(target=updates_loop, daemon=True)
    tu.start()
    tq = Thread(target=_alert_queue_loop, daemon=True)
    tq.start()
    time.sleep(1.5)
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"netdash listening on 0.0.0.0:{PORT}")
    srv.serve_forever()
