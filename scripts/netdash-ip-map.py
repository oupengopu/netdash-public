#!/usr/bin/env python3
"""Build a local IP -> ASN/org/name lookup DB from iptoasn.com open data.

Inputs:
  https://iptoasn.com/data/ip2asn-v4.tsv.gz
  https://iptoasn.com/data/ip2asn-v6.tsv.gz
Output:
  /var/lib/netdash/ipasn.db (SQLite)
"""
import gzip
import ipaddress
import os
import sqlite3
import subprocess
import time

CACHE = "/var/cache/netdash"
DB = "/var/lib/netdash/ipasn.db"
V4_GZ = os.path.join(CACHE, "ip2asn-v4.tsv.gz")
V6_GZ = os.path.join(CACHE, "ip2asn-v6.tsv.gz")
V4_URL = "https://iptoasn.com/data/ip2asn-v4.tsv.gz"
V6_URL = "https://iptoasn.com/data/ip2asn-v6.tsv.gz"

ORG_MAP = [
    ("CHINANET", "中国电信"), ("CHINA TELECOM", "中国电信"),
    ("CHINATELECOM", "中国电信"), ("CHINA169", "中国联通"),
    ("CHINA UNICOM", "中国联通"), ("CNCGROUP", "中国联通"),
    ("CHINA MOBILE", "中国移动"), ("CMNET", "中国移动"),
    ("CERNET", "中国教育网"),
    ("TENCENT", "腾讯"), ("ALIBABA", "阿里"), ("ALIYUN", "阿里云"),
    ("BYTEDANCE", "字节"), ("BAIDU", "百度"), ("HUAWEI", "华为"),
    ("XIAOMI", "小米"), ("CLOUDFLARE", "Cloudflare"), ("GOOGLE", "Google"),
    ("AMAZON", "AWS"), ("MICROSOFT", "微软"), ("APPLE", "Apple"),
    ("FACEBOOK", "Meta"), ("META PLATFORMS", "Meta"), ("NETFLIX", "Netflix"),
    ("AKAMAI", "Akamai"), ("FASTLY", "Fastly"), ("ORACLE", "Oracle"),
    ("DIGITALOCEAN", "DigitalOcean"), ("LINODE", "Linode"),
    ("HETZNER", "Hetzner"), ("OVH", "OVH"), ("TELEGRAM", "Telegram"),
    ("CHINA RAILWAY", "铁路网络"), ("SINOPEC", "中石化"), ("CNPC", "中石油"),
    ("STATE GRID", "国家电网"), ("CHINA BROADNET", "中国广电"),
    ("DRAGON", "世纪互联"), ("21VIANET", "世纪互联"), ("CNISP", "中国联通"),
]


def fetch(url, path, max_age=2 * 86400):
    try:
        if os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age:
            return True
        os.makedirs(CACHE, mode=0o755, exist_ok=True)
        tmp = path + ".tmp"
        r = subprocess.run(["curl", "-L", "--fail", "-sS", "-o", tmp, url],
                           timeout=180)
        if r.returncode != 0 or not os.path.exists(tmp):
            return False
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def friendly(org):
    up = (org or "").upper()
    if not up or "NOT ROUTED" in up or up == "NONE":
        return ""
    for key, label in ORG_MAP:
        if key in up:
            return label
    if " - " in org:
        cand = org.split(" - ", 1)[1].strip()
    else:
        cand = org.strip()
    cand = cand.replace("AS-", "").strip(" -")
    return cand[:42] or ""


def pack_ip(s):
    if ":" in s:
        return ipaddress.IPv6Address(s)
    return ipaddress.IPv4Address(s)


def load_gz(path, ver):
    rows = []
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 5:
                continue
            try:
                s = pack_ip(p[0].strip())
                e = pack_ip(p[1].strip())
                asn = int(p[2] or 0)
            except Exception:
                continue
            country = p[3].strip() if p[3] else ""
            org = p[4].strip() if p[4] else ""
            if asn == 0 or "NOT ROUTED" in org.upper():
                continue
            name = friendly(org) or org[:42]
            if ver == 4:
                rows.append((int(s), int(e), asn, country, org[:120], name))
            else:
                rows.append((s.packed, e.packed, asn, country, org[:120], name))
    return rows


def main():
    if not fetch(V4_URL, V4_GZ) or not fetch(V6_URL, V6_GZ):
        if not (os.path.exists(V4_GZ) and os.path.exists(V6_GZ)):
            raise SystemExit("ip2asn data unavailable")
    print("parsing v4...", flush=True)
    v4 = load_gz(V4_GZ, 4)
    print("parsing v6...", flush=True)
    v6 = load_gz(V6_GZ, 6)
    os.makedirs(os.path.dirname(DB), mode=0o755, exist_ok=True)
    tmp = DB + ".tmp"
    try:
        os.remove(tmp)
    except Exception:
        pass
    con = sqlite3.connect(tmp)
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("DROP TABLE IF EXISTS v4")
    con.execute("DROP TABLE IF EXISTS v6")
    con.execute("CREATE TABLE v4(start INTEGER PRIMARY KEY, end INTEGER, asn INTEGER, country TEXT, org TEXT, name TEXT)")
    con.execute("CREATE TABLE v6(start BLOB PRIMARY KEY, end BLOB, asn INTEGER, country TEXT, org TEXT, name TEXT)")
    con.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?,?,?,?)", v4)
    con.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?,?,?,?)", v6)
    con.commit()
    con.close()
    os.replace(tmp, DB)
    for _p in (V4_GZ, V6_GZ):
        try:
            if os.path.exists(_p):
                os.remove(_p)
        except Exception:
            pass
    try:
        os.chmod(DB, 0o644)
    except Exception:
        pass
    print("wrote %s v4=%d v6=%d bytes=%d" % (DB, len(v4), len(v6), os.path.getsize(DB)), flush=True)


if __name__ == "__main__":
    main()
