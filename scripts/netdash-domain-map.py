#!/usr/bin/env python3
"""Build a domain -> APP/service label table from geosite + optional rule repos.

Sources:
  - honk's local /var/lib/honk/geosite.dat (always)
  - blackmatrix7/ios_rule_script rule/Surge/*/*.list (weekly, optional)
  - ACL4SSR/ACL4SSR Clash/*.list (weekly, optional, secondary)

Writes an atomic JSON map for netdash. Does not touch network/proxy config.
"""
import json
import os
import re
import subprocess
import tarfile
import time

GEOSITE = "/var/lib/honk/geosite.dat"
OUT = "/etc/netdash/domain_app_map.json"
CACHE = "/var/cache/netdash"
BM_URL = "https://codeload.github.com/blackmatrix7/ios_rule_script/tar.gz/refs/heads/master"
ACL_URL = "https://codeload.github.com/ACL4SSR/ACL4SSR/tar.gz/refs/heads/master"
BM_TAR = os.path.join(CACHE, "ios_rule_script.tar.gz")
ACL_TAR = os.path.join(CACHE, "acl4ssr.tar.gz")

CATEGORY_LABELS = {
    "tencent": "腾讯", "wechat": "微信", "weixin": "微信", "qq": "QQ",
    "alibaba": "阿里", "alipay": "支付宝", "taobao": "淘宝", "tmall": "天猫",
    "aliyun": "阿里云", "bytedance": "字节", "douyin": "抖音", "tiktok": "TikTok",
    "bilibili": "B站", "baidu": "百度", "jd": "京东", "netease": "网易",
    "xiaomi": "小米", "huawei": "华为", "sina": "新浪", "weibo": "微博",
    "kuaishou": "快手", "iqiyi": "爱奇艺", "youku": "优酷", "sohu": "搜狐",
    "meituan": "美团", "pinduoduo": "拼多多", "didi": "滴滴", "ctrip": "携程",
    "eleme": "饿了么", "xueqiu": "雪球", "eastmoney": "东方财富",
    "google": "Google", "youtube": "YouTube", "github": "GitHub",
    "apple": "Apple", "microsoft": "微软", "amazon": "亚马逊", "aws": "AWS",
    "netflix": "Netflix", "spotify": "Spotify", "telegram": "Telegram",
    "twitter": "X/Twitter", "facebook": "Facebook", "instagram": "Instagram",
    "whatsapp": "WhatsApp", "discord": "Discord", "steam": "Steam",
    "epicgames": "Epic Games", "riot": "Riot", "blizzard": "暴雪",
    "nintendo": "Nintendo", "sony": "Sony", "adobe": "Adobe",
    "dropbox": "Dropbox", "paypal": "PayPal", "openai": "OpenAI",
    "anthropic": "Anthropic", "deepseek": "DeepSeek",
    "cloudflare": "Cloudflare", "akamai": "Akamai", "fastly": "Fastly",
    "oracle": "Oracle", "salesforce": "Salesforce", "slack": "Slack",
    "zoom": "Zoom", "notion": "Notion", "figma": "Figma",
    "category-ads-all": "广告/统计", "category-ddns": "DDNS",
    "category-urlshortner": "短链接", "category-ai-chat": "AI 聊天",
    "category-ai-chat-!cn": "AI 聊天", "category-cdn": "CDN",
    "category-cloud": "云服务", "category-game": "游戏",
    "category-media": "流媒体", "category-crypto": "加密货币",
    "category-vpn": "VPN", "category-proxy": "代理",
    "category-email": "邮箱", "category-payment": "支付",
    "category-education-cn": "国内教育", "category-education": "教育",
    "category-collaborate-cn": "国内协作", "category-forums-ir": "论坛",
    "netdisk-cn": "网盘", "dreame": "追觅", "uc": "UC浏览器",
}

GENERIC = {"geolocation-cn", "geolocation-!cn", "geolocation-ir"}

MANUAL = {
    "argotunnel.com": "Cloudflare Tunnel",
    "cloudflare.com": "Cloudflare",
    "time.cloudflare.com": "Cloudflare NTP",
    "time1.cloud.tencent.com": "腾讯 NTP",
    "time2.cloud.tencent.com": "腾讯 NTP",
    "time3.cloud.tencent.com": "腾讯 NTP",
    "time4.cloud.tencent.com": "腾讯 NTP",
    "time5.cloud.tencent.com": "腾讯 NTP",
    "ntp.tencent.com": "腾讯 NTP",
    "ntp.aliyun.com": "阿里 NTP",
    "ntp1.aliyun.com": "阿里 NTP",
    "ntp2.aliyun.com": "阿里 NTP",
    "ntp3.aliyun.com": "阿里 NTP",
    "ntp4.aliyun.com": "阿里 NTP",
    "ntp5.aliyun.com": "阿里 NTP",
    "ntp.tuna.tsinghua.edu.cn": "清华 NTP",
    "mirrors.tuna.tsinghua.edu.cn": "清华镜像",
    "mirrors.aliyun.com": "阿里镜像",
    "deb.debian.org": "Debian 更新",
    "debian.org": "Debian",
    "debian": "Debian",
    "beacon.qq.com": "广告/统计",
    "aeventlog.beacon.qq.com": "广告/统计",
    "thirdqq.qlogo.cn": "QQ",
    "qzone.qq.com": "QQ空间",
    "weixin.qq.com": "微信",
    "wechat.com": "微信",
    "qq.com": "QQ",
    "example.com": "抖音",
    "myqcloud.com": "腾讯云",
    "tpns.sh.tencent.com": "腾讯推送",
    "tptelemetry.tencent.com": "腾讯遥测",
    "pan.baidu.com": "百度网盘",
    "dreame.tech": "追觅",
    "grafana.com": "Grafana",
    "ddns.oray.com": "花生壳 DDNS",
    "oray.com": "花生壳",
    "cloudfront.net": "CloudFront CDN",
    "akamaized.net": "Akamai CDN",
    "akamai.net": "Akamai CDN",
    "fastly.net": "Fastly CDN",
    "gstatic.com": "Google",
    "googleusercontent.com": "Google",
}

APP_LABELS = {
    "wechat": "微信", "weixin": "微信", "qq": "QQ", "tencent": "腾讯",
    "douyin": "抖音", "tiktok": "TikTok", "bilibili": "B站",
    "taobao": "淘宝", "tmall": "天猫", "alibaba": "阿里", "aliyun": "阿里云",
    "jd": "京东", "baidu": "百度", "xiaohongshu": "小红书", "zhihu": "知乎",
    "weibo": "微博", "kuaishou": "快手", "netease": "网易",
    "neteasecloudmusic": "网易云音乐", "iqiyi": "爱奇艺", "youku": "优酷",
    "tencentvideo": "腾讯视频", "meituan": "美团", "eleme": "饿了么",
    "pinduoduo": "拼多多", "didi": "滴滴", "ctrip": "携程",
    "xueqiu": "雪球", "eastmoney": "东方财富", "migu": "咪咕",
    "apple": "Apple", "microsoft": "微软", "google": "Google",
    "youtube": "YouTube", "github": "GitHub", "netflix": "Netflix",
    "spotify": "Spotify", "telegram": "Telegram", "twitter": "X/Twitter",
    "facebook": "Facebook", "instagram": "Instagram", "whatsapp": "WhatsApp",
    "discord": "Discord", "steam": "Steam", "epicgames": "Epic Games",
    "nintendo": "Nintendo", "sony": "Sony", "adobe": "Adobe",
    "dropbox": "Dropbox", "paypal": "PayPal", "openai": "OpenAI",
    "anthropic": "Anthropic", "deepseek": "DeepSeek", "cloudflare": "Cloudflare",
    "amap": "高德地图", "baidumap": "百度地图", "12306": "铁路12306",
    "115": "115网盘", "58tongcheng": "58同城", "acfun": "A站",
    "360": "360", "36kr": "36氪", "4399": "4399", "51job": "前程无忧",
    "alipay": "支付宝", "taobao": "淘宝", "tmall": "天猫",
}

# Specific APP lists must beat company/category lists at the same suffix.
APP_PRIO = {
    "wechat": 900, "weixin": 900, "qq": 900, "douyin": 900, "tiktok": 900,
    "bilibili": 900, "tencentvideo": 900, "iqiyi": 900, "youku": 900,
    "xiaohongshu": 900, "zhihu": 900, "weibo": 900, "kuaishou": 900,
    "neteasecloudmusic": 900, "alipay": 900, "taobao": 900, "tmall": 900,
    "jd": 900, "meituan": 900, "pinduoduo": 900, "didi": 900, "ctrip": 900,
    "xueqiu": 900, "eastmoney": 900, "amap": 900, "baidumap": 900,
    "12306": 900, "115": 900, "58tongcheng": 900, "acfun": 900,
    "baidutieba": 900,
}

ACL_LABELS = {
    "apple": "Apple", "microsoft": "微软", "netflix": "Netflix",
    "onedrive": "OneDrive", "googlecn": "Google", "bing": "Bing",
    "telegram": "Telegram", "chinaapp": "国内APP", "chinamedia": "国内媒体",
    "download": "下载", "steam": "Steam",
}
ACL_SKIP = {
    "banad", "baneasylist", "baneasylistchina", "baneasyprivacy",
    "banprogramad", "chinacompanyip", "chinadomain", "chinaip", "chinaipv6",
    "localareanetwork", "proxy", "direct", "reject",
}


def vi(b, p):
    v = 0
    s = 0
    while True:
        x = b[p]
        p += 1
        v |= (x & 0x7F) << s
        if not (x & 0x80):
            return v, p
        s += 7


def fields(b):
    p = 0
    out = []
    while p < len(b):
        k, p = vi(b, p)
        f = k >> 3
        w = k & 7
        if w == 0:
            v, p = vi(b, p)
            out.append((f, w, v))
        elif w == 2:
            n, p = vi(b, p)
            out.append((f, w, b[p:p + n]))
            p += n
        elif w == 1:
            out.append((f, w, b[p:p + 8]))
            p += 8
        elif w == 5:
            out.append((f, w, b[p:p + 4]))
            p += 4
        else:
            raise ValueError("wire %d" % w)
    return out


def pretty(cat):
    if cat in CATEGORY_LABELS:
        return CATEGORY_LABELS[cat]
    x = cat
    if x.startswith("category-"):
        x = x[9:]
    if x.startswith("geolocation-"):
        x = "geo " + x[12:]
    x = x.replace("!", "").replace("-", " ").strip()
    if not x:
        return ""
    return " ".join(w.capitalize() if w.isalpha() else w for w in x.split())


def fetch(url, path, max_age=6 * 86400):
    try:
        if os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age:
            return path
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
        tmp = path + ".tmp"
        r = subprocess.run(["curl", "-L", "--fail", "-sS", "-o", tmp, url],
                           timeout=300)
        if r.returncode != 0 or not os.path.exists(tmp):
            return None
        os.replace(tmp, path)
        return path
    except Exception:
        return None


def read_tar_member(tf, member):
    try:
        f = tf.extractfile(member)
        if not f:
            return ""
        return f.read().decode("utf-8", "replace")
    except Exception:
        return ""


def main():
    if not os.path.exists(GEOSITE):
        raise SystemExit("geosite.dat not found")
    data = open(GEOSITE, "rb").read()
    entries = {}
    cats = 0
    doms = 0

    def put(suffix, label, prio, allow_root=False):
        suffix = (suffix or "").strip().lower().strip(".")
        if not suffix or "/" in suffix or "^" in suffix or "\\" in suffix:
            return
        if "." not in suffix and not allow_root:
            return
        old = entries.get(suffix)
        if old is None or prio > old[0]:
            entries[suffix] = (prio, label)

    def add_lines(text, label, prio):
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            p = [x.strip() for x in line.split(",")]
            if len(p) < 2:
                continue
            typ = p[0].upper()
            if typ not in ("DOMAIN-SUFFIX", "DOMAIN", "HOST-SUFFIX", "HOST"):
                continue
            put(p[1], label, prio)

    for f, w, v in fields(data):
        if f != 1 or w != 2:
            continue
        cat = ""
        block = []
        for f2, w2, v2 in fields(v):
            if f2 == 1 and w2 == 2:
                cat = v2.decode("utf-8", "replace").strip().lower()
            elif f2 == 2 and w2 == 2:
                dom = {}
                for f3, w3, v3 in fields(v2):
                    if f3 == 1 and w3 == 0:
                        dom["type"] = v3
                    elif f3 == 2 and w3 == 2:
                        dom["value"] = v3.decode("utf-8", "replace")
                if dom.get("value"):
                    block.append(dom)
        if not cat:
            continue
        if cat.startswith(("tld-", "google-registry-tld", "geoip", "geolocation-")):
            continue
        if len(cat) <= 3 and cat not in CATEGORY_LABELS:
            continue
        cats += 1
        label = pretty(cat)
        if not label:
            continue
        prio = 30 if cat in CATEGORY_LABELS else 10
        for d in block:
            if d.get("type") not in (0, 2, 3):
                continue
            val = d["value"].strip()
            if d["type"] == 0 and ("." not in val or "*" in val):
                continue
            put(val, label, prio)
            doms += 1

    for suffix, label in MANUAL.items():
        put(suffix, label, 1000, allow_root=True)

    bm_count = acl_count = 0
    bm = fetch(BM_URL, BM_TAR)
    if not bm and os.path.exists(OUT):
        print("blackmatrix7 unavailable; keeping existing map")
        return
    if bm:
        try:
            with tarfile.open(bm, "r:gz") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    mm = re.match(r"ios_rule_script-master/rule/Surge/([^/]+)/[^/]+\.list$", m.name)
                    if not mm:
                        continue
                    app = mm.group(1)
                    label = APP_LABELS.get(app.lower())
                    if not label:
                        continue
                    prio = APP_PRIO.get(app.lower(), 700)
                    add_lines(read_tar_member(tf, m), label, prio)
                    bm_count += 1
        except Exception:
            bm_count = 0
    if bm and bm_count == 0 and os.path.exists(OUT):
        print("blackmatrix7 produced no app lists; keeping existing map")
        return

    acl = fetch(ACL_URL, ACL_TAR)
    if acl:
        try:
            with tarfile.open(acl, "r:gz") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    mm = re.match(r"ACL4SSR-master/Clash/([^/]+)\.list$", m.name)
                    if not mm:
                        continue
                    key = mm.group(1).lower()
                    if key in ACL_SKIP or key not in ACL_LABELS:
                        continue
                    add_lines(read_tar_member(tf, m), ACL_LABELS[key], 600)
                    acl_count += 1
        except Exception:
            acl_count = 0

    # Rule archives are only needed while generating the compact map.
    for _p in (bm, acl):
        try:
            if _p and os.path.exists(_p):
                os.remove(_p)
        except Exception:
            pass

    out = {"generated": int(time.time()), "source": "geosite + blackmatrix7 + ACL4SSR",
           "categories": cats, "domains_seen": doms,
           "blackmatrix_lists": bm_count, "acl4ssr_lists": acl_count,
           "entries": {k: v[1] for k, v in entries.items()}}
    os.makedirs(os.path.dirname(OUT), mode=0o755, exist_ok=True)
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, OUT)
    print("wrote %s cats=%d domains=%d entries=%d bm_lists=%d acl_lists=%d bytes=%d" %
          (OUT, cats, doms, len(entries), bm_count, acl_count, os.path.getsize(OUT)))


if __name__ == "__main__":
    main()
