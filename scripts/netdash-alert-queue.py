#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""微信告警发送与失败补发队列。
用法:
  netdash-alert-queue.py send "<msg>"   发送；失败则入队；发送前会先补发旧队列
  netdash-alert-queue.py flush          尝试补发队列
  netdash-alert-queue.py put "<msg>"    仅入队
  netdash-alert-queue.py count          查看队列长度
环境变量（测试用）:
  NETDASH_ALERTS_FILE / NETDASH_QUEUE_FILE
"""
import fcntl
import json
import os
import sys
import time
import urllib.request

ALERTS = os.environ.get("NETDASH_ALERTS_FILE", "/etc/netdash/alerts.json")
QUEUE = os.environ.get("NETDASH_QUEUE_FILE", "/var/lib/netdash-alert-queue.jsonl")
LOCK = QUEUE + ".lock"
MAX_Q = 200


def load_cfg():
    try:
        with open(ALERTS, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def muted(cfg):
    try:
        now = time.time()
        if int(cfg.get("mute_until") or 0) > now:
            return True
        if int(cfg.get("maintenance_until") or 0) > now:
            return True
    except Exception:
        pass
    return False


def http_send(key, msg):
    try:
        body = json.dumps({"msgtype": "text", "text": {"content": msg}}, ensure_ascii=False).encode()
        url = os.environ.get("NETDASH_WECOM_URL", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send")
        req = urllib.request.Request(url + "?key=" + key,
                                     data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=8) as r:
            raw = r.read().decode("utf-8", "replace")
        try:
            j = json.loads(raw)
        except Exception:
            return False
        return int(j.get("errcode", -1)) == 0
    except Exception:
        return False


def _lock():
    try:
        os.makedirs(os.path.dirname(LOCK) or "/var/lib", exist_ok=True)
        lf = open(LOCK, "w")
        fcntl.flock(lf, fcntl.LOCK_EX)
        return lf
    except Exception:
        return None


def _read_q():
    out = []
    try:
        with open(QUEUE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    it = json.loads(line)
                    if isinstance(it, dict) and it.get("msg"):
                        out.append(it)
                except Exception:
                    continue
    except Exception:
        pass
    return out


def _write_q(items):
    try:
        os.makedirs(os.path.dirname(QUEUE) or "/var/lib", exist_ok=True)
        tmp = QUEUE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for it in items[-MAX_Q:]:
                f.write(json.dumps(it, ensure_ascii=False) + "\n")
        os.replace(tmp, QUEUE)
    except Exception:
        pass


def put(msg, cfg=None):
    cfg = cfg if cfg is not None else load_cfg()
    if muted(cfg):
        return
    lf = _lock()
    try:
        items = _read_q()
        items.append({"ts": int(time.time()), "msg": msg})
        _write_q(items)
    finally:
        try:
            if lf:
                fcntl.flock(lf, fcntl.LOCK_UN)
                lf.close()
        except Exception:
            pass


def flush():
    cfg = load_cfg()
    if muted(cfg):
        return 0
    key = cfg.get("wecom_key") or ""
    if not key:
        return 0
    lf = _lock()
    sent = 0
    try:
        items = _read_q()
        if not items:
            return 0
        pending = []
        failed = False
        for i, it in enumerate(items):
            if failed:
                pending.append(it)
                continue
            msg = it.get("msg") or ""
            content = "[补发 " + time.strftime("%m-%d %H:%M", time.localtime(int(it.get("ts") or time.time()))) + "] " + msg
            if http_send(key, content):
                sent += 1
            else:
                pending.append(it)
                failed = True
        _write_q(pending)
    finally:
        try:
            if lf:
                fcntl.flock(lf, fcntl.LOCK_UN)
                lf.close()
        except Exception:
            pass
    return sent


def send_or_queue(msg):
    cfg = load_cfg()
    if muted(cfg):
        return 0
    key = cfg.get("wecom_key") or ""
    if not key:
        put(msg, cfg)
        return 1
    # 先把旧队列补发出去，再发当前消息，保证时间顺序
    try:
        flush()
    except Exception:
        pass
    if http_send(key, msg):
        return 0
    put(msg, cfg)
    return 1


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "send":
        msg = sys.argv[2] if len(sys.argv) > 2 else ""
        if msg:
            sys.exit(send_or_queue(msg))
    elif cmd == "put":
        msg = sys.argv[2] if len(sys.argv) > 2 else ""
        if msg:
            put(msg)
    elif cmd == "flush":
        n = flush()
        sys.exit(0 if n >= 0 else 1)
    elif cmd == "count":
        print(len(_read_q()))
    else:
        print("usage: netdash-alert-queue.py send|put|flush|count [msg]")


if __name__ == "__main__":
    main()
