#!/usr/bin/env python3
"""Passive DNS + TLS SNI collector for netdash.

Captures plaintext DNS queries and TLS ClientHello SNI on ens17/eth0 with
an AF_PACKET raw socket. Read-only: does not proxy, modify or decrypt traffic.
"""
import os
import socket
import sqlite3
import struct
import time
import signal

DB = "/var/lib/netdash/dnslog.db"
IFACES = {"ens17", "eth0"}
LOCAL_SKIP = {"192.168.1.5", "192.168.1.46", "192.168.1.44"}
RETENTION = 7 * 86400
BATCH = 80
COMMIT_SEC = 1.0

_running = True


def _stop(_signum, _frame):
    global _running
    _running = False


def _parse_name(pkt, off):
    labels = []
    while off < len(pkt):
        n = pkt[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(pkt):
                return None, off
            ptr = ((n & 0x3F) << 8) | pkt[off + 1]
            if ptr >= len(pkt):
                return None, off
            sub, _ = _parse_name(pkt, ptr)
            if sub:
                labels.append(sub)
            off += 2
            break
        if n > 63 or off + 1 + n > len(pkt):
            return None, off
        raw = pkt[off + 1:off + 1 + n]
        try:
            labels.append(raw.decode("idna"))
        except Exception:
            labels.append(raw.decode("utf-8", "replace"))
        off += 1 + n
    return ".".join(x for x in labels if x), off


def _parse_dns(pkt):
    if len(pkt) < 12:
        return None
    flags = struct.unpack("!H", pkt[2:4])[0]
    if flags & 0x8000:
        return None
    qd = struct.unpack("!H", pkt[4:6])[0]
    if qd < 1:
        return None
    name, off = _parse_name(pkt, 12)
    if not name or off + 4 > len(pkt):
        return None
    qtype = struct.unpack("!H", pkt[off:off + 2])[0]
    return name.lower().rstrip("."), qtype


def _parse_dns_answers(pkt):
    """Return [(ip, qname)] from A/AAAA records in a DNS response."""
    if len(pkt) < 12:
        return []
    flags = struct.unpack("!H", pkt[2:4])[0]
    if not (flags & 0x8000):
        return []
    qd = struct.unpack("!H", pkt[4:6])[0]
    an = struct.unpack("!H", pkt[6:8])[0]
    off = 12
    qname = ""
    try:
        for i in range(qd):
            nm, off = _parse_name(pkt, off)
            if i == 0:
                qname = nm or ""
            off += 4
            if off > len(pkt):
                return []
        out = []
        for _ in range(an):
            owner, off = _parse_name(pkt, off)
            if off + 10 > len(pkt):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", pkt[off:off + 10])
            rdata = pkt[off + 10:off + 10 + rdlen]
            off += 10 + rdlen
            ip = ""
            if rtype == 1 and rdlen == 4:
                ip = socket.inet_ntoa(rdata)
            elif rtype == 28 and rdlen == 16:
                ip = socket.inet_ntop(socket.AF_INET6, rdata)
            if ip:
                out.append((ip, (qname or owner or "").lower().rstrip(".")))
        return out
    except Exception:
        return []


def _u16(b, o):
    return (b[o] << 8) | b[o + 1]


def _parse_tls_sni(p):
    """Return SNI hostname from a first-segment TLS ClientHello, or None."""
    try:
        if len(p) < 6 or p[0] != 0x16:
            return None
        rec_len = _u16(p, 3)
        end = 5 + rec_len
        if rec_len < 4 or end > len(p):
            return None
        hs = p[5:end]
        if hs[0] != 0x01:
            return None
        hs_len = (hs[1] << 16) | (hs[2] << 8) | hs[3]
        if 4 + hs_len > len(hs):
            return None
        off = 4 + 2 + 32
        if off >= len(hs):
            return None
        sid_len = hs[off]
        off += 1 + sid_len
        if off + 2 > len(hs):
            return None
        cs_len = _u16(hs, off)
        off += 2 + cs_len
        if off >= len(hs):
            return None
        cm_len = hs[off]
        off += 1 + cm_len
        if off + 2 > len(hs):
            return None
        ext_len = _u16(hs, off)
        off += 2
        ext_end = min(len(hs), off + ext_len)
        while off + 4 <= ext_end:
            typ = _u16(hs, off)
            ln = _u16(hs, off + 2)
            d = hs[off + 4:off + 4 + ln]
            if typ == 0 and len(d) >= 5:
                list_len = _u16(d, 0)
                pos = 2
                lim = min(len(d), 2 + list_len)
                while pos + 3 <= lim:
                    ntype = d[pos]
                    nlen = _u16(d, pos + 1)
                    pos += 3
                    if ntype == 0 and pos + nlen <= len(d):
                        host = d[pos:pos + nlen].decode("ascii", "replace").strip().lower().rstrip(".")
                        if host:
                            return host
                    pos += nlen
            off += 4 + ln
    except Exception:
        return None
    return None


def _parse_packet(data):
    if len(data) < 14:
        return None
    etype = struct.unpack("!H", data[12:14])[0]
    off = 14
    while etype in (0x8100, 0x88A8, 0x9100):
        if len(data) < off + 4:
            return None
        etype = struct.unpack("!H", data[off + 2:off + 4])[0]
        off += 4
    if etype == 0x0800:
        if len(data) < off + 20:
            return None
        ihl = (data[off] & 0x0F) * 4
        if ihl < 20 or len(data) < off + ihl:
            return None
        proto = data[off + 9]
        src = socket.inet_ntoa(data[off + 12:off + 16])
        dst = socket.inet_ntoa(data[off + 16:off + 20])
        l4 = off + ihl
    elif etype == 0x86DD:
        if len(data) < off + 40:
            return None
        proto = data[off + 6]
        src = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
        l4 = off + 40
    else:
        return None
    if proto == 17:
        if len(data) < l4 + 8:
            return None
        sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
        if sport != 53 and dport != 53:
            return None
        return src, dst, "udp", sport, dport, data[l4 + 8:]
    if proto == 6:
        if len(data) < l4 + 20:
            return None
        sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
        if sport != 53 and dport != 53 and dport != 443:
            return None
        doff = (data[l4 + 12] >> 4) * 4
        if doff < 20 or len(data) < l4 + doff:
            return None
        return src, dst, "tcp", sport, dport, data[l4 + doff:]
    return None


def _db():
    os.makedirs(os.path.dirname(DB), mode=0o755, exist_ok=True)
    con = sqlite3.connect(DB, timeout=5)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=5000")
    con.execute(
        "CREATE TABLE IF NOT EXISTS queries ("
        "id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, client TEXT NOT NULL, "
        "qname TEXT NOT NULL, qtype INTEGER NOT NULL)"
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_q_ts ON queries(ts)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_q_client_ts ON queries(client,ts)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_q_name_ts ON queries(qname,ts)")
    con.execute(
        "CREATE TABLE IF NOT EXISTS sni ("
        "id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, client TEXT NOT NULL, "
        "sni TEXT NOT NULL, dport INTEGER NOT NULL, dst TEXT DEFAULT '')"
    )
    try:
        cols = [r[1] for r in con.execute("PRAGMA table_info(sni)")]
        if "dst" not in cols:
            con.execute("ALTER TABLE sni ADD COLUMN dst TEXT DEFAULT ''")
    except Exception:
        pass
    con.execute("CREATE INDEX IF NOT EXISTS idx_s_ts ON sni(ts)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_s_client_ts ON sni(client,ts)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_s_name_ts ON sni(sni,ts)")
    con.execute(
        "CREATE TABLE IF NOT EXISTS ip_domains ("
        "ip TEXT NOT NULL, domain TEXT NOT NULL, client TEXT, ts INTEGER NOT NULL, "
        "PRIMARY KEY(ip, domain))"
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_ipdom_ts ON ip_domains(ts)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_ipdom_ip_ts ON ip_domains(ip,ts)")
    con.commit()
    return con


def main():
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    con = _db()
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    sock.settimeout(1.0)
    qbuf = []
    sbuf = []
    abuf = []
    last_commit = time.time()
    last_prune = 0
    seen = {}
    print("dns+sni collector started: %s ifaces=%s" % (DB, ",".join(sorted(IFACES))), flush=True)
    while _running:
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            data = None
        except Exception as e:
            print("recv error:", e, flush=True)
            time.sleep(0.2)
            continue
        if data:
            iface = addr[0] if addr else ""
            if iface not in IFACES:
                continue
            parsed = _parse_packet(data)
            if parsed:
                src, dst, proto, sport, dport, payload = parsed
                now = int(time.time())
                if proto == "tcp" and (sport == 53 or dport == 53):
                    if len(payload) >= 2:
                        dl = (payload[0] << 8) | payload[1]
                        payload = payload[2:2 + dl]
                if sport == 53 and dport != 53:
                    # DNS response: client is the destination, map answer IPs.
                    if dst not in LOCAL_SKIP:
                        for ip, dom in _parse_dns_answers(payload):
                            key = ("a", dst, ip, dom, now // 2)
                            if now - seen.get(key, 0) > 2:
                                seen[key] = now
                                abuf.append((ip, dom, dst, now))
                elif dport == 53 and sport != 53:
                    if src not in LOCAL_SKIP:
                        dns = _parse_dns(payload)
                        if dns:
                            name, qtype = dns
                            key = ("d", src, name, qtype, now // 2)
                            if now - seen.get(key, 0) > 2:
                                seen[key] = now
                                qbuf.append((now, src, name, qtype))
                elif dport == 443 and proto == "tcp":
                    if src not in LOCAL_SKIP:
                        sni = _parse_tls_sni(payload)
                        if sni:
                            key = ("s", src, sni, now // 2)
                            if now - seen.get(key, 0) > 2:
                                seen[key] = now
                                sbuf.append((now, src, sni, dport, dst))
        now = time.time()
        if (qbuf or sbuf or abuf) and (len(qbuf) + len(sbuf) + len(abuf) >= BATCH or now - last_commit >= COMMIT_SEC):
            try:
                if qbuf:
                    con.executemany("INSERT INTO queries(ts,client,qname,qtype) VALUES (?,?,?,?)", qbuf)
                if sbuf:
                    con.executemany("INSERT OR REPLACE INTO sni(ts,client,sni,dport,dst) VALUES (?,?,?,?,?)", sbuf)
                if abuf:
                    con.executemany("INSERT OR REPLACE INTO ip_domains(ip,domain,client,ts) VALUES (?,?,?,?)", abuf)
                con.commit()
                qbuf.clear()
                sbuf.clear()
                abuf.clear()
                last_commit = now
            except Exception as e:
                print("db error:", e, flush=True)
                try:
                    con.rollback()
                except Exception:
                    pass
                qbuf.clear()
                sbuf.clear()
                abuf.clear()
        if now - last_prune > 3600:
            last_prune = now
            try:
                cutoff = int(now) - RETENTION
                con.execute("DELETE FROM queries WHERE ts < ?", (cutoff,))
                con.execute("DELETE FROM sni WHERE ts < ?", (cutoff,))
                con.execute("DELETE FROM ip_domains WHERE ts < ?", (cutoff,))
                con.commit()
            except Exception:
                pass
        if len(seen) > 5000:
            cutoff = time.time() - 10
            seen = {k: v for k, v in seen.items() if v >= cutoff}
    try:
        if qbuf:
            con.executemany("INSERT INTO queries(ts,client,qname,qtype) VALUES (?,?,?,?)", qbuf)
        if sbuf:
            con.executemany("INSERT OR REPLACE INTO sni(ts,client,sni,dport,dst) VALUES (?,?,?,?,?)", sbuf)
        if abuf:
            con.executemany("INSERT OR REPLACE INTO ip_domains(ip,domain,client,ts) VALUES (?,?,?,?)", abuf)
        con.commit()
    except Exception:
        pass
    con.close()
    sock.close()
    print("dns+sni collector stopped", flush=True)


if __name__ == "__main__":
    main()
