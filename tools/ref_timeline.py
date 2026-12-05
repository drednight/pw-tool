#!/usr/bin/env python3
"""Хронология первых сегментов эталонных сессий (29000) + HTTP-данные лаунчера."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import read_pcap, strip_link, parse_ip, parse_tcp  # noqa: E402
from pcapng_streams import read_pcapng  # noqa: E402

FL = {0x01: "F", 0x02: "S", 0x04: "R", 0x08: "P", 0x10: "A"}


def fl(f):
    return "".join(v for k, v in FL.items() if f & k)


def packets(path):
    if path.endswith(".pcapng"):
        return read_pcapng(path)
    return read_pcap(path)


def timeline(path, label, port=29000, limit=16):
    linktype, pkts = packets(path)
    rows = []
    for ts, raw in pkts:
        ip = strip_link(linktype, raw)
        if ip is None:
            continue
        p = parse_ip(ip)
        if p is None:
            continue
        src, dst, proto, body = p
        if proto != 6:
            continue
        t = parse_tcp(body)
        if t is None:
            continue
        sport, dport, seq, ack, flags, payload = t
        if dport != port and sport != port:
            continue
        rows.append((ts, src, sport, dst, dport, flags, seq, payload))
    rows.sort(key=lambda r: r[0])
    print("=" * 78)
    print(label)
    print("=" * 78)
    if not rows:
        print("  нет пакетов")
        return
    t0 = rows[0][0]
    for ts, src, sport, dst, dport, flags, seq, payload in rows[:limit]:
        print(" +%9.3f  %s:%d -> %s:%d  %s seq=%d  %3d B  %s"
              % (ts - t0, src, sport, dst, dport, fl(flags), seq, len(payload),
                 payload[:56].hex(" ")))


def http_scan(path, label):
    linktype, pkts = packets(path)
    print("=" * 78)
    print("HTTP-подобные полезные нагрузки:", label)
    print("=" * 78)
    seen = 0
    for ts, raw in pkts:
        ip = strip_link(linktype, raw)
        if ip is None:
            continue
        p = parse_ip(ip)
        if p is None:
            continue
        src, dst, proto, body = p
        if proto != 6:
            continue
        t = parse_tcp(body)
        if t is None:
            continue
        sport, dport, seq, ack, flags, payload = t
        if not payload:
            continue
        low = payload.lower()
        if b"http" not in low and b"content-type" not in low and b"host:" not in low:
            continue
        printable = sum(1 for c in payload if 32 <= c < 127 or c in (9, 10, 13))
        if printable * 100 // max(1, len(payload)) < 85:
            continue
        seen += 1
        if seen > 40:
            continue
        print(" %s:%d -> %s:%d  %d B" % (src, sport, dst, dport, len(payload)))
        try:
            print("   %r" % payload[:400])
        except Exception:
            pass
    print(" всего http-подобных пакетов: %d" % seen)


if __name__ == "__main__":
    timeline("examples/capture1.pcapng", "S1 capture1 — первые сегменты")
    timeline("examples/session/capture_1795785005.pcap", "S2 ref — первые сегменты")
    http_scan("examples/capture1.pcapng", "S1 capture1")
