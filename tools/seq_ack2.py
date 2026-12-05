#!/usr/bin/env python3
"""Сколько байт потеряно в каждом направлении (по ACK), без дублей."""
import sys
from collections import defaultdict

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import read_pcap, strip_link, parse_ip, parse_tcp  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"


def main():
    linktype, pkts = read_pcap(P)
    segs = defaultdict(dict)   # key -> seq -> (len, flags)
    acks = defaultdict(list)   # key -> список ack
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
        if not t:
            continue
        sport, dport, seq, ack, flags, payload = t
        key = (src, sport, dst, dport)
        acks[key].append((ack, flags, len(payload)))
        if payload:
            segs[key].setdefault(seq, (len(payload), flags))

    for key in sorted(segs, key=lambda k: (k[2], k[3], k[1])):
        a, ap, b, bp = key
        rkey = (b, bp, a, ap)
        # байты клиента, которые сервер подтвердил
        srv_acks = [x[0] for x in acks.get(rkey, []) if x[1] & 0x10]
        cli_acks = [x[0] for x in acks.get(key, []) if x[1] & 0x10]
        ss = segs[key]
        lo, hi = min(ss), max(s + n for s, (n, f) in ss.items())
        span = hi - lo
        total = sum(n for n, f in ss.values())
        rs = segs.get(rkey, {})
        rlo = min(rs) if rs else None
        rhi = max(s + n for s, (n, f) in rs.items()) if rs else None
        print("%s:%d -> %s:%d" % (a, ap, b, bp))
        print("   клиент: сегментов %d, байт %d, диапазон seq [%d..%d] (=%d), "
              "подтверждено сервером до %s -> ПРОПУЩЕНО %s"
              % (len(ss), total, lo, hi, span,
                 max(srv_acks) if srv_acks else "-",
                 (max(srv_acks) - hi) if srv_acks else "-"))
        if rs:
            print("   сервер: сегментов %d, байт %d, диапазон seq [%d..%d] (=%d), "
                  "подтверждено клиентом до %s -> ПРОПУЩЕНО %s"
                  % (len(rs), sum(n for n, f in rs.values()), rlo, rhi, rhi - rlo,
                     max(cli_acks) if cli_acks else "-",
                     (max(cli_acks) - rhi) if cli_acks else "-"))
        else:
            print("   сервер: нет данных")


if __name__ == "__main__":
    main()
