#!/usr/bin/env python3
"""Поиск в pcap всего, что не TCP, и всех ASCII-строк в потоках."""
import re
import sys
from collections import Counter

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble, read_pcap, strip_link, parse_ip, parse_tcp  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"


def main():
    linktype, pkts = read_pcap(P)
    print("linktype", linktype, "пакетов", len(pkts))
    protos = Counter()
    endpoints = Counter()
    for ts, raw in pkts:
        ip = strip_link(linktype, raw)
        if ip is None:
            protos["nonip"] += 1
            continue
        p = parse_ip(ip)
        if p is None:
            protos["badip"] += 1
            continue
        src, dst, proto, body = p
        protos[proto] += 1
        if proto == 6:
            t = parse_tcp(body)
            if t:
                sport, dport, seq, ack, flags, payload = t
                endpoints[(src, sport, dst, dport)] += 1
        else:
            endpoints[(src, 0, dst, 0)] += 1
    print("протоколы:", dict(protos))
    print("уникальных направлений:", len(endpoints))

    # ASCII-строки во всех TCP-потоках
    segs, _ = collect(P)
    seen = set()
    for key, ss in segs.items():
        buf = reassemble(ss)[1]
        for m in re.finditer(rb"[\x20-\x7e]{16,}", buf):
            s = m.group()
            if s in seen:
                continue
            seen.add(s)
            print("  %s:%d->%s:%d @%d  %r" % (key[0], key[1], key[2], key[3], m.start(), s[:120]))
    print("уникальных ASCII-строк: %d" % len(seen))


if __name__ == "__main__":
    main()
