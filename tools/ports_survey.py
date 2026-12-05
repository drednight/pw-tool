#!/usr/bin/env python3
"""Полный обзор соединений в записи: все порты, все хосты, объёмы."""
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"


def main():
    segs, stats = collect(P)
    print("stats:", stats)
    ports = Counter()
    hosts = Counter()
    per = defaultdict(lambda: [0, 0, 0])
    for (a, ap, b, bp), ss in segs.items():
        ports[(ap, bp)] += 1
        hosts[a] += 1
        hosts[b] += 1
        n = sum(len(x) for x in ss.values()) if isinstance(ss, dict) else 0
        key = (a, ap, b, bp)
        per[key][0] += 1
        per[key][1] += n
        per[key][2] += 1
    print("\n=== порты (src,dst) ===")
    for (ap, bp), c in ports.most_common():
        print("  %6d -> %-6d : %d соединений" % (ap, bp, c))
    print("\n=== хосты ===")
    for h, c in hosts.most_common():
        print("  %-18s %d" % (h, c))
    print("\n=== соединения по портам != 29000 ===")
    for (a, ap, b, bp), v in sorted(per.items()):
        if ap != 29000 and bp != 29000:
            print("  %s:%d -> %s:%d  сегментов=%d байт=%d" % (a, ap, b, bp, v[0], v[1]))


if __name__ == "__main__":
    main()
