#!/usr/bin/env python3
"""Хронология записи: когда начались соединения (есть ли рукопожатие в записи)."""
import sys
from datetime import datetime

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    per = {}
    for (a, ap, b, bp), ss in segs.items():
        ts = min(s[3] for s in ss)
        first_payload = min((s[3] for s in ss if s[2]), default=ts)
        per[(a, ap, b, bp)] = (ts, first_payload, len(ss))
    t0 = min(v[0] for v in per.values())
    print("начало записи: %s" % datetime.fromtimestamp(t0).strftime("%H:%M:%S.%f"))
    rows = sorted(per.items(), key=lambda kv: kv[1][0])
    for (a, ap, b, bp), (ts, fp, n) in rows:
        d = ts - t0
        df = fp - t0
        print("  +%7.3f c2s  %s:%-6d -> %s:%-6d  сегм.=%-4d  первые данные +%.3f"
              % (d, a, ap, b, bp, n, df))


if __name__ == "__main__":
    main()
