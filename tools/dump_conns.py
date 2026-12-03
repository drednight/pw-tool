#!/usr/bin/env python3
"""Сырой срез: первые байты каждого направления по всем соединениям записи."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

CUR = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"


def hx(b, n=64):
    return b[:n].hex(" ")


def main():
    segs, meta = collect(CUR)
    print("соединений:", len(segs))
    for k in sorted(segs):
        cbuf = reassemble(segs[k])[1]
        sbuf = reassemble(segs.get((k[2], k[3], k[0], k[1]), []))[1]
        print("=" * 70)
        print("conn %s:%d -> %s:%d" % k)
        print("  client %6d байт: %s" % (len(cbuf), hx(cbuf, 80)))
        print("  server %6d байт: %s" % (len(sbuf), hx(sbuf, 80)))


if __name__ == "__main__":
    main()
