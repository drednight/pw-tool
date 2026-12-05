#!/usr/bin/env python3
"""Дамп первых байт всех направлений текущей записи (без расшифровки)."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"


def main():
    segs, stats = collect(P)
    rows = []
    for key, ss in segs.items():
        chunks, buf, ts = reassemble(ss)
        if not buf:
            continue
        rows.append((key, buf, len(chunks)))
    rows.sort(key=lambda r: (r[0][2], r[0][3], r[0][1]))
    for key, buf, nch in rows:
        print("\n=== %s:%d -> %s:%d  байт=%d посылок=%d ==="
              % (key[0], key[1], key[2], key[3], len(buf), nch))
        print("   ", buf[:200].hex(" "))
        print("   ascii:", repr(buf[:120]))


if __name__ == "__main__":
    main()
