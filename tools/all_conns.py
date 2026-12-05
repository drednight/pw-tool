#!/usr/bin/env python3
"""Все соединения записи: порты и первые байты в обе стороны."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    rows = []
    for (a, ap, b, bp), ss in segs.items():
        chunks, buf, _ = reassemble(ss)
        rows.append((a, ap, b, bp, len(buf), buf[:24]))
    rows.sort(key=lambda r: (r[3], r[1]))
    print("%-16s %-6s %-16s %-6s %-8s %s" % ("src", "sport", "dst", "dport", "bytes", "первые байты"))
    for a, ap, b, bp, n, head in rows:
        print("%-16s %-6d %-16s %-6d %-8d %s" % (a, ap, b, bp, n, head.hex(" ")))
    print("\nвсего соединений: %d" % len(rows))
    # серверная сторона: что прислал сервер первым
    print("\nпервые байты от сервера:")
    for (a, ap, b, bp), ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 4:
            continue
        if buf[0] == 0x84 and buf[1] == 0x51:
            continue
        print("   %s:%-6d -> %s:%-6d  %s" % (a, ap, b, bp, buf[:24].hex(" ")))


if __name__ == "__main__":
    main()
