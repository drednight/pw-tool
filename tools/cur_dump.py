#!/usr/bin/env python3
"""Дамп первых байт всех направлений текущей записи + поиск токена/resp."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"
TOKEN = b"#30000263f56a71582569bb6cfe69bb6d0ez"


def main():
    segs, _ = collect(P)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    for k in sorted(bd, key=lambda x: (x[3] != 29000, x[0], x[1])):
        buf = bd[k]
        tag = "TOKEN" if buf[:2] == b"\x84\x51" else "     "
        print("--- %s %s:%d -> %s:%d  len=%d" % (tag, k[0], k[1], k[2], k[3], len(buf)))
        print("    %s" % buf[:96].hex(" "))
        i = buf.find(TOKEN)
        if i >= 0:
            print("    >>> ТОКЕН на offset %d" % i)
            lo = max(0, i - 40)
            print("    %s" % buf[lo:i + 80].hex(" "))
            print("    %r" % buf[lo:i + 80])
        for pat, nm in ((b"\x02\x12\x10", "02 12 10"), (b"\x03\x41", "03 41")):
            j = buf.find(pat)
            if j >= 0:
                print("    >>> %s на offset %d : %s" % (nm, j, buf[j:j + 24].hex(" ")))


if __name__ == "__main__":
    main()
