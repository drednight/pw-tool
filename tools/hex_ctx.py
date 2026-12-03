#!/usr/bin/env python3
"""Контекст hex-строк в capture1: где именно они лежат в потоке."""
import re
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402

PATH = "examples/capture1.pcapng"
PATS = [b"3457681cd29d37bd060fa29a395f8f79",
        b"773434507ea2763ed6505d5bef99bbb4",
        b"900150983cd24fb0d6963f7d28e17f72",
        b"30000263f56a71582569bb6cfe69bb6d0ez"]


def main():
    segs = pcapng_streams.collect(PATH)
    for key, ss in segs.items():
        buf = pcapng_streams.reassemble(ss)
        if not buf:
            continue
        for pat in PATS:
            i = buf.find(pat)
            if i < 0:
                continue
            print("\n=== %s:%d -> %s:%d  байт=%d  %s @%d"
                  % (key[0], key[1], key[2], key[3], len(buf), pat.decode()[:16], i))
            lo = max(0, i - 48)
            hi = min(len(buf), i + len(pat) + 48)
            print("   %s" % buf[lo:hi].hex(" "))
            print("   ascii: %r" % buf[lo:hi])


if __name__ == "__main__":
    main()
