#!/usr/bin/env python3
"""Точный разбор эталонных сессий: greeting, srand, login, crand, таймлайн."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect, reassemble  # noqa: E402

REFS = [
    ("examples/capture1.pcapng", "S1 capture1.pcapng"),
    ("examples/session/capture_1795785005.pcap", "S2 capture_1795785005.pcap"),
]


def load(path):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        return {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    segs, _ = collect(path)
    return {k: reassemble(v)[1] for k, v in segs.items()}


def main():
    for path, label in REFS:
        print("=" * 78)
        print(label)
        print("=" * 78)
        bd = load(path)
        for k in sorted(bd):
            if k[0] == "192.168.1.100":
                print(" CLIENT %s:%d -> %s:%d  %d байт" % (k + (len(bd[k]),)))
                print("   %s" % bd[k][:80].hex(" "))
                if bd[k][:2] == b"\x03\x41":
                    l_id = bd[k][2]
                    ident = bd[k][3:3 + l_id]
                    l_r = bd[k][3 + l_id]
                    resp = bd[k][4 + l_id:4 + l_id + l_r]
                    print("   ident=%r  resp=%r" % (ident, resp))
                    print("   после логина: %s" % bd[k][3 + l_id + l_r:3 + l_id + l_r + 8].hex(" "))
            else:
                print(" SERVER %s:%d -> %s:%d  %d байт" % (k + (len(bd[k]),)))
                b = bd[k]
                print("   %s" % b[:100].hex(" "))
                i = b.find(b"\x01\x3c\x10")
                if i >= 0:
                    print("   greeting @%d: %s" % (i, b[i:i + 62].hex(" ")))
                    asc = b[i:i + 62]
                    j = asc.find(b"#")
                    if j >= 0:
                        print("   ASCII: %r" % asc[j:].decode("ascii", "replace"))
                j = b.find(b"\x02\x12\x10")
                if j >= 0:
                    print("   srand @%d = %s" % (j, b[j + 3:j + 19].hex()))
                    print("   после srand: %s" % b[j + 19:j + 19 + 8].hex(" "))


if __name__ == "__main__":
    main()
