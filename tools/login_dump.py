#!/usr/bin/env python3
"""Подробный дамп логина: клиентский пакет 03 41 и приветствие сервера."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
import pcapng_streams  # noqa: E402
from pcap_streams import collect as collect_pcap  # noqa: E402
from pcap_streams import reassemble as reassemble_pcap  # noqa: E402


def load(path):
    if path.endswith(".pcapng"):
        segs = pcapng_streams.collect(path)
        return {k: pcapng_streams.reassemble(v) for k, v in segs.items()}
    segs, _ = collect_pcap(path)
    return {k: reassemble_pcap(v)[1] for k, v in segs.items()}


def dump(path, label):
    print("#" * 74)
    print("#", label, path)
    print("#" * 74)
    bd = load(path)
    for k in sorted(bd, key=lambda x: (x[3] != 29000, x[0], x[1])):
        buf = bd[k]
        if k[3] != 29000:
            continue
        if k[1] == 29000:
            print("\n>>> SERVER %s:%d -> %s:%d  len=%d" % (k[0], k[1], k[2], k[3], len(buf)))
            print("    %s" % buf[:140].hex(" "))
            i = buf.find(b"\x02\x12\x10")
            if i >= 0:
                print("    `02 12 10` @%d -> srand=%s" % (i, buf[i + 3:i + 19].hex()))
        else:
            print("\n>>> CLIENT %s:%d -> %s:%d  len=%d" % (k[0], k[1], k[2], k[3], len(buf)))
            print("    %s" % buf[:140].hex(" "))
            i = buf.find(b"\x03\x41")
            if i >= 0:
                print("    `03 41` @%d: %r" % (i, buf[i:i + 90]))
            j = buf.find(b"\x02\x04\xff\xff\xff\xff")
            if j >= 0:
                print("    `02 04 ff ff ff ff` @%d" % j)


for path, label in ((("examples/capture1.pcapng"), "capture1 (27.11)"),
                    ("examples/session/capture_1795785005.pcap", "reference classic")):
    dump(path, label)
