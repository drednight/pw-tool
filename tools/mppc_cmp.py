#!/usr/bin/env python3
"""Сравнение структуры пакетов GNET: эталон против нашей расшифровки."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_variants import rc4  # noqa: E402
from mppc_trace import decode  # noqa: E402
from mppc_pkt import cuint  # noqa: E402


def chain(buf):
    """Цепочка пакетов с самого начала потока."""
    p = 0
    out = []
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            s, q = cuint(buf, q)
        except IndexError:
            break
        end = q + s
        if end > len(buf) or t > 0x000FFFFF:
            break
        out.append((p, t, s, end))
        p = end
    return out, p


def main():
    root = os.path.dirname(HERE)
    pcap = os.path.join(root, "examples/session/capture_1795785005.pcap")
    ref = open(os.path.join(root, "examples/session/s2c.bin"), "rb").read()
    segs, _ = collect(pcap)
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100000:
            continue
        blob = rc4(bytes.fromhex("0c0c7e601c02d03363089535b23464d3"), buf[82:])
        break
    out, toks, blocks = decode(blob)

    for name, buf in (("эталон", ref), ("наш", out)):
        pk, endpos = chain(buf)
        print("%s: %d байт, цепочка %d пакетов до %d" % (name, len(buf), len(pk), endpos))
        for x in pk[:8]:
            print("    off=%d type=%d size=%d end=%d" % x)
        print("    ...")
        for x in pk[-6:]:
            print("    off=%d type=%d size=%d end=%d" % x)
        print()

    # сравним общие пакеты
    pr, _ = chain(ref)
    po, _ = chain(out)
    common = 0
    while common < min(len(pr), len(po)) and pr[common] == po[common]:
        common += 1
    print("общих пакетов подряд:", common)
    if common < min(len(pr), len(po)):
        print("  эталон:", pr[common])
        print("  наш:   ", po[common])
    print("эталон: пакетов %d, наш: %d" % (len(pr), len(po)))


if __name__ == "__main__":
    main()
