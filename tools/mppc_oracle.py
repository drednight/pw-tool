#!/usr/bin/env python3
"""Пошаговый разбор MPPC с эталоном-оракулом: на каждом шаге показываем,
какие токены согласуются с эталонными байтами."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_variants import rc4  # noqa: E402
from mppc_guided import Bits, tokens_at  # noqa: E402


def main():
    root = os.path.dirname(HERE)
    pcap = os.path.join(root, "examples/session/capture_1795785005.pcap")
    target = open(os.path.join(root, "examples/session/s2c.bin"), "rb").read()
    segs, _ = collect(pcap)
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100000:
            continue
        blob = rc4(bytes.fromhex("d89b0349436a60096639f9f8d38242c8"), buf[82:])
        break

    br = Bits(blob)
    start_bit = int(sys.argv[1]) if len(sys.argv) > 1 else 92234
    start_out = int(sys.argv[2]) if len(sys.argv) > 2 else 24311

    pos = start_bit
    outlen = start_out
    for step in range(40):
        cands = tokens_at(br, pos, target, outlen)
        desc = []
        for c in cands:
            if c[0] == "copy":
                desc.append("%s off=%d len=%d -> %s" % (
                    c[0], c[1][0], c[1][1], c[2]))
            else:
                desc.append("%s %s -> бит %d" % (c[0], c[1], c[2]))
        print("шаг %d: бит %d (байт %.2f) выход %d: %d вариантов: %s" % (
            step, pos, pos / 8, outlen, len(cands), " | ".join(desc)))
        if len(cands) != 1:
            break
        c = cands[0]
        pos = c[2]
        outlen = c[3]
    print("эталон[24311:24351]:", target[24311:24351].hex(" "))


if __name__ == "__main__":
    main()
