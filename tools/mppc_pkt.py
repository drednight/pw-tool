#!/usr/bin/env python3
"""Разбор границ пакетов GNET в эталоне и в нашей расшифровке."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_variants import rc4  # noqa: E402
from mppc_trace import decode  # noqa: E402


def cuint(buf, p):
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        return int.from_bytes(bytes([b & 0x1F]) + buf[p + 1:p + 4], "big"), p + 4
    return int.from_bytes(buf[p + 1:p + 5], "big"), p + 5


def packets(buf):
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
        out.append((p, t, q, s, end))
        p = end
    return out


def main():
    root = os.path.dirname(HERE)
    pcap = os.path.join(root, "examples/session/capture_1795785005.pcap")
    ref = open(os.path.join(root, "examples/session/s2c.bin"), "rb").read()
    segs, _ = collect(pcap)
    blob = None
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100000:
            continue
        blob = rc4(bytes.fromhex("0c0c7e601c02d03363089535b23464d3"), buf[82:])
        break

    out, toks, blocks = decode(blob)

    for name, buf in (("эталон", ref), ("наш", out)):
        pk = packets(buf)
        # непрерывная цепочка с самого начала
        cont = 0
        for x in pk:
            if x[0] == 0 or (cont and pk[cont - 1][4] == x[0]):
                cont += 1
            else:
                break
        print("%s: байт %d, пакетов в цепочке %d, всего разобрано %d" % (
            name, len(buf), cont, len(pk)))
        # пакет, покрывающий 24311
        for x in pk:
            if x[0] <= 24311 < x[4]:
                print("   пакет на 24311: offset=%d type=%d body=%d size=%d end=%d" % (
                    x[0], x[1], x[2], x[3], x[4]))
                print("   тело:", buf[x[2]:x[2] + min(48, x[3])].hex(" "))
                break
        # последние пакеты
        print("   последние 3:", [(x[0], x[1], x[3]) for x in pk[-3:]])

    # ищем байты фикстура в сжатом потоке
    pat = bytes.fromhex("190f5e65")
    j = blob.find(pat)
    print("\n19 0f 5e 65 в сжатом потоке:", j)
    j2 = out.find(pat)
    print("19 0f 5e 65 в нашей расшифровке:", j2)
    j3 = ref.find(pat)
    print("19 0f 5e 65 в эталоне:", j3)


if __name__ == "__main__":
    main()
