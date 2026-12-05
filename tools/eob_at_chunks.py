#!/usr/bin/env python3
"""Проверка: стоит ли маркер конца блока (EOB) перед границей TCP-чанка.

Если кодировщик сбрасывает блок на каждой отправке, то перед границей
чанка должен стоять `1111 000000` и за ним только нули (выравнивание).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_ref import decode, reference_blob  # noqa: E402

EOB = "1111000000"


def main():
    segs, _ = collect("examples/session/capture_1795785005.pcap")
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100000:
            continue
        break
    cum = 0
    bounds = []
    for seq, data in chunks:
        cum += len(data)
        bounds.append(cum - 82)
    bounds = sorted(set(b for b in bounds if b > 0))

    blob = reference_blob()
    bits = "".join(str((blob[i >> 3] >> (7 - (i & 7))) & 1) for i in range(len(blob) * 8))

    hit = miss = 0
    misses = []
    for b in bounds:
        end = b * 8
        ok = False
        for p in range(max(0, end - 60), end - 9):
            if bits[p:p + 10] == EOB and all(c == "0" for c in bits[p + 10:end]):
                ok = True
                break
        if ok:
            hit += 1
        else:
            miss += 1
            misses.append(b)
    print("границ чанков: %d, с EOB перед ними: %d, без: %d" % (
        len(bounds), hit, miss))
    print("первые без EOB:", misses[:25])

    # наши границы блоков
    out, toks, blocks = decode(blob)
    eob = sorted(set(b[1] // 8 for b in blocks))
    print("\nнаших границ блоков: %d" % len(eob))
    lost = [b for b in bounds if b not in set(eob)]
    print("границ чанков без нашего EOB: %d из %d" % (len(lost), len(bounds)))
    print("первые такие:", lost[:25])


if __name__ == "__main__":
    main()
