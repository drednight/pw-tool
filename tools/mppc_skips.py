#!/usr/bin/env python3
"""Ищет все «пропуски» в потоке MPPC: места, где оригинал (по эталону)
потратил биты без выдачи байтов.

Использует эталон как оракул: на каждом шаге ищет токен, дающий нужные
байты; если прямого продолжения нет — перебирает следующие позиции.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import reference_blob, reference_plain  # noqa: E402
from mppc_guided import Bits, tokens_at  # noqa: E402


def bits_of(blob, p0, p1):
    return "".join(str((blob[i >> 3] >> (7 - (i & 7))) & 1) for i in range(p0, p1))


def main():
    blob = reference_blob()
    target = reference_plain()
    br = Bits(blob)
    pos = 0
    outlen = 0
    skips = []
    steps = 0
    prev_end = 0
    while outlen < len(target) and steps < 2000000:
        steps += 1
        cands = tokens_at(br, pos, target, outlen)
        if not cands:
            # ищем ближайшую позицию, где продолжение возможно
            found = None
            for p in range(pos + 1, min(pos + 40, br.nbits)):
                if tokens_at(br, p, target, outlen):
                    found = p
                    break
            if found is None:
                print("ЗАСТРЯЛИ на выходе %d бит %d" % (outlen, pos))
                break
            skips.append((outlen, prev_end, found, found - prev_end))
            pos = found
            continue
        c = cands[0]
        prev_end = c[2]
        pos = c[2]
        outlen = c[3]

    print("эталон разобран: %d из %d байт, шагов %d" % (outlen, len(target), steps))
    print("пропусков: %d" % len(skips))
    for s in skips[:40]:
        outlen, a, b, n = s
        print("  выход %7d: биты %7d..%7d (%2d бит)  %s" % (
            outlen, a, b, n, bits_of(blob, a, b)))
    if len(skips) > 40:
        print("  ... ещё %d" % (len(skips) - 40))


if __name__ == "__main__":
    main()
