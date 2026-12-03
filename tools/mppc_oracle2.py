#!/usr/bin/env python3
"""Полный проход по эталону с оракулом с откатом.

На каждом шаге пробуем все подходящие токены; при отсутствии продолжения
ищем ближайшую позицию, где продолжение возможно, и отмечаем «пропуск».
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import reference_blob, reference_plain  # noqa: E402
from mppc_guided import Bits, tokens_at  # noqa: E402


def bitstr(blob, p0, p1):
    return "".join(str((blob[i >> 3] >> (7 - (i & 7))) & 1) for i in range(p0, p1))


def walk(br, target, blob, maxsteps=400000, lookahead=40):
    pos = 0
    outlen = 0
    prev_end = 0
    skips = []
    steps = 0
    while outlen < len(target) and steps < maxsteps:
        steps += 1
        cands = tokens_at(br, pos, target, outlen)
        if not cands:
            found = None
            for p in range(pos + 1, min(pos + 40, br.nbits)):
                if tokens_at(br, p, target, outlen):
                    found = p
                    break
            if found is None:
                return outlen, pos, skips, steps, "застряли"
            skips.append((outlen, prev_end, found, found - prev_end))
            pos = found
            continue
        # выбираем кандидата с самым длинным продолжением
        best = None
        bestlen = -1
        for c in cands[:4]:
            p2, o2, n2 = c[2], c[3], 0
            while o2 < len(target) and n2 < lookahead:
                cs = tokens_at(br, p2, target, o2)
                if not cs:
                    break
                p2, o2 = cs[0][2], cs[0][3]
                n2 += 1
            if o2 > bestlen:
                bestlen = o2
                best = c
        c = best
        prev_end = c[2]
        pos = c[2]
        outlen = c[3]
    return outlen, pos, skips, steps, "ок"


def main():
    blob = reference_blob()
    target = reference_plain()
    br = Bits(blob)
    outlen, pos, skips, steps, why = walk(br, target, blob)
    print("эталон разобран: %d из %d байт (шагов %d, %s)" % (
        outlen, len(target), steps, why))
    print("пропусков: %d" % len(skips))
    for s in skips:
        o, a, b, n = s
        print("  выход %7d: биты %7d..%7d (%2d бит)  %s" % (
            o, a, b, n, bitstr(blob, a, b)))


if __name__ == "__main__":
    main()
