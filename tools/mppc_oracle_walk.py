#!/usr/bin/env python3
"""Полный проход по эталону с оракулом: восстанавливает токены оригинала
и отмечает «дыры» — биты, потраченные без выдачи байтов."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import reference_blob, reference_plain  # noqa: E402
from mppc_guided import Bits, tokens_at  # noqa: E402


def walk(br, target, max_steps=400000):
    pos = 0
    outlen = 0
    steps = 0
    holes = []
    seq = []
    while outlen < len(target) and steps < max_steps:
        steps += 1
        cands = tokens_at(br, pos, target, outlen)
        if not cands:
            break
        if len(cands) > 1:
            # выбираем первый, но помечаем неоднозначность
            pass
        c = cands[0]
        if c[2] != pos:
            holes.append((outlen, pos, c[2], c[0], c[1]))
        seq.append((outlen, pos, c))
        pos = c[2]
        outlen = c[3]
    return seq, holes, outlen, pos


def main():
    blob = reference_blob()
    target = reference_plain()
    br = Bits(blob)
    seq, holes, outlen, pos = walk(br, target)
    print("эталон разобран: %d байт из %d, конец бит %d, шагов %d" % (
        outlen, len(target), pos, len(seq)))
    print("дыр (биты без вывода): %d" % len(holes))
    for h in holes[:40]:
        print("   выход %d: биты %d..%d -> %s %s" % (h[0], h[1], h[2], h[3], h[4]))
    if len(holes) > 40:
        print("   ... ещё %d" % (len(holes) - 40))


if __name__ == "__main__":
    main()
