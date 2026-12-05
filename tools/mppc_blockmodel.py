#!/usr/bin/env python3
"""Проверка модели «словарь сбрасывается на каждом блоке MPPC».

Варианты обработки недопустимого смещения:
  * skip  — пропустить токен и перейти к границе байта;
  * stop  — закончить разбор блока;
  * keep  — пропустить токен, словарь не сбрасывать.

Сравнивается с эталоном examples/session/s2c.bin.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import reference_blob, reference_plain  # noqa: E402

MAX_OFF = 8511


class Bits:
    __slots__ = ("d", "pos", "nbits")

    def __init__(self, d, pos=0):
        self.d = d
        self.pos = pos
        self.nbits = len(d) * 8

    def rd(self, n):
        if self.pos + n > self.nbits:
            return None
        v = 0
        for _ in range(n):
            v = (v << 1) | ((self.d[self.pos >> 3] >> (7 - (self.pos & 7))) & 1)
            self.pos += 1
        return v


def decode(data, on_bad="skip", reset_on_bad=True, limit=None):
    br = Bits(data, 0)
    out = bytearray()
    hist = bytearray()      # словарь текущего блока
    blocks = 0
    bad = 0
    while br.pos + 8 <= br.nbits:
        start = br.pos
        if br.rd(1) == 0:
            v = br.rd(7)
            hist.append(v)
            out.append(v)
            continue
        if br.rd(1) == 0:
            v = br.rd(7)
            hist.append(0x80 | v)
            out.append(0x80 | v)
            continue
        if br.rd(1) == 1:
            if br.rd(1) == 1:
                off = br.rd(6)
            else:
                off = br.rd(8) + 64
        else:
            off = br.rd(13) + 320
        if off == 0:
            blocks += 1
            br.pos = (br.pos + 7) // 8 * 8
            hist.clear()
            continue
        if br.rd(1) == 0:
            ln = 3
        else:
            k = 1
            while br.rd(1) == 1:
                k += 1
                if k > 20:
                    break
            v = br.rd(k + 1)
            ln = (1 << (k + 1)) + v
        if off > len(hist) or off > MAX_OFF:
            bad += 1
            if on_bad == "stop":
                break
            br.pos = (start // 8 + 1) * 8
            if reset_on_bad:
                hist.clear()
            continue
        for _ in range(ln):
            b = hist[len(hist) - off]
            hist.append(b)
            out.append(b)
    return bytes(out), blocks, bad


def main():
    blob = reference_blob()
    target = reference_plain()
    for on_bad in ("skip", "stop"):
        for reset in (True, False):
            out, blocks, bad = decode(blob, on_bad, reset)
            n = min(len(out), len(target))
            i = 0
            while i < n and out[i] == target[i]:
                i += 1
            print("on_bad=%-4s reset=%-5s: выход %d, блоков %d, bad %d, "
                  "совпадение с эталоном %d байт (эталон %d)" % (
                      on_bad, reset, len(out), blocks, bad, i, len(target)))


if __name__ == "__main__":
    main()
