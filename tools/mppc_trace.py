#!/usr/bin/env python3
"""Точная трассировка разбора MPPC (зеркалит rust/src/mppc.rs).

Печатает токены (литерал/ссылка) со смещениями в выходе и позициями в битовом
потоке, чтобы увидеть, на каком токене разбор расходится с эталоном.

    python3 tools/mppc_trace.py [смещение_в_эталоне]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_variants import rc4  # noqa: E402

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


def tokens(data, pos, hist, toks):
    """Один блок MPPC. Возвращает (новая_позиция, статус)."""
    br = Bits(data, pos)
    while True:
        if br.pos + 8 > br.nbits:
            return br.pos, "end"
        b = br.rd(1)
        if b == 0:
            v = br.rd(7)
            hist.append(v)
            toks.append(("lit", len(hist) - 1, v, br.pos, br.pos - pos))
            continue
        if br.rd(1) == 0:
            v = br.rd(7)
            hist.append(0x80 | v)
            toks.append(("lit8", len(hist) - 1, 0x80 | v, br.pos, br.pos - pos))
            continue
        ts = br.pos
        if br.rd(1) == 1:
            if br.rd(1) == 1:
                off = br.rd(6)
            else:
                off = br.rd(8) + 64
        else:
            off = br.rd(13) + 320
        if off == 0:
            return br.pos, "eob"
        if off > len(hist) or off > MAX_OFF:
            return ts, "badoff(%d>%d)" % (off, len(hist))
        if br.rd(1) == 0:
            ln = 3
        else:
            k = 1
            while br.rd(1) == 1:
                k += 1
                if k > 20:
                    return ts, "badlen"
            v = br.rd(k + 1)
            ln = (1 << (k + 1)) + v
        start = len(hist)
        for _ in range(ln):
            hist.append(hist[len(hist) - off])
        toks.append(("copy", start, off, ln, br.pos, br.pos - pos))


def decode(data):
    hist = bytearray()
    toks = []
    nbits = len(data) * 8
    pos = 0
    blocks = []
    while pos + 8 <= nbits:
        mark = len(hist)
        p, st = tokens(data, pos, hist, toks)
        if st == "eob":
            blocks.append((pos, (p + 7) // 8 * 8, mark, len(hist)))
            pos = (p + 7) // 8 * 8
            continue
        if st == "end":
            break
        # сбой
        nxt = (p // 8 + 1) * 8
        if nxt <= pos:
            break
        blocks.append((pos, nxt, mark, len(hist)))
        pos = nxt
    return bytes(hist), toks, blocks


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
        blob = rc4(bytes.fromhex("d89b0349436a60096639f9f8d38242c8"), buf[82:])
        break

    out, toks, blocks = decode(blob)
    print("наш выход: %d байт, блоков %d, токенов %d" % (len(out), len(blocks), len(toks)))
    print("эталон: %d байт" % len(ref))

    n = min(len(out), len(ref))
    i = 0
    while i < n and out[i] == ref[i]:
        i += 1
    print("первое расхождение на %d" % i)

    # найти токен, покрывающий i
    idx = None
    for k, t in enumerate(toks):
        if t[0] == "copy":
            s, ln = t[1], t[3]
        else:
            s, ln = t[1], 1
        if s <= i < s + ln:
            idx = k
            break
    if idx is None:
        print("токен не найден")
        return
    for t in toks[max(0, idx - 8):idx + 8]:
        print("  ", t, "->", out[t[1]:t[1] + 16].hex(" "))
    print()
    print("наш:    ", out[i - 8:i + 24].hex(" "))
    print("эталон:", ref[i - 8:i + 24].hex(" "))

    # какой блок
    for bi, (b0, b1, m0, m1) in enumerate(blocks):
        if m0 <= i < m1:
            print("\nблок %d: сжатые байты %d..%d, выход %d..%d" % (bi, b0 // 8, b1 // 8, m0, m1))
            break


if __name__ == "__main__":
    main()
