#!/usr/bin/env python3
"""Разбор расхождения на токене копирования в эталонном потоке."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_variants import rc4  # noqa: E402
from mppc_trace import decode  # noqa: E402


def bits_of(data, start, end):
    s = ""
    for i in range(start, end):
        s += str((data[i >> 3] >> (7 - (i & 7))) & 1)
    return s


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

    # токен, покрывающий расхождение
    i = 24311
    idx = None
    for k, t in enumerate(toks):
        s, ln = (t[1], t[3]) if t[0] == "copy" else (t[1], 1)
        if s <= i < s + ln:
            idx = k
            break
    t = toks[idx]
    print("токен расхождения:", t)

    # восстановим начало битовой позиции токена
    # повторно разбираем, запоминая стартовую позицию каждого токена
    from mppc_trace import Bits, MAX_OFF

    def tokens2(data, pos, hist, toks):
        br = Bits(data, pos)
        while True:
            if br.pos + 8 > br.nbits:
                return br.pos, "end"
            startbit = br.pos
            b = br.rd(1)
            if b == 0:
                v = br.rd(7)
                hist.append(v)
                toks.append(("lit", len(hist) - 1, v, br.pos, startbit))
                continue
            if br.rd(1) == 0:
                v = br.rd(7)
                hist.append(0x80 | v)
                toks.append(("lit8", len(hist) - 1, 0x80 | v, br.pos, startbit))
                continue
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
                return startbit, "badoff"
            if br.rd(1) == 0:
                ln = 3
            else:
                k = 1
                while br.rd(1) == 1:
                    k += 1
                v = br.rd(k + 1)
                ln = (1 << (k + 1)) + v
            st = len(hist)
            for _ in range(ln):
                hist.append(hist[len(hist) - off])
            toks.append(("copy", st, off, ln, br.pos, startbit))

    hist = bytearray()
    toks2 = []
    nbits = len(blob) * 8
    pos = 0
    while pos + 8 <= nbits:
        p, st = tokens2(blob, pos, hist, toks2)
        if st == "eob":
            pos = (p + 7) // 8 * 8
            continue
        if st == "end":
            break
        nxt = (p // 8 + 1) * 8
        if nxt <= pos:
            break
        pos = nxt
    tk = toks2[idx]
    print("токен с позициями:", tk)
    startbit = tk[5]
    endbit = tk[4]
    print("биты токена:", bits_of(blob, startbit, endbit))

    # ищем 19 0f 5e в истории
    histb = bytes(out)
    pat = bytes.fromhex("190f5e")
    posn = 0
    hits = []
    while True:
        j = histb.find(pat, posn, 24311)
        if j < 0:
            break
        hits.append(j)
        posn = j + 1
    print("\nвхождения 19 0f 5e в истории до 24311:", len(hits))
    for h in hits[:20]:
        print("   позиция %d, расстояние от 24311 = %d" % (h, 24311 - h))

    # контекст фикстуры
    print("\nфикстур[24280:24360]:", ref[24280:24360].hex(" "))
    print("наш    [24280:24360]:", out[24280:24360].hex(" "))

    # ближайшие варианты: что лежит на расстоянии 7588 и на 7588 от начала окна
    print("\nна расстоянии 7588 от 24311 ->", histb[24311 - 7588:24311 - 7588 + 8].hex(" "))
    win = 24311 - 8192
    print("окно 8192 начинается с", win, "-> там +7588 =", histb[win + 7588:win + 7588 + 8].hex(" "))
    for off in (7588,):
        for base in (0, win):
            p = base + off
            if 0 <= p < len(histb):
                print("  base=%d off=%d -> %s" % (base, off, histb[p:p + 8].hex(" ")))


if __name__ == "__main__":
    main()
