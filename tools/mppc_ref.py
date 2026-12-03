#!/usr/bin/env python3
"""Эталонный разбор MPPC на Python — точная копия rust/src/mppc.rs.

Разбор потока блоков с сохранением словаря (всего выхода) и журналом
токенов: (вид, позиция_в_выходе, значение, конец_бит, начало_бит).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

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

    def peek(self, n):
        p = self.pos
        v = self.rd(n)
        self.pos = p
        return v


def tokens(data, pos, hist, toks):
    """Разбирает один блок. Возвращает (позиция, статус)."""
    br = Bits(data, pos)
    while True:
        if br.pos + 8 > br.nbits:
            return br.pos, "end"
        start = br.pos
        if br.rd(1) == 0:
            v = br.rd(7)
            hist.append(v)
            toks.append(("lit", len(hist) - 1, v, br.pos, start))
            continue
        if br.rd(1) == 0:
            v = br.rd(7)
            hist.append(0x80 | v)
            toks.append(("lit8", len(hist) - 1, 0x80 | v, br.pos, start))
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
            return start, "badoff"
        if br.rd(1) == 0:
            ln = 3
        else:
            k = 1
            while br.rd(1) == 1:
                k += 1
                if k > 20:
                    return start, "badlen"
            v = br.rd(k + 1)
            ln = (1 << (k + 1)) + v
        st = len(hist)
        for _ in range(ln):
            hist.append(hist[len(hist) - off])
        toks.append(("copy", st, off, ln, br.pos, start))


def decode(data):
    """Полный разбор. Возвращает (вывод, токены, границы_блоков)."""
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
        nxt = (p // 8 + 1) * 8
        if nxt <= pos:
            break
        blocks.append((pos, nxt, mark, len(hist)))
        pos = nxt
    return bytes(hist), toks, blocks


def reference_blob(root=None):
    """Сжатый (RC4-расшифрованный) серверный поток эталонной сессии."""
    from pcap_streams import collect, reassemble  # noqa: E402
    from mppc_variants import rc4  # noqa: E402
    root = root or os.path.dirname(HERE)
    pcap = os.path.join(root, "examples/session/capture_1795785005.pcap")
    segs, _ = collect(pcap)
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100000:
            continue
        return rc4(bytes.fromhex("0c0c7e601c02d03363089535b23464d3"), buf[82:])
    raise RuntimeError("эталонный поток не найден")


def reference_plain(root=None):
    root = root or os.path.dirname(HERE)
    return open(os.path.join(root, "examples/session/s2c.bin"), "rb").read()


if __name__ == "__main__":
    blob = reference_blob()
    out, toks, blocks = decode(blob)
    ref = reference_plain()
    print("наш выход: %d, эталон: %d, блоков: %d, токенов: %d" % (
        len(out), len(ref), len(blocks), len(toks)))
    n = min(len(out), len(ref))
    i = 0
    while i < n and out[i] == ref[i]:
        i += 1
    print("первое расхождение: %d" % i)
