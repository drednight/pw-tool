#!/usr/bin/env python3
"""Подбор варианта разбора MPPC, совпадающего с эталоном s2c.bin.

Эталон examples/session/s2c.bin получен исходной реализацией, текущий
разбор Rust расходится с ним на середине потока. Перебираются варианты
формул длины и смещения, пока выход не совпадёт с эталоном байт в байт.

    python3 tools/mppc_variants.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


class BR:
    """Побитовый читатель со сквозным счётом позиции."""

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

    def align(self):
        self.pos = (self.pos + 7) // 8 * 8


def read_off(br, mode):
    """Смещение ссылки. mode задаёт порядок веток и их базы."""
    if mode == "rust":
        # 1 -> (1: 6 бит) | (0: 8 бит + 64); 0 -> 13 бит + 320
        b = br.rd(1)
        if b is None:
            return None
        if b == 1:
            b2 = br.rd(1)
            if b2 is None:
                return None
            if b2 == 1:
                return br.rd(6)
            v = br.rd(8)
            return None if v is None else v + 64
        v = br.rd(13)
        return None if v is None else v + 320
    if mode == "pw":
        # 0 -> 6 бит; 1 -> (0: 8 бит + 64) | (1: 13 бит + 320)
        b = br.rd(1)
        if b is None:
            return None
        if b == 0:
            return br.rd(6)
        b2 = br.rd(1)
        if b2 is None:
            return None
        if b2 == 0:
            v = br.rd(8)
            return None if v is None else v + 64
        v = br.rd(13)
        return None if v is None else v + 320
    if mode == "rust13first":
        # 1 -> 13 бит + 320 ; 0 -> (1: 8 бит + 64) | (0: 6 бит)
        b = br.rd(1)
        if b is None:
            return None
        if b == 0:
            b2 = br.rd(1)
            if b2 is None:
                return None
            if b2 == 1:
                v = br.rd(8)
                return None if v is None else v + 64
            return br.rd(6)
        v = br.rd(13)
        return None if v is None else v + 320
    raise ValueError(mode)


def read_len(br, mode):
    """Длина копии."""
    if mode == "rust":
        if br.rd(1) == 0:
            return 3
        k = 1
        while br.rd(1) == 1:
            k += 1
            if k > 20:
                return None
        v = br.rd(k + 1)
        return None if v is None else (1 << (k + 1)) + v
    if mode == "shift_k":
        if br.rd(1) == 0:
            return 3
        k = 1
        while br.rd(1) == 1:
            k += 1
            if k > 20:
                return None
        v = br.rd(k)
        return None if v is None else (1 << k) + v + 1
    if mode == "pw":
        if br.rd(1) == 0:
            return 3
        k = 0
        while br.rd(1) == 1:
            k += 1
            if k > 20:
                return None
        v = br.rd(k)
        return None if v is None else (1 << k) + v
    if mode == "pw2":
        # 0 -> 3 ; иначе k единиц, потом k+1 бит, длина = (1<<k)+биты-1
        if br.rd(1) == 0:
            return 3
        k = 1
        while br.rd(1) == 1:
            k += 1
            if k > 20:
                return None
        v = br.rd(k)
        return None if v is None else (1 << k) + v
    if mode == "rust_minus1":
        if br.rd(1) == 0:
            return 3
        k = 1
        while br.rd(1) == 1:
            k += 1
            if k > 20:
                return None
        v = br.rd(k + 1)
        return None if v is None else (1 << (k + 1)) + v - 1
    if mode == "lit_plus":
        if br.rd(1) == 0:
            return 3
        k = 1
        while br.rd(1) == 1:
            k += 1
            if k > 20:
                return None
        v = br.rd(k + 1)
        return None if v is None else (1 << (k + 1)) + v + 1
    raise ValueError(mode)


def decode(data, len_mode, off_mode, max_off):
    out = bytearray()
    pos = 0
    nbits = len(data) * 8
    blocks = 0
    while pos + 8 <= nbits:
        br = BR(data, pos)
        ok = True
        eob = False
        while True:
            if br.pos + 8 > nbits:
                ok = False
                break
            b = br.rd(1)
            if b is None:
                ok = False
                break
            if b == 0:
                v = br.rd(7)
                if v is None:
                    ok = False
                    break
                out.append(v)
                continue
            b = br.rd(1)
            if b is None:
                ok = False
                break
            if b == 0:
                v = br.rd(7)
                if v is None:
                    ok = False
                    break
                out.append(0x80 | v)
                continue
            off = read_off(br, off_mode)
            if off is None:
                ok = False
                break
            if off == 0:
                # нулевое смещение — конец блока (EOB)
                eob = True
                break
            if off > len(out) or off > max_off:
                ok = False
                break
            ln = read_len(br, len_mode)
            if ln is None:
                ok = False
                break
            for _ in range(ln):
                out.append(out[len(out) - off])
        if not ok or not eob:
            break
        blocks += 1
        br.align()
        pos = br.pos
    return bytes(out), blocks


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
    if blob is None:
        raise SystemExit("не найден эталонный поток")
    print("эталон: %d байт, сжатый поток: %d байт" % (len(ref), len(blob)))

    best = None
    for lname in ("rust", "shift_k", "pw", "pw2", "rust_minus1", "lit_plus"):
        for oname in ("rust", "pw", "rust13first"):
            for max_off in (8511, 8191, 65535, 1 << 20):
                out, blocks = decode(blob, lname, oname, max_off)
                n = min(len(out), len(ref))
                same = 0
                while same < n and out[same] == ref[same]:
                    same += 1
                if out == ref:
                    print("СОВПАДЕНИЕ: len=%s off=%s max_off=%d -> %d байт, блоков %d"
                          % (lname, oname, max_off, len(out), blocks))
                    return
                score = (same, len(out))
                if best is None or score > best[0]:
                    best = (score, lname, oname, max_off, len(out), blocks)
    print("лучший вариант:", best)


if __name__ == "__main__":
    main()
