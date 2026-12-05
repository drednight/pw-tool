#!/usr/bin/env python3
"""Энкодер MPPC: собирает сжатый поток из открытого текста.

Нужен, чтобы побайтово восстановить формат: сравнение снятого потока
показывает, какие токены реально кодирует сервер.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

MAX_OFF = 8511
WINDOW = 8192


class BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.cur = 0
        self.n = 0

    def bit(self, b):
        self.cur = (self.cur << 1) | (b & 1)
        self.n += 1
        if self.n == 8:
            self.out.append(self.cur)
            self.cur = 0
            self.n = 0

    def bits(self, v, n):
        for i in range(n - 1, -1, -1):
            self.bit((v >> i) & 1)

    def literal(self, b):
        if b & 0x80:
            self.bit(1)
            self.bit(0)
            self.bits(b & 0x7F, 7)
        else:
            self.bit(0)
            self.bits(b, 7)

    def copy(self, off, ln):
        # выбираем кратчайшую форму смещения
        if off < 64:
            self.bit(1)
            self.bit(1)
            self.bit(1)
            self.bit(1)
            self.bits(off, 6)
        elif off < 320:
            self.bit(1)
            self.bit(1)
            self.bit(1)
            self.bit(0)
            self.bits(off - 64, 8)
        else:
            self.bit(1)
            self.bit(1)
            self.bit(0)
            self.bits(off - 320, 13)
        # длина
        if ln == 3:
            self.bit(0)
        else:
            k = 1
            while (1 << (k + 1)) + 0 <= ln:
                k += 1
            # подбираем k так, чтобы ln попал в диапазон
            while (1 << (k + 1)) > ln:
                k -= 1
            while (1 << (k + 2)) <= ln:
                k += 1
            # ln в [2^(k+1), 2^(k+2)-1] -> v = ln - 2^(k+1), занимает k+1 бит
            self.bit(1)
            for _ in range(k - 1):
                self.bit(1)
            self.bit(0)
            self.bits(ln - (1 << (k + 1)), k + 1)

    def eob(self):
        self.bit(1)
        self.bit(1)
        self.bit(1)
        self.bit(1)
        self.bits(0, 6)

    def align(self):
        while self.n:
            self.bit(0)

    def bytes(self):
        out = bytearray(self.out)
        if self.n:
            out.append(self.cur << (8 - self.n))
        return bytes(out)


def encode(plain, block=8192, min_match=3):
    """Кодирует открытый текст в поток MPPC."""
    bw = BitWriter()
    n = len(plain)
    # хеш-цепочка: last[hash] -> позиция
    heads = {}
    last = {}
    i = 0
    block_start = 0
    while i < n:
        # ищем совпадение
        best_len = 0
        best_off = 0
        if i + min_match <= n:
            key = plain[i:i + 3]
            cand = last.get(key)
            chain = []
            while cand is not None and i - cand <= MAX_OFF and len(chain) < 64:
                chain.append(cand)
                cand = last.get(("p", cand))
            for c in chain:
                if i - c > MAX_OFF:
                    continue
                l = 0
                while i + l < n and plain[c + l] == plain[i + l] and l < 6000:
                    l += 1
                if l > best_len:
                    best_len = l
                    best_off = i - c
                    if l >= 258:
                        break
        if best_len >= min_match:
            bw.copy(best_off, best_len)
            for j in range(i, i + best_len):
                k = plain[j:j + 3]
                if len(k) == 3:
                    last[("p", j)] = heads.get(k)
                    heads[k] = j
            i += best_len
        else:
            bw.literal(plain[i])
            k = plain[i:i + 3]
            if len(k) == 3:
                last[("p", i)] = heads.get(k)
                heads[k] = i
            i += 1
        # конец блока
        if i - block_start >= block:
            bw.eob()
            bw.align()
            block_start = i
    bw.eob()
    bw.align()
    return bw.bytes()


def main():
    from mppc_ref import reference_blob, reference_plain
    blob = reference_blob()
    target = reference_plain()
    enc = encode(target)
    print("эталон сжатого: %d байт" % len(blob))
    print("наш энкодер:     %d байт" % len(enc))
    n = min(len(blob), len(enc))
    i = 0
    while i < n and blob[i] == enc[i]:
        i += 1
    print("первое расхождение: байт %d (%.1f%%)" % (i, 100.0 * i / n))
    if i < n:
        print("эталон:", blob[max(0, i - 12):i + 16].hex(" "))
        print("наш:   ", enc[max(0, i - 12):i + 16].hex(" "))


if __name__ == "__main__":
    main()
