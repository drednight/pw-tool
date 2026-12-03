#!/usr/bin/env python3
"""Управляемый разбор MPPC: эталон используется как оракул.

Ищет токены, которые дают ровно эталонные байты, и печатает, где наш
разбор (rust/src/mppc.rs) расходится с этим разбором.

    python3 tools/mppc_guided.py [смещение_в_эталоне]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_variants import rc4  # noqa: E402


class Bits:
    __slots__ = ("d", "pos", "nbits")

    def __init__(self, d, pos=0):
        self.d = d
        self.pos = pos
        self.nbits = len(d) * 8

    def get(self, pos, n):
        if pos + n > self.nbits:
            return None
        v = 0
        for i in range(n):
            v = (v << 1) | ((self.d[(pos + i) >> 3] >> (7 - ((pos + i) & 7))) & 1)
        return v

    def bit(self, pos):
        return (self.d[pos >> 3] >> (7 - (pos & 7))) & 1


def tokens_at(br, pos, target, outlen):
    """Все варианты токена на позиции pos, дающие эталонные байты."""
    out = []
    if br.bit(pos) == 0:
        v = br.get(pos + 1, 7)
        if v is not None and outlen < len(target) and target[outlen] == v:
            out.append(("lit", v, pos + 8, outlen + 1))
        return out
    if br.get(pos, 2) == 2:
        v = br.get(pos + 2, 7)
        if v is not None and outlen < len(target) and target[outlen] == (0x80 | v):
            out.append(("lit8", 0x80 | v, pos + 9, outlen + 1))
        return out
    # ссылка
    pre = br.get(pos, 4)
    if pre is None:
        return out
    if pre == 0xF:
        off = br.get(pos + 4, 6)
        if off is None:
            return out
        if off == 0:
            out.append(("eob", 0, (pos + 10 + 7) // 8 * 8, outlen))
            return out
        plen = 10
    elif pre == 0xE:
        off = br.get(pos + 4, 8)
        if off is None:
            return out
        off += 64
        plen = 12
    else:
        off = br.get(pos + 3, 13)
        if off is None:
            return out
        off += 320
        plen = 16
    # длина
    if br.bit(pos + plen) == 0:
        ln = 3
        lbits = 1
    else:
        k = 0
        while br.bit(pos + plen + k) == 1:
            k += 1
            if k > 20:
                return out
        v = br.get(pos + plen + k + 1, k + 1)
        if v is None:
            return out
        ln = (1 << (k + 1)) + v
        lbits = 2 * k + 2
    npos = pos + plen + lbits
    if outlen + ln > len(target) or off > outlen:
        return out
    good = True
    for i in range(ln):
        if target[outlen + i] != target[outlen - off + i]:
            good = False
            break
    if good:
        out.append(("copy", (off, ln), npos, outlen + ln))
    return out


def guided(br, target, start_bit, start_outlen, max_steps=100000):
    """DFS по токенам с оракулом target. Возвращает список (pos, outlen, токен)."""
    res = []
    stack = [(start_bit, start_outlen, [])]
    seen = set()
    steps = 0
    while stack:
        pos, outlen, path = stack.pop()
        steps += 1
        if steps > 4000000:
            break
        if outlen == len(target):
            res.append((pos, path))
            if len(res) > 5:
                break
            continue
        if pos >= br.nbits:
            continue
        for tok in tokens_at(br, pos, target, outlen):
            key = (tok[2], tok[3])
            if key in seen:
                continue
            seen.add(key)
            stack.append((tok[2], tok[3], path + [tok]))


def main():
    root = os.path.dirname(HERE)
    pcap = os.path.join(root, "examples/session/capture_1795785005.pcap")
    target = open(os.path.join(root, "examples/session/s2c.bin"), "rb").read()
    segs, _ = collect(pcap)
    for key, ss in sorted(segs.items()):
        chunks, buf, _ = reassemble(ss)
        if len(buf) < 100000:
            continue
        blob = rc4(bytes.fromhex("0c0c7e601c02d03363089535b23464d3"), buf[82:])
        break

    br = Bits(blob)
    # Пробуем несколько стартовых позиций и ищем полное совпадение.
    # Старт: наш разбор дошёл до бита 92234, выход 24311.
    for start_outlen in (24311,):
        for start_bit in range(92220, 92250):
            got = guided(br, target, start_bit, start_outlen)
            if got:
                print("НАЙДЕНО: старт бит=%d, выход=%d, путей %d" % (
                    start_bit, start_outlen, len(got)))
                pos, path = got[0]
                for t in path[:24]:
                    print("   ", t)
                print("   ... всего токенов", len(path), "конец бит", pos,
                      "конец выхода", path[-1][3] if path else start_outlen)
                return
    print("полное совпадение не найдено")


if __name__ == "__main__":
    main()
