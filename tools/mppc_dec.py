#!/usr/bin/env python3
"""Распаковка потока MPPC — порт rust/src/mppc.rs.

Нужен, чтобы проверить серверный поток записи без RC4: если поток
сжат, но не зашифрован, распаковка даст готовый поток GNET.

    python3 tools/mppc_dec.py <файл.bin> [смещение]
"""
import sys


class Bits:
    __slots__ = ("d", "pos", "nbits")

    def __init__(self, d):
        self.d = d
        self.pos = 0
        self.nbits = len(d) * 8

    def rd(self, n):
        if self.pos + n > self.nbits:
            return None
        v = 0
        for _ in range(n):
            v = (v << 1) | ((self.d[self.pos >> 3] >> (7 - (self.pos & 7))) & 1)
            self.pos += 1
        return v


def tokens(data, pos, hist):
    """Один блок MPPC. Возвращает (позиция, ошибка)."""
    br = Bits(data)
    br.pos = pos

    def rd(n):
        v = br.rd(n)
        if v is None:
            raise EndOfStream
        return v

    class EndOfStream(Exception):
        pass

    try:
        while True:
            ts = br.pos
            if br.pos + 8 > br.nbits:
                return br.pos, "end"
            if rd(1) == 0:
                hist.append(rd(7))
                continue
            if rd(1) == 0:
                hist.append(0x80 | rd(7))
                continue
            if rd(1) == 1:
                if rd(1) == 1:
                    off = rd(6)
                else:
                    off = rd(8) + 64
            else:
                off = rd(13) + 320
            if off == 0:
                return br.pos, "eob"
            if off > len(hist) or off > 8511:
                return ts, "badoff"
            if rd(1) == 0:
                ln = 3
            else:
                k = 1
                while rd(1) == 1:
                    k += 1
                    if k > 20:
                        return ts, "badoff"
                ln = (1 << (k + 1)) + rd(k + 1)
            for _ in range(ln):
                hist.append(hist[len(hist) - off])
    except EndOfStream:
        return br.pos, "end"


def decode(data, resync=True):
    """Распаковать поток блоков MPPC. Возвращает (байты, блоки, плохие)."""
    out = bytearray()
    pos = 0
    nbits = len(data) * 8
    blocks = 0
    bad = 0
    in_bad = False
    while pos + 8 <= nbits:
        mark = len(out)
        p, err = tokens(data, pos, out)
        if err == "eob":
            blocks += 1
            in_bad = False
            pos = (p + 7) // 8 * 8
        elif err == "end":
            del out[mark:]
            break
        else:
            del out[mark:]
            if not in_bad:
                bad += 1
                in_bad = True
            if not resync:
                break
            nxt = (p // 8 + 1) * 8
            if nxt <= pos:
                break
            pos = nxt
    return bytes(out), blocks, bad


def cuint(buf, p):
    x = buf[p]
    if x < 0x80:
        return x, p + 1
    if x < 0xC0:
        return ((x & 0x3F) << 8) | buf[p + 1], p + 2
    if x < 0xE0:
        return int.from_bytes(bytes([x & 0x1F, buf[p + 1], buf[p + 2], buf[p + 3]]), "big"), p + 4
    return int.from_bytes(bytes([buf[p + 1], buf[p + 2], buf[p + 3], buf[p + 4]]), "big"), p + 5


def gnetscan(buf):
    """Число подряд идущих корректных пакетов GNET и типы."""
    p = 0
    n = 0
    types = {}
    while p < len(buf):
        try:
            t, q = cuint(buf, p)
            ln, q2 = cuint(buf, q)
        except IndexError:
            break
        if q2 + ln > len(buf):
            break
        types[t] = types.get(t, 0) + 1
        p = q2 + ln
        n += 1
    return n, types


if __name__ == "__main__":
    path = sys.argv[1]
    off = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    data = open(path, "rb").read()[off:]
    out, blocks, bad = decode(data)
    n, types = gnetscan(out)
    print("распаковано %d байт, блоков %d, плохих %d" % (len(out), blocks, bad))
    print("GNET: %d пакетов подряд, типы %s" % (n, sorted(types.items())[:12]))
    print("начало:", out[:64].hex(" "))
