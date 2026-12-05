#!/usr/bin/env python3
"""Найти в потоках записи байты, одинаковые во всех соединениях.

Если после рукопожатия идёт зашифрованный поток, одинаковых байт там
быть не должно: у каждого соединения свой ключ. Одинаковые позиции —
это либо открытый текст протокола, либо общий ключ (его переиспользовали).
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402


def build(segs):
    data = sorted([s for s in segs if s[2]], key=lambda s: s[0])
    if not data:
        return b""
    base = data[0][0]
    buf = bytearray()
    for seq, flags, payload, ts in data:
        s = seq - base
        if s > len(buf):
            buf.extend(b"\x00" * (s - len(buf)))
        skip = max(0, len(buf) - s)
        if skip < len(payload):
            buf.extend(payload[skip:])
    return bytes(buf)


def positions(bufs, limit):
    """Позиции, где у всех потоков байт одинаковый."""
    n = min(len(b) for b in bufs)
    out = []
    for i in range(min(n, limit)):
        vals = set(b[i] for b in bufs)
        if len(vals) == 1:
            out.append((i, next(iter(vals))))
    return out


def runs(pos):
    """Сжать список позиций в непрерывные участки."""
    out = []
    for i, v in pos:
        if out and out[-1][1] + 1 == i and out[-1][3] == v:
            out[-1][1] = i
            continue
        out.append([i, i, v, v])
    return out


def main():
    path = sys.argv[1]
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 160
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    items = []
    for dirs in conns.values():
        cp = None
        for (ip, port) in dirs:
            if port != 29000:
                cp = (ip, port)
                break
        if cp is None or cp not in dirs:
            continue
        sp = next(p for p in dirs if p != cp)
        items.append((cp, sp, build(dirs[cp]), build(dirs[sp]) if sp in dirs else b""))
    items = [it for it in items if len(it[2]) > 20 and len(it[3]) > 20]
    print("соединений с данными: %d" % len(items))

    for label, idx in (("клиент", 2), ("сервер", 3)):
        bufs = [it[idx] for it in items]
        pos = positions(bufs, limit)
        print("\n%s: одинаковых позиций %d из %d" % (label, len(pos), limit))
        for a, b, v, _ in runs(pos):
            vals = set(bufs[i][a] for i in range(len(bufs)))
            print(
                "  %4d..%-4d (%2d байт): %s"
                % (a, b, b - a + 1, " ".join("%02x" % x for x in vals))
            )


if __name__ == "__main__":
    main()
