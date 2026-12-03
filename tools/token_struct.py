#!/usr/bin/env python3
"""Разобрать пакет `0x451` (токен игрового сервера) во всех соединениях.

Печатает поля пакета и то, какие из них одинаковы в разных соединениях:
постоянные поля задают структуру, меняющиеся — данные сессии.
"""
import sys
from collections import Counter

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402
from mppc_pkt import cuint  # noqa: E402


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


def parse_token(buf):
    """Первый пакет клиента: ожидаем `0x451`."""
    t, q = cuint(buf, 0)
    size, q2 = cuint(buf, q)
    if t != 0x451:
        return None
    return buf[q2 : q2 + size], t, size


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    rows = []
    for dirs in conns.values():
        cp = None
        for (ip, port) in dirs:
            if port != 29000:
                cp = (ip, port)
                break
        if cp is None or cp not in dirs:
            continue
        buf = build(dirs[cp])
        if not buf:
            continue
        r = parse_token(buf)
        if r is None:
            print("соединение %s:%d — не токен 0x451" % cp)
            continue
        body, t, size = r
        sp = next(p for p in dirs if p != cp)
        sbuf = build(dirs[sp]) if sp in dirs else b""
        rows.append((cp, sp, body, sbuf))
    rows.sort(key=lambda r: r[0][1])

    print("токенов 0x451: %d" % len(rows))
    # Сколько байт в теле и как оно делится на постоянные/переменные части.
    lens = Counter(len(r[2]) for r in rows)
    print("длины тела: %s" % dict(lens))
    for i in range(46):
        vals = Counter(r[2][i] if i < len(r[2]) else None for r in rows)
        if len(vals) == 1:
            v = next(iter(vals))
            print("  байт %2d: постоянный %02x" % (i, v))
        else:
            print("  байт %2d: меняется (%d разных)" % (i, len(vals)))
    print()
    for cp, sp, body, sbuf in rows:
        print(
            "%s:%d -> %s:%d  %s"
            % (cp[0], cp[1], sp[0], sp[1], body.hex(" "))
        )
        if sbuf:
            print("      сервер: %s" % sbuf[:100].hex(" "))


if __name__ == "__main__":
    main()
