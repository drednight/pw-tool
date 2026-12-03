#!/usr/bin/env python3
"""Печать полного потока клиента и сервера с разметкой кадров.

Показывает: сырые байты, длины, попытки разбора как GNET-пакеты.
"""
import sys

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


def hexdump(data, limit=None, base=0):
    n = len(data) if limit is None else min(len(data), limit)
    for i in range(0, n, 16):
        row = data[i : i + 16]
        print(
            "  %06x  %-47s  %s"
            % (
                base + i,
                " ".join("%02x" % x for x in row),
                "".join(chr(x) if 32 <= x < 127 else "." for x in row),
            )
        )


def gnet_parse(data, limit=None):
    n = len(data) if limit is None else min(len(data), limit)
    p = 0
    idx = 0
    while p < n:
        try:
            t, q = cuint(data, p)
            size, q2 = cuint(data, q)
        except Exception as exc:
            print("    разбор сорвался на %d: %s" % (p, exc))
            return
        e = q2 + size
        if e > n:
            print("    пакет %3d off=%-5d type=%-7d size=%-6d НЕ ПОМЕЩАЕТСЯ (конец %d)" % (idx, p, t, size, e))
            return
        print(
            "    пакет %3d off=%-5d type=%-7d size=%-6d тело=%s"
            % (idx, p, t, size, data[q2 : q2 + min(size, 24)].hex(" "))
        )
        idx += 1
        p = e
    print("    всего пакетов: %d, покрыто %d байт" % (idx, p))


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    for dirs in conns.values():
        cp = None
        for (ip, port) in dirs:
            if port != 29000:
                cp = (ip, port)
                break
        if cp is None or cp not in dirs:
            continue
        cli = build(dirs[cp])
        sp = next(p for p in dirs if p != cp)
        srv = build(dirs[sp]) if sp in dirs else b""
        if not cli or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        print("=== соединение %s:%d <-> %s:%d" % (cp[0], cp[1], sp[0], sp[1]))
        print("клиент, %d байт:" % len(cli))
        hexdump(cli, 160)
        print("  разбор клиента как GNET:")
        gnet_parse(cli)
        print("сервер, %d байт:" % len(srv))
        hexdump(srv, 160)
        print("  разбор сервера как GNET:")
        gnet_parse(srv)
        return


if __name__ == "__main__":
    main()
