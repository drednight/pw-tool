#!/usr/bin/env python3
"""Найти общий префикс клиентских потоков внутри одной группы.

Если после рукопожатия идёт зашифрованный поток, общий префикс у разных
соединений короткий (только накладные расходы TCP). Если же поток после
рукопожатия — открытый, общий префикс будет длинным.

Печатается сам общий префикс и то, как он разбирается.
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


def common_prefix(bufs):
    n = min(len(b) for b in bufs)
    i = 0
    while i < n and len(set(b[i] for b in bufs)) == 1:
        i += 1
    return i


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    groups = {}
    for dirs in conns.values():
        cp = None
        for (ip, port) in dirs:
            if port != 29000:
                cp = (ip, port)
                break
        if cp is None or cp not in dirs:
            continue
        cli = build(dirs[cp])
        if len(cli) < 60:
            continue
        try:
            t, q = cuint(cli, 0)
            size, q2 = cuint(cli, q)
        except Exception:
            continue
        if t != 0x451:
            continue
        groups.setdefault(cli[q2 : q2 + 4], []).append((cp, cli[q2 + size :]))
    for wid, items in groups.items():
        bufs = [b for _, b in items]
        n = common_prefix(bufs)
        print("группа WID %s: %d соединений, общий префикс %d байт" % (wid.hex(), len(items), n))
        if n:
            pre = bufs[0][:n]
            for i in range(0, min(n, 96), 16):
                row = pre[i : i + 16]
                print(
                    "    %04x  %-47s  %s"
                    % (
                        i,
                        " ".join("%02x" % x for x in row),
                        "".join(chr(x) if 32 <= x < 127 else "." for x in row),
                    )
                )
            # Разбор общего префикса как GNET.
            p = 0
            n_pkt = 0
            while p < n:
                try:
                    t, q = cuint(pre, p)
                    size, q2 = cuint(pre, q)
                except Exception:
                    break
                e = q2 + size
                if e > n or t > 0x000FFFFF:
                    print(
                        "    разбор GNET обрывается на %d: type=%d size=%d (осталось %d)"
                        % (p, t, size, n - q2)
                    )
                    break
                print(
                    "    пакет %3d: off=%-5d type=%-7d size=%-6d %s"
                    % (n_pkt, p, t, size, pre[q2 : q2 + 12].hex(" "))
                )
                n_pkt += 1
                p = e
            if p >= n:
                print("    общий префикс разобран целиком: %d пакетов" % n_pkt)
        print()


if __name__ == "__main__":
    main()
