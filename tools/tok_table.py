#!/usr/bin/env python3
"""Таблица открытых участков всех 17 соединений текущей записи.

Клиент: первые 49 байт (0x451 + тело 46) и хвост потока.
Сервер: приветствие (type 1) и пакет type 71 — сравнение по полям.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"


def main():
    segs, _ = collect(P)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    # группируем по «паре» клиент/сервер
    pairs = {}
    for (a, ap, b, bp), buf in bd.items():
        pairs.setdefault((a, ap, b, bp), {})[a == b or ap == 29000] = buf
    rows = []
    for (a, ap, b, bp), d in pairs.items():
        cli = d.get(False, b"")
        srv = d.get(True, b"")
        if not cli and not srv:
            continue
        rows.append((a, ap, b, bp, cli, srv))
    rows.sort(key=lambda r: (r[2], r[3]))

    print("### КЛИЕНТ: открытые 49 байт")
    for a, ap, b, bp, cli, srv in rows:
        tok = cli[:3] == b"\x84\x51"
        print("%s:%-6d -> %s:%-6d  %s" % (a, ap, b, bp, "0x451" if tok else "classic"))
        print("   open: %s" % cli[:49].hex(" "))

    print("\n### СЕРВЕР: первые 100 байт")
    for a, ap, b, bp, cli, srv in rows:
        print("%s:%-6d -> %s:%-6d" % (a, ap, b, bp))
        print("   srv : %s" % srv[:100].hex(" "))


if __name__ == "__main__":
    main()
