#!/usr/bin/env python3
"""Полное тело пакета type 71 (game server) по всем токенным соединениям:
какие байты общие для всех, какие — для группы, какие — для соединения."""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

WID_A = bytes.fromhex("0013ced1")
WID_B = bytes.fromhex("7b60e130")


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    rows = []
    for (a, ap, b, bp), cli in bd.items():
        if ap == 29000 or bp != 29000 or len(cli) < 49 or cli[0] != 0x84:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        # тело type 71: заголовок 47 4e (kind 71, size 78) на offset 62
        if len(srv) < 62 + 2 + 78:
            continue
        body = srv[64:64 + 78]
        grp = "A" if cli[3:7] == WID_A else ("B" if cli[3:7] == WID_B else "?")
        rows.append((grp, ap, body))
    print("соединений с type71: %d" % len(rows))
    n = min(len(r[2]) for r in rows)
    print("\nбайт  | общий для всех | A(пример) | B(пример)")
    ga = [r for r in rows if r[0] == "A"]
    gb = [r for r in rows if r[0] == "B"]
    for i in range(n):
        vals = {r[2][i] for r in rows}
        if len(vals) == 1:
            tag = "ОБЩИЙ"
        elif len({r[2][i] for r in ga}) == 1 and len({r[2][i] for r in gb}) == 1 \
                and ga[0][2][i] != gb[0][2][i]:
            tag = "группа"
        else:
            tag = "соединение"
        print("  %2d  %-4s  %02x %02x | %02x %02x" % (i, tag, ga[0][2][i], ga[1][2][i],
                                                       gb[0][2][i], gb[1][2][i]))
    print("\nполное тело (A#%d): %s" % (ga[0][1], ga[0][2].hex(" ")))
    print("полное тело (A#%d): %s" % (ga[1][1], ga[1][2].hex(" ")))
    print("полное тело (B#%d): %s" % (gb[0][1], gb[0][2].hex(" ")))


if __name__ == "__main__":
    main()
