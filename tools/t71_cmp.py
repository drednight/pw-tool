#!/usr/bin/env python3
"""Соединение 60555 -> 92.38.244.102: классический вход на игровой сервер.

Сервер: открытое `02 12 10 <srand16>`, затем type 71 (78 байт), потом шифр.
Клиент: сразу шифр (первое открытое сообщение — рукопожатие — вне записи).

Сравниваем type 71 этого соединения с токенными: что в нём общего.
"""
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
        if ap == 29000 or bp != 29000:
            continue
        srv = bd.get((b, bp, a, ap), b"")
        if len(cli) < 49 or cli[0] != 0x84:
            # классическое соединение к игровому серверу
            if ap == 60555 and bp == 29000:
                print("== классическое соединение %s:%d -> %s:%d" % (a, ap, b, bp))
                print("   клиент (%d байт): %s" % (len(cli), cli[:40].hex(" ")))
                print("   сервер (%d байт): %s" % (len(srv), srv[:40].hex(" ")))
                srand = srv[3:19]
                print("   srand (открыто): %s" % srand.hex(" "))
                body = srv[20:20 + 78]
                print("   type71 (%d байт): %s" % (len(body), body.hex(" ")))
                rows.append(("classic", ap, body))
            continue
        wid = cli[3:7]
        grp = "A" if wid == WID_A else ("B" if wid == WID_B else "?")
        body = srv[64:64 + 78]
        rows.append((grp, ap, body))
    print()
    # общие байты type71 между классическим и токенными
    cls = [r for r in rows if r[0] == "classic"][0][2]
    print("сравнение type71: классика vs токен:")
    for grp, ap, body in rows:
        if grp == "classic":
            continue
        same = [i for i in range(78) if body[i] == cls[i]]
        print("   %s %5d: совпали байты %s" % (grp, ap, same))


if __name__ == "__main__":
    main()
