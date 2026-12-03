#!/usr/bin/env python3
"""Что в 32-байтном поле тела `0x451` и одинаково ли оно у разных серверов.

Раскладка 49-байтового открытого заголовка клиента:

    84 51 2e | <WID:4> | 09 2c 79 81 | <mode:4> | <id:1> <len:1> | <32 байта>
    \\________/   \\_________/   \\_________/   \\________/   \\________/
     признак      WID мира     id персонажа     режим       id/длина
     режима                                              последнего поля

`2e` = 46 — длина остатка (3 + 46 = 49).

Последние 32 байта — «токен» игрового сервера. Проверяем, одинаковы ли
они у разных соединений: если да, это статическое значение (например,
`resp`), если нет — ключевой материал сессии, завязанный на сервер.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

P = "/home/user/pw-tool/PWtool/Записи/2026-12-02_20-04-58/запись.pcap"
TOKEN_MODE = bytes.fromhex("8451")


def main():
    segs, _ = collect(P)
    rows = []
    for k, ss in segs.items():
        buf = reassemble(ss)[1]
        if k[3] != 29000 or k[1] == 29000:
            continue
        if len(buf) > 49 and buf[0:2] == TOKEN_MODE:
            rows.append((k[0], k[1], k[2], buf[3:49]))
    print("0x451 соединений: %d" % len(rows))
    for ip, cport, sip, body in sorted(rows, key=lambda r: (r[3][0:4], r[1])):
        print("  %s:%-6d -> %-15s WID=%s  magic=%s  mode=%s  id=%02x len=%02x"
              % (ip, cport, sip, body[0:4].hex(), body[4:8].hex(),
                 body[8:12].hex(" "), body[12], body[13]))
        print("      токен (32 байта): %s" % body[14:46].hex(" "))

    print("\nодинаковые байты тела (внутри всех соединений сразу):")
    for i in range(46):
        vals = set(b[i] for _, _, _, b in rows)
        if len(vals) == 1:
            print("   [%2d] = %02x" % (i, next(iter(vals))))

    print("\nодинаковые байты ТОЛЬКО ВНУТРИ одной группы WID:")
    groups = {}
    for ip, cport, sip, body in rows:
        groups.setdefault(body[0:4], []).append(body)
    for wid, bodies in sorted(groups.items()):
        print("  WID=%s, соединений %d" % (wid.hex(), len(bodies)))
        for i in range(46):
            vals = set(b[i] for b in bodies)
            if len(vals) == 1:
                print("      [%2d] = %02x" % (i, next(iter(vals))))


if __name__ == "__main__":
    main()
