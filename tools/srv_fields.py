#!/usr/bin/env python3
"""Разбор ответа сервера на токен `0x451` и поиск постоянных полей.

Сервер после hello(62 байта) шлёт GNET-пакет type=0x47 size=78.
Собираются тела этих пакетов по всем токенным соединениям и выводятся
побайтово: какие позиции постоянны, а какие меняются.

Постоянные 16 байт в ответе — вероятный материал для вывода ключа.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402
from mppc_pkt import cuint  # noqa: E402


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    by_dir = {}
    for key, ss in segs.items():
        by_dir[key] = reassemble(ss)[1]

    rows = []
    for (a, ap, b, bp), cli in by_dir.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        srv = by_dir.get((b, bp, a, ap), b"")
        body = cli[3:49]
        # Разбор серверного потока на GNET-пакеты.
        p = 0
        pkts = []
        while p < len(srv) and len(pkts) < 4:
            try:
                t, q = cuint(srv, p)
                size, q2 = cuint(srv, q)
            except Exception:
                break
            if q2 + size > len(srv):
                break
            pkts.append((p, t, srv[q2 : q2 + size]))
            p = q2 + size
        rows.append(((a, ap), (b, bp), body, pkts))

    print("токенных соединений: %d" % len(rows))
    print("\n=== пакеты сервера по соединениям ===")
    for cp, sp, body, pkts in rows:
        desc = " ".join("t=%d size=%d" % (t, len(b)) for _, t, b in pkts)
        print("  %s:%d -> %s:%d  %s" % (cp[0], cp[1], sp[0], sp[1], desc))

    # Подробно: тело второго пакета (ответ на токен).
    if len(rows) < 2:
        return
    n = len(rows[0][3][1][2]) if len(rows[0][3]) > 1 else 0
    print("\n=== тело ответа сервера на токен (пакет #1), %d байт ===" % n)
    bodies = []
    for cp, sp, body, pkts in rows:
        if len(pkts) > 1:
            bodies.append((cp, pkts[1][2]))
    m = min(len(b) for _, b in bodies)
    for i in range(m):
        vals = set(b[i] for _, b in bodies)
        mark = "  " if len(vals) == 1 else "* "
        print("  %02d %s%s   %s" % (i, mark, " ".join("%02x" % v for v in sorted(vals)),
                                   " | ".join("%02x" % b[i] for _, b in bodies[:6])))

    # Тело токена клиента — для сравнения.
    print("\n=== тело токена клиента, 46 байт ===")
    tbodies = [b for _, _, b, _ in rows]
    for i in range(46):
        vals = set(b[i] for b in tbodies)
        mark = "  " if len(vals) == 1 else "* "
        print("  %02d %s%s" % (i, mark, " ".join("%02x" % v for v in sorted(vals))))


if __name__ == "__main__":
    main()
