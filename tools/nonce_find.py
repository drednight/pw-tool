#!/usr/bin/env python3
"""Определить, зашифрован ли хвост потока.

Решающий признак: 32 случайных байта токена (nonce) — открытый текст
или нет? Если nonce встречается в потоке как есть, поток открытый.
Если нет — поток зашифрован.

Дополнительно печатаются первые байты хвостов разных соединений и
структура серверного потока (границы TCP-посылок).
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    by_dir = {}
    for key, ss in segs.items():
        chunks, buf, ts = reassemble(ss)
        by_dir[key] = (chunks, buf)

    conns = {}
    for (a, ap, b, bp), (chunks, buf) in by_dir.items():
        if ap == 29000:
            continue
        if bp != 29000:
            continue
        conns.setdefault((a, ap), {})["cli"] = (chunks, buf)
        conns.setdefault((a, ap), {})["srv"] = by_dir.get((b, bp, a, ap), ([], b""))

    groups = {}
    for cp, d in conns.items():
        cli = d["cli"][1]
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        body = cli[3:49]
        groups.setdefault(body[0:4], []).append((cp, cli, d["srv"], body))

    for wid, items in sorted(groups.items()):
        print("=== группа WID %s, соединений %d" % (wid.hex(), len(items)))
        for cp, cli, srv, body in items:
            nonce = body[14:46]
            tail = cli[49:]
            schunks, sbuf = srv
            hit_cli = tail.find(nonce)
            hit_srv = sbuf.find(nonce)
            print(
                "  %s:%d  длина хвоста %6d, nonce в хвосте: %s, в сервере: %s"
                % (cp[0], cp[1], len(tail), hit_cli, hit_srv)
            )
        # Показать начало хвостов
        for cp, cli, srv, body in items[:3]:
            print("    %s:%d хвост[0:48] = %s" % (cp[0], cp[1], cli[49:97].hex(" ")))
        # Границы серверных посылок у первого соединения
        cp, cli, srv, body = items[0]
        schunks, sbuf = srv
        print("  серверные посылки (%s:%d), первые 6:" % (cp[0], cp[1]))
        for i, (seq, c) in enumerate(schunks[:6]):
            print("    [%d] len=%d %s" % (i, len(c), c[:48].hex(" ")))
        print("  клиентские посылки, первые 4:")
        cchunks, cbuf = conns[cp]["cli"]
        for i, (seq, c) in enumerate(cchunks[:4]):
            print("    [%d] len=%d %s" % (i, len(c), c[:48].hex(" ")))
        print()


if __name__ == "__main__":
    main()
