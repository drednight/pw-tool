#!/usr/bin/env python3
"""Различить «хвост зашифрован» и «хвост в открытом виде».

Признаки открытого текста:
  * в потоке встречается магия сессии `09 2c 79 81` (в эталоне она
    многократно встречается в расшифрованных потоках);
  * встречаются типовые префиксы GNET-пакетов `02 12 10`, `52 0c`;
  * байты имеют неравномерное распределение (много малых значений).

Если ни одного признака нет — поток зашифрован.
"""
import collections
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402

MAGIC = bytes.fromhex("092c7981")


def stats(name, buf):
    n = len(buf)
    c = collections.Counter(buf)
    small = sum(v for k, v in c.items() if k < 16)
    zero = c.get(0, 0)
    print("  %-28s длина %7d, уникальных %3d, байт<16: %5.2f%%, нулей %5.2f%%"
          % (name, n, len(c), 100.0 * small / n, 100.0 * zero / n))
    for pat, label in (
        (MAGIC, "магия 092c7981"),
        (bytes.fromhex("021210"), "префикс 02 12 10"),
        (bytes.fromhex("520c"), "префикс 52 0c"),
        (bytes.fromhex("041d"), "префикс 04 1d"),
        (b"GN/", "маркер GN/"),
    ):
        hits = []
        p = buf.find(pat)
        while p >= 0 and len(hits) < 5:
            hits.append(p)
            p = buf.find(pat, p + 1)
        cnt = buf.count(pat)
        if cnt:
            print("      %-16s встречается %6d раз, первые позиции %s" % (label, cnt, hits))


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    by_dir = {}
    for key, ss in segs.items():
        by_dir[key] = reassemble(ss)[1]

    conns = []
    for (a, ap, b, bp), cli in by_dir.items():
        if ap == 29000 or bp != 29000:
            continue
        if len(cli) < 49 or cli[0] != 0x84 or cli[1] != 0x51:
            continue
        srv = by_dir.get((b, bp, a, ap), b"")
        conns.append(((a, ap), cli, srv))
    conns.sort(key=lambda c: -len(c[1]))

    print("=== ЭТАЛОН: расшифрованные потоки (известный ключ) ===")
    for name, buf in (
        ("c2s.bin (расшифрован)", open("examples/session/c2s.bin", "rb").read()),
        ("s2c.bin (расшифрован)", open("examples/session/s2c.bin", "rb").read()),
    ):
        stats(name, buf)

    print("\n=== ТЕКУЩАЯ ЗАПИСЬ: сырые потоки ===")
    for cp, cli, srv in conns[:3]:
        print("  соединение %s:%d -> %s:%d" % (cp[0], cp[1], srv[:0].__class__ and cp, cp[1]))
        stats("клиент: токен (49 б)", cli[:49])
        stats("клиент: хвост", cli[49:])
        stats("сервер: хвост с 81", srv[81:])


if __name__ == "__main__":
    main()
