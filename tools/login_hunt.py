#!/usr/bin/env python3
"""Поиск классического login-рукопожатия в ТЕКУЩЕЙ записи.

Прорыв: keystream токенного режима статический (XOR-разность между WID-группами
точно равна XOR WID). Значит ключ выводится не из per-connection rand, а из
материала, общего для всего захвата: логин-сессии.

Ищем в pcap:
  * клиентский login-пакет `03 41 <len> <ident> <resp>`;
  * серверный `02 12 10 <srand16>`;
  * байты ident в потоке.
"""
import re
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    bd = {}
    for k, ss in segs.items():
        bd[k] = reassemble(ss)[1]
    print("соединений: %d" % len(bd))

    # 1. Где встречается ident?
    for ident in (b"153909633",):
        for k, v in bd.items():
            for m in re.finditer(re.escape(ident), v):
                print("ident %s в %s, смещение %d" % (ident, k, m.start()))

    # 2. Клиентские login-пакеты `03 41`.
    print("\n--- клиентские пакеты 03 41 ---")
    for k, v in bd.items():
        for m in re.finditer(b"\x03\x41", v):
            ln = v[m.start() + 2] if m.start() + 2 < len(v) else 0
            ident = v[m.start() + 3:m.start() + 3 + ln]
            print("%s @%d ident=%r" % (k, m.start(), ident))
            print("   далее: %s" % v[m.start():m.start() + 80].hex(" "))

    # 3. Серверные `02 12 10 <srand16>`.
    print("\n--- серверные 02 12 10 ---")
    for k, v in bd.items():
        for m in re.finditer(b"\x02\x12\x10", v):
            srand = v[m.start() + 3:m.start() + 19]
            print("%s @%d srand=%s" % (k, m.start(), srand.hex()))
            print("   далее: %s" % v[m.start():m.start() + 48].hex(" "))

    # 4. Полная карта соединений: кто что первым прислал.
    print("\n--- карта соединений ---")
    for (a, ap, b, bp) in sorted(bd, key=lambda k: (k[0], k[1])):
        c2s = bd.get((a, ap, b, bp), b"")
        s2c = bd.get((b, bp, a, ap), b"")
        if not c2s and not s2c:
            continue
        print(
            "%s:%d -> %s:%d | c2s=%d [%s] | s2c=%d [%s]"
            % (
                a,
                ap,
                b,
                bp,
                len(c2s),
                c2s[:12].hex(),
                len(s2c),
                s2c[:12].hex(),
            )
        )


if __name__ == "__main__":
    main()
