#!/usr/bin/env python3
"""Глубокий разбор тел ответов 30501 и 30504.

Проверяется гипотеза, что тело — это список записей переменной длины,
и что каждый список начинается со счётчика.
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets, streams  # noqa: E402


def collect(targets):
    out = {t: [] for t in targets}
    for label, data in streams(Path(__file__).resolve().parent.parent):
        for off, kind, body, ln in packets(data):
            if kind in targets:
                out[kind].append((label, data[body : body + ln]))
    return out


def main() -> None:
    g = collect({30501, 30504})
    r1 = [b for _, b in g[30501]]
    r4 = [b for _, b in g[30504]]

    print("=" * 74)
    print("30501: заголовок 12 байт, дальше u8-счётчик?")
    for b in r1[:8]:
        c = b[12]
        rest = len(b) - 13
        print(
            f"  len={len(b):5d} ctr@4={be32(b,4):6d} sess={be32(b,8):8d} "
            f"byte12={c:3d} остаток={rest:5d}  остаток/count={rest / c if c else 0:.3f}"
        )

    print("\n  статистика: остаток делится на byte12?")
    ok = 0
    for b in r1:
        c = b[12]
        if c and (len(b) - 13) % c == 0:
            ok += 1
    print(f"    делится: {ok}/{len(r1)}")
    print("  частное (остаток/count):", Counter(
        (len(b) - 13) // b[12] for b in r1 if b[12] and (len(b) - 13) % b[12] == 0
    ).most_common(8))

    print("\n" + "=" * 74)
    print("30501: содержимое при byte12 = 1 (самые маленькие)")
    for b in sorted(r1, key=len)[:4]:
        print(f"  len={len(b)}: {b.hex()}")

    print("\n" + "=" * 74)
    print("30504: заголовок 17 байт, дальше u8-счётчик?")
    for b in r4[:8]:
        c = b[17]
        rest = len(b) - 18
        print(
            f"  len={len(b):5d} id={be32(b,4):10d} byte8={b[8]} "
            f"marker={b[9:13].hex()} sess={be32(b,13):8d} byte17={c:3d} "
            f"остаток={rest:5d} остаток/count={rest / c if c else 0:.3f}"
        )
    ok = sum(1 for b in r4 if b[17] and (len(b) - 18) % b[17] == 0)
    print(f"  остаток делится на byte17: {ok}/{len(r4)}")
    print("  byte17 значения:", Counter(b[17] for b in r4).most_common(10))

    print("\n  содержимое после 18 при byte17=5:")
    b = r4[0]
    print(f"   {b[17:18].hex()} {' '.join(b[18 + 8 * i : 26 + 8 * i].hex() for i in range(5))}")


if __name__ == "__main__":
    main()
