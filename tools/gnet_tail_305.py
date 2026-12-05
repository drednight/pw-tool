#!/usr/bin/env python3
"""Содержимое записей 30501 и хвост 30504."""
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
                out[kind].append((label, off, data[body : body + ln]))
    return out


def entries(body: bytes, start: int):
    out = []
    p = start
    while p < len(body):
        if p + 5 > len(body):
            return out, p, False
        ln = body[p + 4]
        if p + 5 + ln > len(body):
            return out, p, False
        out.append((be32(body, p), body[p + 5 : p + 5 + ln]))
        p += 5 + ln
    return out, p, True


def main() -> None:
    g = collect({30501, 30503, 30504})
    r1, r3, r4 = g[30501], g[30503], g[30504]

    print("=" * 74)
    print("30501: payload 8 байт = два u32; являются ли они ID из 30503?")
    ids3 = {be32(b, 8) for _, _, b in r3}
    all_ids = set()
    per = []
    for _, _, b in r1:
        e, _, _ = entries(b, 13)
        per.append(e)
        all_ids.update(i for i, _ in e)
    hit = miss = 0
    for e in per:
        for ident, pl in e:
            if len(pl) == 8:
                a, b = be32(pl, 0), be32(pl, 4)
                for v in (a, b):
                    if v in ids3:
                        hit += 1
                    else:
                        miss += 1
    print(f"  u32 внутри payload: попали в ID запросов 30503: {hit}, не попали: {miss}")
    print(f"  payload 4 байта: значение — u32, уникальных: {len({be32(pl,0) for e in per for _, pl in e if len(pl)==4})}")

    print("\n  примеры записей с payload 8:")
    shown = 0
    for e in per:
        for ident, pl in e:
            if len(pl) == 8 and shown < 6:
                a, b = be32(pl, 0), be32(pl, 4)
                print(
                    f"    id={ident:11d} (0x{ident:08x}) -> {a:11d} (0x{a:08x}), "
                    f"{b:11d} (0x{b:08x})  id2 в 30503: {b in ids3}"
                )
                shown += 1
        if shown >= 6:
            break

    print("\n" + "=" * 74)
    print("30501: id записи сам встречается как payload?")
    n = 0
    for e in per:
        for ident, pl in e:
            if len(pl) == 8 and (be32(pl, 0) == ident or be32(pl, 4) == ident):
                n += 1
    print(f"  записей, где id записи == один из payload: {n}")

    print("\n" + "=" * 74)
    print("30504: хвост после byte17")
    for _, _, b in r4[:4]:
        tail = b[18:]
        print(f"\n  len={len(b)} byte17={b[17]}")
        # пары u32
        pairs = [(be32(tail, i), be32(tail, i + 4)) for i in range(0, 40, 8)]
        print("   первые 5 пар u32:", [(hex(x), hex(y)) for x, y in pairs])
        print(f"   хвост {len(tail)} байт; последние 16: {tail[-16:].hex()}")

    print("\n  поиск подструктуры 'паттерн + число' в хвосте:")
    for _, _, b in r4[:3]:
        tail = b[18:]
        # частые 4-байтные подстроки
        c = Counter(tail[i : i + 4] for i in range(0, len(tail) - 4, 4))
        print("   топ-4 байтовых групп:", [(k.hex(), v) for k, v in c.most_common(4)])


if __name__ == "__main__":
    main()
