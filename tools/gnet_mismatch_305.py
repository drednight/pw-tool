#!/usr/bin/env python3
"""Почему у 18 ответов 30501 счётчик не совпадает с запросом 30500?"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets, streams  # noqa: E402


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    c2s = (root / "PWtool/Записи/2026-12-04_14-13-26/dump/c2s.bin").read_bytes()
    s2c = (root / "PWtool/Записи/2026-12-04_14-13-26/dump/s2c.bin").read_bytes()

    print("=" * 74)
    print("Ищем счётчики 1000300..1000317 в потоке s2c (4 байта BE)")
    for c in (1000300, 1000301, 1000317):
        pat = c.to_bytes(4, "big")
        pos = []
        i = s2c.find(pat)
        while i >= 0:
            pos.append(i)
            i = s2c.find(pat, i + 1)
        print(f"  {c}: вхождений в s2c {len(pos)} -> {pos[:6]}")
        # в каком пакете?
        for p in pos[:3]:
            for o, kind, body, ln in packets(s2c):
                if body <= p < body + ln:
                    print(f"      позиция {p} в пакете типа {kind} (off={o}), смещение в теле {p-body}")
                    break

    print("\n" + "=" * 74)
    print("Какие типы пакетов в c2s идут между запросами 30500?")
    q = [pk for pk in packets(c2s) if pk[1] == 30500]
    print(f"  запросов 30500: {len(q)}, их смещения: {[pk[0] for pk in q][:8]} ...")
    # что между первыми двумя
    seg = packets(c2s)
    idx = [i for i, pk in enumerate(seg) if pk[1] == 30500]
    between = Counter()
    for i in range(idx[0], idx[-1] + 1):
        between[seg[i][1]] += 1
    print("  типы пакетов от первого до последнего 30500:", between.most_common(12))

    print("\n" + "=" * 74)
    print("Что после 18-го запроса 30500 (счётчик 1000300)?")
    last = q[41][0]
    after = [pk for pk in seg if pk[0] > last]
    print(f"  запросов после: {len(after)}")
    print("  типы:", Counter(pk[1] for pk in after).most_common(10))
    for pk in after[:8]:
        print(f"    тип {pk[1]:6d} off={pk[0]:7d} len={pk[3]}")

    print("\n" + "=" * 74)
    print("Дубликаты блоба 30504: два пакета с одинаковым хвостом")
    r4 = [pk for pk in packets(s2c) if pk[1] == 30504]
    blobs = {}
    for o, kind, body, ln in r4:
        payload = s2c[body : body + ln]
        blobs.setdefault(payload[58:], []).append((o, payload))
    dups = {k: v for k, v in blobs.items() if len(v) > 1}
    print(f"  уникальных хвостов: {len(blobs)}, из них дубликатов: {len(dups)}")
    for k, v in list(dups.items())[:3]:
        print(f"    дубликат: {[o for o, _ in v]}")
        for o, payload in v:
            print(f"      off={o} id={be32(payload,4)} u32@8={payload[8]} парами={[(hex(be32(payload,18+8*i)),hex(be32(payload,22+8*i))) for i in range(5)]}")


if __name__ == "__main__":
    main()
