#!/usr/bin/env python3
"""Полный поиск источника каждого счётчика ответа 30501 по всему потоку c2s."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def main() -> None:
    c2s = (REC / "c2s.bin").read_bytes()
    s2c = (REC / "s2c.bin").read_bytes()
    cpk, spk = packets(c2s), packets(s2c)
    res1 = [pk for pk in spk if pk[1] == 30501]

    # Собираем ВСЕ u32-поля всех запросов: (значение, тип, смещение, позиция в теле)
    fields = []
    for o, k, b, l in cpk:
        pl = c2s[b : b + l]
        for p in range(0, len(pl) - 3):
            fields.append((be32(pl, p), k, o, p, pl))

    print("=" * 78)
    print("Каждый ответ 30501: счётчик → все запросы с таким u32-значением")
    for idx, (o, k, b, l) in enumerate(res1):
        ctr = be32(s2c[b : b + l], 4)
        hits = [(t, oo, p, pl) for (v, t, oo, p, pl) in fields if v == ctr]
        # только те, что предшествуют ответу
        before = [h for h in hits if h[1] < 17000]
        print(f"\n  ответ #{idx:2d} ctr={ctr:10d}: найдено {len(hits)} запросов с таким u32")
        for t, oo, p, pl in before[:6]:
            print(f"      тип {t:6d} off={oo:7d} поле@{p:3d} тело={pl.hex()[:60]}")


if __name__ == "__main__":
    main()
