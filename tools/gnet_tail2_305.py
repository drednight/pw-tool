#!/usr/bin/env python3
"""Хвост 30504: границы и внутренняя структура."""
from __future__ import annotations

import struct
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def main() -> None:
    s2c = (REC / "s2c.bin").read_bytes()
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30504]

    print("=" * 78)
    print("1) Трейлер: последние 12 байт у всех 37")
    tails = Counter(b[-12:].hex() for _, b in res4)
    for h, n in tails.most_common():
        print(f"   {n:3d} × {h}")
    print("   u32(-12) значения:", sorted({be32(b, len(b) - 12) for _, b in res4}))
    print("   u32(-8)  значения:", sorted({be32(b, len(b) - 8) for _, b in res4}))

    print("\n2) Поиск границы «float-хвоста»: последняя позиция, где 4 байта — float32")
    for idx in (0, 1, 2, 12, 36):
        o, b = res4[idx]
        # ищем максимальный k, для которого b[k:] — последовательность float32
        start = None
        for k in range(len(b) - 4, 17, -1):
            chunk = b[k:]
            if len(chunk) % 4:
                continue
            vals = struct.unpack(f"<{len(chunk)//4}f", chunk)
            if all(abs(v) < 1e6 for v in vals) and all(
                (v == 0.0) or (1e-6 < abs(v) < 1e5) for v in vals
            ):
                start = k
                break
        print(f"   30504 #{idx:2d}: len={len(b):5d} float-хвост с {start}")
        if start:
            n = (len(b) - start) // 4
            vals = struct.unpack(f"<{n}f", b[start:])
            print(f"      {n} float32; первые 6: {[round(v,4) for v in vals[:6]]}")
            print(f"      последние 4: {[round(v,4) for v in vals[-4:]]}")

    print("\n3) Область между 58 и float-хвостом: попытка пар u32")
    o, b = res4[0]
    print("   байты 56..128:", b[56:128].hex(" "))

    print("\n4) Сравнение тел 30504 #0 и #33 (одинаковый id 7584500)")
    b0 = res4[0][1]
    b33 = res4[33][1]
    print(f"   len {len(b0)} vs {len(b33)}")
    print("   первые 64 #0 :", b0[:64].hex(" "))
    print("   первые 64 #33:", b33[:64].hex(" "))
    same = sum(1 for x, y in zip(b0, b33) if x == y)
    print(f"   совпадающих байт в префиксе: {same}/{min(len(b0), len(b33))}")

    print("\n5) Все 37: значение по смещению 18 (первый u32 после 0x05)")
    v18 = Counter(be32(b, 18) for _, b in res4)
    print("   ", v18.most_common(8))
    print("   значение по смещению 22:", Counter(be32(b, 22) for _, b in res4).most_common(8))

    print("\n6) Структура u32-пар в области 18..58 — одинаковая у всех?")
    sig = Counter(
        tuple("X" if v else "0" for v in struct.unpack(f"<{10}I", b[18:58])) for _, b in res4
    )
    for s, n in sig.most_common():
        print(f"   {n:3d} × {' '.join(s)}")

    print("\n7) Значения в позициях 18..58 (по каждой позиции — уникальность)")
    for p in range(18, 58, 4):
        vals = [be32(b, p) for _, b in res4]
        print(f"   +{p:2d}: уникальных {len(set(vals)):3d}, примеры {vals[:4]}")


if __name__ == "__main__":
    main()
