#!/usr/bin/env python3
"""Блоб 30504 против остального потока s2c: где он встречается?"""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def main() -> None:
    s2c = (REC / "s2c.bin").read_bytes()
    c2s = (REC / "c2s.bin").read_bytes()
    pk = packets(s2c)
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in pk if k == 30504]

    # все пакеты s2c с их типами и телами
    bodies = [(o, k, s2c[b : b + l]) for o, k, b, l in pk]

    print("=" * 78)
    print("1) Ищем уникальный отпечаток хвоста 30504 в потоке s2c")
    # отпечаток: 32 байта, начинающиеся с отметки '80 b4 02 70' (первое вхождение)
    proto = res4[0][1]
    idx = proto.find(bytes.fromhex("80b40270"))
    print(f"   маркер '80b40270' в 30504 #0 по смещению {idx}")
    fp = proto[idx : idx + 32]
    print(f"   отпечаток: {fp.hex()}")

    hits = []
    for o, k, b in bodies:
        start = 0
        while True:
            p = b.find(fp, start)
            if p < 0:
                break
            hits.append((o, k, p, b))
            start = p + 1
    print(f"   найдено в {len(hits)} местах:")
    for o, k, p, b in hits[:40]:
        print(f"      off={o:7d} тип={k:6d} смещение в теле={p}")

    print("\n2) Тот же поиск по c2s")
    c2 = packets(c2s)
    ch = 0
    for o, k, b, l in c2:
        if fp in c2[b : b + l]:
            ch += 1
            print(f"      c2s off={o} тип={k}")
    print(f"   итого в c2s: {ch}")

    print("\n3) Для каждого 30504: есть ли его хвост (64 байта с позиции 61) в s2c?")
    print("   (в 30504 #0 отпечаток начинается с 58: 00 00 80 b4 ...)")
    for idx, (o, b) in enumerate(res4):
        p = b.find(bytes.fromhex("80b40270"))
        if p < 0:
            print(f"   #{idx:2d} off={o:7d}: маркер '80b40270' НЕ найден")
            continue
        fp32 = b[p : p + 32]
        cnt = 0
        types = Counter()
        for o2, k2, b2 in bodies:
            if o2 == o:
                continue
            if fp32 in b2:
                cnt += 1
                types[k2] += 1
        print(
            f"   #{idx:2d} off={o:7d} marker@{p:4d}: ещё в {cnt:3d} пакетах "
            f"типов {dict(types.most_common(4))}"
        )

    print("\n4) Хвост 30504 целиком (после маркера) против пакета-источника")
    o0, b0 = res4[0]
    p0 = b0.find(bytes.fromhex("80b40270"))
    tail = b0[p0:]
    print(f"   длина хвоста с маркера: {len(tail)}")
    for o2, k2, b2 in bodies:
        if o2 == o0:
            continue
        q = b2.find(tail[:64])
        if q >= 0:
            print(f"      полное совпадение 64 байт: off={o2} тип={k2} поз={q} len={len(b2)}")
            # сравнить целиком
            common = 0
            for i in range(min(len(tail), len(b2) - q)):
                if tail[i] != b2[q + i]:
                    break
                common = i + 1
            print(f"      непрерывное совпадение: {common} байт (хвост {len(tail)})")


if __name__ == "__main__":
    main()
