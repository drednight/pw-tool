#!/usr/bin/env python3
"""Структура хвоста 30504: общие части, трейлер, вложенный поток."""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets, parse_at  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def main() -> None:
    s2c = (REC / "s2c.bin").read_bytes()
    c2s = (REC / "c2s.bin").read_bytes()
    r4 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30504]
    r1 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30501]

    print("=" * 78)
    print("Общий суффикс всех 37 тел 30504")
    tails = [b[-40:] for _, b in r4]
    suf = tails[0]
    for t in tails[1:]:
        n = 0
        while n < min(len(suf), len(t)) and suf[n] == t[n]:
            n += 1
        suf = suf[:n]
    print(f"  общий суффикс {len(suf)} байт: {suf.hex()}")

    print("\n" + "=" * 78)
    print("Хвост каждого 30504 (последние 16 байт)")
    for o, b in r4[:8]:
        print(f"  off={o:7d} {b[-16:].hex()}  last-u32={be32(b, len(b)-4)}")

    print("\n" + "=" * 78)
    print("Блоб 30504 как вложенный GNET-поток (с позиции 58)")
    for o, b in r4[:4]:
        blob = b[58:]
        p = 0
        types = []
        while p < len(blob):
            got = parse_at(blob, p)
            if got is None:
                break
            t, body, end = got
            types.append((t, end - body))
            p = end
        print(f"  off={o:7d} блоб {len(blob):5d} байт, кадров {len(types)}, покрыто {p}")
        print(f"     типы: {types[:12]}")

    print("\n" + "=" * 78)
    print("Что лежит в хвосте блоба — сравнение с типом 92")
    t92 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 92][:5]
    for o, b in t92:
        print(f"  92 off={o:7d} len={len(b):5d} {b[:48].hex()}")

    print("\n" + "=" * 78)
    print("Трейлер: последние 12 байт 30504 у всех — одинаковые?")
    print("  ", Counter(b[-12:].hex() for _, b in r4).most_common(4))


if __name__ == "__main__":
    main()
