#!/usr/bin/env python3
"""Статистика по неразобранным типам GNET: длины, префиксы, шаг записей."""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be16, be32, hexdump, packets, streams  # noqa: E402


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    targets = {int(x) for x in sys.argv[1:]} or {30501, 30504}
    by_type: dict[int, list[tuple[str, int, bytes]]] = {}

    for label, data in streams(root):
        for off, kind, body, ln in packets(data):
            if kind in targets:
                by_type.setdefault(kind, []).append((label, off, data[body : body + ln]))

    for kind in sorted(by_type):
        items = by_type[kind]
        lens = Counter(len(b) for _, _, b in items)
        print(f"\n{'=' * 70}\nТИП {kind}: {len(items)} пакетов, {sum(len(b) for _,_,b in items)} байт")
        print("длины:", lens.most_common(8))

        # общий префикс всех пакетов
        prefix = items[0][2]
        for _, _, b in items[1:]:
            n = 0
            while n < min(len(prefix), len(b)) and prefix[n] == b[n]:
                n += 1
            prefix = prefix[:n]
        print(f"общий префикс: {len(prefix)} байт: {prefix.hex()}")

        # разбор первого поля после префикса
        rest = len(items[0][2]) - len(prefix)
        print(f"остаток после префикса: {rest} байт")
        vals = Counter()
        for _, _, b in items:
            off = len(prefix)
            if len(b) >= off + 4:
                vals[be32(b, off)] += 1
        print("значения u32 сразу за префиксом (топ-12):", vals.most_common(12))


if __name__ == "__main__":
    main()
