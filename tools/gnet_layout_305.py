#!/usr/bin/env python3
"""Проверка вёрстки тел 30501 и 30504 на ВСЕХ пакетах.

Гипотезы:
  H1 (30501): u32(0) | u32(счётчик) | u32(сессия) | u8(число записей)
               | запись × N, где запись = u32(id) | u8(длина) | байты.
  H2 (30504): u32(0) | u32(id) | u8(1) | 7b60e130 | u32(сессия) | ...
               id совпадает с id запроса 30503.
  H3: ответы идут строго по порядку запросов (пары 1:1).
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets, streams  # noqa: E402

MARKER = bytes.fromhex("7b60e130")


def collect(targets):
    out = {t: [] for t in targets}
    for label, data in streams(Path(__file__).resolve().parent.parent):
        for off, kind, body, ln in packets(data):
            if kind in targets:
                out[kind].append((label, off, data[body : body + ln]))
    return out


def parse_entries(body: bytes, start: int):
    """Записи вида u32(id) | u8(len) | len байт. Возвращает (записи, позиция)."""
    out = []
    p = start
    while p < len(body):
        if p + 5 > len(body):
            return out, p, False
        ident = be32(body, p)
        ln = body[p + 4]
        if p + 5 + ln > len(body):
            return out, p, False
        out.append((ident, body[p + 5 : p + 5 + ln]))
        p += 5 + ln
    return out, p, True


def main() -> None:
    g = collect({30500, 30501, 30503, 30504})
    r0 = g[30500]
    r1 = g[30501]
    r3 = g[30503]
    r4 = g[30504]

    print("=" * 74)
    print("H1: разбор 30501 = u32(0)|u32(ctr)|u32(sess)|u8(count)|записи")
    ok = 0
    lens = Counter()
    counts = Counter()
    for _, _, b in r1:
        if len(b) < 13 or be32(b, 0) != 0:
            continue
        cnt = b[12]
        entries, end, exact = parse_entries(b, 13)
        if exact and len(entries) == cnt:
            ok += 1
        counts[cnt] += 1
        for _, payload in entries:
            lens[len(payload)] += 1
    print(f"  записи разобрались полностью и их ровно count: {ok}/{len(r1)}")
    print("  значения count:", counts.most_common(8))
    print("  длины полезной части записи:", lens.most_common(8))

    print("\n  пример записи (30501):")
    b = r1[0]
    entries, _, _ = parse_entries(b, 13)
    for ident, payload in entries[:6]:
        print(f"    id={ident:10d} (0x{ident:08x}) payload[{len(payload)}]={payload.hex()}")

    print("\n" + "=" * 74)
    print("H2: заголовок 30504 и совпадение id с запросом 30503")
    hdr_ok = sum(
        1
        for _, _, b in r4
        if len(b) >= 17 and be32(b, 0) == 0 and b[8] == 1 and b[9:13] == MARKER
    )
    print(f"  заголовок u32(0)|u32(id)|u8(1)|7b60e130|u32(sess): {hdr_ok}/{len(r4)}")
    ids3 = [be32(b, 8) for _, _, b in r3]
    ids4 = [be32(b, 4) for _, _, b in r4]
    print(f"  id запроса 30503 == id ответа 30504: {sum(1 for a, x in zip(ids3, ids4) if a == x)}/{len(ids3)}")
    print(f"  количество: запросов {len(r3)}, ответов {len(r4)}")

    print("\n  тело 30504 после заголовка (17 байт):")
    for _, _, b in r4[:3]:
        tail = b[17:]
        print(f"    byte17={tail[0]} первые 24 байта: {tail[1:25].hex()}")
        print(f"    длина хвоста {len(tail)-1}")

    print("\n" + "=" * 74)
    print("H3: порядок пар запрос→ответ")
    print(f"  30500 запросов {len(r0)}, 30501 ответов {len(r1)}")
    print(f"  30503 запросов {len(r3)}, 30504 ответов {len(r4)}")
    c0 = [be32(b, 0) for _, _, b in r0]
    c1 = [be32(b, 4) for _, _, b in r1]
    print("  счётчики 30500:", c0[:20])
    print("  счётчики 30501:", c1[:20])
    print(f"  совпадений по индексу: {sum(1 for a, x in zip(c0, c1) if a == x)}/{min(len(c0), len(c1))}")
    # где начинается расхождение
    for i, (a, x) in enumerate(zip(c0, c1)):
        if a != x:
            print(f"  первое расхождение на индексе {i}: запрос {a} vs ответ {x}")
            break
    else:
        print("  расхождений нет")


if __name__ == "__main__":
    main()
