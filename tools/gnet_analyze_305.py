#!/usr/bin/env python3
"""Разбор пары «запрос → ответ» для типов 30500/30501 и 30503/30504.

Проверяемые гипотезы:
  H1. Ответ 30501 эхом возвращает счётчик из запроса 30500.
  H2. Ответ 30504 эхом возврачает второй ID из запроса 30503.
  H3. Тело 30504 — счётчик записей и записи фиксированной длины.
  H4. Тело 30501 — записи фиксированной длины с общим маркером.
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, hexdump, packets, streams  # noqa: E402

GROUP_MARKER = bytes.fromhex("7b60e130")


def collect(targets: set[int]):
    out: dict[int, list[tuple[str, bytes]]] = {t: [] for t in targets}
    for label, data in streams(Path(__file__).resolve().parent.parent):
        for off, kind, body, ln in packets(data):
            if kind in targets:
                out[kind].append((label, data[body : body + ln]))
    return out


def main() -> None:
    got = collect({30500, 30501, 30503, 30504})

    print("=" * 74)
    print("H2: второй ID запроса 30503 и второй u32 ответа 30504")
    req3 = [b for _, b in got[30503]]
    resp4 = [b for _, b in got[30504]]
    print(f"  запросов 30503: {len(req3)}, ответов 30504: {len(resp4)}")
    # запрос 30503: 7b60e130 | u32(1) | u32(ID) | u32(ещё)
    req_ids = [be32(b, 8) for b in req3]
    resp_ids = [be32(b, 4) for b in resp4]
    print(f"  ID в запросах : {[hex(x) for x in req_ids[:8]]}")
    print(f"  ID в ответах  : {[hex(x) for x in resp_ids[:8]]}")
    same = sum(1 for a, b in zip(req_ids, resp_ids) if a == b)
    print(f"  совпадений по порядку: {same}/{min(len(req_ids), len(resp_ids))}")
    print(f"  ответы содержат все ID запросов: {set(req_ids) <= set(resp_ids)}")

    print("\n" + "=" * 74)
    print("H1: счётчик запроса 30500 и u32 ответа 30501")
    req0 = [b for _, b in got[30500]]
    resp1 = [b for _, b in got[30501]]
    req_ctr = [be32(b, 0) for b in req0]
    resp_ctr = [be32(b, 4) for b in resp1]
    print(f"  запросов 30500: {len(req0)} (значения {req_ctr[:10]})")
    print(f"  u32@4 в 30501 : {resp_ctr[:10]}")
    print(f"  все значения 30500 присутствуют в 30501: {set(req_ctr) <= set(resp_ctr)}")
    print(f"  обратное (30501 ⊆ 30500): {set(resp_ctr) <= set(req_ctr)}")

    print("\n" + "=" * 74)
    print("H3: тело 30504 — счётчик + записи")
    for b in resp4[:6]:
        marker_ok = b[9:13] == GROUP_MARKER
        sess = be32(b, 13)
        rest = b[17:]
        n = rest[0]
        print(
            f"  len={len(b):5d} маркер={'ok ' if marker_ok else 'НЕТ'} сессия={sess} "
            f"счётчик={n:4d} → {n * 8} байт, хвост {len(rest) - 1 - n * 8}"
        )

    print("\n" + "=" * 74)
    print("H4: разметка тела 30501")
    for b in resp1[:5]:
        print(f"\n  len={len(b)}  u32(0)={be32(b,0)} u32@4={be32(b,4)} сессия={be32(b,8)}")
        print("  первые 64 байта тела:", b[12:76].hex())
        # ищем общий маркер между пакетами
    bodies = [b[12:] for b in resp1]
    pref = bodies[0]
    for x in bodies[1:]:
        n = 0
        while n < min(len(pref), len(x)) and pref[n] == x[n]:
            n += 1
        pref = pref[:n]
    print(f"\n  общий префикс тел 30501: {len(pref)} байт: {pref.hex()}")
    print("  длины тел:", Counter(len(x) for x in bodies).most_common(6))


if __name__ == "__main__":
    main()
