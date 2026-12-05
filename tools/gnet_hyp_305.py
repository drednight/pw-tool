#!/usr/bin/env python3
"""Связь 30501 ↔ 30503: совпадают ли ID объектов?

Гипотеза: клиент просит список 30500, сервер отвечает 30501 со списком
ID объектов; потом клиент запрашивает каждый объект 30503, а сервер
отвечает 30504 подробностями.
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
    g = collect({30500, 30501, 30503, 30504})
    r1 = g[30501]
    r3 = g[30503]
    r4 = g[30504]

    print("=" * 74)
    print("Все ID из записей 30501 и все ID из запросов 30503")
    all_ids_1: list[int] = []
    per_pkg_1: list[list[int]] = []
    for _, _, b in r1:
        e, _, ok = entries(b, 13)
        per_pkg_1.append([i for i, _ in e])
        all_ids_1.extend(i for i, _ in e)
    ids_3 = [be32(b, 8) for _, _, b in r3]
    ids_4 = [be32(b, 4) for _, _, b in r4]

    s1, s3, s4 = set(all_ids_1), set(ids_3), set(ids_4)
    print(f"  уникальных ID в 30501: {len(s1)}")
    print(f"  уникальных ID в запросах 30503: {len(s3)}")
    print(f"  ID 30503 ⊆ ID 30501: {s3 <= s1}  (совпало {len(s3 & s1)} из {len(s3)})")
    print(f"  ID 30504 == ID 30503: {s3 == s4}")
    print(f"  ID 30503 без ответа: {sorted(s3 - s4)[:5]}")

    print("\n  совпадают ли ID по порядку появления?")
    first_occurrence = {}
    for i, x in enumerate(all_ids_1):
        first_occurrence.setdefault(x, i)
    for k, (label, off, b) in enumerate(r3[:8]):
        want = be32(b, 8)
        print(f"    30503 #{k}: id={want} -> позиция в списке 30501: {first_occurrence.get(want)}")

    print("\n" + "=" * 74)
    print("Сколько ID из списка 30501 запрашивается в 30503?")
    print(f"  {len(s3)} из {len(s1)}")

    print("\n" + "=" * 74)
    print("Взаимный порядок: 30501-пакет → 30503-запросы по времени")
    # для каждого пакета 30501: какие 30503 идут следом до следующего 30501
    idx3 = sorted(range(len(r3)), key=lambda i: r3[i][1])
    idx1 = sorted(range(len(r1)), key=lambda i: r1[i][1])
    print("  первые 10 записей 30501 (id-ы):")
    for i in idx1[:5]:
        print(f"    30501 #{i} ctr={be32(r1[i][2],4)} ids={per_pkg_1[i][:6]}")
    print("  первые 10 запросов 30503:")
    for i in idx3[:10]:
        print(f"    30503 #{i} id={be32(r3[i][2],8)}")


if __name__ == "__main__":
    main()
