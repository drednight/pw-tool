#!/usr/bin/env python3
"""Решающая сверка: кто на что отвечает — 30500→30501, 30503→30501/30504."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def entries(body: bytes, start: int):
    out = []
    p = start
    while p < len(body):
        if p + 5 > len(body):
            break
        ln = body[p + 4]
        if p + 5 + ln > len(body):
            break
        out.append((be32(body, p), body[p + 5 : p + 5 + ln]))
        p += 5 + ln
    return out


def main() -> None:
    c2s = (REC / "c2s.bin").read_bytes()
    s2c = (REC / "s2c.bin").read_bytes()

    req0 = [(o, c2s[b : b + l]) for o, k, b, l in packets(c2s) if k == 30500]
    req3 = [(o, c2s[b : b + l]) for o, k, b, l in packets(c2s) if k == 30503]
    res1 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30501]
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30504]

    print("=" * 78)
    print("30503 (37 запросов) и 30504 (37 ответов): порядок и ID")
    print(f"  {'#':>3} {'off':>7} {'flag':>6} {'id':>11} {'ctr':>6}   |  30504 off      id")
    for i, ((o, b), (o4, b4)) in enumerate(zip(req3, res4)):
        flag = be32(b, 4)
        ident = be32(b, 8)
        ctr = be32(b, 12)
        id4 = be32(b4, 4)
        mark = "OK" if ident == id4 else "!!!"
        print(f"  {i:3d} {o:7d} {flag:6d} {ident:11d} {ctr:6d}   |  {o4:7d} {id4:11d} {mark}")

    print("\n" + "=" * 78)
    print("Поздние 30501: счётчик, записи; ищем пару «30503(flag=0)»")
    late = [(i, o, b) for i, (o, b) in enumerate(res1) if i >= 42]
    flag0 = [(be32(b, 8), be32(b, 12)) for _, b in req3 if be32(b, 4) == 0]
    for i, o, b in late:
        ctr = be32(b, 4)
        e = entries(b, 13)
        ids = [x for x, _ in e]
        pair = [f for f in flag0 if f[1] == ctr]
        print(f"  ответ #{i:2d} ctr={ctr:5d} ids={ids}")
        print(f"        30503 с ctr={ctr}: {[p for p in pair]}")
        if pair:
            print(f"        id из 30503 = {pair[0][0]}, есть в ответе: {pair[0][0] in ids}")

    print("\n" + "=" * 78)
    print("Сводка")
    print(f"  30500 запросов: {len(req0)}, 30501 ответов: {len(res1)}")
    print(f"  30503 запросов: {len(req3)}, 30504 ответов: {len(res4)}")
    ids4 = [be32(b, 4) for _, b in res4]
    ids3 = [be32(b, 8) for _, b in req3]
    print(f"  id 30503 == id 30504 по порядку: {sum(1 for a, x in zip(ids3, ids4) if a == x)}/{len(ids3)}")
    flag0_ids = [i for i, b in req3 if be32(b, 4) == 0]
    print(f"  id 30503 с flag=0 присутствуют в 30504: {[i in ids4 for i in flag0_ids]}")


if __name__ == "__main__":
    main()
