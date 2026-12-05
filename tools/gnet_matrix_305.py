#!/usr/bin/env python3
"""Полная сверка 30501 ↔ 30500/30503 и 30504 ↔ 30503 по содержимому."""
from __future__ import annotations

import sys
from collections import Counter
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
            return out, p, False
        ln = body[p + 4]
        if p + 5 + ln > len(body):
            return out, p, False
        out.append((be32(body, p), body[p + 5 : p + 5 + ln]))
        p += 5 + ln
    return out, p, True


def main() -> None:
    c2s = (REC / "c2s.bin").read_bytes()
    s2c = (REC / "s2c.bin").read_bytes()
    cpk, spk = packets(c2s), packets(s2c)

    req0 = [(o, c2s[b : b + l]) for o, k, b, l in cpk if k == 30500]
    req3 = [(o, c2s[b : b + l]) for o, k, b, l in cpk if k == 30503]
    res1 = [(o, s2c[b : b + l]) for o, k, b, l in spk if k == 30501]
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in spk if k == 30504]

    print("=" * 78)
    print("30503: распределение второго поля (смещение 4)")
    print("  ", Counter(be32(b, 4) for _, b in req3).most_common())
    print("  30503 всего:", len(req3))
    print("  примеры со вторым полем != 1:")
    for o, b in req3:
        if be32(b, 4) != 1:
            print(f"    off={o:6d} {b.hex()}")

    print("\n" + "=" * 78)
    print("Матрица: для каждого ответа 30501 — счётчик, число записей, id первой записи")
    ids3 = [be32(b, 8) for _, b in req3]
    idset3 = set(ids3)
    rows = []
    for o, b in res1:
        ctr = be32(b, 4)
        cnt = b[12]
        e, _, _ = entries(b, 13)
        rows.append((o, ctr, cnt, e[0][0] if e else None, len(e)))
    print(f"  {'off':>8} {'ctr':>10} {'cnt':>4} {'записей':>8}  id1 в 30503?")
    for o, ctr, cnt, id1, ne in rows:
        mark = "ДА" if id1 in idset3 else "нет"
        print(f"  {o:8d} {ctr:10d} {cnt:4d} {ne:8d}  {mark}   {id1}")

    print("\n" + "=" * 78)
    print("30504: счётчик/ID каждого ответа")
    for o, b in res4[:8]:
        print(f"  off={o:7d} u32@4={be32(b,4):11d}  в списке id 30503: {be32(b,4) in idset3}")


if __name__ == "__main__":
    main()
