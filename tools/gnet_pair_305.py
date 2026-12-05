#!/usr/bin/env python3
"""Пары запрос→ответ по времени и структура хвоста 30504."""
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


def main() -> None:
    g = collect({30500, 30501, 30503, 30504})
    r0, r1, r3, r4 = g[30500], g[30501], g[30503], g[30504]

    print("=" * 74)
    print("Таймлайн: как отвечает сервер на запросы 30500")
    # запросы в порядке c2s; ответы в порядке s2c
    q = sorted(r0, key=lambda x: x[1])
    a = sorted(r1, key=lambda x: x[1])
    print(f"  запросов {len(q)}, ответов {len(a)}")
    for i in range(min(len(q), len(a))):
        cq = be32(q[i][2], 0)
        ca = be32(a[i][2], 4)
        flag = "" if cq == ca else "  <-- РАСХОЖДЕНИЕ"
        if i < 6 or cq != ca:
            print(f"    #{i:3d} запрос ctr={cq:10d} (off={q[i][1]})  ответ ctr={ca:10d} (off={a[i][1]}){flag}")

    print("\n  запросы с расхождением:")
    bad = [(i, be32(q[i][2], 0)) for i in range(len(q)) if be32(q[i][2], 0) != be32(a[i][2], 4)]
    print("   ", bad)

    print("\n" + "=" * 74)
    print("30504: хвост — 5 пар u32 после byte17?")
    ok5 = 0
    for _, _, b in r4:
        if b[17] == 5:
            ok5 += 1
    print(f"  byte17==5 у {ok5}/{len(r4)} пакетов")
    for k in range(3):
        _, _, b = r4[k]
        tail = b[18:]
        pairs = [(be32(tail, i), be32(tail, i + 4)) for i in range(0, 40, 8)]
        print(f"  #{k}: {[(hex(x), hex(y)) for x, y in pairs]}")
        print(f"      blob с позиции 40: {tail[40:80].hex()}")

    print("\n" + "=" * 74)
    print("Совпадают ли 5 пар между 30504 и данными из 30501?")
    # первая пара 30504 #0: (0x7dd4, 0x499f). Проверим, есть ли эти ID в списках 30501
    def entries(body, start):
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
        return out, p

    ids1 = set()
    for _, _, b in r1:
        e, _ = entries(b, 13)
        ids1.update(i for i, _ in e)
    for k in range(5):
        _, _, b = r4[k]
        tail = b[18:]
        pr = [be32(tail, i) for i in range(0, 40, 8)]
        print(f"  #{k}: первые u32 {pr} — в списке 30501: {[x in ids1 for x in pr]}")

    print("\n" + "=" * 74)
    print("Хвост 30504: пробуем разобрать как записи 30501 (u32 id | u8 len | payload)")
    for k in range(3):
        _, _, b = r4[k]
        tail = b[18:]
        e, end = entries(tail, 0)
        print(f"  #{k}: записей {len(e)} до позиции {end} из {len(tail)}")
        for ident, pl in e[:4]:
            print(f"      id={ident:10d} len={len(pl)} {pl[:16].hex()}")


if __name__ == "__main__":
    main()
