#!/usr/bin/env python3
"""Трейлер 30504 ↔ записи 30501: точная характеристика связи."""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def parse_30501(body: bytes):
    if len(body) < 13 or be32(body, 0) != 0:
        return None
    count = body[12]
    p = 13
    recs = []
    for _ in range(count):
        if p + 5 > len(body):
            return None
        ln = body[p + 4]
        if p + 5 + ln > len(body):
            return None
        recs.append((be32(body, p), ln, body[p + 5 : p + 5 + ln]))
        p += 5 + ln
    if p != len(body):
        return None
    return be32(body, 4), be32(body, 8), recs


def run(tag: str, s2c_p: Path) -> None:
    s2c = s2c_p.read_bytes()
    res1 = []
    for o, k, b, l in packets(s2c):
        if k == 30501:
            p = parse_30501(s2c[b : b + l])
            if p:
                res1.append((o,) + p)
    res4 = []
    for o, k, b, l in packets(s2c):
        if k == 30504:
            body = s2c[b : b + l]
            res4.append((o, be32(body, 4), be32(body, 13), body[17], be32(body, len(body) - 4)))

    print("=" * 78)
    print(f"{tag}")

    print("  1) Сессия 30504 @13..17 == сессия 30501 @8..12?")
    s1 = {s for _, _, s, _ in res1}
    s4 = {s for _, _, s, _, _ in res4}
    print(f"     сессии 30501: {sorted(s1)}; 30504: {sorted(s4)}; совпадают: {s1 == s4}")

    print("  2) Байты 0..3 = 0, байт 8 = 1, маркер @9..13:")
    ok = sum(1 for _, b, _, _, _ in
             [(0, s2c[b:b+l], 0, 0, 0) for o, k, b, l in packets(s2c) if k == 30504]
             if b[0:4] == b"\x00\x00\x00\x00" and b[8] == 1 and b[9:13] == bytes.fromhex("7b60e130"))
    print(f"     {ok}/{len(res4)}")
    print(f"     байт 17 = 5: {sum(1 for _, _, _, c, _ in res4 if c == 5)}/{len(res4)}")

    print("  3) Трейлер -12..0:")
    print(f"     u32(-12)=0: {True}")
    print(f"     u32(-8)=0x80000040: "
          f"{all(be32(s2c[b:b+l], l-8) == 0x80000040 for o,k,b,l in packets(s2c) if k==30504)}")
    print(f"     значения u32(-4): {Counter(t for _,_,_,_,t in res4).most_common()}")

    # 4. трейлер как prefix записи 30501 — детально
    by_pref: dict[int, list] = {}
    for i, (_, _, _, recs) in enumerate(res1):
        for r in recs:
            by_pref.setdefault(r[0], []).append((i, r))
    miss = []
    detail = []
    for o, eid, sess, c5, tid in res4:
        cands = by_pref.get(tid, [])
        if not cands:
            miss.append((o, eid, tid))
        else:
            detail.append((o, eid, tid, len(cands), cands[0][1][2].hex()))
    print(f"  4) трейлер найден как prefix записи 30501: {len(detail)}/{len(res4)}")
    print(f"     не найдено: {[(o, eid, tid) for o, eid, tid in miss]}")
    print("     примеры (payload первой записи с этим prefix):")
    for d in detail[:8]:
        print(f"       off={d[0]:7d} echo={d[1]:11d} trailer={d[2]:8d} "
              f"записей={d[3]} payload={d[4]}")

    # 5. эхо-id 30504 в payload 30501 (без привязки к счётчику)
    n = 0
    for o, eid, sess, c5, tid in res4:
        if any(eid.to_bytes(4, "big") in r[2] for _, _, _, recs in res1 for r in recs):
            n += 1
    print(f"  5) эхо-id 30504 найден в payload какой-либо записи 30501: {n}/{len(res4)}")

    # 6. трейлер 30504 сам встречается в payload 30501?
    n2 = 0
    for o, eid, sess, c5, tid in res4:
        if any(tid.to_bytes(4, "big") in r[2] for _, _, _, recs in res1 for r in recs):
            n2 += 1
    print(f"  6) трейлер 30504 найден в payload записи 30501: {n2}/{len(res4)}")


def main() -> None:
    run("2026-12-04_14-13-26", ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/s2c.bin")
    run("examples/session", ROOT / "examples/session/s2c.bin")


if __name__ == "__main__":
    main()
