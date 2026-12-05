#!/usr/bin/env python3
"""Связь 30504 ↔ 30501: трейлер, префиксы, payload."""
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


def run(tag: str, c2s_p: Path, s2c_p: Path) -> None:
    c2s = c2s_p.read_bytes()
    s2c = s2c_p.read_bytes()
    req3 = []
    for o, k, b, l in packets(c2s):
        if k == 30503:
            body = c2s[b : b + l]
            req3.append((o, be32(body, 4), be32(body, 8), be32(body, 12)))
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
            res4.append((o, be32(body, 4), be32(body, 13), be32(body, len(body) - 4)))

    print("=" * 78)
    print(f"{tag}")

    # A. трейлер 30504 как prefix записи 30501
    allrecs = [(i, r) for i, (_, _, _, recs) in enumerate(res1) for r in recs]
    by_pref: dict[int, list] = {}
    for i, r in allrecs:
        by_pref.setdefault(r[0], []).append((i, r))

    hit_pref = 0
    hit_payload = 0
    for o, eid, sess, tid in res4:
        cands = by_pref.get(tid)
        if not cands:
            continue
        hit_pref += 1
        for i, r in cands:
            pl = r[2]
            if eid.to_bytes(4, "big") in pl:
                hit_payload += 1
                break
    print(f"  A) trailer(30504) найден как prefix записи 30501: {hit_pref}/{len(res4)}")
    print(f"     и в этой записи payload содержит id 30504: {hit_payload}/{len(res4)}")

    # B. 30503 (id,ctr) → запись 30501 с тем же ctr, чей payload содержит id
    ok = 0
    detail = []
    for o, fld, eid, ctr in req3:
        for i, (_, c1, _, recs) in enumerate(res1):
            if c1 != ctr:
                continue
            for r in recs:
                if eid.to_bytes(4, "big") in r[2]:
                    ok += 1
                    detail.append((eid, ctr, i, r[0], len(r[2])))
                    break
            else:
                continue
            break
    print(f"  B) 30503(id,ctr) → запись 30501(ctr) с id в payload: {ok}/{len(req3)}")
    for d in detail[:8]:
        print(f"       id={d[0]} ctr={d[1]} → 30501 #{d[2]} prefix={d[3]} len={d[4]}")

    # C. то же, но первая запись списка
    okc = 0
    for o, fld, eid, ctr in req3:
        for i, (_, c1, _, recs) in enumerate(res1):
            if c1 == ctr and eid.to_bytes(4, "big") in recs[0][2]:
                okc += 1
                break
    print(f"  C) id в payload ПЕРВОЙ записи 30501 с тем же ctr: {okc}/{len(req3)}")

    # D. сколько записей 30501 содержат id из 30503 в payload
    ids3 = {eid for _, _, eid, _ in req3}
    n = 0
    for _, _, _, recs in res1:
        for r in recs:
            if r[0] in ids3:
                n += 1
            elif r[2][-4:] in [i.to_bytes(4, "big") for i in ids3]:
                n += 1
    print(f"  D) записей 30501, где id 30503 встречается (prefix или payload): {n}")

    # E. payload 8 байт: что в первом u32?
    firsts = Counter()
    for _, _, _, recs in res1:
        for r in recs:
            if r[1] == 8:
                firsts[be32(r[2], 0)] += 1
    print(f"  E) payload 8 байт: первый u32: уникальных {len(firsts)}, "
          f"нулей {firsts.get(0, 0)}")

    # F. сколько u32 в payload равны id из 30503
    tot = 0
    for _, _, _, recs in res1:
        for r in recs:
            for j in range(0, len(r[2]), 4):
                tot += 1
    print(f"  F) всего u32 в payload 30501: {tot}")


def main() -> None:
    run(
        "2026-12-04_14-13-26",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/c2s.bin",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/s2c.bin",
    )
    run("examples/session", ROOT / "examples/session/c2s.bin", ROOT / "examples/session/s2c.bin")


if __name__ == "__main__":
    main()
