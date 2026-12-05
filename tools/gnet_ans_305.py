#!/usr/bin/env python3
"""Решающий тест: 30504(эхо-id, трейлер-id) ↔ записи 30501."""
from __future__ import annotations

import sys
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
            res4.append((o, be32(body, 4), be32(body, len(body) - 4)))

    by_pref: dict[int, list] = {}
    for i, (_, _, _, recs) in enumerate(res1):
        for r in recs:
            by_pref.setdefault(r[0], []).append((i, r))

    print("=" * 78)
    print(f"{tag}: 30501={len(res1)} 30504={len(res4)}")

    # 1. трейлер → prefix записи; payload этой записи содержит эхо-id?
    m1 = m2 = m3 = 0
    for o, eid, tid in res4:
        cands = by_pref.get(tid)
        if not cands:
            continue
        m1 += 1
        for i, r in cands:
            if eid.to_bytes(4, "big") in r[2]:
                m2 += 1
                break
        # эхо-id в payload любой записи с тем же префиксом
        if any(eid.to_bytes(4, "big") in r[2] for _, r in cands):
            m3 += 1
    print(f"  1) трейлер найден как prefix: {m1}/{len(res4)}")
    print(f"  2) payload записи с этим prefix содержит эхо-id: {m2}/{len(res4)}")
    print(f"  3) эхо-id в payload ЛЮБОЙ записи с этим prefix: {m3}/{len(res4)}")

    # 4. эхо-id 30504 встречается в payload 30501 вообще?
    n = 0
    for o, eid, tid in res4:
        if any(eid.to_bytes(4, "big") in r[2] for _, _, _, recs in res1 for r in recs):
            n += 1
    print(f"  4) эхо-id 30504 есть в payload какой-либо записи 30501: {n}/{len(res4)}")

    # 5. обратная: трейлер 30504 есть ли в payload 30501?
    n2 = 0
    for o, eid, tid in res4:
        if any(tid.to_bytes(4, "big") in r[2] for _, _, _, recs in res1 for r in recs):
            n2 += 1
    print(f"  5) трейлер-id есть в payload записи 30501: {n2}/{len(res4)}")

    # 6. подробно по первым 12
    print("\n  подробно:")
    for o, eid, tid in res4[:12]:
        cands = by_pref.get(tid, [])
        hit = [r[2].hex() for _, r in cands if eid.to_bytes(4, "big") in r[2]]
        print(f"    off={o:7d} echo={eid:11d} trailer={tid:8d} "
              f"записей с prefix={len(cands)} совпадений={len(hit)} {hit[:1]}")


def main() -> None:
    run(
        "2026-12-04_14-13-26",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/c2s.bin",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/s2c.bin",
    )
    run("examples/session", ROOT / "examples/session/c2s.bin", ROOT / "examples/session/s2c.bin")


if __name__ == "__main__":
    main()
