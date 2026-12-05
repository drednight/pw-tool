#!/usr/bin/env python3
"""Трёхсторонняя связка 30503 → 30501 → 30504 в обеих записях."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MARK = bytes.fromhex("7b60e130")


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
        recs.append((be32(body, p), ln))
        p += 5 + ln
    if p != len(body):
        return None
    return be32(body, 4), be32(body, 8), recs


def run(tag: str, c2s_path: Path, s2c_path: Path) -> None:
    c2s = c2s_path.read_bytes()
    s2c = s2c_path.read_bytes()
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
            # Заголовок 30504: u32(0) | u32(echo_id) | u8(1) | 7b60e130 |
            # u32(session) | u8(5). Значит echo_id — @4, session — @13.
            res4.append(
                (
                    o,
                    be32(body, 4),
                    be32(body, 13),
                    body[17],
                    be32(body, len(body) - 8),
                    be32(body, len(body) - 4),
                    len(body),
                )
            )

    print("=" * 78)
    print(f"{tag}: 30503={len(req3)} 30501={len(res1)} 30504={len(res4)}")

    # 1. 30503 → 30504 по id, по порядку
    ok = 0
    for i, (_, _, eid, _) in enumerate(req3):
        if i < len(res4) and res4[i][1] == eid:
            ok += 1
    print(f"  1) id 30503 == id 30504 по порядку: {ok}/{len(req3)}")

    # 2. 30503 → 30501 по (счётчик, первый prefix)
    ok2 = 0
    for _, fld, eid, ctr in req3:
        for o, c1, s1, recs in res1:
            if c1 == ctr and recs and recs[0][0] == eid:
                ok2 += 1
                break
    print(f"  2) 30503(ctr,id) → 30501(ctr,первый prefix): {ok2}/{len(req3)}")

    # 3. 30503 → 30501 только по счётчику
    ok3 = 0
    for _, fld, eid, ctr in req3:
        if any(c1 == ctr for _, c1, _, _ in res1):
            ok3 += 1
    print(f"  3) 30503(ctr) → 30501(ctr) существует: {ok3}/{len(req3)}")

    # 4. 30504.trailer_id == 30501.первый prefix по совпадающему счётчику
    ok4 = 0
    tot4 = 0
    for i, r4 in enumerate(res4):
        o4, eid, sess, b17, tv, tid = r4[0], r4[1], r4[2], r4[3], r4[4], r4[5]
        ctr = req3[i][3] if i < len(req3) else None
        cands = [r for r in res1 if r[1] == ctr]
        if not cands:
            continue
        tot4 += 1
        if cands[0][3] and cands[0][3][0][0] == tid:
            ok4 += 1
    print(f"  4) trailer_id(30504) == первый prefix(30501) по счётчику: {ok4}/{tot4}")

    # 5. 30504.trailer_u32(-8) всегда 0x80000040?
    print(f"  5) u32(-8) у всех 30504 = 0x80000040: "
          f"{all(r[4] == 0x80000040 for r in res4)}")
    print(f"     b17 у всех 30504 = 5: {all(r[3] == 5 for r in res4)}")
    print(f"     сессии 30501: {sorted({r[2] for r in res1})}; сессии 30504: {sorted({r[2] for r in res4})}")

    # 6. trailer_id 30504 против множества prefix из 30501
    all_pref = {p for _, _, _, recs in res1 for p, _ in recs}
    print(f"  6) trailer_id(30504) ∈ множества prefix(30501): "
          f"{sum(1 for r in res4 if r[5] in all_pref)}/{len(res4)}")


def main() -> None:
    run(
        "2026-12-04_14-13-26",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/c2s.bin",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/s2c.bin",
    )
    run(
        "examples/session",
        ROOT / "examples/session/c2s.bin",
        ROOT / "examples/session/s2c.bin",
    )


if __name__ == "__main__":
    main()
