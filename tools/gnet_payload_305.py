#!/usr/bin/env python3
"""Payload записей 30501 и блоб 30504 против типа 92."""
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
    res1 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30501]
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30504]
    req3 = [(o, c2s[b : b + l]) for o, k, b, l in packets(c2s) if k == 30503]
    t92 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 92]

    ids3 = {be32(b, 8) for _, b in req3}

    print("=" * 78)
    print("30501: payload 8 байт = (A, B). Что такое A и B?")
    a_vals: Counter = Counter()
    b_in3 = 0
    b_tot = 0
    for _, b in res1:
        e = entries(b, 13)
        for ident, pl in e:
            if len(pl) == 8:
                a, bb = be32(pl, 0), be32(pl, 4)
                a_vals[a] += 1
                b_tot += 1
                if bb in ids3:
                    b_in3 += 1
    print(f"  записей с payload 8: {b_tot}; B в списке id 30503: {b_in3}")
    print(f"  диапазон A: {min(a_vals)}..{max(a_vals)}; уникальных A: {len(a_vals)}")
    print("  примеры A:", a_vals.most_common(5))

    print("\n  payload 4 байта:")
    c4: Counter = Counter()
    for _, b in res1:
        e = entries(b, 13)
        for ident, pl in e:
            if len(pl) == 4:
                c4[be32(pl, 0)] += 1
    print(f"    диапазон {min(c4)}..{max(c4)}, уникальных {len(c4)}; примеры {c4.most_common(5)}")

    print("\n" + "=" * 78)
    print("30501: встречается ли id записи среди A/B?")
    same = 0
    for _, b in res1:
        e = entries(b, 13)
        for ident, pl in e:
            if len(pl) == 8 and (be32(pl, 0) == ident or be32(pl, 4) == ident):
                same += 1
    print(f"  записей, где id записи равен A или B: {same}")

    print("\n" + "=" * 78)
    print("30504: блоб после 58 байт против записи типа 92 с тем же ID")
    for idx in range(3):
        o, b = res4[idx]
        ident = be32(b, 4)
        blob = b[58:]
        found = None
        for o2, b2 in t92:
            if ident.to_bytes(4, "big") in b2:
                found = (o2, b2)
                break
        print(f"\n  30504 #{idx} id={ident} blob={len(blob)} байт")
        if found:
            o2, b2 = found
            p = b2.find(ident.to_bytes(4, "big"))
            print(f"    тип 92 off={o2} id найден на {p}; тело 92: {b2[:60].hex()}")
            # сравним хвост 92 с блобом 30504
            for L in (16, 32, 64):
                if blob[:L] == b2[-L:]:
                    print(f"    ХВОСТ 92 совпадает с началом блоба на {L} байт!")
        else:
            print("    в типах 92 такой ID не найден")

    print("\n" + "=" * 78)
    print("30504: трейлер — последние 12 байт")
    print("  ", Counter(b[-12:].hex() for _, b in res4).most_common(4))
    print("  последний u32 (id?):", [be32(b, len(b) - 4) for _, b in res4[:8]])


if __name__ == "__main__":
    main()
