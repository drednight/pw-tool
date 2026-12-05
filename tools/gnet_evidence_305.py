#!/usr/bin/env python3
"""Итоговые доказательства для Rust-реализации 30501/30503/30504."""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def parse_30501(body: bytes):
    if len(body) < 13 or be32(body, 0) != 0:
        return None
    count = body[12]
    p = 13
    recs = []
    for _ in range(count):
        if p + 5 > len(body):
            return None
        prefix = be32(body, p)
        ln = body[p + 4]
        if p + 5 + ln > len(body):
            return None
        recs.append((prefix, ln, body[p + 5 : p + 5 + ln]))
        p += 5 + ln
    if p != len(body):
        return None
    return be32(body, 4), be32(body, 8), recs


def main() -> None:
    c2s = (REC / "c2s.bin").read_bytes()
    s2c = (REC / "s2c.bin").read_bytes()
    req0 = [(o, c2s[b : b + l]) for o, k, b, l in packets(c2s) if k == 30500]
    req3 = [(o, c2s[b : b + l]) for o, k, b, l in packets(c2s) if k == 30503]
    res1 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30501]
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30504]

    print("=" * 78)
    print("A) 30500: формат и значения счётчиков (60 шт.)")
    print("   все 8 байт, маркер на 4..8:",
          all(len(b) == 8 and b[4:8] == bytes.fromhex("7b60e130") for _, b in req0))
    ctrs0 = [be32(b, 0) for _, b in req0]
    print("   счётчики:", ctrs0)

    print("\nB) 30501: полный разбор 60/60 и счётчики")
    parsed = [parse_30501(b) for _, b in res1]
    print("   разобралось:", sum(1 for p in parsed if p), "/", len(res1))
    ctrs1 = [p[0] for p in parsed]
    print("   счётчики 30501:", ctrs1)
    print("   сессии:", sorted({p[1] for p in parsed}))
    print("   30501[i].counter == 30500[i].counter по индексу:",
          sum(1 for a, b in zip(ctrs0, ctrs1) if a == b), "/ 60")
    print("   равенство как множеств:", set(ctrs0) == set(ctrs1))

    print("\nC) 30503: значения поля (offset 4) и id/counter")
    fields = Counter(be32(b, 4) for _, b in req3)
    print("   поле:", fields.most_common())
    print("   все 16 байт с маркером:",
          all(len(b) == 16 and b[0:4] == bytes.fromhex("7b60e130") for _, b in req3))

    print("\nD) 30503 → 30501: совпадение id и счётчика")
    hits = 0
    for o3, b3 in req3:
        fld, eid, ctr = be32(b3, 4), be32(b3, 8), be32(b3, 12)
        for i, p in enumerate(parsed):
            c1, s1, recs = p
            if c1 == ctr and recs and recs[0][0] == eid:
                hits += 1
                print(f"   30503(field={fld}, id={eid}, ctr={ctr}) → 30501 #{i} "
                      f"(ctr={c1}, first prefix={recs[0][0]})")
                break
    print(f"   всего пар: {hits}")

    print("\nE) 30501: какие ответы НЕ имеют пары 30503")
    for i, p in enumerate(parsed):
        c1, s1, recs = p
        found = False
        for _, b3 in req3:
            if be32(b3, 12) == c1 and recs and recs[0][0] == be32(b3, 8):
                found = True
                break
        if not found:
            print(f"   30501 #{i}: ctr={c1} session={s1} count={len(recs)} "
                  f"first={recs[0][0]}")

    print("\nF) 30501: поля записи")
    lens = Counter()
    prefixes = set()
    for _, _, recs in parsed:
        for pr, ln, pl in recs:
            lens[ln] += 1
            prefixes.add(pr)
    print("   длины payload:", lens.most_common())
    print("   уникальных prefix:", len(prefixes))

    print("\nG) 30504: заголовок и трейлер (37 шт.)")
    hdr_ok = 0
    tr_ok = 0
    for _, b in res4:
        if (len(b) >= 29 and be32(b, 0) == 0 and b[8] == 1
                and b[9:13] == bytes.fromhex("7b60e130") and b[17] == 5):
            hdr_ok += 1
        if (len(b) >= 29 and b[-12:-8] == b"\x00\x00\x00\x00"
                and be32(b, len(b) - 8) == 0x80000040):
            tr_ok += 1
    print(f"   заголовок (17 байт + 0x05): {hdr_ok}/37")
    print(f"   трейлер (00 00 00 00 | 80 00 00 40 | u32): {tr_ok}/37")
    print("   значения трейлера:", Counter(be32(b, len(b) - 4) for _, b in res4).most_common())
    print("   длина тел:", sorted({len(b) for _, b in res4})[:5], "...")

    print("\nH) 30504: встречается ли значение трейлера внутри тела?")
    for i, (_, b) in enumerate(res4[:10]):
        x = be32(b, len(b) - 4)
        print(f"   #{i}: x={x} в теле? {b[: len(b) - 4].find(x.to_bytes(4, 'big'))}")

    print("\nI) 30503 (другие записи репозитория): значения поля")
    for rec_dir in sorted(ROOT.glob("PWtool/Записи/*/dump")):
        f = rec_dir / "c2s.bin"
        if not f.exists():
            continue
        data = f.read_bytes()
        vals = []
        try:
            pk = packets(data)
        except Exception:
            continue
        for o, k, b, l in pk:
            if k == 30503 and l == 16 and data[b : b + 4] == bytes.fromhex("7b60e130"):
                vals.append(be32(data[b + 4 : b + 8], 0))
        if vals:
            print(f"   {rec_dir.parent.name}: {len(vals)} шт., поля {Counter(vals).most_common()}")


if __name__ == "__main__":
    main()
