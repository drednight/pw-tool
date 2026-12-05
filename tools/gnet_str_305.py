#!/usr/bin/env python3
"""Строки внутри 30504: обрамление и повторяемость."""
from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){2,}")


def main() -> None:
    s2c = (REC / "s2c.bin").read_bytes()
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30504]

    print("=" * 78)
    print("1) Перед каждой UTF-16 строкой: u16 длины?")
    hits = 0
    total = 0
    lens = Counter()
    for o, b in res4:
        for m in UTF16.finditer(b):
            nbytes = m.end() - m.start()
            p = m.start()
            if p < 2:
                continue
            total += 1
            l16 = be32(b, p - 2) & 0xFFFF
            l8 = b[p - 1]
            if l16 == nbytes:
                hits += 1
                lens["u16"] += 1
            elif l8 == nbytes:
                hits += 1
                lens["u8"] += 1
            else:
                lens[f"нет(u16={l16},u8={l8},n={nbytes})"] += 1
    print(f"   строк: {total}; длина совпала: {hits}; виды: {lens.most_common(6)}")

    print("\n2) Байт перед u16-длиной: что там?")
    pat = Counter()
    for o, b in res4:
        for m in UTF16.finditer(b):
            p = m.start()
            if p >= 3 and (be32(b, p - 2) & 0xFFFF) == (m.end() - m.start()):
                pat[b[p - 3 : p - 2].hex()] += 1
    print("   ", pat.most_common(8))

    print("\n3) Все строки 30504 #0 с обрамлением (u16 len)")
    b = res4[0][1]
    for m in UTF16.finditer(b):
        p = m.start()
        pre = b[p - 6 : p].hex(" ") if p >= 6 else ""
        post = b[m.end() : m.end() + 6].hex(" ") if m.end() + 6 <= len(b) else ""
        print(f"   @{p:5d} n={m.end()-m.start():3d} {m.group().decode('utf-16-le')!r:20s} "
              f"pre=[{pre}] post=[{post}]")

    print("\n4) Сколько строк в каждом из 37")
    for o, bb in res4:
        ms = list(UTF16.finditer(bb))
        if ms:
            print(f"   off={o:7d}: {len(ms):3d} строк, первая {ms[0].group().decode('utf-16-le')!r}")

    print("\n5) Есть ли в 30504 ник из entities.csv/roster?")
    f = REC / "strings_utf16.txt"
    if f.exists():
        txt = f.read_text(errors="replace")
        print("   в strings_utf16.txt есть 'Angel_Fox':", "Angel_Fox" in txt)
        print("   примеры строк файла:")
        for line in txt.splitlines()[:6]:
            print("     ", line[:100])


if __name__ == "__main__":
    main()
