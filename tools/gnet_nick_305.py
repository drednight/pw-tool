#!/usr/bin/env python3
"""Структура 30504 вокруг UTF-16 никнейма."""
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


def show(b: bytes, lo: int, hi: int, label: str = "") -> None:
    print(f"  --- {label} [{lo}:{hi}] ---")
    for i in range(lo, hi, 16):
        chunk = b[i : i + 16]
        txt = "".join(
            chr(chunk[j]) if j + 1 < len(chunk) and chunk[j + 1] == 0 and 0x20 <= chunk[j] <= 0x7E else "."
            for j in range(0, len(chunk), 2)
        )
        print(f"   {i:5d}  {chunk.hex(' ')}  |{txt}|")


def main() -> None:
    s2c = (REC / "s2c.bin").read_bytes()
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30504]

    print("=" * 78)
    print("1) 30504 #0: позиции UTF-16 строк")
    b = res4[0][1]
    for m in UTF16.finditer(b):
        print(f"   off={m.start():5d} len={m.end()-m.start():3d} {m.group().decode('utf-16-le')!r}")

    print("\n2) Контекст вокруг первого никнейма")
    m = next(UTF16.finditer(b))
    lo = max(0, m.start() - 48)
    show(b, lo, m.end() + 48, "контекст")

    print("\n3) Где начинается «голова» до первого UTF-16?")
    print("   длина от 18 до первого UTF-16:", m.start() - 18)

    print("\n4) У всех 37: позиция первого UTF-16 и его длина")
    rows = []
    for o, bb in res4:
        mm = next(UTF16.finditer(bb), None)
        if mm:
            rows.append((o, mm.start(), mm.end() - mm.start(), mm.group().decode("utf-16-le")))
        else:
            rows.append((o, -1, -1, ""))
    for r in rows[:12]:
        print(f"   off={r[0]:7d} first_utf16@{r[1]:5d} len={r[2]:3d} {r[3]!r}")
    print("   уникальных позиций первого UTF-16:",
          len({r[1] for r in rows}), "; длин:", len({r[2] for r in rows}))

    print("\n5) Байты непосредственно перед первым UTF-16 (какие u16/u32)")
    for o, bb in res4[:10]:
        mm = next(UTF16.finditer(bb), None)
        if not mm:
            continue
        p = mm.start()
        pre = bb[p - 8 : p]
        print(f"   off={o}: -8..0 = {pre.hex(' ')}  u16@-{4}={be32(bb,p-4) & 0xFFFF} "
              f"u16@-2={be32(bb,p-2) & 0xFFFF} u16@0={be32(bb,p) & 0xFFFF}")

    print("\n6) Все UTF-16 строки 30504 #0 подряд")
    for m in UTF16.finditer(b):
        s = m.group().decode("utf-16-le")
        print(f"   @{m.start():5d} len={len(s):3d} {s!r}")

    print("\n7) Аналогично для типа 92 (для сравнения)")
    for o, k, body, l in packets(s2c):
        if k != 92:
            continue
        bb = s2c[body : body + l]
        mm = next(UTF16.finditer(bb), None)
        if mm:
            print(f"   92 off={o}: first_utf16@{mm.start()} {mm.group().decode('utf-16-le')!r} "
                  f"предыдущие 8: {bb[mm.start()-8:mm.start()].hex(' ')}")
            break


if __name__ == "__main__":
    main()
