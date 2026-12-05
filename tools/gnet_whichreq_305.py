#!/usr/bin/env python3
"""Кто отвечает на 30501: ищем ближайший предшествующий запрос с тем же счётчиком."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def main() -> None:
    c2s = (REC / "c2s.bin").read_bytes()
    s2c = (REC / "s2c.bin").read_bytes()

    c2s_pk = packets(c2s)
    s2c_pk = packets(s2c)

    resp = [pk for pk in s2c_pk if pk[1] == 30501]

    print("=" * 78)
    print("Для каждого ответа 30501 ищем ближайший ПРЕДШЕСТВУЮЩИЙ пакет c2s,")
    print("тело которого содержит тот же счётчик как u32 в любом смещении.")
    print()
    for idx, (o, kind, body, ln) in enumerate(resp):
        ctr = be32(s2c[body : body + ln], 4)
        found = None
        for co, ck, cb, cl in c2s_pk:
            if co > 20000:  # грубый предел: не лезем далеко
                break
            pl = c2s[cb : cb + cl]
            # ищем u32-счётчик в теле
            for pos in range(0, max(0, len(pl) - 3)):
                if be32(pl, pos) == ctr and (pos == 0 or pl[pos - 4 : pos] != b"\x00\x00\x00\x00"):
                    # исключаем ложные совпадения: ищем в "хвосте" тела
                    found = (ck, co, pos, pl.hex())
                    break
            if found:
                break
        tag = ""
        if found and found[0] == 30500:
            tag = " <== 30500"
        print(f"  ответ #{idx:2d} ctr={ctr:10d} -> найден в типе {found[0] if found else '—'}{tag}")
        if found and found[0] != 30500:
            print(f"        запрос: тип={found[0]} off={found[1]} поле@{found[2]} тело={found[3]}")


if __name__ == "__main__":
    main()
