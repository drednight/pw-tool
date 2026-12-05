#!/usr/bin/env python3
"""30504 vs 92: общий блок. Точное выравнивание."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def main() -> None:
    s2c = (REC / "s2c.bin").read_bytes()
    pk = packets(s2c)
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in pk if k == 30504]
    t92 = [(o, s2c[b : b + l]) for o, k, b, l in pk if k == 92]

    print("=" * 78)
    print("Все пакеты типа 92:")
    for o, b in t92:
        print(f"  off={o:7d} len={len(b):4d} {b[:32].hex(' ')}")

    print("\n" + "=" * 78)
    print("Тела 30504 #0 и #1 (первые 80 байт):")
    for idx in (0, 1, 31):
        o, b = res4[idx]
        print(f"  #{idx} off={o}: {b[:80].hex(' ')}")

    print("\n" + "=" * 78)
    print("Поиск общего хвоста 30504 <-> 92 по ID")
    for idx, (o, b) in enumerate(res4):
        ident = be32(b, 4)
        cands = [(o2, b2) for o2, b2 in t92 if ident.to_bytes(4, "big") in b2]
        for o2, b2 in cands:
            p = b2.find(ident.to_bytes(4, "big"))
            # общий суффикс
            n = 0
            while (
                n < min(len(b), len(b2))
                and b[len(b) - 1 - n] == b2[len(b2) - 1 - n]
            ):
                n += 1
            # общий префикс после заголовка 30504 (с 58)
            m = 0
            while (
                58 + m < len(b)
                and m < len(b2)
                and b[58 + m] == b2[m]
            ):
                m += 1
            print(
                f"  30504 #{idx} id={ident}: 92 off={o2} id@{p} "
                f"общий суффикс {n}, префикс(с58) {m}"
            )

    print("\n" + "=" * 78)
    print("30504 #1 (id=12084774) и 92 для того же id: побайтовое сравнение")
    o, b1 = res4[1]
    for o2, b2 in t92:
        if be32(b1, 4).to_bytes(4, "big") not in b2:
            continue
        p = b2.find(be32(b1, 4).to_bytes(4, "big"))
        print(f"  92 off={o2} len={len(b2)}, id@{p}")
        print(f"  92  [0:40] {b2[:40].hex(' ')}")
        print(f"  30504[0:40] {b1[:40].hex(' ')}")
        # выравнивание: 30504[17:] против 92[?]
        for shift in range(0, 24):
            seg1 = b1[17 + shift : 17 + shift + 32]
            if seg1 and seg1 in b2:
                print(f"    30504[17+{shift}:] найден в 92 на {b2.find(seg1)}")
        # поиск общего хвоста подробно
        n = 0
        while n < min(len(b1), len(b2)) and b1[-1 - n] == b2[-1 - n]:
            n += 1
        print(f"    общий суффикс: {n} байт")
        print(f"    30504 хвост: {b1[-n:][:64].hex(' ')}")
        print(f"    92    хвост: {b2[-n:][:64].hex(' ')}")


if __name__ == "__main__":
    main()
