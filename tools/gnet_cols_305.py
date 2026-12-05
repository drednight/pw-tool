#!/usr/bin/env python3
"""Колоночный анализ тел 30504: где постоянные байты, где периодичность."""
from __future__ import annotations

import struct
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REC = ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump"


def main() -> None:
    s2c = (REC / "s2c.bin").read_bytes()
    pk = packets(s2c)
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in pk if k == 30504]
    bodies = [b for _, b in res4]

    print("=" * 78)
    print("1) Первые 64 байта: сколько из 37 одинаковы в каждой позиции")
    for i in range(64):
        col = [b[i] for b in bodies]
        c = Counter(col).most_common(1)[0]
        flag = "CONST" if c[1] == 37 else ("mostly" if c[1] >= 30 else "")
        print(f"   +{i:3d}: {c[0]:02x} x{c[1]:2d}/37  {flag}")

    print("\n2) Периодичность в хвосте: смещения, где значение повторяется с шагом d")
    n = len(bodies[0])
    for d in (4, 8, 12, 16, 20, 24, 32, 36, 40, 48):
        hits = 0
        for b in bodies:
            for i in range(58, len(b) - d, d):
                if b[i : i + d] == b[i + d : i + 2 * d]:
                    hits += 1
        print(f"   шаг {d:3d}: повторов {hits}")

    print("\n3) 30504 #0: попытка разбора хвоста как (u16,u16) пар с 58")
    b0 = bodies[0]
    print("   байты 58..130:", b0[58:130].hex(" "))

    print("\n4) float32-интерпретация хвоста 30504 #0 с 58 (первые 40 значений)")
    tail = b0[58:]
    tail4 = tail[: len(tail) // 4 * 4]
    vals = struct.unpack(f"<{len(tail4)//4}f", tail4)
    print("   ", [round(v, 4) for v in vals[:40]])

    print("\n5) Трейлер: u32 BE(-8) — что это?")
    for idx, (o, b) in enumerate(res4[:8]):
        print(
            f"   #{idx}: -12..0 = {b[-12:].hex(' ')}  "
            f"BE(-8)=0x{be32(b, len(b)-8):08x} BE(-4)={be32(b, len(b)-4)}"
        )

    print("\n6) Связь BE(-4) трейлера 30504 с prefix первой записи 30501")
    res1 = [(o, s2c[b : b + l]) for o, k, b, l in pk if k == 30501]
    firsts = []
    for o, b in res1:
        cnt = b[12]
        p = 13
        recs = []
        for _ in range(cnt):
            ln = b[p + 4]
            recs.append((be32(b, p), ln))
            p += 5 + ln
        firsts.append(recs[0][0] if recs else None)
    print("   prefix первых записей 30501 (первые 20):", firsts[:20])
    print("   BE(-4) трейлеров 30504 (первые 20):", [be32(b, len(b) - 4) for _, b in res4[:20]])

    print("\n7) Есть ли префикс 30501 в теле соответствующего 30504?")
    for i in range(min(10, len(res1), len(res4))):
        o1, b1 = res1[i]
        o4, b4 = res4[i]
        pf = firsts[i]
        print(
            f"   #{i}: 30501 prefix={pf} в 30504(#{i})? "
            f"{pf.to_bytes(4,'big') in b4}  id30504={be32(b4,4)}"
        )


if __name__ == "__main__":
    main()
