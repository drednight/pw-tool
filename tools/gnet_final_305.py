#!/usr/bin/env python3
"""Финальная сверка: покрытие потоков и разбор 18 «хвостовых» ответов 30501."""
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
            return out, p, False
        ln = body[p + 4]
        if p + 5 + ln > len(body):
            return out, p, False
        out.append((be32(body, p), body[p + 5 : p + 5 + ln]))
        p += 5 + ln
    return out, p, True


def main() -> None:
    c2s = (REC / "c2s.bin").read_bytes()
    s2c = (REC / "s2c.bin").read_bytes()
    cpk, spk = packets(c2s), packets(s2c)

    print("=" * 78)
    print("Покрытие потоков: разобранные байты против длины файла")
    print(f"  c2s: {len(c2s)} байт, разобрано до {cpk[-1][2]+cpk[-1][3]}, пакетов {len(cpk)}")
    print(f"  s2c: {len(s2c)} байт, разобрано до {spk[-1][2]+spk[-1][3]}, пакетов {len(spk)}")

    req3 = [(o, c2s[b : b + l]) for o, k, b, l in cpk if k == 30503]
    req0 = [(o, c2s[b : b + l]) for o, k, b, l in cpk if k == 30500]
    res1 = [(o, s2c[b : b + l]) for o, k, b, l in spk if k == 30501]

    # карта: id -> (flag, counter) для запросов 30503
    idmap = {be32(b, 8): (be32(b, 4), be32(b, 12), o) for o, b in req3}

    print("\n" + "=" * 78)
    print("Все 18 «хвостовых» ответов 30501: записи и связь с 30503")
    for idx in range(42, len(res1)):
        o, b = res1[idx]
        ctr = be32(b, 4)
        cnt = b[12]
        e, end, exact = entries(b, 13)
        print(f"\n  ответ #{idx} off={o} ctr={ctr} count={cnt} записей={len(e)} exact={exact}")
        for ident, pl in e:
            info = idmap.get(ident)
            tag = ""
            if info:
                flag, c3, o3 = info
                tag = f"  ← 30503(flag={flag},ctr={c3})"
            print(f"      id={ident:11d} (0x{ident:08x}) payload={pl.hex()}{tag}")
        # первый id с совпавшим счётчиком?
        hit = [i for i, _ in e if i in idmap and idmap[i][1] == ctr]
        print(f"      запись с id, у которого ctr30503 == {ctr}: {hit}")

    print("\n" + "=" * 78)
    print("Счётчики 30503: какие значения и сколько раз")
    print("  ", Counter(be32(b, 12) for _, b in req3).most_common(12))
    print("  флаги 30503:", Counter(be32(b, 4) for _, b in req3).most_common())
    print("  хвостовые счётчики ответов:", [be32(res1[i][1], 4) for i in range(42, len(res1))])
    print("  счётчики 30503 в хвосте:  ", [be32(b, 12) for _, b in req3 if be32(b, 4) == 0])


if __name__ == "__main__":
    main()
