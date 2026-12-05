#!/usr/bin/env python3
"""Гипотеза: 30504 содержит вложенный блок типа 92 (тот же ID)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def body_92(b: bytes) -> tuple:
    """Структура типа 92 по доказанной вёрстке: u32(0)|marker|u32(sess)|u8(1)|..."""
    return be32(b, 0), b[4:8], be32(b, 8), b[12]


def run(tag: str, c2s_p: Path, s2c_p: Path) -> None:
    s2c = s2c_p.read_bytes()
    res4 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 30504]
    t92 = [(o, s2c[b : b + l]) for o, k, b, l in packets(s2c) if k == 92]

    print("=" * 78)
    print(f"{tag}: 30504={len(res4)} 92={len(t92)}")

    # Структура типа 92: u32(0) | 7b60e130 | u32(sess) | u8(1) | u32(id) | ...
    print("  разбор типа 92:")
    for o, b in t92[:5]:
        z, mk, sess, f12 = body_92(b)
        print(f"    off={o} len={len(b)} zero={z} marker={mk.hex()} sess={sess} f12={f12} "
              f"далее: {b[13:29].hex(' ')}")

    # Есть ли у каждого 30504 соответствующий 92 с тем же ID (id 30504 = @4)?
    print("\n  поиск 92 с тем же ID, что у 30504:")
    hit = 0
    for o, b in res4:
        eid = be32(b, 4)
        cands = [(o2, b2) for o2, b2 in t92 if eid.to_bytes(4, "big") in b2]
        if cands:
            hit += 1
    print(f"    30504 с ID, встречающимся в каком-либо 92: {hit}/{len(res4)}")

    # Встраивается ли тело 92 в тело 30504 целиком (после заголовка 17)?
    print("\n  встраивание тела 92 в тело 30504:")
    emb = 0
    for o, b in res4:
        eid = be32(b, 4)
        for o2, b2 in t92:
            if eid.to_bytes(4, "big") not in b2:
                continue
            # ищем начало тела 92 (маркер 7b60e130) внутри 30504
            p = b.find(b"\x7b\x60\xe1\x30")
            if p >= 0 and b[p : p + len(b2)] == b2:
                emb += 1
                print(f"    30504 off={o}: тело 92 (off={o2}, {len(b2)} б) нашлось "
                      f"целиком на смещении {p}")
                break
    print(f"    встроено целиком: {emb}/{len(res4)}")

    # Общая длина: 17 + len(92) + 12 == len(30504)?
    print("\n  проверка длины 17 + len(92) + 12 == len(30504):")
    ok = 0
    for o, b in res4:
        eid = be32(b, 4)
        for o2, b2 in t92:
            if eid.to_bytes(4, "big") in b2:
                if 17 + len(b2) + 12 == len(b):
                    ok += 1
                break
    print(f"    совпало: {ok}/{len(res4)}")

    # Что если 92-подобное тело начинается не с маркера?
    print("\n  поиск в 30504 подстроки длиной 64 из тела 92 (id-совпадение):")
    for o, b in res4[:6]:
        eid = be32(b, 4)
        for o2, b2 in t92:
            if eid.to_bytes(4, "big") not in b2:
                continue
            p = b2.find(eid.to_bytes(4, "big"))
            seg = b2[p : p + 64]
            q = b.find(seg)
            print(f"    30504 off={o} id={eid}: 92 id@{p}; 64-байт сегмент в 30504@{q}")
            break


def main() -> None:
    run(
        "2026-12-04_14-13-26",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/c2s.bin",
        ROOT / "PWtool/Записи/2026-12-04_14-13-26/dump/s2c.bin",
    )
    run("examples/session", ROOT / "examples/session/c2s.bin", ROOT / "examples/session/s2c.bin")


if __name__ == "__main__":
    main()
