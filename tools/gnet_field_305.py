#!/usr/bin/env python3
"""30503 во всех записях репозитория: значения поля по смещению 4."""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gnet_probe import be32, packets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    dirs = sorted(ROOT.glob("PWtool/Записи/*/dump"))
    dirs += sorted(ROOT.glob("PWtool/Записи/*/connections/*"))
    for d in dirs:
        f = d / "c2s.bin"
        if not f.exists():
            continue
        data = f.read_bytes()
        try:
            pk = packets(data)
        except Exception as e:  # noqa: BLE001
            print(f"{d}: ошибка {e}")
            continue
        vals = Counter()
        lens = Counter()
        ids = []
        for o, k, b, l in pk:
            if k != 30503:
                continue
            lens[l] += 1
            body = data[b : b + l]
            if len(body) >= 8 and body[0:4] == bytes.fromhex("7b60e130"):
                vals[be32(body, 4)] += 1
                if len(body) >= 16:
                    ids.append((be32(body, 4), be32(body, 8), be32(body, 12)))
        if lens:
            print(f"\n{d}")
            print(f"   всего 30503: {sum(lens.values())}, длины {dict(lens)}")
            print(f"   поле@4 (с маркером): {vals.most_common()}")
            print(f"   примеры (field,id,ctr): {ids[:8]}")

    # эталон examples/session
    for cand in ("examples/session", "examples"):
        p = ROOT / cand
        if p.is_file():
            print(f"\n{cand}: файл {p.stat().st_size} байт")


if __name__ == "__main__":
    main()
