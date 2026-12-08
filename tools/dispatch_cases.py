#!/usr/bin/env python3
"""Таблица диспетчера протоколов клиента: тип → кейс-заглушка.

В `CECGameSession::ProcessNewProtocols` (`0x140e3dac0..0x140e408f6`) для
диапазона типов 1..245 используется прямая таблица:

    индекс      = byte_table[тип - 1]
    кейс (VA)   = ImageBase + u32(ptr_table + индекс*4)

Обе таблицы лежат в `.text` клиента:

    byte_table = 0x140e3fbe8
    ptr_table  = 0x140e3fb34

Скрипт проверяет, что все 245 кейсов попадают в `.text`, и (если рядом есть
`docs/опкоды_клиента.csv`) сверяет результат с уже собранной картой опкодов.
На 2026-12-09 совпадение 245/245.

Запуск:
    python tools\\dispatch_cases.py <клиент.exe> [out.csv]

Без аргумента out.csv пишет `docs\\диспетчер_1_245_2026-12-09.csv`.
Нужны пакеты: pip install pefile
"""
from __future__ import annotations

import csv
import struct
import sys
from pathlib import Path

import pefile

DEFAULT_EXE = r"Y:\PW\Perfect World\element\x64\elementclient_64.exe"
BYTE_TABLE = 0x140E3FBE8
PTR_TABLE = 0x140E3FB34
COUNT = 245
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "docs" / "диспетчер_1_245_2026-12-09.csv"
OPCODES = Path(__file__).resolve().parent.parent / "docs" / "опкоды_клиента.csv"


def text_section(pe: pefile.PE):
    base = pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        if s.Name.startswith(b".text"):
            return base + s.VirtualAddress, s.get_data()
    raise SystemExit("в PE нет секции .text")


def read_table(text_va: int, data: bytes, va: int, size: int) -> bytes:
    off = va - text_va
    if off < 0 or off + size > len(data):
        raise SystemExit(f"адрес {va:#x} вне .text")
    return data[off : off + size]


def build_map(pe: pefile.PE) -> list[tuple[int, int, int]]:
    """[(тип, индекс, кейс_va)] для типов 1..COUNT."""
    base = pe.OPTIONAL_HEADER.ImageBase
    text_va, data = text_section(pe)
    byte_table = read_table(text_va, data, BYTE_TABLE, COUNT)
    ptr_table = read_table(text_va, data, PTR_TABLE, 0x1000)
    rows = []
    for typ in range(1, COUNT + 1):
        idx = byte_table[typ - 1]
        if idx * 4 + 4 > len(ptr_table):
            raise SystemExit(f"тип {typ}: индекс {idx} вне таблицы указателей")
        rva = struct.unpack_from("<I", ptr_table, idx * 4)[0]
        case = base + rva
        if not (text_va <= case < text_va + len(data)):
            raise SystemExit(f"тип {typ}: кейс {case:#x} вне .text")
        rows.append((typ, idx, case))
    return rows


def compare_with_opcodes(rows: list[tuple[int, int, int]]) -> tuple[int, int]:
    if not OPCODES.exists():
        return (0, 0)
    have = {}
    with OPCODES.open(encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f, delimiter=";"):
            try:
                have[int(r["тип"])] = int(r["кейс"], 16)
            except (KeyError, ValueError):
                continue
    match = mismatch = 0
    for typ, _, case in rows:
        if typ not in have:
            continue
        if have[typ] == case:
            match += 1
        else:
            mismatch += 1
            print(f"  расхождение: тип {typ}: csv {have[typ]:#x}, таблица {case:#x}")
    return match, mismatch


def main() -> int:
    exe = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_EXE
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_OUT
    pe = pefile.PE(exe, fast_load=True)
    rows = build_map(pe)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["тип", "hex", "индекс", "кейс"])
        for typ, idx, case in rows:
            w.writerow([typ, f"0x{typ:x}", idx, f"0x{case:x}"])
    match, mismatch = compare_with_opcodes(rows)
    print(f"типов: {len(rows)}, кейсов в .text: {len(rows)}")
    if match or mismatch:
        print(f"сверка с docs/опкоды_клиента.csv: совпало {match}, расхождений {mismatch}")
    print(f"записано: {out}")
    return 1 if mismatch else 0


if __name__ == "__main__":
    raise SystemExit(main())
