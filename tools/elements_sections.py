"""Разобрать контейнер elements.data на секции (проверенная часть формата).

Запуск:
    python tools\\elements_sections.py <elements.data> [секции.csv]

Формат секции (проверен на всех 217 секциях файла):
    u32 count
    count × { u32 id | u16 сжатый_размер }     (если count == 0, больше ничего)
    u32 длина_блока
    длина_блок байт

Сумма сжатых размеров из таблицы равна длине блока у всех секций.
Содержимое блоков сжато алгоритмом клиента (см. docs\\elements_data_план_2026-12-08.md).
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path


def parse_sections(data: bytes):
    """Вернуть (секции, конечная_позиция, ошибка)."""
    pos = 0
    version = int.from_bytes(data[0:4], "little")
    if version != 0x30000263:
        return [], 0, f"неизвестная версия {version:#x}"
    pos = 4
    a = int.from_bytes(data[pos:pos+4], "little"); pos += 4
    n = int.from_bytes(data[pos:pos+4], "little"); pos += 4 + n
    pos += 4
    s1 = int.from_bytes(data[pos:pos+4], "little"); pos += 4 + s1
    pos += 4
    pos += 4
    s2 = int.from_bytes(data[pos:pos+4], "little"); pos += 4 + s2
    sections = []
    for i in range(217):
        if pos + 4 > len(data):
            return sections, pos, f"файл кончился на секции {i+1}"
        count = int.from_bytes(data[pos:pos+4], "little"); pos += 4
        if count == 0:
            sections.append(dict(index=i+1, count=0, sum_size=0, block=0, table=0, data=0))
            continue
        table_at = pos
        total = 0
        for _ in range(count):
            total += int.from_bytes(data[pos+4:pos+6], "little"); pos += 6
        length = int.from_bytes(data[pos:pos+4], "little"); pos += 4
        if total != length:
            return sections, pos, f"секция {i+1}: сумма {total} != длина {length}"
        sections.append(dict(index=i+1, count=count, sum_size=total, block=length, table=table_at, data=pos))
        pos += length
    return sections, pos, None


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    src = Path(argv[1])
    data = src.read_bytes()
    sections, pos, err = parse_sections(data)
    print(f"секций: {len(sections)}, конец секций: {pos:#x} из {len(data):#x}")
    print(f"неразобранный остаток: {len(data)-pos} байт")
    if err:
        print("ошибка:", err)
    if len(argv) > 2:
        with open(argv[2], "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["секция", "записей", "сумма_сжатых", "длина_блока", "смещение_таблицы", "смещение_данных"])
            for s in sections:
                w.writerow([s["index"], s["count"], s["sum_size"], s["block"], s["table"], s["data"]])
        print("таблица:", argv[2])
    return 0 if not err else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
