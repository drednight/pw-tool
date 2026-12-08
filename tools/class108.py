#!/usr/bin/env python3
"""Класс персонажа из пакета 108.

Доказанная вёрстка записи (совпадает с entity_layout.py):

    magic 7b60e130 | u32 | u8 | u32 ID | u8 КЛАСС | u8 длина ника | ник UTF-16LE

Смысл байта класса проверен на базе: у 391 из 395 известных персонажей
значение совпало с классом из состава клана/карточек. Значения 0..16:
Воин, Маг, Шаман, Друид, Оборотень, Убийца, Лучник, Жрец, Страж, Мистик,
Гост, Жнец, Стрелок, Паладин, Странник, Бард, Дух Крови.

Запуск:
    python tools\\class108.py            # все записи -> docs\\классы_108_2026-12-08.csv
"""
from __future__ import annotations

import collections
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAGIC = bytes.fromhex("7b60e130")
CLASSES = [
    "Воин", "Маг", "Шаман", "Друид", "Оборотень", "Убийца", "Лучник",
    "Жрец", "Страж", "Мистик", "Гост", "Жнец", "Стрелок", "Паладин",
    "Странник", "Бард", "Дух Крови",
]
OUT = ROOT / "docs" / "классы_108_2026-12-08.csv"


def records(data: bytes):
    """Все записи 108 в потоке: (id, ник, класс)."""
    i = data.find(MAGIC)
    while i >= 0:
        rec = data[i:i + 150]
        if len(rec) >= 20:
            pid = int.from_bytes(rec[9:13], "big")
            cls = rec[13]
            ln = rec[14]
            if pid > 0 and cls < len(CLASSES) and ln and ln % 2 == 0 and ln <= 60:
                try:
                    name = rec[15:15 + ln].decode("utf-16le")
                except UnicodeDecodeError:
                    name = ""
                if name and all(ch.isprintable() for ch in name):
                    yield pid, name, cls
        i = data.find(MAGIC, i + 1)


def known_classes() -> dict[int, str]:
    """Классы из уже собранных таблиц: персонажи проекта и база PWtool."""
    out: dict[int, str] = {}
    path = ROOT / "docs" / "персонажи_2026-12-06.csv"
    if path.exists():
        for r in csv.DictReader(open(path, encoding="utf-8-sig"), delimiter=";"):
            try:
                pid = int(r["id"])
            except (KeyError, ValueError):
                continue
            if r.get("класс") in CLASSES:
                out[pid] = r["класс"]
    path = ROOT / "PWtool" / "База" / "персонажи.csv"
    if path.exists():
        for r in csv.DictReader(open(path, encoding="utf-8-sig"), delimiter=";"):
            if r.get("id", "").isdigit() and r.get("Класс") in CLASSES:
                out.setdefault(int(r["id"]), r["Класс"])
    return out


def main() -> int:
    seen: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
    for session in sorted((ROOT / "PWtool" / "Записи").iterdir()):
        files = [session / "s2c.bin"] + sorted((session / "connections").glob("*/s2c.bin"))
        for path in files:
            if not path.is_file():
                continue
            for pid, name, cls in records(path.read_bytes()):
                seen[pid][(name, cls)] += 1
    known = known_classes()
    rows = []
    agree = disagree = 0
    for pid, counter in sorted(seen.items()):
        (name, cls), _ = counter.most_common(1)[0]
        old = known.get(pid, "")
        same = ""
        if old:
            if old == CLASSES[cls]:
                same, agree = "да", agree + 1
            else:
                same, disagree = "нет", disagree + 1
        rows.append([str(pid), name, CLASSES[cls], old, same])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8-sig", newline="") as f:
        wr = csv.writer(f, delimiter=";")
        wr.writerow(["id", "ник", "класс_108", "класс_известный", "совпало"])
        wr.writerows(rows)
    print(f"записей с классом: {len(rows)}")
    print(f"известных для сверки: {agree + disagree}, совпало: {agree}, разошлось: {disagree}")
    print(f"таблица: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
