"""Свести карточку персонажа (ID, ник, класс, клан) с отчётом по урону.

Запуск:
    python tools\\character_card.py <персонажи.csv> <урон_атакующие.csv> <выход.csv>

Читает таблицу персонажей, собранную из записей (ID, ник, класс, клан,
ID клана), и таблицу атакующих по драконам, добавляя к каждой строке
найденные поля. Пустая ячейка означает «в трафике не найдено».
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path


def read(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f, delimiter=";"))


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print(__doc__)
        return 2
    chars = {}
    for r in read(Path(argv[1])):
        try:
            chars[int(r["id"])] = r
        except (KeyError, ValueError):
            continue
    rows = read(Path(argv[2]))
    out_rows = []
    have = dict(nick=0, cls=0, guild=0, all=0)
    for r in rows:
        cid = None
        for key in ("ID_атакующего_decimal", "id"):
            if key in r and r[key].isdigit():
                cid = int(r[key]); break
        c = chars.get(cid, {}) if cid is not None else {}
        nick = c.get("ник", "")
        cls = c.get("класс", "")
        gid = c.get("id_клана", "")
        guild = c.get("клан", "")
        if nick: have["nick"] += 1
        if cls: have["cls"] += 1
        if guild: have["guild"] += 1
        if nick and cls and guild: have["all"] += 1
        out_rows.append(list(r.values()) + [nick, cls, gid, guild])
    header = list(rows[0].keys()) + ["карточка_ник", "карточка_класс", "карточка_id_клана", "карточка_клан"]
    with open(argv[3], "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(header)
        w.writerows(out_rows)
    print(f"строк: {len(out_rows)} -> {argv[3]}")
    print(f"с ником: {have['nick']}, с классом: {have['cls']}, с кланом: {have['guild']}, всё вместе: {have['all']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
