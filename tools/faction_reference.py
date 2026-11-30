#!/usr/bin/env python3
"""Эталонная реализация разбора истории гильдии — 1:1 с rust/src/faction.rs.

Нужна для проверки логики: чтение файлов, объединение без дублей, сортировка,
строки таблицы и сводка. Запуск:

    python tools/faction_reference.py examples/history
"""
import glob
import os
import struct
import sys
import time

HEADER = struct.Struct("<ii")
RECORD = struct.Struct("<iiiIiii")

BOARD, DEIVDE, STORAGE, RAW = "board", "deivde", "storage", "raw"

KIND_TITLE = {
    BOARD: "Общая история гильдии",
    DEIVDE: "Распределение лута",
    STORAGE: "Склад гильдии",
    RAW: "Сырые записи",
}


def stats(events):
    """Сводка по событиям — как faction::stats в Rust."""
    players, merit, gold, items = set(), 0, 0, 0
    for e in events:
        players.add(e["who"])
        if e["code"] == "board:1":
            merit += e["p0"]
        elif e["code"] == "board:2":
            gold += e["p0"]
        elif e["code"].split(":")[0] in ("storage", "deivde"):
            items += e["p2"]
    return dict(events=len(events), players=len(players), merit=merit, gold=gold, items=items)


def detect_kind(path):
    name = os.path.basename(path).lower()
    if "factionboard" in name:
        return BOARD
    if "deivde" in name:
        return DEIVDE
    if "storage" in name:
        return STORAGE
    return RAW


def parse(data):
    """Возвращает (from_id, to_id, записи, отброшено)."""
    if len(data) < HEADER.size:
        raise ValueError("файл слишком короткий")
    from_id, to_id = HEADER.unpack_from(data, 0)
    if not (from_id <= to_id or (from_id == -1 and to_id == -2)):
        raise ValueError("похоже, это не файл истории")
    records, dropped, prev = [], 0, -1
    pos = HEADER.size
    while pos + RECORD.size <= len(data):
        r = RECORD.unpack_from(data, pos)
        if r[1] < prev:
            dropped += 1
            break
        prev = r[1]
        records.append(r)
        pos += RECORD.size
    return from_id, to_id, records, dropped


def role_name(role):
    return {2: "Мастер", 3: "Маршал", 4: "Майор", 5: "Капитан", 6: "Рядовой"}.get(
        role, f"Неизвестная должность {role}")


def event_of(kind, r):
    rtype, rid, ts, who, p0, p1, p2 = r
    if kind == BOARD:
        table = {
            0: ("Получает предмет",
                f"Игрок {{role_id:{who}}} получает предмет {{item_id:{p0}}}."),
            1: ("Вносит вклад (доблесть)",
                f"Игрок {{role_id:{who}}} вносит вклад {p0} очков доблести."),
            2: ("Вносит вклад (золото)",
                f"Игрок {{role_id:{who}}} вносит вклад {p0} золота гильдии."),
            5: ("Приглашает игрока",
                f"Игрок {{role_id:{who}}} приглашает игрока {{role_id:{p0}}} в гильдию."),
            6: ("Вступает в гильдию", f"Игрок {{role_id:{who}}} вступает в гильдию."),
            7: ("Отказывается вступить в гильдию",
                f"Игрок {{role_id:{who}}} отказывается вступить в гильдию."),
            8: ("Покидает гильдию", f"Игрок {{role_id:{who}}} покидает гильдию."),
            9: ("Изменяет должность",
                f"Игрок {{role_id:{who}}} {'повышает' if p2 == 1 else 'понижает'} "
                f"игрока {{role_id:{p0}}} до должности {role_name(p1)}."),
            10: ("Изгоняет игрока",
                 f"Игрок {{role_id:{who}}} изгоняет игрока {{role_id:{p0}}} из гильдии."),
        }
        action, desc = table.get(
            rtype, (f"Неизвестное действие {rtype}",
                    f"Игрок {{role_id:{who}}} · params {p0} {p1} {p2}"))
        code = f"board:{rtype}"
        extra = 0
    elif kind == DEIVDE:
        table = {
            0: ("Распределяет", f"Игрок {{role_id:{who}}} распределяет {{item_id:{p1}}} x{p2}"),
            1: ("Получает", f"Игрок {{role_id:{who}}} получает {{item_id:{p1}}} x{p2}"),
            2: ("Возвращает", f"Игрок {{role_id:{who}}} возвращает {{item_id:{p1}}} x{p2}"),
        }
        action, desc = table.get(
            rtype, (f"Неизвестное действие {rtype}",
                    f"Игрок {{role_id:{who}}} · params {p0} {p1} {p2}"))
        code = f"deivde:{rtype}"
        extra = 0
    elif kind == STORAGE:
        shelf = p0 + 1
        table = {
            0: ("Помещает",
                f"Игрок {{role_id:{who}}} помещает на склад №{shelf} {{item_id:{p1}}} x{p2}"),
            1: ("Получает",
                f"Игрок {{role_id:{who}}} получает со склада №{shelf} {{item_id:{p1}}} x{p2}"),
        }
        action, desc = table.get(
            rtype, (f"Неизвестное действие {rtype}",
                    f"Игрок {{role_id:{who}}} · params {p0} {p1} {p2}"))
        code = f"storage:{rtype}"
        extra = shelf
    else:
        code = f"raw:{rtype}"
        action = f"Тип {rtype}"
        desc = f"Игрок {{role_id:{who}}} · params {p0} {p1} {p2}"
        extra = 0
    return dict(kind=kind, id=rid, time=ts, who=who, code=code, action=action,
                p0=p0, p1=p1, p2=p2, extra=extra, desc=desc)


def read_dir(d):
    files = []
    for p in sorted(glob.glob(os.path.join(d, "*"))):
        if not os.path.isfile(p):
            continue
        try:
            data = open(p, "rb").read()
            from_id, to_id, records, dropped = parse(data)
        except Exception as e:
            print(f"  ошибка: {p}: {e}")
            continue
        files.append(dict(path=p, kind=detect_kind(p), records=records, dropped=dropped,
                          modified=os.path.getmtime(p)))
    files.sort(key=lambda f: (-f["modified"], os.path.basename(f["path"])))
    return files


def merge(files):
    seen, duplicates = {}, 0
    for f in files:
        for r in f["records"]:
            e = event_of(f["kind"], r)
            key = (f["kind"], e["id"])
            if key in seen:
                duplicates += 1
                if f["modified"] > seen[key][1]:
                    seen[key] = (e, f["modified"])
            else:
                seen[key] = (e, f["modified"])
    events = [v[0] for v in seen.values()]
    events.sort(key=lambda e: (e["time"], e["kind"], e["id"]))
    return events, duplicates


def fmt_dt(ts):
    return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(ts))


def merged_row(e):
    return [e["kind"], str(e["id"]), fmt_dt(e["time"]), str(e["who"]), e["action"],
            str(e["p0"]), str(e["p1"]), str(e["p2"]), e["desc"]]


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "examples/history"
    files = read_dir(d)
    print(f"файлов: {len(files)}")
    for f in files:
        print(f"  {os.path.basename(f['path'])} — {f['kind']}, записей: {len(f['records'])}")
    events, dup = merge(files)
    print(f"событий: {len(events)}, дубликатов: {dup}")
    players = {e["who"] for e in events}
    merit = sum(e["p0"] for e in events if e["code"] == "board:1")
    gold = sum(e["p0"] for e in events if e["code"] == "board:2")
    items = sum(e["p2"] for e in events if e["code"].split(":")[0] in ("storage", "deivde"))
    print(f"участников: {len(players)}, доблести: {merit}, золота: {gold}, предметов: {items}")
    print()
    print("ИСТОЧНИК | ID | ДАТА | ИГРОК | ДЕЙСТВИЕ | П0 | П1 | П2 | ОПИСАНИЕ")
    for e in events:
        print(" | ".join(merged_row(e)))


if __name__ == "__main__":
    main()
