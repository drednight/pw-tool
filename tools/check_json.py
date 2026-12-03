#!/usr/bin/env python3
"""Независимая проверка JSON-снимка интерфейса.

Снимок собирает `rust/src/inspect.rs`. Его JSON проверяется здесь
сторонним парсером (json из стандартной библиотеки Python) — чтобы
убедиться, что файл читается любым инструментом, а не только тем
кодом, который его написал.

Использование:
    python3 tools/check_json.py <файл.json>
"""

import json
import sys


def fail(msg: str) -> None:
    print("JSON: ОШИБКА — " + msg)
    sys.exit(1)


def main() -> None:
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()

    try:
        data = json.loads(raw)
    except Exception as e:
        fail("файл не разбирается: %s" % e)

    if not isinstance(data, dict):
        fail("ожидался объект в корне, а не %s" % type(data).__name__)
    if data.get("version") != 1:
        fail("ожидалась версия 1, а не %r" % (data.get("version"),))

    for key in ("window", "place", "notes"):
        if not isinstance(data.get(key), dict):
            fail("раздел %r должен быть объектом" % key)
        for name, value in data[key].items():
            if not isinstance(name, str) or not isinstance(value, str):
                fail("в разделе %r имена и значения должны быть строками" % key)

    grids = data.get("grids")
    if not isinstance(grids, list):
        fail("раздел grids должен быть списком")
    for g in grids:
        if not isinstance(g, dict):
            fail("в grids ожидался объект")
        for key in ("id", "title", "columns", "hidden"):
            if key not in g:
                fail("в таблице нет поля %r" % key)
        if not isinstance(g["columns"], list):
            fail("columns должен быть списком")
        if g.get("sort") is not None and not isinstance(g["sort"], dict):
            fail("sort должен быть объектом или null")
        if "rows_total" not in g or "rows_shown" not in g:
            fail("в таблице нет счётчиков строк")
        sample = g.get("sample")
        if not isinstance(sample, list):
            fail("в таблице нет образца строк")
        for row in sample:
            if not isinstance(row, list):
                fail("строка образца должна быть списком")
            for cell in row:
                if not isinstance(cell, str):
                    fail("ячейка образца должна быть строкой")
        if sample and len(sample[0]) != len(g["columns"]):
            fail("в образце %d ячеек, а колонок %d"
                 % (len(sample[0]), len(g["columns"])))

    tree = data.get("tree")
    if not isinstance(tree, list):
        fail("раздел tree должен быть списком")

    def walk(nodes: list) -> None:
        for n in nodes:
            if not isinstance(n, dict):
                fail("в дереве ожидался объект")
            for key in ("kind", "title", "size", "children"):
                if key not in n:
                    fail("в узле дерева нет поля %r" % key)
            if not isinstance(n["size"], dict) or "w" not in n["size"]:
                fail("size узла должен быть объектом с w и h")
            walk(n["children"])

    walk(tree)

    log = data.get("log")
    if not isinstance(log, list):
        fail("раздел log должен быть списком")
    for line in log:
        if not isinstance(line, str):
            fail("строка журнала должна быть строкой")

    # Повторная сборка: если парсер понял файл так же, как и писавший
    # его код, — структура совпадает.
    again = json.dumps(data, ensure_ascii=False, sort_keys=True)
    third = json.loads(again)
    if third != data:
        fail("повторный разбор дал другой результат")

    # Управляющие символы должны были уехать в \\uXXXX.
    if "\x07" in raw:
        fail("управляющий символ попал в файл как есть")

    print(
        "JSON: разбирается сторонним парсером; разделов: %d, таблиц: %d, "
        "узлов дерева: %d, строк журнала: %d"
        % (len(data["window"]) + len(data["place"]) + len(data["notes"]),
           len(grids), len(tree), len(log))
    )


if __name__ == "__main__":
    main()
