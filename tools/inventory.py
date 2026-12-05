#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Инвентаризация содержимого записи PWtool: что разобрано, что осталось.

Задача — ответить на вопрос «что ещё можно извлечь» численно, а не на глаз:

  * сколько байт и пакетов в каждом потоке (main и каждое соединение);
  * сколько пакетов пришлось на известные типы, а сколько на неизвестные;
  * сколько данных лежит в таблицах (сколько строк/полей/значений);
  * какие крупнейшие неизвестные типы и сколько байт они занимают;
  * что осталось нераспознанным и почему.

Инструмент читает уже сохранённые артефакты записи (`dump/gnet_packets.csv`,
`dump/gnet_types.csv`, `таблицы/*.csv`, `dump/coverage.csv`) и ничего не
пересчитывает заново — он именно инвентаризатор того, что лежит на диске.

Использование:
    python3 tools/inventory.py "PWtool/Записи/2026-12-03_16-18-06"
    python3 tools/inventory.py "PWtool/Записи/2026-12-03_16-18-06" --json out.json
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

# Типы, которые PWtool умеет разбирать (см. rust/src/dump.rs known_type).
KNOWN_TYPES = {
    0, 1, 2, 4, 82, 83, 143, 0x451,
    34, 67, 70, 71, 72, 90, 91, 96, 104, 107, 128, 130, 206, 217,
    240, 244, 850, 924, 926, 928, 951, 4804, 4814, 4817, 5001, 5399,
    5898, 6194, 8301, 4200, 4434, 5621, 6108, 6213, 30513,
    92, 105, 108, 129, 131, 207, 218, 230, 5410, 5622, 5681, 5792,
    5868, 5881, 5884, 5895, 5896, 5956, 6181, 6214, 6401, 4503, 4815,
}

# Типы, у которых есть подтверждённое имя (см. rust/src/dump.rs type_name).
TYPE_NAMES = {
    0: "мир: данные сущностей", 1: "приветствие сервера", 2: "обмен ключами",
    3: "вход: ident и resp", 4: "объявление онлайн", 5: "ошибка входа",
    34: "урон и навыки", 92: "персонажи в кадре", 4503: "кланы",
    4815: "гильдии", 0x451: "токен: вход на игровой сервер",
}


def read_semicolon(path: Path) -> list[dict]:
    """CSV с разделителем «;» и BOM — как в артефактах PWtool."""
    if not path.exists():
        return []
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f, delimiter=";"))


def human(n: float) -> str:
    for unit in ("Б", "КБ", "МБ"):
        if abs(n) < 1024 or unit == "МБ":
            return f"{n:.1f} {unit}" if unit != "Б" else f"{int(n)} Б"
        n /= 1024
    return f"{n:.1f} МБ"


def pct(part: float, whole: float) -> str:
    return f"{100.0 * part / whole:.1f}%" if whole else "0.0%"


def file_digest(p: Path) -> str:
    """Короткий отпечаток файла: чтобы узнать, что поток — копия."""
    h = hashlib.sha1()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def duplicate_streams(rec: Path) -> set[tuple[str, str]]:
    """Потоки соединений, побайтово совпадающие с основными.

    Основная сессия записывается и в корень, и в `connections/` — иначе
    пришлось бы гадать, какой из потоков «настоящий». Дубли не считаются
    повторно: иначе байты и пакеты в отчёте удваиваются.

    Сравнение — по файлу целиком: поток считается копией, только если он
    совпал байт в байт. Если у соединения отличается хотя бы один поток
    (например, в c2s долетели лишние байты), копией считается только
    совпавший — остальное считается отдельно.
    """
    main: dict[str, str] = {}
    for name in ("s2c.bin", "c2s.bin"):
        p = rec / name
        if p.exists():
            main[file_digest(p)] = name.replace(".bin", "")
    dup: set[tuple[str, str]] = set()
    cdir = rec / "connections"
    if not cdir.is_dir():
        return dup
    for sub in sorted(cdir.iterdir()):
        if not sub.is_dir():
            continue
        for name in ("s2c.bin", "c2s.bin"):
            p = sub / name
            if not p.exists():
                continue
            stem = name.replace(".bin", "")
            if file_digest(p) in main and main[file_digest(p)] == stem:
                dup.add((sub.name, stem))
    return dup


def stream_files(rec: Path) -> list[tuple[str, Path, bool]]:
    """Потоки записи: (имя, путь, дубликат). Основные — в корне, копии — в connections/."""
    out: list[tuple[str, Path, bool]] = []
    for name in ("s2c.bin", "c2s.bin"):
        p = rec / name
        if p.exists():
            out.append((f"main/{name}", p, False))
    dups = duplicate_streams(rec)
    cdir = rec / "connections"
    if cdir.is_dir():
        for sub in sorted(cdir.iterdir()):
            if not sub.is_dir():
                continue
            for name in ("s2c.bin", "c2s.bin"):
                p = sub / name
                if p.exists():
                    stem = name.replace(".bin", "")
                    out.append((f"{sub.name}/{name}", p, (sub.name, stem) in dups))
    return out


def inventory(rec: Path) -> dict:
    rep: dict = {"record": str(rec), "streams": [], "packets": {}, "tables": {},
                 "markers": {}, "coverage": [], "files": []}

    # --- 1. Файлы и их размеры: что вообще лежит в записи -------------------
    files = []
    for p in sorted(rec.rglob("*")):
        if p.is_file():
            files.append({"path": str(p.relative_to(rec)), "bytes": p.stat().st_size})
    rep["files"] = files

    # --- 2. Потоки: байты по файлу ------------------------------------------
    dups = duplicate_streams(rec)
    for name, path, dup in stream_files(rec):
        rep["streams"].append({
            "name": name, "bytes": path.stat().st_size, "duplicate": dup,
        })
    rep["duplicate_streams"] = sorted(f"{c}/{s}" for c, s in dups)

    # --- 3. Пакеты: типы, байты, известные/неизвестные ----------------------
    pk = read_semicolon(rec / "dump" / "gnet_packets.csv")
    by_conn: dict[str, dict] = {}
    for r in pk:
        conn = r.get("connection", "?")
        st = r.get("stream", "?")
        # Поток, побайтово совпадающий с основным, — это копия того же
        # трафика: считать его второй раз значит удвоить и байты, и пакеты.
        if (conn, st) in dups:
            continue
        key = f"{conn}/{st}"
        t = int(r["type"])
        ln = int(r["len"])
        known = int(r["known"]) if r.get("known") not in (None, "") else (1 if t in KNOWN_TYPES else 0)
        slot = by_conn.setdefault(key, {
            "packets": 0, "bytes": 0, "known_packets": 0, "known_bytes": 0,
            "unknown_packets": 0, "unknown_bytes": 0,
            "types": Counter(), "type_bytes": Counter(),
            "unknown_types": Counter(), "unknown_type_bytes": Counter(),
        })
        slot["packets"] += 1
        slot["bytes"] += ln
        slot["types"][t] += 1
        slot["type_bytes"][t] += ln
        if known:
            slot["known_packets"] += 1
            slot["known_bytes"] += ln
        else:
            slot["unknown_packets"] += 1
            slot["unknown_bytes"] += ln
            slot["unknown_types"][t] += 1
            slot["unknown_type_bytes"][t] += ln
    rep["packets"] = {
        k: {
            "packets": v["packets"], "bytes": v["bytes"],
            "known_packets": v["known_packets"], "known_bytes": v["known_bytes"],
            "unknown_packets": v["unknown_packets"], "unknown_bytes": v["unknown_bytes"],
            "types": {str(t): c for t, c in v["types"].items()},
            "type_bytes": {str(t): c for t, c in v["type_bytes"].items()},
            "unknown_types": {str(t): c for t, c in v["unknown_types"].items()},
            "unknown_type_bytes": {str(t): c for t, c in v["unknown_type_bytes"].items()},
        }
        for k, v in by_conn.items()
    }

    # --- 4. Таблицы: строки, поля, значения ---------------------------------
    tdir = rec / "таблицы"
    if tdir.is_dir():
        for p in sorted(tdir.glob("*.csv")):
            rows = read_semicolon(p)
            cols = len(rows[0].keys()) if rows else 0
            filled = sum(1 for r in rows for v in r.values() if (v or "").strip())
            rep["tables"][p.name] = {"rows": len(rows), "columns": cols, "values": filled}

    # --- 5. Маркеры ---------------------------------------------------------
    mk = read_semicolon(rec / "dump" / "markers.csv")
    cm = Counter(r["marker"] for r in mk if r.get("connection") == "main")
    rep["markers"] = {"total": len(mk), "main": dict(cm)}

    # --- 6. Покрытие --------------------------------------------------------
    for r in read_semicolon(rec / "dump" / "coverage.csv"):
        rep["coverage"].append(dict(r))

    return rep


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Инвентаризация записи PWtool")
    ap.add_argument("record", help="путь к папке записи")
    ap.add_argument("--json", help="сохранить полный отчёт в JSON")
    ap.add_argument("--top", type=int, default=20, help="сколько крупных неизвестных типов показать")
    args = ap.parse_args(argv)

    rec = Path(args.record)
    if not rec.is_dir():
        print(f"Нет такой папки: {rec}", file=sys.stderr)
        return 2
    rep = inventory(rec)

    print(f"═" * 78)
    print(f"ЗАПИСЬ: {rec.name}")
    print(f"═" * 78)

    # Файлы по категориям
    cats = defaultdict(lambda: [0, 0])
    for f in rep["files"]:
        p = f["path"]
        if p.endswith(".bin"):
            c = "Потоки (расшифрованные)"
        elif p.endswith(".csv") and p.startswith("таблицы/"):
            c = "Таблицы (CSV)"
        elif p.endswith(".provenance"):
            c = "Происхождение строк"
        elif p.startswith("dump/") and p.endswith(".csv"):
            c = "Дамп: разбор пакетов"
        elif p.startswith("dump/") and p.endswith(".txt"):
            c = "Дамп: строки"
        elif p.endswith(".log"):
            c = "Живой журнал"
        elif p.endswith(".txt") or p.endswith(".md"):
            c = "Отчёты и тексты"
        elif p.endswith(".pcap"):
            c = "Исходный трафик"
        else:
            c = "Прочее"
        cats[c][0] += 1
        cats[c][1] += f["bytes"]
    print("\n── Файлы по категориям ─────────────────────────────────────────")
    for c, (n, b) in sorted(cats.items(), key=lambda kv: -kv[1][1]):
        print(f"  {c:<32} {n:>4} шт  {human(b):>10}")

    # Потоки
    print("\n── Потоки ──────────────────────────────────────────────────────")
    for s in rep["streams"]:
        mark = "  (копия основного потока — не считается повторно)" if s.get("duplicate") else ""
        print(f"  {s['name']:<52} {human(s['bytes']):>10}{mark}")
    if rep.get("duplicate_streams"):
        print(f"  дубли потоков: {', '.join(rep['duplicate_streams'])}")

    # Пакеты
    print("\n── Пакеты по потокам ───────────────────────────────────────────")
    tot_p = tot_b = tot_kp = tot_kb = 0
    for key in sorted(rep["packets"]):
        p = rep["packets"][key]
        tot_p += p["packets"]; tot_b += p["bytes"]
        tot_kp += p["known_packets"]; tot_kb += p["known_bytes"]
        print(f"  {key:<34} пакетов {p['packets']:>6}  {human(p['bytes']):>10}"
              f"   известно {p['known_packets']:>6} ({pct(p['known_packets'], p['packets'])} пакетов,"
              f" {pct(p['known_bytes'], p['bytes'])} байт)")
    if tot_p:
        print(f"  {'ИТОГО':<34} пакетов {tot_p:>6}  {human(tot_b):>10}"
              f"   известно {tot_kp:>6} ({pct(tot_kp, tot_p)} пакетов, {pct(tot_kb, tot_b)} байт)")

    # Крупнейшие неизвестные типы (по всем потокам)
    agg_t = Counter()
    agg_b = Counter()
    for p in rep["packets"].values():
        for t, c in p["unknown_types"].items():
            agg_t[int(t)] += c
        for t, b in p["unknown_type_bytes"].items():
            agg_b[int(t)] += b
    print(f"\n── Неизвестные типы: {len(agg_t)} шт, {sum(agg_t.values())} пакетов, "
          f"{human(sum(agg_b.values()))} ──")
    for t, c in agg_t.most_common(args.top):
        print(f"  тип {t:<6} пакетов {c:>5}  {human(agg_b[t]):>9}"
              f"   {pct(agg_b[t], sum(agg_b.values()))} неизвестных байт"
              f"   {TYPE_NAMES.get(t, '')}")

    # Таблицы
    if rep["tables"]:
        print("\n── Таблицы ─────────────────────────────────────────────────────")
        tr = tf = tv = 0
        for name, t in rep["tables"].items():
            print(f"  {name:<24} строк {t['rows']:>5}  полей {t['columns']:>2}  значений {t['values']:>6}")
            tr += t["rows"]; tf += t["columns"]; tv += t["values"]
        print(f"  {'ИТОГО':<24} строк {tr:>5}  полей {tf:>2}  значений {tv:>6}")

    # Маркеры
    if rep["markers"]:
        print("\n── Служебные маркеры (main) ────────────────────────────────────")
        for m, c in sorted(rep["markers"]["main"].items(), key=lambda kv: -kv[1]):
            print(f"  {m:<20} {c:>6} вхождений")

    # Покрытие
    if rep["coverage"]:
        print("\n── Покрытие по соединениям ─────────────────────────────────────")
        for c in rep["coverage"]:
            print(f"  {c.get('connection','')[:44]:<46} {c.get('stream',''):>4}"
                  f"  {c.get('percent','')}%  пакетов {c.get('packets','')}"
                  f"  потерь {c.get('lost_bytes','')} Б")

    if args.json:
        Path(args.json).write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON: {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
