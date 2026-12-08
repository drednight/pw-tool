"""Собрать Markdown-отчёт по урону драконов с карточками персонажей.

Запуск:
    python tools\\dragon_report.py <урон_с_карточками.csv> <отчёт.md>

Вход — таблица, сделанная tools\\character_card.py. Для каждого босса
выводится топ атакующих по урону с ID, ником, классом и кланом, а также
покрытие полей.
"""
from __future__ import annotations

import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path


def read(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f, delimiter=";"))


def num(v: str) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    rows = read(Path(argv[1]))
    by_boss = defaultdict(list)
    for r in rows:
        by_boss[(r.get("босс", ""), r.get("цель_WID_hex", ""))].append(r)
    lines = ["# Урон по драконам с карточками персонажей", ""]
    for (boss, wid), items in by_boss.items():
        uniq = {}
        for r in items:
            cid = r.get("ID_атакующего_decimal", "")
            if cid not in uniq:
                uniq[cid] = dict(
                    nick=r.get("карточка_ник") or r.get("ник", ""),
                    cls=r.get("карточка_класс") or r.get("класс_если_есть", ""),
                    guild=r.get("карточка_клан") or r.get("клан", ""),
                    gid=r.get("карточка_id_клана", ""),
                    dmg=0,
                )
            uniq[cid]["dmg"] += num(r.get("сумма_урона", "0"))
        top = sorted(uniq.items(), key=lambda kv: -kv[1]["dmg"])
        have = Counter()
        for cid, u in uniq.items():
            have["ник"] += bool(u["nick"]); have["класс"] += bool(u["cls"]); have["клан"] += bool(u["guild"])
        lines += [f"## {boss} · WID {wid}", "",
                  f"Атакующих: {len(uniq)}; с ником: {have['ник']}, с классом: {have['класс']}, с кланом: {have['клан']}.", "",
                  "| ID | Ник | Класс | Клан | Урон |",
                  "|---:|---|---|---|---:|"]
        for cid, u in top[:20]:
            guild = f"{u['guild']} ({u['gid']})" if u["gid"] else u["guild"]
            lines.append(f"| {cid} | {u['nick']} | {u['cls']} | {guild} | {u['dmg']:,} |".replace(",", " "))
        lines.append("")
    Path(argv[2]).write_text("\n".join(lines), encoding="utf-8")
    print("готово:", argv[2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

