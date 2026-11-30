#!/usr/bin/env python3
"""Проверка, что все вызовы egui, которые используются в проекте, есть в egui 0.37.

Скрипт ищет вызовы вида ui.метод(...), ui.painter().метод(...), egui::Тип.метод(...)
и сверяет их с исходниками egui (папка с исходниками передаётся аргументом).
"""
import re
import sys
from pathlib import Path

EGUI = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/egui-src/crates")
SRC = list(Path(sys.argv[2] if len(sys.argv) > 2 else "rust/src").glob("*.rs"))

# Собираем сигнатуры всех pub fn из egui, epaint, emath, eframe.
sigs = {}
for f in EGUI.rglob("*.rs"):
    if "/target/" in str(f):
        continue
    text = f.read_text(encoding="utf-8", errors="ignore")
    for m in re.finditer(r"pub (?:const |unsafe )?fn (\w+)\s*(<[^>]*>)?\s*\(", text):
        name = m.group(1)
        # Считаем число аргументов до закрывающей скобки.
        i = m.end()
        depth = 1
        args = []
        cur = ""
        while i < len(text) and depth > 0:
            c = text[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth == 0:
                    break
            if c == "," and depth == 1:
                args.append(cur)
                cur = ""
            else:
                cur += c
            i += 1
        args.append(cur)
        n = len([a for a in args if a.strip()])
        sigs.setdefault(name, set()).add(n)

problems = []
for f in SRC:
    text = f.read_text(encoding="utf-8")
    for m in re.finditer(r"\bui\.(\w+)\s*\(", text):
        name = m.group(1)
        if name in ("unwrap", "expect"):
            continue
        if name not in sigs:
            problems.append((f.name, "ui." + name, "нет такого метода"))
    for m in re.finditer(r"ui\.painter\(\)\.(\w+)\s*\(", text):
        name = m.group(1)
        if name not in sigs:
            problems.append((f.name, "painter." + name, "нет такого метода"))
    for m in re.finditer(r"egui::(\w+)::(\w+)\s*\(", text):
        t, name = m.group(1), m.group(2)
        if name not in sigs and name != "default":
            problems.append((f.name, f"egui::{t}::{name}", "нет такого метода"))

if problems:
    print("НАЙДЕНЫ ПРОБЛЕМЫ:")
    for f, what, why in sorted(set(problems)):
        print(f"  {f}: {what} — {why}")
    sys.exit(1)
print("Все вызовы egui найдены в исходниках egui 0.37")
