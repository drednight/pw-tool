#!/usr/bin/env python3
"""Проверка, что все вызовы egui, которые используются в проекте, есть в egui 0.37.

Скрипт ищет вызовы вида ui.метод(...), ui.painter().метод(...), egui::Тип.метод(...)
и сверяет их с исходниками egui (папка с исходниками передаётся аргументом).

Проверяется не только имя, но и число аргументов: в egui есть методы с
одинаковым именем, но разным числом параметров (например `Painter::hline`),
и опечатка в скобках иначе прошла бы незамеченной.
"""
import re
import sys
from pathlib import Path

EGUI = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/egui-src/crates")
SRC = list(Path(sys.argv[2] if len(sys.argv) > 2 else "rust/src").glob("*.rs"))

# Пустой путь (например, незаданная переменная EGUI_SRC) превратился бы в «.» —
# тогда скан съел бы весь репозиторий и выдал бы ложные «нет такого метода».
# В таком случае проверку просто пропускаем.
if not EGUI.is_dir() or not (EGUI / "egui").is_dir():
    print(f"  исходники egui не найдены ({EGUI}) — проверка пропущена")
    sys.exit(0)


def strip_comments(text: str) -> str:
    """Убрать комментарии, заменив их пробелами (длина строки не меняется).

    Иначе комментарий вида «// show_percentage(), без аргументов» принял бы
    запятую за разделитель аргументов, а вызов — за ошибочный.
    """
    out = list(text)
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            # Обычная строка: пропускаем до закрывающей кавычки.
            if text[i:i + 3] == 'r"' or text[i:i + 2] == 'r#':
                j = i + 1
                while j < n and text[j] != '"':
                    j += 1
                i = j + 1
                continue
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                i += 1
            i += 1
            continue
        if c == "'":
            # Символьный литерал: 'x' или '\n'.
            if text[i:i + 3] == "r'" or text[i:i + 2] == "r#":
                j = i + 1
                while j < n and text[j] != "'":
                    j += 1
                i = j + 1
                continue
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
            else:
                j += 1
            if j < n and text[j] == "'":
                i = j + 1
                continue
            i += 1
            continue
        if text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if text[i:i + 2] == "/*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i:i + 2] == "/*":
                    depth += 1
                    i += 2
                    continue
                if text[i:i + 2] == "*/":
                    depth -= 1
                    i += 2
                    continue
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


def split_args(body: str):
    """Разделить тело вызова по запятым верхнего уровня."""
    args = []
    cur = ""
    depth = 0
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c == '"':
            j = i + 1
            while j < n and body[j] != '"':
                if body[j] == "\\":
                    j += 1
                j += 1
            cur += body[i:j + 1]
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            args.append(cur)
            cur = ""
            i += 1
            continue
        cur += c
        i += 1
    args.append(cur)
    return [a for a in args if a.strip()]


def fn_arity(text: str, start: int):
    """Число аргументов объявления fn, начиная с открывающей скобки."""
    i = start
    depth = 1
    body = ""
    while i < len(text) and depth > 0:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                break
        body += c
        i += 1
    args = split_args(body)
    if args and re.match(r"\s*&?\s*(mut\s+)?self\b", args[0]):
        args = args[1:]
    return len(args)


# Собираем сигнатуры всех pub fn из egui, epaint, emath, eframe.
# sigs[имя] — множество допустимых чисел аргументов (без `self`).
sigs = {}
# Методы трейтов (`impl From<f32> for CornerRadius`): объявлены без `pub`,
# но вызываются как обычные функции.
trait_sigs = {}
# Варианты enum: `ViewportCommand::Visible(bool)` и подобные. Они вызываются
# как `egui::Тип::Вариант(...)`, но объявлены не как `fn`, поэтому собираем их
# отдельно — иначе проверка ругается на совершенно рабочий код.
variants = {}
for f in EGUI.rglob("*.rs"):
    if "/target/" in str(f):
        continue
    text = f.read_text(encoding="utf-8", errors="ignore")
    for m in re.finditer(r"\bpub enum (\w+)\s*\{", text):
        name = m.group(1)
        i = m.end()
        depth = 1
        body = ""
        while i < len(text) and depth > 0:
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            body += c
            i += 1
        for vm in re.finditer(r"^\s*([A-Z]\w*)\s*(\(([^)]*)\))?\s*[,{]?\s*$", body, re.M):
            inner = vm.group(3) or ""
            n = len(split_args(inner)) if vm.group(2) else 0
            variants.setdefault(name, {}).setdefault(vm.group(1), set()).add(n)
    for m in re.finditer(r"pub (?:const |unsafe )?fn (\w+)\s*(<[^>]*>)?\s*\(", text):
        name = m.group(1)
        # Тело вызова: до закрывающей скобки того же уровня.
        i = m.end()
        depth = 1
        body = ""
        while i < len(text) and depth > 0:
            c = text[i]
            if c == '"':
                j = i + 1
                while j < len(text) and text[j] != '"':
                    if text[j] == "\\":
                        j += 1
                    j += 1
                body += text[i:j + 1]
                i = j + 1
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth == 0:
                    break
            body += c
            i += 1
        args = split_args(body)
        # Первый параметр — `self`: в вызове его нет.
        if args and re.match(r"\s*&?\s*(mut\s+)?self\b", args[0]):
            args = args[1:]
        sigs.setdefault(name, set()).add(len(args))
    # Реализации трейтов: `impl From<f32> for CornerRadius { fn from(...) }`.
    for im in re.finditer(r"\bimpl(?:<[^>]*>)?\s+[^{]*\bfor\s+\w+[^{]*\{", text):
        i = im.end()
        depth = 1
        body = ""
        while i < len(text) and depth > 0:
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            body += c
            i += 1
        for fm in re.finditer(r"\bfn (\w+)\s*\(", body):
            trait_sigs.setdefault(fm.group(1), set()).add(
                fn_arity(body, fm.end() - 1)
            )


def count_args(text: str, open_at: int) -> int:
    """Число аргументов вызова: скобка в open_at — открывающая.

    Висячая запятая в конце (`f(a, b,)`) аргументом не считается.
    """
    depth = 0
    body = ""
    i = open_at
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 1
                j += 1
            body += text[i:min(j + 1, n)]
            i = j + 1
            continue
        if c == "'":
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
            else:
                j += 1
            if j < n and text[j] == "'":
                body += text[i:j + 1]
                i = j + 1
                continue
        if c in "([{":
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                break
        body += c
        i += 1
    return len(split_args(body))


problems = []
checked = 0
for f in SRC:
    # Комментарии убираем: вызов внутри комментария — не вызов.
    text = strip_comments(f.read_text(encoding="utf-8"))
    calls = []
    for m in re.finditer(r"\bui\.(\w+)\s*\(", text):
        calls.append(("ui." + m.group(1), m.end() - 1, m.group(1), None))
    for m in re.finditer(r"ui\.painter\(\)\.(\w+)\s*\(", text):
        calls.append(("painter." + m.group(1), m.end() - 1, m.group(1), None))
    for m in re.finditer(r"egui::(\w+)::(\w+)\s*\(", text):
        calls.append(
            (f"egui::{m.group(1)}::{m.group(2)}", m.end() - 1, m.group(2), m.group(1))
        )
    for what, paren, name, typ in calls:
        if name in ("unwrap", "expect"):
            continue
        given = count_args(text, paren)
        if name == "default":
            continue
        allowed = set()
        if name in sigs:
            allowed |= sigs[name]
        if name in trait_sigs:
            allowed |= trait_sigs[name]
        if allowed:
            checked += 1
            if given not in allowed:
                problems.append(
                    (
                        f.name,
                        what,
                        "число аргументов %d, в egui 0.37 бывает %s"
                        % (given, ", ".join(str(a) for a in sorted(allowed))),
                    )
                )
            continue
        if typ and name in variants.get(typ, {}):
            checked += 1
            allowed = variants[typ][name]
            if given not in allowed:
                problems.append(
                    (
                        f.name,
                        what,
                        "число аргументов %d, у варианта в egui 0.37 бывает %s"
                        % (given, ", ".join(str(a) for a in sorted(allowed))),
                    )
                )
            continue
        # `Default::default` — метод трейта без аргументов: в исходниках он
        # объявлен как `fn default()`, и число аргументов здесь всегда 0.
        if name == "default":
            continue
        problems.append((f.name, what, "нет такого метода"))

if problems:
    print("НАЙДЕНЫ ПРОБЛЕМЫ:")
    for f, what, why in sorted(set(problems)):
        print(f"  {f}: {what} — {why}")
    sys.exit(1)
print("Все вызовы egui найдены в исходниках egui 0.37 (проверено вызовов: %d)" % checked)
