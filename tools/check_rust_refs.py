#!/usr/bin/env python3
"""Сверка ссылок между модулями Rust без компилятора.

Полезно, когда cargo недоступен: проверяет, что все пути вида
`crate::модуль::элемент` и `модуль::функция(...)` действительно есть
в исходниках, а поля структур — объявлены.

Запуск:
    python tools/check_rust_refs.py rust/src
"""

import re
import sys
from pathlib import Path

# Публичные элементы модуля.
RE_FN = re.compile(r"^\s*pub(?:\([a-z ]+\))?\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)
RE_FN_ASYNC = re.compile(r"^\s*pub(?:\([a-z ]+\))?\s+async\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)
RE_TYPE = re.compile(r"^\s*pub(?:\([a-z ]+\))?\s+(?:struct|enum|trait|union)\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)
RE_CONST = re.compile(r"^\s*pub(?:\([a-z ]+\))?\s+(?:const|static)\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)
RE_MOD = re.compile(r"^\s*pub(?:\([a-z ]+\))?\s+mod\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)
RE_USE = re.compile(r"^\s*pub(?:\([a-z ]+\))?\s+use\s+", re.M)
RE_TYPE_ALIAS = re.compile(r"^\s*pub(?:\([a-z ]+\))?\s+type\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)

# Поле структуры: `pub имя: Тип,`
RE_FIELD = re.compile(r"^\s*pub\s+([A-Za-z_][A-Za-z0-9_]*)\s*:", re.M)


def strip_comments(text: str) -> str:
    out = []
    in_str = False
    in_line = False
    in_block = 0
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line:
            if c == "\n":
                in_line = False
                out.append(c)
            else:
                out.append(" ")
            i += 1
            continue
        if in_block:
            if c == "/" and nxt == "*":
                in_block += 1
                out.append("  ")
                i += 2
                continue
            if c == "*" and nxt == "/":
                in_block -= 1
                out.append("  ")
                i += 2
                continue
            out.append("\n" if c == "\n" else " ")
            i += 1
            continue
        if in_str:
            out.append(c)
            if c == "\\":
                out.append(nxt)
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == "/" and nxt == "/":
            in_line = True
            out.append("  ")
            i += 2
            continue
        if c == "/" and nxt == "*":
            in_block = 1
            out.append("  ")
            i += 2
            continue
        if c == '"':
            in_str = True
        out.append(c)
        i += 1
    return "".join(out)


class Module:
    def __init__(self, name: str, path: Path, text: str):
        self.name = name
        self.path = path
        self.text = text
        self.functions = set(RE_FN.findall(text)) | set(RE_FN_ASYNC.findall(text))
        self.types = set(RE_TYPE.findall(text))
        self.consts = set(RE_CONST.findall(text)) | set(RE_TYPE_ALIAS.findall(text))
        self.mods = set(RE_MOD.findall(text))
        self.structs = {}
        # Поля структур: ищем `pub struct Имя { ... }` и вытаскиваем поля.
        for m in re.finditer(
            r"pub(?:\([a-z ]+\))?\s+struct\s+([A-Za-z_][A-Za-z0-9_]*)[^{;]*\{",
            text,
        ):
            name = m.group(1)
            start = m.end()
            depth = 1
            j = start
            while j < len(text) and depth:
                if text[j] == "{":
                    depth += 1
                elif text[j] == "}":
                    depth -= 1
                j += 1
            body = text[start : j - 1]
            fields = set(RE_FIELD.findall(body))
            # Убираем вложенные структуры — их поля не принадлежат внешней.
            self.structs.setdefault(name, set()).update(fields)
        self.fields = set()
        for v in self.structs.values():
            self.fields |= v

    def has(self, item: str) -> bool:
        return item in (
            self.functions | self.types | self.consts | self.mods | self.fields
        )

    def is_fn(self, item: str) -> bool:
        return item in self.functions


def main() -> int:
    roots = [Path(a) for a in sys.argv[1:]] or [Path("rust/src")]
    files = []
    for r in roots:
        if r.is_file():
            files.append(r)
        else:
            files.extend(sorted(r.rglob("*.rs")))

    modules = {}
    for f in files:
        text = strip_comments(f.read_text(encoding="utf-8"))
        modules[f.stem] = Module(f.stem, f, text)

    problems = []

    # 1. mod-объявления в main.rs должны соответствовать файлам.
    for name, mod in modules.items():
        for m in re.finditer(r"^\s*(?:pub\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", mod.text, re.M):
            sub = m.group(1)
            if sub not in modules and not (mod.path.parent / f"{sub}.rs").exists():
                problems.append(f"{mod.path}: mod {sub} — нет файла {sub}.rs")

    # 2. Ссылки crate::модуль::элемент.
    for name, mod in modules.items():
        for m in re.finditer(r"crate::([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)", mod.text):
            target, item = m.group(1), m.group(2)
            if target not in modules:
                problems.append(f"{mod.path}: crate::{target} — нет такого модуля")
                continue
            if not modules[target].has(item):
                problems.append(
                    f"{mod.path}: crate::{target}::{item} — элемент не найден в {target}.rs"
                )

    # 3. Вызовы имя_модуля::функция(...).
    for name, mod in modules.items():
        for m in re.finditer(
            r"\b([a-z_][a-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)\s*\(", mod.text
        ):
            target, item = m.group(1), m.group(2)
            if target not in modules:
                continue  # внешний крейт (std, crate из Cargo.toml) — пропускаем
            if not modules[target].has(item):
                problems.append(
                    f"{mod.path}: {target}::{item}() — элемент не найден в {target}.rs"
                )
            elif not modules[target].is_fn(item):
                problems.append(
                    f"{mod.path}: {target}::{item}() — это не функция"
                )

    # 4. use crate::модуль::{...}
    for name, mod in modules.items():
        for m in re.finditer(
            r"use\s+crate::([A-Za-z_][A-Za-z0-9_]*)::\{([^}]*)\}", mod.text
        ):
            target, items = m.group(1), m.group(2)
            if target not in modules:
                problems.append(f"{mod.path}: use crate::{target} — нет такого модуля")
                continue
            for raw in items.split(","):
                raw = raw.strip()
                if not raw or raw.startswith("self"):
                    continue
                item = raw.split(" as ")[0].strip()
                if not modules[target].has(item):
                    problems.append(
                        f"{mod.path}: use crate::{target}::{item} — элемент не найден"
                    )

    if problems:
        print("НАЙДЕНЫ ПРОБЛЕМЫ:")
        for p in problems:
            print("  " + p)
        return 1
    print(f"Ссылки между модулями в порядке ({len(modules)} модулей)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
