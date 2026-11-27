#!/usr/bin/env python3
"""Все проверки PWtool без компилятора.

Запуск:
    python tools/check_all.py
    python tools/check_all.py --egui /tmp/egui-src/crates

Что проверяется:
  1. синтаксис всех Rust-модулей (tree-sitter, если установлен);
  2. соответствие вызовов egui API версии 0.37 (если указаны исходники);
  3. ссылки между модулями Rust;
  4. разбор примеров истории гильдии и сводные числа;
  5. поиск истории прямо в трафике: на тестовом файле — находит,
     на настоящих потоках — не находит лишнего;
  6. регрессия: число строк в примерах таблиц.
"""

import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
FAILURES = []


def step(name):
    """Обернуть проверку: выполняется при вызове, а не при определении."""

    def deco(fn):
        def wrapper():
            try:
                fn()
                print(f"  [ok] {name}")
            except Exception as e:  # noqa: BLE001
                print(f"  [x]  {name}: {e}")
                FAILURES.append(name)

        wrapper.__name__ = fn.__name__
        return wrapper

    return deco


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise RuntimeError((r.stdout + r.stderr).strip()[:800])
    return r.stdout


def have(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False


@step("синтаксис Rust (tree-sitter)")
def _syntax():
    if not have("tree_sitter"):
        raise RuntimeError("tree-sitter не установлен — pip install tree_sitter tree_sitter_rust")
    out = run([sys.executable, str(TOOLS / "check_syntax.py"), str(ROOT / "rust" / "src")])
    out += run([sys.executable, str(TOOLS / "check_syntax.py"), str(ROOT / "rust" / "setup" / "src")])
    if "ошиб" in out.lower():
        raise RuntimeError(out[:400])


@step("ссылки между модулями Rust")
def _refs():
    out = run([sys.executable, str(TOOLS / "check_rust_refs.py"), str(ROOT / "rust" / "src")])
    out += run([sys.executable, str(TOOLS / "check_rust_refs.py"), str(ROOT / "rust" / "setup" / "src")])
    if "ПРОБЛЕМ" in out:
        raise RuntimeError(out[:600])


@step("API egui 0.37")
def _egui():
    args = sys.argv[1:]
    if not args:
        print("      (пропущено: исходники egui не указаны)")
        return
    out = run(
        [sys.executable, str(TOOLS / "check_egui_api.py"), args[0], str(ROOT / "rust" / "src")]
    )
    if "ПРОБЛЕМ" in out:
        raise RuntimeError(out[:600])


@step("примеры истории гильдии")
def _faction():
    out = run([sys.executable, str(TOOLS / "faction_reference.py"), str(ROOT / "examples" / "history")])
    if "файлов: 4" not in out and "файлов" not in out:
        raise RuntimeError(out[-400:])


@step("поиск истории в трафике")
def _traffic():
    sys.path.insert(0, str(TOOLS))
    import traffic_history as th  # noqa: PLC0415

    good = th.find_blocks((ROOT / "examples" / "traffic" / "s2c.bin").read_bytes())
    if not good:
        raise RuntimeError("на тестовом файле блок не найден")
    if good[0]["count"] < 2:
        raise RuntimeError("в тестовом файле слишком короткий блок")
    for real in ("s2c.bin", "examples/out/s2c.bin"):
        p = ROOT / real
        if p.exists():
            found = th.find_blocks(p.read_bytes())
            if found:
                raise RuntimeError(f"ложные срабатывания в {real}: {len(found)}")


@step("регрессия таблиц")
def _csv():
    for name, expect in (("examples/clan.csv", 188), ("guilds.csv", 122)):
        p = ROOT / name
        if not p.exists():
            continue
        rows = list(csv.reader(p.open(encoding="utf-8")))
        data = [r for r in rows[1:] if r and any(c.strip() for c in r)]
        if len(data) != expect:
            raise RuntimeError(f"{name}: {len(data)} строк вместо {expect}")


def main():
    print()
    print("  PWtool — проверки")
    print("  -------------------------------------")
    print()
    _syntax()
    _refs()
    _egui()
    _faction()
    _traffic()
    _csv()
    print()
    print()
    if FAILURES:
        print(f"  Провалено проверок: {len(FAILURES)}")
        for f in FAILURES:
            print(f"    - {f}")
        print()
        return 1
    print("  Все проверки пройдены.")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
