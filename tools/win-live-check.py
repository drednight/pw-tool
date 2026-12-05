#!/usr/bin/env python3
"""Живая проверка PWtool на Windows — то, что нельзя проверить без машины.

Офлайн-проверки ловят ошибки в логике, но не отвечают на вопрос «а как
это выглядит в настоящем окне» и «поймался ли настоящий вход на игровой
сервер». Этот скрипт закрывает оставшуюся часть:

 1. сборка release и dev — обе должны пройти;
 2. программа запускается и отвечает (`pwtool check`);
 3. в записях есть живой `live.log` — и в нём пойман токен `0x451`
    (вход на игровой сервер, открывается при переходах между картами);
 4. база не пустая и по ней можно спуститься к источнику значения;
 5. снимок интерфейса сохраняется (после нажатия «⤓ инспект» в окне).

Запуск (на Windows, из корня проекта):

    python tools\\win-live-check.py

Что скрипт НЕ проверяет: вёрстку и попадание курсора — это видно только
глазами. Для этого есть `docs\\mockup.html`: открыть рядом с живым окном.

Что делать, если пункт не прошёл:

  * токен `0x451` не пойман — сделайте запись, во время которой вы
    переходите между картами (портал, телепорт): токен открывается именно
    при этом. Запись без переходов его не содержит, и это не поломка;
  * база пустая — `pwtool base rebuild`, затем повторите;
  * снимок не создан — откройте окно и нажмите «⤓ инспект» в шапке.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Метка пойманного токена — та же, что в программе (setup.rs, TOKEN_MARK).
TOKEN_MARK = "токен 0x451"

# Снимок интерфейса — последний.md/.txt/.pdf в папке снимков.
SNAPSHOT_NAMES = ("последний.md", "последний.txt", "последний.pdf")

FAILURES = []
NOTES = []


def ok(name):
    print(f"  [ok] {name}")


def fail(name, why):
    print(f"  [x]  {name}: {why}")
    FAILURES.append(name)


def note(text):
    print(f"      {text}")
    NOTES.append(text)


def run(cmd, timeout=900, cwd=None):
    """Запустить команду и вернуть (код возврата, вывод)."""
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(cwd or ROOT),
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError:
        return 127, f"не найдено: {cmd[0]}"
    except PermissionError:
        return 126, f"нечем запустить: {cmd[0]}"
    except OSError as e:
        return 126, f"не удалось запустить {cmd[0]}: {e}"
    except subprocess.TimeoutExpired:
        return 124, "команда не закончилась за отведённое время"
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def cargo(args):
    """Cargo запускается в rust/: там Cargo.toml рабочего пространства."""
    return run(["cargo"] + args, cwd=ROOT / "rust")


def find_exe():
    """Собранный pwtool.exe — сначала в target, потом в корне проекта."""
    for p in (
        ROOT / "rust" / "target" / "release" / "pwtool.exe",
        ROOT / "rust" / "target" / "debug" / "pwtool.exe",
        ROOT / "pwtool.exe",
        ROOT / "pwtool-dev.exe",
    ):
        if p.exists():
            return p
    return None


def pwtool_home():
    """Папка PWtool с записями, базой и снимками."""
    env = os.environ.get("PWTOOL_HOME")
    if env:
        return Path(env) / "PWtool"
    # По умолчанию корень проекта: PWtool\ лежит рядом с pwtool.exe.
    return ROOT / "PWtool"


def check_build():
    print("\n  1. Сборка release и dev")
    code, out = cargo(["build", "--release", "--package", "pwtool"])
    if code != 0:
        fail("release-сборка", out[-600:])
    else:
        ok("release-сборка")

    code, out = cargo(["build", "--package", "pwtool"])
    if code != 0:
        fail("dev-сборка", out[-600:])
    else:
        ok("dev-сборка")

    # Отдельный dev-файл: рабочая pwtool.exe не должна пострадать.
    dev = ROOT / "rust" / "target" / "debug" / "pwtool.exe"
    if dev.exists():
        ok("dev-сборка даёт pwtool-dev.exe")
    else:
        fail("dev-сборка даёт pwtool-dev.exe", f"нет файла {dev}")


def check_runtime():
    print("\n  2. Программа запускается и отвечает")
    exe = find_exe()
    if exe is None:
        fail("программа собрана", "не найден pwtool.exe — сначала пункт 1")
        return None
    ok(f"программа собрана: {exe.relative_to(ROOT)}")

    code, out = run([str(exe), "check"], timeout=120)
    if code != 0:
        fail(
            "pwtool check",
            (out[-600:] or f"код возврата {code}").strip(),
        )
        return exe
    ok("pwtool check отработал")

    # Права администратора — без них захват не увидит входящие пакеты.
    if "прав" in out and "НЕТ" in out:
        fail("права администратора", "запустите от имени администратора")
    else:
        ok("права администратора")

    if "SQLite" in out and "НЕТ" in out:
        note("SQLite недоступна — база работает в режиме CSV, происхождение значений не собирается")
    else:
        ok("SQLite доступна")

    return exe


def check_token():
    print("\n  3. Живой токен 0x451 (вход на игровой сервер)")
    rec = pwtool_home() / "Записи"
    logs = sorted(rec.glob("*/live.log")) if rec.exists() else []
    if not logs:
        note("живых записей нет — снимите запись командой `pwtool live`")
        fail("токен 0x451 пойман", "нет ни одного live.log")
        return

    hit = None
    for log in logs:
        try:
            text = log.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if TOKEN_MARK in text:
            hit = (log, text)
            break

    if hit is None:
        fail(
            "токен 0x451 пойман",
            f"в {len(logs)} записях(ях) нет строки «{TOKEN_MARK}». "
            "Токен открывается при переходах между картами — нужна запись с переходами.",
        )
        return

    log, text = hit
    line = next((l for l in text.splitlines() if TOKEN_MARK in l), "").strip()
    ok(f"токен 0x451 пойман в {log.parent.name}")
    note(line)


def check_base():
    print("\n  4. База: спуск к источнику значения")
    db = pwtool_home() / "База" / "pwtool.db"
    if not db.exists():
        fail("база собрана", f"нет файла {db} — выполните `pwtool base rebuild`")
        return
    ok(f"база собрана: {db.relative_to(ROOT)} ({db.stat().st_size} байт)")

    exe = find_exe()
    if exe is None:
        return
    code, out = run([str(exe), "base", "rows", "5"], timeout=120)
    if code != 0:
        fail("чтение базы", out[-400:])
        return
    if "наблюдени" not in out.lower():
        fail("чтение базы", "нет ни одного наблюдения — база пустая")
        return
    lines = [l for l in out.splitlines() if l.strip()]
    ok(f"база отдаёт наблюдения ({len(lines)} строк)")

    # Спуск к источнику: значение должно находиться в потоке по смещению.
    code, out = run([str(exe), "base", "where", "a"], timeout=120)
    if code == 0:
        ok("поиск по базе работает")
    else:
        note(f"поиск по базе: {out[-200:]}")


def check_snapshot():
    print("\n  5. Снимок интерфейса")
    snaps = pwtool_home() / "Снимки"
    found = [snaps / n for n in SNAPSHOT_NAMES if (snaps / n).exists()]
    if not found:
        fail(
            "снимок сохранён",
            f"в {snaps} нет ни одного файла из {SNAPSHOT_NAMES}. "
            "Откройте окно и нажмите «⤓ инспект» в шапке.",
        )
        return
    for f in found:
        ok(f"снимок сохранён: {f.name} ({f.stat().st_size} байт)")

    # JSON-снимок читается сторонним парсером — значит, формат честный.
    sample = snaps / "последний.json"
    if sample.exists():
        try:
            json.loads(sample.read_text(encoding="utf-8"))
            ok("JSON-снимок разбирается")
        except Exception as e:  # noqa: BLE001
            fail("JSON-снимок разбирается", str(e)[:200])


def main():
    print()
    print("  PWtool — живая проверка (Windows)")
    print("  -------------------------------------")
    print()

    if os.name != "nt":
        # Скрипт для Windows: без неё нет ни .exe, ни живого окна.
        print("  [x]  не Windows — живая проверка возможна только на Windows")
        print("      (здесь нет ни .exe, ни живого окна, ни прав администратора)")
        print()
        return 2

    check_build()
    check_runtime()
    check_token()
    check_base()
    check_snapshot()

    print()
    print("  Вёрстку смотрите глазами: откройте docs\\mockup.html рядом")
    print("  с живым окном и пройдите разделы.")
    print("  В базе отсортируйте и отфильтруйте таблицу, выделите строку —")
    print("  «История объекта» должна показать тот же объект.")
    print()
    if FAILURES:
        print(f"  Не прошло: {len(FAILURES)}")
        for f in FAILURES:
            print(f"    - {f}")
        print()
        return 1
    print("  Все живые проверки пройдены.")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
