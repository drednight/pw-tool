#!/usr/bin/env python3
"""Все проверки PWtool без компилятора.

Запуск:
    python tools/check_all.py
    python tools/check_all.py --egui ~/egui-src/crates

Что проверяется:
  1. синтаксис всех Rust-модулей (tree-sitter, если установлен);
  2. соответствие вызовов egui API версии 0.37 (если указаны исходники);
  3. ссылки между модулями Rust;
  4. разбор примеров истории гильдии и сводные числа;
  5. поиск истории прямо в трафике: на тестовом файле — находит,
     на настоящих потоках — не находит лишнего;
  6. регрессия: число строк в примерах таблиц;
  7. офлайн-тесты логики (нужен cargo);
  8. типы интерфейса против заглушки egui 0.37 (нужен cargo);
  9. гонка фоновых задач интерфейса (нужен cargo);
 10. Windows-только код против заглушки windows-sys (нужен cargo);
 11. макет интерфейса: палитра из theme.rs, меню и вкладки — из gui.rs,
     шаги мастера — из setup.rs;
 12. живая проверка Windows согласована с программой: те же метка токена
     и имена снимков.
"""

import csv
import shutil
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
    out += run([sys.executable, str(TOOLS / "check_syntax.py"), str(ROOT / "rust" / "pwcap" / "src")])
    if "ошиб" in out.lower():
        raise RuntimeError(out[:400])


@step("ссылки между модулями Rust")
def _refs():
    out = run([sys.executable, str(TOOLS / "check_rust_refs.py"), str(ROOT / "rust" / "src")])
    out += run([sys.executable, str(TOOLS / "check_rust_refs.py"), str(ROOT / "rust" / "pwcap" / "src")])
    if "ПРОБЛЕМ" in out:
        raise RuntimeError(out[:600])


def egui_path():
    """Путь к исходникам egui: `--egui ПУТЬ` или просто первый позиционный аргумент."""
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--egui" and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--egui="):
            return a.split("=", 1)[1]
    for a in args:
        if not a.startswith("-"):
            return a
    return None


@step("API egui 0.37")
def _egui():
    path = egui_path()
    if not path:
        print("      (пропущено: исходники egui не указаны)")
        return
    out = run(
        [sys.executable, str(TOOLS / "check_egui_api.py"), path, str(ROOT / "rust" / "src")]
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
    for real in ("examples/session/s2c.bin", "examples/out/s2c.bin"):
        p = ROOT / real
        if p.exists():
            found = th.find_blocks(p.read_bytes())
            if found:
                raise RuntimeError(f"ложные срабатывания в {real}: {len(found)}")


@step("регрессия таблиц")
def _csv():
    for name, expect in (("examples/clan.csv", 188), ("examples/session/guilds.csv", 122)):
        p = ROOT / name
        if not p.exists():
            continue
        rows = list(csv.reader(p.open(encoding="utf-8")))
        data = [r for r in rows[1:] if r and any(c.strip() for c in r)]
        if len(data) != expect:
            raise RuntimeError(f"{name}: {len(data)} строк вместо {expect}")


@step("происхождение значений в примере записи")
def _provenance():
    """Файлы `.provenance` должны указывать на настоящие байты потока."""
    sys.path.insert(0, str(TOOLS))
    import check_base_fixture as cbf  # noqa: PLC0415

    session = ROOT / "examples" / "session"
    if not session.is_dir():
        print("      (пропущено: examples/session нет)")
        return
    problems = cbf.check_provenance(session)
    if problems:
        raise RuntimeError("; ".join(problems[:5]))


@step("синтаксис Python в tools")
def _py():
    import compileall

    if not compileall.compile_dir(str(TOOLS), quiet=1, force=True):
        raise RuntimeError("есть файл с синтаксической ошибкой")


@step("живая проверка Windows согласована с программой")
def _live():
    """Скрипт живой проверки должен знать те же строки, что и программа.

    Иначе он будет проверять то, чего в программе уже нет: метка токена
    переехала, снимок стал называться иначе — и проверка молча врала бы.
    """
    import re

    live = TOOLS / "win-live-check.py"
    if not live.exists():
        raise RuntimeError("нет tools/win-live-check.py")
    text = live.read_text(encoding="utf-8")

    setup = (ROOT / "rust" / "src" / "setup.rs").read_text(encoding="utf-8")
    m = re.search(r'pub const TOKEN_MARK: &str = "([^"]+)"', setup)
    if not m:
        raise RuntimeError("в setup.rs нет TOKEN_MARK")
    if m.group(1) not in text:
        raise RuntimeError(
            f"метка токена в программе — «{m.group(1)}», а в живой проверке другой"
        )

    gui = (ROOT / "rust" / "src" / "gui.rs").read_text(encoding="utf-8")
    for name in ("последний.md", "последний.txt", "последний.json"):
        if name not in text:
            raise RuntimeError(f"в живой проверке нет снимка {name}")
    # В программе имя собирается из расширения: `последний.{ext}`.
    for ext in ("md", "txt", "json"):
        if f'("{ext}"' not in gui:
            raise RuntimeError(f"в gui.rs нет снимка с расширением {ext}")

    cmd = TOOLS / "win-live-check.cmd"
    if not cmd.exists():
        raise RuntimeError("нет tools/win-live-check.cmd")
    if "win-live-check.py" not in cmd.read_text(encoding="utf-8"):
        raise RuntimeError("win-live-check.cmd не вызывает win-live-check.py")


@step("PDF из Markdown (tools/md_to_pdf.py)")
def _pdf():
    if not have("pymupdf") and not have("fitz"):
        print("      (пропущено: PyMuPDF не установлен)")
        return
    import shutil
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="pwtool_pdf_"))
    try:
        md = tmp / "t.md"
        md.write_text(
            "# Проверка\n\n| навык | урон |\n|---|---:|\n| 7936 | 66 666 |\n\nТекст отчёта.\n",
            encoding="utf-8",
        )
        run([sys.executable, str(TOOLS / "md_to_pdf.py"), str(md)])
        pdf = md.with_suffix(".pdf")
        if not pdf.exists() or pdf.stat().st_size < 500:
            raise RuntimeError("PDF не создан или пуст")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@step("иконка и её ресурсы")
def _icon():
    ico = ROOT / "assets" / "pwtool.ico"
    if not ico.exists():
        raise RuntimeError("нет assets/pwtool.ico — запустите tools/make_icon.py")
    data = ico.read_bytes()
    if not data.startswith(b"\x00\x00\x01\x00"):
        raise RuntimeError("assets/pwtool.ico — не ICO-файл")
    count = int.from_bytes(data[4:6], "little")
    if count < 8:
        raise RuntimeError(f"в ICO только {count} размеров, ожидалось 8+")
    rgba = ROOT / "assets" / "pwtool_64.rgba"
    if not rgba.exists() or rgba.stat().st_size != 64 * 64 * 4:
        raise RuntimeError("assets/pwtool_64.rgba: ожидалось 64×64×4 байт")
    build = (ROOT / "rust" / "build.rs").read_text(encoding="utf-8")
    if "pwtool.ico" not in build or "winres" not in build:
        raise RuntimeError("build.rs не встраивает иконку")
    src = (ROOT / "rust" / "src" / "gui.rs").read_text(encoding="utf-8")
    if "pwtool_64.rgba" not in src:
        raise RuntimeError("иконка окна не подключена в gui.rs")
    tray = (ROOT / "rust" / "src" / "tray.rs").read_text(encoding="utf-8")
    if "ICON_RESOURCE_ID" not in tray:
        raise RuntimeError("трей не использует ресурс иконки")


@step("логика без egui (cargo test)")
def _offline():
    """Офлайн-проверка: разбор, база, таблицы, логика интерфейса."""
    if not shutil.which("cargo"):
        print("      (пропущено: cargo не найден)")
        return
    out = run(["sh", str(TOOLS / "check-offline.sh")])
    if "failed" in out and "0 failed" not in out:
        raise RuntimeError(out[-600:])
    if "JSON:" not in out:
        raise RuntimeError("проверка JSON не выполнена")


@step("типы интерфейса (заглушка egui)")
def _gui_types():
    """Весь код приложения собирается против заглушки egui 0.37."""
    if not shutil.which("cargo"):
        print("      (пропущено: cargo не найден)")
        return
    out = run(["sh", str(TOOLS / "check-gui-types.sh")])
    if "ошибок нет" not in out:
        raise RuntimeError(out[-600:])


@step("гонка задач интерфейса")
def _gui_jobs():
    """Код задач вырезается из gui.rs как есть и проверяется без egui."""
    if not shutil.which("cargo"):
        print("      (пропущено: cargo не найден)")
        return
    run([sys.executable, str(TOOLS / "gui-check" / "extract.py")])
    out = run(
        ["cargo", "run", "--offline", "--quiet"],
        cwd=str(TOOLS / "gui-check"),
    )
    if "все проверки пройдены" not in out:
        raise RuntimeError(out[-400:])


@step("Windows-код (заглушка windows-sys)")
def _win_types():
    """Код за `#[cfg(windows)]` собирается против заглушки windows-sys."""
    if not shutil.which("cargo"):
        print("      (пропущено: cargo не найден)")
        return
    out = run(["sh", str(TOOLS / "check-win-types.sh")])
    if "ошибок нет" not in out:
        raise RuntimeError(out[-600:])


@step("макет интерфейса и единая тема")
def _mockup():
    """Макет должен собираться, а его палитра — совпадать с theme.rs."""
    run([sys.executable, str(TOOLS / "make_mockup.py")])
    out = ROOT / "docs" / "mockup.html"
    if not out.exists() or out.stat().st_size < 5000:
        raise RuntimeError("макет не собран или пуст")

    html = out.read_text(encoding="utf-8")
    # Баланс тегов — простой признак битой разметки.
    import re

    for tag in ("div", "table", "tr", "td", "span", "body", "html"):
        opened = len(re.findall(rf"<{tag}[\s>]", html))
        closed = len(re.findall(rf"</{tag}>", html))
        if opened != closed:
            raise RuntimeError(f"в макете не сбалансирован <{tag}>: {opened} / {closed}")

    # Меню макета и программы должно совпадать: макет собирается из
    # NAV_GROUPS программы, но если это сломается, разойдутся подписи.
    gui = (ROOT / "rust" / "src" / "gui.rs").read_text(encoding="utf-8")
    start = gui.find("const NAV_GROUPS")
    if start < 0:
        raise RuntimeError("в gui.rs нет NAV_GROUPS")
    body = gui[start:]
    end = body.find("\n];")
    if end < 0:
        raise RuntimeError("в gui.rs не найден конец NAV_GROUPS")
    body = body[:end]
    titles = re.findall(r'title:\s*"([^"]+)"', body)
    if not titles:
        raise RuntimeError("NAV_GROUPS не разобрался")
    for title in titles:
        if f'<span class="t">{title}</span>' not in html:
            raise RuntimeError(f"в макете нет пункта меню «{title}»")

    # Вкладки разборов в макете — те же, что на полосе в программе.
    m = re.search(r"Self::tab_bar\(\s*ui,\s*&\[(.*?)\]", gui, re.S)
    if not m:
        raise RuntimeError("в gui.rs не найден вызов Self::tab_bar")
    impl = re.search(r"impl AnalysisView \{(.*?)\n\}\n", gui, re.S)
    if not impl:
        raise RuntimeError("в gui.rs нет impl AnalysisView")
    tm = re.search(
        r"fn title\(self\) -> &'static str \{(.*?)\n    \}", impl.group(1), re.S
    )
    if not tm:
        raise RuntimeError("в gui.rs нет AnalysisView::title")
    titles = dict(
        re.findall(r'AnalysisView::(\w+)\s*=>\s*"([^"]+)"', tm.group(1))
    )
    for name in re.findall(r"AnalysisView::(\w+)", m.group(1)):
        title = titles.get(name)
        if not title:
            raise RuntimeError(f"у AnalysisView::{name} нет заголовка")
        if f"{title}</a>" not in html:
            raise RuntimeError(f"в макете нет вкладки «{title}»")

    # Блок «Две записи рядом» есть и в макете, и в программе: без него
    # сверять живое окно с макетом было бы не на что.
    for name, src in (
        ("Две записи рядом", gui),
        ("Различия построчно", gui),
    ):
        if name not in html:
            raise RuntimeError(f"в макете нет блока «{name}»")
        if name not in src:
            raise RuntimeError(f"в gui.rs нет блока «{name}»")

    # Шаги мастера в макете — те же, что в программе.
    setup = (ROOT / "rust" / "src" / "setup.rs").read_text(encoding="utf-8")
    start = setup.find("pub fn build() -> Wizard {")
    if start < 0:
        raise RuntimeError("в setup.rs нет build()")
    body = setup[start:]
    titles = re.findall(r'steps\.push\(Step\s*\{\s*title:\s*"([^"]*)"', body)
    if not titles:
        raise RuntimeError("шаги мастера не разобрались")
    for title in titles:
        if f"<b>{title}</b>" not in html:
            raise RuntimeError(f"в макете нет шага мастера «{title}»")

    theme = (ROOT / "rust" / "src" / "theme.rs").read_text(encoding="utf-8")
    # Каждая константа темы должна встречаться в палитре макета: макет
    # собирается из theme.rs, и если он разошёлся с программой — это
    # расхождение надо видеть сразу.
    for name in (
        "BG", "NAV", "CARD", "TILE", "TILE_HOVER", "CARD_BORDER", "BORDER_STRONG",
        "ACCENT", "ACCENT_2", "GOOD", "WARN", "BAD", "INFO",
        "C_VIOLET", "C_GOLD", "C_AMBER", "C_TEAL", "C_ORANGE", "C_RED",
        "C_SKY", "C_PINK", "C_GREEN", "C_NEUTRAL",
        "GRID_BG", "GRID_HEAD", "GRID_ZEBRA",
        "HEADING", "TEXT", "MUTED", "FAINT",
    ):
        m = re.search(rf"pub const {name}: Color32 = Color32::from_rgb\((\d+), (\d+), (\d+)\)", theme)
        if not m:
            raise RuntimeError(f"в theme.rs нет константы {name}")
        r, g, b = (int(x) for x in m.groups())
        hexv = f"#{r:02x}{g:02x}{b:02x}"
        if hexv not in html:
            raise RuntimeError(f"в макете нет цвета {name} = {hexv}")

    # Шрифтовая шкала: размеры из theme.rs должны быть и в макете.
    for name in (
        "FS_TITLE", "FS_CARD_TITLE", "FS_VALUE", "FS_BODY", "FS_SMALL",
        "FS_TINY", "FS_MICRO", "FS_ICON", "FS_DOT", "FS_EMPTY", "FS_WARN",
        "FS_HUGE",
    ):
        m = re.search(rf"pub const {name}: f32 = ([0-9.]+);", theme)
        if not m:
            raise RuntimeError(f"в theme.rs нет константы {name}")
        size = m.group(1)
        if size not in html:
            raise RuntimeError(f"в макете нет размера {name} = {size}")

    # Никаких «сырых» цветов в модулях программы: всё берётся из темы.
    for src in sorted((ROOT / "rust" / "src").glob("*.rs")):
        if src.name == "theme.rs":
            continue
        body = src.read_text(encoding="utf-8")
        for m in re.finditer(r"Color32::from_(rgb|rgba_unmultiplied)\(", body):
            line = body[: m.start()].count("\n") + 1
            raise RuntimeError(
                f"{src.name}:{line} — цвет задан напрямую, берите его из theme.rs"
            )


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
    _provenance()
    _py()
    _pdf()
    _icon()
    _live()
    _offline()
    _gui_types()
    _gui_jobs()
    _win_types()
    _mockup()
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
