#!/usr/bin/env python3
"""Собирает макет интерфейса PWtool (docs/mockup.html) на реальных данных.

Данные берутся из examples/history (история гильдии) и из examples/session/s2c.bin
репозитория (разбор боя). Макет — визуальный образец того, как выглядят
новые шаги в egui-интерфейсе PWtool.
"""
import csv
import glob
import os
import re
from pathlib import Path
import struct
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import traffic_history as th  # noqa: E402
import faction_reference as fr  # noqa: E402

DAMAGE_MARKER = bytes.fromhex("2219188e00")


def damage_stats(path):
    data = open(path, "rb").read()
    hits = []
    i = 0
    while True:
        k = data.find(DAMAGE_MARKER, i)
        if k < 0:
            break
        if k + 27 <= len(data):
            target, skill, dmg = struct.unpack_from("<III", data, k + 5)
            hits.append((skill, target, dmg))
        i = k + 1
    skills = {}
    for skill, target, dmg in hits:
        s = skills.setdefault(skill, dict(hits=0, total=0, mn=None, mx=0, targets=set()))
        s["hits"] += 1
        s["total"] += dmg
        s["mn"] = dmg if s["mn"] is None else min(s["mn"], dmg)
        s["mx"] = max(s["mx"], dmg)
        s["targets"].add(target)
    out = sorted(skills.items(), key=lambda kv: -kv[1]["total"])
    total = sum(h[2] for h in hits)
    return out, total, len(hits)


def fmt(n):
    return f"{n:,}".replace(",", " ")


# Палитра берётся из theme.rs — иначе макет и программа разъедутся.
def _theme_colors() -> str:
    import re

    theme = (Path(ROOT) / "rust" / "src" / "theme.rs").read_text(encoding="utf-8")
    out = {}
    for name in (
        "BG", "NAV", "CARD", "TILE", "TILE_HOVER", "CARD_BORDER", "BORDER_STRONG",
        "ACCENT", "ACCENT_2", "GOOD", "WARN", "BAD", "INFO",
        "C_VIOLET", "C_GOLD", "C_AMBER", "C_TEAL", "C_ORANGE", "C_RED",
        "C_SKY", "C_PINK", "C_GREEN", "C_NEUTRAL",
        "HEADING", "TEXT", "MUTED", "FAINT",
    ):
        m = re.search(
            rf"pub const {name}: Color32 = Color32::from_rgb\((\d+), (\d+), (\d+)\)",
            theme,
        )
        if not m:
            raise RuntimeError(f"в theme.rs нет константы {name}")
        r, g, b = (int(x) for x in m.groups())
        out[name] = f"#{r:02x}{g:02x}{b:02x}"
    # Цвета таблиц заданы с прозрачностью — берём их RGB-часть.
    for name in ("GRID_BG", "GRID_HEAD", "GRID_ZEBRA"):
        m = re.search(
            rf"pub const {name}: Color32 = Color32::from_rgb\((\d+), (\d+), (\d+)\)",
            theme,
        )
        if not m:
            raise RuntimeError(f"в theme.rs нет константы {name}")
        r, g, b = (int(x) for x in m.groups())
        out[name] = f"#{r:02x}{g:02x}{b:02x}"
    m = re.search(
        r"pub const GRID_SELECTED: Color32 = Color32::from_rgba_unmultiplied_const\((\d+), (\d+), (\d+), \d+\)",
        theme,
    )
    if not m:
        raise RuntimeError("в theme.rs нет константы GRID_SELECTED")
    r, g, b = (int(x) for x in m.groups())
    out["GRID_SELECTED"] = f"rgba({r}, {g}, {b}, 0.35)"
    return out


def _theme_fonts() -> dict:
    """Шрифтовая шкала из theme.rs — чтобы макет и программа совпадали."""
    import re

    theme = (Path(ROOT) / "rust" / "src" / "theme.rs").read_text(encoding="utf-8")
    out = {}
    for name in (
        "FS_TITLE", "FS_CARD_TITLE", "FS_VALUE", "FS_BODY", "FS_SMALL",
        "FS_TINY", "FS_MICRO", "FS_ICON", "FS_DOT", "FS_EMPTY", "FS_WARN",
        "FS_HUGE",
    ):
        m = re.search(rf"pub const {name}: f32 = ([0-9.]+);", theme)
        if not m:
            raise RuntimeError(f"в theme.rs нет константы {name}")
        out[name] = m.group(1)
    return out


FONTS = _theme_fonts()

COLORS = _theme_colors()


def _nav_groups() -> list:
    """Разделы меню — из самого rust/src/gui.rs.

    Макет и программа рисуют одно и то же меню. Если список разделов
    держать в двух местах, они разъедутся: в макете уже не было «Базы»,
    а в программе она есть. Поэтому список читается оттуда, где он
    по-настоящему используется, и служит проверкой расхождения.
    """
    gui = (Path(ROOT) / "rust" / "src" / "gui.rs").read_text(encoding="utf-8")
    start = gui.find("const NAV_GROUPS")
    if start < 0:
        raise RuntimeError("в gui.rs нет NAV_GROUPS")
    body = gui[start:]
    # Обрезаем по концу самого массива: дальше в файле есть другие
    # скобки с кавычками, и они не имеют отношения к меню.
    end = body.find("\n];")
    if end < 0:
        raise RuntimeError("в gui.rs не найден конец NAV_GROUPS")
    body = body[:end]
    groups = []
    # Группы: ("ЗАГОЛОВОК", &[ NavItem { ... } ... ])
    for gm in re.finditer(r'\(\s*"([^"]+)",\s*&\[(.*?)\n\s*\]\s*,?\s*\)', body, re.S):
        cap, items_src = gm.group(1), gm.group(2)
        items = []
        for im in re.finditer(
            r"NavItem\s*\{(.*?)\n\s*\}", items_src, re.S
        ):
            fields = im.group(1)

            def field(name):
                m = re.search(rf"{name}:\s*\"([^\"]*)\"", fields)
                return m.group(1) if m else ""

            m = re.search(r"tab:\s*Tab::(\w+)", fields)
            if not m:
                raise RuntimeError("у пункта меню нет tab")
            m = re.search(r"color:\s*(\w+)", fields)
            if not m:
                raise RuntimeError("у пункта меню нет color")
            items.append(
                {
                    "icon": field("icon"),
                    "title": field("title"),
                    "hint": field("hint"),
                    "tab": m.group(1),
                    "color": m.group(1),
                }
            )
        if not items:
            raise RuntimeError(f"в группе меню {cap} нет пунктов")
        groups.append((cap, items))
    if not groups:
        raise RuntimeError("NAV_GROUPS не разобрался")
    return groups


def _rust_str(literal: str) -> str:
    """Строка Rust -> текст: убрать кавычки и склейку переносов."""
    body = literal[1:-1]
    body = body.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')
    # Rust склеивает строки обратной косой чертой: `"раз \
    #  две строки"`.
    body = re.sub(r"\\\s*\n\s*", "", body)
    return body


def _wizard_steps() -> list:
    """Шаги мастера — из rust/src/setup.rs.

    Список шагов мастера менялся (добавлен шаг про переходы между
    картами), а макет показывал старый. Как и меню, шаги берём из
    программы.
    """
    setup = (Path(ROOT) / "rust" / "src" / "setup.rs").read_text(encoding="utf-8")
    start = setup.find("pub fn build() -> Wizard {")
    if start < 0:
        raise RuntimeError("в setup.rs нет build()")
    body = setup[start:]
    steps = []
    for m in re.finditer(
        r'steps\.push\(Step\s*\{\s*title:\s*("(?:[^"\\]|\\.)*")\.into\(\),\s*'
        r'(?:action:\s*("(?:[^"\\]|\\.)*")\.into\(\),|action,)',
        body,
    ):
        title = _rust_str(m.group(1))
        if m.group(2):
            action = _rust_str(m.group(2))
        else:
            # Действие вычисляется: показываем общее пояснение.
            action = "см. раздел «Захват»"
        steps.append((title, action))
    if not steps:
        raise RuntimeError("шаги мастера не разобрались")
    # Каждый шаг в программе должен попасть в макет: иначе макет молча
    # показывает меньше шагов, чем их на самом деле.
    total = len(re.findall(r"steps\.push\(Step", body))
    if len(steps) != total:
        raise RuntimeError(
            f"в макете {len(steps)} шагов мастера, а в программе {total}"
        )
    return steps


def _wizard_html() -> str:
    """Полоска шагов мастера в макете — по setup.rs."""
    out = []
    for title, action in _wizard_steps():
        out.append(
            f'<div class="stp"><span class="no">\u25cb</span><span class="tx">'
            f"<b>{esc(title)}</b><em>{esc(action)}</em></span></div>"
        )
    return "\n          ".join(out)


def _analysis_tabs() -> list:
    """Вкладки разборов — из rust/src/gui.rs (AnalysisView::title/icon).

    Порядок и подписи берутся из программы, чтобы макет не мог разойтись
    с ней: раньше список был написан руками и однажды потерял пункт.
    """
    gui = (Path(ROOT) / "rust" / "src" / "gui.rs").read_text(encoding="utf-8")
    # Только блок `impl AnalysisView`: такие же match-ы есть и в других
    # местах файла (например, имя функции раздела).
    m = re.search(r"impl AnalysisView \{(.*?)\n\}\n", gui, re.S)
    if not m:
        raise RuntimeError("в gui.rs нет impl AnalysisView")
    impl = m.group(1)

    def _match_arms(fn: str) -> dict:
        mm = re.search(rf"fn {fn}\(self\) -> &'static str \{{(.*?)\n    \}}", impl, re.S)
        if not mm:
            raise RuntimeError(f"в gui.rs нет AnalysisView::{fn}")
        return {
            a.group(1): a.group(2)
            for a in re.finditer(r'AnalysisView::(\w+)\s*=>\s*"([^"]+)"', mm.group(1))
        }

    titles = _match_arms("title")
    icons = _match_arms("icon")
    if not titles or set(titles) != set(icons):
        raise RuntimeError("списки AnalysisView::title и ::icon разошлись")
    # Порядок вкладок — из вызова Self::tab_bar: именно он решает, в каком
    # порядке вкладки видны в программе (в enum они идут иначе).
    m = re.search(r"Self::tab_bar\(\s*ui,\s*&\[(.*?)\]", gui, re.S)
    if not m:
        raise RuntimeError("в gui.rs не найден вызов Self::tab_bar")
    order = re.findall(r"AnalysisView::(\w+)", m.group(1))
    if not order:
        raise RuntimeError("в вызове tab_bar нет вкладок")
    out = []
    for name in order:
        if name not in titles:
            raise RuntimeError(f"у AnalysisView::{name} нет заголовка")
        out.append((icons[name], titles[name]))
    # Все варианты enum должны быть на полосе: забытый — это вкладка,
    # до которой нельзя дойти.
    m = re.search(r"enum AnalysisView \{(.*?)\n\}", gui, re.S)
    if not m:
        raise RuntimeError("в gui.rs нет enum AnalysisView")
    variants = re.findall(r"^\s{4}(\w+),", m.group(1), re.M)
    missing = [v for v in variants if v not in order]
    if missing:
        raise RuntimeError("вкладки не на полосе: " + ", ".join(missing))
    return out


def _tabs_html() -> str:
    """Полоска вкладок разборов в макете — по AnalysisView программы."""
    out = []
    for i, (icon, title) in enumerate(_analysis_tabs()):
        cls = "on" if i == 0 else ""
        out.append(f'<a class="{cls}">{esc(icon)} {esc(title)}</a>')
    return "\n        ".join(out)


def _nav_html() -> str:
    """Левое меню макета — по NAV_GROUPS программы."""
    # Цвет пункта в программе задан константой темы: в макете это
    # соответствующая переменная CSS.
    color_var = {
        "ACCENT": "var(--accent)",
        "ACCENT_2": "var(--accent2)",
        "INFO": "var(--info)",
        "MUTED": "var(--muted)",
        "GOOD": "var(--good)",
        "WARN": "var(--warn)",
        "BAD": "var(--bad)",
    }
    out = []
    for i, (cap, items) in enumerate(_nav_groups()):
        if i:
            out.append('<div class="sep"></div>')
        out.append(f'<div class="cap">{esc(cap)}</div>')
        for it in items:
            active = "on" if it["tab"] == "Analysis" else ""
            col = color_var.get(it["color"], "var(--accent)")
            out.append(
                f'<a class="{active}"><span class="ic" style="color:{col}">'
                f'{esc(it["icon"])}</span><span class="tx">'
                f'<span class="t">{esc(it["title"])}</span>'
                f'<span class="h">{esc(it["hint"])}</span></span></a>'
            )
    return "\n      ".join(out)


def _css() -> str:
    """Подставить палитру из theme.rs в стили макета."""
    out = CSS
    for name, value in COLORS.items():
        out = out.replace(f"@@{name}@@", value)
    for name, value in FONTS.items():
        out = out.replace(f"@@{name}@@", value)
    if "@@" in out:
        raise RuntimeError("в макете осталась незаполненная подстановка палитры")
    if re.search(r"%\([A-Z_0-9]+\)s", out):
        raise RuntimeError("в макете осталась старая форма подстановки %(NAME)s")
    return out

CSS = """
/* Палитра — та же, что в rust/src/theme.rs */
:root{
  --bg:@@BG@@; --nav:@@NAV@@; --card:@@CARD@@;
  --tile:@@TILE@@; --tile-hover:@@TILE_HOVER@@;
  --border:@@CARD_BORDER@@; --border-strong:@@BORDER_STRONG@@;
  --accent:@@ACCENT@@; --accent2:@@ACCENT_2@@;
  --good:@@GOOD@@; --warn:@@WARN@@; --bad:@@BAD@@;
  --info:@@INFO@@;
  --c-violet:@@C_VIOLET@@; --c-gold:@@C_GOLD@@;
  --c-amber:@@C_AMBER@@; --c-teal:@@C_TEAL@@;
  --c-orange:@@C_ORANGE@@; --c-red:@@C_RED@@;
  --c-sky:@@C_SKY@@; --c-pink:@@C_PINK@@;
  --c-green:@@C_GREEN@@; --c-neutral:@@C_NEUTRAL@@;
  --grid-bg:@@GRID_BG@@; --head:@@GRID_HEAD@@;
  --zebra:@@GRID_ZEBRA@@; --hover:@@TILE_HOVER@@;
  --sel:@@GRID_SELECTED@@;
  --heading:@@HEADING@@; --text:@@TEXT@@;
  --muted:@@MUTED@@; --faint:@@FAINT@@;
  --r-card:12px; --r-ctrl:7px;
  --fs-title:@@FS_TITLE@@px; --fs-card:@@FS_CARD_TITLE@@px;
  --fs-value:@@FS_VALUE@@px; --fs-body:@@FS_BODY@@px;
  --fs-small:@@FS_SMALL@@px; --fs-tiny:@@FS_TINY@@px;
  --fs-micro:@@FS_MICRO@@px; --fs-icon:@@FS_ICON@@px;
  --fs-dot:@@FS_DOT@@px; --fs-empty:@@FS_EMPTY@@px;
  --fs-warn:@@FS_WARN@@px; --fs-huge:@@FS_HUGE@@px;
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font:13.5px/1.45 "Segoe UI",Inter,system-ui,sans-serif;padding:18px}
.win{display:flex;flex-direction:column;height:calc(100vh - 36px);border:1px solid var(--border);border-radius:var(--r-card);overflow:hidden;background:var(--bg)}

/* Верхняя служебная полоса */
.top{display:flex;align-items:center;gap:12px;padding:10px 16px;border-bottom:1px solid var(--border);background:var(--nav)}
.top .logo{display:flex;align-items:center;gap:7px;font-size:var(--fs-card);font-weight:700;color:var(--heading)}
.top .logo .mark{color:var(--accent);font-size:var(--fs-card)}
.top .sep{width:1px;height:20px;background:var(--border)}
.top .crumb{color:var(--muted);font-size:var(--fs-small)}
.top .crumb b{color:var(--text);font-weight:600}
.quick{margin-left:auto;display:flex;gap:6px;align-items:center}
.quick .q{color:var(--faint);font-size:var(--fs-small);margin-right:2px}
.quick a{padding:4px 10px;border-radius:var(--r-ctrl);background:var(--tile);border:1px solid var(--border);color:var(--mututed);text-decoration:none;font-size:var(--fs-small)}
.quick a:hover{background:var(--tile-hover);color:var(--text)}
.dot{width:9px;height:9px;border-radius:50%;background:var(--good);display:inline-block;flex:none}

.body{flex:1;display:flex;min-height:0}

/* Боковая навигация */
.nav{width:246px;border-right:1px solid var(--border);background:var(--nav);padding:14px 10px;display:flex;flex-direction:column}
.nav .cap{font-size:var(--fs-tiny);color:var(--faint);letter-spacing:.14em;margin:12px 8px 7px;font-weight:600}
.nav a{display:flex;gap:10px;align-items:flex-start;padding:8px 10px;border-radius:var(--r-ctrl);color:var(--text);text-decoration:none;margin-bottom:2px;border-left:3px solid transparent}
.nav a .ic{font-size:var(--fs-icon);line-height:1.35;width:16px;text-align:center;flex:none}
.nav a .tx{min-width:0}
.nav a .tx .t{font-weight:600;font-size:var(--fs-body);display:block}
.nav a .tx .h{color:var(--faint);font-size:var(--fs-tiny);display:block;margin-top:1px;line-height:1.3}
.nav a:hover{background:var(--tile)}
.nav a.on{background:var(--tile-hover);border-left-color:var(--accent)}
.nav a.on .h{color:var(--muted)}
.nav .sep{height:1px;background:var(--border);margin:10px 6px}
.nav .st{margin-top:auto;padding-top:12px;border-top:1px solid var(--border)}
.nav .st .r{display:flex;align-items:center;gap:8px;padding:3px 8px;font-size:var(--fs-small);color:var(--muted)}
.nav .st .r .v{margin-left:auto;color:var(--text)}

/* Основная область */
.main{flex:1;overflow:auto;padding:18px 20px}
.main::-webkit-scrollbar{width:10px}
.main::-webkit-scrollbar-thumb{background:var(--tile-hover);border-radius:5px}

/* Карточка с цветной полосой слева */
.card{background:var(--card);border:1px solid var(--border);border-left:3px solid var(--accent);border-radius:var(--r-card);padding:16px 18px;margin-bottom:14px}
.card.alt{border-left-color:var(--accent2)}
.card.good{border-left-color:var(--good)}
.card.warn{border-left-color:var(--warn)}
.card h2{font-size:var(--fs-card);color:var(--heading);margin-bottom:4px;font-weight:650}
.card .sub{color:var(--muted);font-size:var(--fs-small);margin-bottom:12px}
.hint{color:var(--muted);font-size:var(--fs-small);margin-bottom:10px}
.hint code{background:var(--tile);border:1px solid var(--border);border-radius:4px;padding:1px 6px;font-size:var(--fs-small);color:var(--text)}
.row{display:flex;gap:9px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
input{background:var(--grid-bg);border:1px solid var(--border-strong);color:var(--text);border-radius:var(--r-ctrl);padding:5px 9px;font:inherit;font-size:var(--fs-small)}
input:focus{outline:none;border-color:var(--accent)}
input.wide{width:430px}
select{background:var(--grid-bg);border:1px solid var(--border-strong);color:var(--text);border-radius:var(--r-ctrl);padding:5px 9px;font:inherit;font-size:var(--fs-small)}
button{background:var(--tile);border:1px solid var(--border-strong);color:var(--text);border-radius:var(--r-ctrl);padding:6px 12px;font:inherit;font-size:var(--fs-small);cursor:pointer}
button:hover{background:var(--tile-hover)}
button.primary{background:var(--accent);border-color:var(--accent);color:#080e18;font-weight:650}
button.good{background:var(--good);border-color:var(--good);color:#08140e;font-weight:650}
button.bad{background:var(--bad);border-color:var(--bad);color:#180808;font-weight:650}
button.flat{background:transparent;border-color:transparent;color:var(--muted)}
button.flat:hover{background:var(--tile);color:var(--text)}

/* Плитки-показатели */
.tiles{display:flex;gap:10px;flex-wrap:wrap}
.tile{background:var(--tile);border:1px solid var(--border);border-radius:10px;padding:10px 14px;min-width:118px}
.tile .v{font-size:var(--fs-title);font-weight:700;line-height:1.15}
.tile .c{font-size:var(--fs-small);color:var(--muted);margin-top:2px}

/* Значки и плашки */
.badge{display:inline-flex;align-items:center;gap:6px;padding:2px 9px;border-radius:999px;font-size:var(--fs-small);background:var(--tile);border:1px solid var(--border);color:var(--muted)}
.badge .dot{width:7px;height:7px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:var(--fs-small);font-weight:600}

/* Пустое состояние */
.empty{display:flex;flex-direction:column;align-items:center;gap:8px;padding:38px 20px;text-align:center;border:1px dashed var(--border-strong);border-radius:var(--r-card);background:var(--tile)}
.empty .ic{font-size:var(--fs-empty);color:var(--faint)}
.empty .t{color:var(--text);font-weight:600}
.empty .h{color:var(--muted);font-size:var(--fs-small);max-width:430px}

/* Вкладки */
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;background:var(--card);
  border:1px solid var(--border);border-radius:var(--r-card);padding:5px 8px}
.tabs a{padding:5px 12px;border-radius:var(--r-ctrl);background:transparent;color:var(--muted);
  text-decoration:none;font-size:var(--fs-small);border:1px solid transparent;font-weight:600}
.tabs a:hover{background:var(--tile);color:var(--text)}
.tabs a.on{background:rgba(96,165,250,.15);border-color:rgba(96,165,250,.5);color:var(--accent)}
.steps{display:flex;flex-direction:column;gap:8px;margin-top:10px}
.stp{display:flex;align-items:flex-start;gap:10px}
.stp .ok{color:var(--good);font-size:var(--fs-card);line-height:1.2;flex:none}
.stp .no{color:var(--faint);font-size:var(--fs-card);line-height:1.2;flex:none}
.stp .tx{display:flex;flex-direction:column;gap:1px}
.stp .tx b{font-size:var(--fs-body);font-weight:600}
.stp .tx em{font-style:normal;color:var(--muted);font-size:var(--fs-small)}

/* Таблицы */
table{width:100%;border-collapse:collapse;font-size:var(--fs-small)}
th{position:sticky;top:0;background:var(--head);text-align:left;padding:8px 10px;font-weight:600;color:var(--muted);border-bottom:1px solid var(--border-strong);white-space:nowrap}
th.sorted{color:var(--accent)}
th.num,td.num{text-align:right;font-variant-numeric:tabular-nums}
tbody tr:nth-child(even){background:var(--zebra)}
tbody tr:hover{background:var(--hover)}
tbody tr.sel{background:var(--sel)}
td{padding:6px 10px;border-bottom:1px solid var(--border);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:520px}
td .bar{width:3px;height:16px;border-radius:2px;display:inline-block;margin-right:8px;vertical-align:-3px}
.k{color:var(--muted)}
.filelist td{font-size:var(--fs-small)}

/* Полоса покрытия */
.cov{margin-top:6px}
.cov .big{font-size:var(--fs-empty);font-weight:700;line-height:1}
.cov .track{height:9px;background:var(--tile);border:1px solid var(--border);border-radius:5px;overflow:hidden;margin-top:8px}
.cov .fill{height:100%;border-radius:4px}
.cov .legend{display:flex;gap:16px;margin-top:8px;font-size:var(--fs-small);color:var(--muted)}
.cov .legend i{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:5px}

/* График */
.chart .b{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.chart .lbl{width:150px;color:var(--text)}
.chart .track{flex:1;height:13px;background:var(--tile);border-radius:4px;overflow:hidden}
.chart .fill{height:100%;background:var(--accent);border-radius:4px}
.chart .val{width:150px;text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
.note{color:var(--muted);font-size:var(--fs-small);margin-top:8px}

/* Нижняя строка состояния */
.status{display:flex;align-items:center;gap:12px;padding:7px 16px;border-top:1px solid var(--border);background:var(--nav);font-size:var(--fs-small);color:var(--muted)}
.status .sep{width:1px;height:14px;background:var(--border)}
.status .right{margin-left:auto;display:flex;gap:12px;align-items:center}
"""

ACTIONS = {
    "board:0": "#a78bfa", "board:1": "#facc15", "board:2": "#fbbf24",
    "board:5": "#60a5fa", "board:6": "#4ade80", "board:7": "#fb923c",
    "board:8": "#f87171", "board:9": "#38bdf8", "board:10": "#f43f5e",
    "deivde": "#2dd4bf", "storage": "#fb923c",
}


def accent(code):
    if ":" in code:
        k = code.split(":")[0]
        return ACTIONS.get(code) or ACTIONS.get(k, "#94a3b8")
    return "#94a3b8"


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def hist_table(events):
    head = ["ИСТОЧНИК", "ID", "ДАТА", "ИГРОК", "ДЕЙСТВИЕ", "П0", "П1", "П2", "ОПИСАНИЕ"]
    numeric = {1, 3, 5, 6, 7}
    out = ["<table><thead><tr>"]
    for i, h in enumerate(head):
        cls = ' class="num"' if i in numeric else ""
        out.append(f"<th{cls}>{esc(h)}</th>")
    out.append("</tr></thead><tbody>")
    for e in events[:26]:
        row = fr.merged_row(e)
        out.append("<tr>")
        for i, c in enumerate(row):
            cls = ' class="num"' if i in numeric else ""
            if i == 0:
                c = f'<span class="bar" style="background:{accent(e["code"])}"></span>{esc(c)}'
            out.append(f"<td{cls}>{c}</td>")
        out.append("</tr>")
    out.append("</tbody></table>")
    return "\n".join(out)


def damage_table(skills, total):
    out = ["<table><thead><tr><th>НАВЫК</th><th class='num'>УДАРОВ</th>"
           "<th class='num'>МИН</th><th class='num'>МАКС</th><th class='num'>СУММА</th>"
           "<th class='num'>ДОЛЯ</th><th>ЦЕЛИ</th></tr></thead><tbody>"]
    for skill, s in skills:
        share = s["total"] / total * 100 if total else 0
        targets = ", ".join(f"0x{t:08X}" for t in sorted(s["targets"]))
        out.append(
            f"<tr><td>0x{skill:04X} ({skill})</td><td class='num'>{s['hits']}</td>"
            f"<td class='num'>{fmt(s['mn'])}</td><td class='num'>{fmt(s['mx'])}</td>"
            f"<td class='num'>{fmt(s['total'])}</td><td class='num'>{share:.1f}%</td>"
            f"<td class='k'>{targets}</td></tr>")
    out.append("</tbody></table>")
    return "\n".join(out)


def side_by_side():
    """Карточка «Две записи рядом» — как в программе.

    Берём настоящую таблицу гильдов из примеров и делаем вид второй
    записи: у двух гильдов меняется «Фонд», один гильд исчезает, один
    появляется. Так видно все три вида различий, которые различает
    программа: совпало, изменилось, только в одной из записей.
    """
    path = os.path.join(ROOT, "examples", "session", "таблицы", "guilds.csv")
    if not os.path.exists(path):
        return "", ""
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f, delimiter=";"))
    if not rows:
        return ""
    head, body = rows[0], rows[1:]

    # Ключ строки — первый столбец, где значения не повторяются.
    # Так же, как в программе (sidebyside::key_column).
    def key_col(rows):
        n_cols = max((len(r) for r in rows), default=0)
        for c in range(n_cols):
            vals = [r[c].strip() for r in rows if c < len(r) and r[c].strip()]
            if vals and len(set(vals)) == len(vals):
                return c
        return 0

    kc = key_col(body)
    fund = head.index("Фонд") if "Фонд" in head else None

    # Первая запись — как есть. Вторая — с правками.
    second = [list(r) for r in body]
    if fund is not None:
        # Фонд изменился у двух гильдов.
        for i in (0, 1):
            if fund < len(second[i]):
                second[i][fund] = str(int(second[i][fund] or 0) + 7)
    # Один гильд исчез, один новый появился.
    gone = second.pop(3) if len(second) > 3 else None
    if body:
        extra = list(body[0])
        if len(extra) > 2:
            extra[2] = "НовыйГильд"
        if kc < len(extra):
            extra[kc] = "9999"
        second.append(extra)

    def key(r):
        return r[kc].strip() if kc < len(r) else ""

    idx_b = {}
    for i, r in enumerate(second):
        idx_b.setdefault(key(r), i)

    marks = []
    seen = set()
    for a in body:
        k = key(a)
        seen.add(k)
        if k not in idx_b:
            marks.append(("−", "только в первой", a, None, "var(--info)"))
            continue
        b = second[idx_b[k]]
        diff = []
        for j in range(max(len(a), len(b))):
            if j == kc:
                continue
            va = a[j] if j < len(a) else ""
            vb = b[j] if j < len(b) else ""
            if va != vb:
                diff.append(j)
        if diff:
            marks.append(("~", "поля: " + ", ".join(str(j) for j in diff), a, b, "var(--warn)"))
        else:
            marks.append(("=", "", a, b, "var(--faint)"))
    for b in second:
        if key(b) not in seen:
            marks.append(("+", "только во второй", None, b, "var(--good)"))

    out = ['<div class="row">']
    for t in ("guilds", "clan", "entities"):
        cls = "primary" if t == "guilds" else ""
        out.append(f'<button class="{cls}">{t}</button>')
    out.append("</div>")

    n_same = sum(1 for m in marks if m[0] == "=")
    n_ch = sum(1 for m in marks if m[0] == "~")
    n_1 = sum(1 for m in marks if m[0] == "−")
    n_2 = sum(1 for m in marks if m[0] == "+")
    out.append(
        f'<div class="hint">совпало {n_same} &nbsp;•&nbsp; отличается {n_ch}'
        f' &nbsp;•&nbsp; только в первой {n_1} &nbsp;•&nbsp; только во второй {n_2}</div>')

    # В программе это отдельная карточка «Различия построчно» — со списком
    # строк и пометкой, что именно изменилось.
    rows_out = []
    for mark, note, a, b, color in marks[:14]:
        name_col = head.index("Название") if "Название" in head else 2
        av = esc(a[name_col]) if a and len(a) > name_col else "—"
        bv = esc(b[name_col]) if b and len(b) > name_col else "—"
        nt = f'<span class="k">{esc(note)}</span>' if note else ""
        rows_out.append(
            f'<tr><td style="color:{color};font-family:monospace">{mark}</td>'
            f'<td>{av}</td><td>{bv}</td><td>{nt}</td></tr>')
    rows_html = ('<table><thead><tr><th></th><th>ПЕРВАЯ</th><th>ВТОРАЯ</th>'
                 '<th>ЧТО ИЗМЕНИЛОСЬ</th></tr></thead><tbody>'
                 + "\n".join(rows_out) + "</tbody></table>")

    out.append('<table><thead><tr><th></th><th>ПЕРВАЯ</th><th>ВТОРАЯ</th></tr></thead><tbody>')
    for mark, note, a, b, color in marks[:12]:
        name_col = head.index("Название") if "Название" in head else 2
        av = esc(a[name_col]) if a and len(a) > name_col else "—"
        bv = esc(b[name_col]) if b and len(b) > name_col else "—"
        nt = f'<span class="k">{esc(note)}</span>' if note else ""
        out.append(
            f'<tr><td style="color:{color};font-family:monospace">{mark}</td>'
            f'<td>{av}</td><td>{bv}</td><td>{nt}</td></tr>')
    out.append("</tbody></table>")
    if gone:
        name_col = head.index("Название") if "Название" in head else 2
        gname = gone[name_col] if len(gone) > name_col else "?"
        out.append(
            f'<div class="note">в первой записи есть гильд «{esc(gname)}», '
            "во второй его нет — строка помечена «−»</div>")
    return "\n".join(out), rows_html


def chart(skills, total):
    """Строки графика: только содержимое, без внешней обёртки."""
    mx = max((s["total"] for _, s in skills), default=1) or 1
    out = []
    for skill, s in skills[:8]:
        w = s["total"] / mx * 100
        out.append(
            f'<div class="b"><div class="lbl">0x{skill:04X} &times;{s["hits"]}</div>'
            f'<div class="track"><div class="fill" style="width:{w:.1f}%"></div></div>'
            f'<div class="val">{fmt(s["total"])}</div></div>')
    return "\n".join(out)


def main():
    hist_dir = os.path.join(ROOT, "examples", "history")
    files = fr.read_dir(hist_dir)
    events, dup = fr.merge(files)
    st = fr.stats(events)

    s2c = os.path.join(ROOT, "examples", "session", "s2c.bin")
    skills, total, hits = damage_stats(s2c) if os.path.exists(s2c) else ([], 0, 0)
    avg = total // hits if hits else 0

    # Блок истории, найденный прямо в трафике (на тестовом файле).
    traf_path = os.path.join(ROOT, "examples", "traffic", "s2c.bin")
    traf_rows = ""
    if os.path.exists(traf_path):
        blocks = th.find_blocks(open(traf_path, "rb").read())
        for b in blocks:
            period = (time.strftime("%d.%m.%Y", time.localtime(b["records"][0]["timestamp"]))
                      + " — " + time.strftime("%d.%m.%Y", time.localtime(b["records"][-1]["timestamp"])))
            traf_rows += (
                f'<tr><td class="num">{b["offset"]}</td><td class="num">{b["count"]}</td>'
                f'<td>{esc(period)}</td><td class="badge">FactionBoard</td>'
                f'<td><button>добавить в таблицу</button></td></tr>')

    file_rows = []
    for f in files:
        name = os.path.basename(f["path"])
        recs = f["records"]
        period = "—"
        if recs:
            period = (time.strftime("%d.%m.%Y", time.localtime(recs[0][2]))
                      + " — " + time.strftime("%d.%m.%Y", time.localtime(recs[-1][2])))
        file_rows.append(
            f'<tr><td>☑</td><td>{esc(name)}</td><td class="badge">{esc(fr.KIND_TITLE[f["kind"]])}</td>'
            f'<td class="num">{len(recs)}</td><td>{period}</td>'
            f'<td class="num">{os.path.getsize(f["path"])} Б</td></tr>')

    chart_body = chart(skills, total)
    sbs, sbs_rows = side_by_side()

    nav = _nav_html()
    tabs = _tabs_html()
    wizard = _wizard_html()

    html = f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<title>PWtool — макет интерфейса</title><style>{_css()}</style></head><body>
<div class="win">

  <div class="top">
    <span class="logo"><span class="mark">\u25c8</span>PWtool</span>
    <span class="sep"></span>
    <span class="crumb">Разборы &nbsp;/&nbsp; <b>История гильдии</b></span>
    <span class="quick">
      <a>Захват</a><a>Расшифровка</a><a>Разборы</a><a>Логи</a>
      <span class="q">− 100% +</span>
      <span class="dot" style="margin-left:6px"></span>
    </span>
  </div>

  <div class="body">
    <div class="nav">
      {nav}
      <div class="st">
        <div class="cap" style="margin:0 0 6px">СОСТОЯНИЕ</div>
        <div class="r"><span class="dot" style="background:var(--good)"></span>права админа<span class="v">есть</span></div>
        <div class="r"><span class="dot" style="background:var(--good)"></span>адаптеры<span class="v">9</span></div>
        <div class="r"><span class="dot" style="background:var(--warn)"></span>ключ сеанса<span class="v">нет</span></div>
        <div class="r"><span class="dot" style="background:var(--good)"></span>брандмауэр<span class="v">правило есть</span></div>
        <div class="r"><span class="dot" style="background:var(--good)"></span>база<span class="v">24 записи</span></div>
      </div>
    </div>

    <div class="main">

      <div class="tabs">
        {tabs}
      </div>

      <div class="card">
        <h2>Мастер первой настройки</h2>
        <div class="sub">Шаги с состоянием — Npcap не нужен, захват делает собственный pwcap</div>
        <div class="steps">
          {wizard}
        </div>
      </div>

      <div class="card">
        <h2>Что нового</h2>
        <div class="tiles">
          <div class="tile"><div class="v" style="color:var(--accent)">24</div><div class="c">записей</div></div>
          <div class="tile"><div class="v" style="color:var(--good)">19</div><div class="c">расшифровано</div></div>
          <div class="tile"><div class="v" style="color:var(--accent2)">19</div><div class="c">разборов</div></div>
          <div class="tile"><div class="v" style="color:var(--muted)">1.8 ГБ</div><div class="c">занято</div></div>
        </div>
      </div>

      <div class="card">
        <h2>Покрытие расшифровки</h2>
        <div class="sub">Последняя запись: s2c.bin, 18.4 МБ</div>
        <div class="cov">
          <div class="big" style="color:var(--warn)">86%</div>
          <div class="track"><div class="fill" style="width:86%;background:var(--warn)"></div></div>
          <div class="legend">
            <span><i style="background:var(--good)"></i>известно — 15.8 МБ</span>
            <span><i style="background:var(--warn)"></i>неизвестно — 2.6 МБ</span>
            <span><i style="background:var(--bad)"></i>потеряно — 0.0 МБ</span>
          </div>
        </div>
      </div>

      <div class="card alt">
        <h2>История гильдии</h2>
        <div class="sub">Клиент теряет часть записей — PWtool читает все файлы и объединяет их без дублей</div>
        <div class="row">
          <input class="wide" value="{esc(hist_dir)}">
          <button>обзор ...</button><button>найти в игре</button><button>пример</button>
        </div>
        <div class="hint">файлов: {len(files)} &nbsp;•&nbsp; событий: {len(events)}</div>
      </div>

      <div class="card">
        <h2>Сводка</h2>
        <div class="tiles">
          <div class="tile"><div class="v" style="color:var(--accent)">{len(events)}</div><div class="c">событий</div></div>
          <div class="tile"><div class="v" style="color:var(--good)">{st['players']}</div><div class="c">участников</div></div>
          <div class="tile"><div class="v" style="color:var(--warn)">{fmt(st['merit'])}</div><div class="c">доблести</div></div>
          <div class="tile"><div class="v" style="color:var(--warn)">{fmt(st['gold'])}</div><div class="c">золота гильдии</div></div>
          <div class="tile"><div class="v" style="color:var(--info)">{fmt(st['items'])}</div><div class="c">предметов</div></div>
          <div class="tile"><div class="v" style="color:var(--accent2)">{time.strftime('%d.%m.%Y', time.localtime(events[0]['time']))} — {time.strftime('%d.%m.%Y', time.localtime(events[-1]['time']))}</div><div class="c">период</div></div>
        </div>
      </div>

      <div class="card">
        <h2>События гильдии</h2>
        <div class="row">
          <span>Действие:</span><select style="width:210px"><option>все</option></select>
          <span>Поиск:</span><input style="width:210px" placeholder="ник, действие ...">
          <span class="hint" style="margin:0">строк: {len(events)}</span>
          <button class="flat">копировать</button><button>выгрузить CSV</button>
          <button class="good">сохранить снимок</button>
        </div>
        {hist_table(events)}
        <div class="note">Цветная полоска слева показывает тип действия. Нажмите на заголовок, чтобы отсортировать.</div>
      </div>

      <div class="card alt">
        <h2>Разбор боя</h2>
        <div class="sub">Берёт расшифрованные потоки s2c.bin и c2s.bin из папки записи</div>
        <div class="row">
          <input class="wide" value="{esc(os.path.join(ROOT, 'examples', 'session'))}">
          <button>папка ...</button><button class="primary">Разобрать</button>
        </div>
      </div>

      <div class="card">
        <h2>Сводка по бою</h2>
        <div class="tiles">
          <div class="tile"><div class="v" style="color:var(--bad)">{fmt(total)}</div><div class="c">всего урона</div></div>
          <div class="tile"><div class="v" style="color:var(--accent)">{hits}</div><div class="c">ударов</div></div>
          <div class="tile"><div class="v" style="color:var(--accent2)">{len(skills)}</div><div class="c">навыков</div></div>
          <div class="tile"><div class="v" style="color:var(--good)">{len({t for _, s in skills for t in s['targets']})}</div><div class="c">целей</div></div>
          <div class="tile"><div class="v" style="color:var(--warn)">{fmt(avg)}</div><div class="c">средний удар</div></div>
        </div>
        <div class="chart">{chart_body}</div>
      </div>

      <div class="card">
        <h2>Детали</h2>
        <div class="tabs"><a class="on">по навыкам</a><a>по целям</a><a>все удары</a></div>
        {damage_table(skills, total)}
      </div>

      <div class="card">
        <h2>Все разборы</h2>
        <div class="tabs"><a class="on">по дате</a><a>по типу</a><a>по размеру</a></div>
        <table class="filelist"><thead><tr>
          <th>разбор</th><th>тип</th><th class="num">размер</th><th>создан</th></tr></thead><tbody>
          <tr><td><span class="bar" style="background:var(--accent2)"></span>История гильдии</td>
              <td><span class="pill" style="background:rgba(167,139,250,.16);color:var(--accent2)">таблица</span></td>
              <td class="num">1.2 МБ</td><td>27.11.2026 14:02</td></tr>
          <tr><td><span class="bar" style="background:var(--accent)"></span>Разбор боя</td>
              <td><span class="pill" style="background:rgba(96,165,250,.16);color:var(--accent)">статистика</span></td>
              <td class="num">318 КБ</td><td>27.11.2026 13:47</td></tr>
          <tr><td><span class="bar" style="background:var(--info)"></span>Логи клиента</td>
              <td><span class="pill" style="background:rgba(94,206,214,.16);color:var(--info)">журнал</span></td>
              <td class="num">64 КБ</td><td>26.11.2026 21:15</td></tr>
        </tbody></table>
      </div>

      <div class="card alt">
        <h2>Две записи рядом</h2>
        <div class="sub">Одна и та же таблица из обеих записей: что совпало, что изменилось, чего нет ни там, ни там. Ключ строки — столбец, где значения не повторяются.</div>
        {sbs}
      </div>

      <div class="card">
        <h2>Различия построчно</h2>
        <div class="sub">= совпало, ~ изменилось, − только в первой, + только во второй</div>
        {sbs_rows}
      </div>

      <div class="card">
        <h2>Пока ничего не выбрано</h2>
        <div class="empty">
          <span class="ic">\u25a7</span>
          <span class="t">Здесь появятся разборы записи</span>
          <span class="h">Выберите запись в списке слева или запустите новый разбор — результат будет сохранён сюда и в базу.</span>
        </div>
      </div>

    </div>
  </div>

  <div class="status">
    <span class="dot"></span>
    <span>Готово</span>
    <span class="sep"></span>
    <span>Запись: 27.11.2026 14:02</span>
    <span class="right">
      <span class="pill" style="background:rgba(90,200,130,.16);color:var(--good)">\u25cf база подключена</span>
      <span class="sep"></span>
      <span>всего разборов: 24</span>
    </span>
  </div>

</div>
</body></html>"""

    out = os.path.join(ROOT, "docs", "mockup.html")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write(html)
    print("макет:", out)


if __name__ == "__main__":
    main()
