#!/usr/bin/env python3
"""Markdown -> PDF без внешних сервисов, через PyMuPDF.

Зачем отдельный скрипт: Rust-часть пишет отчёты в Markdown (и CSV), а PDF
делается «снаружи» — так в программе нет тяжёлой зависимости и лишних DLL.

Примеры:
    python tools\\md_to_pdf.py "PWtool\\Разбор боя\\разбор_боя_....md"
    python tools\\md_to_pdf.py "PWtool\\Разбор боя"        # все .md в папке

Шрифт берётся из Windows (Segoe UI), поэтому кириллица выглядит нормально.
Если шрифт не найден, скрипт честно скажет об этом и попробует Arial.
"""

from __future__ import annotations

import sys
from pathlib import Path

try:
    import pymupdf as fitz
except ImportError:  # старые сборки
    try:
        import fitz  # PyMuPDF
    except ImportError:  # pragma: no cover
        print("нужен PyMuPDF: python -m pip install pymupdf", file=sys.stderr)
        raise SystemExit(2)

PAGE_W, PAGE_H = fitz.paper_size("a4")
MARGIN = 42.0
BODY = 9.0
SMALL = 8.0
LINE = 1.35

FONT_CANDIDATES = [
    r"C:\Windows\Fonts\segoeui.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    r"C:\Windows\Fonts\calibri.ttf",
]


def pick_font() -> str | None:
    for p in FONT_CANDIDATES:
        if Path(p).exists():
            return p
    return None


def fmt_num(value: float) -> str:
    """Число для подписи: целое с пробелами между тысячами, иначе одно десятичное."""
    if abs(value - round(value)) < 1e-9:
        return f"{int(round(value)):,}".replace(",", " ")
    return f"{value:.1f}"


class Writer:
    def __init__(self, fontfile: str | None) -> None:
        self.doc = fitz.open()
        self.fontfile = fontfile
        # Своего файла шрифта нет — берём встроенный Helvetica: он есть в
        # любом PDF, и подставлять имя несуществующего шрифта нельзя.
        self.fontname = "F0" if fontfile else "helv"
        self.font = fitz.Font(fontfile=fontfile) if fontfile else fitz.Font("helv")
        self.page = None
        self.y = 0.0
        self.page_no = 0
        self.new_page()

    def new_page(self) -> None:
        self.page = self.doc.new_page(width=PAGE_W, height=PAGE_H)
        self.page_no += 1
        if self.fontfile:
            self.page.insert_font(fontname=self.fontname, fontfile=self.fontfile)
        self.y = MARGIN
        # Колонтитул.
        self._text(
            f"PWtool · {self.page_no}",
            PAGE_W - MARGIN - 70,
            PAGE_H - 24,
            SMALL - 1,
            gray=0.55,
        )

    def ensure(self, height: float) -> None:
        if self.y + height > PAGE_H - MARGIN:
            self.new_page()

    def width(self, text: str, size: float) -> float:
        return self.font.text_length(text, fontsize=size)

    def _text(self, text: str, x: float, y: float, size: float, gray: float = 0.0) -> None:
        self.page.insert_text(
            (x, y),
            text,
            fontsize=size,
            fontname=self.fontname,
            color=(gray, gray, gray),
        )

    def wrap(self, text: str, size: float, width: float) -> list[str]:
        words = text.split()
        if not words:
            return [""]
        lines: list[str] = []
        cur = words[0]
        for w in words[1:]:
            probe = cur + " " + w
            if self.width(probe, size) <= width:
                cur = probe
            else:
                lines.append(cur)
                cur = w
        lines.append(cur)
        return lines

    def para(self, text: str, size: float = BODY, indent: float = 0.0, space: float = 3.0) -> None:
        width = PAGE_W - 2 * MARGIN - indent
        for line in self.wrap(text, size, width):
            self.ensure(size * LINE)
            self._text(line, MARGIN + indent, self.y + size, size)
            self.y += size * LINE
        self.y += space

    def heading(self, text: str, level: int) -> None:
        size = {1: 17.0, 2: 13.0, 3: 11.0}.get(level, 10.0)
        self.ensure(size * 2.2)
        self.y += 4.0 if level > 1 else 2.0
        self._text(text, MARGIN, self.y + size, size)
        self.y += size * 1.5
        if level == 1:
            self.page.draw_line(
                (MARGIN, self.y - 4), (PAGE_W - MARGIN, self.y - 4), color=(0.8, 0.8, 0.8)
            )
            self.y += 2.0

    def chart(self, title: str, items: list[tuple[str, float]]) -> None:
        """Горизонтальные полосы: подпись, дорожка и значение.

        Так в PDF попадает блок `:::chart` из Markdown-разбора.
        """
        if not items:
            return
        self.heading(title, 3)
        label_w = 160.0
        value_w = 56.0
        avail = PAGE_W - 2 * MARGIN
        bar_w = max(80.0, avail - label_w - value_w - 10.0)
        peak = max(v for _, v in items) or 1.0
        for name, value in items:
            h = 15.0
            self.ensure(h + 2)
            y = self.y
            self._text(name[:34], MARGIN, y + 9, SMALL)
            x0 = MARGIN + label_w + 6.0
            self.page.draw_rect(
                fitz.Rect(x0, y + 2, x0 + bar_w, y + h - 2),
                color=(0.85, 0.85, 0.85),
                fill=None,
                width=0.5,
            )
            w = bar_w * max(0.0, value) / peak
            if w > 0:
                self.page.draw_rect(
                    fitz.Rect(x0, y + 2, x0 + w, y + h - 2),
                    color=(0.30, 0.48, 0.78),
                    fill=(0.30, 0.48, 0.78),
                )
            self._text(fmt_num(value), x0 + bar_w + 6, y + 9, SMALL)
            self.y += h
        self.y += 4.0

    def table(self, rows: list[list[str]]) -> None:
        if not rows:
            return
        cols = max(len(r) for r in rows)
        widths = [0.0] * cols
        for r in rows:
            for i, cell in enumerate(r):
                widths[i] = max(widths[i], self.width(cell, SMALL))
        # Сжимаем слишком широкие колонки, остальное отдаём тексту.
        total = sum(widths) + (cols - 1) * 8.0
        avail = PAGE_W - 2 * MARGIN
        if total > avail and total > 0:
            k = avail / total
            widths = [w * k for w in widths]
        for ri, r in enumerate(rows):
            cells = [str(c) for c in r]
            height = SMALL * 1.4
            self.ensure(height)
            x = MARGIN
            for i in range(cols):
                cell = cells[i] if i < len(cells) else ""
                if self.width(cell, SMALL) > widths[i]:
                    cell = cell[: max(1, int(len(cell) * widths[i] / max(self.width(cell, SMALL), 1)))]
                    while cell and self.width(cell + "…", SMALL) > widths[i]:
                        cell = cell[:-1]
                    cell += "…"
                self._text(cell, x, self.y + SMALL, SMALL, gray=0.0 if ri else 0.25)
                x += widths[i] + 8.0
            self.y += height
            if ri == 0:
                self.page.draw_line(
                    (MARGIN, self.y - 2), (PAGE_W - MARGIN, self.y - 2), color=(0.75, 0.75, 0.75)
                )
        self.y += 4.0

    def save(self, path: Path) -> None:
        self.doc.save(str(path))
        self.doc.close()


def render(md_path: Path, out_path: Path, fontfile: str | None) -> None:
    w = Writer(fontfile)
    table: list[list[str]] = []
    chart_title: str | None = None
    chart_items: list[tuple[str, float]] = []

    def flush_table() -> None:
        nonlocal table
        if table:
            w.table(table)
            table = []

    def flush_chart() -> None:
        nonlocal chart_title, chart_items
        if chart_title is not None:
            w.chart(chart_title, chart_items)
            chart_title = None
            chart_items = []

    for raw in md_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.rstrip()
        # Блок графика: :::chart Заголовок / подпись|значение / :::
        if chart_title is not None:
            if line.strip() == ":::":
                flush_chart()
            elif "|" in line:
                name, _, value = line.rpartition("|")
                try:
                    chart_items.append(
                        (name.strip(), float(value.strip().replace(" ", "").replace(",", ".")))
                    )
                except ValueError:
                    pass
            continue
        if line.startswith(":::chart"):
            flush_table()
            chart_title = line[len(":::chart"):].strip() or "График"
            chart_items = []
            continue
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(set(c) <= {"-", ":", " "} for c in cells):
                continue
            table.append(cells)
            continue
        flush_table()
        if not line.strip():
            w.y += 2.0
            continue
        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            w.heading(line.lstrip("#").strip(), level)
        elif line.startswith(("- ", "* ")):
            w.para("• " + line[2:].strip(), indent=10.0)
        elif line[:3].isdigit() and line[3:5] in (". ", ") "):
            w.para(line.strip())
        else:
            w.para(line.strip())
    flush_table()
    flush_chart()
    w.save(out_path)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1
    fontfile = pick_font()
    if not fontfile:
        print("предупреждение: кириллический TTF не найден, будет Helvetica", file=sys.stderr)
    targets: list[Path] = []
    for arg in argv:
        p = Path(arg)
        if p.is_dir():
            targets.extend(sorted(p.glob("*.md")))
        elif p.suffix.lower() == ".md" and p.exists():
            targets.append(p)
        else:
            print(f"пропущено: {arg}", file=sys.stderr)
    if not targets:
        print("нечего конвертировать", file=sys.stderr)
        return 1
    for md in targets:
        out = md.with_suffix(".pdf")
        render(md, out, fontfile)
        print(f"PDF: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
