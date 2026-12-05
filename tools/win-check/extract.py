#!/usr/bin/env python3
"""Вырезать из `rust/src` куски, которые компилируются только на Windows.

`tray.rs` целиком — код трея: он живёт за `#[cfg(windows)]` и на Linux
никогда не собирался. Ошибка в нём (опечатка в имени Win32-функции,
несовпадение типа) всплыла бы только при сборке `.exe` на Windows.

Здесь этот код собирается на любой машине: заглушка `windows-sys` даёт те
же сигнатуры, что и настоящие привязки, а `cfg(windows)` включается
флагом компилятора.

Результат пишется в `generated/` — файлы оттуда не правятся руками.

Одна правка всё же нужна: `std::os::windows` на Linux не существует,
поэтому в вырезанных кусках путь `std::os::windows::` заменяется на
`crate::os_windows::` — там лежит простейшая замена тех же методов
(см. `src/lib.rs`). Больше ничего не меняется.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SRC = ROOT / "rust" / "src"
OUT = Path(__file__).resolve().parent / "generated"


def cut(
    text: str,
    start_marker: str,
    end_marker: str,
    what: str,
    include_end: bool = False,
) -> str:
    """Вырезать кусок между маркерами.

    `include_end` нужен, когда маркер конца — сама закрывающая скобка:
    её надо оставить в вырезке, иначе функция останется незакрытой.
    """
    i = text.find(start_marker)
    if i < 0:
        sys.exit(f"не найден кусок: {what}")
    j = text.find(end_marker, i)
    if j < 0:
        sys.exit(f"не найден конец куска: {what}")
    if include_end:
        j += len(end_marker)
    return text[i:j]


def rewrite(text: str) -> str:
    """Единственная правка: путь к `std::os::windows`."""
    return text.replace("std::os::windows::", "crate::os_windows::")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    # 1. Трей — файл целиком, без единой правки.
    tray = (SRC / "tray.rs").read_text(encoding="utf-8")
    (OUT / "tray.rs").write_text(tray, encoding="utf-8")

    # 2. Windows-часть gui.rs: одиночный экземпляр, подъём окна,
    #    размер окна по экрану.
    gui = (SRC / "gui.rs").read_text(encoding="utf-8")
    part = cut(
        gui,
        "#[cfg(windows)]\nstruct SingleInstance {",
        "/// Вне Windows отдельного процесса",
        "windows-часть gui.rs",
    )
    viewport = cut(
        gui,
        "fn viewport_size() -> [f32; 2] {",
        "/// Иконка окна: 64×64 RGBA",
        "viewport_size",
    )
    title = re.search(r"const WINDOW_TITLE: &str = .*?;", gui, re.S)
    if not title:
        sys.exit("не найден WINDOW_TITLE")
    (OUT / "gui_windows.rs").write_text(
        "// Вырезано из rust/src/gui.rs скриптом extract.py — без правок.\n"
        + title.group(0)
        + "\n\n"
        + part
        + "\n"
        + viewport,
        encoding="utf-8",
    )

    # 3. Консоль из main.rs.
    main_rs = (SRC / "main.rs").read_text(encoding="utf-8")
    console = cut(
        main_rs,
        "#[cfg(windows)]\nfn attach_console() -> u32 {",
        "/// Markdown-таблица из заголовка и строк.",
        "консоль",
    )
    (OUT / "console.rs").write_text(
        "// Вырезано из rust/src/main.rs скриптом extract.py — без правок.\n"
        + console,
        encoding="utf-8",
    )

    # 4. Короткий путь к файлу (actions.rs).
    actions = (SRC / "actions.rs").read_text(encoding="utf-8")
    ascii_path = cut(
        actions,
        "#[cfg(windows)]\nfn ascii_path(path: &Path) -> PathBuf {",
        "\n}\n",
        "ascii_path",
        include_end=True,
    )
    (OUT / "ascii_path.rs").write_text(
        "// Вырезано из rust/src/actions.rs скриптом extract.py.\n"
        "use std::path::{Path, PathBuf};\n\n"
        + rewrite(ascii_path),
        encoding="utf-8",
    )

    # 5. Путь к exe клиента и чтение его журналов (clientlogs.rs).
    clientlogs = (SRC / "clientlogs.rs").read_text(encoding="utf-8")
    client = cut(
        clientlogs,
        "#[cfg(windows)]\nfn running_client_exe() -> Option<PathBuf> {",
        "#[cfg(not(windows))]\nfn running_client_exe()",
        "running_client_exe",
    )
    share = cut(
        clientlogs,
        "/// Открыть файл, не мешая клиенту писать",
        "\n}\n",
        "open_shared",
        include_end=True,
    )
    (OUT / "client_windows.rs").write_text(
        "// Вырезано из rust/src/clientlogs.rs скриптом extract.py.\n"
        "use std::fs::{File, OpenOptions};\nuse std::path::{Path, PathBuf};\n\n"
        + rewrite(client)
        + "\n"
        + rewrite(share),
        encoding="utf-8",
    )

    # 6. Запуск python без окна консоли (reports.rs).
    reports = (SRC / "reports.rs").read_text(encoding="utf-8")
    pdf = cut(
        reports,
        "pub fn export_pdf(md: &Path) -> Result<PathBuf, String> {",
        "\n}\n",
        "export_pdf",
        include_end=True,
    )
    script = cut(
        reports,
        "fn pdf_script() -> Option<PathBuf> {",
        "\n}\n",
        "pdf_script",
        include_end=True,
    )
    (OUT / "reports_windows.rs").write_text(
        "// Вырезано из rust/src/reports.rs скриптом extract.py.\n"
        "use std::path::{Path, PathBuf};\n\n"
        + rewrite(script)
        + "\n"
        + rewrite(pdf),
        encoding="utf-8",
    )

    # 7. Захват: весь capture.rs из pwcap. Он самодостаточен (только std),
    #    а Windows-ветка — это raw-сокет через FFI ws2_32.
    capture = (ROOT / "rust" / "pwcap" / "src" / "capture.rs").read_text(encoding="utf-8")
    (OUT / "capture.rs").write_text(rewrite(capture), encoding="utf-8")

    print("вырезано: tray.rs, gui_windows.rs, console.rs, ascii_path.rs, "
          "client_windows.rs, reports_windows.rs, capture.rs")


if __name__ == "__main__":
    main()
