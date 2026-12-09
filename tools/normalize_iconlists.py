#!/usr/bin/env python3
"""Normalize client iconlist text files to UTF-8 for compile-time catalog loading.

Источники `assets/iconlist_<kind>.txt` бывают в двух видах:
  * UTF-8 (гильдии и уже исправленные списки);
  * legacy GBK (старые копии клиента).
Скрипт определяет кодировку по содержимому, а не по имени, и пишет
`assets/iconlist_<kind>.utf8.txt`. Если файл содержит символы замены (U+FFFD),
он считается повреждённым: лучше остановиться, чем молча испортить каталог.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
KINDS = ("guild", "ivtrf", "ivtrm", "skill", "state")


def decode_source(data: bytes, kind: str) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        # Старый клиент хранит часть списков в GBK.
        return data.decode("gbk")
    if "\ufffd" in text:
        raise SystemExit(
            f"{kind}: файл повреждён (символы замены U+FFFD); "
            "возьмите исходный список клиента заново"
        )
    return text


def main() -> None:
    for kind in KINDS:
        src = ASSETS / f"iconlist_{kind}.txt"
        text = decode_source(src.read_bytes(), kind)
        rows = text.splitlines()
        if len(rows) < 5 or any(not row.strip().isdigit() for row in rows[:4]):
            raise SystemExit(f"неожиданный заголовок: {src}")
        out = ASSETS / f"iconlist_{kind}.utf8.txt"
        out.write_text("\n".join(rows) + "\n", encoding="utf-8")
        print(f"{kind}: {len(rows) - 4} имён → {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
