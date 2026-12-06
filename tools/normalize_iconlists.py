#!/usr/bin/env python3
"""Normalize client iconlist text files to UTF-8 for compile-time catalog loading.

The guild list is UTF-8; the other lists are legacy GBK. Source files remain
untouched. Outputs are `assets/iconlist_<kind>.utf8.txt`.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
KINDS = ("guild", "ivtrf", "ivtrm", "skill", "state")


def decode_source(data: bytes, kind: str) -> str:
    if kind == "guild":
        return data.decode("utf-8-sig")
    return data.decode("gbk")


def main() -> None:
    for kind in KINDS:
        src = ASSETS / f"iconlist_{kind}.txt"
        text = decode_source(src.read_bytes(), kind)
        rows = text.splitlines()
        if len(rows) < 5 or any(not row.strip().isdigit() for row in rows[:4]):
            raise SystemExit(f"неожиданный заголовок: {src}")
        (ASSETS / f"iconlist_{kind}.utf8.txt").write_text("\n".join(rows) + "\n", encoding="utf-8")
        print(f"{kind}: {len(rows) - 4} имён → assets/iconlist_{kind}.utf8.txt")


if __name__ == "__main__":
    main()
