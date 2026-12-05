#!/usr/bin/env python3
"""Разбор потока GNET в Python — для исследования вёрстки неразобранных типов.

Логика кадра повторяет `rust/src/gnet.rs`:
    cuint(тип) | cuint(длина) | тело

`cuint` — переменная длина, как в C#-стиле protobuf:
    < 0x80        : 1 байт
    < 0xC0        : 2 байта, старшие 6 бит старшего байта
    < 0xE0        : 4 байта, старшие 5 бит старшего байта
    иначе         : 5 байт, старший байт игнорируется

Скрипт нужен, чтобы смотреть байты неразобранных типов (30501, 30504 и
других) в том же виде, в каком их видит программа.
"""
from __future__ import annotations

import sys
from pathlib import Path

MAX_TYPE = 0x000F_FFFF


def cuint(buf: bytes, p: int) -> tuple[int, int] | None:
    """Прочитать cuint: (значение, смещение за ним)."""
    if p >= len(buf):
        return None
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        if p + 1 >= len(buf):
            return None
        return ((b & 0x3F) << 8) | buf[p + 1], p + 2
    if b < 0xE0:
        if p + 3 >= len(buf):
            return None
        return (
            (b & 0x1F) << 24 | buf[p + 1] << 16 | buf[p + 2] << 8 | buf[p + 3],
            p + 4,
        )
    if p + 4 >= len(buf):
        return None
    return (
        buf[p + 1] << 24 | buf[p + 2] << 16 | buf[p + 3] << 8 | buf[p + 4],
        p + 5,
    )


def parse_at(buf: bytes, p: int) -> tuple[int, int, int] | None:
    """Разобрать кадр: (тип, смещение тела, конец кадра)."""
    t = cuint(buf, p)
    if t is None:
        return None
    kind, q = t
    if kind > MAX_TYPE:
        return None
    s = cuint(buf, q)
    if s is None:
        return None
    size, q = s
    end = q + size
    if end > len(buf):
        return None
    return kind, q, end


def packets(buf: bytes) -> list[tuple[int, int, int, int]]:
    """Все кадры подряд: (смещение, тип, смещение тела, длина тела)."""
    out: list[tuple[int, int, int, int]] = []
    p = 0
    while p < len(buf):
        got = parse_at(buf, p)
        if got is None:
            break
        kind, body, end = got
        out.append((p, kind, body, end - body))
        p = end
    return out


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    """Разбор十六байт на строку — как hexdump -C."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08x}  {hexpart:<{width * 3 - 1}}  |{asciipart}|")
    return "\n".join(lines)


def be32(b: bytes, off: int) -> int:
    return int.from_bytes(b[off : off + 4], "big")


def be16(b: bytes, off: int) -> int:
    return int.from_bytes(b[off : off + 2], "big")


def streams(root: Path) -> list[tuple[str, bytes]]:
    """Найти расшифрованные потоки записи: (имя, данные)."""
    out = []
    for rec in sorted(root.glob("PWtool/Записи/*")):
        for name in ("s2c.bin", "c2s.bin"):
            p = rec / "dump" / name
            if p.exists():
                out.append((f"{rec.name}/{name}", p.read_bytes()))
    return out


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    targets = {int(x) for x in sys.argv[1:]} or {30501, 30504}
    for label, data in streams(root):
        found = [pk for pk in packets(data) if pk[1] in targets]
        if not found:
            continue
        print(f"\n=== {label}: найдено {len(found)} пакетов ===")
        for off, kind, body, ln in found[:4]:
            payload = data[body : body + ln]
            print(f"\n-- тип {kind}, смещение {off}, длина {ln}")
            print(hexdump(payload[:96]))


if __name__ == "__main__":
    main()
