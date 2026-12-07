"""Распаковать архив Perfect World `.pck` в папку.

Запуск: python tools\\pck_extract.py <файл.pck> <папка-назначения>

Каталог архива лежит в конце файла и сжат zlib; формат зависит от версии
(последние 4 байта файла). Поддержаны версии 0x20001..0x20003, которые
встречаются в этой установке. Имена внутри архива в кодировке GBK.
"""
from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

REVISIONS = {
    0x20003: (280, 288, 264, 8, 272, 276, 272, 16),
    0x20002: (272, 276, 260, 4, 264, 268, 268, 12),
    0x20001: (272, 276, 260, 4, 264, 268, 268, 12),
}


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _record_ending_at(buf: bytes, end: int, reclen: int, span: int = 1 << 20):
    """Найти начало zlib-записи каталога, кончающейся в `end`."""
    low = max(0, end - span)
    for start in range(end - 2, low - 1, -1):
        if buf[start] != 0x78:
            continue
        raw = buf[start:end]
        if len(raw) < 2 or ((raw[0] << 8) | raw[1]) % 31 != 0:
            continue
        try:
            out = zlib.decompressobj().decompress(raw)
        except zlib.error:
            continue
        if len(out) == reclen:
            return out, start
    return None, end


def read_directory(buf: bytes):
    """Записи каталога: (имя, смещение, размер, сжатый размер) и версия."""
    size = len(buf)
    version = u32(buf, size - 4)
    if version not in REVISIONS:
        raise ValueError(f"неизвестная версия pck: {version:#x}")
    header, entry, offset_at, _ow, size_at, comp_at, _guard, _flags = REVISIONS[version]
    trailer = size - (header + 8)
    count = u32(buf, trailer + header)
    end = trailer
    out = []
    for i in range(count):
        rec, start = _record_ending_at(buf, end, entry)
        if rec is None:
            raise ValueError(f"нет записи каталога, кончающейся в {end} (запись {i})")
        zero = rec[:260].find(b"\0")
        name = rec[: zero if zero >= 0 else 260].decode("gbk", "replace")
        out.append(
            (
                name.replace("\\", "/").lower(),
                struct.unpack_from("<Q", rec, offset_at)[0],
                u32(rec, size_at),
                u32(rec, comp_at),
            )
        )
        end = start - 8
    out.reverse()
    return out, version


def read_entry(buf: bytes, entry) -> bytes:
    _name, off, usize, clen = entry
    blob = buf[off : off + clen]
    return zlib.decompress(blob) if clen < usize else blob


def extract(pck: Path, outdir: Path) -> int:
    buf = pck.read_bytes()
    entries, version = read_directory(buf)
    print(f"{pck}: версия {version:#x}, записей {len(entries)}")
    for entry in entries:
        data = read_entry(buf, entry)
        dst = outdir / entry[0]
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
    print(f"распаковано в {outdir}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    return extract(Path(argv[1]), Path(argv[2]))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
