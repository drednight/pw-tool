"""Распаковать секции elements.data и выписать строки записей.

Запуск:
    python tools\\elements_extract.py <elements.data> <строки.csv>

Для каждой записи секции (u32 id + сжатый кусок) выполняется распаковка
LZ-декодером клиента (elements_lz.py). Из результата берутся первые
UTF-16LE и ASCII строки. Секции, чей загрузчик устроен иначе, отмечаются
как частично разобранные.
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

from elements_lz import block_decompress, lz_decompress


def sections(data: bytes):
    pos = 12
    n = int.from_bytes(data[8:12], "little"); pos += n
    pos += 4
    s1 = int.from_bytes(data[pos:pos+4], "little"); pos += 4 + s1
    pos += 4
    pos += 4
    s2 = int.from_bytes(data[pos:pos+4], "little"); pos += 4 + s2
    for i in range(217):
        count = int.from_bytes(data[pos:pos+4], "little"); pos += 4
        if count == 0:
            yield i + 1, [], b""
            continue
        entries = []
        for _ in range(count):
            eid = int.from_bytes(data[pos:pos+4], "little")
            cs = int.from_bytes(data[pos+4:pos+6], "little")
            entries.append((eid, cs)); pos += 6
        length = int.from_bytes(data[pos:pos+4], "little"); pos += 4
        yield i + 1, entries, data[pos:pos+length]
        pos += length


def utf16_run(buf: bytes) -> str:
    out = []
    for i in range(0, len(buf) - 1, 2):
        ch = buf[i:i+2].decode("utf-16-le", "ignore")
        if not ch or not ch.isprintable():
            break
        out.append(ch)
    return "".join(out)


def ascii_run(buf: bytes) -> str:
    out = []
    for b in buf:
        if 32 <= b < 127:
            out.append(chr(b))
        else:
            break
    return "".join(out)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    data = Path(argv[1]).read_bytes()
    with open(argv[2], "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["секция", "запись_id", "сжатый", "распакованный", "строка_utf16", "строка_ascii"])
        for index, entries, blob in sections(data):
            cur = 0
            for eid, cs in entries:
                chunk = blob[cur:cur+cs]; cur += cs
                out, err = lz_decompress(chunk, 1 << 22)
                if err:
                    out, err = block_decompress(chunk, 1 << 22)
                if err:
                    w.writerow([index, eid, cs, "", f"ОШИБКА: {err}", ""])
                    continue
                w.writerow([index, eid, cs, len(out), utf16_run(out[4:204]), ascii_run(out[4:204])])
    print("готово:", argv[2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

