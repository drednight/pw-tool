"""Распаковать секции elements.data и выписать строки записей.

Запуск:
    python tools\\elements_extract.py <elements.data> <строки.csv>

Для каждой секции куски пробуются LZ-декодером клиента (elements_lz.py).
Если распаковались ВСЕ куски секции и размеры совпадают, секция считается
сжатой. Иначе блок читается как сырой. Из каждой записи берётся самая
длинная UTF-16LE и ASCII строка.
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


def best_utf16(buf: bytes) -> str:
    best = ""
    for off in range(0, min(len(buf) - 1, 64), 2):
        out = []
        i = off
        while i + 1 < len(buf):
            ch = buf[i:i+2].decode("utf-16-le", "ignore")
            if not ch or not ch.isprintable():
                break
            out.append(ch); i += 2
        s = "".join(out)
        if len(s) > len(best):
            best = s
    return best


def best_ascii(buf: bytes) -> str:
    best = ""
    for off in range(0, min(len(buf), 64)):
        out = []
        for b in buf[off:]:
            if 32 <= b < 127:
                out.append(chr(b))
            else:
                break
        s = "".join(out)
        if len(s) > len(best):
            best = s
    return best


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    data = Path(argv[1]).read_bytes()
    with open(argv[2], "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["секция", "режим", "запись_id", "сжатый", "распакованный", "строка_utf16", "строка_ascii"])
        for index, entries, blob in sections(data):
            if not entries:
                continue
            chunks = []
            cur = 0
            for _eid, cs in entries:
                chunks.append(blob[cur:cur+cs]); cur += cs
            outs = []
            for chunk in chunks:
                out, err = lz_decompress(chunk, 1 << 22)
                if err:
                    out, err = block_decompress(chunk, 1 << 22)
                outs.append(None if err else out)
            raws = []
            cur = 0
            for _eid, cs in entries:
                raws.append(blob[cur:cur+cs]); cur += cs

            def quality(items):
                good = 0
                for raw in items:
                    if raw is None:
                        continue
                    s = best_utf16(raw)
                    if len(s) >= 3 and any(
                        ("a" <= c.lower() <= "z") or ("\u0400" <= c <= "\u04ff") for c in s
                    ):
                        good += 1
                return good / max(1, len(items))

            compressed = quality(outs) >= quality(raws)
            for (eid, cs), out, raw in zip(entries, outs, raws):
                if compressed and out is not None:
                    w.writerow([index, "сжато", eid, cs, len(out), best_utf16(out), best_ascii(out)])
                else:
                    mode = "сыро" if not compressed else "сжато-частично"
                    w.writerow([index, mode, eid, cs, len(raw), best_utf16(raw), best_ascii(raw)])
    print("готово:", argv[2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
