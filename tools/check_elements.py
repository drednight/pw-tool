"""Самопроверка разбора elements.data на реальном файле.

Запуск:
    python tools\\check_elements.py [путь к elements.data]

Проверяет:
  * контейнер разбирается до конца секций;
  * в каждой секции сумма сжатых размеров равна длине блока;
  * все записи секции 1 распаковываются ровно в 84 байта.
"""
from __future__ import annotations

import sys
from pathlib import Path

from elements_lz import lz_decompress
from elements_sections import parse_sections

DEFAULT = Path(r"C:\VK Play\Perfect World\element\data\elements.data")


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT
    if not path.exists():
        print("файл не найден:", path)
        return 2
    data = path.read_bytes()
    sections, pos, err = parse_sections(data)
    assert err is None, err
    assert len(sections) == 217, f"секций {len(sections)}, ожидалось 217"
    for s in sections:
        if s["count"]:
            assert s["sum_size"] == s["block"], f"секция {s['index']}: {s['sum_size']} != {s['block']}"
    first = sections[0]
    table = first["table"]
    cur = first["data"]
    ok = 0
    for i in range(first["count"]):
        csize = int.from_bytes(data[table + i*6 + 4: table + i*6 + 6], "little")
        out, e = lz_decompress(data[cur:cur+csize], 1 << 20)
        assert e is None, f"запись {i}: {e}"
        assert len(out) == 84, f"запись {i}: {len(out)} байт, ожидалось 84"
        cur += csize
        ok += 1
    print(f"OK: секций 217, конец {pos:#x}, записей секции 1 распаковано {ok}, все по 84 байта")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
