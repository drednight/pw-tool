#!/usr/bin/env python3
"""Побайтовая проверка привязки значений базы к пакетам трафика.

Смысл: значение в базе должно указывать ровно на тот байт потока, где оно
лежит, а этот байт — находиться внутри пакета указанного типа. Иначе
происхождение (откуда взялось число) — выдумка.

Запуск:
    python tools/check_base_fixture.py <папка_записи> <pwtool.db>

Шаги:
  1. Разобрать потоки записи на пакеты GNET (та же нумерация, что в gnet.rs).
  2. Для каждого наблюдения с пакетом — проверить, что по `packet_offset`
     лежит пакет типа `packet_id`, а `offset` значения лежит внутри него.
  3. Для ударов — дополнительно прочитать значение из потока и сверить
     его с числом, записанным в базе.
"""

import sqlite3
import struct
import sys
from pathlib import Path

MAX_TYPE = 0x000F_FFFF
RESYNC_WINDOW = 64 * 1024


def cuint(buf: bytes, p: int):
    """Число с переменной длиной — как `gnet::cuint`."""
    if p >= len(buf):
        return None
    b = buf[p]
    if b < 0x80:
        return b, p + 1
    if b < 0xC0:
        if p + 1 >= len(buf):
            return None
        return (((b & 0x3F) << 8) | buf[p + 1]), p + 2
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


def parse_at(buf: bytes, p: int):
    """Один пакет по смещению: (тип, начало тела, конец пакета)."""
    t = cuint(buf, p)
    if t is None:
        return None
    kind, q = t
    if kind > MAX_TYPE:
        return None
    n = cuint(buf, q)
    if n is None:
        return None
    ln, q = n
    end = q + ln
    if end > len(buf):
        return None
    return kind, q, end


def chain_ok(buf: bytes, p: int, n: int) -> bool:
    """Идут ли подряд n корректных пакетов от p."""
    cur = p
    for _ in range(n):
        pk = parse_at(buf, cur)
        if pk is None:
            return False
        if pk[2] == len(buf):
            return True
        cur = pk[2]
    return True


def packets(buf: bytes):
    """Список пакетов: (смещение, тип, начало тела, длина тела).

    Логика повторяет `gnet::scan`: при сбое синхронизации ищем ближайшую
    точку, где снова идут два пакета подряд.
    """
    out = []
    p = 0
    after_gap = True
    while p < len(buf):
        pk = parse_at(buf, p)
        if pk is not None and (pk[2] == len(buf) or after_gap or chain_ok(buf, pk[2], 1)):
            out.append((p, pk[0], pk[1], pk[2] - pk[1]))
            p = pk[2]
            after_gap = False
            continue
        limit = min(p + RESYNC_WINDOW, len(buf))
        q = p + 1
        found = None
        while q < limit:
            if chain_ok(buf, q, 2):
                found = q
                break
            q += 1
        end = found if found is not None else limit
        p = max(end, p + 1)
    return out


def check_provenance(session: Path):
    """Проверить файлы происхождения записи: `*.provenance` рядом с CSV.

    Каждая ячейка таблицы должна указывать на байт потока внутри пакета
    указанного типа. Возвращает список проблем (пустой — всё в порядке).
    """
    problems = []
    tables = session / "таблицы"
    if not tables.is_dir():
        tables = session
    raw = None
    for name in ("s2c", "c2s"):
        f = session / f"{name}.bin"
        if f.is_file():
            raw = f.read_bytes()
            break
    if raw is None:
        return ["в записи нет потока s2c.bin/c2s.bin"]

    for prov in sorted(tables.glob("*.provenance")):
        text = prov.read_text(encoding="utf-8")
        rows = 0
        for lineno, line in enumerate(text.splitlines(), 1):
            if not line or line.startswith(("поля=", "поток=", "строк=")):
                continue
            rows += 1
            for cell in line.split(";"):
                parts = cell.split(":")
                if len(parts) != 4:
                    problems.append(f"{prov.name}:{lineno}: непонятная ячейка «{cell}»")
                    continue
                off, length, pid, poff = (int(x) for x in parts)
                if poff < 0 or pid < 0:
                    continue  # значение не нашлось в пакете — это не ошибка
                pk = parse_at(raw, poff)
                if pk is None:
                    problems.append(f"{prov.name}:{lineno}: по смещению {poff} нет пакета")
                    continue
                kind, body, end = pk
                if kind != pid:
                    problems.append(
                        f"{prov.name}:{lineno}: пакет {poff} имеет тип {kind}, а записано {pid}"
                    )
                    continue
                if not (poff <= off and off + length <= end):
                    problems.append(
                        f"{prov.name}:{lineno}: значение {off}+{length} вне пакета"
                        f" {poff}..{end}"
                    )
        if rows == 0:
            problems.append(f"{prov.name}: ни одной строки")
    return problems


def streams_of(session: Path):
    """Потоки записи: имя -> (сырые байты, список пакетов).

    Имена совпадают с теми, что пишет разбор боя: `main` — основная сессия,
    прочее — папки соединений. Таблицы называют поток `s2c` — это тот же
    файл, поэтому у него есть второе имя.
    """
    out = {}
    main = session / "s2c.bin"
    if main.is_file():
        raw = main.read_bytes()
        out["main"] = (raw, packets(raw))
        out["s2c"] = (raw, packets(raw))
    conns = session / "connections"
    if conns.is_dir():
        for cdir in sorted(conns.iterdir()):
            f = cdir / "s2c.bin"
            if not f.is_file():
                continue
            raw = f.read_bytes()
            out[cdir.name] = (raw, packets(raw))
    return out


def main() -> int:
    if len(sys.argv) < 3:
        print("нужно: python tools/check_base_fixture.py <папка_записи> <pwtool.db>")
        return 2
    session = Path(sys.argv[1])
    db_path = Path(sys.argv[2])

    streams = streams_of(session)
    if not streams:
        print("в записи нет s2c.bin")
        return 2

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT parser, entity, entity_key, field, value, stream, packet_id,"
        " packet_offset, offset, length FROM observations"
    ).fetchall()

    problems = []
    checked = 0
    with_value = 0
    for r in rows:
        pid = r["packet_id"]
        poff = r["packet_offset"]
        if pid is None or poff is None:
            continue
        checked += 1
        entry = streams.get(r["stream"])
        if entry is None:
            problems.append(
                f"нет потока «{r['stream']}» для {r['parser']}/{r['entity_key']}"
            )
            continue
        _, pkts = entry
        found = next((p for p in pkts if p[0] == poff), None)
        # Пакет читается прямо по своему смещению — так же, как это делает
        # разбор боя (`gnet::packet_at`). Удар может лежать внутри цепочки,
        # а может начинать собственный пакет — важно, что по этому адресу
        # действительно лежит пакет указанного типа.
        raw, _ = entry
        pk = parse_at(raw, poff)
        if pk is None:
            problems.append(
                f"{r['parser']} {r['entity_key']}: по смещению {poff} нет пакета"
            )
            continue
        kind, body, end = pk
        if kind != pid:
            problems.append(
                f"{r['parser']} {r['entity_key']}: пакет {poff} имеет тип"
                f" {kind}, а в базе {pid}"
            )
            continue
        if found is None and r["parser"].startswith("tables."):
            problems.append(
                f"{r['parser']} {r['entity_key']}: пакет {poff} не входит"
                f" в разобранную цепочку пакетов"
            )
            continue
        off = r["offset"]
        if off is None:
            continue
        if not (poff <= off < end):
            problems.append(
                f"{r['parser']} {r['entity_key']}: значение по смещению {off}"
                f" вне пакета {poff}..{end}"
            )
            continue
        with_value += 1

    # Урон: значение читается из потока и должно совпасть с числом в базе.
    hit_rows = conn.execute(
        "SELECT entity_key, value, stream, offset, length FROM observations"
        " WHERE parser='damage' AND offset IS NOT NULL AND length IS NOT NULL"
    ).fetchall()
    hits_ok = 0
    for r in hit_rows:
        entry = streams.get(r["stream"])
        if entry is None:
            continue
        raw, _ = entry
        off, ln = r["offset"], r["length"]
        if off + ln > len(raw):
            problems.append(f"damage {r['entity_key']}: значение выходит за конец потока")
            continue
        chunk = raw[off : off + ln]
        if ln != 4:
            problems.append(f"damage {r['entity_key']}: неожиданная длина значения {ln}")
            continue
        got = struct.unpack("<I", chunk)[0]
        if got != int(r["value"]):
            problems.append(
                f"damage {r['entity_key']}: в потоке {got}, в базе {r['value']}"
            )
            continue
        hits_ok += 1

    print(f"наблюдений всего: {len(rows)}")
    print(f"с привязкой к пакету: {checked}, из них со значением: {with_value}")
    print(f"ударов, сверенных с потоком: {hits_ok} из {len(hit_rows)}")
    if problems:
        print(f"проблем: {len(problems)}")
        for p in problems[:20]:
            print(f"  - {p}")
        return 1
    print("привязка значений к пакетам — верная")
    return 0


if __name__ == "__main__":
    sys.exit(main())
