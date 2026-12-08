#!/usr/bin/env python3
"""Разбор записей сущностей в потоке s2c по типам пакетов GNET.

Маркер `7b60e130` встречается в пакетах разных типов, и вёрстка записи у них
разная: у типа 92 ник лежит с +14 от маркера, у типа 108 — с +15, а у типа
4815 запись вообще про гильд. Поэтому искать записи «по всему потоку» нельзя:
часть строк получается мусором.

Скрипт идёт по границам GNET-пакетов, внутри каждого пакета находит маркер и
печатает: сколько записей, сколько уникальных идентификаторов, где в записи
лежит каждый элемент и что за хвост идёт после ника.

Проверенная вёрстка (смещения от маркера `7b60e130`):

    тип 92   id u32be@+9, длина ника@+13, ник@+14, хвост 42/215/219/223 байт
    тип 108  id u32be@+9, КЛАСС u8@+13 (0..16), длина ника@+14, ник@+15, хвост 6 байт
    тип 4815 guild_id u32be@+12, длина названия@+16, название@+17, хвост 15 байт

Запуск:
    python3 tools/entity_layout.py <s2c.bin> [тип ...]
"""

import sys
from collections import Counter, defaultdict

MAGIC = bytes.fromhex("7b60e130")

# Вёрстка записи для каждого типа пакета: (смещение id, смещение длины,
# смещение строки). Смещения считаются от маркера.
LAYOUT = {
    92: (9, 13, 14),
    108: (9, 14, 15),
    4815: (12, 16, 17),
}


def cuint(buf, p):
    """Разобрать CUInt (беззнаковая переменная длина) как в gnet.rs."""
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
            int.from_bytes(bytes([b & 0x1F, buf[p + 1], buf[p + 2], buf[p + 3]]), "big"),
            p + 4,
        )
    if p + 4 >= len(buf):
        return None
    return int.from_bytes(buf[p + 1 : p + 5], "big"), p + 5


def packets(buf):
    """Разбить поток на GNET-пакеты: (тип, начало тела, длина тела)."""
    out = []
    p = 0
    n = len(buf)
    while p < n:
        r = cuint(buf, p)
        if r is None:
            break
        kind, q = r
        r = cuint(buf, q)
        if r is None:
            break
        size, q = r
        if q + size > n:
            break
        out.append((kind, q, size))
        p = q + size
    return out


def records(buf, kinds=None):
    """Найти записи с маркером: (тип пакета, смещение в потоке, тело записи)."""
    out = []
    for kind, body, size in packets(buf):
        if kinds and kind not in kinds:
            continue
        blk = buf[body : body + size]
        i = 0
        while True:
            k = blk.find(MAGIC, i)
            if k < 0:
                break
            i = k + 1
            out.append((kind, body + k, blk[k:]))
    return out


def decode_utf16(raw):
    try:
        return raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return None


def parse(kind, rec):
    """Разобрать запись по известной вёрстке: (id, имя, хвост) или None."""
    layout = LAYOUT.get(kind)
    if not layout:
        return None
    id_at, len_at, str_at = layout
    if len(rec) < str_at + 2:
        return None
    ln = rec[len_at]
    if ln == 0 or ln % 2 or str_at + ln > len(rec):
        return None
    name = decode_utf16(rec[str_at : str_at + ln])
    if name is None:
        return None
    eid = int.from_bytes(rec[id_at : id_at + 4], "big")
    return eid, name, rec[str_at + ln :]


def main(argv):
    path = argv[1]
    kinds = {int(a) for a in argv[2:]} or None
    buf = open(path, "rb").read()
    recs = records(buf, kinds)
    print("файл: %s (%d байт), записей с маркером: %d" % (path, len(buf), len(recs)))

    by_kind = Counter(k for k, _, _ in recs)
    print("  по типам пакетов: %s" % dict(sorted(by_kind.items())))

    names = {}
    for kind in sorted(by_kind):
        layout = LAYOUT.get(kind)
        if not layout:
            print("  --- тип %d: вёрстка неизвестна, записи пропущены" % kind)
            continue
        id_at, len_at, str_at = layout
        rows = []
        bad = 0
        for rec_kind, off, rec in recs:
            if rec_kind != kind:
                continue
            parsed = parse(kind, rec)
            if parsed is None:
                bad += 1
                continue
            rows.append((off, parsed[0], parsed[1], parsed[2]))
        ids = Counter(r[1] for r in rows)
        print(
            "  --- тип %d: %d записей, %d уникальных id, %d повторов, не разобрано %d"
            % (kind, len(rows), len(ids), len(rows) - len(ids), bad)
        )
        # Хвост после ника: длина и постоянные байты.
        tails = Counter(len(r[3]) for r in rows)
        print("      длины хвоста: %s" % dict(sorted(tails.items())))
        for length in sorted(tails):
            sub = [r[3] for r in rows if len(r[3]) == length]
            const = [i for i in range(length) if len({t[i] for t in sub}) == 1]
            print(
                "        %d байт (%d шт.): постоянные позиции %s"
                % (length, len(sub), const)
            )
        for off, eid, name, tail in rows[:3]:
            print("      @%d id=%08x %r" % (off, eid, name))

    # Один и тот же персонаж может прийти в пакетах разных типов.
    if len(by_kind) > 1:
        per_kind = {}
        for kind in by_kind:
            ids = {}
            for rec_kind, _off, rec in recs:
                if rec_kind != kind:
                    continue
                parsed = parse(kind, rec)
                if parsed:
                    ids.setdefault(parsed[0], parsed[1])
            per_kind[kind] = ids
        union = set()
        for ids in per_kind.values():
            union |= set(ids)
        print("  всего уникальных id: %d" % len(union))
        kinds_list = sorted(per_kind)
        for i, a in enumerate(kinds_list):
            for b in kinds_list[i + 1 :]:
                common = set(per_kind[a]) & set(per_kind[b])
                same = sum(1 for x in common if per_kind[a][x] == per_kind[b][x])
                print(
                    "  общих id у типов %d и %d: %d (имена совпадают: %d)"
                    % (a, b, len(common), same)
                )


if __name__ == "__main__":
    main(sys.argv)
