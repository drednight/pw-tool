#!/usr/bin/env python3
"""Генератор примеров файлов истории гильдии.

Формат повторяет клиентские файлы element/userdata/FactionData/FactionHistoryData:
  заголовок: from_id:i32, to_id:i32
  запись (28 байт): type:i32, id:i32, timestamp:u32, who:i32, params[3]:i32

Использование:  python tools/make_history_samples.py examples/history
"""
import os
import struct
import sys
import time

HEADER = struct.Struct("<ii")
RECORD = struct.Struct("<iiiIiii")


def write_history(path, from_id, to_id, records):
    with open(path, "wb") as f:
        f.write(HEADER.pack(from_id, to_id))
        for r in records:
            f.write(RECORD.pack(*r))


def read_history(path):
    """Разбор по правилам pwtracker/FactionHistory2csv."""
    with open(path, "rb") as f:
        data = f.read()
    from_id, to_id = HEADER.unpack_from(data, 0)
    assert from_id <= to_id or (from_id == -1 and to_id == -2), "плохой заголовок"
    out = []
    prev = -1
    pos = HEADER.size
    while pos + RECORD.size <= len(data):
        r = RECORD.unpack_from(data, pos)
        if r[1] < prev:
            break
        prev = r[1]
        out.append(r)
        pos += RECORD.size
    return from_id, to_id, out


def ts(text):
    return int(time.mktime(time.strptime(text, "%d.%m.%Y %H:%M:%S")))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "examples/history"
    os.makedirs(out, exist_ok=True)

    players = [1048576, 1048577, 2097153, 3145729, 4194305, 5242881]

    # --- FactionBoard: общая история гильдии ---
    board = []
    sid = 1
    def add(t, who, p0=0, p1=0, p2=0, when="01.11.2026 12:00:00"):
        nonlocal sid
        board.append((t, sid, ts(when), who, p0, p1, p2))
        sid += 1

    add(6, players[0], 2097153, 0, 0, "01.11.2026 19:12:44")   # получает предмет
    add(1, players[0], 1500, 0, 0, "01.11.2026 19:13:10")      # доблесть
    add(1, players[1], 900, 0, 0, "01.11.2026 19:20:01")
    add(2, players[0], 120000, 0, 0, "01.11.2026 19:21:33")    # золото
    add(5, players[0], players[2], 0, 0, "02.11.2026 10:02:00")  # приглашение
    add(6, players[2], 0, 0, 0, "02.11.2026 10:05:12")        # вступление
    add(9, players[0], players[2], 5, 1, "02.11.2026 10:06:40")  # повышение до капитана
    add(1, players[2], 640, 0, 0, "02.11.2026 21:41:09")
    add(9, players[0], players[1], 6, 0, "03.11.2026 09:15:22")  # понижение до рядового
    add(8, players[1], 0, 0, 0, "03.11.2026 22:02:55")        # выход
    add(1, players[3], 2100, 0, 0, "04.11.2026 18:30:00")
    add(10, players[0], players[3], 0, 0, "05.11.2026 11:11:11")  # изгнание
    add(0, players[4], 340023, 0, 0, "06.11.2026 20:00:00")

    # вторая часть истории — как будто клиент продолжил запись
    board2 = []
    sid2 = len(board) + 1
    for t, who, p0, p1, p2, when in [
        (1, players[4], 3100, 0, 0, "07.11.2026 19:00:00"),
        (2, players[4], 45000, 0, 0, "07.11.2026 19:01:30"),
        (6, players[5], 0, 0, 0, "08.11.2026 12:30:00"),
        (9, players[0], players[5], 6, 1, "08.11.2026 12:31:44"),
        (1, players[5], 780, 0, 0, "09.11.2026 23:59:59"),
    ]:
        board2.append((t, sid2, ts(when), who, p0, p1, p2))
        sid2 += 1

    # --- DeivdeHistory: распределение лута ---
    deivde = [
        (0, 1, ts("01.11.2026 19:40:00"), players[0], 0, 340023, 1),
        (1, 2, ts("01.11.2026 19:40:05"), players[1], 0, 340023, 1),
        (1, 3, ts("02.11.2026 10:20:00"), players[2], 0, 112455, 2),
        (2, 4, ts("02.11.2026 10:25:00"), players[2], 0, 112455, 2),
        (0, 5, ts("04.11.2026 21:10:00"), players[3], 0, 998877, 3),
        (1, 6, ts("05.11.2026 11:00:00"), players[4], 0, 445566, 1),
    ]

    # --- StorageHistory: склад гильдии ---
    storage = [
        (0, 1, ts("01.11.2026 18:00:00"), players[0], 0, 340023, 5),
        (1, 2, ts("02.11.2026 09:00:00"), players[1], 0, 340023, 2),
        (0, 3, ts("03.11.2026 15:30:00"), players[2], 1, 778899, 1),
        (1, 4, ts("04.11.2026 16:00:00"), players[3], 1, 778899, 1),
        (0, 5, ts("06.11.2026 20:00:00"), players[4], 2, 123456, 10),
    ]

    files = {
        "FactionBoard1": board,
        "FactionBoard2": board2,
        "DeivdeHistory1": deivde,
        "StorageHistory1": storage,
    }
    for name, recs in files.items():
        path = os.path.join(out, name)
        write_history(path, 1, len(recs), recs)
        # проверяем, что файл читается обратно тем же кодом
        from_id, to_id, back = read_history(path)
        assert len(back) == len(recs), (name, len(back), len(recs))
        print(f"{path}: {len(back)} записей, id {from_id}..{to_id}")


if __name__ == "__main__":
    main()
