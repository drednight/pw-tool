#!/usr/bin/env python3
"""Эталон поиска истории гильдии прямо в трафике.

Полностью повторяет логику `faction::find_blocks` из Rust, чтобы можно было
проверить алгоритм без компилятора.

Запуск:
    python tools/traffic_history.py s2c.bin
    python tools/traffic_history.py s2c.bin --make-fixture out.bin
"""

import struct
import sys
import time

RECORD_SIZE = 28
MIN_TS = 1_000_000_000


def plausible(data, off, min_ts, max_ts):
    if off + RECORD_SIZE > len(data):
        return None
    b = data[off:off + RECORD_SIZE]
    rtype, rid, ts, who = struct.unpack_from("<iiIi", b, 0)
    p0, p1, p2 = struct.unpack_from("<iii", b, 16)
    if not 0 <= rtype <= 15:
        return None
    if not 0 <= rid < 10_000_000:
        return None
    if ts < min_ts or ts > max_ts:
        return None
    if who <= 0 or who >= 100_000_000:
        return None
    if any(p < 0 or p >= 100_000_000 for p in (p0, p1, p2)):
        return None
    return {
        "type": rtype,
        "id": rid,
        "timestamp": ts,
        "who": who,
        "params": (p0, p1, p2),
    }


def guess_kind(records):
    types = [r["type"] for r in records]
    if max(types) >= 5:
        return "FactionBoard"
    if min(types) >= 0 and max(types) <= 2:
        return "Deivde/Storage (неразличимо)"
    return "Raw"


def find_blocks(data, now=None):
    now = int(now or time.time())
    min_ts, max_ts = MIN_TS, now + 86400
    out = []
    i = 0
    n = len(data)
    while i + RECORD_SIZE <= n:
        first = plausible(data, i, min_ts, max_ts)
        if first is None:
            i += 1
            continue
        records = [first]
        prev_id, prev_ts = first["id"], first["timestamp"]
        j = i
        while j + RECORD_SIZE <= n:
            nxt = plausible(data, j + RECORD_SIZE, min_ts, max_ts)
            if nxt is None:
                break
            if nxt["id"] <= prev_id or nxt["timestamp"] < prev_ts:
                break
            prev_id, prev_ts = nxt["id"], nxt["timestamp"]
            records.append(nxt)
            j += RECORD_SIZE
        if len(records) >= 2:
            out.append(
                {
                    "offset": i,
                    "count": len(records),
                    "kind": guess_kind(records),
                    "records": records,
                }
            )
            i = j + RECORD_SIZE
        else:
            i += 1
    out.sort(key=lambda b: -b["count"])
    return out


def make_fixture(path, count=25, seed=1):
    """Собрать s2c.bin с вставленным блоком истории."""
    now = int(time.time())
    rng = seed
    block = bytearray()
    for i in range(count):
        rng = (rng * 1103515245 + 12345) & 0x7FFFFFFF
        ts = now - (count - i) * 3600
        who = 1000 + (rng % 500)
        rtype = rng % 11
        block += struct.pack(
            "<iiIiiii",
            rng % 11,          # type
            900000 + i,        # id
            ts,                # timestamp
            who,               # who
            rng % 5000,        # params[0]
            rng % 100,         # params[1]
            rng % 3,           # params[2]
        )
    filler = bytes((rng >> 7) & 0xFF for _ in range(500))
    with open(path, "wb") as f:
        f.write(filler)
        f.write(bytes(block))
        f.write(filler)
    return len(block)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 1
    path = args[0]
    if "--make-fixture" in sys.argv:
        out = sys.argv[sys.argv.index("--make-fixture") + 1]
        n = make_fixture(out)
        print(f"записан {out} ({n} байт истории)")
        return 0

    data = open(path, "rb").read()
    blocks = find_blocks(data)
    print(f"{path}: {len(data)} байт, найдено блоков: {len(blocks)}")
    for b in blocks:
        first, last = b["records"][0], b["records"][-1]
        print(
            f"  смещение {b['offset']} — записей {b['count']} ({b['kind']})"
            f"  id {first['id']}..{last['id']}"
            f"  время {time.strftime('%Y-%m-%d %H:%M', time.localtime(first['timestamp']))}"
            f" .. {time.strftime('%Y-%m-%d %H:%M', time.localtime(last['timestamp']))}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
