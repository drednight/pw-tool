#!/usr/bin/env python3
"""Проверить переиспользование ключа внутри группы.

Если у двух соединений один ключ RC4 и открытый текст почти одинаковый,
то XOR их шифротекстов даёт почти нули. Считаем, сколько нулевых байт
в XOR и где они идут подряд.

Тот же приём для серверных потоков.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect  # noqa: E402
from mppc_pkt import cuint  # noqa: E402


def build(segs):
    data = sorted([s for s in segs if s[2]], key=lambda s: s[0])
    if not data:
        return b""
    base = data[0][0]
    buf = bytearray()
    for seq, flags, payload, ts in data:
        s = seq - base
        if s > len(buf):
            buf.extend(b"\x00" * (s - len(buf)))
        skip = max(0, len(buf) - s)
        if skip < len(payload):
            buf.extend(payload[skip:])
    return bytes(buf)


def zero_runs(a, b, limit=512):
    """Длина и позиции подряд идущих нулей в XOR."""
    n = min(len(a), len(b), limit)
    runs = []
    i = 0
    while i < n:
        if a[i] == b[i]:
            j = i
            while j < n and a[j] == b[j]:
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    return runs


def main():
    path = sys.argv[1]
    segs, _ = collect(path)
    conns = {}
    for (a, ap, b, bp), ss in segs.items():
        conns.setdefault(frozenset([(a, ap), (b, bp)]), {})[(a, ap)] = ss
    groups = {}
    for dirs in conns.values():
        cp = None
        for (ip, port) in dirs:
            if port != 29000:
                cp = (ip, port)
                break
        if cp is None or cp not in dirs:
            continue
        cli = build(dirs[cp])
        if len(cli) < 60:
            continue
        try:
            t, q = cuint(cli, 0)
            size, q2 = cuint(cli, q)
        except Exception:
            continue
        if t != 0x451:
            continue
        sp = next(p for p in dirs if p != cp)
        srv = build(dirs[sp]) if sp in dirs else b""
        groups.setdefault(cli[q2 : q2 + 4], []).append(
            (cp, cli[q2 + size :], srv)
        )
    for wid, items in groups.items():
        print("=== группа WID %s, соединений %d" % (wid.hex(), len(items)))
        for label, idx in (("клиент", 1), ("сервер", 2)):
            print("  %s:" % label)
            for i in range(len(items)):
                for j in range(i + 1, len(items)):
                    a, ab, _ = items[i]
                    b, bb, _ = items[j]
                    runs = zero_runs(ab, bb)
                    total = sum(r[1] for r in runs)
                    best = max(runs, key=lambda r: r[1]) if runs else (0, 0)
                    print(
                        "    %s:%d ^ %s:%d: нулей %4d, самый длинный участок %4d (с %d)"
                        % (a[0], a[1], b[0], b[1], total, best[1], best[0])
                    )
        print()


if __name__ == "__main__":
    main()
