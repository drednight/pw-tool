#!/usr/bin/env python3
"""Сравнение потоков: XOR двух потоков и поиск совпадающих серий.

Если ключ RC4 один и тот же, то одинаковые байты шифротекста означают
одинаковые байты открытого текста. Длинные совпадающие серии — признак
общего ключа.
"""
import sys

sys.path.insert(0, "/home/user/pw-tool/tools")
from pcap_streams import collect, reassemble  # noqa: E402


def load(path):
    segs, _ = collect(path)
    out = {}
    for key, ss in segs.items():
        chunks, buf, _ = reassemble(ss)
        port = key[1] if key[3] == 29000 else key[3]
        out[(port, "C->S" if key[3] == 29000 else "S->C")] = buf
    return out


def runs(a, b, limit=40):
    """Самые длинные совпадающие серии (одинаковые байты) в двух потоках."""
    n = min(len(a), len(b))
    res = []
    i = 0
    while i < n:
        if a[i] == b[i]:
            j = i
            while j < n and a[j] == b[j]:
                j += 1
            res.append((j - i, i))
            i = j
        else:
            i += 1
    res.sort(reverse=True)
    return res[:limit], n


def main():
    path = sys.argv[1]
    data = load(path)
    ports = sorted({p for (p, d) in data})
    for direction in ("S->C", "C->S"):
        print("=== %s: совпадающие серии между соединениями" % direction)
        best = []
        for i, p1 in enumerate(ports):
            for p2 in ports[i + 1:]:
                a = data.get((p1, direction))
                b = data.get((p2, direction))
                if not a or not b:
                    continue
                rs, n = runs(a, b, 3)
                if rs and rs[0][0] > 8:
                    best.append((rs[0][0], p1, p2, rs[0][1], n))
        best.sort(reverse=True)
        for length, p1, p2, off, n in best[:25]:
            print("  %d..%d (%d байт)  порты %d и %d  (общая длина %d)" % (off, off + length, length, p1, p2, n))
        if not best:
            print("  длинных совпадений нет")


if __name__ == "__main__":
    main()
