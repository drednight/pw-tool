#!/usr/bin/env python3
"""Сопоставление эталонной (fixture) и нашей расшифровки: где и как расходимся.

Использует индекс 32-байтовых якорей, чтобы быстро находить точки resync.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import decode, reference_blob, reference_plain  # noqa: E402

ANCHOR = 32


def bitstr(blob, a, b):
    return "".join(str((blob[i >> 3] >> (7 - (i & 7))) & 1) for i in range(a, b))


def build_index(buf):
    idx = {}
    for i in range(len(buf) - ANCHOR + 1):
        idx.setdefault(bytes(buf[i:i + ANCHOR]), []).append(i)
    return idx


def main():
    blob = reference_blob()
    out, toks, blocks = decode(blob)
    target = reference_plain()
    print("ours %d, fixture %d" % (len(out), len(target)))

    idx = build_index(target)
    # карта выход->бит
    out2bit = {}
    for t in toks:
        out2bit[t[1]] = t[-1]

    i = 0   # позиция в fixture
    j = 0   # позиция в ours
    seq = 0
    while i < len(target) and j < len(out):
        # общий префикс
        if target[i] == out[j]:
            n = 0
            while i + n < len(target) and j + n < len(out) and target[i + n] == out[j + n]:
                n += 1
            if n < ANCHOR:
                n = 1
            i += n
            j += n
            continue
        # ищем якорь в ours, начиная с j+1
        found = None
        k = j + 1
        limit = min(len(out) - ANCHOR, j + 4000)
        while k <= limit:
            key = bytes(out[k:k + ANCHOR])
            cand = idx.get(key)
            if cand:
                pos = cand[0]
                # проверяем, что это действительно resync (сравнение окна)
                found = (k, pos)
                break
            k += 1
        if not found:
            print("якорь не найден: fixture[%d:] ours[%d:]" % (i, j))
            print("  fixture:", target[i:i + 16].hex(' '))
            print("  ours   :", out[j:j + 16].hex(' '))
            break
        k, pos = found
        bit = out2bit.get(j)
        seq += 1
        print("#%d расхождение: fixture[%d:%d] vs ours[%d:%d]" % (
            seq, i, pos, j, k))
        print("   fixture: %s" % target[i:pos][:24].hex(' '))
        print("   ours   : %s" % out[j:k][:24].hex(' '))
        print("   разница длин: %+d" % ((pos - i) - (k - j)))
        if bit is not None:
            print("   наш бит %d (байт %d): %s" % (
                bit, bit // 8, bitstr(blob, bit, bit + 40)))
        print()
        i = pos
        j = k
    print("итог: fixture до %d, ours до %d" % (i, j))


if __name__ == "__main__":
    main()
