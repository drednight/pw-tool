#!/usr/bin/env python3
"""Точное сопоставление нашей расшифровки и эталона по якорям.

Печатает участки, где сдвиг между потоками меняется, — то есть где
эталон содержит вставку или потерю байтов.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mppc_ref import decode, reference_blob, reference_plain  # noqa: E402

W = 64


def main():
    blob = reference_blob()
    out, toks, blocks = decode(blob)
    target = reference_plain()

    idx = {}
    dup = set()
    for i in range(len(target) - W + 1):
        k = bytes(target[i:i + W])
        if k in idx:
            dup.add(k)
        else:
            idx[k] = i
    for k in dup:
        idx.pop(k, None)

    anchors = []
    j = 0
    while j + W <= len(out):
        p = idx.get(bytes(out[j:j + W]))
        if p is None:
            j += 1
            continue
        if anchors and p <= anchors[-1][1]:
            j += 1
            continue
        anchors.append((j, p))
        j += W
    print("якорей: %d" % len(anchors))
    prev = None
    for (j, p) in anchors:
        s = j - p          # сдвиг ours-индекс - fixture-индекс
        if prev is None or s != prev:
            print("  ours %-7d fixture %-7d сдвиг %+d%s" % (
                j, p, s, "   <-- изменение" if prev is not None else ""))
            prev = s
    print("последний якорь: ours %d, fixture %d" % anchors[-1])


if __name__ == "__main__":
    main()
